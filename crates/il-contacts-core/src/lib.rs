//! `il-contacts-core` — the Interstitium Contacts model (spec §2.4,
//! rows K-1..K-8): address books, contacts, vCard mapping, search,
//! duplicate detection, sharing ACLs, and a CardDAV-shaped resource /
//! sync model. Mirrors the `il-calendar-core` DAV-shape pattern.
//!
//! Implemented (Prism acceleration lane L-8, 2026-11-17): the pure
//! domain MODEL behind rows K-1..K-8 —
//!
//! - **K-1 address books** — [`AddressBook`]: id, owner, name; multiple
//!   books per owner, each a CardDAV collection. Two-way sync is the
//!   change-log / ETag model under K-6's DAV shape below.
//! - **K-2 vCard fields** — [`Contact`] carries the full field set:
//!   formatted name, structured name (given / family / additional),
//!   org, title, typed emails and phones, structured addresses, urls,
//!   birthday, anniversary, notes, groups, and an opaque `photo_ref` (a blob
//!   reference only — this crate handles no image bytes).
//! - **K-3 groups / labels** — `Contact::groups`, carried in vCard as
//!   `CATEGORIES`; search can filter by group.
//! - **K-4 search + duplicate detection + explicit merge** —
//!   [`ContactsStore::search`] (case-insensitive substring over name
//!   / org / emails / phones, with a group filter),
//!   [`ContactsStore::find_duplicates`] (report-only duplicate
//!   groups by normalized email or phone — detection never merges
//!   anything), and [`ContactsStore::merge_contacts`] /
//!   [`merge_contact_records`] (the explicit, caller-requested merge
//!   of one contact into another in the same book, returning a
//!   [`MergeReport`]; added in lane L-118, 2026-11-17).
//! - **K-5 PGP key association** — NOT in this core: key storage and
//!   signature verification are client concerns (spec assigns K-5 to
//!   the web client, G-C1). Nothing here pretends otherwise.
//! - **K-6 import / export .vcf + .csv** — [`contact_to_vcard`]
//!   serializes a contact to vCard 4.0 text and [`parse_vcard`]
//!   parses vCard 4.0 and 3.0 input back;
//!   [`ContactsStore::export_book_vcf`] concatenates a whole book.
//!   The CSV codec ([`contacts_to_csv`] / [`parse_csv`], with its
//!   import report) covers the same model in flat form — see the
//!   CSV mapping section for the exact column layout, the fields
//!   CSV deliberately does NOT carry, and the import rules.
//! - **K-7 deleted-contact restore** — partial at core level: deletes
//!   are hard deletes from the live model, but the change log keeps a
//!   tombstone for every deletion, which is the record a service-level
//!   trash / retention view is built from.
//! - **K-8 coexistence** — books are fully separate collections;
//!   nothing in the model ever merges books or contacts implicitly.
//!
//! CardDAV shape (mirrors `il-calendar-core`): every book is a
//! collection ([`ContactsStore::dav_collection`], href
//! `/carddav/{book}/`) and every contact a resource in it
//! ([`ContactsStore::dav_resources`], href `…/{contact}.vcf`), each
//! resource carrying a stable ETag — the quoted hex SHA-256 of the
//! contact's canonical vCard serialization ([`contact_to_vcard`], so
//! the ETag hashes exactly the bytes a CardDAV GET would return). A
//! per-store change log with monotonically increasing sequence numbers
//! provides sync tokens: [`ContactsStore::changes_since`] answers a
//! sync-collection-style report (created / updated / deleted since a
//! token; token 0 = full sync), and conditional writes enforce
//! If-Match semantics — a stale ETag fails with
//! [`ContactsError::PreconditionFailed`]. This is the protocol-shaped
//! core a future DAV server wraps; no HTTP lives here.
//!
//! Time model: all timestamps are unix seconds supplied by the caller
//! (`now`), keeping the model deterministic and unit-testable; services
//! stamp them at the edge (the il-drive-core / il-calendar-core
//! convention).
//!
//! Encryption posture (spec §2.4, M-19 class): the core stores contact
//! fields as plain model data. Client-side encryption of contact
//! content happens ABOVE the core, exactly as with calendar and
//! drive — this crate invents no encryption layer of its own.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;

/// An identity id (`il-identity` `IdentityRecord.id`) — an address-book
/// owner or an ACL principal.
pub type UserId = String;

/// Opaque identifier of an [`AddressBook`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BookId(pub String);

impl BookId {
    fn fresh() -> BookId {
        BookId(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Opaque identifier of a [`Contact`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContactId(pub String);

impl ContactId {
    fn fresh() -> ContactId {
        ContactId(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ContactsError {
    #[error("address book not found")]
    BookNotFound,
    #[error("contact not found")]
    ContactNotFound,
    #[error("invalid address-book name or contact formatted name")]
    InvalidName,
    #[error("birthday must be a full date in YYYY-MM-DD form")]
    InvalidBirthday,
    #[error("anniversary must be a full date in YYYY-MM-DD form")]
    InvalidAnniversary,
    #[error("the actor lacks the role this operation requires")]
    PermissionDenied,
    #[error("address books can only be granted Viewer or Editor; Owner is implicit in ownership")]
    InvalidGrantRole,
    #[error("If-Match ETag does not match the resource's current ETag")]
    PreconditionFailed,
    #[error("sync token is ahead of the change log")]
    InvalidSyncToken,
    #[error("a contact cannot move between address books; delete and recreate it")]
    BookMismatch,
    #[error("a contact cannot be merged into itself")]
    SelfMerge,
    #[error("contacts in different address books cannot be merged")]
    CrossBookMerge,
    #[error(transparent)]
    VCard(#[from] VCardError),
}

pub type Result<T> = std::result::Result<T, ContactsError>;

// ---------------------------------------------------------------------------
// Address book + contact model (K-1, K-2, K-3)
// ---------------------------------------------------------------------------

/// One address book: a named collection of contacts owned by one
/// identity (a CardDAV collection — see the crate docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressBook {
    pub id: BookId,
    pub owner: UserId,
    pub name: String,
}

/// The structured-name parts of a contact (vCard `N`): family name,
/// given name, and any additional (middle) names. The vCard prefix /
/// suffix components are NOT modeled — see [`parse_vcard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactName {
    pub given: String,
    pub family: String,
    pub additional: Vec<String>,
}

/// One typed value: an email address or a phone number, with its
/// vCard `TYPE` kind (`"work"`, `"home"`, `"cell"`, … — stored
/// lowercased; empty means untyped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedValue {
    pub kind: String,
    pub value: String,
}

/// One structured postal address (vCard `ADR`'s seven components),
/// with its `TYPE` kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredAddress {
    pub kind: String,
    pub po_box: String,
    pub extended: String,
    pub street: String,
    pub locality: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
}

/// One contact (a CardDAV resource — see the crate docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub id: ContactId,
    pub book_id: BookId,
    /// The formatted display name (vCard `FN`). Required, non-empty.
    pub fn_name: String,
    /// Structured name parts (vCard `N`).
    pub names: ContactName,
    pub org: Option<String>,
    pub title: Option<String>,
    pub emails: Vec<TypedValue>,
    pub phones: Vec<TypedValue>,
    pub addresses: Vec<StructuredAddress>,
    pub urls: Vec<String>,
    /// Full date in `YYYY-MM-DD` form, when known.
    pub birthday: Option<String>,
    /// Full date in `YYYY-MM-DD` form, when known. Records stored
    /// before this field existed (lane L-119) carry no anniversary
    /// in their JSON — the serde default loads them with `None`.
    #[serde(default)]
    pub anniversary: Option<String>,
    pub notes: Option<String>,
    /// Group / label names (vCard `CATEGORIES`).
    pub groups: Vec<String>,
    /// Opaque reference of the contact's photo blob (e.g. a Garage
    /// object key). The core never resolves or inspects it.
    pub photo_ref: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// The caller-supplied fields of a [`Contact`] — everything except the
/// id and the created/updated stamps, which the store assigns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactDraft {
    pub book_id: BookId,
    pub fn_name: String,
    pub names: ContactName,
    pub org: Option<String>,
    pub title: Option<String>,
    pub emails: Vec<TypedValue>,
    pub phones: Vec<TypedValue>,
    pub addresses: Vec<StructuredAddress>,
    pub urls: Vec<String>,
    pub birthday: Option<String>,
    pub anniversary: Option<String>,
    pub notes: Option<String>,
    pub groups: Vec<String>,
    pub photo_ref: Option<String>,
}

impl ContactDraft {
    /// A bare contact with only a formatted name — the common case,
    /// customized by struct update. The structured name starts empty;
    /// callers that know the parts set `names` explicitly.
    pub fn new(book_id: BookId, fn_name: &str) -> ContactDraft {
        ContactDraft {
            book_id,
            fn_name: fn_name.to_string(),
            names: ContactName {
                given: String::new(),
                family: String::new(),
                additional: Vec::new(),
            },
            org: None,
            title: None,
            emails: Vec::new(),
            phones: Vec::new(),
            addresses: Vec::new(),
            urls: Vec::new(),
            birthday: None,
            anniversary: None,
            notes: None,
            groups: Vec::new(),
            photo_ref: None,
        }
    }
}

// ---------------------------------------------------------------------------
// vCard mapping (K-2, K-6)
//
// The supported subset, stated exactly:
//
// SERIALIZE (vCard 4.0): BEGIN:VCARD, VERSION:4.0, UID, FN, N, ORG,
// TITLE, EMAIL / TEL (with TYPE when the kind is non-empty), ADR (all
// seven components, with TYPE when non-empty), URL, BDAY (basic
// YYYYMMDD form), ANNIVERSARY (basic YYYYMMDD form), NOTE,
// CATEGORIES, PHOTO;VALUE=uri (the photo_ref),
// END:VCARD. Properties appear in exactly that order, lines end CRLF,
// and lines are NEVER folded — the output is the canonical form the
// ETag hashes, so determinism outranks the 75-octet folding advice.
// TEXT values are escaped per RFC 6350: backslash, comma, semicolon
// and newline. UID / URL / PHOTO values are written raw (URI and UID
// values are not TEXT; the refs this core carries contain no CR/LF).
//
// PARSE (vCard 4.0 + 3.0): folded lines are unfolded (a line starting
// with SP or HTAB continues the previous one); property groups
// (`item1.EMAIL`) are stripped; both `TYPE=work` (4.0) and bare
// `EMAIL;WORK:` (3.0) parameter styles yield the kind; escapes are
// undone (\n / \N newline, \, \; \\). Unknown properties are IGNORED
// and COUNTED (the count rides back with the parsed contact).
// Ambiguities resolved, deliberately:
//   - N prefix / suffix components are dropped (not modeled).
//   - A multi-component ORG (name;unit;…) joins into one string
//     with "; " — the model carries a single org string.
//   - PHOTO is read as a URI reference into photo_ref; embedded
//     binary photos (vCard 3.0 base64) would land in photo_ref as
//     opaque text — the core treats refs as opaque either way.
//   - BDAY accepts YYYYMMDD and YYYY-MM-DD, full dates only
//     (partial dates like --0517 are a typed error, not a guess).
//   - ANNIVERSARY follows BDAY exactly: the same accepted forms,
//     the same full-dates-only rule, and no version branching —
//     BDAY is read identically from 4.0 and 3.0 cards (the version
//     gate above is the only version handling), so ANNIVERSARY is
//     read from both too, even though the property is a 4.0 name.
//   - Anything structurally wrong (no BEGIN/END/VERSION/FN, an
//     unsupported VERSION, a content line with no colon, an N with
//     more than 5 or an ADR with more than 7 components, a bad
//     BDAY or ANNIVERSARY) is a typed VCardError — the parser
//     never panics.
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum VCardError {
    #[error("vCard input is empty")]
    Empty,
    #[error("vCard does not start with BEGIN:VCARD")]
    MissingBegin,
    #[error("vCard does not end with END:VCARD")]
    MissingEnd,
    #[error("vCard carries no VERSION property")]
    MissingVersion,
    #[error("unsupported vCard VERSION: {0} (this core reads 3.0 and 4.0)")]
    UnsupportedVersion(String),
    #[error("vCard carries no FN property (a formatted name is required)")]
    MissingFn,
    #[error("malformed content line (no ':' separator): {0}")]
    MalformedLine(String),
    #[error("first content line is a continuation with nothing to continue")]
    OrphanContinuation,
    #[error("invalid value for vCard property {property}: {value}")]
    InvalidValue { property: String, value: String },
}

/// Escape a TEXT value for serialization: backslash first, then
/// newline, comma, semicolon (order matters — backslash is the escape
/// character itself).
fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            ',' => out.push_str("\\,"),
            ';' => out.push_str("\\;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Undo TEXT escaping. Known escapes: `\n` / `\N` (newline), `\,`,
/// `\;`, `\\`. Any other escaped character stands for itself (the
/// backslash is dropped) — the lenient reading, matching common
/// parsers; a trailing lone backslash is kept literally.
fn unescape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            None => out.push('\\'),
            Some('n') | Some('N') => out.push('\n'),
            Some(other) => out.push(other),
        }
    }
    out
}

/// Split `value` on UNESCAPED `delim`, keeping escape sequences intact
/// in the returned components (unescape them afterwards). This is
/// what makes `Doe\, Jr.;John` split into exactly two N components.
fn split_unescaped(value: &str, delim: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            cur.push(ch);
            if let Some(next) = chars.next() {
                cur.push(next);
            }
        } else if ch == delim {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    parts.push(cur);
    parts
}

fn push_line(out: &mut String, line: &str) {
    out.push_str(line);
    out.push_str("\r\n");
}

fn type_param(kind: &str) -> String {
    if kind.is_empty() {
        String::new()
    } else {
        format!(";TYPE={kind}")
    }
}

/// Serialize a contact to its canonical vCard 4.0 text (see the
/// subset documentation above). This exact text is what
/// [`contact_etag`] hashes.
pub fn contact_to_vcard(contact: &Contact) -> String {
    let mut s = String::new();
    push_line(&mut s, "BEGIN:VCARD");
    push_line(&mut s, "VERSION:4.0");
    push_line(&mut s, &format!("UID:{}", contact.id.0));
    push_line(&mut s, &format!("FN:{}", escape_text(&contact.fn_name)));
    // N: family;given;additional-names;; (prefix/suffix not modeled).
    let additional: Vec<String> =
        contact.names.additional.iter().map(|a| escape_text(a)).collect();
    push_line(
        &mut s,
        &format!(
            "N:{};{};{};;",
            escape_text(&contact.names.family),
            escape_text(&contact.names.given),
            additional.join(",")
        ),
    );
    if let Some(org) = &contact.org {
        push_line(&mut s, &format!("ORG:{}", escape_text(org)));
    }
    if let Some(title) = &contact.title {
        push_line(&mut s, &format!("TITLE:{}", escape_text(title)));
    }
    for email in &contact.emails {
        push_line(
            &mut s,
            &format!("EMAIL{}:{}", type_param(&email.kind), escape_text(&email.value)),
        );
    }
    for phone in &contact.phones {
        push_line(
            &mut s,
            &format!("TEL{}:{}", type_param(&phone.kind), escape_text(&phone.value)),
        );
    }
    for addr in &contact.addresses {
        let comps: Vec<String> = [
            &addr.po_box,
            &addr.extended,
            &addr.street,
            &addr.locality,
            &addr.region,
            &addr.postal_code,
            &addr.country,
        ]
        .iter()
        .map(|c| escape_text(c))
        .collect();
        push_line(
            &mut s,
            &format!("ADR{}:{}", type_param(&addr.kind), comps.join(";")),
        );
    }
    for url in &contact.urls {
        push_line(&mut s, &format!("URL:{url}"));
    }
    if let Some(bday) = &contact.birthday {
        push_line(&mut s, &format!("BDAY:{}", bday.replace('-', "")));
    }
    if let Some(anniversary) = &contact.anniversary {
        push_line(&mut s, &format!("ANNIVERSARY:{}", anniversary.replace('-', "")));
    }
    if let Some(notes) = &contact.notes {
        push_line(&mut s, &format!("NOTE:{}", escape_text(notes)));
    }
    if !contact.groups.is_empty() {
        let cats: Vec<String> = contact.groups.iter().map(|g| escape_text(g)).collect();
        push_line(&mut s, &format!("CATEGORIES:{}", cats.join(",")));
    }
    if let Some(photo) = &contact.photo_ref {
        push_line(&mut s, &format!("PHOTO;VALUE=uri:{photo}"));
    }
    push_line(&mut s, "END:VCARD");
    s
}

/// Normalize a full-date vCard value (`BDAY` / `ANNIVERSARY`) to
/// `YYYY-MM-DD`, or fail: accepts the basic `YYYYMMDD` and extended
/// `YYYY-MM-DD` forms, full dates only, with month / day range
/// checks (per-month day counts are not enforced — the same leniency
/// the calendar core applies to civil dates is NOT claimed here;
/// 31 February would pass, and is a data problem, not a parse-shape
/// problem). The failing property is named in the error, so a bad
/// ANNIVERSARY is reported as ANNIVERSARY, not as BDAY.
fn parse_date_value(raw: &str, property: &str) -> std::result::Result<String, VCardError> {
    let bad = || VCardError::InvalidValue {
        property: property.to_string(),
        value: raw.to_string(),
    };
    let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
    let (y, m, d) = if raw.len() == 8 && digits(raw) {
        (&raw[0..4], &raw[4..6], &raw[6..8])
    } else if raw.len() == 10
        && raw.as_bytes()[4] == b'-'
        && raw.as_bytes()[7] == b'-'
        && digits(&raw[0..4])
        && digits(&raw[5..7])
        && digits(&raw[8..10])
    {
        (&raw[0..4], &raw[5..7], &raw[8..10])
    } else {
        return Err(bad());
    };
    let month: u32 = m.parse().map_err(|_| bad())?;
    let day: u32 = d.parse().map_err(|_| bad())?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(bad());
    }
    Ok(format!("{y}-{m}-{d}"))
}

/// Normalize a BDAY value to `YYYY-MM-DD`, or fail (see
/// [`parse_date_value`] for the accepted forms).
fn parse_bday(raw: &str) -> std::result::Result<String, VCardError> {
    parse_date_value(raw, "BDAY")
}

/// Normalize an ANNIVERSARY value to `YYYY-MM-DD`, or fail — the
/// exact BDAY rule under the ANNIVERSARY property name.
fn parse_anniversary(raw: &str) -> std::result::Result<String, VCardError> {
    parse_date_value(raw, "ANNIVERSARY")
}

/// Is `s` a valid stored birthday (the canonical `YYYY-MM-DD` form)?
fn valid_birthday(s: &str) -> bool {
    parse_bday(s).map(|norm| norm == s).unwrap_or(false)
}

/// Is `s` a valid stored anniversary (the canonical `YYYY-MM-DD`
/// form)? The anniversary is the same date shape as the birthday,
/// so this is the same check through the ANNIVERSARY parser.
fn valid_anniversary(s: &str) -> bool {
    parse_anniversary(s).map(|norm| norm == s).unwrap_or(false)
}

/// One parsed property line: the uppercased property name (group
/// prefix stripped), its parameters as raw `key=value` / bare tokens,
/// and the raw (still-escaped) value.
struct RawProp {
    name: String,
    params: Vec<String>,
    value: String,
}

/// Extract the TYPE kind from a property's parameters: `TYPE=work`
/// and `TYPE=work,voice` (4.0) plus bare type tokens (3.0 style,
/// `EMAIL;WORK:`). Bare `PREF` is a preference marker, not a kind,
/// and is skipped. The result is lowercased, comma-joined; empty when
/// the property is untyped.
fn kind_from_params(params: &[String]) -> String {
    let mut kinds: Vec<String> = Vec::new();
    for param in params {
        match param.split_once('=') {
            Some((key, value)) => {
                if key.eq_ignore_ascii_case("TYPE") {
                    for tok in value.split(',') {
                        let tok = tok.trim().to_lowercase();
                        if !tok.is_empty() && !kinds.contains(&tok) {
                            kinds.push(tok);
                        }
                    }
                }
            }
            None => {
                let tok = param.trim().to_lowercase();
                if !tok.is_empty() && tok != "pref" && !kinds.contains(&tok) {
                    kinds.push(tok);
                }
            }
        }
    }
    kinds.join(",")
}

/// Parse one vCard (4.0 or 3.0) into a contact in `book_id`, stamping
/// created/updated with `now`. Returns the contact and the number of
/// unknown properties that were ignored. The contact's id comes from
/// the card's UID when one is present (so a serialize → parse round
/// trip preserves identity); otherwise a fresh id is minted.
pub fn parse_vcard(
    input: &str,
    book_id: &BookId,
    now: i64,
) -> std::result::Result<(Contact, usize), VCardError> {
    // -- unfold: join continuation lines (leading SP / HTAB) ----------
    let mut lines: Vec<String> = Vec::new();
    for raw in input.lines() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.is_empty() {
            continue;
        }
        if raw.starts_with(' ') || raw.starts_with('\t') {
            match lines.last_mut() {
                Some(prev) => prev.push_str(&raw[1..]),
                None => return Err(VCardError::OrphanContinuation),
            }
        } else {
            lines.push(raw.to_string());
        }
    }
    if lines.is_empty() {
        return Err(VCardError::Empty);
    }
    let first = lines[0].trim();
    if !first.eq_ignore_ascii_case("BEGIN:VCARD") {
        return Err(VCardError::MissingBegin);
    }
    let last = lines[lines.len() - 1].trim();
    if !last.eq_ignore_ascii_case("END:VCARD") {
        return Err(VCardError::MissingEnd);
    }

    // -- split content lines into properties --------------------------
    let mut props: Vec<RawProp> = Vec::new();
    for line in &lines[1..lines.len() - 1] {
        let (head, value) = line
            .split_once(':')
            .ok_or_else(|| VCardError::MalformedLine(line.clone()))?;
        let mut segments = head.split(';');
        let raw_name = segments.next().unwrap_or("");
        // Strip a group prefix (`item1.EMAIL` -> `EMAIL`).
        let name = raw_name
            .rsplit('.')
            .next()
            .unwrap_or(raw_name)
            .trim()
            .to_ascii_uppercase();
        props.push(RawProp {
            name,
            params: segments.map(|p| p.to_string()).collect(),
            value: value.to_string(),
        });
    }

    // -- VERSION gate ---------------------------------------------------
    let version = props
        .iter()
        .find(|p| p.name == "VERSION")
        .ok_or(VCardError::MissingVersion)?;
    let version = version.value.trim();
    if version != "4.0" && version != "3.0" {
        return Err(VCardError::UnsupportedVersion(version.to_string()));
    }

    // -- map properties onto the model ---------------------------------
    let mut unknown: usize = 0;
    let mut id: Option<ContactId> = None;
    let mut fn_name: Option<String> = None;
    let mut names = ContactName {
        given: String::new(),
        family: String::new(),
        additional: Vec::new(),
    };
    let mut org: Option<String> = None;
    let mut title: Option<String> = None;
    let mut emails: Vec<TypedValue> = Vec::new();
    let mut phones: Vec<TypedValue> = Vec::new();
    let mut addresses: Vec<StructuredAddress> = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    let mut birthday: Option<String> = None;
    let mut anniversary: Option<String> = None;
    let mut notes: Option<String> = None;
    let mut groups: Vec<String> = Vec::new();
    let mut photo_ref: Option<String> = None;

    for prop in &props {
        match prop.name.as_str() {
            "VERSION" => {}
            "UID" => {
                let v = prop.value.trim();
                if !v.is_empty() {
                    id = Some(ContactId(v.to_string()));
                }
            }
            "FN" => fn_name = Some(unescape_text(prop.value.trim())),
            "N" => {
                let comps = split_unescaped(&prop.value, ';');
                if comps.len() > 5 {
                    return Err(VCardError::InvalidValue {
                        property: "N".to_string(),
                        value: prop.value.clone(),
                    });
                }
                let get = |i: usize| {
                    comps.get(i).map(|c| unescape_text(c)).unwrap_or_default()
                };
                names.family = get(0);
                names.given = get(1);
                let add = comps.get(2).cloned().unwrap_or_default();
                names.additional = split_unescaped(&add, ',')
                    .iter()
                    .map(|a| unescape_text(a))
                    .filter(|a| !a.is_empty())
                    .collect();
                // Components 3/4 (prefix / suffix) are not modeled.
            }
            "ORG" => {
                let comps = split_unescaped(&prop.value, ';');
                let parts: Vec<String> = comps.iter().map(|c| unescape_text(c)).collect();
                org = Some(parts.join("; "));
            }
            "TITLE" => title = Some(unescape_text(prop.value.trim())),
            "EMAIL" => emails.push(TypedValue {
                kind: kind_from_params(&prop.params),
                value: unescape_text(prop.value.trim()),
            }),
            "TEL" => phones.push(TypedValue {
                kind: kind_from_params(&prop.params),
                value: unescape_text(prop.value.trim()),
            }),
            "ADR" => {
                let comps = split_unescaped(&prop.value, ';');
                if comps.len() > 7 {
                    return Err(VCardError::InvalidValue {
                        property: "ADR".to_string(),
                        value: prop.value.clone(),
                    });
                }
                let get = |i: usize| {
                    comps.get(i).map(|c| unescape_text(c)).unwrap_or_default()
                };
                addresses.push(StructuredAddress {
                    kind: kind_from_params(&prop.params),
                    po_box: get(0),
                    extended: get(1),
                    street: get(2),
                    locality: get(3),
                    region: get(4),
                    postal_code: get(5),
                    country: get(6),
                });
            }
            "URL" => urls.push(prop.value.trim().to_string()),
            "BDAY" => birthday = Some(parse_bday(prop.value.trim())?),
            "ANNIVERSARY" => anniversary = Some(parse_anniversary(prop.value.trim())?),
            "NOTE" => notes = Some(unescape_text(prop.value.trim())),
            "CATEGORIES" => {
                for cat in split_unescaped(&prop.value, ',') {
                    let cat = unescape_text(&cat).trim().to_string();
                    if !cat.is_empty() && !groups.contains(&cat) {
                        groups.push(cat);
                    }
                }
            }
            "PHOTO" => {
                let v = prop.value.trim();
                if !v.is_empty() {
                    photo_ref = Some(v.to_string());
                }
            }
            _ => unknown += 1,
        }
    }

    let fn_name = fn_name
        .filter(|f| !f.is_empty())
        .ok_or(VCardError::MissingFn)?;
    let contact = Contact {
        id: id.unwrap_or_else(ContactId::fresh),
        book_id: book_id.clone(),
        fn_name,
        names,
        org,
        title,
        emails,
        phones,
        addresses,
        urls,
        birthday,
        anniversary,
        notes,
        groups,
        photo_ref,
        created_at: now,
        updated_at: now,
    };
    Ok((contact, unknown))
}

// ---------------------------------------------------------------------------
// CSV mapping (K-6)
//
// The flat interchange form of the same model, hand-rolled in the
// same style as the vCard codec above (the tree's one other CSV
// codec, `il-sheets-core`'s, is a private helper of an unrelated
// crate with no dependency path to this one, so it cannot be
// reused from here).
//
// EXPORT — [`contacts_to_csv`] writes RFC 4180 CSV: rows end CRLF
// (including the last), and a field containing a comma, a double
// quote, CR or LF is quoted with its quotes doubled. The header row
// is FIXED in layout and documented here — given the maxima of the
// exported set, the columns are, in order:
//
//   Display Name, Given Name, Family Name,
//   Additional Name 1 .. Additional Name A,
//   Organization, Title,
//   Email 1, Email 1 Type, .. Email E, Email E Type,
//   Phone 1, Phone 1 Type, .. Phone P, Phone P Type,
//   (Address 1 Type, Address 1 PO Box, Address 1 Extended,
//    Address 1 Street, Address 1 Locality, Address 1 Region,
//    Address 1 Postal Code, Address 1 Country) x D addresses,
//   URL 1 .. URL U, Birthday, Anniversary, Notes, Group 1 .. Group G,
//   Photo Ref
//
// where A / E / P / D / U / G are the largest counts of that field
// in the exported set; a family whose maximum is 0 contributes no
// columns at all (an empty export is therefore just the eight
// single-valued columns' header). This numbered-column encoding is
// the multi-value encoding for every repeated field — emails,
// phones, addresses, urls, additional names and groups alike — and
// import reads exactly it back, so export -> import reproduces
// every mapped field exactly. Typed values (emails / phones) carry
// their kind in the adjacent `… Type` column; an address occupies
// eight adjacent columns (its kind plus the seven vCard `ADR`
// components, in vCard order). Single-valued columns: Display Name
// is `fn_name`, Organization is `org`, Title is `title`, Birthday
// is the stored `YYYY-MM-DD` form verbatim, Anniversary is the
// stored `YYYY-MM-DD` form verbatim, Notes is `notes`, and
// Photo Ref is the opaque `photo_ref` string.
//
// EXPORT-EXCLUDED — named here so nothing is silently lost: CSV
// does NOT carry `Contact::id`, `Contact::book_id`, `created_at` or
// `updated_at`. Identity and revision state are store concerns, not
// interchange data (compare the vCard form, whose UID does ride
// along); an import mints a fresh id, files the contact under the
// caller's book, and stamps it with the caller's `now`. The model
// carries no cryptographic material, so nothing of that class
// exists to exclude; the service-level favorite / trash states are
// not core fields and are likewise not CSV data.
//
// IMPORT — [`parse_csv`] is header-driven: column ORDER does not
// matter, header names are matched case-insensitively (surrounding
// whitespace ignored), and each column maps by the export header
// names above or one of these documented aliases:
//
//   Display Name:  Full Name, Name, FN, Formatted Name
//   Given Name:    First Name, Given, First
//   Family Name:   Last Name, Surname, Family, Last
//   Additional Name N: Middle Name (= 1), Additional Name (= 1)
//   Organization:  Organisation, Org, Company
//   Title:         Job Title
//   Email N:       E-mail N, Email Address N (bare Email = 1)
//   Phone N:       Telephone N, Phone Number N (bare Phone = 1)
//   Address N …:   City = Locality, State / State/Province /
//                  Province = Region, Zip / Zip Code / Postcode =
//                  Postal Code; a bare `Address N` column (no
//                  component) lands in the Street component
//   URL N:         Website N, Web Page N (bare URL / Website = 1)
//   Birthday:      Birth Date, Bday, Date of Birth
//   Anniversary:   Anniversary Date
//   Notes:         Note
//   Group N:       Label N (bare Group / Label = 1)
//   Groups:        Groups, Categories, Labels, Group Membership —
//                  ONE combined column whose value is a
//                  `;`-separated list (split on `;`, parts trimmed,
//                  empties dropped); export never writes this form
//   Photo Ref:     Photo, Photo URL, Photo URI
//
// A column matching nothing — or duplicating a field an earlier
// column already claimed — is reported in the report's
// `unmapped_columns` under its raw header text, never silently
// dropped. Rows are independent: one bad row never fails the
// import. Each data row either imports or is rejected with a typed
// reason in the report (`malformed_row` — the record is not
// well-formed RFC 4180 or has more fields than the header;
// `missing_fn` — no display name and no name parts to derive one
// from; `invalid_name` / `invalid_birthday` / `invalid_anniversary`
// — the core's own draft validation, [`validate_name`] /
// [`valid_birthday`] / [`valid_anniversary`], the exact
// checks [`ContactsStore::create_contact`] runs — no parallel
// validation exists here). Blank lines are ignored and are not
// data rows. Field rules, mirroring the vCard parser's: cell values
// are taken verbatim (no trimming); empty cells mean absent (an
// email / phone slot with an empty value contributes nothing, an
// all-empty address slot contributes nothing, empty single-valued
// cells are `None`); kinds are lowercased, as the vCard parser
// lowercases TYPE kinds; groups are de-duplicated in first-seen
// order, as the vCard CATEGORIES parse de-duplicates. When a row's
// Display Name cell is empty, the formatted name is derived from
// the name parts (`given` + `family`, space-joined) — a CSV file
// with only given/family columns is the common case in the wild.
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CsvError {
    #[error("CSV input is empty")]
    Empty,
    #[error(
        "CSV header has no display-name, given-name or family-name column, \
         so no row can yield the required formatted name"
    )]
    MissingNameColumn,
    #[error("CSV header row is malformed: {0}")]
    MalformedHeader(String),
}

/// One rejected data row of a CSV import: its 1-based data-row
/// number (the first row under the header is row 1; blank lines do
/// not count), a stable machine `code`, and the human reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvRowRejection {
    pub row: usize,
    pub code: String,
    pub reason: String,
}

/// The import report [`parse_csv`] returns alongside the contacts:
/// how many rows imported (and which), every rejected row with its
/// typed reason, and every header column that mapped to nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvImportReport {
    pub imported: usize,
    /// The 1-based data-row numbers that imported, ascending —
    /// parallel to `CsvImportOutcome::contacts`.
    pub imported_rows: Vec<usize>,
    pub rejected: Vec<CsvRowRejection>,
    pub unmapped_columns: Vec<String>,
}

/// The result of a successful CSV parse: the imported contacts (in
/// row order) plus the [`CsvImportReport`]. Whole-input problems
/// (empty input, a malformed header, no name column at all) are a
/// [`CsvError`] instead — they are the only failures that are not
/// per-row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvImportOutcome {
    pub contacts: Vec<Contact>,
    pub report: CsvImportReport,
}

/// Quote a CSV field per RFC 4180 when it needs it (comma, quote,
/// CR or LF present), doubling any quotes inside.
fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn push_csv_row(out: &mut String, fields: &[String]) {
    let escaped: Vec<String> = fields.iter().map(|f| csv_escape(f)).collect();
    out.push_str(&escaped.join(","));
    out.push_str("\r\n");
}

/// The export header for a set whose per-field maxima are known —
/// the fixed layout documented in the CSV mapping section above.
fn csv_header(
    max_additional: usize,
    max_emails: usize,
    max_phones: usize,
    max_addresses: usize,
    max_urls: usize,
    max_groups: usize,
) -> Vec<String> {
    let mut header: Vec<String> = vec![
        "Display Name".to_string(),
        "Given Name".to_string(),
        "Family Name".to_string(),
    ];
    for i in 1..=max_additional {
        header.push(format!("Additional Name {i}"));
    }
    header.push("Organization".to_string());
    header.push("Title".to_string());
    for i in 1..=max_emails {
        header.push(format!("Email {i}"));
        header.push(format!("Email {i} Type"));
    }
    for i in 1..=max_phones {
        header.push(format!("Phone {i}"));
        header.push(format!("Phone {i} Type"));
    }
    for i in 1..=max_addresses {
        header.push(format!("Address {i} Type"));
        header.push(format!("Address {i} PO Box"));
        header.push(format!("Address {i} Extended"));
        header.push(format!("Address {i} Street"));
        header.push(format!("Address {i} Locality"));
        header.push(format!("Address {i} Region"));
        header.push(format!("Address {i} Postal Code"));
        header.push(format!("Address {i} Country"));
    }
    for i in 1..=max_urls {
        header.push(format!("URL {i}"));
    }
    header.push("Birthday".to_string());
    header.push("Anniversary".to_string());
    header.push("Notes".to_string());
    for i in 1..=max_groups {
        header.push(format!("Group {i}"));
    }
    header.push("Photo Ref".to_string());
    header
}

/// One contact as a CSV row, laid out against the same maxima the
/// header was built from (missing values are empty fields).
fn csv_row(
    contact: &Contact,
    max_additional: usize,
    max_emails: usize,
    max_phones: usize,
    max_addresses: usize,
    max_urls: usize,
    max_groups: usize,
) -> Vec<String> {
    let mut row: Vec<String> = vec![
        contact.fn_name.clone(),
        contact.names.given.clone(),
        contact.names.family.clone(),
    ];
    for i in 0..max_additional {
        row.push(contact.names.additional.get(i).cloned().unwrap_or_default());
    }
    row.push(contact.org.clone().unwrap_or_default());
    row.push(contact.title.clone().unwrap_or_default());
    for i in 0..max_emails {
        match contact.emails.get(i) {
            Some(e) => {
                row.push(e.value.clone());
                row.push(e.kind.clone());
            }
            None => {
                row.push(String::new());
                row.push(String::new());
            }
        }
    }
    for i in 0..max_phones {
        match contact.phones.get(i) {
            Some(p) => {
                row.push(p.value.clone());
                row.push(p.kind.clone());
            }
            None => {
                row.push(String::new());
                row.push(String::new());
            }
        }
    }
    for i in 0..max_addresses {
        match contact.addresses.get(i) {
            Some(a) => {
                row.push(a.kind.clone());
                row.push(a.po_box.clone());
                row.push(a.extended.clone());
                row.push(a.street.clone());
                row.push(a.locality.clone());
                row.push(a.region.clone());
                row.push(a.postal_code.clone());
                row.push(a.country.clone());
            }
            None => row.extend((0..8).map(|_| String::new())),
        }
    }
    for i in 0..max_urls {
        row.push(contact.urls.get(i).cloned().unwrap_or_default());
    }
    row.push(contact.birthday.clone().unwrap_or_default());
    row.push(contact.anniversary.clone().unwrap_or_default());
    row.push(contact.notes.clone().unwrap_or_default());
    for i in 0..max_groups {
        row.push(contact.groups.get(i).cloned().unwrap_or_default());
    }
    row.push(contact.photo_ref.clone().unwrap_or_default());
    row
}

/// Serialize contacts to CSV text (see the CSV mapping section
/// above for the layout and the export-excluded fields). Rows
/// appear in the order the contacts are given; callers wanting the
/// book order use [`ContactsStore::export_book_csv`].
pub fn contacts_to_csv<'a>(contacts: impl IntoIterator<Item = &'a Contact>) -> String {
    let contacts: Vec<&Contact> = contacts.into_iter().collect();
    let max_additional =
        contacts.iter().map(|c| c.names.additional.len()).max().unwrap_or(0);
    let max_emails = contacts.iter().map(|c| c.emails.len()).max().unwrap_or(0);
    let max_phones = contacts.iter().map(|c| c.phones.len()).max().unwrap_or(0);
    let max_addresses = contacts.iter().map(|c| c.addresses.len()).max().unwrap_or(0);
    let max_urls = contacts.iter().map(|c| c.urls.len()).max().unwrap_or(0);
    let max_groups = contacts.iter().map(|c| c.groups.len()).max().unwrap_or(0);
    let mut out = String::new();
    push_csv_row(
        &mut out,
        &csv_header(max_additional, max_emails, max_phones, max_addresses, max_urls, max_groups),
    );
    for contact in contacts {
        push_csv_row(
            &mut out,
            &csv_row(
                contact,
                max_additional,
                max_emails,
                max_phones,
                max_addresses,
                max_urls,
                max_groups,
            ),
        );
    }
    out
}

/// One raw CSV record from the reader: either its fields, or the
/// reason it is malformed (an unterminated quoted field — the only
/// way this lenient reader, which otherwise follows the sheets
/// codec's conventions, fails a record).
enum CsvRecord {
    Fields(Vec<String>),
    Malformed(String),
}

/// Split CSV text into records per RFC 4180: quoted fields may
/// contain commas, doubled quotes and line breaks; records end at
/// CRLF, LF or CR outside quotes. A leading byte-order mark is
/// stripped.
fn parse_csv_records(text: &str) -> Vec<CsvRecord> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let chars: Vec<char> = text.chars().collect();
    let mut records: Vec<CsvRecord> = Vec::new();
    let mut field = String::new();
    let mut record: Vec<String> = Vec::new();
    let mut in_quotes = false;
    let mut record_started = false;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if in_quotes {
            if c == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    field.push('"');
                    i += 2;
                } else {
                    in_quotes = false;
                    i += 1;
                }
            } else {
                field.push(c);
                i += 1;
            }
        } else {
            match c {
                '"' if field.is_empty() => {
                    in_quotes = true;
                    record_started = true;
                    i += 1;
                }
                ',' => {
                    record.push(std::mem::take(&mut field));
                    record_started = true;
                    i += 1;
                }
                '\r' => {
                    if i + 1 < chars.len() && chars[i + 1] == '\n' {
                        i += 1;
                    }
                    record.push(std::mem::take(&mut field));
                    records.push(CsvRecord::Fields(std::mem::take(&mut record)));
                    record_started = false;
                    i += 1;
                }
                '\n' => {
                    record.push(std::mem::take(&mut field));
                    records.push(CsvRecord::Fields(std::mem::take(&mut record)));
                    record_started = false;
                    i += 1;
                }
                _ => {
                    field.push(c);
                    record_started = true;
                    i += 1;
                }
            }
        }
    }
    if in_quotes {
        records.push(CsvRecord::Malformed(
            "unterminated quoted field".to_string(),
        ));
    } else if record_started || !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(CsvRecord::Fields(record));
    }
    records
}

/// What one header column maps to. Indices are 0-based slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CsvColumn {
    DisplayName,
    GivenName,
    FamilyName,
    AdditionalName(usize),
    Org,
    Title,
    Email(usize),
    EmailType(usize),
    Phone(usize),
    PhoneType(usize),
    AddressType(usize),
    AddressPoBox(usize),
    AddressExtended(usize),
    AddressStreet(usize),
    AddressLocality(usize),
    AddressRegion(usize),
    AddressPostalCode(usize),
    AddressCountry(usize),
    Url(usize),
    Birthday,
    Anniversary,
    Notes,
    Group(usize),
    GroupsCombined,
    PhotoRef,
}

/// Parse `base` or `base N` (N a 1-based slot) at the START of the
/// normalized header `h`, returning the 0-based slot and the rest of
/// the string after it. Bases are tried longest first by the caller.
fn numbered_prefix<'a>(h: &'a str, base: &str) -> Option<(usize, &'a str)> {
    let rest = h.strip_prefix(base)?;
    if rest.is_empty() {
        return Some((0, rest));
    }
    let rest = rest.strip_prefix(' ')?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let n: usize = digits.parse().ok()?;
    if n == 0 {
        return None;
    }
    Some((n - 1, &rest[digits.len()..]))
}

/// Classify one header cell (see the alias table in the CSV mapping
/// section). `None` = the column maps to nothing.
fn classify_csv_header(raw: &str) -> Option<CsvColumn> {
    let h = raw.trim().to_lowercase();
    let h = h.split_whitespace().collect::<Vec<_>>().join(" ");
    // Single-valued columns and exact aliases.
    match h.as_str() {
        "display name" | "full name" | "name" | "fn" | "formatted name" => {
            return Some(CsvColumn::DisplayName)
        }
        "given name" | "first name" | "given" | "first" => return Some(CsvColumn::GivenName),
        "family name" | "last name" | "surname" | "family" | "last" => {
            return Some(CsvColumn::FamilyName)
        }
        "organization" | "organisation" | "org" | "company" => return Some(CsvColumn::Org),
        "title" | "job title" => return Some(CsvColumn::Title),
        "birthday" | "birth date" | "bday" | "date of birth" => {
            return Some(CsvColumn::Birthday)
        }
        "anniversary" | "anniversary date" => return Some(CsvColumn::Anniversary),
        "notes" | "note" => return Some(CsvColumn::Notes),
        "photo ref" | "photo" | "photo url" | "photo uri" => return Some(CsvColumn::PhotoRef),
        "middle name" | "additional name" => return Some(CsvColumn::AdditionalName(0)),
        "groups" | "categories" | "labels" | "group membership" => {
            return Some(CsvColumn::GroupsCombined)
        }
        _ => {}
    }
    // Typed-value kinds: "<family> N type" / "<family> N kind".
    for suffix in [" type", " kind"] {
        if let Some(inner) = h.strip_suffix(suffix) {
            for base in ["email address", "e-mail", "email"] {
                if let Some((slot, "")) = numbered_prefix(inner, base) {
                    return Some(CsvColumn::EmailType(slot));
                }
            }
            for base in ["phone number", "telephone", "phone"] {
                if let Some((slot, "")) = numbered_prefix(inner, base) {
                    return Some(CsvColumn::PhoneType(slot));
                }
            }
            if let Some((slot, "")) = numbered_prefix(inner, "address") {
                return Some(CsvColumn::AddressType(slot));
            }
        }
    }
    // Addresses: "address [N] [component]"; a bare address column is
    // the street component (documented in the mapping section).
    if let Some((slot, rest)) = numbered_prefix(&h, "address") {
        let component = rest.strip_prefix(' ').unwrap_or(rest);
        return Some(match component {
            "" | "street" | "street address" => CsvColumn::AddressStreet(slot),
            "po box" | "p.o. box" | "post office box" => CsvColumn::AddressPoBox(slot),
            "extended" | "extended address" => CsvColumn::AddressExtended(slot),
            "locality" | "city" => CsvColumn::AddressLocality(slot),
            "region" | "state" | "state/province" | "province" => {
                CsvColumn::AddressRegion(slot)
            }
            "postal code" | "zip" | "zip code" | "postcode" | "postal" => {
                CsvColumn::AddressPostalCode(slot)
            }
            "country" => CsvColumn::AddressCountry(slot),
            _ => return None,
        });
    }
    // Numbered value families.
    for base in ["email address", "e-mail", "email"] {
        if let Some((slot, "")) = numbered_prefix(&h, base) {
            return Some(CsvColumn::Email(slot));
        }
    }
    for base in ["phone number", "telephone", "phone"] {
        if let Some((slot, "")) = numbered_prefix(&h, base) {
            return Some(CsvColumn::Phone(slot));
        }
    }
    for base in ["web page", "website", "url"] {
        if let Some((slot, "")) = numbered_prefix(&h, base) {
            return Some(CsvColumn::Url(slot));
        }
    }
    if let Some((slot, "")) = numbered_prefix(&h, "additional name") {
        return Some(CsvColumn::AdditionalName(slot));
    }
    for base in ["group", "label"] {
        if let Some((slot, "")) = numbered_prefix(&h, base) {
            return Some(CsvColumn::Group(slot));
        }
    }
    None
}

/// Parse CSV text into contacts in `book_id`, stamped with `now`
/// (see the CSV mapping section for the header, alias, per-row and
/// unmapped-column rules). Imported contacts carry fresh ids — CSV
/// carries no identity (see export-excluded fields, above).
pub fn parse_csv(
    input: &str,
    book_id: &BookId,
    now: i64,
) -> std::result::Result<CsvImportOutcome, CsvError> {
    if input.trim().is_empty() {
        return Err(CsvError::Empty);
    }
    // Blank lines (a record of one empty field) are not data: drop
    // them before the header is even read.
    let mut records = parse_csv_records(input)
        .into_iter()
        .filter(|r| !matches!(r, CsvRecord::Fields(f) if f.len() == 1 && f[0].is_empty()));
    let header = match records.next() {
        Some(CsvRecord::Fields(fields)) => fields,
        Some(CsvRecord::Malformed(reason)) => return Err(CsvError::MalformedHeader(reason)),
        None => return Err(CsvError::Empty),
    };
    // Map the header; unknown or duplicate columns are reported
    // under their raw text, never silently dropped.
    let mut columns: Vec<Option<CsvColumn>> = Vec::with_capacity(header.len());
    let mut claimed: std::collections::HashSet<CsvColumn> = std::collections::HashSet::new();
    let mut unmapped_columns: Vec<String> = Vec::new();
    for raw in &header {
        match classify_csv_header(raw) {
            Some(col) if claimed.insert(col) => columns.push(Some(col)),
            _ => {
                columns.push(None);
                unmapped_columns.push(raw.clone());
            }
        }
    }
    let has_name_column = columns.iter().any(|c| {
        matches!(
            c,
            Some(CsvColumn::DisplayName | CsvColumn::GivenName | CsvColumn::FamilyName)
        )
    });
    if !has_name_column {
        return Err(CsvError::MissingNameColumn);
    }

    let mut contacts: Vec<Contact> = Vec::new();
    let mut imported_rows: Vec<usize> = Vec::new();
    let mut rejected: Vec<CsvRowRejection> = Vec::new();
    for (index, record) in records.enumerate() {
        let row = index + 1;
        let fields = match record {
            CsvRecord::Fields(fields) => fields,
            CsvRecord::Malformed(reason) => {
                rejected.push(CsvRowRejection {
                    row,
                    code: "malformed_row".to_string(),
                    reason,
                });
                continue;
            }
        };
        if fields.len() > header.len() {
            rejected.push(CsvRowRejection {
                row,
                code: "malformed_row".to_string(),
                reason: format!(
                    "row has {} fields but the header has {}",
                    fields.len(),
                    header.len()
                ),
            });
            continue;
        }
        let cell = |col: CsvColumn| -> Option<String> {
            columns
                .iter()
                .position(|c| *c == Some(col))
                .and_then(|i| fields.get(i))
                .cloned()
        };
        let cells = |want: &dyn Fn(CsvColumn) -> Option<usize>| -> Vec<(usize, String)> {
            let mut out: Vec<(usize, String)> = Vec::new();
            for (i, col) in columns.iter().enumerate() {
                if let Some(col) = col {
                    if let Some(slot) = want(*col) {
                        if let Some(value) = fields.get(i) {
                            out.push((slot, value.clone()));
                        }
                    }
                }
            }
            out.sort_by_key(|(slot, _)| *slot);
            out
        };
        let slot_of = |v: CsvColumn| match v {
            CsvColumn::AdditionalName(s) => Some(s),
            _ => None,
        };
        let additional: Vec<String> = cells(&slot_of)
            .into_iter()
            .map(|(_, v)| v)
            .filter(|v| !v.is_empty())
            .collect();
        let given = cell(CsvColumn::GivenName).unwrap_or_default();
        let family = cell(CsvColumn::FamilyName).unwrap_or_default();
        let display = cell(CsvColumn::DisplayName).unwrap_or_default();
        let fn_name = if !display.is_empty() {
            display
        } else {
            [given.clone(), family.clone()]
                .into_iter()
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        };
        if fn_name.is_empty() {
            rejected.push(CsvRowRejection {
                row,
                code: "missing_fn".to_string(),
                reason: "row has no display name and no given/family name to derive one"
                    .to_string(),
            });
            continue;
        }
        // The core's own draft validation — the same checks
        // `ContactsStore::create_contact` runs (name, then birthday,
        // then anniversary).
        if let Err(e) = validate_name(&fn_name) {
            rejected.push(CsvRowRejection {
                row,
                code: "invalid_name".to_string(),
                reason: e.to_string(),
            });
            continue;
        }
        let birthday = cell(CsvColumn::Birthday).filter(|v| !v.is_empty());
        if let Some(bday) = &birthday {
            if !valid_birthday(bday) {
                rejected.push(CsvRowRejection {
                    row,
                    code: "invalid_birthday".to_string(),
                    reason: ContactsError::InvalidBirthday.to_string(),
                });
                continue;
            }
        }
        let anniversary = cell(CsvColumn::Anniversary).filter(|v| !v.is_empty());
        if let Some(anniv) = &anniversary {
            if !valid_anniversary(anniv) {
                rejected.push(CsvRowRejection {
                    row,
                    code: "invalid_anniversary".to_string(),
                    reason: ContactsError::InvalidAnniversary.to_string(),
                });
                continue;
            }
        }
        let typed_values = |value_col: &dyn Fn(CsvColumn) -> Option<usize>,
                            kind_col: &dyn Fn(CsvColumn) -> Option<usize>|
         -> Vec<TypedValue> {
            let values: std::collections::BTreeMap<usize, String> =
                cells(value_col).into_iter().collect();
            let kinds: std::collections::BTreeMap<usize, String> =
                cells(kind_col).into_iter().collect();
            values
                .into_iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(slot, value)| TypedValue {
                    kind: kinds.get(&slot).cloned().unwrap_or_default().to_lowercase(),
                    value,
                })
                .collect()
        };
        let emails = typed_values(
            &|c| match c {
                CsvColumn::Email(s) => Some(s),
                _ => None,
            },
            &|c| match c {
                CsvColumn::EmailType(s) => Some(s),
                _ => None,
            },
        );
        let phones = typed_values(
            &|c| match c {
                CsvColumn::Phone(s) => Some(s),
                _ => None,
            },
            &|c| match c {
                CsvColumn::PhoneType(s) => Some(s),
                _ => None,
            },
        );
        // Addresses: one slot per index that any address column
        // touches; a slot whose kind and components are all empty
        // contributes nothing.
        let mut address_slots: std::collections::BTreeMap<usize, StructuredAddress> =
            std::collections::BTreeMap::new();
        for (i, col) in columns.iter().enumerate() {
            let Some(col) = col else { continue };
            let Some(value) = fields.get(i) else { continue };
            let slot = match col {
                CsvColumn::AddressType(s)
                | CsvColumn::AddressPoBox(s)
                | CsvColumn::AddressExtended(s)
                | CsvColumn::AddressStreet(s)
                | CsvColumn::AddressLocality(s)
                | CsvColumn::AddressRegion(s)
                | CsvColumn::AddressPostalCode(s)
                | CsvColumn::AddressCountry(s) => *s,
                _ => continue,
            };
            let addr = address_slots.entry(slot).or_insert_with(|| StructuredAddress {
                kind: String::new(),
                po_box: String::new(),
                extended: String::new(),
                street: String::new(),
                locality: String::new(),
                region: String::new(),
                postal_code: String::new(),
                country: String::new(),
            });
            match col {
                CsvColumn::AddressType(_) => addr.kind = value.to_lowercase(),
                CsvColumn::AddressPoBox(_) => addr.po_box = value.clone(),
                CsvColumn::AddressExtended(_) => addr.extended = value.clone(),
                CsvColumn::AddressStreet(_) => addr.street = value.clone(),
                CsvColumn::AddressLocality(_) => addr.locality = value.clone(),
                CsvColumn::AddressRegion(_) => addr.region = value.clone(),
                CsvColumn::AddressPostalCode(_) => addr.postal_code = value.clone(),
                CsvColumn::AddressCountry(_) => addr.country = value.clone(),
                _ => unreachable!(),
            }
        }
        let addresses: Vec<StructuredAddress> = address_slots
            .into_values()
            .filter(|a| {
                !(a.kind.is_empty()
                    && a.po_box.is_empty()
                    && a.extended.is_empty()
                    && a.street.is_empty()
                    && a.locality.is_empty()
                    && a.region.is_empty()
                    && a.postal_code.is_empty()
                    && a.country.is_empty())
            })
            .collect();
        let urls: Vec<String> = cells(&|c| match c {
            CsvColumn::Url(s) => Some(s),
            _ => None,
        })
        .into_iter()
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
        .collect();
        let mut groups: Vec<String> = cells(&|c| match c {
            CsvColumn::Group(s) => Some(s),
            _ => None,
        })
        .into_iter()
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
        .collect();
        if let Some(combined) = cell(CsvColumn::GroupsCombined) {
            for part in combined.split(';') {
                let part = part.trim().to_string();
                if !part.is_empty() && !groups.contains(&part) {
                    groups.push(part);
                }
            }
        }
        // De-duplicate numbered groups too (the vCard rule).
        let mut deduped: Vec<String> = Vec::new();
        for g in groups {
            if !deduped.contains(&g) {
                deduped.push(g);
            }
        }
        contacts.push(Contact {
            id: ContactId::fresh(),
            book_id: book_id.clone(),
            fn_name,
            names: ContactName { given, family, additional },
            org: cell(CsvColumn::Org).filter(|v| !v.is_empty()),
            title: cell(CsvColumn::Title).filter(|v| !v.is_empty()),
            emails,
            phones,
            addresses,
            urls,
            birthday,
            anniversary,
            notes: cell(CsvColumn::Notes).filter(|v| !v.is_empty()),
            groups: deduped,
            photo_ref: cell(CsvColumn::PhotoRef).filter(|v| !v.is_empty()),
            created_at: now,
            updated_at: now,
        });
        imported_rows.push(row);
    }
    let report = CsvImportReport {
        imported: contacts.len(),
        imported_rows,
        rejected,
        unmapped_columns,
    };
    Ok(CsvImportOutcome { contacts, report })
}

// ---------------------------------------------------------------------------
// ETag — stable hash of the canonical vCard serialization (K-1)
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The resource ETag of a contact: the quoted hex SHA-256 of its
/// canonical vCard serialization. The vCard carries no timestamps, so
/// the ETag tracks CONTENT: identical content hashes identically, and
/// any field edit — name, an email, a group — changes it.
pub fn contact_etag(contact: &Contact) -> String {
    format!("\"{}\"", sha256_hex(contact_to_vcard(contact).as_bytes()))
}

// ---------------------------------------------------------------------------
// Sharing ACL (K-1) — the calendar-core pattern, flat (no inheritance:
// books are flat collections, there is no tree to inherit through)
// ---------------------------------------------------------------------------

/// Access role on an address book. Declaration order is the privilege
/// order: `Viewer < Editor < Owner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BookRole {
    Viewer,
    Editor,
    Owner,
}

/// One access-control grant: `principal` holds `role` on a book.
/// Only Viewer/Editor grants are ever stored; Owner is implicit in
/// `AddressBook::owner` and is never a grant row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookAclEntry {
    pub book: BookId,
    pub principal: UserId,
    pub role: BookRole,
}

// ---------------------------------------------------------------------------
// Duplicate detection (K-4) — report-only, never an auto-merge
// ---------------------------------------------------------------------------

/// Which normalized key a duplicate group shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateKind {
    Email,
    Phone,
}

/// One duplicate group: two or more contacts in a book that share the
/// same normalized `key`. A pair sharing both an email and a phone
/// appears in two groups (one per kind) — the report is per key, and
/// merging is a human decision this core never makes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub kind: DuplicateKind,
    /// The normalized email or phone the group shares.
    pub key: String,
    /// The contacts sharing it, in the book's deterministic order
    /// (fn_name, then id).
    pub contact_ids: Vec<ContactId>,
}

/// Normalize an email for duplicate detection and search keys: trim
/// surrounding whitespace and lowercase the whole address (the
/// pragmatic rule every contact manager uses; strictly, only the
/// domain is case-insensitive, but local-part case variance is a
/// duplicate signal, not a distinction, at this scale).
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Normalize a phone number for duplicate detection: keep ASCII
/// digits only (dropping `+`, spaces, dashes, parentheses), then drop
/// a leading `1` on an 11-digit result (the US country code, so
/// `+1 (407) 555-0100`, `1-407-555-0100` and `(407) 555-0100` all
/// normalize alike). Results shorter than 7 digits are not phone
/// numbers for grouping purposes — callers ignore them rather than
/// group unrelated short strings (extensions, fragments).
pub fn normalize_phone(phone: &str) -> String {
    let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 11 && digits.starts_with('1') {
        digits[1..].to_string()
    } else {
        digits
    }
}

// ---------------------------------------------------------------------------
// Contact merge (K-4) — explicit only; detection above never merges
//
// Field rules (the table [`merge_contact_records`] implements):
//
//   Multi-valued fields — UNION, target's values first, then the
//   source's novel values in source order (deterministic):
//     emails             dedupe by `normalize_email` (the model's
//                        duplicate-detection convention: the whole
//                        address, case-insensitive, kind ignored —
//                        a source email that differs only in case or
//                        TYPE kind from a target email is a duplicate)
//     phones             dedupe by `normalize_phone` (digits only,
//                        US country-code-insensitive — the model's
//                        duplicate-detection convention)
//     addresses          dedupe by exact `StructuredAddress` equality
//                        (the model has no address normalization)
//     urls               dedupe by exact string equality
//     names.additional   dedupe by exact string equality
//     groups             dedupe by exact string equality (the vCard /
//                        CSV parsers' CATEGORIES de-duplication rule)
//   Single-valued fields — the TARGET's value wins when non-empty;
//   when the target's is empty (`None` or an empty string) and the
//   source's is not, the source's fills it: `fn_name`,
//   `names.given`, `names.family`, `org`, `title`, `birthday`,
//   `anniversary`, `photo_ref`. `notes` follows the same rule EXCEPT that when both
//   sides hold different non-empty notes, the two are CONCATENATED
//   (target first) with the separator `"\n\n---\n\n"` rather than
//   discarding either — notes are free text both sides may hold.
//   Identity: the merged contact keeps the target's id, book and
//   `created_at`; `updated_at` is the caller's `now`.
// ---------------------------------------------------------------------------

/// What a merge did, per field — nothing about the operation is
/// silent. `*_added` counts are the number of SOURCE values that
/// were novel (survived de-duplication) per multi-valued field;
/// `fields_filled` names each single-valued field the source filled
/// because the target's was empty, in field order; `notes_combined`
/// is true when both sides' different non-empty notes were
/// concatenated (in which case `notes` is not in `fields_filled`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReport {
    pub source_id: ContactId,
    pub target_id: ContactId,
    pub book_id: BookId,
    pub emails_added: usize,
    pub phones_added: usize,
    pub addresses_added: usize,
    pub urls_added: usize,
    pub additional_names_added: usize,
    pub groups_added: usize,
    pub fields_filled: Vec<String>,
    pub notes_combined: bool,
}

fn non_empty(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|s| !s.is_empty())
}

/// Pick a single-valued `Option<String>` field under the merge rule
/// (target wins when non-empty; source fills an empty target),
/// recording a fill in `filled` under `name`.
fn pick_single(
    target: &Option<String>,
    source: &Option<String>,
    name: &str,
    filled: &mut Vec<String>,
) -> Option<String> {
    if let Some(v) = non_empty(target) {
        return Some(v.to_string());
    }
    if let Some(v) = non_empty(source) {
        filled.push(name.to_string());
        return Some(v.to_string());
    }
    target.clone()
}

/// The same rule for a plain `String` field (name parts, `fn_name`).
fn pick_single_str(
    target: &str,
    source: &str,
    name: &str,
    filled: &mut Vec<String>,
) -> String {
    if !target.is_empty() {
        return target.to_string();
    }
    if !source.is_empty() {
        filled.push(name.to_string());
        return source.to_string();
    }
    target.to_string()
}

/// Union two value lists under a de-duplication key: the target's
/// values first (in order), then the source's values whose key is
/// not already present (in source order).
fn union_by<T: Clone, K: PartialEq>(
    target: &[T],
    source: &[T],
    key: impl Fn(&T) -> K,
) -> Vec<T> {
    let mut out: Vec<T> = target.to_vec();
    let mut seen: Vec<K> = target.iter().map(&key).collect();
    for value in source {
        let k = key(value);
        if !seen.contains(&k) {
            seen.push(k);
            out.push(value.clone());
        }
    }
    out
}

/// Merge `source` into `target` as pure records (see the field-rule
/// table above), stamping `updated_at` with `now`. This is the one
/// implementation of the merge semantics: [`ContactsStore::merge_contacts`]
/// delegates to it, and the contacts service — which persists the
/// core's record types rather than a core store — calls it directly
/// on its stored records, so no parallel merge logic exists.
///
/// Errors: [`ContactsError::SelfMerge`] when both records are the
/// same contact, [`ContactsError::CrossBookMerge`] when they live in
/// different books, and the core's own validation errors
/// ([`ContactsError::InvalidName`] / [`ContactsError::InvalidBirthday`]
/// / [`ContactsError::InvalidAnniversary`], checked with the same
/// `validate_name` / `valid_birthday` / `valid_anniversary` functions
/// the create path uses) when the merged result would not validate.
pub fn merge_contact_records(
    source: &Contact,
    target: &Contact,
    now: i64,
) -> Result<(Contact, MergeReport)> {
    if source.id == target.id {
        return Err(ContactsError::SelfMerge);
    }
    if source.book_id != target.book_id {
        return Err(ContactsError::CrossBookMerge);
    }
    let mut fields_filled: Vec<String> = Vec::new();
    let fn_name = pick_single_str(&target.fn_name, &source.fn_name, "fn_name", &mut fields_filled);
    let given = pick_single_str(
        &target.names.given,
        &source.names.given,
        "names.given",
        &mut fields_filled,
    );
    let family = pick_single_str(
        &target.names.family,
        &source.names.family,
        "names.family",
        &mut fields_filled,
    );
    let additional = union_by(&target.names.additional, &source.names.additional, |v| {
        v.clone()
    });
    let org = pick_single(&target.org, &source.org, "org", &mut fields_filled);
    let title = pick_single(&target.title, &source.title, "title", &mut fields_filled);
    let birthday = pick_single(
        &target.birthday,
        &source.birthday,
        "birthday",
        &mut fields_filled,
    );
    let anniversary = pick_single(
        &target.anniversary,
        &source.anniversary,
        "anniversary",
        &mut fields_filled,
    );
    let photo_ref = pick_single(
        &target.photo_ref,
        &source.photo_ref,
        "photo_ref",
        &mut fields_filled,
    );
    // Notes: both non-empty and different concatenates (target
    // first, separator "\n\n---\n\n"); otherwise the single rule.
    let (notes, notes_combined) = match (non_empty(&target.notes), non_empty(&source.notes)) {
        (Some(t), Some(s)) if t != s => (Some(format!("{t}\n\n---\n\n{s}")), true),
        _ => (
            pick_single(&target.notes, &source.notes, "notes", &mut fields_filled),
            false,
        ),
    };
    let emails = union_by(&target.emails, &source.emails, |v| {
        let key = normalize_email(&v.value);
        if key.is_empty() { v.value.clone() } else { key }
    });
    let phones = union_by(&target.phones, &source.phones, |v| {
        let key = normalize_phone(&v.value);
        if key.is_empty() { v.value.clone() } else { key }
    });
    let addresses = union_by(&target.addresses, &source.addresses, |v| v.clone());
    let urls = union_by(&target.urls, &source.urls, |v| v.clone());
    let groups = union_by(&target.groups, &source.groups, |v| v.clone());

    let report = MergeReport {
        source_id: source.id.clone(),
        target_id: target.id.clone(),
        book_id: target.book_id.clone(),
        emails_added: emails.len() - target.emails.len(),
        phones_added: phones.len() - target.phones.len(),
        addresses_added: addresses.len() - target.addresses.len(),
        urls_added: urls.len() - target.urls.len(),
        additional_names_added: additional.len() - target.names.additional.len(),
        groups_added: groups.len() - target.groups.len(),
        fields_filled,
        notes_combined,
    };
    let merged = Contact {
        id: target.id.clone(),
        book_id: target.book_id.clone(),
        fn_name,
        names: ContactName { given, family, additional },
        org,
        title,
        emails,
        phones,
        addresses,
        urls,
        birthday,
        anniversary,
        notes,
        groups,
        photo_ref,
        created_at: target.created_at,
        updated_at: now,
    };
    // The core's own validation — the exact checks the create path
    // runs (`validate_name` / `valid_birthday` / `valid_anniversary`);
    // no parallel rules.
    validate_name(&merged.fn_name)?;
    if let Some(bday) = &merged.birthday {
        if !valid_birthday(bday) {
            return Err(ContactsError::InvalidBirthday);
        }
    }
    if let Some(anniv) = &merged.anniversary {
        if !valid_anniversary(anniv) {
            return Err(ContactsError::InvalidAnniversary);
        }
    }
    Ok((merged, report))
}

// ---------------------------------------------------------------------------
// CardDAV-shaped change log + sync tokens (K-1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    BookCreated,
    BookUpdated,
    BookDeleted,
    ContactCreated,
    ContactUpdated,
    ContactDeleted,
}

/// One entry of the change log. Entries are never removed — a deleted
/// contact survives here as a tombstone (`ContactDeleted`) so a
/// sync-collection report can tell the client to drop the resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEntry {
    /// Monotonically increasing sequence number; also the sync token
    /// space (`changes_since(token)` returns entries with seq > token).
    pub seq: u64,
    pub book_id: BookId,
    /// The contact resource touched, for contact changes.
    pub contact_id: Option<ContactId>,
    pub kind: ChangeKind,
    /// The resource's ETag AFTER the change (create/update); for a
    /// deletion, the ETag it had just before deletion.
    pub etag: Option<String>,
    /// Caller-supplied time of the change.
    pub at: i64,
}

/// The answer to a sync-collection-style query: every change to the
/// collection since the caller's token, plus the token to present
/// next time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChanges {
    pub changes: Vec<ChangeEntry>,
    pub new_token: u64,
}

/// An address book as a CardDAV collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavCollection {
    pub href: String,
    pub display_name: String,
    /// The collection's current sync token.
    pub sync_token: u64,
}

/// A contact as a CardDAV resource inside its book's collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavResource {
    pub href: String,
    pub contact_id: ContactId,
    pub etag: String,
}

// ---------------------------------------------------------------------------
// The Contacts store
// ---------------------------------------------------------------------------

/// The in-memory Contacts model: every address book, contact, ACL
/// grant and change-log entry it manages, with all invariants
/// enforced at this API boundary. No storage engine and no network
/// live here — a service persists this model and a DAV server wraps
/// it.
#[derive(Debug, Default)]
pub struct ContactsStore {
    books: HashMap<BookId, AddressBook>,
    contacts: HashMap<ContactId, Contact>,
    acl: Vec<BookAclEntry>,
    change_log: Vec<ChangeEntry>,
    seq: u64,
}

impl ContactsStore {
    pub fn new() -> ContactsStore {
        ContactsStore::default()
    }

    fn log(
        &mut self,
        book_id: &BookId,
        contact_id: Option<ContactId>,
        kind: ChangeKind,
        etag: Option<String>,
        now: i64,
    ) {
        self.seq += 1;
        self.change_log.push(ChangeEntry {
            seq: self.seq,
            book_id: book_id.clone(),
            contact_id,
            kind,
            etag,
            at: now,
        });
    }

    /// The current sync token: the sequence number of the most recent
    /// change (0 before any change).
    pub fn current_sync_token(&self) -> u64 {
        self.seq
    }

    // -- address books -----------------------------------------------------

    pub fn create_book(&mut self, owner: &str, name: &str, now: i64) -> Result<BookId> {
        validate_name(name)?;
        let id = BookId::fresh();
        self.books.insert(
            id.clone(),
            AddressBook {
                id: id.clone(),
                owner: owner.to_string(),
                name: name.to_string(),
            },
        );
        self.log(&id, None, ChangeKind::BookCreated, None, now);
        Ok(id)
    }

    pub fn get_book(&self, id: &BookId) -> Option<&AddressBook> {
        self.books.get(id)
    }

    pub fn books_of(&self, owner: &str) -> Vec<&AddressBook> {
        let mut out: Vec<&AddressBook> =
            self.books.values().filter(|b| b.owner == owner).collect();
        out.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.id.0.cmp(&b.id.0))
        });
        out
    }

    /// Rename an address book. Owner only.
    pub fn update_book(
        &mut self,
        actor: &str,
        id: &BookId,
        name: &str,
        now: i64,
    ) -> Result<()> {
        validate_name(name)?;
        if self.effective_role(actor, id) != Some(BookRole::Owner) {
            return Err(ContactsError::PermissionDenied);
        }
        let book = self.books.get_mut(id).ok_or(ContactsError::BookNotFound)?;
        book.name = name.to_string();
        self.log(id, None, ChangeKind::BookUpdated, None, now);
        Ok(())
    }

    /// Delete an address book, its contacts and its ACL grants. Owner
    /// only. The change log keeps tombstones for every removed
    /// resource, so `changes_since` still answers for the deleted
    /// collection.
    pub fn delete_book(&mut self, actor: &str, id: &BookId, now: i64) -> Result<()> {
        if !self.books.contains_key(id) {
            return Err(ContactsError::BookNotFound);
        }
        if self.effective_role(actor, id) != Some(BookRole::Owner) {
            return Err(ContactsError::PermissionDenied);
        }
        let contact_ids: Vec<ContactId> = self
            .contacts
            .values()
            .filter(|c| &c.book_id == id)
            .map(|c| c.id.clone())
            .collect();
        for cid in &contact_ids {
            let etag = self.contacts.get(cid).map(contact_etag);
            self.contacts.remove(cid);
            self.log(id, Some(cid.clone()), ChangeKind::ContactDeleted, etag, now);
        }
        self.acl.retain(|e| &e.book != id);
        self.books.remove(id);
        self.log(id, None, ChangeKind::BookDeleted, None, now);
        Ok(())
    }

    // -- contacts ------------------------------------------------------------

    fn validate_draft(&self, draft: &ContactDraft) -> Result<()> {
        if !self.books.contains_key(&draft.book_id) {
            return Err(ContactsError::BookNotFound);
        }
        validate_name(&draft.fn_name)?;
        if let Some(bday) = &draft.birthday {
            if !valid_birthday(bday) {
                return Err(ContactsError::InvalidBirthday);
            }
        }
        if let Some(anniv) = &draft.anniversary {
            if !valid_anniversary(anniv) {
                return Err(ContactsError::InvalidAnniversary);
            }
        }
        Ok(())
    }

    /// Create a contact from a draft; stamps created/updated with
    /// `now` and logs a `ContactCreated` change. Returns the new
    /// contact id.
    pub fn create_contact(&mut self, draft: ContactDraft, now: i64) -> Result<ContactId> {
        self.validate_draft(&draft)?;
        let id = ContactId::fresh();
        let contact = Contact {
            id: id.clone(),
            book_id: draft.book_id.clone(),
            fn_name: draft.fn_name,
            names: draft.names,
            org: draft.org,
            title: draft.title,
            emails: draft.emails,
            phones: draft.phones,
            addresses: draft.addresses,
            urls: draft.urls,
            birthday: draft.birthday,
            anniversary: draft.anniversary,
            notes: draft.notes,
            groups: draft.groups,
            photo_ref: draft.photo_ref,
            created_at: now,
            updated_at: now,
        };
        let etag = contact_etag(&contact);
        let book = contact.book_id.clone();
        self.contacts.insert(id.clone(), contact);
        self.log(&book, Some(id.clone()), ChangeKind::ContactCreated, Some(etag), now);
        Ok(id)
    }

    pub fn get_contact(&self, id: &ContactId) -> Option<&Contact> {
        self.contacts.get(id)
    }

    /// All contacts of a book, in the deterministic order used across
    /// the core: fn_name (case-insensitive), then id.
    pub fn contacts_in_book(&self, book_id: &BookId) -> Vec<&Contact> {
        let mut out: Vec<&Contact> =
            self.contacts.values().filter(|c| &c.book_id == book_id).collect();
        out.sort_by(|a, b| {
            a.fn_name
                .to_lowercase()
                .cmp(&b.fn_name.to_lowercase())
                .then_with(|| a.id.0.cmp(&b.id.0))
        });
        out
    }

    /// The current ETag of a contact resource, if it exists.
    pub fn etag(&self, id: &ContactId) -> Option<String> {
        self.contacts.get(id).map(contact_etag)
    }

    fn check_if_match(&self, id: &ContactId, if_match: Option<&str>) -> Result<()> {
        if let Some(expected) = if_match {
            let current = self.etag(id).ok_or(ContactsError::ContactNotFound)?;
            if current != expected {
                return Err(ContactsError::PreconditionFailed);
            }
        }
        Ok(())
    }

    /// Replace a contact's fields with a draft (a CardDAV PUT). The
    /// id and `created_at` are preserved; `updated_at` becomes `now`.
    /// When `if_match` is given it must equal the resource's current
    /// ETag — a stale writer fails with
    /// [`ContactsError::PreconditionFailed`] and nothing changes.
    /// Returns the NEW ETag.
    pub fn replace_contact(
        &mut self,
        id: &ContactId,
        if_match: Option<&str>,
        draft: ContactDraft,
        now: i64,
    ) -> Result<String> {
        let existing = self.contacts.get(id).ok_or(ContactsError::ContactNotFound)?;
        if draft.book_id != existing.book_id {
            return Err(ContactsError::BookMismatch);
        }
        let created_at = existing.created_at;
        self.check_if_match(id, if_match)?;
        self.validate_draft(&draft)?;
        let contact = Contact {
            id: id.clone(),
            book_id: draft.book_id.clone(),
            fn_name: draft.fn_name,
            names: draft.names,
            org: draft.org,
            title: draft.title,
            emails: draft.emails,
            phones: draft.phones,
            addresses: draft.addresses,
            urls: draft.urls,
            birthday: draft.birthday,
            anniversary: draft.anniversary,
            notes: draft.notes,
            groups: draft.groups,
            photo_ref: draft.photo_ref,
            created_at,
            updated_at: now,
        };
        let etag = contact_etag(&contact);
        let book = contact.book_id.clone();
        self.contacts.insert(id.clone(), contact);
        self.log(&book, Some(id.clone()), ChangeKind::ContactUpdated, Some(etag.clone()), now);
        Ok(etag)
    }

    /// Delete a contact (a CardDAV DELETE), honoring the same
    /// If-Match rule as [`ContactsStore::replace_contact`]. The change
    /// log keeps a `ContactDeleted` tombstone.
    pub fn delete_contact(
        &mut self,
        id: &ContactId,
        if_match: Option<&str>,
        now: i64,
    ) -> Result<()> {
        let existing = self.contacts.get(id).ok_or(ContactsError::ContactNotFound)?;
        let book = existing.book_id.clone();
        let last_etag = contact_etag(existing);
        self.check_if_match(id, if_match)?;
        self.contacts.remove(id);
        self.log(&book, Some(id.clone()), ChangeKind::ContactDeleted, Some(last_etag), now);
        Ok(())
    }

    /// Merge `source_id` into `target_id` (K-4; see
    /// [`merge_contact_records`] for the exact field rules) and
    /// return the merged contact plus its [`MergeReport`]. The
    /// merged contact keeps the target's id, book and `created_at`;
    /// its `updated_at` becomes `now`. The result is validated
    /// through [`ContactsStore::validate_draft`] — the create path's
    /// own validation — before anything changes.
    ///
    /// The source is removed exactly as [`ContactsStore::delete_contact`]
    /// removes it: the record leaves the live model and the change
    /// log gains a `ContactDeleted` tombstone carrying the ETag the
    /// source had just before the merge, preceded by a
    /// `ContactUpdated` entry for the target carrying its new ETag —
    /// the two entries a separate replace + delete would produce.
    /// The change log has no field in which to record that the
    /// removal was a merge, so merge discoverability at core level
    /// is the returned [`MergeReport`]; a service that needs a
    /// durable merge record persists that report (the contacts
    /// service does — see its merge handler).
    ///
    /// Errors change nothing: a missing source or target is
    /// [`ContactsError::ContactNotFound`], merging a contact into
    /// itself is [`ContactsError::SelfMerge`], and contacts in
    /// different books are [`ContactsError::CrossBookMerge`].
    pub fn merge_contacts(
        &mut self,
        source_id: &ContactId,
        target_id: &ContactId,
        now: i64,
    ) -> Result<(Contact, MergeReport)> {
        if source_id == target_id {
            return Err(ContactsError::SelfMerge);
        }
        let source = self
            .contacts
            .get(source_id)
            .cloned()
            .ok_or(ContactsError::ContactNotFound)?;
        let target = self
            .contacts
            .get(target_id)
            .cloned()
            .ok_or(ContactsError::ContactNotFound)?;
        let (merged, report) = merge_contact_records(&source, &target, now)?;
        // Reuse the create/replace validation over the merged draft.
        self.validate_draft(&ContactDraft {
            book_id: merged.book_id.clone(),
            fn_name: merged.fn_name.clone(),
            names: merged.names.clone(),
            org: merged.org.clone(),
            title: merged.title.clone(),
            emails: merged.emails.clone(),
            phones: merged.phones.clone(),
            addresses: merged.addresses.clone(),
            urls: merged.urls.clone(),
            birthday: merged.birthday.clone(),
            anniversary: merged.anniversary.clone(),
            notes: merged.notes.clone(),
            groups: merged.groups.clone(),
            photo_ref: merged.photo_ref.clone(),
        })?;
        let book = target.book_id.clone();
        let source_etag = contact_etag(&source);
        let merged_etag = contact_etag(&merged);
        self.contacts.insert(target_id.clone(), merged.clone());
        self.log(
            &book,
            Some(target_id.clone()),
            ChangeKind::ContactUpdated,
            Some(merged_etag),
            now,
        );
        self.contacts.remove(source_id);
        self.log(
            &book,
            Some(source_id.clone()),
            ChangeKind::ContactDeleted,
            Some(source_etag),
            now,
        );
        Ok((merged, report))
    }

    // -- search + duplicates (K-4) -------------------------------------------

    /// Search one book: a case-insensitive substring match of `query`
    /// over each contact's formatted name, structured name parts, org,
    /// email values and phone values. When `group` is given, only
    /// contacts carrying that group (exact name, case-insensitive)
    /// match. An empty query matches every contact in the book (the
    /// group filter still applies). Results are in the book's
    /// deterministic order: fn_name (case-insensitive), then id.
    pub fn search(
        &self,
        book_id: &BookId,
        query: &str,
        group: Option<&str>,
    ) -> Vec<&Contact> {
        let needle = query.to_lowercase();
        let group = group.map(|g| g.to_lowercase());
        self.contacts_in_book(book_id)
            .into_iter()
            .filter(|c| {
                if let Some(g) = &group {
                    if !c.groups.iter().any(|cg| &cg.to_lowercase() == g) {
                        return false;
                    }
                }
                if needle.is_empty() {
                    return true;
                }
                let mut fields: Vec<&str> = vec![
                    c.fn_name.as_str(),
                    c.names.given.as_str(),
                    c.names.family.as_str(),
                ];
                for add in &c.names.additional {
                    fields.push(add.as_str());
                }
                if let Some(org) = &c.org {
                    fields.push(org.as_str());
                }
                for e in &c.emails {
                    fields.push(e.value.as_str());
                }
                for p in &c.phones {
                    fields.push(p.value.as_str());
                }
                fields.iter().any(|f| f.to_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Find duplicate groups in a book: sets of 2+ contacts sharing a
    /// normalized email or a normalized phone (see [`normalize_email`]
    /// / [`normalize_phone`] for the exact rules). REPORT-ONLY: this
    /// never merges, edits or deletes anything. Groups are ordered by
    /// kind (Email before Phone), then key; members are in the book's
    /// deterministic order.
    pub fn find_duplicates(&self, book_id: &BookId) -> Vec<DuplicateGroup> {
        let mut by_email: HashMap<String, Vec<ContactId>> = HashMap::new();
        let mut by_phone: HashMap<String, Vec<ContactId>> = HashMap::new();
        for contact in self.contacts_in_book(book_id) {
            for email in &contact.emails {
                let key = normalize_email(&email.value);
                if !key.is_empty() {
                    let ids = by_email.entry(key).or_default();
                    if !ids.contains(&contact.id) {
                        ids.push(contact.id.clone());
                    }
                }
            }
            for phone in &contact.phones {
                let key = normalize_phone(&phone.value);
                if key.len() >= 7 {
                    let ids = by_phone.entry(key).or_default();
                    if !ids.contains(&contact.id) {
                        ids.push(contact.id.clone());
                    }
                }
            }
        }
        let mut groups: Vec<DuplicateGroup> = Vec::new();
        for (key, ids) in by_email {
            if ids.len() >= 2 {
                groups.push(DuplicateGroup { kind: DuplicateKind::Email, key, contact_ids: ids });
            }
        }
        for (key, ids) in by_phone {
            if ids.len() >= 2 {
                groups.push(DuplicateGroup { kind: DuplicateKind::Phone, key, contact_ids: ids });
            }
        }
        groups.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.key.cmp(&b.key)));
        groups
    }

    // -- ACL (K-1) -------------------------------------------------------------

    /// The role `user` effectively holds on a book: the owner is
    /// implicitly Owner; otherwise their stored grant, if any. No
    /// inheritance — books have no ancestors.
    pub fn effective_role(&self, user: &str, book_id: &BookId) -> Option<BookRole> {
        let book = self.books.get(book_id)?;
        if book.owner == user {
            return Some(BookRole::Owner);
        }
        self.acl
            .iter()
            .find(|e| &e.book == book_id && e.principal == user)
            .map(|e| e.role)
    }

    /// Grant Viewer or Editor on a book to `principal`. The actor
    /// needs an effective Editor role or better; granting Owner is
    /// rejected outright — ownership is not transferable by grant.
    pub fn grant(
        &mut self,
        actor: &str,
        book_id: &BookId,
        principal: &str,
        role: BookRole,
    ) -> Result<()> {
        if role == BookRole::Owner {
            return Err(ContactsError::InvalidGrantRole);
        }
        if !self.books.contains_key(book_id) {
            return Err(ContactsError::BookNotFound);
        }
        match self.effective_role(actor, book_id) {
            Some(BookRole::Owner) | Some(BookRole::Editor) => {}
            _ => return Err(ContactsError::PermissionDenied),
        }
        self.acl.retain(|e| !(&e.book == book_id && e.principal == principal));
        self.acl.push(BookAclEntry {
            book: book_id.clone(),
            principal: principal.to_string(),
            role,
        });
        Ok(())
    }

    /// Revoke any grant of `principal` on a book. Same actor rules as
    /// [`ContactsStore::grant`]; implicit ownership is not a grant and
    /// cannot be revoked.
    pub fn revoke(&mut self, actor: &str, book_id: &BookId, principal: &str) -> Result<()> {
        if !self.books.contains_key(book_id) {
            return Err(ContactsError::BookNotFound);
        }
        match self.effective_role(actor, book_id) {
            Some(BookRole::Owner) | Some(BookRole::Editor) => {}
            _ => return Err(ContactsError::PermissionDenied),
        }
        self.acl.retain(|e| !(&e.book == book_id && e.principal == principal));
        Ok(())
    }

    pub fn acl_entries(&self, book_id: &BookId) -> Vec<&BookAclEntry> {
        self.acl.iter().filter(|e| &e.book == book_id).collect()
    }

    // -- CardDAV shape: collections, resources, sync (K-1) ---------------------

    /// The book as a CardDAV collection (href + current sync token).
    pub fn dav_collection(&self, book_id: &BookId) -> Option<DavCollection> {
        let book = self.books.get(book_id)?;
        Some(DavCollection {
            href: format!("/carddav/{}/", book.id.0),
            display_name: book.name.clone(),
            sync_token: self.seq,
        })
    }

    /// Every contact of the book as a CardDAV resource with its ETag,
    /// sorted by href for determinism.
    pub fn dav_resources(&self, book_id: &BookId) -> Vec<DavResource> {
        let mut out: Vec<DavResource> = self
            .contacts
            .values()
            .filter(|c| &c.book_id == book_id)
            .map(|c| DavResource {
                href: format!("/carddav/{}/{}.vcf", book_id.0, c.id.0),
                contact_id: c.id.clone(),
                etag: contact_etag(c),
            })
            .collect();
        out.sort_by(|a, b| a.href.cmp(&b.href));
        out
    }

    /// Export a whole book as CSV text: every contact as one row,
    /// in the book's deterministic order (K-6; see [`contacts_to_csv`]
    /// for the layout and the export-excluded fields).
    pub fn export_book_csv(&self, book_id: &BookId) -> String {
        contacts_to_csv(self.contacts_in_book(book_id))
    }

    /// Export a whole book as one .vcf stream: the canonical vCard of
    /// every contact, in the book's deterministic order (K-6).
    pub fn export_book_vcf(&self, book_id: &BookId) -> String {
        let mut out = String::new();
        for contact in self.contacts_in_book(book_id) {
            out.push_str(&contact_to_vcard(contact));
        }
        out
    }

    /// Answer a sync-collection-style report for one book: every
    /// change with `seq > token`, in sequence order, plus the token
    /// to present next time. Token 0 is a full sync (the whole
    /// retained log for this book). A token ahead of the log is
    /// rejected — the client must resync from 0 rather than silently
    /// miss tombstones. Works for deleted books too: their tombstones
    /// are still in the log.
    pub fn changes_since(&self, book_id: &BookId, token: u64) -> Result<SyncChanges> {
        if token > self.seq {
            return Err(ContactsError::InvalidSyncToken);
        }
        let changes = self
            .change_log
            .iter()
            .filter(|c| &c.book_id == book_id && c.seq > token)
            .cloned()
            .collect();
        Ok(SyncChanges { changes, new_token: self.seq })
    }
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.trim() != name {
        return Err(ContactsError::InvalidName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "owner-1";
    const ALICE: &str = "alice";
    const BOB: &str = "bob";

    fn store_with_book() -> (ContactsStore, BookId) {
        let mut s = ContactsStore::new();
        let book = s.create_book(OWNER, "Personal", 100).unwrap();
        (s, book)
    }

    /// The full-field fixture every vCard test leans on: every model
    /// field populated, with commas, a semicolon and a newline hiding
    /// in the values that must survive escaping.
    fn full_fixture(book: &BookId) -> Contact {
        Contact {
            id: ContactId("contact-fixture-1".to_string()),
            book_id: book.clone(),
            fn_name: "Alice Example".to_string(),
            names: ContactName {
                given: "Alice".to_string(),
                family: "Example".to_string(),
                additional: vec!["Marie".to_string()],
            },
            org: Some("Interstitium Labs".to_string()),
            title: Some("Engineer".to_string()),
            emails: vec![
                TypedValue { kind: "work".to_string(), value: "alice@example.com".to_string() },
                TypedValue { kind: "home".to_string(), value: "alice@home.example".to_string() },
            ],
            phones: vec![
                TypedValue { kind: "cell".to_string(), value: "+1 (407) 555-0100".to_string() },
                TypedValue { kind: "work".to_string(), value: "407-555-0101".to_string() },
            ],
            addresses: vec![StructuredAddress {
                kind: "home".to_string(),
                po_box: String::new(),
                extended: "Suite 5".to_string(),
                street: "1200 Example Ave, Apt 3".to_string(),
                locality: "Apopka".to_string(),
                region: "FL".to_string(),
                postal_code: "32712".to_string(),
                country: "USA".to_string(),
            }],
            urls: vec![
                "https://example.com/alice".to_string(),
                "https://interstitiumlabs.dev".to_string(),
            ],
            birthday: Some("1990-05-17".to_string()),
            anniversary: Some("2015-06-20".to_string()),
            notes: Some("Line one, with comma; and semicolon\nSecond line".to_string()),
            groups: vec!["Friends".to_string(), "Work".to_string()],
            photo_ref: Some("garage://photos/alice-example.jpg".to_string()),
            created_at: 1_000,
            updated_at: 1_000,
        }
    }

    fn draft_of(contact: &Contact) -> ContactDraft {
        ContactDraft {
            book_id: contact.book_id.clone(),
            fn_name: contact.fn_name.clone(),
            names: contact.names.clone(),
            org: contact.org.clone(),
            title: contact.title.clone(),
            emails: contact.emails.clone(),
            phones: contact.phones.clone(),
            addresses: contact.addresses.clone(),
            urls: contact.urls.clone(),
            birthday: contact.birthday.clone(),
            anniversary: contact.anniversary.clone(),
            notes: contact.notes.clone(),
            groups: contact.groups.clone(),
            photo_ref: contact.photo_ref.clone(),
        }
    }

    #[test]
    fn vcard_round_trip_full_fixture() {
        let (_s, book) = store_with_book();
        let fixture = full_fixture(&book);
        let text = contact_to_vcard(&fixture);

        // The canonical form carries every modeled property.
        assert!(text.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
        assert!(text.contains("UID:contact-fixture-1\r\n"));
        assert!(text.contains("FN:Alice Example\r\n"));
        assert!(text.contains("N:Example;Alice;Marie;;\r\n"));
        assert!(text.contains("ORG:Interstitium Labs\r\n"));
        assert!(text.contains("TITLE:Engineer\r\n"));
        assert!(text.contains("EMAIL;TYPE=work:alice@example.com\r\n"));
        assert!(text.contains("EMAIL;TYPE=home:alice@home.example\r\n"));
        assert!(text.contains("TEL;TYPE=cell:+1 (407) 555-0100\r\n"));
        assert!(text.contains("ADR;TYPE=home:;Suite 5;1200 Example Ave\\, Apt 3;Apopka;FL;32712;USA\r\n"));
        assert!(text.contains("URL:https://example.com/alice\r\n"));
        assert!(text.contains("BDAY:19900517\r\n"));
        assert!(text.contains("ANNIVERSARY:20150620\r\n"));
        assert!(text.contains("NOTE:Line one\\, with comma\\; and semicolon\\nSecond line\r\n"));
        assert!(text.contains("CATEGORIES:Friends,Work\r\n"));
        assert!(text.contains("PHOTO;VALUE=uri:garage://photos/alice-example.jpg\r\n"));
        assert!(text.ends_with("END:VCARD\r\n"));

        // Parse it back at the fixture's own timestamp: the contact is
        // byte-for-byte the same model value, UID included, and
        // nothing in our own output counts as unknown.
        let (parsed, unknown) = parse_vcard(&text, &book, 1_000).unwrap();
        assert_eq!(unknown, 0);
        assert_eq!(parsed, fixture);
        // And serializing the parsed contact reproduces the text —
        // the canonical form is a fixed point.
        assert_eq!(contact_to_vcard(&parsed), text);
    }

    #[test]
    fn vcard3_parse_and_unfolding() {
        let (_s, book) = store_with_book();
        // vCard 3.0: bare TYPE parameters, a folded FN line, escaped
        // NOTE punctuation, and two properties this core does not
        // model (counted, not fatal).
        let input = concat!(
            "BEGIN:VCARD\n",
            "VERSION:3.0\n",
            "N:Doe;John;;;\n",
            "FN:John Doe the Very Long Na\n",
            " me That Continues\n",
            "EMAIL;TYPE=WORK:john@example.com\n",
            "TEL;CELL:+1 407-555-0199\n",
            "NOTE:First\\, second\\; third\\nFourth\n",
            "X-CUSTOM-PROP:whatever\n",
            "PRODID:-//Example Inc//EN\n",
            "END:VCARD\n",
        );
        let (contact, unknown) = parse_vcard(input, &book, 500).unwrap();
        assert_eq!(unknown, 2);
        assert_eq!(contact.fn_name, "John Doe the Very Long Name That Continues");
        assert_eq!(contact.names.family, "Doe");
        assert_eq!(contact.names.given, "John");
        assert!(contact.names.additional.is_empty());
        assert_eq!(
            contact.emails,
            vec![TypedValue { kind: "work".to_string(), value: "john@example.com".to_string() }]
        );
        assert_eq!(
            contact.phones,
            vec![TypedValue { kind: "cell".to_string(), value: "+1 407-555-0199".to_string() }]
        );
        assert_eq!(contact.notes.as_deref(), Some("First, second; third\nFourth"));
        assert_eq!(contact.created_at, 500);
        assert_eq!(contact.updated_at, 500);
        // No UID in the source card: a fresh id was minted.
        assert!(!contact.id.0.is_empty());
    }

    #[test]
    fn vcard_malformed_typed_error() {
        let (_s, book) = store_with_book();
        assert_eq!(parse_vcard("", &book, 0), Err(VCardError::Empty));
        assert_eq!(
            parse_vcard("VERSION:4.0\nFN:X\nEND:VCARD\n", &book, 0),
            Err(VCardError::MissingBegin)
        );
        assert_eq!(
            parse_vcard("BEGIN:VCARD\nVERSION:4.0\nFN:X\n", &book, 0),
            Err(VCardError::MissingEnd)
        );
        assert_eq!(
            parse_vcard("BEGIN:VCARD\nFN:X\nEND:VCARD\n", &book, 0),
            Err(VCardError::MissingVersion)
        );
        assert_eq!(
            parse_vcard("BEGIN:VCARD\nVERSION:2.1\nFN:X\nEND:VCARD\n", &book, 0),
            Err(VCardError::UnsupportedVersion("2.1".to_string()))
        );
        assert_eq!(
            parse_vcard("BEGIN:VCARD\nVERSION:4.0\nEND:VCARD\n", &book, 0),
            Err(VCardError::MissingFn)
        );
        assert!(matches!(
            parse_vcard("BEGIN:VCARD\nVERSION:4.0\nGARBAGE LINE\nFN:X\nEND:VCARD\n", &book, 0),
            Err(VCardError::MalformedLine(_))
        ));
        assert!(matches!(
            parse_vcard("BEGIN:VCARD\nVERSION:4.0\nFN:X\nBDAY:--0517\nEND:VCARD\n", &book, 0),
            Err(VCardError::InvalidValue { ref property, .. }) if property == "BDAY"
        ));
        assert!(matches!(
            parse_vcard("BEGIN:VCARD\nVERSION:4.0\nFN:X\nN:a;b;c;d;e;f\nEND:VCARD\n", &book, 0),
            Err(VCardError::InvalidValue { ref property, .. }) if property == "N"
        ));
        assert_eq!(
            parse_vcard(" continuation with no head\nBEGIN:VCARD\n", &book, 0),
            Err(VCardError::OrphanContinuation)
        );
        // The store surfaces the same typed errors, never a panic.
        let mut s = ContactsStore::new();
        let b = s.create_book(OWNER, "B", 0).unwrap();
        let mut bad = ContactDraft::new(b.clone(), "Bad Day");
        bad.birthday = Some("May 17".to_string());
        assert_eq!(s.create_contact(bad, 0), Err(ContactsError::InvalidBirthday));
    }

    #[test]
    fn search_substring_and_group_filter() {
        let (mut s, book) = store_with_book();
        let mut alice = ContactDraft::new(book.clone(), "Alice Example");
        alice.org = Some("Interstitium Labs".to_string());
        alice.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "alice@example.com".to_string(),
        }];
        alice.phones = vec![TypedValue {
            kind: "cell".to_string(),
            value: "+1 407-555-0100".to_string(),
        }];
        alice.groups = vec!["Friends".to_string()];
        s.create_contact(alice, 100).unwrap();

        let mut bob = ContactDraft::new(book.clone(), "Bob Builder");
        bob.org = Some("BuildCo".to_string());
        bob.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "bob@build.example".to_string(),
        }];
        bob.phones = vec![TypedValue {
            kind: "work".to_string(),
            value: "407-555-0200".to_string(),
        }];
        bob.groups = vec!["Work".to_string()];
        s.create_contact(bob, 101).unwrap();

        let mut carol = ContactDraft::new(book.clone(), "Carol Smith");
        carol.org = Some("Interstitium Labs".to_string());
        carol.groups = vec!["Friends".to_string(), "Work".to_string()];
        s.create_contact(carol, 102).unwrap();

        fn names<'a>(hits: Vec<&'a Contact>) -> Vec<&'a str> {
            hits.iter().map(|c| c.fn_name.as_str()).collect()
        }
        // Substring over the formatted name, case-insensitive.
        assert_eq!(names(s.search(&book, "alice", None)), vec!["Alice Example"]);
        assert_eq!(names(s.search(&book, "ALICE", None)), vec!["Alice Example"]);
        // Substring over org, in deterministic fn_name order.
        assert_eq!(
            names(s.search(&book, "interstitium", None)),
            vec!["Alice Example", "Carol Smith"]
        );
        // Substring over an email and over a phone.
        assert_eq!(names(s.search(&book, "bob@build", None)), vec!["Bob Builder"]);
        assert_eq!(names(s.search(&book, "555-0200", None)), vec!["Bob Builder"]);
        // Empty query = whole book, ordered.
        assert_eq!(
            names(s.search(&book, "", None)),
            vec!["Alice Example", "Bob Builder", "Carol Smith"]
        );
        // Group filter alone, and combined with a query.
        assert_eq!(
            names(s.search(&book, "", Some("friends"))),
            vec!["Alice Example", "Carol Smith"]
        );
        assert_eq!(
            names(s.search(&book, "interstitium", Some("Work"))),
            vec!["Carol Smith"]
        );
        assert!(s.search(&book, "interstitium", Some("Nope")).is_empty());
        assert!(s.search(&book, "zzz-no-match", None).is_empty());
    }

    #[test]
    fn etag_stable_and_changes_on_edit() {
        let (mut s, book) = store_with_book();
        let fixture = full_fixture(&book);
        let id = s.create_contact(draft_of(&fixture), 1_000).unwrap();
        let etag1 = s.etag(&id).unwrap();
        // Stable for an unchanged resource, quoted strong-ETag form.
        assert_eq!(s.etag(&id).unwrap(), etag1);
        assert!(etag1.starts_with('"') && etag1.ends_with('"') && etag1.len() == 66);
        // The ETag is exactly the hash of the canonical vCard.
        let stored = s.get_contact(&id).unwrap();
        assert_eq!(etag1, contact_etag(stored));
        // The DAV resource view carries the same ETag and the .vcf href.
        let resources = s.dav_resources(&book);
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].etag, etag1);
        assert!(resources[0].href.starts_with("/carddav/"));
        assert!(resources[0].href.ends_with(".vcf"));

        // An edit rotates the ETag; created_at is preserved,
        // updated_at moves.
        let mut edit = draft_of(&fixture);
        edit.fn_name = "Alice Example-Mejia".to_string();
        let etag2 = s.replace_contact(&id, Some(&etag1), edit, 2_000).unwrap();
        assert_ne!(etag2, etag1);
        assert_eq!(s.etag(&id).unwrap(), etag2);
        let stored = s.get_contact(&id).unwrap();
        assert_eq!(stored.created_at, 1_000);
        assert_eq!(stored.updated_at, 2_000);
    }

    #[test]
    fn conditional_write_stale_etag_fails() {
        let (mut s, book) = store_with_book();
        let fixture = full_fixture(&book);
        let id = s.create_contact(draft_of(&fixture), 1_000).unwrap();
        let etag1 = s.etag(&id).unwrap();

        let mut edit = draft_of(&fixture);
        edit.title = Some("Senior Engineer".to_string());
        let etag2 = s.replace_contact(&id, Some(&etag1), edit.clone(), 2_000).unwrap();
        assert_ne!(etag2, etag1);

        // The stale ETag is now rejected for both write and delete,
        // and the resource is untouched.
        assert_eq!(
            s.replace_contact(&id, Some(&etag1), edit.clone(), 3_000),
            Err(ContactsError::PreconditionFailed)
        );
        assert_eq!(
            s.delete_contact(&id, Some(&etag1), 3_000),
            Err(ContactsError::PreconditionFailed)
        );
        assert_eq!(s.etag(&id).unwrap(), etag2);

        // Unconditional writes still work; a delete under the current
        // ETag succeeds.
        let etag3 = s.replace_contact(&id, None, edit, 4_000).unwrap();
        s.delete_contact(&id, Some(&etag3), 5_000).unwrap();
        assert!(s.get_contact(&id).is_none());
    }

    #[test]
    fn sync_changes_since_reports_create_update_delete() {
        let (mut s, book) = store_with_book();
        // Token taken after the book exists: only contact changes follow.
        let token0 = s.current_sync_token();
        let fixture = full_fixture(&book);
        let id = s.create_contact(draft_of(&fixture), 1_000).unwrap();

        let page = s.changes_since(&book, token0).unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.changes[0].kind, ChangeKind::ContactCreated);
        assert_eq!(page.changes[0].contact_id, Some(id.clone()));
        assert_eq!(page.changes[0].etag, s.etag(&id));
        assert!(page.new_token > token0);

        let mut edit = draft_of(&fixture);
        edit.fn_name = "Alice Updated".to_string();
        s.replace_contact(&id, None, edit, 2_000).unwrap();
        let page = s.changes_since(&book, page.new_token).unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.changes[0].kind, ChangeKind::ContactUpdated);

        s.delete_contact(&id, None, 3_000).unwrap();
        let page = s.changes_since(&book, page.new_token).unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.changes[0].kind, ChangeKind::ContactDeleted);
        assert_eq!(page.changes[0].contact_id, Some(id.clone()));
        // The tombstone carries the ETag the resource died with.
        assert!(page.changes[0].etag.is_some());

        // From token 0 the whole retained history replays in order:
        // book creation, then create / update / delete.
        let full = s.changes_since(&book, 0).unwrap();
        let kinds: Vec<ChangeKind> = full.changes.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ChangeKind::BookCreated,
                ChangeKind::ContactCreated,
                ChangeKind::ContactUpdated,
                ChangeKind::ContactDeleted,
            ]
        );
        let seqs: Vec<u64> = full.changes.iter().map(|c| c.seq).collect();
        assert!(seqs.windows(2).all(|w| w[0] < w[1]));

        // A token from the future is rejected, not silently empty.
        assert_eq!(
            s.changes_since(&book, s.current_sync_token() + 99),
            Err(ContactsError::InvalidSyncToken)
        );
        // The collection view exposes the same token space and href.
        let coll = s.dav_collection(&book).unwrap();
        assert_eq!(coll.sync_token, s.current_sync_token());
        assert_eq!(coll.href, format!("/carddav/{}/", book.0));
    }

    #[test]
    fn duplicates_by_email_and_phone() {
        let (mut s, book) = store_with_book();
        let mut c1 = ContactDraft::new(book.clone(), "Alice A");
        c1.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "Alice@Example.com".to_string(),
        }];
        c1.phones = vec![TypedValue {
            kind: "cell".to_string(),
            value: "+1 (407) 555-0100".to_string(),
        }];
        let id1 = s.create_contact(c1, 100).unwrap();

        // Same email modulo case; a different phone.
        let mut c2 = ContactDraft::new(book.clone(), "Alicia B");
        c2.emails = vec![TypedValue {
            kind: "home".to_string(),
            value: "alice@example.com".to_string(),
        }];
        c2.phones = vec![TypedValue {
            kind: "cell".to_string(),
            value: "212-555-0147".to_string(),
        }];
        let id2 = s.create_contact(c2, 101).unwrap();

        // Same phone modulo formatting / country code; a unique email.
        let mut c3 = ContactDraft::new(book.clone(), "Bob C");
        c3.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "bob@example.com".to_string(),
        }];
        c3.phones = vec![TypedValue {
            kind: "work".to_string(),
            value: "(407) 555-0100".to_string(),
        }];
        let id3 = s.create_contact(c3, 102).unwrap();

        // Fully unique: belongs to no group.
        let mut c4 = ContactDraft::new(book.clone(), "Carol D");
        c4.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "carol@example.com".to_string(),
        }];
        c4.phones = vec![TypedValue {
            kind: "cell".to_string(),
            value: "305-555-0111".to_string(),
        }];
        s.create_contact(c4, 103).unwrap();

        let groups = s.find_duplicates(&book);
        assert_eq!(groups.len(), 2);
        // Email groups sort before phone groups.
        assert_eq!(groups[0].kind, DuplicateKind::Email);
        assert_eq!(groups[0].key, "alice@example.com");
        assert_eq!(groups[0].contact_ids, vec![id1.clone(), id2.clone()]);
        assert_eq!(groups[1].kind, DuplicateKind::Phone);
        assert_eq!(groups[1].key, "4075550100");
        assert_eq!(groups[1].contact_ids, vec![id1.clone(), id3.clone()]);
        // Report-only: the book is untouched by the query.
        assert_eq!(s.contacts_in_book(&book).len(), 4);
    }

    fn merge_target_draft(book: &BookId) -> ContactDraft {
        let mut d = ContactDraft::new(book.clone(), "Alice Target");
        d.names = ContactName {
            given: "Alice".to_string(),
            family: String::new(),
            additional: vec!["Marie".to_string()],
        };
        d.org = Some("Target Org".to_string());
        d.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "Alice@Example.com".to_string(),
        }];
        d.phones = vec![TypedValue {
            kind: "cell".to_string(),
            value: "+1 (407) 555-0100".to_string(),
        }];
        d.addresses = vec![StructuredAddress {
            kind: "home".to_string(),
            po_box: String::new(),
            extended: String::new(),
            street: "1 Target Way".to_string(),
            locality: "Apopka".to_string(),
            region: "FL".to_string(),
            postal_code: "32712".to_string(),
            country: "USA".to_string(),
        }];
        d.urls = vec!["https://example.com/target".to_string()];
        d.notes = Some("Target note".to_string());
        d.groups = vec!["Friends".to_string()];
        d
    }

    fn merge_source_draft(book: &BookId) -> ContactDraft {
        let mut d = ContactDraft::new(book.clone(), "Alice Source");
        d.names = ContactName {
            given: "Alicia".to_string(),
            family: "Example".to_string(),
            additional: vec!["Marie".to_string(), "Anne".to_string()],
        };
        d.org = Some("Source Org".to_string());
        d.title = Some("Engineer".to_string());
        d.emails = vec![
            // Duplicate of the target's, modulo case AND kind:
            // the normalized-email convention drops it.
            TypedValue { kind: "home".to_string(), value: "alice@example.com".to_string() },
            TypedValue { kind: "work".to_string(), value: "novel@example.com".to_string() },
        ];
        d.phones = vec![
            // Duplicate of the target's, modulo formatting / country code.
            TypedValue { kind: "work".to_string(), value: "(407) 555-0100".to_string() },
            TypedValue { kind: "cell".to_string(), value: "212-555-0147".to_string() },
        ];
        let mut dup_addr = merge_target_draft(book).addresses[0].clone();
        dup_addr.kind = "home".to_string();
        d.addresses = vec![
            dup_addr,
            StructuredAddress {
                kind: "work".to_string(),
                po_box: String::new(),
                extended: String::new(),
                street: "9 Source St".to_string(),
                locality: "Orlando".to_string(),
                region: "FL".to_string(),
                postal_code: "32801".to_string(),
                country: "USA".to_string(),
            },
        ];
        d.urls = vec![
            "https://example.com/target".to_string(),
            "https://example.com/source".to_string(),
        ];
        d.birthday = Some("1990-05-17".to_string());
        d.anniversary = Some("2015-06-20".to_string());
        d.notes = Some("Source note".to_string());
        d.groups = vec!["Friends".to_string(), "Work".to_string()];
        d.photo_ref = Some("garage://photos/source.jpg".to_string());
        d
    }

    #[test]
    fn merge_unions_fills_notes_report_and_changelog() {
        let (mut s, book) = store_with_book();
        let target_id = s.create_contact(merge_target_draft(&book), 100).unwrap();
        let source_id = s.create_contact(merge_source_draft(&book), 101).unwrap();
        let target_created = s.get_contact(&target_id).unwrap().created_at;
        let source_etag_before = s.etag(&source_id).unwrap();
        // Before the merge the pair IS a duplicate group (shared
        // normalized email and phone).
        assert!(!s.find_duplicates(&book).is_empty());
        let token_before = s.current_sync_token();

        let (merged, report) = s.merge_contacts(&source_id, &target_id, 500).unwrap();

        // Identity: target's id / book / created_at; updated_at = now.
        assert_eq!(merged.id, target_id);
        assert_eq!(merged.book_id, book);
        assert_eq!(merged.created_at, target_created);
        assert_eq!(merged.updated_at, 500);
        // Multi-valued union, target first, source novel values in
        // source order; identical values appear exactly once.
        assert_eq!(
            merged.emails,
            vec![
                TypedValue { kind: "work".to_string(), value: "Alice@Example.com".to_string() },
                TypedValue { kind: "work".to_string(), value: "novel@example.com".to_string() },
            ]
        );
        assert_eq!(merged.phones.len(), 2);
        assert_eq!(merged.phones[1].value, "212-555-0147");
        assert_eq!(merged.addresses.len(), 2);
        assert_eq!(merged.addresses[1].street, "9 Source St");
        assert_eq!(
            merged.urls,
            vec![
                "https://example.com/target".to_string(),
                "https://example.com/source".to_string()
            ]
        );
        assert_eq!(merged.names.additional, vec!["Marie".to_string(), "Anne".to_string()]);
        assert_eq!(merged.groups, vec!["Friends".to_string(), "Work".to_string()]);
        // Single-valued: target wins when non-empty (org, given,
        // fn_name); the source fills the target's empties (family,
        // title, birthday, anniversary, photo_ref).
        assert_eq!(merged.org.as_deref(), Some("Target Org"));
        assert_eq!(merged.names.given, "Alice");
        assert_eq!(merged.fn_name, "Alice Target");
        assert_eq!(merged.names.family, "Example");
        assert_eq!(merged.title.as_deref(), Some("Engineer"));
        assert_eq!(merged.birthday.as_deref(), Some("1990-05-17"));
        assert_eq!(merged.anniversary.as_deref(), Some("2015-06-20"));
        assert_eq!(merged.photo_ref.as_deref(), Some("garage://photos/source.jpg"));
        // Notes: both non-empty and different -> concatenated,
        // target first, with the documented separator.
        assert_eq!(merged.notes.as_deref(), Some("Target note\n\n---\n\nSource note"));
        // The merged contact passes the core's own validation.
        assert!(s.validate_draft(&draft_of(&merged)).is_ok());
        assert_eq!(s.get_contact(&target_id), Some(&merged));

        // Report counts match the actual outcome, per field.
        assert_eq!(report.source_id, source_id);
        assert_eq!(report.target_id, target_id);
        assert_eq!(report.book_id, book);
        assert_eq!(report.emails_added, 1);
        assert_eq!(report.phones_added, 1);
        assert_eq!(report.addresses_added, 1);
        assert_eq!(report.urls_added, 1);
        assert_eq!(report.additional_names_added, 1);
        assert_eq!(report.groups_added, 1);
        assert_eq!(
            report.fields_filled,
            vec![
                "names.family".to_string(),
                "title".to_string(),
                "birthday".to_string(),
                "anniversary".to_string(),
                "photo_ref".to_string()
            ]
        );
        assert!(report.notes_combined);

        // Source is gone (the core's not-found on a second attempt),
        // and the duplicate report no longer pairs the two.
        assert!(s.get_contact(&source_id).is_none());
        assert_eq!(
            s.merge_contacts(&source_id, &target_id, 600),
            Err(ContactsError::ContactNotFound)
        );
        assert!(s.find_duplicates(&book).is_empty());

        // Change log: exactly a ContactUpdated (target, new ETag)
        // then a ContactDeleted tombstone (source, its pre-merge
        // ETag) — indistinguishable from a replace + a delete.
        let page = s.changes_since(&book, token_before).unwrap();
        assert_eq!(page.changes.len(), 2);
        assert_eq!(page.changes[0].kind, ChangeKind::ContactUpdated);
        assert_eq!(page.changes[0].contact_id, Some(target_id.clone()));
        assert_eq!(page.changes[0].etag, Some(contact_etag(&merged)));
        assert_eq!(page.changes[1].kind, ChangeKind::ContactDeleted);
        assert_eq!(page.changes[1].contact_id, Some(source_id.clone()));
        assert_eq!(page.changes[1].etag, Some(source_etag_before));
    }

    #[test]
    fn merge_cross_book_and_self_are_typed_errors_and_change_nothing() {
        let (mut s, book) = store_with_book();
        let book2 = s.create_book(OWNER, "Second", 100).unwrap();
        let target_id = s.create_contact(merge_target_draft(&book), 100).unwrap();
        let source_id = s.create_contact(merge_source_draft(&book2), 101).unwrap();
        let target_before = s.get_contact(&target_id).unwrap().clone();
        let source_before = s.get_contact(&source_id).unwrap().clone();
        let token_before = s.current_sync_token();

        assert_eq!(
            s.merge_contacts(&source_id, &target_id, 500),
            Err(ContactsError::CrossBookMerge)
        );
        assert_eq!(
            s.merge_contacts(&target_id, &target_id, 500),
            Err(ContactsError::SelfMerge)
        );
        // The pure-record entry point agrees.
        assert_eq!(
            merge_contact_records(&source_before, &target_before, 500),
            Err(ContactsError::CrossBookMerge)
        );
        // Nothing changed, field-for-field, and nothing was logged.
        assert_eq!(s.get_contact(&target_id), Some(&target_before));
        assert_eq!(s.get_contact(&source_id), Some(&source_before));
        assert_eq!(s.current_sync_token(), token_before);
    }

    #[test]
    fn merge_notes_fill_and_identical_notes_not_combined() {
        let (mut s, book) = store_with_book();
        // Target with NO notes; source with notes: fill, not combine.
        let mut t = ContactDraft::new(book.clone(), "No Notes");
        t.emails = vec![TypedValue {
            kind: String::new(),
            value: "a@example.com".to_string(),
        }];
        let target_id = s.create_contact(t, 100).unwrap();
        let mut src = ContactDraft::new(book.clone(), "Has Notes");
        src.notes = Some("Only source note".to_string());
        src.emails = vec![
            TypedValue { kind: String::new(), value: "b@example.com".to_string() },
            TypedValue { kind: String::new(), value: "c@example.com".to_string() },
        ];
        let source_id = s.create_contact(src, 101).unwrap();
        let (merged, report) = s.merge_contacts(&source_id, &target_id, 200).unwrap();
        assert_eq!(merged.notes.as_deref(), Some("Only source note"));
        assert!(!report.notes_combined);
        assert!(report.fields_filled.contains(&"notes".to_string()));
        // Non-trivial report count: two novel emails added.
        assert_eq!(report.emails_added, 2);
        assert_eq!(merged.emails.len(), 3);

        // Identical notes on both sides stay a single copy.
        let mut t2 = ContactDraft::new(book.clone(), "Same Note A");
        t2.notes = Some("same".to_string());
        let t2_id = s.create_contact(t2, 300).unwrap();
        let mut s2 = ContactDraft::new(book.clone(), "Same Note B");
        s2.notes = Some("same".to_string());
        let s2_id = s.create_contact(s2, 301).unwrap();
        let (merged2, report2) = s.merge_contacts(&s2_id, &t2_id, 400).unwrap();
        assert_eq!(merged2.notes.as_deref(), Some("same"));
        assert!(!report2.notes_combined);
    }

    #[test]
    fn anniversary_create_update_round_trip_and_validation() {
        let (mut s, book) = store_with_book();
        // Create with a valid anniversary: it round-trips through
        // the store exactly as the birthday does.
        let mut d = ContactDraft::new(book.clone(), "Ann Married");
        d.anniversary = Some("2015-06-20".to_string());
        let id = s.create_contact(d, 100).unwrap();
        assert_eq!(
            s.get_contact(&id).unwrap().anniversary.as_deref(),
            Some("2015-06-20")
        );

        // Update (replace) carries it through the same path.
        let mut edit = ContactDraft::new(book.clone(), "Ann Married");
        edit.anniversary = Some("2016-07-21".to_string());
        s.replace_contact(&id, None, edit, 200).unwrap();
        assert_eq!(
            s.get_contact(&id).unwrap().anniversary.as_deref(),
            Some("2016-07-21")
        );

        // An invalid anniversary is rejected with the anniversary
        // typed error (the birthday-class error for this field) on
        // both create and replace, and nothing is stored or changed.
        let mut bad = ContactDraft::new(book.clone(), "Bad Ann");
        bad.anniversary = Some("June 20".to_string());
        assert_eq!(
            s.create_contact(bad.clone(), 300),
            Err(ContactsError::InvalidAnniversary)
        );
        assert_eq!(
            s.replace_contact(&id, None, bad, 300),
            Err(ContactsError::InvalidAnniversary)
        );
        assert_eq!(
            s.get_contact(&id).unwrap().anniversary.as_deref(),
            Some("2016-07-21")
        );
        // The basic form the vCard parser accepts is NOT the stored
        // form: a stored anniversary must be full YYYY-MM-DD, exactly
        // as a stored birthday must be.
        let mut basic = ContactDraft::new(book.clone(), "Basic Ann");
        basic.anniversary = Some("20150620".to_string());
        assert_eq!(
            s.create_contact(basic, 300),
            Err(ContactsError::InvalidAnniversary)
        );
    }

    #[test]
    fn vcard_anniversary_parse_variants() {
        let (_s, book) = store_with_book();
        // A card WITHOUT an anniversary parses to None (the
        // full-fixture round trip above proves the present case:
        // ANNIVERSARY:20150620 serializes and parses back exactly).
        let (contact, _) =
            parse_vcard("BEGIN:VCARD\nVERSION:4.0\nFN:No Ann\nEND:VCARD\n", &book, 0).unwrap();
        assert_eq!(contact.anniversary, None);
        // The basic form normalizes to YYYY-MM-DD, as BDAY does.
        let (contact, _) = parse_vcard(
            "BEGIN:VCARD\nVERSION:4.0\nFN:Ann\nANNIVERSARY:20150620\nEND:VCARD\n",
            &book,
            0,
        )
        .unwrap();
        assert_eq!(contact.anniversary.as_deref(), Some("2015-06-20"));
        // 3.0: BDAY handling in this parser has no version branching
        // (the version gate is the only version handling), so
        // ANNIVERSARY is read from a 3.0 card the same way.
        let (contact, _) = parse_vcard(
            "BEGIN:VCARD\nVERSION:3.0\nFN:Ann\nANNIVERSARY:2015-06-20\nEND:VCARD\n",
            &book,
            0,
        )
        .unwrap();
        assert_eq!(contact.anniversary.as_deref(), Some("2015-06-20"));
        // A partial anniversary is a typed error naming ANNIVERSARY,
        // exactly as a partial BDAY names BDAY.
        assert!(matches!(
            parse_vcard(
                "BEGIN:VCARD\nVERSION:4.0\nFN:X\nANNIVERSARY:--0620\nEND:VCARD\n",
                &book,
                0
            ),
            Err(VCardError::InvalidValue { ref property, .. }) if property == "ANNIVERSARY"
        ));
    }

    #[test]
    fn csv_anniversary_round_trip_alias_and_rejection() {
        let (_s, book) = store_with_book();
        // The full fixture carries birthday 1990-05-17 and
        // anniversary 2015-06-20: the Anniversary column sits beside
        // Birthday in the export and the value round-trips exactly
        // (the whole-contact equality below covers every field).
        let contact = full_fixture(&book);
        let text = contacts_to_csv([&contact]);
        assert!(text.contains("Birthday,Anniversary,Notes"), "{text}");
        assert!(text.contains("1990-05-17,2015-06-20,"), "{text}");
        let outcome = parse_csv(&text, &book, 1_000).unwrap();
        assert_eq!(outcome.report.imported, 1);
        assert_eq!(outcome.contacts[0].anniversary.as_deref(), Some("2015-06-20"));
        let mut restored = outcome.contacts[0].clone();
        restored.id = contact.id.clone();
        assert_eq!(restored, contact);

        // The documented alias imports onto the same field.
        let outcome = parse_csv(
            "Display Name,Anniversary Date\r\nAlias Ann,2015-06-20\r\n",
            &book,
            9,
        )
        .unwrap();
        assert_eq!(outcome.report.imported, 1);
        assert!(outcome.report.unmapped_columns.is_empty());
        assert_eq!(outcome.contacts[0].anniversary.as_deref(), Some("2015-06-20"));

        // An invalid anniversary row is rejected with its typed
        // code; the good sibling row still imports.
        let outcome = parse_csv(
            "Display Name,Anniversary\r\nGood,2015-06-20\r\nBad,June 20\r\n",
            &book,
            9,
        )
        .unwrap();
        assert_eq!(outcome.report.imported, 1);
        assert_eq!(outcome.report.rejected.len(), 1);
        assert_eq!(outcome.report.rejected[0].row, 2);
        assert_eq!(outcome.report.rejected[0].code, "invalid_anniversary");
    }

    #[test]
    fn merge_anniversary_target_wins_when_present() {
        let (mut s, book) = store_with_book();
        // Both sides hold an anniversary: the target's wins and no
        // fill is reported (the fill case is covered by
        // `merge_unions_fills_notes_report_and_changelog`, where the
        // target has none and the source's fills it).
        let mut t = ContactDraft::new(book.clone(), "Target Ann");
        t.anniversary = Some("2010-01-01".to_string());
        let target_id = s.create_contact(t, 100).unwrap();
        let mut src = ContactDraft::new(book.clone(), "Source Ann");
        src.anniversary = Some("2015-06-20".to_string());
        let source_id = s.create_contact(src, 101).unwrap();
        let (merged, report) = s.merge_contacts(&source_id, &target_id, 200).unwrap();
        assert_eq!(merged.anniversary.as_deref(), Some("2010-01-01"));
        assert!(!report.fields_filled.contains(&"anniversary".to_string()));
    }

    #[test]
    fn acl_grant_revoke_roles() {
        let (mut s, book) = store_with_book();
        // The owner is implicitly Owner; strangers have nothing.
        assert_eq!(s.effective_role(OWNER, &book), Some(BookRole::Owner));
        assert_eq!(s.effective_role(ALICE, &book), None);

        // Grant Viewer, then upgrade to Editor (exactly one grant row
        // per principal).
        s.grant(OWNER, &book, ALICE, BookRole::Viewer).unwrap();
        assert_eq!(s.effective_role(ALICE, &book), Some(BookRole::Viewer));
        s.grant(OWNER, &book, ALICE, BookRole::Editor).unwrap();
        assert_eq!(s.effective_role(ALICE, &book), Some(BookRole::Editor));
        assert_eq!(s.acl_entries(&book).len(), 1);

        // An Editor may grant Viewer (the calendar-core actor rule)...
        s.grant(ALICE, &book, BOB, BookRole::Viewer).unwrap();
        assert_eq!(s.effective_role(BOB, &book), Some(BookRole::Viewer));
        // ...but a Viewer may grant nothing.
        assert_eq!(
            s.grant(BOB, &book, BOB, BookRole::Editor),
            Err(ContactsError::PermissionDenied)
        );
        // Owner can never be granted at all.
        assert_eq!(
            s.grant(OWNER, &book, BOB, BookRole::Owner),
            Err(ContactsError::InvalidGrantRole)
        );
        assert_eq!(s.effective_role(BOB, &book), Some(BookRole::Viewer));

        // Revocation removes the role; ownership itself is not a
        // grant and survives revocation attempts.
        s.revoke(OWNER, &book, ALICE).unwrap();
        assert_eq!(s.effective_role(ALICE, &book), None);
        s.revoke(OWNER, &book, OWNER).unwrap();
        assert_eq!(s.effective_role(OWNER, &book), Some(BookRole::Owner));
    }

    #[test]
    fn export_book_vcf_contains_all_cards() {
        let (mut s, book) = store_with_book();
        let mut a = ContactDraft::new(book.clone(), "Ann A");
        a.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "ann@example.com".to_string(),
        }];
        s.create_contact(a, 100).unwrap();
        s.create_contact(ContactDraft::new(book.clone(), "Ben B"), 101).unwrap();

        let vcf = s.export_book_vcf(&book);
        assert_eq!(vcf.matches("BEGIN:VCARD").count(), 2);
        assert!(vcf.contains("FN:Ann A\r\n"));
        assert!(vcf.contains("FN:Ben B\r\n"));
        // An unknown book exports nothing (and a missing book has no
        // collection view).
        let ghost = BookId("no-such-book".to_string());
        assert_eq!(s.export_book_vcf(&ghost), "");
        assert!(s.dav_collection(&ghost).is_none());
    }

    #[test]
    fn book_delete_tombstones_contacts() {
        let (mut s, book) = store_with_book();
        s.create_contact(ContactDraft::new(book.clone(), "One"), 100).unwrap();
        s.create_contact(ContactDraft::new(book.clone(), "Two"), 101).unwrap();

        // A stranger cannot delete the book.
        assert_eq!(
            s.delete_book(ALICE, &book, 200),
            Err(ContactsError::PermissionDenied)
        );
        s.delete_book(OWNER, &book, 201).unwrap();
        assert!(s.get_book(&book).is_none());
        assert!(s.contacts_in_book(&book).is_empty());
        assert!(s.dav_collection(&book).is_none());

        // The tombstones remain answerable from token 0, in order:
        // creation, two contact creations, two contact deletions,
        // then the book deletion itself.
        let full = s.changes_since(&book, 0).unwrap();
        let kinds: Vec<ChangeKind> = full.changes.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ChangeKind::BookCreated,
                ChangeKind::ContactCreated,
                ChangeKind::ContactCreated,
                ChangeKind::ContactDeleted,
                ChangeKind::ContactDeleted,
                ChangeKind::BookDeleted,
            ]
        );
    }

    /// The CSV fixture pair: the first contact populates every
    /// mapped field (with a comma in the display name and the org,
    /// and a quote + newline in the notes — the quoting cases), the
    /// second is sparse (one untyped email, one group).
    fn csv_fixture(book: &BookId) -> (Contact, Contact) {
        let jane = Contact {
            id: ContactId("csv-jane".to_string()),
            book_id: book.clone(),
            fn_name: "Doe, Jane".to_string(),
            names: ContactName {
                given: "Jane".to_string(),
                family: "Doe".to_string(),
                additional: vec!["Marie".to_string()],
            },
            org: Some("Example, Inc.".to_string()),
            title: Some("Lead".to_string()),
            emails: vec![
                TypedValue { kind: "work".to_string(), value: "jane@example.com".to_string() },
                TypedValue { kind: "home".to_string(), value: "jane@home.example".to_string() },
            ],
            phones: vec![TypedValue {
                kind: "cell".to_string(),
                value: "+1 407-555-0100".to_string(),
            }],
            addresses: vec![StructuredAddress {
                kind: "home".to_string(),
                po_box: String::new(),
                extended: "Suite 5".to_string(),
                street: "1200 Example Ave, Apt 3".to_string(),
                locality: "Apopka".to_string(),
                region: "FL".to_string(),
                postal_code: "32712".to_string(),
                country: "USA".to_string(),
            }],
            urls: vec!["https://example.com/jane".to_string()],
            birthday: Some("1990-05-17".to_string()),
            anniversary: None,
            notes: Some("Says \"hi\"\nSecond line".to_string()),
            groups: vec!["Friends".to_string(), "Work".to_string()],
            photo_ref: Some("garage://photos/jane.jpg".to_string()),
            created_at: 1_000,
            updated_at: 1_000,
        };
        let bob = Contact {
            id: ContactId("csv-bob".to_string()),
            book_id: book.clone(),
            fn_name: "Bob Plain".to_string(),
            names: ContactName {
                given: "Bob".to_string(),
                family: "Plain".to_string(),
                additional: Vec::new(),
            },
            org: None,
            title: None,
            emails: vec![TypedValue { kind: String::new(), value: "bob@example.com".to_string() }],
            phones: Vec::new(),
            addresses: Vec::new(),
            urls: Vec::new(),
            birthday: None,
            anniversary: None,
            notes: None,
            groups: vec!["Work".to_string()],
            photo_ref: None,
            created_at: 1_000,
            updated_at: 1_000,
        };
        (jane, bob)
    }

    #[test]
    fn csv_export_exact_bytes() {
        let (_s, book) = store_with_book();
        let (jane, bob) = csv_fixture(&book);
        let text = contacts_to_csv([&jane, &bob]);
        // The fixed header for this set's maxima (1 additional name,
        // 2 emails, 1 phone, 1 address, 1 url, 2 groups), then the
        // two rows: CRLF endings throughout, RFC 4180 quoting of the
        // comma in the display name / org / street and of the note
        // carrying a doubled quote and a raw newline.
        let header = concat!(
            "Display Name,Given Name,Family Name,Additional Name 1,Organization,Title,",
            "Email 1,Email 1 Type,Email 2,Email 2 Type,Phone 1,Phone 1 Type,",
            "Address 1 Type,Address 1 PO Box,Address 1 Extended,Address 1 Street,",
            "Address 1 Locality,Address 1 Region,Address 1 Postal Code,Address 1 Country,",
            "URL 1,Birthday,Anniversary,Notes,Group 1,Group 2,Photo Ref\r\n",
        );
        let jane_row = concat!(
            "\"Doe, Jane\",Jane,Doe,Marie,\"Example, Inc.\",Lead,",
            "jane@example.com,work,jane@home.example,home,",
            "+1 407-555-0100,cell,",
            "home,,Suite 5,\"1200 Example Ave, Apt 3\",Apopka,FL,32712,USA,",
            "https://example.com/jane,1990-05-17,,",
            "\"Says \"\"hi\"\"\nSecond line\",",
            "Friends,Work,garage://photos/jane.jpg\r\n",
        );
        // Bob's row as its 27 explicit field values (only the display
        // / given / family names, Email 1 and Group 1 are populated).
        let bob_fields: Vec<&str> = vec![
            "Bob Plain", "Bob", "Plain", "", "", "", "bob@example.com", "", "", "", "", "",
            "", "", "", "", "", "", "", "", "", "", "", "", "Work", "", "",
        ];
        assert_eq!(bob_fields.len(), 27);
        let bob_row = format!("{}\r\n", bob_fields.join(","));
        assert_eq!(text, format!("{header}{jane_row}{bob_row}"));
        // No bare LF or CR anywhere outside the quoted note's LF and
        // the CRLF row endings: stripping CRLF pairs and the note's
        // newline leaves no line-break characters at all.
        let stripped = text.replace("\r\n", "").replace("hi\"\"\n", "hi\"\"");
        assert!(!stripped.contains('\n') && !stripped.contains('\r'), "{stripped:?}");
    }

    #[test]
    fn csv_round_trip_mapped_fields_exact() {
        let (_s, book) = store_with_book();
        let fixture = full_fixture(&book);
        // A wide second contact: more slots of every multi-valued
        // family than the fixture carries, so the export's maxima
        // come from both rows.
        let mut wide = full_fixture(&book);
        wide.id = ContactId("csv-wide".to_string());
        wide.fn_name = "Wide Fields".to_string();
        wide.names.additional = vec!["A".to_string(), "B".to_string()];
        wide.emails.push(TypedValue {
            kind: String::new(),
            value: "wide@third.example".to_string(),
        });
        wide.addresses.push(StructuredAddress {
            kind: "work".to_string(),
            po_box: "PO Box 9".to_string(),
            extended: String::new(),
            street: "1 Work Way".to_string(),
            locality: "Orlando".to_string(),
            region: "FL".to_string(),
            postal_code: "32801".to_string(),
            country: "USA".to_string(),
        });
        wide.urls.push("https://example.com/wide".to_string());
        wide.groups.push("VIP".to_string());

        let text = contacts_to_csv([&fixture, &wide]);
        let outcome = parse_csv(&text, &book, 1_000).unwrap();
        assert_eq!(outcome.report.imported, 2);
        assert_eq!(outcome.report.imported_rows, vec![1, 2]);
        assert!(outcome.report.rejected.is_empty(), "{:?}", outcome.report.rejected);
        assert!(
            outcome.report.unmapped_columns.is_empty(),
            "{:?}",
            outcome.report.unmapped_columns
        );
        // Every MAPPED field reproduces exactly: with the fresh id
        // replaced by the original, the parsed contacts equal the
        // fixtures outright (book and timestamps also match — the
        // parse stamped the fixtures' own `now`). The id itself is
        // export-excluded by design and does NOT survive.
        for (parsed, original) in outcome.contacts.iter().zip([&fixture, &wide]) {
            assert_ne!(parsed.id, original.id);
            let mut restored = parsed.clone();
            restored.id = original.id.clone();
            assert_eq!(&restored, original);
        }
    }

    #[test]
    fn csv_multi_valued_slots_survive_round_trip() {
        let (_s, book) = store_with_book();
        let mut contact = full_fixture(&book);
        contact.emails = vec![
            TypedValue { kind: "work".to_string(), value: "one@example.com".to_string() },
            TypedValue { kind: "home".to_string(), value: "two@example.com".to_string() },
            TypedValue { kind: String::new(), value: "three@example.com".to_string() },
        ];
        contact.phones = vec![
            TypedValue { kind: "cell".to_string(), value: "111-1111".to_string() },
            TypedValue { kind: "work".to_string(), value: "222-2222".to_string() },
            TypedValue { kind: "home".to_string(), value: "333-3333".to_string() },
        ];
        let text = contacts_to_csv([&contact]);
        // The numbered-column encoding sizes itself to the set.
        assert!(text.contains("Email 3,Email 3 Type"));
        assert!(text.contains("Phone 3,Phone 3 Type"));
        let outcome = parse_csv(&text, &book, 1_000).unwrap();
        assert_eq!(outcome.report.imported, 1);
        let parsed = &outcome.contacts[0];
        assert_eq!(parsed.emails, contact.emails);
        assert_eq!(parsed.phones, contact.phones);
        assert_eq!(parsed.addresses, contact.addresses);
        assert_eq!(parsed.urls, contact.urls);
        assert_eq!(parsed.groups, contact.groups);
        assert_eq!(parsed.names.additional, contact.names.additional);
    }

    #[test]
    fn csv_import_unknown_column_reported_rows_still_import() {
        let (_s, book) = store_with_book();
        let input = concat!(
            "Display Name,Email 1,Favorite Color\r\n",
            "Zed Alpha,zed@example.com,blue\r\n",
            "Yara Beta,yara@example.com,green\r\n",
        );
        let outcome = parse_csv(input, &book, 42).unwrap();
        assert_eq!(outcome.report.imported, 2);
        assert_eq!(outcome.report.unmapped_columns, vec!["Favorite Color".to_string()]);
        assert!(outcome.report.rejected.is_empty());
        assert_eq!(outcome.contacts[0].fn_name, "Zed Alpha");
        assert_eq!(outcome.contacts[0].emails[0].value, "zed@example.com");
        assert_eq!(outcome.contacts[1].fn_name, "Yara Beta");
        assert_eq!(outcome.contacts[0].created_at, 42);
        assert_eq!(outcome.contacts[0].book_id, book);
    }

    #[test]
    fn csv_import_bad_rows_rejected_siblings_import() {
        let (_s, book) = store_with_book();
        let input = concat!(
            "Display Name,Given Name,Family Name,Birthday,Email 1\r\n",
            "Good One,,,1990-01-01,good@example.com\r\n",
            ",,,1990-01-01,nofn@example.com\r\n",
            "Bad Day,,,May 17,bad@example.com\r\n",
            "Too,Many,Fields,Here,extra@example.com,overflow\r\n",
            "Good Two,,,1991-02-02,two@example.com\r\n",
            "\"Unterminated,,,1992-03-03,u@example.com",
        );
        let outcome = parse_csv(input, &book, 7).unwrap();
        // One bad row never fails the import: rows 1 and 5 land,
        // each bad row is rejected with its typed reason, in order.
        assert_eq!(outcome.report.imported, 2);
        assert_eq!(outcome.report.imported_rows, vec![1, 5]);
        assert_eq!(outcome.contacts[0].fn_name, "Good One");
        assert_eq!(outcome.contacts[1].fn_name, "Good Two");
        let rejected: Vec<(usize, &str)> = outcome
            .report
            .rejected
            .iter()
            .map(|r| (r.row, r.code.as_str()))
            .collect();
        assert_eq!(
            rejected,
            vec![
                (2, "missing_fn"),
                (3, "invalid_birthday"),
                (4, "malformed_row"),
                (6, "malformed_row"),
            ]
        );
        assert!(outcome.report.rejected[3].reason.contains("unterminated"));
        // Whole-input problems are typed errors, not empty reports.
        assert_eq!(parse_csv("", &book, 0), Err(CsvError::Empty));
        assert_eq!(parse_csv("  \r\n", &book, 0), Err(CsvError::Empty));
        assert_eq!(
            parse_csv("Email 1,Phone 1\r\na@example.com,555\r\n", &book, 0),
            Err(CsvError::MissingNameColumn)
        );
    }

    #[test]
    fn csv_import_aliases_and_derived_display_name() {
        let (_s, book) = store_with_book();
        // The documented aliases land on the same fields as the
        // export's own headers.
        let input = concat!(
            "Full Name,First Name,Last Name,Company,Job Title,E-mail,Telephone,",
            "Birth Date,Note,Photo,Address 1 City,Address 1 Zip,Groups\r\n",
            "Alias Person,Alias,Person,AliasCo,Chief,alias@example.com,+1 555-0100,",
            "1985-12-24,Some note,garage://p.jpg,Apopka,32712,Friends; Work\r\n",
        );
        let outcome = parse_csv(input, &book, 9).unwrap();
        assert_eq!(outcome.report.imported, 1, "{:?}", outcome.report);
        assert!(outcome.report.unmapped_columns.is_empty());
        let c = &outcome.contacts[0];
        assert_eq!(c.fn_name, "Alias Person");
        assert_eq!(c.names.given, "Alias");
        assert_eq!(c.names.family, "Person");
        assert_eq!(c.org.as_deref(), Some("AliasCo"));
        assert_eq!(c.title.as_deref(), Some("Chief"));
        assert_eq!(c.emails[0].value, "alias@example.com");
        assert_eq!(c.phones[0].value, "+1 555-0100");
        assert_eq!(c.birthday.as_deref(), Some("1985-12-24"));
        assert_eq!(c.notes.as_deref(), Some("Some note"));
        assert_eq!(c.photo_ref.as_deref(), Some("garage://p.jpg"));
        assert_eq!(c.addresses.len(), 1);
        assert_eq!(c.addresses[0].locality, "Apopka");
        assert_eq!(c.addresses[0].postal_code, "32712");
        assert_eq!(c.groups, vec!["Friends".to_string(), "Work".to_string()]);

        // No display-name column at all: the formatted name is
        // derived from the given + family parts.
        let outcome =
            parse_csv("First Name,Last Name,Email\r\nDerived,Name,d@example.com\r\n", &book, 9)
                .unwrap();
        assert_eq!(outcome.contacts[0].fn_name, "Derived Name");
        assert_eq!(outcome.contacts[0].emails[0].value, "d@example.com");

        // Column order is free (header-driven, not positional).
        let outcome = parse_csv(
            "Email 1,Display Name\r\nshuffled@example.com,Shuffled Row\r\n",
            &book,
            9,
        )
        .unwrap();
        assert_eq!(outcome.contacts[0].fn_name, "Shuffled Row");
        assert_eq!(outcome.contacts[0].emails[0].value, "shuffled@example.com");
    }

    #[test]
    fn export_book_csv_uses_book_order() {
        let (mut s, book) = store_with_book();
        s.create_contact(ContactDraft::new(book.clone(), "Ben B"), 100).unwrap();
        let mut ann = ContactDraft::new(book.clone(), "Ann A");
        ann.emails = vec![TypedValue {
            kind: "work".to_string(),
            value: "ann@example.com".to_string(),
        }];
        s.create_contact(ann, 101).unwrap();
        let csv = s.export_book_csv(&book);
        // Deterministic book order (fn_name, then id), as the .vcf
        // export — Ann's row precedes Ben's despite creation order.
        let ann_at = csv.find("Ann A").unwrap();
        let ben_at = csv.find("Ben B").unwrap();
        assert!(ann_at < ben_at, "{csv}");
        assert!(csv.starts_with("Display Name,Given Name,Family Name,"));
        assert!(csv.contains("ann@example.com"));
        // And it is exactly the free codec over the book's contacts.
        assert_eq!(csv, contacts_to_csv(s.contacts_in_book(&book)));
        // An unknown book exports just the base header.
        let ghost = BookId("no-such-book".to_string());
        assert_eq!(
            s.export_book_csv(&ghost),
            "Display Name,Given Name,Family Name,Organization,Title,Birthday,Anniversary,Notes,Photo Ref\r\n"
        );
    }
}
