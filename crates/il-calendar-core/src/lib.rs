//! `il-calendar-core` — the Interstitium Calendar model (spec §2.3,
//! rows C-1..C-6): calendars, events, RRULE recurrence, reminders,
//! free/busy, sharing ACLs, and a CalDAV-shaped resource / sync model.
//!
//! Implemented (Prism acceleration lane L-7, 2026-11-17): the pure
//! domain MODEL behind rows C-1..C-6 —
//!
//! - **C-1 calendars** — [`Calendar`]: id, owner, name, optional color,
//!   and a timezone (an IANA name stored as an opaque string; the core
//!   validates only that it is non-empty, having no tz database).
//! - **C-2 sharing** — per-calendar ACL grants of [`CalRole`] `Viewer`
//!   or `Editor`; the calendar owner is implicitly `Owner`. Inheritance
//!   is n/a: calendars are flat collections, there is no tree to inherit
//!   through (the drive-core ACL pattern, minus its tree walk).
//! - **C-3 attendees / RSVP** — [`Event`] carries [`Attendee`]s with an
//!   [`AttendeeStatus`]; organizer/attendee mail flows (iTIP/iMIP) are a
//!   service concern above this core.
//! - **C-4 recurrence** — [`Recurrence`]: the RRULE subset documented on
//!   that type (FREQ=DAILY|WEEKLY|MONTHLY|YEARLY|HOURLY|MINUTELY|
//!   SECONDLY, INTERVAL, COUNT or
//!   UNTIL, BYDAY for WEEKLY/MONTHLY/YEARLY including ordinal BYDAY
//!   for MONTHLY/YEARLY, BYMONTHDAY for all four frequencies —
//!   expand for MONTHLY/YEARLY, limit for DAILY/WEEKLY —
//!   BYMONTH for all four frequencies — limit for
//!   DAILY/WEEKLY/MONTHLY, month selection for YEARLY —
//!   BYYEARDAY (expand for YEARLY, limit for the other
//!   frequencies) and BYWEEKNO (expand for YEARLY only, on
//!   WKST-anchored weeks — ISO 8601 Monday-first weeks at the
//!   default WKST), WKST itself (lane L-146: the week-start
//!   weekday, default MO; it anchors WEEKLY stepping and
//!   BYWEEKNO week numbering), and
//!   BYHOUR/BYMINUTE/BYSECOND for every frequency, expand or
//!   limit per the RFC 5545 §3.3.10 table, with sub-daily
//!   frequencies stepping at their unit from DTSTART), parsed from the RRULE string form by
//!   [`Recurrence::parse_rrule`] with typed errors for anything outside
//!   the subset, and materialized by [`expand`] with COUNT/UNTIL
//!   termination and EXDATE exclusions. This-and-following edits
//!   are [`split_series`] / [`CalendarStore::split_event`]: a series
//!   split at a generated occurrence into a truncated original and
//!   a new tail event (see `split_series` for the rule surgery and
//!   the typed errors).
//! - **C-5 reminders / all-day / timezones** — multiple [`Reminder`]s per
//!   event (offsets before the start), an `all_day` flag on events, and
//!   timezone names carried on calendars and events; [`due_reminders`]
//!   is the pure tick function a reminder service polls.
//! - **C-9 attachments / locations / conferencing** — `location` is a
//!   plain event field, and conferencing links ride it (with the join
//!   link repeated in `description`): that is the Meet sync's pattern
//!   (lane L-109), and the model has NO dedicated URL/conferencing
//!   field, so none is invented here. Attachments are [`Attachment`]
//!   records on the event: reference-only (Drive owns the bytes, the
//!   estate's photos/fax/docs precedent), carried in the ETag
//!   canonical form and in the iCalendar `ATTACH;VALUE=URI` form.
//! - **C-8 iCalendar export** — [`calendar_to_ics`] renders a
//!   calendar and its events as an RFC 5545 iCalendar document (see
//!   that function for the exact rendering rules, including how the
//!   core's UTC time model and its timezone names are handled).
//! - **C-8 iCalendar import** — [`parse_ics`] parses an RFC 5545
//!   document back into [`EventDraft`]s with a typed per-event
//!   report: every component is imported whole, rejected with a
//!   typed [`IcsRejectReason`], or named in a warning — nothing is
//!   silently dropped or approximated (see that function for the
//!   full honesty table).
//! - **C-6 CalDAV shape** — every calendar is a collection and every
//!   event a resource in it ([`CalendarStore::dav_collection`] /
//!   [`CalendarStore::dav_resources`]), each resource carrying a stable
//!   ETag (SHA-256 of the event's canonical serialization). A
//!   per-calendar change log with monotonically increasing sequence
//!   numbers provides sync tokens: [`CalendarStore::changes_since`]
//!   answers a sync-collection-style report (created / updated /
//!   deleted since a token), and conditional writes enforce If-Match
//!   semantics — a stale ETag fails with
//!   [`CalendarError::PreconditionFailed`]. This is the protocol-shaped
//!   core a future DAV server wraps; no HTTP lives here.
//!
//! Time model: all timestamps are unix seconds supplied by the caller
//! (`now`), keeping the model deterministic and unit-testable; services
//! stamp them at the edge (the il-drive-core / il-sync-core convention).
//! Recurrence expansion is computed in UTC civil-date math; a stored
//! timezone name does NOT shift expansion. Callers that need wall-clock
//! recurrence in a local zone convert to UTC at the service edge — DST
//! transition handling deliberately lives above the core, not in it.
//!
//! Encryption posture (spec §2.3 C-10, quirk register Q-4 class): the
//! core stores event fields as plain model data. Client-side encryption
//! of event content happens ABOVE the core, exactly as with drive —
//! this crate invents no encryption layer of its own.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;

/// An identity id (`il-identity` `IdentityRecord.id`) — a calendar owner
/// or an ACL principal.
pub type UserId = String;

/// Opaque identifier of a [`Calendar`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CalendarId(pub String);

impl CalendarId {
    fn fresh() -> CalendarId {
        CalendarId(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Opaque identifier of an [`Event`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(pub String);

impl EventId {
    fn fresh() -> EventId {
        EventId(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CalendarError {
    #[error("calendar not found")]
    CalendarNotFound,
    #[error("event not found")]
    EventNotFound,
    #[error("invalid calendar name or event title")]
    InvalidName,
    #[error("event end precedes its start")]
    InvalidTimeRange,
    #[error("timezone must be a non-empty IANA name")]
    InvalidTimezone,
    #[error("the actor lacks the role this operation requires")]
    PermissionDenied,
    #[error("calendars can only be granted Viewer or Editor; Owner is implicit in ownership")]
    InvalidGrantRole,
    #[error("If-Match ETag does not match the resource's current ETag")]
    PreconditionFailed,
    #[error("sync token is ahead of the change log")]
    InvalidSyncToken,
    #[error("an event cannot move between calendars; delete and recreate it")]
    CalendarMismatch,
    #[error("a non-recurring event has no series to split")]
    NotRecurring,
    #[error("split point is not an occurrence start of the series (or the rule ends before it)")]
    InvalidSplitPoint,
    #[error("split point is an excluded (EXDATE) occurrence; it has no live occurrence to split at")]
    SplitPointExcluded,
    #[error("split at the first occurrence would leave an empty original; edit the whole series instead")]
    SplitAtFirstOccurrence,
    #[error("the split changes' start must equal the split point")]
    SplitStartMismatch,
    #[error("an attachment's filename and reference must be non-empty")]
    InvalidAttachment,
    /// L-147: an override's `recurrence_id` is not a generated
    /// occurrence start of the master event (or the event does
    /// not recur at all, so it has no generated occurrences).
    #[error("override recurrence_id is not a generated occurrence start of the event")]
    OverrideNotAnOccurrence,
    /// L-147: the same occurrence is both EXDATE-excluded and
    /// overridden. The two mechanisms are mutually exclusive per
    /// occurrence; a write carrying both is refused, never
    /// resolved by a silent winner.
    #[error("an occurrence cannot be both EXDATE-excluded and overridden")]
    ExdateOverrideConflict,
    /// L-147: two overrides in one event carry the same
    /// `recurrence_id`.
    #[error("two overrides carry the same recurrence_id")]
    DuplicateOverride,
    #[error(transparent)]
    Rrule(#[from] RruleError),
}

pub type Result<T> = std::result::Result<T, CalendarError>;

// ---------------------------------------------------------------------------
// Civil-date math (UTC). Howard Hinnant's algorithms; 1970-01-01 was a
// Thursday. Recurrence steps are taken on civil dates, never on raw
// second counts, so monthly/yearly expansion is calendar-correct.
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

/// Offset of a day number within its WKST-anchored week
/// (L-146): 0 on the WKST weekday itself, 6 on the day before
/// the next WKST weekday. For WKST=MO this is exactly
/// [`weekday_mon0`].
fn offset_in_wkst_week(days: i64, wkst: Weekday) -> i64 {
    (weekday_mon0(days) - wkst.mon0()).rem_euclid(7)
}

/// The first day (a `wkst` weekday) of the WKST-anchored week
/// containing a day number (L-146): the most recent `wkst`
/// weekday on or before the day. For WKST=MO this is the
/// week's Monday.
fn wkst_week_start(days: i64, wkst: Weekday) -> i64 {
    days - offset_in_wkst_week(days, wkst)
}

fn unix_from_civil(y: i64, m: u32, d: u32, hh: i64, mm: i64, ss: i64) -> Option<i64> {
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    if !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..60).contains(&ss) {
        return None;
    }
    Some(days_from_civil(y, m, d) * SECS_PER_DAY + hh * 3600 + mm * 60 + ss)
}

// ---------------------------------------------------------------------------
// Calendar + Event model (C-1, C-3, C-5)
// ---------------------------------------------------------------------------

/// One calendar: a named collection of events owned by one identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Calendar {
    pub id: CalendarId,
    pub owner: UserId,
    pub name: String,
    /// Display color (e.g. a `#RRGGBB` hex string), when set. The core
    /// stores it opaquely; rendering is a client concern.
    pub color: Option<String>,
    /// IANA timezone name (opaque to the core — see the crate docs).
    pub timezone: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStatus {
    Confirmed,
    Tentative,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttendeeStatus {
    NeedsAction,
    Accepted,
    Tentative,
    Declined,
}

/// One invited attendee and their RSVP state (C-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attendee {
    pub email: String,
    pub status: AttendeeStatus,
}

/// One reminder on an event: it fires `offset_seconds` BEFORE the
/// occurrence start (a negative offset fires after the start). Multiple
/// reminders per event are normal (C-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reminder {
    pub offset_seconds: i64,
}

/// One file attached to an event (C-9) — a REFERENCE, never bytes.
/// The estate precedent is uniform: Drive owns bytes, and photos,
/// fax documents and docs images all point at them by an opaque
/// reference this model does not resolve or inspect.
///
/// - `filename` — the display name of the attached file. Must be
///   non-empty (the store rejects an empty or whitespace-only
///   filename with [`CalendarError::InvalidAttachment`]).
/// - `content_type` — the media type (the iCalendar `FMTTYPE`
///   equivalent), when known.
/// - `reference` — an opaque string: a Drive node/blob reference
///   or a URI. The model stores it verbatim and never resolves,
///   fetches or verifies it. Must be non-empty, on the same rule
///   as `filename`.
/// - `size_bytes` — the attachment's size in bytes AS DECLARED by
///   whoever attached it. It is declared data only: this core (and
///   the service above it) never holds the bytes, so the declared
///   size is stamped as declared and is NEVER verified against any
///   actual byte count.
///
/// No count or total-size cap is enforced: this codebase carries
/// no such convention for an event's other collections (attendees,
/// reminders, exdates are likewise unbounded `Vec`s), and
/// attachments follow the same rule — non-emptiness of `filename`
/// and `reference` is the whole validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub filename: String,
    pub content_type: Option<String>,
    pub reference: String,
    pub size_bytes: Option<u64>,
}

/// One calendar event (a CalDAV resource — see the crate docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub id: EventId,
    pub calendar_id: CalendarId,
    pub title: String,
    /// Occurrence (DTSTART) as unix seconds, UTC.
    pub start: i64,
    /// End as unix seconds, UTC. Must not precede `start`; for all-day
    /// events it is conventionally the exclusive end-of-day boundary,
    /// but the core enforces ordering only.
    pub end: i64,
    /// All-day event: `start`/`end` fall on UTC day boundaries and the
    /// times carry no wall-clock meaning.
    pub all_day: bool,
    /// IANA timezone name the event's wall times are expressed in
    /// (opaque to the core — see the crate docs).
    pub timezone: String,
    pub location: Option<String>,
    pub description: Option<String>,
    pub recurrence: Option<Recurrence>,
    /// EXDATE set: occurrence starts (unix seconds) removed from the
    /// recurrence set. Applied AFTER COUNT/UNTIL generation, so an
    /// excluded occurrence still consumes COUNT — the RFC 5545 model.
    pub exdates: Vec<i64>,
    pub reminders: Vec<Reminder>,
    pub attendees: Vec<Attendee>,
    /// File attachments (C-9), reference-only — see [`Attachment`].
    /// Serde-default so events persisted before this field existed
    /// load with no attachments (the contacts anniversary precedent,
    /// lane L-119).
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    pub status: EventStatus,
    /// Detached single-occurrence overrides (L-147): the
    /// RECURRENCE-ID edits of this series, keyed by
    /// [`EventOverride::recurrence_id`] (the ORIGINAL generated
    /// occurrence start). Serde-default so events persisted
    /// before this field existed load with no overrides.
    #[serde(default)]
    pub overrides: Vec<EventOverride>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// One detached single-occurrence edit of a recurring event
/// (L-147) — the model's form of an iCalendar VEVENT carrying a
/// `RECURRENCE-ID`. The payload is a FULL replacement field set
/// for that one instance (the detached VEVENT is a complete
/// component in iCalendar), never a partial merge: title,
/// description, location, start, end, status, attendees,
/// reminders, attachments and the all-day flag all come from
/// here. The instance MOVES when `start`/`end` differ from the
/// generated occurrence's interval, and an override whose
/// `status` is [`EventStatus::Cancelled`] cancels that instance
/// (the RFC way to cancel one instance without an EXDATE).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventOverride {
    /// The ORIGINAL generated occurrence start this edit
    /// detaches (unix seconds, UTC) — the iCalendar
    /// `RECURRENCE-ID` value. Must be a generated occurrence
    /// start of the master (see [`is_generated_occurrence`]) and
    /// must not be EXDATE-excluded (see
    /// [`CalendarError::ExdateOverrideConflict`]).
    pub recurrence_id: i64,
    pub title: String,
    /// The instance's actual start (unix seconds, UTC); may
    /// differ from `recurrence_id` (the instance moves).
    pub start: i64,
    /// The instance's actual end; must not precede `start`.
    pub end: i64,
    pub all_day: bool,
    pub timezone: String,
    pub location: Option<String>,
    pub description: Option<String>,
    pub attendees: Vec<Attendee>,
    pub reminders: Vec<Reminder>,
    /// Serde-default so an override persisted before this field
    /// existed (there are none pre-L-147, but the discipline is
    /// the attachments one) loads with no attachments.
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    pub status: EventStatus,
}

/// The caller-supplied fields of an [`Event`] — everything except the
/// id and the created/updated stamps, which the store assigns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDraft {
    pub calendar_id: CalendarId,
    pub title: String,
    pub start: i64,
    pub end: i64,
    pub all_day: bool,
    pub timezone: String,
    pub location: Option<String>,
    pub description: Option<String>,
    pub recurrence: Option<Recurrence>,
    pub exdates: Vec<i64>,
    pub reminders: Vec<Reminder>,
    pub attendees: Vec<Attendee>,
    pub attachments: Vec<Attachment>,
    pub status: EventStatus,
    /// Detached overrides carried by the draft (L-147); see
    /// [`Event::overrides`]. Validated exactly like a stored
    /// event's set (membership, EXDATE conflict, duplicates).
    pub overrides: Vec<EventOverride>,
}

impl EventDraft {
    /// A timed, confirmed event with no recurrence, reminders or
    /// attendees — the common case, customized by struct update.
    pub fn new(calendar_id: CalendarId, title: &str, start: i64, end: i64) -> EventDraft {
        EventDraft {
            calendar_id,
            title: title.to_string(),
            start,
            end,
            all_day: false,
            timezone: "UTC".to_string(),
            location: None,
            description: None,
            recurrence: None,
            exdates: Vec::new(),
            reminders: Vec::new(),
            attendees: Vec::new(),
            attachments: Vec::new(),
            status: EventStatus::Confirmed,
            overrides: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Recurrence — the RRULE subset (C-4)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
    /// Sub-daily frequencies (lane L-143): step at the hour /
    /// minute / second from DTSTART. Serde names follow the
    /// enum's `snake_case` rule (`"hourly"`, `"minutely"`,
    /// `"secondly"`), additive to the pre-L-143 shape.
    Hourly,
    Minutely,
    Secondly,
}

/// A weekday for BYDAY and WKST. Declaration order is the
/// canonical Monday-first order used by BYDAY sorting and
/// rendering; the week a rule's expansion actually starts on
/// is the rule's WKST weekday ([`Recurrence::wkst`], L-146),
/// which defaults to Monday (the RFC 5545 default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    /// Offset within a Monday-first week: Mon = 0 .. Sun = 6.
    fn mon0(self) -> i64 {
        match self {
            Weekday::Mon => 0,
            Weekday::Tue => 1,
            Weekday::Wed => 2,
            Weekday::Thu => 3,
            Weekday::Fri => 4,
            Weekday::Sat => 5,
            Weekday::Sun => 6,
        }
    }

    /// Offset of this weekday within a week that starts on
    /// `wkst` (L-146): 0 when this weekday IS the week start,
    /// 6 when it is the week's last day. For `wkst` = MO this
    /// is exactly [`Weekday::mon0`].
    fn offset_from(self, wkst: Weekday) -> i64 {
        (self.mon0() - wkst.mon0()).rem_euclid(7)
    }

    fn code(self) -> &'static str {
        match self {
            Weekday::Mon => "MO",
            Weekday::Tue => "TU",
            Weekday::Wed => "WE",
            Weekday::Thu => "TH",
            Weekday::Fri => "FR",
            Weekday::Sat => "SA",
            Weekday::Sun => "SU",
        }
    }

    fn from_code(code: &str) -> Option<Weekday> {
        match code {
            "MO" => Some(Weekday::Mon),
            "TU" => Some(Weekday::Tue),
            "WE" => Some(Weekday::Wed),
            "TH" => Some(Weekday::Thu),
            "FR" => Some(Weekday::Fri),
            "SA" => Some(Weekday::Sat),
            "SU" => Some(Weekday::Sun),
            _ => None,
        }
    }

}

/// One `BYDAY` entry (lane L-140): a weekday plus an OPTIONAL
/// ordinal — `None` is a plain entry (`MO`: every Monday the rule's
/// period selects), `Some(n)` is an ordinal entry (`2TU`: the 2nd
/// Tuesday of the period; `-1FR`: the last Friday). Ordinals follow
/// RFC 5545: nonzero, in `-53..=53`; positive counts from the start
/// of the period, negative from its end. The period is the month
/// for FREQ=MONTHLY and the year for FREQ=YEARLY (see [`Recurrence`]
/// for the full subset rules); ordinal entries are refused for
/// WEEKLY and DAILY.
///
/// Serialization is deliberately shape-preserving: a plain entry
/// serializes exactly as a [`Weekday`] did before this type existed
/// (the bare weekday string, e.g. `"mon"`), so persisted rules and
/// structured API objects carrying plain BYDAY are byte-identical
/// to the pre-L-140 form; an ordinal entry serializes as an object
/// (`{"weekday":"tue","ordinal":2}`). Deserialization accepts BOTH
/// the bare-string form and the object form (with `ordinal`
/// absent or null meaning plain), so pre-L-140 data loads intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByDay {
    pub weekday: Weekday,
    pub ordinal: Option<i32>,
}

impl ByDay {
    /// A plain entry: every such weekday in the selected period.
    pub fn plain(weekday: Weekday) -> ByDay {
        ByDay { weekday, ordinal: None }
    }

    /// An ordinal entry: the `ordinal`-th such weekday of the
    /// period (negative counts from the period's end).
    pub fn ordinal(weekday: Weekday, ordinal: i32) -> ByDay {
        ByDay { weekday, ordinal: Some(ordinal) }
    }

    /// The canonical RRULE token: `MO` for a plain entry, `2TU` /
    /// `-1FR` for an ordinal one (a positive ordinal never carries
    /// a `+` sign in canonical form).
    fn token(self) -> String {
        match self.ordinal {
            None => self.weekday.code().to_string(),
            Some(n) => format!("{n}{}", self.weekday.code()),
        }
    }

    /// The canonical ordering key (see [`Recurrence::to_rrule_string`]):
    /// weekday Monday-first, then a plain entry before ordinal
    /// entries of the same weekday, then ordinals ascending.
    fn sort_key(self) -> (i64, u8, i32) {
        (
            self.weekday.mon0(),
            if self.ordinal.is_some() { 1 } else { 0 },
            self.ordinal.unwrap_or(0),
        )
    }

    /// Parse one BYDAY token: a two-letter weekday code with an
    /// optional signed ordinal prefix (`MO`, `2TU`, `+2TU`,
    /// `-1FR`). Returns `None` for any malformed token — a bad
    /// code, a missing code, an ordinal of 0, or `|ordinal| > 53`
    /// (the RFC 5545 range) — the caller maps that to the parser's
    /// typed `InvalidValue` error for the whole BYDAY component.
    fn parse_token(token: &str) -> Option<ByDay> {
        if token.len() < 2 {
            return None;
        }
        let (num, code) = token.split_at(token.len() - 2);
        let weekday = Weekday::from_code(code)?;
        if num.is_empty() {
            return Some(ByDay::plain(weekday));
        }
        let ordinal: i32 = num.parse().ok()?;
        if ordinal == 0 || !(-53..=53).contains(&ordinal) {
            return None;
        }
        Some(ByDay::ordinal(weekday, ordinal))
    }
}

impl Serialize for ByDay {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self.ordinal {
            None => self.weekday.serialize(serializer),
            Some(ordinal) => {
                use serde::ser::SerializeStruct;
                let mut st = serializer.serialize_struct("ByDay", 2)?;
                st.serialize_field("weekday", &self.weekday)?;
                st.serialize_field("ordinal", &ordinal)?;
                st.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for ByDay {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<ByDay, D::Error> {
        #[derive(Deserialize)]
        struct ByDayObject {
            weekday: Weekday,
            #[serde(default)]
            ordinal: Option<i32>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum ByDayForm {
            Plain(Weekday),
            Object(ByDayObject),
        }
        match ByDayForm::deserialize(deserializer)? {
            ByDayForm::Plain(weekday) => Ok(ByDay::plain(weekday)),
            ByDayForm::Object(obj) => {
                Ok(ByDay { weekday: obj.weekday, ordinal: obj.ordinal })
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RruleError {
    #[error("RRULE has no FREQ component")]
    MissingFreq,
    #[error("unsupported RRULE FREQ: {0}")]
    UnsupportedFreq(String),
    #[error("unsupported RRULE component in this subset: {0}")]
    UnsupportedComponent(String),
    #[error("invalid value for RRULE component {component}: {value}")]
    InvalidValue { component: String, value: String },
    #[error("RRULE must not carry both COUNT and UNTIL")]
    ConflictingCountUntil,
    #[error("BYDAY is not supported for FREQ=DAILY in this subset (it is supported for WEEKLY, MONTHLY and YEARLY)")]
    BydayWithDaily,
    #[error("ordinal BYDAY is only supported for FREQ=MONTHLY and FREQ=YEARLY in this subset")]
    OrdinalBydayNotMonthlyYearly,
    #[error("BYWEEKNO is only supported for FREQ=YEARLY in this subset")]
    ByweeknoNotYearly,
    #[error("ordinal BYDAY cannot be combined with BYWEEKNO in this subset (BYDAY selects weekdays within the listed weeks, and an ordinal counts within a month or a year, never a week)")]
    ByweeknoWithOrdinalByday,
    #[error("invalid UNTIL timestamp: {0}")]
    InvalidUntil(String),
    #[error("RRULE string is empty")]
    Empty,
}

/// The serde default for [`Recurrence::wkst`] (L-146): the
/// RFC 5545 default week start, Monday.
fn default_wkst() -> Weekday {
    Weekday::Mon
}

/// The serde skip predicate for [`Recurrence::wkst`] (L-146):
/// the default (MO) serializes as NO `wkst` key, so a rule at
/// the default is byte-identical to its pre-L-146 form.
fn wkst_is_default(wkst: &Weekday) -> bool {
    *wkst == Weekday::Mon
}

/// A recurrence rule — EXACTLY this RRULE subset, nothing wider:
///
/// - `FREQ` = DAILY | WEEKLY | MONTHLY | YEARLY | HOURLY |
///   MINUTELY | SECONDLY (required; the sub-daily frequencies
///   are lane L-143 — they step at their unit from DTSTART,
///   across day boundaries, at second precision)
/// - `INTERVAL` >= 1 (default 1)
/// - `COUNT` >= 1, or `UNTIL` (unix seconds, inclusive) — never both
/// - `BYDAY` — for WEEKLY, MONTHLY and YEARLY (never DAILY: at daily
///   granularity BYDAY has no expansion meaning in this model, so it
///   is refused typed rather than silently applied or ignored).
///   Each entry is a [`ByDay`]: a weekday with an optional ordinal.
///   - WEEKLY: plain entries only — the weekdays of each selected
///     week. Ordinal entries are refused ([`RruleError::OrdinalBydayNotMonthlyYearly`]):
///     an ordinal counts within a month or a year, never a week.
///   - MONTHLY: a plain entry selects every such weekday of each
///     selected month; an ordinal entry selects the nth (or
///     nth-from-last) such weekday OF THE MONTH.
///   - YEARLY: a plain entry selects every such weekday of each
///     selected year; an ordinal entry selects the nth (or
///     nth-from-last) such weekday OF THE YEAR — RFC 5545 semantics
///     for ordinal BYDAY when no BYMONTH part is present, so
///     `BYDAY=2TU` with FREQ=YEARLY and no BYMONTH is the second
///     Tuesday of the year, NOT of each month. When BYMONTH IS
///     present the period narrows to each listed month — see the
///     `BYMONTH` bullet below: a plain entry then selects every
///     such weekday WITHIN THE LISTED MONTHS, and an ordinal
///     entry counts WITHIN EACH LISTED MONTH (`BYDAY=2TU` with
///     `BYMONTH=3` is the second Tuesday of March).
///   An ordinal whose position does not exist in a period (a 5th
///   Monday in a month with only four) yields NO occurrence for
///   that period — it is skipped, never clamped to another day,
///   and does not consume COUNT (the same discipline as a month
///   lacking DTSTART's day-of-month, below). Empty BYDAY means:
///   WEEKLY recurs on DTSTART's weekday; MONTHLY/YEARLY repeat on
///   DTSTART's day-of-month / month-day (unless BYMONTHDAY is
///   present — see below).
/// - `BYMONTHDAY` (lane L-141) — a list of month-day values in
///   `-31..=-1` or `1..=31` (0 and `|n| > 31` are refused with the
///   `InvalidValue { component: "BYMONTHDAY" }` family, in the
///   parser AND in [`Recurrence::validate`]). A negative value
///   counts from the month's end: `-1` is the last day of the
///   month. Semantics follow the RFC 5545 §3.3.10 expansion
///   table for the frequencies this subset supports:
///   - MONTHLY: EXPAND — the listed days of each selected month.
///   - YEARLY: EXPAND — BYMONTHDAY applies within every month
///     of each selected year (the listed days of all twelve
///     months), or, when BYMONTH is present (L-142), within the
///     LISTED months only — see the `BYMONTH` bullet below.
///   - WEEKLY: LIMIT — a stepped (BYDAY-selected, or DTSTART-
///     weekday) day survives only when its month-day matches.
///   - DAILY: LIMIT — a stepped day survives only when its
///     month-day matches.
///   A listed day a month does not have (31 in February, 29 in a
///   non-leap February, 31 in April) yields NO occurrence for
///   that month — skipped, never clamped, and (for the expand
///   forms and for limit-filtered steps alike) consuming no
///   COUNT, exactly the invalid-date discipline below.
///   BYDAY × BYMONTHDAY together: at MONTHLY and YEARLY both
///   parts EXPAND in this subset, so the period's day set is the
///   UNION of the BYDAY selection and the BYMONTHDAY selection,
///   deduplicated when a day is selected by both. At WEEKLY,
///   BYDAY expands within the week and BYMONTHDAY then LIMITs
///   that expansion (the RFC table's weekly row).
/// - `BYMONTH` (lane L-142) — a list of month values in `1..=12`
///   (0, 13+, negative and malformed values are refused with the
///   `InvalidValue { component: "BYMONTH" }` family, in the
///   parser AND in [`Recurrence::validate`]). Semantics follow
///   the RFC 5545 §3.3.10 expansion table:
///   - DAILY: LIMIT — a stepped day survives only when its month
///     is listed.
///   - WEEKLY: LIMIT — a stepped (BYDAY-selected, or DTSTART-
///     weekday) day survives only when its month is listed.
///   - MONTHLY: LIMIT — the frequency steps every INTERVAL
///     months exactly as without BYMONTH; a stepped month that
///     is not listed selects NOTHING. Filtered steps and empty
///     periods consume no COUNT, exactly the discipline above,
///     so a MONTHLY rule with `BYMONTH=1` fires only each
///     January (in the stepped phase).
///   - YEARLY: month SELECTION — the stepped year's day set is
///     computed over the listed months only:
///     - with BYMONTHDAY: the listed days of the listed months;
///     - with plain BYDAY: every such weekday within the listed
///       months;
///     - with ordinal BYDAY: the ordinal counts WITHIN EACH
///       LISTED MONTH (the RFC interaction — `BYDAY=2TU` with
///       `BYMONTH=3` is the second Tuesday of March, in each
///       stepped year), NOT within the year; the L-140
///       year-counting applies only when BYMONTH is absent;
///     - with BYDAY × BYMONTHDAY: the L-141 UNION reading
///       applies within the listed months — the period's day
///       set is the union of the (per-listed-month) BYDAY
///       selection and the BYMONTHDAY selection, deduplicated
///       (the recorded deviation's scope narrows with BYMONTH
///       exactly as the selections' scope does);
///     - with neither: DTSTART's day-of-month in each listed
///       month (skipped, never clamped, in a listed month that
///       lacks it).
///   A rule whose DTSTART month is unlisted generates nothing
///   until the first listed month on/after DTSTART, under the
///   existing pre-DTSTART skip discipline (candidates in listed
///   months before DTSTART are likewise skipped, consuming no
///   COUNT).
/// - `BYYEARDAY` (lane L-144) — a list of year-day values in
///   `-366..=-1` or `1..=366` (0 and `|n| > 366` are refused
///   with the `InvalidValue { component: "BYYEARDAY" }` family,
///   in the parser AND in [`Recurrence::validate`]). A negative
///   value counts from the year's end: `-1` is Dec 31. Semantics
///   follow the RFC 5545 §3.3.10 expansion table:
///   - YEARLY: EXPAND — the listed days of each stepped year.
///   - DAILY / WEEKLY / MONTHLY: LIMIT — a stepped candidate
///     survives only when its day-of-year matches a listed
///     value (resolved inside the candidate's own year, so
///     `-1` follows each year's differing length); the
///     sub-daily frequencies (HOURLY / MINUTELY / SECONDLY)
///     take the same LIMIT, exactly as the other day-selection
///     parts do there (the L-143 discipline). Filtered steps
///     consume no COUNT.
///   A listed day a year does not have (`366` in a non-leap
///   year, `-366` in a non-leap year) yields NO occurrence for
///   that year — skipped, never clamped to another day, and
///   consuming no COUNT, exactly the invalid-date discipline.
///   At YEARLY, BYYEARDAY composes with the other EXPAND parts
///   (BYDAY, BYMONTHDAY, BYWEEKNO) by the established UNION
///   reading of this codebase (see the BYDAY × BYMONTHDAY
///   bullet), and BYMONTH LIMITs the union: a yearday falling
///   outside the listed months is excluded.
/// - `BYWEEKNO` (lane L-144) — a list of ISO 8601 week values
///   in `-53..=-1` or `1..=53` (0 and `|n| > 53` are refused
///   with the `InvalidValue { component: "BYWEEKNO" }` family,
///   in the parser AND in [`Recurrence::validate`]). A negative
///   value counts from the year's last ISO week: `-1` is week
///   52 or 53, as the year has. YEARLY only: for any other
///   frequency the part is refused typed with
///   [`RruleError::ByweeknoNotYearly`] — this slice does not
///   approximate the RFC table's LIMIT cells for the other
///   frequencies.
///   - YEARLY: EXPAND — every day of the listed weeks of
///     each stepped year, on WKST-anchored weeks (see the
///     `WKST` bullet below; at the default WKST=MO these are
///     the ISO 8601 weeks of L-144). Week 1 is the first
///     WKST-anchored week with at least four days in the year
///     — equivalently the WKST week containing January 4, and
///     equivalently the week whose fourth day (its majority
///     day) falls in the year; at WKST=MO the fourth day is
///     the week's Thursday, the ISO rule. A week's days
///     belong to the week-year that owns the week, so week 1
///     can begin in the previous Gregorian year (ISO week 1
///     of 2026 begins Dec 29, 2025; Sunday-first week 1 of
///     2027 begins Jan 3, 2027, the Sunday week Dec 27, 2026
///     – Jan 2, 2027 having only two days in 2027 and so
///     belonging to week-year 2026 as its week 52) and the
///     last week can end in the next one (ISO week 53 of
///     2026 ends Jan 3, 2027). A listed week a year does not
///     have (53 in a 52-week year) yields NOTHING for that
///     entry — skipped, never clamped, consuming no COUNT.
///   - BYWEEKNO + BYDAY: within the listed weeks, BYDAY
///     SELECTS the weekdays (the RFC reading when BYWEEKNO
///     is present — `BYWEEKNO=20;BYDAY=MO` is the Monday of
///     week 20), it does NOT union a separate BYDAY expansion
///     into the year's set. Only plain BYDAY entries can
///     select this way: an ordinal entry counts within a
///     month or a year, never a week, so ordinal BYDAY
///     combined with BYWEEKNO is refused typed with
///     [`RruleError::ByweeknoWithOrdinalByday`].
///   - BYWEEKNO + BYMONTH: days of the listed weeks falling
///     outside the listed months are excluded (BYMONTH LIMITs
///     the week expansion, as it limits the whole YEARLY set).
///   - BYWEEKNO + BYMONTHDAY / BYYEARDAY: both parts EXPAND at
///     YEARLY in the RFC table, so the year's set is the UNION
///     of the week expansion (BYDAY-selected, when BYDAY is
///     present) and the BYMONTHDAY / BYYEARDAY expansions —
///     the established union reading of this codebase, stated
///     here rather than silently assumed.
///   WKST interaction (L-146): the weeks above are anchored
///   on the rule's WKST weekday — at the default WKST=MO the
///   numbering is exactly the L-144 ISO numbering (every
///   L-144 BYWEEKNO test passes unmodified); at any other
///   WKST the same ≥4-days rule numbers the WKST-anchored
///   weeks (see the `WKST` bullet below for the algorithm).
///
/// - `BYHOUR` / `BYMINUTE` / `BYSECOND` (lane L-143) — the
///   time-of-day parts: `BYHOUR` values in `0..=23`,
///   `BYMINUTE` / `BYSECOND` values in `0..=59` (60 is NOT
///   accepted — no leap-second value exists in this UTC civil
///   model; out-of-range and malformed values are refused with
///   the `InvalidValue` family in the parser AND in
///   [`Recurrence::validate`]). Semantics follow the RFC 5545
///   §3.3.10 expansion table for every frequency in the subset:
///   - BYSECOND: EXPAND for MINUTELY and coarser; LIMIT for
///     SECONDLY.
///   - BYMINUTE: EXPAND for HOURLY and coarser; LIMIT for
///     MINUTELY and SECONDLY.
///   - BYHOUR: EXPAND for DAILY and coarser; LIMIT for HOURLY,
///     MINUTELY and SECONDLY.
///   For the day-based frequencies the generator's existing
///   engine selects DAYS exactly as before, and a time-of-day
///   stage then expands within each selected day: the day's
///   occurrence times are the cartesian product of the listed
///   hours × minutes × seconds, where a part that is ABSENT
///   contributes DTSTART's own component (so
///   `FREQ=DAILY;BYHOUR=9,17` from a 09:30:15 DTSTART fires at
///   09:30:15 and 17:30:15 each day). For the sub-daily
///   frequencies the generator steps at the frequency's unit
///   from DTSTART; EXPAND parts multiply within the stepped
///   period (an HOURLY step with `BYMINUTE=0,30` yields both
///   minutes of that hour), LIMIT parts filter stepped
///   candidates, and absent parts inherit DTSTART's components
///   exactly as in the day-based stage. Expanded candidates
///   earlier than DTSTART itself (e.g. an HOURLY rule whose
///   first hour expands to a minute before DTSTART's) are
///   skipped without consuming COUNT — the standing
///   pre-DTSTART discipline. The day-selection parts combine
///   with the time parts by composition: BYDAY / BYMONTHDAY /
///   BYMONTH select or limit DAYS as documented above (for
///   sub-daily frequencies they are LIMITs, per the RFC table;
///   plain BYDAY entries only — ordinals stay MONTHLY/YEARLY),
///   and the time stage then expands within each selected day.
/// - `BYSETPOS` (lane L-145) — a list of position values in
///   `-366..=-1` or `1..=366` (0 and `|n| > 366` are refused
///   with the `InvalidValue { component: "BYSETPOS" }` family,
///   in the parser AND in [`Recurrence::validate`]). BYSETPOS
///   is a SELECTION over each frequency period's fully
///   expanded occurrence set — it expands and limits nothing
///   itself. The period is the frequency's own stepped period:
///   a month for MONTHLY, a year for YEARLY, a (WKST-anchored,
///   L-146) week for WEEKLY, a day for DAILY, and the stepped
///   hour / minute / second for HOURLY / MINUTELY / SECONDLY.
///   Within each period, the period's set is every occurrence
///   the OTHER parts produce for that period — all expansions
///   and limits applied, including the L-143 time-of-day
///   expansion — in chronological order, deduplicated.
///   Positions are 1-based from the start of that set;
///   negative positions count from its end (`-1` is the
///   period's last occurrence). The selected occurrences,
///   deduplicated and chronological, are the period's output —
///   so `FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1` is the
///   last weekday of each month. A position outside the
///   period's set yields NOTHING for that period — it is
///   skipped, never clamped to another occurrence.
///   Composition order (each joint pinned by a named test):
///   - COUNT counts the POST-BYSETPOS occurrences: selection
///     happens during generation, before counting, and EXDATE
///     still removes by timestamp AFTER counting (the
///     established COUNT-pre-EXDATE discipline, now over the
///     selected set — an EXDATEd selected occurrence consumes
///     COUNT and selects no replacement).
///   - UNTIL bounds the SELECTED occurrences (a selected
///     occurrence past UNTIL ends generation, as before).
///   - DTSTART mid-period: positions count over the period's
///     FULL expanded set, including candidates earlier than
///     DTSTART in the first period; a selected candidate
///     earlier than DTSTART is then dropped by the standing
///     pre-DTSTART skip, consuming no COUNT (so a MONTHLY
///     `BYSETPOS=1` rule starting mid-month yields NOTHING for
///     that first month — its first position is the month's
///     first occurrence, which precedes DTSTART). This
///     full-set reading is also the one under which series
///     split preserves union-of-expansions: a split tail
///     recomputes its first (split) period's full set and the
///     pre-DTSTART skip drops its already-headed selections.
///   - The step cap: buffering consumes the same stepped
///     periods under the same 100,000-step cap; when the cap
///     ends the underlying stream mid-period, the partial
///     period's set is selected over and emitted, and
///     generation then ends — the same end-of-generation
///     outcome (termination, no error channel) as a rule
///     without BYSETPOS.
///   BYSETPOS with NO other BYxxx part: RFC 5545 says the part
///   MUST be used in conjunction with another BYxxx part. This
///   subset ACCEPTS it instead of refusing: the period set is
///   then exactly what DTSTART-stepping (plus any time-of-day
///   expansion) produces — for a bare MONTHLY rule the
///   singleton {DTSTART's day-of-month} per stepped month, so
///   `BYSETPOS=1` and `BYSETPOS=-1` both select it and
///   `BYSETPOS=2` yields nothing. The reading is total at
///   every frequency and preserves the split discipline, so
///   no form is left ambiguous or approximated.
/// - `WKST` (lane L-146) — the week-start weekday, one of
///   MO/TU/WE/TH/FR/SA/SU (an invalid token is refused with
///   the `InvalidValue { component: "WKST" }` family in the
///   parser; on a programmatic rule the value is a [`Weekday`],
///   so no invalid value is representable and `validate` has
///   nothing further to refuse). Default MO (the RFC 5545
///   default): a rule with WKST absent or `WKST=MO` behaves
///   exactly as before this slice. WKST has exactly the two
///   semantic effects RFC 5545 gives it:
///   - WEEKLY frequency: the week period starts on WKST. The
///     week containing DTSTART is the WKST-anchored week
///     (starting on the most recent WKST weekday on or before
///     DTSTART); BYDAY candidates are the selected weekdays
///     within each stepped WKST week, in WKST-week order; and
///     INTERVAL stepping is phased on that anchor week, so an
///     `INTERVAL=2` rule's stepped weeks — and therefore its
///     occurrence set — can differ between WKST values (the
///     L-146 tests pin a Sunday-DTSTART case whose Mondays
///     land on opposite phases under WKST=SU vs WKST=MO).
///     BYSETPOS over WEEKLY groups by the same stepped
///     WKST week (the generator's step IS the WKST week after
///     this slice), so its period set is the WKST week's set.
///   - BYWEEKNO: week numbering is computed on WKST-anchored
///     weeks by the ≥4-days rule — week 1 of a week-year is
///     the first WKST-anchored week with at least four days
///     in that year; equivalently, a week's week-year is the
///     Gregorian year of the week's fourth day (its majority
///     day, week start + 3), and week 1 is the WKST week
///     containing January 4 of the week-year. At WKST=MO the
///     fourth day is the week's Thursday and the rule reduces
///     to the ISO 8601 numbering L-144 implemented. Negative
///     BYWEEKNO values count from the year's last
///     WKST-anchored week under the same definition.
///   WKST has NO other effect in this model: it does not
///   shift MONTHLY/YEARLY BYDAY periods, the sub-daily
///   engines, or any LIMIT part (a candidate's weekday
///   identity is WKST-independent).
/// - Sub-daily runaway discipline (L-143): generation is
///   bounded by the same three bounds as day rules — the
///   `expand` window (generation stops at the window end),
///   COUNT / UNTIL termination, and the generator's step cap
///   (100,000 steps; a sub-daily step is one stepped period).
///   Hitting the cap ends generation exactly as it does for
///   day rules (the generator yields nothing further; there is
///   no typed error channel in `expand`, and `split_series`
///   reports a split point past the cap as
///   `InvalidSplitPoint`, again as for day rules) — a SECONDLY
///   rule over any window therefore always terminates.
///
/// Monthly/yearly rules WITHOUT BYDAY or BYMONTHDAY repeat on
/// DTSTART's day-of-month / month-day (within the BYMONTH-listed
/// months, when BYMONTH is present); months lacking that day
/// are skipped and do NOT consume COUNT (the RFC 5545 treatment
/// of invalid generated dates). Anything outside this subset
/// (DST-correct recurrence, …) fails parsing with
/// a typed [`RruleError`] — never a silent approximation.
/// (RECURRENCE-ID detached edits are not an RRULE matter at all:
/// they are modeled as [`Event::overrides`], lane L-147.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recurrence {
    pub freq: Freq,
    pub interval: u32,
    pub count: Option<u32>,
    /// Inclusive last occurrence start, unix seconds.
    pub until: Option<i64>,
    /// BYDAY entries for WEEKLY / MONTHLY / YEARLY (see the type
    /// docs); empty = DTSTART's weekday / day-of-month rule.
    pub byday: Vec<ByDay>,
    /// BYMONTHDAY values (L-141): each in `-31..=-1` or `1..=31`,
    /// negative counting from the month's end. Stored in canonical
    /// order (signed ascending, deduplicated — see
    /// [`Recurrence::to_rrule_string`]).
    ///
    /// Persistence shape (the L-140 precedent): serde-default +
    /// skip-if-empty, so a rule persisted before this field
    /// existed (JSON with no `bymonthday` key) loads with an empty
    /// list, and a rule with an empty list serializes WITHOUT the
    /// key — byte-identical to the pre-L-141 form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bymonthday: Vec<i32>,
    /// BYYEARDAY values (L-144): each in `-366..=-1` or
    /// `1..=366`, negative counting from the year's end. Stored
    /// in canonical order (signed ascending, deduplicated — see
    /// [`Recurrence::to_rrule_string`]).
    ///
    /// Persistence shape (the L-141/L-142 precedent):
    /// serde-default + skip-if-empty, so a rule persisted before
    /// this field existed (JSON with no `byyearday` key) loads
    /// with an empty list, and a rule with an empty list
    /// serializes WITHOUT the key — byte-identical to the
    /// pre-L-144 form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byyearday: Vec<i32>,
    /// BYWEEKNO values (L-144): each in `-53..=-1` or `1..=53`,
    /// negative counting from the ISO week-year's last week.
    /// Stored in canonical order (signed ascending,
    /// deduplicated — see [`Recurrence::to_rrule_string`]).
    /// Same persistence discipline as
    /// [`Recurrence::byyearday`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byweekno: Vec<i32>,
    /// BYMONTH values (L-142): each in `1..=12`. Stored in
    /// canonical order (ascending, deduplicated — see
    /// [`Recurrence::to_rrule_string`]). The field is signed for
    /// the same reason `bymonthday` is: a programmatic rule can
    /// carry an out-of-range value (0, 13+, negative) and
    /// [`Recurrence::validate`] must be able to refuse it with
    /// the `InvalidValue { component: "BYMONTH" }` family.
    ///
    /// Persistence shape (the L-140/L-141 precedent): serde-default
    /// + skip-if-empty, so a rule persisted before this field
    /// existed (JSON with no `bymonth` key) loads with an empty
    /// list, and a rule with an empty list serializes WITHOUT the
    /// key — byte-identical to the pre-L-142 form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bymonth: Vec<i32>,
    /// BYHOUR values (L-143): each in `0..=23`. Stored in
    /// canonical order (ascending, deduplicated — see
    /// [`Recurrence::to_rrule_string`]). Signed for the same
    /// reason `bymonth` is: a programmatic rule can carry an
    /// out-of-range value and [`Recurrence::validate`] must be
    /// able to refuse it with the `InvalidValue` family.
    ///
    /// Persistence shape (the L-141/L-142 precedent):
    /// serde-default + skip-if-empty, so a rule persisted before
    /// this field existed loads with an empty list, and a rule
    /// with an empty list serializes WITHOUT the key —
    /// byte-identical to the pre-L-143 form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byhour: Vec<i32>,
    /// BYMINUTE values (L-143): each in `0..=59` (60, the
    /// leap-second value, is refused). Same storage and
    /// persistence discipline as [`Recurrence::byhour`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byminute: Vec<i32>,
    /// BYSECOND values (L-143): each in `0..=59` (60, the
    /// leap-second value, is refused). Same storage and
    /// persistence discipline as [`Recurrence::byhour`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bysecond: Vec<i32>,
    /// BYSETPOS values (L-145): each in `-366..=-1` or
    /// `1..=366`, negative counting from the period set's end.
    /// Stored in canonical order (signed ascending,
    /// deduplicated — see [`Recurrence::to_rrule_string`]).
    /// Same persistence discipline as
    /// [`Recurrence::byyearday`]: serde-default + skip-if-empty,
    /// so a rule persisted before this field existed (JSON with
    /// no `bysetpos` key) loads with an empty list, and a rule
    /// with an empty list serializes WITHOUT the key —
    /// byte-identical to the pre-L-145 form. Declared last so
    /// the field order of every pre-L-145 shape is untouched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bysetpos: Vec<i32>,
    /// WKST (L-146): the week-start weekday (see the type docs
    /// for its two effects — WEEKLY anchoring and BYWEEKNO
    /// numbering). The RFC 5545 default is MO.
    ///
    /// Persistence shape (the L-141/L-142 precedent, adapted to
    /// a scalar default): serde-default (MO) +
    /// skip-serializing-if-default, so a rule persisted before
    /// this field existed (JSON with no `wkst` key) loads as
    /// MO, and a rule with `wkst` = MO serializes WITHOUT the
    /// key — byte-identical to the pre-L-146 form. Declared
    /// last so the field order of every pre-L-146 shape is
    /// untouched.
    #[serde(default = "default_wkst", skip_serializing_if = "wkst_is_default")]
    pub wkst: Weekday,
}

impl Recurrence {
    pub fn new(freq: Freq) -> Recurrence {
        Recurrence {
            freq,
            interval: 1,
            count: None,
            until: None,
            byday: Vec::new(),
            bymonthday: Vec::new(),
            byyearday: Vec::new(),
            byweekno: Vec::new(),
            bymonth: Vec::new(),
            byhour: Vec::new(),
            byminute: Vec::new(),
            bysecond: Vec::new(),
            bysetpos: Vec::new(),
            wkst: Weekday::Mon,
        }
    }

    /// Enforce the subset's invariants on a programmatically built rule
    /// (the parser enforces them too; the store calls this on every
    /// write so no path admits an out-of-subset rule).
    pub fn validate(&self) -> std::result::Result<(), RruleError> {
        if self.interval == 0 {
            return Err(RruleError::InvalidValue {
                component: "INTERVAL".to_string(),
                value: "0".to_string(),
            });
        }
        if self.count == Some(0) {
            return Err(RruleError::InvalidValue {
                component: "COUNT".to_string(),
                value: "0".to_string(),
            });
        }
        if self.count.is_some() && self.until.is_some() {
            return Err(RruleError::ConflictingCountUntil);
        }
        // BYDAY invariants (L-140): every ordinal must be a legal
        // RFC 5545 ordinal (nonzero, |n| <= 53) — the parser enforces
        // this on tokens, and validate enforces it on programmatic
        // rules so no path admits an out-of-range ordinal.
        for entry in &self.byday {
            if let Some(n) = entry.ordinal {
                if n == 0 || !(-53..=53).contains(&n) {
                    return Err(RruleError::InvalidValue {
                        component: "BYDAY".to_string(),
                        value: entry.token(),
                    });
                }
            }
        }
        // Ordinal entries are meaningful only for MONTHLY / YEARLY.
        // This check precedes the DAILY check, so a DAILY rule with
        // an ordinal entry reports the ordinal refusal.
        if self.byday.iter().any(|e| e.ordinal.is_some())
            && !matches!(self.freq, Freq::Monthly | Freq::Yearly)
        {
            return Err(RruleError::OrdinalBydayNotMonthlyYearly);
        }
        if !self.byday.is_empty() && self.freq == Freq::Daily {
            return Err(RruleError::BydayWithDaily);
        }
        // BYMONTHDAY invariants (L-141): every value must be a
        // legal RFC 5545 month-day — nonzero, |n| <= 31 — enforced
        // here on programmatic rules exactly as the parser
        // enforces it on tokens. BYMONTHDAY is supported for all
        // four frequencies (expand MONTHLY/YEARLY, limit
        // DAILY/WEEKLY), so there is no frequency refusal.
        for value in &self.bymonthday {
            if *value == 0 || !(-31..=31).contains(value) {
                return Err(RruleError::InvalidValue {
                    component: "BYMONTHDAY".to_string(),
                    value: value.to_string(),
                });
            }
        }
        // BYYEARDAY invariants (L-144): every value must be a
        // legal RFC 5545 year-day — nonzero, |n| <= 366 —
        // enforced here on programmatic rules exactly as the
        // parser enforces it on tokens. BYYEARDAY is supported
        // for every frequency (expand YEARLY, limit elsewhere),
        // so there is no frequency refusal.
        for value in &self.byyearday {
            if *value == 0 || !(-366..=366).contains(value) {
                return Err(RruleError::InvalidValue {
                    component: "BYYEARDAY".to_string(),
                    value: value.to_string(),
                });
            }
        }
        // BYWEEKNO invariants (L-144): every value must be a
        // legal RFC 5545 week number — nonzero, |n| <= 53 —
        // enforced here exactly as the parser enforces it.
        for value in &self.byweekno {
            if *value == 0 || !(-53..=53).contains(value) {
                return Err(RruleError::InvalidValue {
                    component: "BYWEEKNO".to_string(),
                    value: value.to_string(),
                });
            }
        }
        // BYWEEKNO is YEARLY-only in this subset (see the type
        // docs): any other frequency refuses typed rather than
        // approximating the RFC table's LIMIT cells.
        if !self.byweekno.is_empty() && self.freq != Freq::Yearly {
            return Err(RruleError::ByweeknoNotYearly);
        }
        // With BYWEEKNO present, BYDAY selects weekdays WITHIN
        // the listed weeks; an ordinal entry counts within a
        // month or a year, never a week, so the combination
        // refuses typed.
        if !self.byweekno.is_empty() && self.byday.iter().any(|e| e.ordinal.is_some()) {
            return Err(RruleError::ByweeknoWithOrdinalByday);
        }
        // BYMONTH invariants (L-142): every value must be a legal
        // RFC 5545 month — in `1..=12` — enforced here on
        // programmatic rules exactly as the parser enforces it on
        // tokens. BYMONTH is supported for all four frequencies
        // (limit DAILY/WEEKLY/MONTHLY, month selection YEARLY),
        // so there is no frequency refusal.
        for value in &self.bymonth {
            if !(1..=12).contains(value) {
                return Err(RruleError::InvalidValue {
                    component: "BYMONTH".to_string(),
                    value: value.to_string(),
                });
            }
        }
        // BYHOUR / BYMINUTE / BYSECOND invariants (L-143): every
        // value must be a legal RFC 5545 time component —
        // BYHOUR in `0..=23`, BYMINUTE / BYSECOND in `0..=59`
        // (60 is refused: no leap-second value exists in this
        // model) — enforced here on programmatic rules exactly
        // as the parser enforces it on tokens. The BY-time parts
        // are supported for every frequency (expand or limit per
        // the RFC table — see the type docs), so there is no
        // frequency refusal.
        for value in &self.byhour {
            if !(0..=23).contains(value) {
                return Err(RruleError::InvalidValue {
                    component: "BYHOUR".to_string(),
                    value: value.to_string(),
                });
            }
        }
        for value in &self.byminute {
            if !(0..=59).contains(value) {
                return Err(RruleError::InvalidValue {
                    component: "BYMINUTE".to_string(),
                    value: value.to_string(),
                });
            }
        }
        for value in &self.bysecond {
            if !(0..=59).contains(value) {
                return Err(RruleError::InvalidValue {
                    component: "BYSECOND".to_string(),
                    value: value.to_string(),
                });
            }
        }
        // BYSETPOS invariants (L-145): every value must be a
        // legal RFC 5545 set position — nonzero, |n| <= 366 —
        // enforced here on programmatic rules exactly as the
        // parser enforces it on tokens. BYSETPOS is supported
        // for every frequency (a selection over the period set),
        // so there is no frequency refusal, and no
        // other-BYxxx-presence refusal either: a bare rule's
        // period set is the DTSTART-stepped set (see the type
        // docs for the accepted reading).
        for value in &self.bysetpos {
            if *value == 0 || !(-366..=366).contains(value) {
                return Err(RruleError::InvalidValue {
                    component: "BYSETPOS".to_string(),
                    value: value.to_string(),
                });
            }
        }
        // WKST (L-146): no invariant to enforce here — the
        // field is a Weekday, so every representable value is
        // a legal RFC 5545 week start by construction. The
        // InvalidValue { component: "WKST" } family lives in
        // the parser, where an invalid TOKEN can occur.
        Ok(())
    }

    /// Parse the RRULE string form of exactly the documented subset.
    /// An optional leading `RRULE:` is accepted. Component order in the
    /// string does not matter; unknown components are rejected.
    pub fn parse_rrule(input: &str) -> std::result::Result<Recurrence, RruleError> {
        let body = input.trim();
        let body = body.strip_prefix("RRULE:").unwrap_or(body).trim();
        if body.is_empty() {
            return Err(RruleError::Empty);
        }
        let mut freq: Option<Freq> = None;
        let mut interval: u32 = 1;
        let mut count: Option<u32> = None;
        let mut until: Option<i64> = None;
        let mut byday: Vec<ByDay> = Vec::new();
        let mut bymonthday: Vec<i32> = Vec::new();
        let mut byyearday: Vec<i32> = Vec::new();
        let mut byweekno: Vec<i32> = Vec::new();
        let mut bymonth: Vec<i32> = Vec::new();
        let mut byhour: Vec<i32> = Vec::new();
        let mut byminute: Vec<i32> = Vec::new();
        let mut bysecond: Vec<i32> = Vec::new();
        let mut bysetpos: Vec<i32> = Vec::new();
        let mut wkst: Weekday = Weekday::Mon;
        for part in body.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| RruleError::InvalidValue {
                    component: part.to_string(),
                    value: String::new(),
                })?;
            let key = key.trim().to_ascii_uppercase();
            let value = value.trim();
            match key.as_str() {
                "FREQ" => {
                    freq = Some(match value.to_ascii_uppercase().as_str() {
                        "DAILY" => Freq::Daily,
                        "WEEKLY" => Freq::Weekly,
                        "MONTHLY" => Freq::Monthly,
                        "YEARLY" => Freq::Yearly,
                        "HOURLY" => Freq::Hourly,
                        "MINUTELY" => Freq::Minutely,
                        "SECONDLY" => Freq::Secondly,
                        other => return Err(RruleError::UnsupportedFreq(other.to_string())),
                    });
                }
                "INTERVAL" => {
                    interval = value.parse::<u32>().map_err(|_| RruleError::InvalidValue {
                        component: "INTERVAL".to_string(),
                        value: value.to_string(),
                    })?;
                }
                "COUNT" => {
                    count = Some(value.parse::<u32>().map_err(|_| RruleError::InvalidValue {
                        component: "COUNT".to_string(),
                        value: value.to_string(),
                    })?);
                }
                "UNTIL" => {
                    until = Some(parse_until(value)?);
                }
                "BYDAY" => {
                    for code in value.split(',') {
                        let code = code.trim().to_ascii_uppercase();
                        let day = ByDay::parse_token(&code).ok_or_else(|| {
                            RruleError::InvalidValue {
                                component: "BYDAY".to_string(),
                                value: code.clone(),
                            }
                        })?;
                        if !byday.contains(&day) {
                            byday.push(day);
                        }
                    }
                }
                "BYMONTHDAY" => {
                    for token in value.split(',') {
                        let token = token.trim();
                        let parsed = token.parse::<i32>().ok().filter(|n| {
                            *n != 0 && (-31..=31).contains(n)
                        });
                        let day = parsed.ok_or_else(|| RruleError::InvalidValue {
                            component: "BYMONTHDAY".to_string(),
                            value: token.to_string(),
                        })?;
                        if !bymonthday.contains(&day) {
                            bymonthday.push(day);
                        }
                    }
                }
                // BYYEARDAY / BYWEEKNO (L-144): values validated
                // against their RFC ranges here (0 and out-of-range
                // are the InvalidValue family) and again in
                // validate() for programmatic rules; the BYWEEKNO
                // frequency and ordinal-BYDAY refusals live in
                // validate(), which parse_rrule calls below.
                "BYYEARDAY" => {
                    for token in value.split(',') {
                        let token = token.trim();
                        let parsed = token.parse::<i32>().ok().filter(|n| {
                            *n != 0 && (-366..=366).contains(n)
                        });
                        let day = parsed.ok_or_else(|| RruleError::InvalidValue {
                            component: "BYYEARDAY".to_string(),
                            value: token.to_string(),
                        })?;
                        if !byyearday.contains(&day) {
                            byyearday.push(day);
                        }
                    }
                }
                "BYWEEKNO" => {
                    for token in value.split(',') {
                        let token = token.trim();
                        let parsed = token.parse::<i32>().ok().filter(|n| {
                            *n != 0 && (-53..=53).contains(n)
                        });
                        let week = parsed.ok_or_else(|| RruleError::InvalidValue {
                            component: "BYWEEKNO".to_string(),
                            value: token.to_string(),
                        })?;
                        if !byweekno.contains(&week) {
                            byweekno.push(week);
                        }
                    }
                }
                "BYMONTH" => {
                    for token in value.split(',') {
                        let token = token.trim();
                        let parsed = token
                            .parse::<i32>()
                            .ok()
                            .filter(|n| (1..=12).contains(n));
                        let month = parsed.ok_or_else(|| RruleError::InvalidValue {
                            component: "BYMONTH".to_string(),
                            value: token.to_string(),
                        })?;
                        if !bymonth.contains(&month) {
                            bymonth.push(month);
                        }
                    }
                }
                // BYHOUR / BYMINUTE / BYSECOND (L-143): values
                // validated against their RFC ranges here (60 is
                // refused for BYMINUTE/BYSECOND — no leap second)
                // and again in validate() for programmatic rules.
                "BYHOUR" => {
                    for token in value.split(',') {
                        let token = token.trim();
                        let parsed = token
                            .parse::<i32>()
                            .ok()
                            .filter(|n| (0..=23).contains(n));
                        let hour = parsed.ok_or_else(|| RruleError::InvalidValue {
                            component: "BYHOUR".to_string(),
                            value: token.to_string(),
                        })?;
                        if !byhour.contains(&hour) {
                            byhour.push(hour);
                        }
                    }
                }
                "BYMINUTE" => {
                    for token in value.split(',') {
                        let token = token.trim();
                        let parsed = token
                            .parse::<i32>()
                            .ok()
                            .filter(|n| (0..=59).contains(n));
                        let minute = parsed.ok_or_else(|| RruleError::InvalidValue {
                            component: "BYMINUTE".to_string(),
                            value: token.to_string(),
                        })?;
                        if !byminute.contains(&minute) {
                            byminute.push(minute);
                        }
                    }
                }
                "BYSECOND" => {
                    for token in value.split(',') {
                        let token = token.trim();
                        let parsed = token
                            .parse::<i32>()
                            .ok()
                            .filter(|n| (0..=59).contains(n));
                        let second = parsed.ok_or_else(|| RruleError::InvalidValue {
                            component: "BYSECOND".to_string(),
                            value: token.to_string(),
                        })?;
                        if !bysecond.contains(&second) {
                            bysecond.push(second);
                        }
                    }
                }
                // BYSETPOS (L-145): values validated against the
                // RFC range here (0 and |n| > 366 are the
                // InvalidValue family) and again in validate()
                // for programmatic rules.
                "BYSETPOS" => {
                    for token in value.split(',') {
                        let token = token.trim();
                        let parsed = token.parse::<i32>().ok().filter(|n| {
                            *n != 0 && (-366..=366).contains(n)
                        });
                        let pos = parsed.ok_or_else(|| RruleError::InvalidValue {
                            component: "BYSETPOS".to_string(),
                            value: token.to_string(),
                        })?;
                        if !bysetpos.contains(&pos) {
                            bysetpos.push(pos);
                        }
                    }
                }
                // WKST (L-146): a single weekday code. An
                // invalid token — a bad code, a list, a number —
                // is the InvalidValue family for the WKST
                // component, exactly as the other parts' invalid
                // tokens are for theirs.
                "WKST" => {
                    let code = value.to_ascii_uppercase();
                    wkst = Weekday::from_code(&code).ok_or_else(|| RruleError::InvalidValue {
                        component: "WKST".to_string(),
                        value: value.to_string(),
                    })?;
                }
                other => return Err(RruleError::UnsupportedComponent(other.to_string())),
            }
        }
        let freq = freq.ok_or(RruleError::MissingFreq)?;
        byday.sort_by_key(|d| d.sort_key());
        bymonthday.sort_unstable();
        bymonthday.dedup();
        byyearday.sort_unstable();
        byyearday.dedup();
        byweekno.sort_unstable();
        byweekno.dedup();
        bymonth.sort_unstable();
        bymonth.dedup();
        byhour.sort_unstable();
        byhour.dedup();
        byminute.sort_unstable();
        byminute.dedup();
        bysecond.sort_unstable();
        bysecond.dedup();
        bysetpos.sort_unstable();
        bysetpos.dedup();
        let rec = Recurrence {
            freq,
            interval,
            count,
            until,
            byday,
            bymonthday,
            byyearday,
            byweekno,
            bymonth,
            byhour,
            byminute,
            bysecond,
            bysetpos,
            wkst,
        };
        rec.validate()?;
        Ok(rec)
    }

    /// The canonical RRULE string form: FREQ, then INTERVAL (when not
    /// 1), then COUNT or UNTIL, then BYDAY in canonical BYDAY order:
    /// weekday Monday-first, a plain entry before ordinal entries of
    /// the same weekday, then ordinals ascending (so `MO,1MO,2TU,-1FR`
    /// is canonical and plain-only lists render byte-identically to
    /// the pre-L-140 Monday-first form), then BYMONTHDAY (L-141) in
    /// signed ascending order, deduplicated (`-1,1,15`). BYMONTHDAY
    /// sits AFTER BYDAY: that is their relative order in the RFC
    /// 5545 §3.3.10 grammar (BYDAY precedes BYMONTHDAY), and the
    /// pre-existing parts keep their established positions, so a
    /// rule without BYMONTHDAY renders byte-identically to before
    /// this slice. BYMONTH (L-142) follows BYMONTHDAY, in
    /// ascending order, deduplicated (`1,3,12`): that is its
    /// position after BYMONTHDAY in the same RFC grammar, and
    /// the pre-existing parts again keep their positions, so a
    /// rule without BYMONTH renders byte-identically to before
    /// this slice. BYYEARDAY and BYWEEKNO (L-144) slot in
    /// BETWEEN BYMONTHDAY and BYMONTH, in that relative order —
    /// their position in the same RFC grammar (…BYMONTHDAY,
    /// BYYEARDAY, BYWEEKNO, BYMONTH…) — each in signed ascending
    /// order, deduplicated (the BYMONTHDAY signed-order
    /// discipline); the pre-existing parts keep their positions,
    /// so a rule without the new parts renders byte-identically
    /// to before this slice. BYSECOND / BYMINUTE / BYHOUR (L-143) slot in
    /// AFTER COUNT/UNTIL and BEFORE BYDAY, in that relative
    /// order — their position ahead of BYDAY in the RFC 5545
    /// §3.3.10 grammar — each ascending and deduplicated; the
    /// pre-existing parts keep their established positions, so a
    /// rule without the BY-time parts renders byte-identically
    /// to before this slice. BYSETPOS (L-145) renders after
    /// BYMONTH — its position at the end of the BY parts
    /// in the same RFC grammar — in signed ascending order,
    /// deduplicated (the BYMONTHDAY signed-order discipline);
    /// the pre-existing parts keep their positions, so a rule
    /// without BYSETPOS renders byte-identically to before this
    /// slice. WKST (L-146) renders LAST of all — after
    /// BYSETPOS, its position at the end of the RFC 5545
    /// §3.3.10 grammar — and ONLY when it is not the default
    /// MO (the canonical form omits defaults throughout this
    /// codebase: INTERVAL=1 and an absent COUNT/UNTIL are
    /// likewise omitted), so a rule at the default renders
    /// byte-identically to before this slice and `WKST=MO` in
    /// an input string canonicalizes away. Used in the ETag canonical
    /// serialization, where determinism matters.
    pub fn to_rrule_string(&self) -> String {
        let freq = match self.freq {
            Freq::Daily => "DAILY",
            Freq::Weekly => "WEEKLY",
            Freq::Monthly => "MONTHLY",
            Freq::Yearly => "YEARLY",
            Freq::Hourly => "HOURLY",
            Freq::Minutely => "MINUTELY",
            Freq::Secondly => "SECONDLY",
        };
        let mut out = format!("FREQ={freq}");
        if self.interval != 1 {
            out.push_str(&format!(";INTERVAL={}", self.interval));
        }
        if let Some(count) = self.count {
            out.push_str(&format!(";COUNT={count}"));
        }
        if let Some(until) = self.until {
            out.push_str(&format!(";UNTIL={}", format_until(until)));
        }
        if !self.bysecond.is_empty() {
            let mut values = self.bysecond.clone();
            values.sort_unstable();
            values.dedup();
            let codes: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            out.push_str(&format!(";BYSECOND={}", codes.join(",")));
        }
        if !self.byminute.is_empty() {
            let mut values = self.byminute.clone();
            values.sort_unstable();
            values.dedup();
            let codes: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            out.push_str(&format!(";BYMINUTE={}", codes.join(",")));
        }
        if !self.byhour.is_empty() {
            let mut values = self.byhour.clone();
            values.sort_unstable();
            values.dedup();
            let codes: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            out.push_str(&format!(";BYHOUR={}", codes.join(",")));
        }
        if !self.byday.is_empty() {
            let mut days = self.byday.clone();
            days.sort_by_key(|d| d.sort_key());
            let codes: Vec<String> = days.iter().map(|d| d.token()).collect();
            out.push_str(&format!(";BYDAY={}", codes.join(",")));
        }
        if !self.bymonthday.is_empty() {
            let mut values = self.bymonthday.clone();
            values.sort_unstable();
            values.dedup();
            let codes: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            out.push_str(&format!(";BYMONTHDAY={}", codes.join(",")));
        }
        if !self.byyearday.is_empty() {
            let mut values = self.byyearday.clone();
            values.sort_unstable();
            values.dedup();
            let codes: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            out.push_str(&format!(";BYYEARDAY={}", codes.join(",")));
        }
        if !self.byweekno.is_empty() {
            let mut values = self.byweekno.clone();
            values.sort_unstable();
            values.dedup();
            let codes: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            out.push_str(&format!(";BYWEEKNO={}", codes.join(",")));
        }
        if !self.bymonth.is_empty() {
            let mut values = self.bymonth.clone();
            values.sort_unstable();
            values.dedup();
            let codes: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            out.push_str(&format!(";BYMONTH={}", codes.join(",")));
        }
        if !self.bysetpos.is_empty() {
            let mut values = self.bysetpos.clone();
            values.sort_unstable();
            values.dedup();
            let codes: Vec<String> = values.iter().map(|v| v.to_string()).collect();
            out.push_str(&format!(";BYSETPOS={}", codes.join(",")));
        }
        // WKST (L-146): last, and only when non-default — see
        // the doc comment above.
        if self.wkst != Weekday::Mon {
            out.push_str(&format!(";WKST={}", self.wkst.code()));
        }
        out
    }
}

/// Parse an UNTIL value: `YYYYMMDD`, or `YYYYMMDDTHHMMSS` with an
/// optional trailing `Z` (all values are UTC in this core).
fn parse_until(value: &str) -> std::result::Result<i64, RruleError> {
    let v = value.strip_suffix('Z').unwrap_or(value);
    let bad = || RruleError::InvalidUntil(value.to_string());
    let digits = |s: &str| -> Option<i64> {
        if s.chars().all(|c| c.is_ascii_digit()) {
            s.parse::<i64>().ok()
        } else {
            None
        }
    };
    let (date, time) = match v.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (v, None),
    };
    if date.len() != 8 {
        return Err(bad());
    }
    let year = digits(&date[0..4]).ok_or_else(bad)?;
    let month = digits(&date[4..6]).ok_or_else(bad)? as u32;
    let day = digits(&date[6..8]).ok_or_else(bad)? as u32;
    let (hh, mm, ss) = match time {
        None => (0, 0, 0),
        Some(t) => {
            if t.len() != 6 {
                return Err(bad());
            }
            (
                digits(&t[0..2]).ok_or_else(bad)?,
                digits(&t[2..4]).ok_or_else(bad)?,
                digits(&t[4..6]).ok_or_else(bad)?,
            )
        }
    };
    unix_from_civil(year, month, day, hh, mm, ss).ok_or_else(bad)
}

/// Format a unix timestamp as `YYYYMMDDTHHMMSSZ` (UTC).
fn format_until(ts: i64) -> String {
    let days = ts.div_euclid(SECS_PER_DAY);
    let secs = ts.rem_euclid(SECS_PER_DAY);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// ---------------------------------------------------------------------------
// Expansion, reminders, free/busy (C-4, C-5)
// ---------------------------------------------------------------------------

/// One materialized occurrence of an event inside a window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Occurrence {
    pub event_id: EventId,
    pub start: i64,
    pub end: i64,
    /// The GENERATED occurrence start this occurrence came from
    /// (L-147): `Some` for every occurrence of a recurring event,
    /// `None` for a non-recurring event's single occurrence. For
    /// an unmodified instance it equals `start`; for a detached
    /// (overridden) instance it is the override's
    /// `recurrence_id` — the original start — while `start` /
    /// `end` are the override's actual interval. Serde-default +
    /// skip-if-none so the pre-L-147 JSON shape is byte-identical
    /// for non-recurring occurrences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurrence_id: Option<i64>,
    /// The detached payload this occurrence was materialized
    /// from (L-147), when the occurrence is an overridden
    /// instance: the FULL replacement field set (title, status,
    /// attendees, reminders, …) a renderer or reminder pass must
    /// use for this instance instead of the master's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached: Option<EventOverride>,
}

/// Materialize `event`'s occurrences overlapping
/// `[window_start, window_end)`: an occurrence is included when
/// `occ.start < window_end && occ.end > window_start`. Non-recurring
/// events yield at most one occurrence. Recurring events generate from
/// DTSTART in chronological order, honoring INTERVAL, COUNT (counted
/// BEFORE EXDATE removal) and UNTIL (inclusive), then drop EXDATE
/// starts. Generation stops at the window end — later occurrences can
/// never re-enter the window — and is hard-capped so a pathological
/// rule cannot spin forever. Status is NOT filtered here: expansion is
/// pure recurrence math; [`free_busy`] and [`due_reminders`] apply
/// their own status policy.
///
/// Detached overrides (L-147): a generated occurrence whose start
/// carries an override is REPLACED by the override's payload —
/// emitted at the override's own start/end (the result stays
/// chronological by the NEW start), or absent when the override
/// cancels the instance. COUNT/UNTIL accounting is unchanged (the
/// original occurrence was generated and counted, exactly as an
/// EXDATEd one is). A post-generation pass over the override list
/// serves the moved-in case: an override whose original start lies
/// beyond the generation window's end but whose new interval falls
/// inside the window still appears (membership verified by
/// generation up to the id, dedupe by `recurrence_id`).
pub fn expand(event: &Event, window_start: i64, window_end: i64) -> Vec<Occurrence> {
    let duration = event.end - event.start;
    let overlaps = |start: i64| start < window_end && start + duration > window_start;
    let Some(rec) = &event.recurrence else {
        if overlaps(event.start) {
            return vec![Occurrence {
                event_id: event.id.clone(),
                start: event.start,
                end: event.end,
                recurrence_id: None,
                detached: None,
            }];
        }
        return Vec::new();
    };

    // L-147: the override lookup, keyed by the ORIGINAL generated
    // start. A generated candidate with an override is REPLACED:
    // emitted at the override's own start/end when that interval
    // overlaps the window, or absent when the override cancels
    // the instance. COUNT/UNTIL accounting is the generator's and
    // is untouched — an overridden (or cancelled-by-override)
    // occurrence was generated and counted exactly as an EXDATEd
    // one is.
    let override_for = |rid: i64| -> Option<&EventOverride> {
        event.overrides.iter().find(|o| o.recurrence_id == rid)
    };
    let mut out: Vec<Occurrence> = Vec::new();
    let mut handled: Vec<i64> = Vec::new();
    let mut gen = OccurrenceGenerator::new(event, rec);
    while let Some(cand) = gen.next_start() {
        // Chronological generation: once a candidate starts at or after
        // the window end, no later candidate can overlap the window.
        if cand >= window_end {
            break;
        }
        if event.exdates.contains(&cand) {
            continue;
        }
        if let Some(ov) = override_for(cand) {
            handled.push(cand);
            if ov.status != EventStatus::Cancelled
                && ov.start < window_end
                && ov.end > window_start
            {
                out.push(Occurrence {
                    event_id: event.id.clone(),
                    start: ov.start,
                    end: ov.end,
                    recurrence_id: Some(cand),
                    detached: Some(ov.clone()),
                });
            }
            continue;
        }
        if overlaps(cand) {
            out.push(Occurrence {
                event_id: event.id.clone(),
                start: cand,
                end: cand + duration,
                recurrence_id: Some(cand),
                detached: None,
            });
        }
    }
    // L-147 post-generation pass: an override whose ORIGINAL
    // start lies at/after the generation window's end was never
    // reached by the loop above (generation stops at the window
    // end), but its NEW interval may fall inside the window — a
    // far-future instance moved into view must still be served.
    // Membership is verified by generation up to the candidate id
    // (the stated cost bound: the same generator, run to the id),
    // and `handled` dedupes by recurrence_id so nothing the main
    // loop already emitted can double-emit here.
    if !event.overrides.is_empty() {
        for ov in &event.overrides {
            if handled.contains(&ov.recurrence_id) {
                continue;
            }
            if ov.status == EventStatus::Cancelled {
                continue;
            }
            if ov.start >= window_end || ov.end <= window_start {
                continue;
            }
            if event.exdates.contains(&ov.recurrence_id) {
                continue;
            }
            if !is_generated_occurrence(event, ov.recurrence_id) {
                continue;
            }
            out.push(Occurrence {
                event_id: event.id.clone(),
                start: ov.start,
                end: ov.end,
                recurrence_id: Some(ov.recurrence_id),
                detached: Some(ov.clone()),
            });
        }
    }
    // The result is chronological by the (possibly moved) start;
    // without overrides generation order already is, so this sort
    // is a no-op for pre-L-147 events. Ties break by end, then by
    // recurrence_id, for determinism.
    out.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.recurrence_id.cmp(&b.recurrence_id))
    });
    out
}

/// Whether `rid` is a GENERATED occurrence start of `event`'s
/// recurrence (L-147): the membership test behind override
/// writes. Generation runs from DTSTART up to the candidate id
/// — chronological generation means the first start past `rid`
/// settles the question — so the cost bound is generation up to
/// `rid` (further bounded by the generator's own step cap), and
/// EXDATEs are NOT consulted: an excluded start is still a
/// generated start (it consumed COUNT); the EXDATE/override
/// conflict is a separate check at the write paths. A
/// non-recurring event generates nothing, so every id fails.
pub fn is_generated_occurrence(event: &Event, rid: i64) -> bool {
    let Some(rec) = &event.recurrence else {
        return false;
    };
    let mut gen = OccurrenceGenerator::new(event, rec);
    while let Some(cand) = gen.next_start() {
        if cand == rid {
            return true;
        }
        if cand > rid {
            return false;
        }
    }
    false
}

/// Validate ONE override payload's own fields (L-147): the same
/// field discipline a draft's fields pass (title, timezone,
/// attachment references, end-not-before-start).
fn validate_override_payload(ov: &EventOverride) -> Result<()> {
    validate_name(&ov.title)?;
    validate_timezone(&ov.timezone)?;
    validate_attachments(&ov.attachments)?;
    if ov.end < ov.start {
        return Err(CalendarError::InvalidTimeRange);
    }
    Ok(())
}

/// Validate a whole override SET against its master (L-147):
/// every payload valid, no duplicate `recurrence_id`, no
/// EXDATE/override conflict, and every `recurrence_id` a
/// generated occurrence start (membership by generation up to
/// the id — see [`is_generated_occurrence`]). `probe` is any
/// event carrying the master's `start` + `recurrence` (the
/// generator reads nothing else), so draft validation can probe
/// with a scratch event before an id exists.
fn validate_override_set(
    probe: &Event,
    exdates: &[i64],
    overrides: &[EventOverride],
) -> Result<()> {
    let mut seen: Vec<i64> = Vec::new();
    for ov in overrides {
        validate_override_payload(ov)?;
        if seen.contains(&ov.recurrence_id) {
            return Err(CalendarError::DuplicateOverride);
        }
        seen.push(ov.recurrence_id);
        if exdates.contains(&ov.recurrence_id) {
            return Err(CalendarError::ExdateOverrideConflict);
        }
        if !is_generated_occurrence(probe, ov.recurrence_id) {
            return Err(CalendarError::OverrideNotAnOccurrence);
        }
    }
    Ok(())
}

impl Event {
    /// Create or replace the override for one occurrence
    /// (L-147): the single-override write path of the core API.
    /// Typed refusals, all before any mutation: the payload's own
    /// fields invalid (the draft field errors), the occurrence
    /// EXDATE-excluded ([`CalendarError::ExdateOverrideConflict`]),
    /// or `recurrence_id` not a generated occurrence start
    /// ([`CalendarError::OverrideNotAnOccurrence`] — membership by
    /// generation up to the id). Replacing an existing override
    /// for the same id is the normal edit path.
    pub fn set_override(&mut self, ov: EventOverride) -> Result<()> {
        validate_override_payload(&ov)?;
        if self.exdates.contains(&ov.recurrence_id) {
            return Err(CalendarError::ExdateOverrideConflict);
        }
        if !is_generated_occurrence(self, ov.recurrence_id) {
            return Err(CalendarError::OverrideNotAnOccurrence);
        }
        match self.overrides.iter_mut().find(|o| o.recurrence_id == ov.recurrence_id) {
            Some(slot) => *slot = ov,
            None => self.overrides.push(ov),
        }
        Ok(())
    }

    /// Remove the override for one occurrence (L-147): the
    /// instance returns to its master form. Returns the removed
    /// payload, or `None` when no override existed for the id.
    pub fn remove_override(&mut self, recurrence_id: i64) -> Option<EventOverride> {
        let pos = self.overrides.iter().position(|o| o.recurrence_id == recurrence_id)?;
        Some(self.overrides.remove(pos))
    }

    /// The override for one occurrence, if one exists (L-147).
    pub fn override_for(&self, recurrence_id: i64) -> Option<&EventOverride> {
        self.overrides.iter().find(|o| o.recurrence_id == recurrence_id)
    }
}

/// The chronological candidate generator behind [`expand`] and
/// [`split_series`]: yields a recurring event's GENERATED occurrence
/// starts in order — after INTERVAL stepping, invalid-date skipping
/// (which does NOT consume COUNT, per RFC 5545), the pre-DTSTART
/// skip, and COUNT/UNTIL termination — but BEFORE EXDATE
/// removal (an excluded start is still yielded; it consumed COUNT).
/// Generation is hard-capped so a pathological rule cannot spin
/// forever; the cap is the one `expand` has always applied. Both
/// consumers share this one engine so expansion and split validation
/// can never disagree about what an occurrence is.
///
/// BYSETPOS (L-145) sits between the raw engines and the
/// COUNT/UNTIL/pre-DTSTART discipline in [`OccurrenceGenerator::next_start`]:
/// the underlying engines STREAM candidates one stepped slot at a
/// time, while BYSETPOS is defined over a whole frequency period's
/// set at once, so a buffering stage
/// ([`OccurrenceGenerator::next_freq_period_expanded`]) collects
/// one full period's expanded set, [`apply_bysetpos`] selects from
/// it, and only the selected occurrences reach the terminal
/// discipline — COUNT therefore counts post-selection occurrences.
/// Period boundaries are identified by the engine's own `step`:
/// `next_raw_day` records the step that produced each candidate
/// (`last_raw_step`), because a period's candidates are exactly
/// the candidates produced under one step value — one step is one
/// month for MONTHLY, one year for YEARLY, one week for WEEKLY
/// (the week's slots cycle `wday_idx` under a single step; since
/// L-146 the week is the WKST-anchored week, so a WEEKLY step —
/// and therefore the BYSETPOS period grouping — follows WKST by
/// construction). This
/// step identity, not the candidate's own calendar period, is the
/// correct boundary: a YEARLY BYWEEKNO period's days spill across
/// Gregorian year boundaries in both directions, so grouping by
/// the timestamp's year would split a period mid-set. DAILY needs
/// no buffering bookkeeping (one raw candidate is one day-period)
/// and the sub-daily engines already return one whole stepped
/// period per call. The buffering stage is entered ONLY when the
/// rule carries BYSETPOS; without it, `next_start` pulls through
/// the pre-L-145 path verbatim, so behavior is identical by
/// construction.
/// The BYDAY-selected days of one month (L-140), as day numbers in
/// chronological order, deduplicated: the union of every entry's
/// selection — a plain entry selects every such weekday of the
/// month, an ordinal entry the nth / nth-from-last such weekday.
/// An ordinal position the month does not have contributes NOTHING
/// (skip, never clamp to a different day).
fn monthly_byday_days(y: i64, m: u32, byday: &[ByDay]) -> Vec<i64> {
    let first = days_from_civil(y, m, 1);
    let dim = days_in_month(y, m) as i64;
    let mut out: Vec<i64> = Vec::new();
    for entry in byday {
        let want = entry.weekday.mon0();
        let matches: Vec<i64> = (0..dim)
            .map(|off| first + off)
            .filter(|day| weekday_mon0(*day) == want)
            .collect();
        match entry.ordinal {
            None => out.extend(matches),
            Some(n) if n > 0 => {
                if let Some(day) = matches.get((n - 1) as usize) {
                    out.push(*day);
                }
            }
            Some(n) => {
                if let Some(day) = matches.get((matches.len() as i64 + n as i64) as usize) {
                    out.push(*day);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The BYDAY-selected days of one year (L-140): as
/// [`monthly_byday_days`], but the period is the whole year —
/// ordinal entries count within the YEAR (RFC 5545 semantics when
/// BYMONTH is absent). When BYMONTH is present (L-142) this
/// helper is NOT used: the year's BYDAY selection is computed
/// per listed month by [`monthly_byday_days`], so ordinals count
/// within each listed month instead.
fn yearly_byday_days(y: i64, byday: &[ByDay]) -> Vec<i64> {
    let first = days_from_civil(y, 1, 1);
    let diy = (days_from_civil(y + 1, 1, 1) - first) as i64;
    let mut out: Vec<i64> = Vec::new();
    for entry in byday {
        let want = entry.weekday.mon0();
        let matches: Vec<i64> = (0..diy)
            .map(|off| first + off)
            .filter(|day| weekday_mon0(*day) == want)
            .collect();
        match entry.ordinal {
            None => out.extend(matches),
            Some(n) if n > 0 => {
                if let Some(day) = matches.get((n - 1) as usize) {
                    out.push(*day);
                }
            }
            Some(n) => {
                if let Some(day) = matches.get((matches.len() as i64 + n as i64) as usize) {
                    out.push(*day);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Resolve one BYMONTHDAY value inside a month (L-141): a
/// positive value is that day-of-month; a negative value counts
/// from the month's end (`-1` = last day). Returns the
/// day-of-month, or `None` when the month has no such day
/// (31 in February, 29 in a non-leap February) — the caller
/// skips it, never clamps.
fn resolve_monthday(y: i64, m: u32, value: i32) -> Option<u32> {
    let dim = days_in_month(y, m) as i32;
    let resolved = if value > 0 { value } else { dim + value + 1 };
    if (1..=dim).contains(&resolved) {
        Some(resolved as u32)
    } else {
        None
    }
}

/// The BYMONTHDAY-selected days of one month (L-141), as day
/// numbers in chronological order, deduplicated. Nonexistent
/// days contribute NOTHING (skip, never clamp).
fn monthly_bymonthday_days(y: i64, m: u32, bymonthday: &[i32]) -> Vec<i64> {
    let mut out: Vec<i64> = bymonthday
        .iter()
        .filter_map(|v| resolve_monthday(y, m, *v))
        .map(|d| days_from_civil(y, m, d))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The BYMONTHDAY-selected days of one year (L-141): BYMONTHDAY
/// applied within EVERY month of the year — the union over the
/// twelve months, chronological and deduplicated. This is the
/// BYMONTH-absent form; when BYMONTH is present (L-142) the
/// year's BYMONTHDAY selection is the union over the LISTED
/// months only (see [`yearly_period_days`]).
fn yearly_bymonthday_days(y: i64, bymonthday: &[i32]) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::new();
    for m in 1..=12u32 {
        out.extend(monthly_bymonthday_days(y, m, bymonthday));
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The BYMONTHDAY LIMIT test (L-141) for DAILY / WEEKLY steps:
/// does this day number's month-day match any listed value
/// (resolved inside its own month, so `-1` follows each month's
/// differing length)?
fn monthday_matches(day_number: i64, bymonthday: &[i32]) -> bool {
    let (y, m, d) = civil_from_days(day_number);
    bymonthday
        .iter()
        .any(|v| resolve_monthday(y, m, *v) == Some(d))
}

/// Resolve one BYYEARDAY value inside a year (L-144): a
/// positive value is that day-of-year; a negative value counts
/// from the year's end (`-1` = Dec 31). Returns the day number,
/// or `None` when the year has no such day (366 in a non-leap
/// year, -366 in a non-leap year) — the caller skips it, never
/// clamps.
fn resolve_yearday(y: i64, value: i32) -> Option<i64> {
    let first = days_from_civil(y, 1, 1);
    let diy = days_from_civil(y + 1, 1, 1) - first;
    let offset = if value > 0 {
        value as i64 - 1
    } else {
        diy + value as i64
    };
    if (0..diy).contains(&offset) {
        Some(first + offset)
    } else {
        None
    }
}

/// The BYYEARDAY-selected days of one year (L-144), as day
/// numbers in chronological order, deduplicated. Nonexistent
/// days contribute NOTHING (skip, never clamp).
fn yearly_byyearday_days(y: i64, byyearday: &[i32]) -> Vec<i64> {
    let mut out: Vec<i64> = byyearday
        .iter()
        .filter_map(|v| resolve_yearday(y, *v))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The BYYEARDAY LIMIT test (L-144) for DAILY / WEEKLY /
/// MONTHLY steps and sub-daily frequencies: does this day
/// number's day-of-year match any listed value (resolved inside
/// its own year, so `-1` follows each year's differing length)?
fn yearday_matches(day_number: i64, byyearday: &[i32]) -> bool {
    let (y, _, _) = civil_from_days(day_number);
    byyearday
        .iter()
        .any(|v| resolve_yearday(y, *v) == Some(day_number))
}

/// The first day of week 1 of a week-year under a given WKST
/// (L-146, generalizing the L-144 ISO helper): the start of
/// the WKST-anchored week containing January 4 of the year.
/// That week is always week 1 under the ≥4-days rule (see
/// [`wkst_week_of`]): its fourth day — the week's majority
/// day — is one of Jan 4..Jan 10 shifted by the week's start,
/// and in every WKST alignment it falls inside the year; the
/// Jan-1 formulation (the first WKST week whose majority day
/// is in the year) picks the same week. For WKST=MO this is
/// the Monday of the week containing January 4 (the ISO rule).
fn wkst_week_one_start(y: i64, wkst: Weekday) -> i64 {
    let jan4 = days_from_civil(y, 1, 4);
    jan4 - offset_in_wkst_week(jan4, wkst)
}

/// The week-year and week number of a day number under a
/// given WKST (L-146, generalizing the L-144 ISO computation
/// to arbitrary week starts). The algorithm, per the RFC 5545
/// definition of week 1 as the first week with at least four
/// days in the new year:
///
/// - The day's week is its WKST-anchored week (starting on
///   the most recent `wkst` weekday on or before the day).
/// - The week's WEEK-YEAR is the Gregorian year of the week's
///   FOURTH day (week start + 3): a week straddling a year
///   boundary has at least four days in a year exactly when
///   its fourth day is in that year, so the fourth day's year
///   is the year holding the week's majority — the
///   "majority day" formulation. For WKST=MO the fourth day
///   is the week's Thursday, which is exactly the ISO 8601
///   rule L-144 implemented.
/// - The week number counts whole WKST weeks from week 1 of
///   the week-year ([`wkst_week_one_start`]).
fn wkst_week_of(day_number: i64, wkst: Weekday) -> (i64, u32) {
    let majority_day = wkst_week_start(day_number, wkst) + 3;
    let (week_year, _, _) = civil_from_days(majority_day);
    let first = wkst_week_one_start(week_year, wkst);
    (week_year, ((day_number - first) / 7 + 1) as u32)
}

/// The number of WKST-anchored weeks in a week-year (L-146):
/// 52 or 53 — the distance between successive week-1 starts,
/// in weeks.
fn wkst_weeks_in_year(y: i64, wkst: Weekday) -> u32 {
    ((wkst_week_one_start(y + 1, wkst) - wkst_week_one_start(y, wkst)) / 7) as u32
}

/// The ISO 8601 week-year and week number of a day number
/// (L-144), computed from this core's own civil helpers (the
/// il-web-client has its own copy from L-139; the core does not
/// depend on the client). Since L-146 this is the WKST=MO
/// specialization of [`wkst_week_of`] — the ISO week-year is
/// the Gregorian year of the Thursday of the day's
/// Monday-first week; the week number counts whole weeks from
/// that week-year's first Monday (the Monday of the week
/// containing January 4).
fn iso_week_of(day_number: i64) -> (i64, u32) {
    wkst_week_of(day_number, Weekday::Mon)
}

/// The number of ISO weeks in an ISO week-year (L-144): 52 or
/// 53. Since L-146 this is the WKST=MO specialization of
/// [`wkst_weeks_in_year`].
fn iso_weeks_in_year(y: i64) -> u32 {
    wkst_weeks_in_year(y, Weekday::Mon)
}

/// Resolve one BYWEEKNO value inside an ISO week-year (L-144):
/// the WKST=MO specialization of [`wkst_week_days`].
fn iso_week_days(y: i64, value: i32) -> Vec<i64> {
    wkst_week_days(y, value, Weekday::Mon)
}

/// Resolve one BYWEEKNO value inside a week-year under a
/// given WKST (L-144 on ISO weeks; generalized L-146): a
/// positive value is that week; a negative value counts from
/// the year's last week (`-1` = week 52 or 53, as the year
/// has). Returns the week's seven day numbers (WKST first),
/// or an empty vec when the year has no such week (53 in a
/// 52-week year) — the caller contributes NOTHING for that
/// entry (skip, never clamp).
fn wkst_week_days(y: i64, value: i32, wkst: Weekday) -> Vec<i64> {
    let weeks = wkst_weeks_in_year(y, wkst) as i64;
    let week = if value > 0 {
        value as i64
    } else {
        weeks + value as i64 + 1
    };
    if week < 1 || week > weeks {
        return Vec::new();
    }
    let first = wkst_week_one_start(y, wkst);
    let start = first + (week - 1) * 7;
    (0..7).map(|off| start + off).collect()
}

/// The BYWEEKNO-selected days of one year (L-144; WKST
/// generalized L-146): every day of the listed WKST-anchored
/// weeks of the year, chronological and deduplicated. Days
/// belong to the week-year, so a week's days can fall in the
/// adjacent Gregorian years.
fn yearly_byweekno_days(y: i64, byweekno: &[i32], wkst: Weekday) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::new();
    for v in byweekno {
        out.extend(wkst_week_days(y, *v, wkst));
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The BYMONTH LIMIT test (L-142) for DAILY / WEEKLY steps:
/// does this day number's month appear in the BYMONTH list? An
/// empty list admits every month (BYMONTH absent = no limit).
fn month_listed(day_number: i64, bymonth: &[i32]) -> bool {
    if bymonth.is_empty() {
        return true;
    }
    let (_, m, _) = civil_from_days(day_number);
    bymonth.contains(&(m as i32))
}

/// The listed months of a BYMONTH list (L-142), ascending and
/// deduplicated — the iteration order for YEARLY month
/// selection, deterministic even for a programmatically built
/// (not parser-canonicalized) list.
fn listed_months(bymonth: &[i32]) -> Vec<u32> {
    let mut months: Vec<u32> = bymonth.iter().map(|v| *v as u32).collect();
    months.sort_unstable();
    months.dedup();
    months
}

/// The selected days of one MONTHLY step (L-141 generalizing the
/// L-140 helper; L-142 adds the BYMONTH limit and the bare-rule
/// case): BYMONTH is a LIMIT at MONTHLY — a stepped month that
/// is not listed selects NOTHING (an empty period, skipped
/// without consuming COUNT). In a listed month, when either
/// BYDAY or BYMONTHDAY is present the step's set is the UNION of
/// both selections (both EXPAND at MONTHLY in this subset),
/// deduplicated chronologically; with neither, the step's set
/// is DTSTART's day-of-month (`dt_day`), when the month has it.
/// BYYEARDAY is a LIMIT at MONTHLY (L-144): whichever set the
/// step computed, only days whose day-of-year matches survive.
fn monthly_period_days(
    y: i64,
    m: u32,
    byday: &[ByDay],
    bymonthday: &[i32],
    bymonth: &[i32],
    byyearday: &[i32],
    dt_day: u32,
) -> Vec<i64> {
    if !bymonth.is_empty() && !bymonth.contains(&(m as i32)) {
        return Vec::new();
    }
    let mut out: Vec<i64> = Vec::new();
    if !byday.is_empty() {
        out.extend(monthly_byday_days(y, m, byday));
    }
    if !bymonthday.is_empty() {
        out.extend(monthly_bymonthday_days(y, m, bymonthday));
    }
    if byday.is_empty() && bymonthday.is_empty() && dt_day <= days_in_month(y, m) {
        out.push(days_from_civil(y, m, dt_day));
    }
    out.sort_unstable();
    out.dedup();
    if !byyearday.is_empty() {
        out.retain(|day| yearday_matches(*day, byyearday));
    }
    out
}

/// The selected days of one YEARLY step: as
/// [`monthly_period_days`], with the year as the period.
///
/// BYMONTH absent (the L-140/L-141 form): BYDAY selections
/// (plain = every such weekday of the year, ordinal = within
/// the year) UNION BYMONTHDAY selections (within every month
/// of the year).
///
/// BYMONTH present (L-142): the year's set is computed over the
/// LISTED months only — the union, over each listed month, of
/// that month's BYDAY selection (plain = every such weekday of
/// the month; ordinal = WITHIN THE MONTH, the RFC interaction)
/// and that month's BYMONTHDAY selection; with neither BYDAY
/// nor BYMONTHDAY, DTSTART's day-of-month (`dt_day`) in each
/// listed month that has it.
///
/// L-144 adds two more EXPAND sources to the union, in both
/// BYMONTH forms: BYYEARDAY (the listed days of the year;
/// BYMONTH then LIMITs them to the listed months) and BYWEEKNO
/// (every day of the listed weeks; BYMONTH LIMITs those
/// days the same way). When BYWEEKNO is present, BYDAY SELECTS
/// weekdays within the listed weeks instead of expanding
/// separately (see the `Recurrence` docs). L-146: the weeks
/// are anchored on the rule's WKST (`wkst` parameter) — ISO
/// weeks at the default MO.
fn yearly_period_days(
    y: i64,
    byday: &[ByDay],
    bymonthday: &[i32],
    bymonth: &[i32],
    byyearday: &[i32],
    byweekno: &[i32],
    wkst: Weekday,
    dt_day: u32,
) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::new();
    // The L-144 BYWEEKNO branch: every day of the listed
    // WKST-anchored weeks (ISO weeks at the default WKST=MO,
    // L-146). When BYDAY is present it SELECTS weekdays within
    // those weeks (plain entries only — validate refuses
    // ordinals with BYWEEKNO), so BYDAY is consumed here and
    // does NOT also expand separately below. BYMONTH LIMITs the
    // week days, as it limits the whole year's set.
    let byday_selects_within_weeks = !byweekno.is_empty();
    if byday_selects_within_weeks {
        let mut days = yearly_byweekno_days(y, byweekno, wkst);
        if !byday.is_empty() {
            let wants: Vec<i64> = byday.iter().map(|e| e.weekday.mon0()).collect();
            days.retain(|day| wants.contains(&weekday_mon0(*day)));
        }
        if !bymonth.is_empty() {
            days.retain(|day| month_listed(*day, bymonth));
        }
        out.extend(days);
    }
    if bymonth.is_empty() {
        if !byday_selects_within_weeks && !byday.is_empty() {
            out.extend(yearly_byday_days(y, byday));
        }
        if !bymonthday.is_empty() {
            out.extend(yearly_bymonthday_days(y, bymonthday));
        }
        if !byyearday.is_empty() {
            out.extend(yearly_byyearday_days(y, byyearday));
        }
    } else {
        for m in listed_months(bymonth) {
            if !byday_selects_within_weeks && !byday.is_empty() {
                out.extend(monthly_byday_days(y, m, byday));
            }
            if !bymonthday.is_empty() {
                out.extend(monthly_bymonthday_days(y, m, bymonthday));
            }
            if byday.is_empty()
                && bymonthday.is_empty()
                && byyearday.is_empty()
                && byweekno.is_empty()
                && dt_day <= days_in_month(y, m)
            {
                out.push(days_from_civil(y, m, dt_day));
            }
        }
        // BYYEARDAY expands over the whole year, then BYMONTH
        // LIMITs it: yeardays outside the listed months are
        // excluded.
        if !byyearday.is_empty() {
            let mut days = yearly_byyearday_days(y, byyearday);
            days.retain(|day| month_listed(*day, bymonth));
            out.extend(days);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

struct OccurrenceGenerator {
    freq: Freq,
    interval: i64,
    count: Option<u32>,
    until: Option<i64>,
    event_start: i64,
    dt_days: i64,
    secs: i64,
    y0: i64,
    m0: u32,
    d0: u32,
    /// The first day of DTSTART's WKST-anchored week (L-146;
    /// the week's Monday before this slice): the anchor
    /// WEEKLY stepping phases on.
    week_start: i64,
    /// Selected weekday offsets WITHIN a WKST-anchored week
    /// (L-146), sorted in WKST-week order so weekly candidates
    /// stream chronologically: for WKST=MO these are the
    /// Monday-first offsets the pre-L-146 engine used.
    byday_offsets: Vec<i64>,
    /// The rule's WKST (L-146): anchors WEEKLY weeks and
    /// BYWEEKNO numbering (the latter via `yearly_period_days`).
    wkst: Weekday,
    /// The rule's BYDAY entries (MONTHLY / YEARLY generation).
    byday: Vec<ByDay>,
    /// The rule's BYMONTHDAY values (L-141): the period selection
    /// for MONTHLY / YEARLY, the LIMIT filter for DAILY / WEEKLY.
    bymonthday: Vec<i32>,
    /// The rule's BYMONTH values (L-142): the LIMIT filter for
    /// DAILY / WEEKLY / MONTHLY, the month selection for YEARLY.
    bymonth: Vec<i32>,
    /// The rule's BYYEARDAY values (L-144): the period selection
    /// for YEARLY, the LIMIT filter for every other frequency.
    byyearday: Vec<i32>,
    /// The rule's BYWEEKNO values (L-144): the ISO-week period
    /// selection for YEARLY (validate refuses it elsewhere).
    byweekno: Vec<i32>,
    /// The rule's BYHOUR / BYMINUTE / BYSECOND values (L-143):
    /// the time-of-day expansion stage for day-based
    /// frequencies, the RFC-table expand/limit parts for
    /// sub-daily frequencies.
    byhour: Vec<i32>,
    byminute: Vec<i32>,
    bysecond: Vec<i32>,
    /// The rule's BYSETPOS values (L-145): the per-period
    /// selection applied by the buffering stage between the raw
    /// engines and `next_start`'s terminal discipline. Empty
    /// means the stage is bypassed entirely (the pre-L-145
    /// streaming path).
    bysetpos: Vec<i32>,
    /// The `step` value that produced the most recent raw
    /// candidate (L-145): recorded in `next_raw_day` at the
    /// production point, before the step state advances. The
    /// BYSETPOS buffering stage groups raw candidates into
    /// frequency periods by this identity.
    last_raw_step: i64,
    /// The BYSETPOS buffering stage's held raw candidate
    /// (L-145): the first raw candidate of the NEXT period,
    /// peeked while collecting the current one, as
    /// `(producing step, raw start)`.
    sp_held_raw: Option<(i64, i64)>,
    /// The BYSETPOS buffering stage's selected occurrences of
    /// the current period (L-145) and the cursor into them:
    /// refilled period by period from
    /// `next_freq_period_expanded` + [`apply_bysetpos`].
    sp_out: Vec<i64>,
    sp_out_idx: usize,
    /// Set when the underlying day engine has terminated while
    /// the buffering stage was collecting a period (L-145): the
    /// partial period is flushed as the final one.
    sp_exhausted: bool,
    /// DTSTART's time-of-day components (L-143): the seed an
    /// absent BY-time part inherits.
    dt_hour: i64,
    dt_minute: i64,
    dt_second: i64,
    /// The current period's expanded occurrence starts
    /// (L-143) and the cursor into them: one selected day's
    /// BY-time expansion for day-based frequencies, one stepped
    /// period's expansion for sub-daily ones. With no BY-time
    /// parts a day-based period holds exactly the one raw
    /// candidate the pre-L-143 engine produced, so existing
    /// behavior is unchanged by construction.
    pending: Vec<i64>,
    pending_idx: usize,
    /// The current MONTHLY/YEARLY step's selected day numbers
    /// (BYDAY ∪ BYMONTHDAY, chronological, deduplicated) and the
    /// cursor into them.
    /// Loaded lazily per step; an empty vec means the step selects
    /// nothing (e.g. a 5th Monday in a four-Monday month, or
    /// BYMONTHDAY=31 in February).
    period_days: Vec<i64>,
    period_idx: usize,
    period_loaded: bool,
    generated: u32,
    step: i64,
    wday_idx: usize,
    steps_taken: i64,
}

impl OccurrenceGenerator {
    fn new(event: &Event, rec: &Recurrence) -> OccurrenceGenerator {
        let dt_days = event.start.div_euclid(SECS_PER_DAY);
        let (y0, m0, d0) = civil_from_days(dt_days);
        // WEEKLY (L-146): the start of DTSTART's WKST-anchored
        // week (the most recent WKST weekday on or before
        // DTSTART), and the selected weekday offsets WITHIN
        // each such week, in WKST-week order, deduplicated.
        // For WKST=MO the anchor is the week's Monday and the
        // offsets are the Monday-first offsets — the pre-L-146
        // computation verbatim, so default rules are a no-op.
        let wkst = rec.wkst;
        let mut byday_offsets: Vec<i64> = if rec.byday.is_empty() {
            vec![offset_in_wkst_week(dt_days, wkst)]
        } else {
            rec.byday.iter().map(|d| d.weekday.offset_from(wkst)).collect()
        };
        byday_offsets.sort_unstable();
        byday_offsets.dedup();
        OccurrenceGenerator {
            freq: rec.freq,
            interval: rec.interval.max(1) as i64,
            count: rec.count,
            until: rec.until,
            event_start: event.start,
            dt_days,
            secs: event.start.rem_euclid(SECS_PER_DAY),
            y0,
            m0,
            d0,
            week_start: wkst_week_start(dt_days, wkst),
            wkst,
            byday_offsets,
            byday: rec.byday.clone(),
            bymonthday: rec.bymonthday.clone(),
            bymonth: rec.bymonth.clone(),
            byyearday: rec.byyearday.clone(),
            byweekno: rec.byweekno.clone(),
            byhour: rec.byhour.clone(),
            byminute: rec.byminute.clone(),
            bysecond: rec.bysecond.clone(),
            bysetpos: rec.bysetpos.clone(),
            last_raw_step: 0,
            sp_held_raw: None,
            sp_out: Vec::new(),
            sp_out_idx: 0,
            sp_exhausted: false,
            dt_hour: event.start.rem_euclid(SECS_PER_DAY) / 3600,
            dt_minute: (event.start.rem_euclid(SECS_PER_DAY) % 3600) / 60,
            dt_second: event.start.rem_euclid(SECS_PER_DAY) % 60,
            pending: Vec::new(),
            pending_idx: 0,
            period_days: Vec::new(),
            period_idx: 0,
            period_loaded: false,
            generated: 0,
            step: 0,
            wday_idx: 0,
            steps_taken: 0,
        }
    }

    /// The next RAW candidate of the day engine (L-143 refactor):
    /// one stepped candidate at DTSTART's time-of-day, BEFORE the
    /// time-of-day expansion stage and BEFORE the pre-DTSTART /
    /// UNTIL / COUNT discipline (which [`OccurrenceGenerator::next_start`]
    /// now applies per expanded occurrence). This is the pre-L-143
    /// `next_start` loop verbatim — same step counting, same
    /// 100,000-step cap, same skip-without-COUNT filtering — with
    /// the terminal checks lifted into the caller, so day rules
    /// without BY-time parts (whose expansion stage yields exactly
    /// this one candidate per step) behave identically.
    fn next_raw_day(&mut self) -> Option<i64> {
        const MAX_STEPS: i64 = 100_000;
        loop {
            if self.steps_taken >= MAX_STEPS {
                return None;
            }
            self.steps_taken += 1;
            // MONTHLY / YEARLY take the per-step period path when
            // BYDAY, BYMONTHDAY (L-141), BYMONTH (L-142),
            // BYYEARDAY or BYWEEKNO (L-144) selects
            // or limits the step's days; with none of them, they
            // fall back to DTSTART's day.
            let period_selection = !self.byday.is_empty()
                || !self.bymonthday.is_empty()
                || !self.bymonth.is_empty()
                || !self.byyearday.is_empty()
                || !self.byweekno.is_empty();
            // Next candidate start, or None when this step's date is
            // invalid (e.g. Feb 31) or limit-filtered (BYMONTHDAY
            // and BYMONTH at DAILY / WEEKLY, L-141/L-142) — all are
            // skipped WITHOUT consuming COUNT, per RFC 5545.
            let candidate: Option<i64> = match self.freq {
                Freq::Daily => {
                    // BYMONTHDAY, BYMONTH and BYYEARDAY are LIMITs
                    // at DAILY (RFC table; BYYEARDAY is L-144):
                    // the stepped day survives only when its
                    // month-day matches AND its month is listed
                    // AND its day-of-year matches.
                    let day = self.dt_days + self.step * self.interval;
                    if (!self.bymonthday.is_empty()
                        && !monthday_matches(day, &self.bymonthday))
                        || !month_listed(day, &self.bymonth)
                        || (!self.byyearday.is_empty()
                            && !yearday_matches(day, &self.byyearday))
                    {
                        None
                    } else {
                        Some(day * SECS_PER_DAY + self.secs)
                    }
                }
                Freq::Weekly => {
                    // BYMONTHDAY, BYMONTH and BYYEARDAY are LIMITs
                    // at WEEKLY (RFC table; BYYEARDAY is L-144):
                    // the week's selected day survives only on a
                    // month-day match in a listed month on a
                    // listed day-of-year.
                    let day = self.week_start
                        + self.step * self.interval * 7
                        + self.byday_offsets[self.wday_idx];
                    if (!self.bymonthday.is_empty()
                        && !monthday_matches(day, &self.bymonthday))
                        || !month_listed(day, &self.bymonth)
                        || (!self.byyearday.is_empty()
                            && !yearday_matches(day, &self.byyearday))
                    {
                        None
                    } else {
                        Some(day * SECS_PER_DAY + self.secs)
                    }
                }
                Freq::Monthly => {
                    let total = (self.y0 * 12 + (self.m0 as i64 - 1)) + self.step * self.interval;
                    let (y, m) = (total.div_euclid(12), total.rem_euclid(12) as u32 + 1);
                    if !period_selection {
                        if self.d0 > days_in_month(y, m) {
                            None
                        } else {
                            Some(days_from_civil(y, m, self.d0) * SECS_PER_DAY + self.secs)
                        }
                    } else {
                        // Period month (L-140, generalized L-141,
                        // BYMONTH-limited L-142): this step's
                        // selected days — the UNION of the BYDAY
                        // and BYMONTHDAY selections in a listed
                        // month, NOTHING in an unlisted one —
                        // computed once per step; the cursor walks
                        // them in chronological order. An empty
                        // selection yields None — skipped WITHOUT
                        // consuming COUNT, exactly like an invalid
                        // date.
                        if !self.period_loaded {
                            self.period_days = monthly_period_days(
                                y,
                                m,
                                &self.byday,
                                &self.bymonthday,
                                &self.bymonth,
                                &self.byyearday,
                                self.d0,
                            );
                            self.period_idx = 0;
                            self.period_loaded = true;
                        }
                        self.period_days
                            .get(self.period_idx)
                            .map(|day| day * SECS_PER_DAY + self.secs)
                    }
                }
                // Sub-daily frequencies never take the day path
                // (see next_period_times); the arm exists only for
                // exhaustiveness.
                Freq::Hourly | Freq::Minutely | Freq::Secondly => None,
                Freq::Yearly => {
                    let y = self.y0 + self.step * self.interval;
                    if !period_selection {
                        if self.d0 > days_in_month(y, self.m0) {
                            None
                        } else {
                            Some(days_from_civil(y, self.m0, self.d0) * SECS_PER_DAY + self.secs)
                        }
                    } else {
                        // Period year: as the MONTHLY arm, with
                        // the year as the period — over every
                        // month when BYMONTH is absent, over the
                        // listed months only when it is present
                        // (L-142).
                        if !self.period_loaded {
                            self.period_days = yearly_period_days(
                                y,
                                &self.byday,
                                &self.bymonthday,
                                &self.bymonth,
                                &self.byyearday,
                                &self.byweekno,
                                self.wkst,
                                self.d0,
                            );
                            self.period_idx = 0;
                            self.period_loaded = true;
                        }
                        self.period_days
                            .get(self.period_idx)
                            .map(|day| day * SECS_PER_DAY + self.secs)
                    }
                }
            };
            // L-145: record the step that produced this candidate
            // BEFORE the step state advances — the BYSETPOS
            // buffering stage groups raw candidates into periods
            // by this identity. (A filtered / invalid candidate
            // records nothing; the loop's next iteration is a new
            // production attempt.)
            if candidate.is_some() {
                self.last_raw_step = self.step;
            }
            // Advance the step state.
            match self.freq {
                Freq::Weekly => {
                    self.wday_idx += 1;
                    if self.wday_idx >= self.byday_offsets.len() {
                        self.wday_idx = 0;
                        self.step += 1;
                    }
                }
                // MONTHLY / YEARLY with a period selection
                // (BYDAY, BYMONTHDAY and/or BYMONTH): walk the
                // step's selected days; the step (month / year)
                // advances only when they are exhausted.
                Freq::Monthly | Freq::Yearly if period_selection => {
                    self.period_idx += 1;
                    if self.period_idx >= self.period_days.len() {
                        self.period_idx = 0;
                        self.period_loaded = false;
                        self.step += 1;
                    }
                }
                _ => self.step += 1,
            }
            // A produced candidate is this step's raw output; a
            // filtered / invalid one loops for the next step —
            // skipped WITHOUT consuming COUNT, per RFC 5545 (the
            // counting discipline itself lives in next_start).
            if let Some(cand) = candidate {
                return Some(cand);
            }
        }
    }

    /// The time-of-day expansion of one selected day (L-143): the
    /// cartesian product of the BYHOUR × BYMINUTE × BYSECOND
    /// lists within the raw candidate's day, an absent part
    /// contributing DTSTART's component. With no BY-time parts
    /// the expansion is exactly the raw candidate itself — the
    /// pre-L-143 behavior by construction.
    fn expand_day_times(&self, raw: i64) -> Vec<i64> {
        if self.byhour.is_empty() && self.byminute.is_empty() && self.bysecond.is_empty() {
            return vec![raw];
        }
        let day_start = raw.div_euclid(SECS_PER_DAY) * SECS_PER_DAY;
        let hours: Vec<i64> = if self.byhour.is_empty() {
            vec![self.dt_hour]
        } else {
            self.byhour.iter().map(|v| *v as i64).collect()
        };
        let minutes: Vec<i64> = if self.byminute.is_empty() {
            vec![self.dt_minute]
        } else {
            self.byminute.iter().map(|v| *v as i64).collect()
        };
        let seconds: Vec<i64> = if self.bysecond.is_empty() {
            vec![self.dt_second]
        } else {
            self.bysecond.iter().map(|v| *v as i64).collect()
        };
        let mut out: Vec<i64> = Vec::new();
        for h in &hours {
            for m in &minutes {
                for s in &seconds {
                    out.push(day_start + h * 3600 + m * 60 + s);
                }
            }
        }
        // Canonical lists are stored sorted, but a programmatic
        // rule's lists may not be; generation must be
        // chronological regardless.
        out.sort_unstable();
        out
    }

    /// The next stepped period of a SUB-DAILY rule (L-143), as its
    /// expanded occurrence starts, or `None` at the step cap.
    /// Steps are taken at the frequency's unit from DTSTART
    /// (checked arithmetic; an overflowing step ends generation,
    /// as the cap does). Per stepped period, the RFC 5545
    /// §3.3.10 table is applied: BYMONTH / BYMONTHDAY / BYDAY
    /// (plain entries) LIMIT every sub-daily frequency; BYHOUR
    /// LIMITs all three; BYMINUTE LIMITs MINUTELY and SECONDLY
    /// and EXPANDs HOURLY; BYSECOND LIMITs SECONDLY and EXPANDs
    /// MINUTELY and HOURLY. An absent part inherits DTSTART's
    /// component. Limit-filtered periods are skipped WITHOUT
    /// consuming COUNT (the counting discipline lives in
    /// next_start), and each stepped period — filtered or not —
    /// counts once against the same 100,000-step cap the day
    /// engine has always applied, so a SECONDLY rule always
    /// terminates.
    fn next_subdaily_period(&mut self) -> Option<Vec<i64>> {
        const MAX_STEPS: i64 = 100_000;
        let unit: i64 = match self.freq {
            Freq::Secondly => 1,
            Freq::Minutely => 60,
            Freq::Hourly => 3600,
            _ => return None,
        };
        loop {
            if self.steps_taken >= MAX_STEPS {
                return None;
            }
            self.steps_taken += 1;
            let step = self.step;
            self.step += 1;
            let offset = step.checked_mul(self.interval)?.checked_mul(unit)?;
            let base = self.event_start.checked_add(offset)?;
            // Day-level LIMITs (RFC table): the stepped
            // candidate's day must satisfy BYMONTH, BYMONTHDAY,
            // BYYEARDAY (L-144) and plain BYDAY.
            let day = base.div_euclid(SECS_PER_DAY);
            if !month_listed(day, &self.bymonth) {
                continue;
            }
            if !self.bymonthday.is_empty() && !monthday_matches(day, &self.bymonthday) {
                continue;
            }
            // BYYEARDAY LIMITs every sub-daily frequency too
            // (L-144), exactly as BYMONTHDAY does here.
            if !self.byyearday.is_empty() && !yearday_matches(day, &self.byyearday) {
                continue;
            }
            if !self.byday.is_empty()
                && !self.byday.iter().any(|e| e.weekday.mon0() == weekday_mon0(day))
            {
                continue;
            }
            let secs_of_day = base.rem_euclid(SECS_PER_DAY);
            let (hh, mm, ss) = (secs_of_day / 3600, (secs_of_day % 3600) / 60, secs_of_day % 60);
            // BYHOUR LIMITs every sub-daily frequency.
            if !self.byhour.is_empty() && !self.byhour.contains(&(hh as i32)) {
                continue;
            }
            match self.freq {
                Freq::Secondly => {
                    // BYMINUTE and BYSECOND both LIMIT at SECONDLY.
                    if !self.byminute.is_empty() && !self.byminute.contains(&(mm as i32)) {
                        continue;
                    }
                    if !self.bysecond.is_empty() && !self.bysecond.contains(&(ss as i32)) {
                        continue;
                    }
                    return Some(vec![base]);
                }
                Freq::Minutely => {
                    // BYMINUTE LIMITs at MINUTELY; BYSECOND EXPANDs
                    // within the stepped minute.
                    if !self.byminute.is_empty() && !self.byminute.contains(&(mm as i32)) {
                        continue;
                    }
                    let minute_start = base - ss;
                    let seconds: Vec<i64> = if self.bysecond.is_empty() {
                        vec![ss]
                    } else {
                        self.bysecond.iter().map(|v| *v as i64).collect()
                    };
                    let mut out: Vec<i64> =
                        seconds.iter().map(|s| minute_start + s).collect();
                    out.sort_unstable();
                    return Some(out);
                }
                Freq::Hourly => {
                    // BYMINUTE and BYSECOND both EXPAND within the
                    // stepped hour.
                    let hour_start = base - (mm * 60 + ss);
                    let minutes: Vec<i64> = if self.byminute.is_empty() {
                        vec![mm]
                    } else {
                        self.byminute.iter().map(|v| *v as i64).collect()
                    };
                    let seconds: Vec<i64> = if self.bysecond.is_empty() {
                        vec![ss]
                    } else {
                        self.bysecond.iter().map(|v| *v as i64).collect()
                    };
                    let mut out: Vec<i64> = Vec::new();
                    for m in &minutes {
                        for s in &seconds {
                            out.push(hour_start + m * 60 + s);
                        }
                    }
                    out.sort_unstable();
                    return Some(out);
                }
                _ => return None,
            }
        }
    }

    /// The next period's expanded occurrence starts (L-143): for
    /// day-based frequencies, the day engine's next raw candidate
    /// run through the time-of-day expansion stage; for sub-daily
    /// frequencies, the next stepped period. `None` when the
    /// underlying engine has terminated (COUNT/UNTIL are NOT
    /// consulted here — they apply per expanded occurrence in
    /// next_start; the step cap IS consulted here, inside the
    /// engines).
    fn next_period_times(&mut self) -> Option<Vec<i64>> {
        match self.freq {
            Freq::Hourly | Freq::Minutely | Freq::Secondly => self.next_subdaily_period(),
            _ => {
                let raw = self.next_raw_day()?;
                Some(self.expand_day_times(raw))
            }
        }
    }

    /// The next expanded candidate of the underlying engines
    /// (L-145 refactor): the pre-L-145 `next_start` pull, verbatim
    /// — the next entry of the current `next_period_times` batch,
    /// refilling from the engines when the batch is exhausted —
    /// BEFORE the pre-DTSTART / UNTIL / COUNT discipline, which
    /// stays in `next_start`. `None` when the engines have
    /// terminated (the step cap included).
    fn next_expanded(&mut self) -> Option<i64> {
        loop {
            if self.pending_idx >= self.pending.len() {
                self.pending = self.next_period_times()?;
                self.pending_idx = 0;
                if self.pending.is_empty() {
                    return None;
                }
            }
            let cand = self.pending[self.pending_idx];
            self.pending_idx += 1;
            return Some(cand);
        }
    }

    /// One full frequency period's expanded occurrence set
    /// (L-145), for the BYSETPOS buffering stage: every expanded
    /// candidate the underlying engines produce for ONE stepped
    /// period, in chronological order, BEFORE any terminal
    /// discipline (pre-DTSTART candidates of the first period are
    /// included — BYSETPOS positions count over the period's
    /// full set; see the `Recurrence` docs). `None` when the
    /// engines have terminated and no period remains.
    ///
    /// Per frequency: a sub-daily engine call already returns
    /// exactly one stepped period; a DAILY raw candidate is one
    /// whole day-period; WEEKLY / MONTHLY / YEARLY raw candidates
    /// are collected while their producing step (`last_raw_step`)
    /// matches the period's first candidate's step, with the
    /// first candidate of the next period held in `sp_held_raw`
    /// for the next call. Periods the engines skip internally
    /// (limit-filtered, invalid-date, or empty-selection steps)
    /// produce no candidates and so never form a period here —
    /// BYSETPOS over their empty set would yield nothing anyway.
    /// When the engines terminate mid-period (the step cap), the
    /// partial period collected so far is returned as the final
    /// period (`sp_exhausted`), and the next call returns `None`:
    /// the same end-of-generation outcome as the unbuffered path.
    fn next_freq_period_expanded(&mut self) -> Option<Vec<i64>> {
        match self.freq {
            Freq::Hourly | Freq::Minutely | Freq::Secondly => self.next_subdaily_period(),
            Freq::Daily => {
                let raw = self.next_raw_day()?;
                Some(self.expand_day_times(raw))
            }
            _ => {
                if self.sp_exhausted {
                    return None;
                }
                let mut out: Vec<i64> = Vec::new();
                let mut period_step: Option<i64> = None;
                if let Some((step, raw)) = self.sp_held_raw.take() {
                    period_step = Some(step);
                    out.extend(self.expand_day_times(raw));
                }
                loop {
                    let Some(raw) = self.next_raw_day() else {
                        self.sp_exhausted = true;
                        break;
                    };
                    let step = self.last_raw_step;
                    match period_step {
                        None => {
                            period_step = Some(step);
                            out.extend(self.expand_day_times(raw));
                        }
                        Some(current) if step == current => {
                            out.extend(self.expand_day_times(raw));
                        }
                        Some(_) => {
                            self.sp_held_raw = Some((step, raw));
                            break;
                        }
                    }
                }
                if out.is_empty() {
                    return None;
                }
                Some(out)
            }
        }
    }

    /// The next BYSETPOS-selected occurrence (L-145), BEFORE the
    /// terminal discipline in `next_start`: refills the selected
    /// buffer period by period — a period whose positions all
    /// fall outside its set selects nothing and is passed over,
    /// never terminating generation early. `None` only when the
    /// underlying engines have terminated and every buffered
    /// period is consumed.
    fn next_setpos_selected(&mut self) -> Option<i64> {
        loop {
            if self.sp_out_idx < self.sp_out.len() {
                let cand = self.sp_out[self.sp_out_idx];
                self.sp_out_idx += 1;
                return Some(cand);
            }
            let mut period = self.next_freq_period_expanded()?;
            // The period is a SET: chronological and deduplicated
            // before positions are taken (the engines already
            // yield it in order; this also normalizes a
            // programmatic rule whose BY-time lists repeat a
            // value into duplicate expanded candidates).
            period.sort_unstable();
            period.dedup();
            self.sp_out = apply_bysetpos(&period, &self.bysetpos);
            self.sp_out_idx = 0;
        }
    }

    /// The next generated occurrence start, or `None` when the rule
    /// has terminated (COUNT exhausted, UNTIL passed, or the step cap
    /// reached).
    fn next_start(&mut self) -> Option<i64> {
        loop {
            // L-145: with BYSETPOS present, candidates arrive
            // through the buffering stage (already selected per
            // period); without it, through the pre-L-145 streaming
            // pull — the discipline below is shared and unchanged,
            // so COUNT counts post-selection occurrences and the
            // no-BYSETPOS path is behavior-identical by
            // construction.
            let cand = if self.bysetpos.is_empty() {
                self.next_expanded()?
            } else {
                self.next_setpos_selected()?
            };
            // Candidates earlier than DTSTART itself (in DTSTART's
            // own week or period, or a BY-time expansion landing
            // before DTSTART within its first day / period) are not
            // occurrences and consume no COUNT.
            if cand < self.event_start {
                continue;
            }
            if let Some(until) = self.until {
                if cand > until {
                    return None;
                }
            }
            if let Some(count) = self.count {
                if self.generated >= count {
                    return None;
                }
            }
            self.generated += 1;
            return Some(cand);
        }
    }
}

/// BYSETPOS selection over one period's expanded set (L-145):
/// positions are 1-based from the set's start, negative from its
/// end; a position outside the set selects NOTHING (skipped,
/// never clamped). The result is deduplicated (two positions
/// naming the same occurrence — `1` and `-1` over a singleton
/// set — select it once) and chronological (the input set is
/// chronological, and the selected indices are sorted before
/// mapping back).
fn apply_bysetpos(period: &[i64], positions: &[i32]) -> Vec<i64> {
    let len = period.len() as i64;
    let mut indices: Vec<usize> = positions
        .iter()
        .filter_map(|pos| {
            let idx = if *pos > 0 {
                *pos as i64 - 1
            } else {
                len + *pos as i64
            };
            if idx >= 0 && idx < len {
                Some(idx as usize)
            } else {
                None
            }
        })
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices.iter().map(|idx| period[*idx]).collect()
}

/// Split a recurring series at one of its occurrences — the C-4
/// *this-and-following* edit. `split_at` must be an actual GENERATED
/// occurrence start of `event` (validated through the same
/// [`OccurrenceGenerator`] that backs [`expand`], so the two can
/// never disagree); `changes` is the new (tail) event's content in
/// the store's existing update model ([`EventDraft`], the type
/// [`CalendarStore::replace_event`] takes). Returns the truncated
/// original and the new event; the new event gets a fresh id and
/// `now` for both stamps, the original keeps its id and `created_at`
/// and takes `now` as `updated_at`. This function is pure and
/// validates EVERYTHING before constructing either result, so a
/// typed error leaves both events untouched — the store method
/// built on it is atomic for the same reason.
///
/// Field rules for the tail event:
///
/// - Title, `all_day`, timezone, location, description, reminders,
///   attendees, attachments and status come from `changes`. (The
///   truncated original keeps its own attachments, as it keeps its
///   own title.) Its duration is
///   `changes.end - changes.start` (which may differ from the
///   original's), and `changes.start` MUST equal `split_at`
///   ([`CalendarError::SplitStartMismatch`] otherwise): the tail's
///   DTSTART is the split occurrence itself, so the tail's generated
///   starts are exactly the original's generated starts from the
///   split onward — same FREQ / INTERVAL / BYDAY, same phase,
///   because the split point is itself a generated occurrence of
///   that rule.
/// - `changes.recurrence` and `changes.exdates` are NOT taken from
///   the draft (a supplied rule is still validated, so an
///   out-of-subset one is a typed error rather than a silent drop):
///   the tail's rule is COMPUTED from the original's, below, and its
///   exdates are the original's exdates at/after the split.
/// - `changes.calendar_id` must equal the original's calendar
///   ([`CalendarError::CalendarMismatch`] otherwise).
///
/// Truncation representation, per rule shape — the shape is
/// PRESERVED, because COUNT counts generated occurrences (EXDATE
/// removal happens after generation), so rewriting a COUNT rule as
/// an UNTIL would change which occurrences an exdate consumes:
///
/// - COUNT-based: the original's COUNT becomes the number of
///   generated occurrences strictly before the split; the tail's
///   COUNT is the remainder (`total - before`). Both are >= 1: the
///   split occurrence itself is generated, and the first-occurrence
///   case is rejected below.
/// - UNTIL-based: the original's UNTIL becomes `split_at - 1` (one
///   second before the split instant; UNTIL is inclusive and
///   timestamps are whole seconds, so this admits exactly the
///   occurrences before the split); the tail keeps the same UNTIL.
/// - Open-ended: the original gains `UNTIL = split_at - 1`; the
///   tail stays open-ended.
///
/// EXDATE partition: exdates are absolute instants in this model and
/// the tail generates the identical instants from the split onward,
/// so they carry VERBATIM — exdates before the split stay with the
/// original, exdates at/after the split move to the tail.
///
/// Override partition (L-147): detached overrides partition by the
/// same key — `recurrence_id < split_at` stays with the original,
/// `>= split_at` moves to the tail, ids keeping their absolute
/// timestamps (which still match the tail's generated
/// occurrences). The key is the recurrence_id, NOT the override's
/// new time: an override whose original is in the head but whose
/// new time lands in the tail's range stays with the head, and the
/// head's expansion serves it there. `changes.overrides` is NOT
/// taken (like `changes.exdates`, the partition is computed from
/// the original's set). A split point cancelled by an override is
/// [`CalendarError::SplitPointExcluded`], like an EXDATEd one.
///
/// Typed errors, all before any construction:
///
/// - [`CalendarError::NotRecurring`] — the event has no recurrence.
/// - [`CalendarError::InvalidSplitPoint`] — `split_at` is not a
///   generated occurrence start (including a rule that ends before
///   it, and the generator's step cap).
/// - [`CalendarError::SplitPointExcluded`] — `split_at` IS generated
///   but is EXDATE-excluded: there is no live occurrence there to
///   split at, and silently moving the split to the next live
///   occurrence would change the caller's meaning, so it is an
///   error, not a nudge.
/// - [`CalendarError::SplitAtFirstOccurrence`] — splitting at the
///   first generated occurrence would leave a zero-occurrence
///   original; that edit is a whole-series replace, not a split.
pub fn split_series(
    event: &Event,
    split_at: i64,
    changes: &EventDraft,
    now: i64,
) -> Result<(Event, Event)> {
    let Some(rec) = &event.recurrence else {
        return Err(CalendarError::NotRecurring);
    };
    if changes.calendar_id != event.calendar_id {
        return Err(CalendarError::CalendarMismatch);
    }
    validate_name(&changes.title)?;
    validate_timezone(&changes.timezone)?;
    validate_attachments(&changes.attachments)?;
    if changes.end < changes.start {
        return Err(CalendarError::InvalidTimeRange);
    }
    if changes.start != split_at {
        return Err(CalendarError::SplitStartMismatch);
    }
    if let Some(supplied) = &changes.recurrence {
        supplied.validate()?;
    }
    let duration = changes.end - changes.start;
    let new_end = split_at.checked_add(duration).ok_or(CalendarError::InvalidTimeRange)?;

    // Validate the split point against generation: collect the
    // generated starts strictly before it and confirm it is itself
    // generated. Generation is chronological, so the first start
    // past the split settles the question.
    let mut gen = OccurrenceGenerator::new(event, rec);
    let mut before: Vec<i64> = Vec::new();
    let mut found = false;
    while let Some(cand) = gen.next_start() {
        if cand == split_at {
            found = true;
            break;
        }
        if cand > split_at {
            break;
        }
        before.push(cand);
    }
    if !found {
        return Err(CalendarError::InvalidSplitPoint);
    }
    if event.exdates.contains(&split_at) {
        return Err(CalendarError::SplitPointExcluded);
    }
    // L-147: a split point whose instance is cancelled by an
    // override is excluded the same way — there is no live
    // occurrence there to split at. A LIVE override at the split
    // point splits normally: the override partitions to the tail
    // (its recurrence_id is >= the split), below.
    if let Some(ov) = event.override_for(split_at) {
        if ov.status == EventStatus::Cancelled {
            return Err(CalendarError::SplitPointExcluded);
        }
    }
    if before.is_empty() {
        return Err(CalendarError::SplitAtFirstOccurrence);
    }

    // Rule surgery, per shape (see the doc comment for why COUNT
    // stays COUNT and UNTIL stays UNTIL).
    let (original_rec, tail_rec) = match (rec.count, rec.until) {
        (Some(total), None) => {
            let before_count = before.len() as u32;
            // `found` above means the split occurrence is generated,
            // so before_count < total and the remainder is >= 1.
            let mut head = rec.clone();
            head.count = Some(before_count);
            let mut tail = rec.clone();
            tail.count = Some(total - before_count);
            (head, tail)
        }
        (None, Some(until)) => {
            let mut head = rec.clone();
            head.until = Some(split_at - 1);
            let mut tail = rec.clone();
            tail.until = Some(until);
            (head, tail)
        }
        (None, None) => {
            let mut head = rec.clone();
            head.until = Some(split_at - 1);
            (head, rec.clone())
        }
        // `Recurrence::validate` forbids COUNT+UNTIL together and the
        // store enforces it on every write; unreachable in practice.
        (Some(_), Some(_)) => return Err(CalendarError::Rrule(RruleError::ConflictingCountUntil)),
    };
    original_rec.validate()?;
    tail_rec.validate()?;

    let mut original = event.clone();
    original.recurrence = Some(original_rec);
    original.exdates.retain(|t| *t < split_at);
    // L-147: overrides partition at the split point exactly like
    // EXDATEs — the partition key is the recurrence_id (the
    // ORIGINAL start), never the override's new time. An override
    // whose original is in the head but whose new time lands in
    // the tail's range therefore stays with the HEAD (and the
    // head's expansion serves it at its new time); vice versa for
    // the tail. Ids keep their absolute timestamps, which still
    // match the tail's generated occurrences (the tail generates
    // the identical instants from the split onward), so the
    // union of the two halves' expansions is the original's
    // expansion, overridden instances included.
    original.overrides.retain(|o| o.recurrence_id < split_at);
    original.updated_at = now;

    let tail = Event {
        id: EventId::fresh(),
        calendar_id: event.calendar_id.clone(),
        title: changes.title.clone(),
        start: split_at,
        end: new_end,
        all_day: changes.all_day,
        timezone: changes.timezone.clone(),
        location: changes.location.clone(),
        description: changes.description.clone(),
        recurrence: Some(tail_rec),
        exdates: event.exdates.iter().copied().filter(|t| *t >= split_at).collect(),
        overrides: event
            .overrides
            .iter()
            .filter(|o| o.recurrence_id >= split_at)
            .cloned()
            .collect(),
        reminders: changes.reminders.clone(),
        attendees: changes.attendees.clone(),
        attachments: changes.attachments.clone(),
        status: changes.status,
        created_at: now,
        updated_at: now,
    };
    Ok((original, tail))
}

/// A reminder that fires inside a tick window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DueReminder {
    pub event_id: EventId,
    pub occurrence_start: i64,
    /// `occurrence_start - offset_seconds` — when it fires.
    pub fire_at: i64,
    pub offset_seconds: i64,
}

/// Which reminders fire in the tick window `[tick_start, tick_end)`:
/// a reminder fires when `occurrence_start - offset_seconds` lands in
/// the window. Pure function of the caller's `now`-stamped tick —
/// cancelled events never remind; tentative events DO (a tentative
/// meeting still wants its reminder). Results are sorted by fire time,
/// then event id. The expansion window is widened by one second on
/// each side and the fire-time filter applied exactly, so
/// zero-duration events on a boundary are never lost to the overlap
/// test inside [`expand`].
pub fn due_reminders(events: &[Event], tick_start: i64, tick_end: i64) -> Vec<DueReminder> {
    let mut out = Vec::new();
    for ev in events {
        if ev.status == EventStatus::Cancelled {
            continue;
        }
        // L-147: reminders are per-instance data. An unmodified
        // instance uses the master's reminders; a detached
        // instance uses its OVERRIDE's reminders (the full
        // replacement set — the master's are not inherited), a
        // cancelled-via-override instance never reminds, and a
        // moved instance fires relative to its NEW start (the
        // `occurrence_start` reported is the new start, because
        // `expand` materializes the override's interval). The
        // expansion window widens over every reminder set and
        // duration in play (master + overrides) so a moved or
        // resized instance is never lost to the overlap test.
        let mut all_offsets: Vec<i64> =
            ev.reminders.iter().map(|r| r.offset_seconds).collect();
        let mut duration = ev.end - ev.start;
        for ov in &ev.overrides {
            all_offsets.extend(ov.reminders.iter().map(|r| r.offset_seconds));
            duration = duration.max(ov.end - ov.start);
        }
        if all_offsets.is_empty() {
            continue;
        }
        let min_off = *all_offsets.iter().min().unwrap();
        let max_off = *all_offsets.iter().max().unwrap();
        let occs = expand(
            ev,
            tick_start + min_off - duration - 1,
            tick_end + max_off + 1,
        );
        for occ in occs {
            let reminders: &[Reminder] = match &occ.detached {
                Some(ov) => {
                    if ov.status == EventStatus::Cancelled {
                        continue;
                    }
                    &ov.reminders
                }
                None => &ev.reminders,
            };
            for rem in reminders {
                let fire_at = occ.start - rem.offset_seconds;
                if fire_at >= tick_start && fire_at < tick_end {
                    out.push(DueReminder {
                        event_id: ev.id.clone(),
                        occurrence_start: occ.start,
                        fire_at,
                        offset_seconds: rem.offset_seconds,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| {
        a.fire_at
            .cmp(&b.fire_at)
            .then_with(|| a.event_id.0.cmp(&b.event_id.0))
            .then_with(|| a.offset_seconds.cmp(&b.offset_seconds))
    });
    out
}

/// One merged busy interval in a free/busy answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusyInterval {
    pub start: i64,
    pub end: i64,
}

/// Free/busy over `[window_start, window_end)`: the merged busy
/// intervals of CONFIRMED events only — tentative events are EXCLUDED
/// (documented choice: free/busy answers "definitely busy", and a
/// tentative hold is not definite; callers needing tentative holds
/// expand the events themselves), cancelled events are excluded, and
/// recurring events are expanded into the window. Intervals are
/// clipped to the window and overlapping or touching intervals merge.
/// Detached overrides (L-147) flow through [`expand`]: a moved
/// instance's busy interval is its NEW interval, and a
/// cancelled-via-override instance contributes nothing.
pub fn free_busy(events: &[Event], window_start: i64, window_end: i64) -> Vec<BusyInterval> {
    let mut raw: Vec<(i64, i64)> = Vec::new();
    for ev in events {
        for occ in expand(ev, window_start, window_end) {
            // L-147: the busy policy applies per OCCURRENCE — a
            // detached instance's status is its override's, not
            // the master's (a cancelled-via-override instance
            // frees its slot; a confirmed override counts as busy
            // even on a tentative master, because the payload is
            // the instance's full replacement field set). The
            // "definitely busy" reading is applied to the payload
            // that actually describes the instance.
            let effective = occ.detached.as_ref().map_or(ev.status, |ov| ov.status);
            if effective != EventStatus::Confirmed {
                continue;
            }
            let s = occ.start.max(window_start);
            let e = occ.end.min(window_end);
            if s < e {
                raw.push((s, e));
            }
        }
    }
    raw.sort_unstable();
    let mut merged: Vec<BusyInterval> = Vec::new();
    for (s, e) in raw {
        match merged.last_mut() {
            Some(last) if s <= last.end => {
                if e > last.end {
                    last.end = e;
                }
            }
            _ => merged.push(BusyInterval { start: s, end: e }),
        }
    }
    merged
}

// ---------------------------------------------------------------------------
// iCalendar serialization — RFC 5545 export (C-8)
// ---------------------------------------------------------------------------

/// Escape a TEXT value per RFC 5545 §3.3.11: backslash first (it is
/// the escape character), then semicolon and comma, and any newline
/// (CRLF, CR or LF) becomes the two characters `\n`.
fn escape_ics_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\\n");
            }
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Render an iCalendar parameter value: verbatim, unless it
/// carries a character that would break the parameter list
/// (`:` / `;` / `,`), in which case it is double-quoted (the RFC
/// 5545 parameter form). A value containing a double quote itself
/// cannot be quoted and is emitted verbatim.
fn ics_param_value(value: &str) -> String {
    if !value.contains('"') && value.chars().any(|c| matches!(c, ':' | ';' | ',')) {
        format!("\"{value}\"")
    } else {
        value.to_string()
    }
}

/// Fold one logical content line per RFC 5545 §3.1: physical lines
/// are at most 75 OCTETS, continuation lines begin with a single
/// space (which counts toward the 75), and a multi-byte UTF-8
/// character is never split — the fold lands before it.
fn fold_ics_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut octets: usize = 0;
    for c in line.chars() {
        let n = c.len_utf8();
        if octets + n > 75 {
            out.push_str("\r\n ");
            octets = 1;
        }
        out.push(c);
        octets += n;
    }
    out
}

/// Append one folded content line, CRLF-terminated.
fn push_ics_line(buf: &mut String, line: &str) {
    buf.push_str(&fold_ics_line(line));
    buf.push_str("\r\n");
}

/// Format a unix timestamp as an RFC 5545 DATE value (`YYYYMMDD`)
/// from its UTC civil date.
fn format_ics_date(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(SECS_PER_DAY));
    format!("{y:04}{m:02}{d:02}")
}

/// The TRIGGER duration for a reminder: a reminder fires
/// `offset_seconds` BEFORE the occurrence start (a negative offset
/// fires after it), so the trigger relative to DTSTART is the
/// negation of the offset, rendered as an RFC 5545 duration.
fn format_ics_trigger(offset_seconds: i64) -> String {
    let delta = -(offset_seconds as i128);
    let (sign, mut secs) = if delta < 0 { ("-", (-delta) as u64) } else { ("", delta as u64) };
    let days = secs / 86_400;
    secs %= 86_400;
    let hours = secs / 3600;
    secs %= 3600;
    let mins = secs / 60;
    let secs = secs % 60;
    let mut out = format!("{sign}P");
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if hours > 0 || mins > 0 || secs > 0 || days == 0 {
        out.push('T');
        if hours > 0 {
            out.push_str(&format!("{hours}H"));
        }
        if mins > 0 {
            out.push_str(&format!("{mins}M"));
        }
        if secs > 0 || (hours == 0 && mins == 0) {
            out.push_str(&format!("{secs}S"));
        }
    }
    out
}

/// Render `calendar` and `events` as an RFC 5545 iCalendar document
/// (C-8 export): a `VCALENDAR` (`VERSION:2.0`, this crate's PRODID,
/// `CALSCALE:GREGORIAN`, and the calendar name as `X-WR-CALNAME`)
/// holding one `VEVENT` per event. Lines end CRLF and are folded at
/// 75 octets; events are ordered by start, then id — the store's
/// canonical event order — so identical input yields identical
/// bytes. Exactly the events passed are rendered; callers pass the
/// calendar's own events (e.g. [`CalendarStore::events_in_calendar`]).
///
/// Per-event rendering, from the core's own fields only:
///
/// - `UID` is the core's event id, verbatim.
/// - `DTSTAMP` is `updated_at` and `CREATED` is `created_at`.
/// - Times: the core's timestamps are unix seconds — UTC instants —
///   so timed events render `DTSTART` / `DTEND` (and `EXDATE`) in
///   the RFC's UTC form (`YYYYMMDDTHHMMSSZ`). All-day events render
///   `VALUE=DATE` forms of the same instants (the core's all-day
///   `end` is the exclusive boundary, matching the RFC's DATE
///   `DTEND` semantics, so no adjustment is made). The core's
///   timezone names (on the calendar and on events) are NOT
///   emitted: the core has no tz database and its stored instants
///   are already UTC, so attaching a `TZID` to the UTC clock
///   reading would silently shift the instant, and building a
///   `VTIMEZONE` is impossible without tz data. The UTC form
///   preserves every instant exactly; the timezone name is the
///   one core field this format drops, by design.
/// - `SUMMARY` is the title; `DESCRIPTION` and `LOCATION` appear
///   when present; TEXT values are escaped per RFC 5545.
/// - `STATUS` maps the core's status (`CONFIRMED` / `TENTATIVE` /
///   `CANCELLED`).
/// - `RRULE` is the recurrence's OWN canonical rendering
///   ([`Recurrence::to_rrule_string`]) — there is no second
///   recurrence renderer — and `EXDATE` lists the rule's excluded
///   occurrence starts, sorted, when the set is non-empty.
/// - `ATTENDEE` carries only what the core's attendee model
///   carries: the address as a `mailto:` URI and the RSVP state as
///   `PARTSTAT` (`NEEDS-ACTION` / `ACCEPTED` / `TENTATIVE` /
///   `DECLINED`). The core carries no attendee name or role, so no
///   `CN` / `ROLE` parameter is invented.
/// - Each attachment becomes an `ATTACH` in `VALUE=URI` form: the
///   attachment's `reference` is the property value, emitted
///   VERBATIM even when it is not URI-shaped (the model stores
///   opaque Drive references as readily as URIs, and this is the
///   only form a reference can ride in). `FMTTYPE` carries the
///   content type when one is present. RFC 5545 has no parameter
///   for the remaining two model fields, so the filename rides
///   the extension parameter `X-FILENAME` and the DECLARED size
///   the extension parameter `X-SIZE` (the importer's names for
///   exactly this data — see [`parse_ics`]); the size is emitted
///   as the declared value it is, never as a measured one.
/// - Each reminder becomes a `VALARM` whose `TRIGGER` is the
///   reminder offset relative to the occurrence start. The core
///   models nothing about a reminder beyond its offset — no
///   delivery channel — so alarms render as `ACTION:DISPLAY` with
///   the event title as the alarm description; every offset the
///   core can hold (including negative, fire-after-start offsets)
///   is representable as a duration, so no reminder is dropped.
///
/// The calendar's `color` and `owner` are not emitted: RFC 5545
/// defines no VCALENDAR property this core can honestly fill from
/// them (color is client display metadata; ownership is ACL state,
/// not event content).
pub fn calendar_to_ics(calendar: &Calendar, events: &[Event]) -> String {
    let mut out = String::new();
    push_ics_line(&mut out, "BEGIN:VCALENDAR");
    push_ics_line(&mut out, "VERSION:2.0");
    push_ics_line(&mut out, "PRODID:-//Interstitium Labs//il-calendar-core//EN");
    push_ics_line(&mut out, "CALSCALE:GREGORIAN");
    push_ics_line(&mut out, &format!("X-WR-CALNAME:{}", escape_ics_text(&calendar.name)));

    let mut ordered: Vec<&Event> = events.iter().collect();
    ordered.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    for event in ordered {
        push_vevent(&mut out, event, None);
    }
    push_ics_line(&mut out, "END:VCALENDAR");
    out
}

/// Render ONE event as an iTIP scheduling message (C-3, RFC 5546):
/// a `VCALENDAR` carrying `METHOD:{method}` (uppercased verbatim —
/// the caller passes `REQUEST`, `CANCEL`, `REPLY`, …) and exactly
/// one `VEVENT`, rendered by the SAME per-event renderer as
/// [`calendar_to_ics`] so the event body can never drift from the
/// export form, plus the two iTIP properties the plain serializer
/// has no source for: `SEQUENCE:{sequence}` and `ORGANIZER`.
///
/// This additive entry point exists because `METHOD` is a
/// VCALENDAR property and `SEQUENCE` / `ORGANIZER` sit INSIDE the
/// `VEVENT`: a caller composing them onto `calendar_to_ics` output
/// would have to do string surgery on folded CRLF lines — a second,
/// brittle renderer. The plain export is unchanged: it emits no
/// `METHOD`, `SEQUENCE` or `ORGANIZER`, exactly as before.
///
/// - `sequence` is the caller's per-event invitation revision
///   (the service's persisted counter; the core stores no such
///   field and invents none here).
/// The calendar argument mirrors [`calendar_to_ics`]' shape; an
/// iTIP message carries no calendar name, so it is not rendered.
///
/// - `organizer` is the organizer identity the caller supplies —
///   in this model the calendar's `owner`, verbatim. It renders
///   as a `mailto:` cal-address ONLY when it is email-shaped
///   (contains `@`) or already a `mailto:` URI; a non-email suite
///   identity renders verbatim, never with an invented domain.
pub fn event_to_itip_ics(
    _calendar: &Calendar,
    event: &Event,
    method: &str,
    sequence: u64,
    organizer: &str,
) -> String {
    let mut out = String::new();
    push_ics_line(&mut out, "BEGIN:VCALENDAR");
    push_ics_line(&mut out, "VERSION:2.0");
    push_ics_line(&mut out, "PRODID:-//Interstitium Labs//il-calendar-core//EN");
    push_ics_line(&mut out, "CALSCALE:GREGORIAN");
    push_ics_line(&mut out, &format!("METHOD:{}", method.to_ascii_uppercase()));
    push_vevent(&mut out, event, Some((sequence, organizer)));
    push_ics_line(&mut out, "END:VCALENDAR");
    out
}

/// Render ONE recurring event in EXPANDED form (RFC 4791
/// §9.6.5, the `expand` element of `calendar-data`): a
/// `VCALENDAR` carrying one `VEVENT` per occurrence in
/// `occurrences`, in the order given — the caller passes
/// [`expand`]'s output, which is chronological, so the instances
/// render chronologically. Non-recurring events never come
/// here: they have no recurrence set to expand and their
/// callers render them with [`calendar_to_ics`] as always.
///
/// This additive entry point exists for the same reason as
/// [`event_to_itip_ics`]: an expanded instance differs from the
/// master INSIDE the `VEVENT` (its own `DTSTART` / `DTEND`, a
/// `RECURRENCE-ID`, and NO recurrence properties), so a caller
/// composing it onto [`calendar_to_ics`] output would have to
/// do string surgery on folded CRLF lines — a second, brittle
/// renderer. The plain export is unchanged.
///
/// Each instance, precisely:
/// - `UID` is the master's — every instance shares it (the
///   event id, exactly as the master renders it).
/// - `DTSTAMP` / `CREATED` are the master's stamps, as the
///   master renders them.
/// - `RECURRENCE-ID` is the occurrence's GENERATED start — the
///   start [`expand`] materialized, which is the start the
///   rule generated BEFORE EXDATE removal is even consulted:
///   an EXDATEd occurrence is simply absent from `expand`'s
///   output, so it never appears here, and every start that
///   does appear is by construction a generated start. (Since
///   L-147 a DETACHED instance is the one case where they
///   differ: `expand` materializes it at the override's new
///   start with `recurrence_id` set to the original, and this
///   renderer emits the instance FROM THE OVERRIDE payload —
///   the new DTSTART/DTEND, the override's own fields, and
///   `RECURRENCE-ID` = the original start. A cancelled-via-
///   override instance is absent, as `expand` drops it.)
///   Every instance carries one, the initial instance included
///   — a deliberate superset of RFC 4791 §9.6.5's "other than
///   the initial instance" wording, so a consumer can key every
///   returned component the same way.
/// - `DTSTART` / `DTEND` are the occurrence's own window
///   (`Occurrence::start` / `end` — the generated start plus
///   the master's duration, as `expand` derives them), in
///   `DATE` form for an all-day event, `RECURRENCE-ID`
///   included.
/// - NO recurrence properties: no `RRULE`, no `EXDATE` —
///   RFC 4791 §9.6.5 forbids them in expanded output.
/// - Everything else is the master's, verbatim: `SUMMARY`,
///   `DESCRIPTION`, `LOCATION`, `STATUS`, every `ATTENDEE`
///   (with `PARTSTAT`), every `ATTACH`, and every reminder as
///   a `VALARM` (reminders are per-master data in this model;
///   the alarm's `TRIGGER` stays relative to the instance's
///   own start, which is how a relative trigger reads).
pub fn calendar_to_expanded_ics(
    calendar: &Calendar,
    event: &Event,
    occurrences: &[Occurrence],
) -> String {
    let mut out = String::new();
    push_ics_line(&mut out, "BEGIN:VCALENDAR");
    push_ics_line(&mut out, "VERSION:2.0");
    push_ics_line(&mut out, "PRODID:-//Interstitium Labs//il-calendar-core//EN");
    push_ics_line(&mut out, "CALSCALE:GREGORIAN");
    push_ics_line(&mut out, &format!("X-WR-CALNAME:{}", escape_ics_text(&calendar.name)));
    for occurrence in occurrences {
        push_vevent_render(&mut out, event, None, Some(occurrence));
    }
    push_ics_line(&mut out, "END:VCALENDAR");
    out
}

/// The `ORGANIZER` property value for an organizer identity: a
/// `mailto:` URI for an email-shaped identity, the identity
/// verbatim otherwise (see [`event_to_itip_ics`]).
fn organizer_value(organizer: &str) -> String {
    if organizer.starts_with("mailto:") || !organizer.contains('@') {
        organizer.to_string()
    } else {
        format!("mailto:{organizer}")
    }
}

/// Render one `VEVENT` — the shared body of [`calendar_to_ics`]
/// (`itip: None`, byte-identical to the pre-iTIP serializer) and
/// [`event_to_itip_ics`] (`itip: Some((sequence, organizer))`,
/// which inserts `SEQUENCE` and `ORGANIZER` after `CREATED`).
fn push_vevent(out: &mut String, event: &Event, itip: Option<(u64, &str)>) {
    push_vevent_render(out, event, itip, None);
    // L-147: one detached VEVENT per override follows its master,
    // in recurrence_id order, rendered through the SAME instance
    // path as the expanded form (its own DTSTART/DTEND/fields, a
    // RECURRENCE-ID naming the original start, no recurrence
    // properties). DTSTAMP/CREATED are the master's stamps (the
    // model stores no per-override stamps; the master's
    // updated_at moves on every override write), and in iTIP
    // form the detached components carry the same SEQUENCE /
    // ORGANIZER as the master. An event with no overrides renders
    // byte-identically to the pre-L-147 serializer.
    let mut ovs: Vec<&EventOverride> = event.overrides.iter().collect();
    ovs.sort_by_key(|o| o.recurrence_id);
    for ov in ovs {
        let occ = Occurrence {
            event_id: event.id.clone(),
            start: ov.start,
            end: ov.end,
            recurrence_id: Some(ov.recurrence_id),
            detached: Some(ov.clone()),
        };
        push_vevent_render(out, event, itip, Some(&occ));
    }
}

/// The one `VEVENT` renderer, with an optional expanded-instance
/// mode (lane L-136): `instance: Some(occurrence)` renders that
/// occurrence of `event` for [`calendar_to_expanded_ics`] — the
/// occurrence's own `DTSTART` / `DTEND`, a `RECURRENCE-ID`
/// naming the occurrence's generated start, and NO `RRULE` /
/// `EXDATE` (recurrence properties are forbidden in expanded
/// output). `instance: None` is the master rendering, unchanged
/// byte-for-byte.
fn push_vevent_render(
    out: &mut String,
    event: &Event,
    itip: Option<(u64, &str)>,
    instance: Option<&Occurrence>,
) {
        push_ics_line(out, "BEGIN:VEVENT");
        push_ics_line(out, &format!("UID:{}", event.id.0));
        push_ics_line(out, &format!("DTSTAMP:{}", format_until(event.updated_at)));
        push_ics_line(out, &format!("CREATED:{}", format_until(event.created_at)));
        if let Some((sequence, organizer)) = itip {
            push_ics_line(out, &format!("SEQUENCE:{sequence}"));
            push_ics_line(out, &format!("ORGANIZER:{}", organizer_value(organizer)));
        }
        // L-147: for a detached instance the effective field set
        // is the OVERRIDE's payload (the full replacement set);
        // for the master and for unmodified expanded instances it
        // is the event's own. The recurrence_id an instance
        // carries is its GENERATED start — for an overridden
        // instance that is the override's recurrence_id, not its
        // (moved) start.
        let detached = instance.and_then(|occ| occ.detached.as_ref());
        let eff_all_day = detached.map_or(event.all_day, |ov| ov.all_day);
        let eff_title = detached.map_or(&event.title, |ov| &ov.title);
        let eff_description = detached.map_or(&event.description, |ov| &ov.description);
        let eff_location = detached.map_or(&event.location, |ov| &ov.location);
        let eff_status = detached.map_or(event.status, |ov| ov.status);
        let eff_attendees = detached.map_or(&event.attendees, |ov| &ov.attendees);
        let eff_attachments = detached.map_or(&event.attachments, |ov| &ov.attachments);
        let eff_reminders = detached.map_or(&event.reminders, |ov| &ov.reminders);
        let (win_start, win_end) = match instance {
            Some(occ) => (occ.start, occ.end),
            None => (event.start, event.end),
        };
        if eff_all_day {
            let start_date = format_ics_date(win_start);
            let end_date = format_ics_date(win_end);
            push_ics_line(out, &format!("DTSTART;VALUE=DATE:{start_date}"));
            push_ics_line(out, &format!("DTEND;VALUE=DATE:{end_date}"));
        } else {
            push_ics_line(out, &format!("DTSTART:{}", format_until(win_start)));
            push_ics_line(out, &format!("DTEND:{}", format_until(win_end)));
        }
        if let Some(occ) = instance {
            let rid = occ.recurrence_id.unwrap_or(occ.start);
            if eff_all_day {
                push_ics_line(
                    out,
                    &format!("RECURRENCE-ID;VALUE=DATE:{}", format_ics_date(rid)),
                );
            } else {
                push_ics_line(out, &format!("RECURRENCE-ID:{}", format_until(rid)));
            }
        }
        push_ics_line(out, &format!("SUMMARY:{}", escape_ics_text(eff_title)));
        if let Some(description) = eff_description {
            push_ics_line(out, &format!("DESCRIPTION:{}", escape_ics_text(description)));
        }
        if let Some(location) = eff_location {
            push_ics_line(out, &format!("LOCATION:{}", escape_ics_text(location)));
        }
        let status = match eff_status {
            EventStatus::Confirmed => "CONFIRMED",
            EventStatus::Tentative => "TENTATIVE",
            EventStatus::Cancelled => "CANCELLED",
        };
        push_ics_line(out, &format!("STATUS:{status}"));
        // Expanded instances carry NO recurrence properties
        // (RFC 4791 §9.6.5): the RRULE and EXDATE blocks below
        // are master-form only.
        if instance.is_none() {
            if let Some(rec) = &event.recurrence {
                push_ics_line(out, &format!("RRULE:{}", rec.to_rrule_string()));
            }
        }
        if instance.is_none() && !event.exdates.is_empty() {
            let mut exdates = event.exdates.clone();
            exdates.sort_unstable();
            exdates.dedup();
            if event.all_day {
                let dates: Vec<String> = exdates.iter().map(|t| format_ics_date(*t)).collect();
                push_ics_line(out, &format!("EXDATE;VALUE=DATE:{}", dates.join(",")));
            } else {
                let stamps: Vec<String> = exdates.iter().map(|t| format_until(*t)).collect();
                push_ics_line(out, &format!("EXDATE:{}", stamps.join(",")));
            }
        }
        for attendee in eff_attendees {
            let partstat = match attendee.status {
                AttendeeStatus::NeedsAction => "NEEDS-ACTION",
                AttendeeStatus::Accepted => "ACCEPTED",
                AttendeeStatus::Tentative => "TENTATIVE",
                AttendeeStatus::Declined => "DECLINED",
            };
            push_ics_line(
                out,
                &format!("ATTENDEE;PARTSTAT={partstat}:mailto:{}", attendee.email),
            );
        }
        for attachment in eff_attachments {
            let mut line = "ATTACH;VALUE=URI".to_string();
            if let Some(content_type) = &attachment.content_type {
                line.push_str(&format!(";FMTTYPE={}", ics_param_value(content_type)));
            }
            line.push_str(&format!(";X-FILENAME={}", ics_param_value(&attachment.filename)));
            if let Some(size) = attachment.size_bytes {
                line.push_str(&format!(";X-SIZE={size}"));
            }
            line.push_str(&format!(":{}", attachment.reference));
            push_ics_line(out, &line);
        }
        for reminder in eff_reminders {
            push_ics_line(out, "BEGIN:VALARM");
            push_ics_line(out, "ACTION:DISPLAY");
            push_ics_line(
                out,
                &format!("TRIGGER:{}", format_ics_trigger(reminder.offset_seconds)),
            );
            push_ics_line(
                out,
                &format!("DESCRIPTION:{}", escape_ics_text(eff_title)),
            );
            push_ics_line(out, "END:VALARM");
        }
        push_ics_line(out, "END:VEVENT");
}

// ---------------------------------------------------------------------------
// iCalendar parsing — RFC 5545 import (C-8)
// ---------------------------------------------------------------------------

/// Why a whole `.ics` document could not be imported at all. A
/// document-level failure imports NOTHING: the file's structure is
/// too unreliable to trust any component inside it. Per-component
/// problems are NOT this — they are per-event rejections inside an
/// [`IcsImportReport`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IcsImportError {
    #[error("the import text is empty")]
    Empty,
    #[error("the import text is not an iCalendar document (no BEGIN:VCALENDAR)")]
    NotCalendar,
    #[error("unsupported iCalendar VERSION: {0} (only 2.0 is imported)")]
    UnsupportedVersion(String),
    #[error("unsupported CALSCALE: {0} (only GREGORIAN is imported)")]
    UnsupportedCalendarScale(String),
    #[error("malformed content line: {0}")]
    MalformedLine(String),
    #[error("a folded continuation line appears before any content line")]
    MalformedFolding,
    #[error("component {0} is never closed")]
    UnterminatedComponent(String),
}

/// A typed reason one component was NOT imported. Nothing with one
/// of these reasons is partially imported: the whole event is
/// rejected, so an imported event never differs silently from the
/// file's meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcsRejectReason {
    /// A content line inside the component could not be parsed.
    MalformedLine { line: String },
    /// An unknown sub-component nested inside the VEVENT.
    InvalidComponent { component: String },
    /// A top-level component that is not a VEVENT (VTODO, VJOURNAL,
    /// VFREEBUSY, …): this core models events only.
    UnsupportedComponent { component: String },
    /// A detached component (a VEVENT carrying RECURRENCE-ID)
    /// whose UID names no master VEVENT in the same document
    /// (L-147): it is never imported as a standalone event and
    /// never silently dropped.
    DetachedWithoutMaster,
    /// A detached component whose RECURRENCE-ID is not a
    /// generated occurrence start of its master (L-147).
    DetachedNotAnOccurrence { recurrence_id: i64 },
    /// A detached component whose RECURRENCE-ID names an
    /// EXDATE-excluded occurrence of its master (L-147): the
    /// occurrence cannot be both excluded and overridden.
    DetachedOnExcludedOccurrence { recurrence_id: i64 },
    /// Two detached components in one document carry the same
    /// RECURRENCE-ID for the same master (L-147).
    DuplicateDetached { recurrence_id: i64 },
    /// A property whose data changes the event's meaning and which
    /// the model cannot carry (RDATE, EXRULE, TRANSP:TRANSPARENT).
    UnsupportedProperty { property: String, detail: String },
    /// A single-valued property appeared more than once; picking
    /// one would be a silent choice between two meanings.
    DuplicateProperty { property: String },
    MissingDtStart,
    MissingSummary,
    /// SUMMARY was present but is not a valid core title (empty, or
    /// carrying leading/trailing whitespace the core rejects).
    InvalidSummary,
    InvalidDateTime { property: String, value: String },
    /// A DATE-TIME with no `Z` and no TZID: a floating wall time.
    /// The core stores UTC instants, so a floating time has no
    /// honest instant to map to — it is never guessed as UTC.
    FloatingDateTime { property: String },
    /// A TZID naming a non-UTC zone. The core is UTC-only by
    /// design (no tz database), so the wall time cannot be
    /// resolved to an instant — never silently treated as UTC.
    NonUtcTimezone { property: String, tzid: String },
    /// DTEND / EXDATE carried DATE where DTSTART carried DATE-TIME
    /// (or the reverse).
    MismatchedDateTimeKind { property: String },
    UnsupportedValueType { property: String, value_type: String },
    EndBeforeStart,
    BothDtEndAndDuration,
    InvalidDuration { property: String, value: String },
    UnsupportedStatus { value: String },
    /// The RRULE is outside the core's documented subset; the
    /// message is the core parser's own typed error, verbatim.
    UnsupportedRrule { message: String },
    InvalidAttendee { value: String },
    UnsupportedPartStat { value: String },
    UnsupportedAlarmAction { action: String },
    UnsupportedAlarmProperty { property: String },
    InvalidAlarm { message: String },
    UnsupportedTrigger { value: String },
    InvalidTrigger { value: String },
    /// An `ATTACH` the reference-only attachment model cannot
    /// carry: `VALUE=BINARY` inline data (with or without an
    /// `ENCODING` parameter). The attachment's bytes ARE the
    /// property's value, so — unlike a dropped metadata property —
    /// there is no remaining content that honestly represents it,
    /// and inventing a reference for bytes the model never
    /// received would be fabrication; the event is rejected.
    UnsupportedAttachment { detail: String },
    /// An `ATTACH;VALUE=URI` that is malformed for the model: an
    /// empty reference value, an empty filename parameter, or an
    /// unparsable declared-size parameter.
    InvalidAttachment { detail: String },
}

impl IcsRejectReason {
    /// Stable machine-readable code for this reason (the calendar
    /// service surfaces it in its import report JSON).
    pub fn code(&self) -> &'static str {
        match self {
            IcsRejectReason::MalformedLine { .. } => "malformed_line",
            IcsRejectReason::InvalidComponent { .. } => "invalid_component",
            IcsRejectReason::UnsupportedComponent { .. } => "unsupported_component",
            IcsRejectReason::DetachedWithoutMaster => "detached_without_master",
            IcsRejectReason::DetachedNotAnOccurrence { .. } => "detached_not_an_occurrence",
            IcsRejectReason::DetachedOnExcludedOccurrence { .. } => {
                "detached_on_excluded_occurrence"
            }
            IcsRejectReason::DuplicateDetached { .. } => "duplicate_detached",
            IcsRejectReason::UnsupportedProperty { .. } => "unsupported_property",
            IcsRejectReason::DuplicateProperty { .. } => "duplicate_property",
            IcsRejectReason::MissingDtStart => "missing_dtstart",
            IcsRejectReason::MissingSummary => "missing_summary",
            IcsRejectReason::InvalidSummary => "invalid_summary",
            IcsRejectReason::InvalidDateTime { .. } => "invalid_datetime",
            IcsRejectReason::FloatingDateTime { .. } => "floating_datetime",
            IcsRejectReason::NonUtcTimezone { .. } => "non_utc_timezone",
            IcsRejectReason::MismatchedDateTimeKind { .. } => "mismatched_datetime_kind",
            IcsRejectReason::UnsupportedValueType { .. } => "unsupported_value_type",
            IcsRejectReason::EndBeforeStart => "end_before_start",
            IcsRejectReason::BothDtEndAndDuration => "dtend_and_duration_both_present",
            IcsRejectReason::InvalidDuration { .. } => "invalid_duration",
            IcsRejectReason::UnsupportedStatus { .. } => "unsupported_status",
            IcsRejectReason::UnsupportedRrule { .. } => "unsupported_rrule",
            IcsRejectReason::InvalidAttendee { .. } => "invalid_attendee",
            IcsRejectReason::UnsupportedPartStat { .. } => "unsupported_partstat",
            IcsRejectReason::UnsupportedAlarmAction { .. } => "unsupported_alarm_action",
            IcsRejectReason::UnsupportedAlarmProperty { .. } => "unsupported_alarm_property",
            IcsRejectReason::InvalidAlarm { .. } => "invalid_alarm",
            IcsRejectReason::UnsupportedTrigger { .. } => "unsupported_trigger",
            IcsRejectReason::InvalidTrigger { .. } => "invalid_trigger",
            IcsRejectReason::UnsupportedAttachment { .. } => "unsupported_attachment",
            IcsRejectReason::InvalidAttachment { .. } => "invalid_attachment",
        }
    }
}

impl std::fmt::Display for IcsRejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IcsRejectReason::MalformedLine { line } => {
                write!(f, "malformed content line: {line}")
            }
            IcsRejectReason::InvalidComponent { component } => {
                write!(f, "unsupported sub-component inside VEVENT: {component}")
            }
            IcsRejectReason::UnsupportedComponent { component } => {
                write!(f, "component {component} is not a VEVENT; only events are imported")
            }
            IcsRejectReason::DetachedWithoutMaster => write!(
                f,
                "detached component (RECURRENCE-ID) has no master VEVENT with the same UID in this document"
            ),
            IcsRejectReason::DetachedNotAnOccurrence { recurrence_id } => write!(
                f,
                "RECURRENCE-ID {recurrence_id} is not a generated occurrence start of its master"
            ),
            IcsRejectReason::DetachedOnExcludedOccurrence { recurrence_id } => write!(
                f,
                "RECURRENCE-ID {recurrence_id} names an EXDATE-excluded occurrence; an occurrence cannot be both excluded and overridden"
            ),
            IcsRejectReason::DuplicateDetached { recurrence_id } => write!(
                f,
                "two detached components carry RECURRENCE-ID {recurrence_id} for the same master"
            ),
            IcsRejectReason::UnsupportedProperty { property, detail } => {
                write!(f, "property {property} is not representable: {detail}")
            }
            IcsRejectReason::DuplicateProperty { property } => {
                write!(f, "property {property} appears more than once")
            }
            IcsRejectReason::MissingDtStart => write!(f, "VEVENT has no DTSTART"),
            IcsRejectReason::MissingSummary => write!(f, "VEVENT has no SUMMARY"),
            IcsRejectReason::InvalidSummary => {
                write!(f, "SUMMARY is not a valid event title (empty or whitespace-padded)")
            }
            IcsRejectReason::InvalidDateTime { property, value } => {
                write!(f, "invalid date/time value for {property}: {value}")
            }
            IcsRejectReason::FloatingDateTime { property } => write!(
                f,
                "{property} is a floating time (no Z, no TZID); this core stores UTC instants only"
            ),
            IcsRejectReason::NonUtcTimezone { property, tzid } => write!(
                f,
                "{property} carries TZID {tzid}; this core is UTC-only and cannot resolve that zone"
            ),
            IcsRejectReason::MismatchedDateTimeKind { property } => {
                write!(f, "{property} value kind (DATE vs DATE-TIME) differs from DTSTART")
            }
            IcsRejectReason::UnsupportedValueType { property, value_type } => {
                write!(f, "{property} has unsupported VALUE type {value_type}")
            }
            IcsRejectReason::EndBeforeStart => write!(f, "event end precedes its start"),
            IcsRejectReason::BothDtEndAndDuration => {
                write!(f, "VEVENT carries both DTEND and DURATION")
            }
            IcsRejectReason::InvalidDuration { property, value } => {
                write!(f, "invalid duration value for {property}: {value}")
            }
            IcsRejectReason::UnsupportedStatus { value } => {
                write!(f, "unsupported STATUS value: {value}")
            }
            IcsRejectReason::UnsupportedRrule { message } => {
                write!(f, "RRULE outside the supported subset: {message}")
            }
            IcsRejectReason::InvalidAttendee { value } => {
                write!(f, "ATTENDEE is not a mailto: address: {value}")
            }
            IcsRejectReason::UnsupportedPartStat { value } => {
                write!(f, "unsupported PARTSTAT value: {value}")
            }
            IcsRejectReason::UnsupportedAlarmAction { action } => write!(
                f,
                "VALARM ACTION {action} is not representable; the reminder model renders DISPLAY only"
            ),
            IcsRejectReason::UnsupportedAlarmProperty { property } => {
                write!(f, "VALARM property {property} is not representable in the reminder model")
            }
            IcsRejectReason::InvalidAlarm { message } => {
                write!(f, "invalid VALARM: {message}")
            }
            IcsRejectReason::UnsupportedTrigger { value } => {
                write!(f, "unsupported VALARM TRIGGER: {value}")
            }
            IcsRejectReason::InvalidTrigger { value } => {
                write!(f, "invalid VALARM TRIGGER duration: {value}")
            }
            IcsRejectReason::UnsupportedAttachment { detail } => {
                write!(f, "ATTACH is not representable in the reference-only attachment model: {detail}")
            }
            IcsRejectReason::InvalidAttachment { detail } => {
                write!(f, "invalid ATTACH: {detail}")
            }
        }
    }
}

/// A named, non-fatal loss recorded during import: the event (or
/// calendar) WAS imported, and this is exactly what the file carried
/// that the model does not. A warning never changes an imported
/// event's times, title, recurrence or attendance — it names data
/// the model has no field for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcsImportWarning {
    /// The source UID. Imported events get fresh core ids; the
    /// model has no field for a foreign UID, so it is preserved
    /// here in the report and nowhere else.
    ForeignUidNotPreserved { uid: String },
    /// RFC 5545 requires UID, but the model does not use it, so a
    /// missing one is a warning, not a rejection.
    MissingUid,
    /// DTSTAMP is likewise model-external (the importing store
    /// stamps its own times); a missing one is only noted.
    MissingDtstamp,
    /// A known property the model has no field for (ORGANIZER,
    /// SEQUENCE, LAST-MODIFIED, CLASS, PRIORITY, CATEGORIES, URL,
    /// GEO, …). Dropped, and named here.
    DroppedProperty { property: String },
    /// An X- property or otherwise unknown property. Dropped, and
    /// named here.
    UnknownPropertyIgnored { property: String },
    /// A parameter on a TEXT property (LANGUAGE, ALTREP, …) — the
    /// model carries the text only.
    PropertyParameterDropped { property: String, parameter: String },
    /// A parameter on ATTENDEE other than PARTSTAT (CN, ROLE,
    /// CUTYPE, RSVP, …). The exporter never invents these and the
    /// importer never does either: the model carries email +
    /// PARTSTAT only, so the rest are named here and dropped.
    AttendeeParameterDropped { parameter: String },
    /// A VALARM property beyond ACTION / TRIGGER / DESCRIPTION
    /// (the alarm DESCRIPTION is derived from the event title on
    /// export, so it is not stored).
    AlarmPropertyDropped { property: String },
    /// A VTIMEZONE component: its definitions are dropped. Any
    /// event actually referencing a non-UTC TZID is rejected
    /// per-event ([`IcsRejectReason::NonUtcTimezone`]); this
    /// warning covers the definition block itself.
    TimezoneDefinitionDropped,
    /// X-WR-TIMEZONE on the VCALENDAR: events import into the
    /// target calendar as UTC instants / UTC-midnight dates; the
    /// file's calendar-level zone name is not applied.
    CalendarTimezoneNotApplied { timezone: String },
    /// A METHOD on the VCALENDAR (an iTIP message): the components
    /// are imported as data; no iTIP semantics are applied.
    MethodNotApplied { method: String },
}

impl IcsImportWarning {
    /// Stable machine-readable code for this warning.
    pub fn code(&self) -> &'static str {
        match self {
            IcsImportWarning::ForeignUidNotPreserved { .. } => "foreign_uid_not_preserved",
            IcsImportWarning::MissingUid => "missing_uid",
            IcsImportWarning::MissingDtstamp => "missing_dtstamp",
            IcsImportWarning::DroppedProperty { .. } => "dropped_property",
            IcsImportWarning::UnknownPropertyIgnored { .. } => "unknown_property_ignored",
            IcsImportWarning::PropertyParameterDropped { .. } => "property_parameter_dropped",
            IcsImportWarning::AttendeeParameterDropped { .. } => "attendee_parameter_dropped",
            IcsImportWarning::AlarmPropertyDropped { .. } => "alarm_property_dropped",
            IcsImportWarning::TimezoneDefinitionDropped => "timezone_definition_dropped",
            IcsImportWarning::CalendarTimezoneNotApplied { .. } => {
                "calendar_timezone_not_applied"
            }
            IcsImportWarning::MethodNotApplied { .. } => "method_not_applied",
        }
    }
}

impl std::fmt::Display for IcsImportWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IcsImportWarning::ForeignUidNotPreserved { uid } => write!(
                f,
                "foreign UID {uid} not preserved: imported events get fresh core ids and the model has no foreign-UID field"
            ),
            IcsImportWarning::MissingUid => write!(f, "VEVENT carried no UID"),
            IcsImportWarning::MissingDtstamp => write!(f, "VEVENT carried no DTSTAMP"),
            IcsImportWarning::DroppedProperty { property } => {
                write!(f, "property {property} dropped: the model has no field for it")
            }
            IcsImportWarning::UnknownPropertyIgnored { property } => {
                write!(f, "unknown property {property} ignored")
            }
            IcsImportWarning::PropertyParameterDropped { property, parameter } => write!(
                f,
                "parameter {parameter} on {property} dropped: the model carries the value only"
            ),
            IcsImportWarning::AttendeeParameterDropped { parameter } => write!(
                f,
                "ATTENDEE parameter {parameter} dropped: the model carries email and PARTSTAT only"
            ),
            IcsImportWarning::AlarmPropertyDropped { property } => {
                write!(f, "VALARM property {property} dropped: the reminder model carries the offset only")
            }
            IcsImportWarning::TimezoneDefinitionDropped => {
                write!(f, "VTIMEZONE definition dropped: this core is UTC-only")
            }
            IcsImportWarning::CalendarTimezoneNotApplied { timezone } => write!(
                f,
                "calendar timezone {timezone} not applied: imported events are UTC instants in the target calendar"
            ),
            IcsImportWarning::MethodNotApplied { method } => {
                write!(f, "iTIP METHOD {method} not applied: components were imported as data")
            }
        }
    }
}

/// One successfully imported VEVENT, as an [`EventDraft`] addressed
/// at the target calendar the caller passed to [`parse_ics`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedEvent {
    /// Ordinal of the component within the file (0-based, counting
    /// every top-level component, VEVENT or not).
    pub index: usize,
    /// The file's UID for this event, if it carried one. The draft
    /// gets a fresh core id when stored — see
    /// [`IcsImportWarning::ForeignUidNotPreserved`].
    pub foreign_uid: Option<String>,
    /// The file's CREATED stamp (unix seconds, UTC), if present and
    /// valid. Reported, not applied: the importing store stamps
    /// its own created/updated times, exactly as a create does.
    pub source_created_at: Option<i64>,
    /// The file's DTSTAMP (unix seconds, UTC), likewise reported,
    /// not applied.
    pub source_dtstamp: Option<i64>,
    pub draft: EventDraft,
    pub warnings: Vec<IcsImportWarning>,
    /// The component's RECURRENCE-ID (L-147), when it was a
    /// detached component. [`parse_ics`] resolves these before
    /// returning: a detached component that attaches is NOT a
    /// separate entry here — its payload lands in the master's
    /// `draft.overrides` — so every entry in a returned report
    /// has `recurrence_id: None`; the field exists so the
    /// conversion stage can carry the value to the resolver.
    pub recurrence_id: Option<i64>,
}

/// One component that was NOT imported, with its typed reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedImport {
    /// Ordinal of the component within the file (see
    /// [`ImportedEvent::index`]).
    pub index: usize,
    /// The component name (`VEVENT`, `VTODO`, …).
    pub component: String,
    /// The component's UID, if it carried one and it could be read.
    pub foreign_uid: Option<String>,
    pub reason: IcsRejectReason,
}

/// The outcome of parsing one `.ics` document: every top-level
/// component is accounted for exactly once — imported, rejected
/// with a typed reason, or (VTIMEZONE only) named in the report
/// warnings. Nothing is silently dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcsImportReport {
    /// The VCALENDAR's `X-WR-CALNAME`, unescaped, when present.
    /// Reported only: importing never renames the target calendar.
    pub calendar_name: Option<String>,
    pub imported: Vec<ImportedEvent>,
    pub rejected: Vec<RejectedImport>,
    /// Calendar-level warnings (file-level constructs dropped or
    /// not applied — see [`IcsImportWarning`]).
    pub warnings: Vec<IcsImportWarning>,
}

/// One parsed content line: name, parameters, value. Parameter
/// names are uppercased; parameter values are unquoted but
/// otherwise verbatim (their case is significant, e.g. TZID).
#[derive(Debug, Clone)]
struct IcsProp {
    name: String,
    params: Vec<(String, Vec<String>)>,
    value: String,
}

impl IcsProp {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, vs)| vs.first())
            .map(|v| v.as_str())
    }
}

/// Split `s` on `sep`, ignoring separators inside double quotes.
fn split_quoted(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in s.chars() {
        if c == '"' {
            in_quotes = !in_quotes;
            cur.push(c);
        } else if c == sep && !in_quotes {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

fn unquote_param(value: &str) -> String {
    let v = value.trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

/// Parse one logical content line into name / params / value. The
/// value separator is the first colon outside double quotes
/// (parameter values may be quoted strings containing colons).
fn parse_prop_line(line: &str) -> Option<IcsProp> {
    let mut in_quotes = false;
    let mut colon: Option<usize> = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let left = &line[..colon];
    let value = line[colon + 1..].to_string();
    let mut parts = split_quoted(left, ';').into_iter();
    let raw_name = parts.next()?.trim().to_string();
    // A group prefix (`item1.UID`) is presentation grouping only.
    let name = raw_name
        .rsplit_once('.')
        .map(|(_, n)| n)
        .unwrap_or(&raw_name)
        .trim()
        .to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    let mut params = Vec::new();
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (pname, pvalues) = match part.split_once('=') {
            Some((n, v)) => (
                n.trim().to_ascii_uppercase(),
                split_quoted(v, ',').iter().map(|x| unquote_param(x)).collect::<Vec<String>>(),
            ),
            None => (part.to_ascii_uppercase(), Vec::new()),
        };
        params.push((pname, pvalues));
    }
    Some(IcsProp { name, params, value })
}

/// Unfold a document per RFC 5545 §3.1 (the exact reverse of
/// [`fold_ics_line`]): a physical line starting with a space or a
/// horizontal tab continues the previous logical line, minus that
/// single first character. CRLF and LF endings are both accepted
/// (`str::lines` handles both).
fn unfold_ics(text: &str) -> std::result::Result<Vec<String>, IcsImportError> {
    let mut logical: Vec<String> = Vec::new();
    for physical in text.lines() {
        if physical.starts_with(' ') || physical.starts_with('\t') {
            let Some(last) = logical.last_mut() else {
                return Err(IcsImportError::MalformedFolding);
            };
            last.push_str(&physical[1..]);
        } else {
            logical.push(physical.to_string());
        }
    }
    Ok(logical)
}

/// Unescape a TEXT value per RFC 5545 §3.3.11 (the exact reverse of
/// [`escape_ics_text`]): `\\`, `\;`, `\,` and `\n` / `\N`. An
/// unknown escape keeps the escaped character and drops the
/// backslash (the common parser behavior); a trailing lone
/// backslash is kept.
fn unescape_ics_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') | Some('N') => out.push('\n'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Parse an RFC 5545 duration (`[+/-]P…`) to signed seconds: weeks
/// (standalone form only), days, and the `T` time part. Used for
/// both the DURATION property and VALARM TRIGGERs.
fn parse_ics_duration(value: &str) -> Option<i64> {
    let v = value.trim().to_ascii_uppercase();
    let (sign, rest) = match v.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1i64, v.strip_prefix('+').unwrap_or(&v)),
    };
    let rest = rest.strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }
    // Week form stands alone: `PnW`.
    if let Some(weeks) = rest.strip_suffix('W') {
        if weeks.is_empty() || !weeks.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        return weeks
            .parse::<i64>()
            .ok()?
            .checked_mul(7 * SECS_PER_DAY)
            .map(|s| sign * s);
    }
    let (date_part, time_part) = match rest.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (rest, None),
    };
    let mut total: i64 = 0;
    let mut any = false;
    fn read_component<'a>(s: &'a str, unit: char) -> Option<(i64, &'a str)> {
        let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        let after = &s[digits.len()..];
        let after = after.strip_prefix(unit)?;
        Some((digits.parse::<i64>().ok()?, after))
    }
    let mut rest_date = date_part;
    if !rest_date.is_empty() {
        let (days, after) = read_component(rest_date, 'D')?;
        total = total.checked_add(days.checked_mul(SECS_PER_DAY)?)?;
        any = true;
        rest_date = after;
        if !rest_date.is_empty() {
            return None;
        }
    }
    if let Some(time) = time_part {
        if time.is_empty() && !any {
            return None;
        }
        let mut rest_time = time;
        // H, M, S in RFC order; each optional, at least the T part
        // must carry one of them when nothing preceded it.
        for (unit, mult) in [('H', 3600i64), ('M', 60i64), ('S', 1i64)] {
            if rest_time.is_empty() {
                break;
            }
            if let Some((n, after)) = read_component(rest_time, unit) {
                total = total.checked_add(n.checked_mul(mult)?)?;
                any = true;
                rest_time = after;
            }
        }
        if !rest_time.is_empty() || !any {
            return None;
        }
    }
    if !any {
        return None;
    }
    Some(sign * total)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IcsTimeKind {
    Date,
    DateTime,
}

#[derive(Debug, Clone, Copy)]
struct ParsedIcsTime {
    ts: i64,
    kind: IcsTimeKind,
}

/// Parse a DATE or DATE-TIME property value with its parameters,
/// under this core's UTC-only time model. Exactly the exporter's
/// forms are accepted — UTC DATE-TIMEs (`…Z`) and DATEs — plus a
/// TZID that names UTC itself. Floating times and non-UTC TZIDs
/// are typed rejections, never guesses.
fn parse_ics_time(
    prop: &IcsProp,
    property: &str,
) -> std::result::Result<ParsedIcsTime, IcsRejectReason> {
    let invalid = |value: &str| IcsRejectReason::InvalidDateTime {
        property: property.to_string(),
        value: value.to_string(),
    };
    if let Some(vt) = prop.param("VALUE") {
        let vt_up = vt.to_ascii_uppercase();
        if vt_up != "DATE" && vt_up != "DATE-TIME" {
            return Err(IcsRejectReason::UnsupportedValueType {
                property: property.to_string(),
                value_type: vt.to_string(),
            });
        }
    }
    let value_type = prop.param("VALUE").map(|v| v.to_ascii_uppercase());
    let v = prop.value.trim().to_ascii_uppercase();
    // Only digits / T / Z may appear; this also keeps the byte
    // slicing inside `parse_until` on char boundaries.
    if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit() || c == 'T' || c == 'Z') {
        return Err(invalid(&prop.value));
    }
    let is_date_shape = v.len() == 8;
    if is_date_shape {
        if value_type.as_deref() == Some("DATE-TIME") {
            return Err(invalid(&prop.value));
        }
        if prop.param("TZID").is_some() {
            return Err(invalid(&prop.value));
        }
        let ts = parse_until(&v).map_err(|_| invalid(&prop.value))?;
        return Ok(ParsedIcsTime { ts, kind: IcsTimeKind::Date });
    }
    if value_type.as_deref() == Some("DATE") {
        return Err(invalid(&prop.value));
    }
    // DATE-TIME shape: YYYYMMDDTHHMMSS with an optional trailing Z.
    let has_z = v.ends_with('Z');
    if let Some(tzid) = prop.param("TZID") {
        if tzid != "UTC" && tzid != "Etc/UTC" {
            return Err(IcsRejectReason::NonUtcTimezone {
                property: property.to_string(),
                tzid: tzid.to_string(),
            });
        }
        // A TZID naming UTC is resolvable with or without the Z
        // suffix: both forms name the same instant, so there is
        // nothing to guess.
    } else if !has_z {
        return Err(IcsRejectReason::FloatingDateTime {
            property: property.to_string(),
        });
    }
    let ts = parse_until(&v).map_err(|_| invalid(&prop.value))?;
    Ok(ParsedIcsTime { ts, kind: IcsTimeKind::DateTime })
}

fn push_warning(warnings: &mut Vec<IcsImportWarning>, warning: IcsImportWarning) {
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

/// The raw lines of one VEVENT, split from its VALARM blocks.
struct RawEvent {
    lines: Vec<String>,
    alarms: Vec<Vec<String>>,
    nested_unknown: Option<String>,
}

/// Convert one raw VEVENT into an [`ImportedEvent`], or reject it
/// whole with a typed reason. Validation order is fixed so a file
/// with several problems always reports the same first reason.
fn convert_vevent(
    raw: &RawEvent,
    index: usize,
    calendar_id: &CalendarId,
) -> std::result::Result<ImportedEvent, RejectedImport> {
    let reject = |foreign_uid: Option<String>, reason: IcsRejectReason| RejectedImport {
        index,
        component: "VEVENT".to_string(),
        foreign_uid,
        reason,
    };
    let mut props: Vec<IcsProp> = Vec::new();
    for line in &raw.lines {
        if line.trim().is_empty() {
            continue;
        }
        match parse_prop_line(line) {
            Some(p) => props.push(p),
            None => {
                return Err(reject(
                    None,
                    IcsRejectReason::MalformedLine { line: line.clone() },
                ))
            }
        }
    }
    let named = |name: &str| -> Vec<&IcsProp> {
        props.iter().filter(|p| p.name == name).collect()
    };
    let foreign_uid = named("UID")
        .first()
        .map(|p| p.value.trim().to_string())
        .filter(|u| !u.is_empty());
    let fail = |reason: IcsRejectReason| -> RejectedImport {
        reject(foreign_uid.clone(), reason)
    };
    if let Some(component) = &raw.nested_unknown {
        return Err(fail(IcsRejectReason::InvalidComponent {
            component: component.clone(),
        }));
    }
    // L-147: a RECURRENCE-ID no longer rejects the component —
    // it marks a detached instance, parsed below (after DTSTART,
    // whose kind it must match) and resolved against its master
    // by [`parse_ics`] in a second pass.
    for property in ["RDATE", "EXRULE"] {
        if !named(property).is_empty() {
            return Err(fail(IcsRejectReason::UnsupportedProperty {
                property: property.to_string(),
                detail: "extra recurrence dates/rules are not representable; only RRULE + EXDATE are".to_string(),
            }));
        }
    }
    if let Some(transp) = named("TRANSP").first() {
        if transp.value.trim().to_ascii_uppercase() != "OPAQUE" {
            return Err(fail(IcsRejectReason::UnsupportedProperty {
                property: "TRANSP".to_string(),
                detail: format!(
                    "TRANSP={} would change free/busy meaning; the model derives busy-ness from STATUS only",
                    transp.value.trim()
                ),
            }));
        }
    }
    for property in [
        "UID", "DTSTAMP", "CREATED", "DTSTART", "DTEND", "DURATION", "SUMMARY", "DESCRIPTION",
        "LOCATION", "STATUS", "RRULE", "TRANSP", "ORGANIZER", "RECURRENCE-ID",
    ] {
        if named(property).len() > 1 {
            return Err(fail(IcsRejectReason::DuplicateProperty {
                property: property.to_string(),
            }));
        }
    }

    // -- times ------------------------------------------------------
    let Some(dtstart_prop) = named("DTSTART").into_iter().next() else {
        return Err(fail(IcsRejectReason::MissingDtStart));
    };
    let start = match parse_ics_time(dtstart_prop, "DTSTART") {
        Ok(t) => t,
        Err(r) => return Err(fail(r)),
    };
    let all_day = start.kind == IcsTimeKind::Date;
    let end_prop = named("DTEND").into_iter().next();
    let duration_prop = named("DURATION").into_iter().next();
    if end_prop.is_some() && duration_prop.is_some() {
        return Err(fail(IcsRejectReason::BothDtEndAndDuration));
    }
    let end_ts = if let Some(ep) = end_prop {
        let parsed = match parse_ics_time(ep, "DTEND") {
            Ok(t) => t,
            Err(r) => return Err(fail(r)),
        };
        if parsed.kind != start.kind {
            return Err(fail(IcsRejectReason::MismatchedDateTimeKind {
                property: "DTEND".to_string(),
            }));
        }
        parsed.ts
    } else if let Some(dp) = duration_prop {
        let secs = match parse_ics_duration(&dp.value) {
            Some(s) if s >= 0 => s,
            _ => {
                return Err(fail(IcsRejectReason::InvalidDuration {
                    property: "DURATION".to_string(),
                    value: dp.value.clone(),
                }))
            }
        };
        match start.ts.checked_add(secs) {
            Some(e) => e,
            None => {
                return Err(fail(IcsRejectReason::InvalidDuration {
                    property: "DURATION".to_string(),
                    value: dp.value.clone(),
                }))
            }
        }
    } else {
        // RFC 5545 defaults when neither DTEND nor DURATION is
        // present: a DATE event lasts one day; a DATE-TIME event
        // ends at its start.
        if all_day { start.ts + SECS_PER_DAY } else { start.ts }
    };
    if end_ts < start.ts {
        return Err(fail(IcsRejectReason::EndBeforeStart));
    }

    // -- recurrence-id (L-147) ------------------------------------
    // A detached component's RECURRENCE-ID: parsed with the same
    // UTC discipline as every other time in the component, and
    // its kind (DATE vs DATE-TIME) must match DTSTART's, exactly
    // as DTEND's must.
    let recurrence_id = match named("RECURRENCE-ID").into_iter().next() {
        None => None,
        Some(p) => {
            let parsed = match parse_ics_time(p, "RECURRENCE-ID") {
                Ok(t) => t,
                Err(r) => return Err(fail(r)),
            };
            if parsed.kind != start.kind {
                return Err(fail(IcsRejectReason::MismatchedDateTimeKind {
                    property: "RECURRENCE-ID".to_string(),
                }));
            }
            Some(parsed.ts)
        }
    };

    // -- title ------------------------------------------------------
    let Some(summary_prop) = named("SUMMARY").into_iter().next() else {
        return Err(fail(IcsRejectReason::MissingSummary));
    };
    let title = unescape_ics_text(&summary_prop.value);
    if title.is_empty() || title.trim() != title {
        return Err(fail(IcsRejectReason::InvalidSummary));
    }

    // -- status -----------------------------------------------------
    let status = match named("STATUS").into_iter().next() {
        None => EventStatus::Confirmed,
        Some(p) => match p.value.trim().to_ascii_uppercase().as_str() {
            "CONFIRMED" => EventStatus::Confirmed,
            "TENTATIVE" => EventStatus::Tentative,
            "CANCELLED" => EventStatus::Cancelled,
            _ => {
                return Err(fail(IcsRejectReason::UnsupportedStatus {
                    value: p.value.trim().to_string(),
                }))
            }
        },
    };

    // -- recurrence -------------------------------------------------
    let recurrence = match named("RRULE").into_iter().next() {
        None => None,
        Some(p) => match Recurrence::parse_rrule(p.value.trim()) {
            Ok(rec) => Some(rec),
            Err(e) => {
                return Err(fail(IcsRejectReason::UnsupportedRrule {
                    message: e.to_string(),
                }))
            }
        },
    };

    // A detached component (L-147) is a complete replacement for
    // ONE instance: it carries no recurrence properties of its
    // own — an RRULE or EXDATE on it has no honest reading here.
    if recurrence_id.is_some() {
        if named("RRULE").len() > 0 {
            return Err(fail(IcsRejectReason::UnsupportedProperty {
                property: "RRULE".to_string(),
                detail: "a detached component (RECURRENCE-ID) carries no recurrence rule".to_string(),
            }));
        }
        if named("EXDATE").len() > 0 {
            return Err(fail(IcsRejectReason::UnsupportedProperty {
                property: "EXDATE".to_string(),
                detail: "a detached component (RECURRENCE-ID) carries no exclusions".to_string(),
            }));
        }
    }

    // -- exdates ----------------------------------------------------
    let mut exdates: Vec<i64> = Vec::new();
    for ep in named("EXDATE") {
        for piece in ep.value.split(',') {
            let piece = piece.trim();
            if piece.is_empty() {
                return Err(fail(IcsRejectReason::InvalidDateTime {
                    property: "EXDATE".to_string(),
                    value: ep.value.clone(),
                }));
            }
            let single = IcsProp {
                name: ep.name.clone(),
                params: ep.params.clone(),
                value: piece.to_string(),
            };
            let parsed = match parse_ics_time(&single, "EXDATE") {
                Ok(t) => t,
                Err(r) => return Err(fail(r)),
            };
            if parsed.kind != start.kind {
                return Err(fail(IcsRejectReason::MismatchedDateTimeKind {
                    property: "EXDATE".to_string(),
                }));
            }
            exdates.push(parsed.ts);
        }
    }
    exdates.sort_unstable();
    exdates.dedup();

    // -- source stamps (reported, never applied) --------------------
    let source_stamp = |name: &str| -> std::result::Result<Option<i64>, RejectedImport> {
        match named(name).into_iter().next() {
            None => Ok(None),
            Some(p) => match parse_ics_time(p, name) {
                Ok(t) if t.kind == IcsTimeKind::DateTime => Ok(Some(t.ts)),
                Ok(_) => Err(fail(IcsRejectReason::InvalidDateTime {
                    property: name.to_string(),
                    value: p.value.clone(),
                })),
                Err(r) => Err(fail(r)),
            },
        }
    };
    let source_dtstamp = source_stamp("DTSTAMP")?;
    let source_created_at = source_stamp("CREATED")?;

    // -- attendees --------------------------------------------------
    let mut warnings: Vec<IcsImportWarning> = Vec::new();
    let mut attendees: Vec<Attendee> = Vec::new();
    for ap in named("ATTENDEE") {
        let value = ap.value.trim();
        let email = if value.len() >= 7 && value[..7].eq_ignore_ascii_case("mailto:") {
            value[7..].trim()
        } else {
            return Err(fail(IcsRejectReason::InvalidAttendee {
                value: value.to_string(),
            }));
        };
        if email.is_empty() || email.chars().any(|c| c.is_whitespace()) {
            return Err(fail(IcsRejectReason::InvalidAttendee {
                value: value.to_string(),
            }));
        }
        let status = match ap.param("PARTSTAT") {
            None => AttendeeStatus::NeedsAction,
            Some(ps) => match ps.to_ascii_uppercase().as_str() {
                "NEEDS-ACTION" => AttendeeStatus::NeedsAction,
                "ACCEPTED" => AttendeeStatus::Accepted,
                "TENTATIVE" => AttendeeStatus::Tentative,
                "DECLINED" => AttendeeStatus::Declined,
                _ => {
                    return Err(fail(IcsRejectReason::UnsupportedPartStat {
                        value: ps.to_string(),
                    }))
                }
            },
        };
        for (pname, _) in &ap.params {
            if pname != "PARTSTAT" {
                push_warning(
                    &mut warnings,
                    IcsImportWarning::AttendeeParameterDropped { parameter: pname.clone() },
                );
            }
        }
        attendees.push(Attendee { email: email.to_string(), status });
    }

    // -- attachments (C-9) -------------------------------------------
    // `ATTACH;VALUE=URI` (the RFC default VALUE for ATTACH, so an
    // absent VALUE is URI too) imports as a reference attachment:
    // the value is the reference verbatim, FMTTYPE is the content
    // type, and the filename / declared size ride the parameters
    // the exporter emits (X-FILENAME / X-SIZE; the unprefixed
    // FILENAME / SIZE spellings are accepted as the same data).
    // A foreign URI attachment with no filename parameter takes
    // its filename from the reference's final path segment (query
    // / fragment stripped), falling back to the whole reference —
    // a URI's last segment is its conventional file name, and the
    // model requires a non-empty filename. Inline data
    // (VALUE=BINARY, or any ENCODING) is a typed rejection, per
    // the reason's own documentation: the bytes are never stored
    // as, or converted into, a reference string.
    let mut attachments: Vec<Attachment> = Vec::new();
    for ap in named("ATTACH") {
        if let Some(vt) = ap.param("VALUE") {
            let vt_up = vt.to_ascii_uppercase();
            if vt_up == "BINARY" {
                return Err(fail(IcsRejectReason::UnsupportedAttachment {
                    detail: "VALUE=BINARY carries inline attachment bytes; the model carries references only".to_string(),
                }));
            }
            if vt_up != "URI" {
                return Err(fail(IcsRejectReason::UnsupportedValueType {
                    property: "ATTACH".to_string(),
                    value_type: vt.to_string(),
                }));
            }
        }
        if let Some(encoding) = ap.param("ENCODING") {
            return Err(fail(IcsRejectReason::UnsupportedAttachment {
                detail: format!(
                    "ENCODING={encoding} marks inline encoded data; the model carries references only"
                ),
            }));
        }
        let reference = ap.value.trim().to_string();
        if reference.is_empty() {
            return Err(fail(IcsRejectReason::InvalidAttachment {
                detail: "the ATTACH value (the attachment reference) is empty".to_string(),
            }));
        }
        let filename = match ap.param("X-FILENAME").or_else(|| ap.param("FILENAME")) {
            Some(name) => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    return Err(fail(IcsRejectReason::InvalidAttachment {
                        detail: "the ATTACH filename parameter is empty".to_string(),
                    }));
                }
                name
            }
            None => {
                let segment = reference.rsplit('/').next().unwrap_or(&reference);
                let segment = segment.split(['?', '#']).next().unwrap_or(segment);
                if segment.is_empty() {
                    reference.clone()
                } else {
                    segment.to_string()
                }
            }
        };
        let content_type = ap.param("FMTTYPE").map(|v| v.to_string());
        let size_bytes = match ap.param("X-SIZE").or_else(|| ap.param("SIZE")) {
            None => None,
            Some(raw) => match raw.trim().parse::<u64>() {
                Ok(n) => Some(n),
                Err(_) => {
                    return Err(fail(IcsRejectReason::InvalidAttachment {
                        detail: format!("the ATTACH declared-size parameter is not a byte count: {raw}"),
                    }))
                }
            },
        };
        for (pname, _) in &ap.params {
            if !matches!(
                pname.as_str(),
                "VALUE" | "FMTTYPE" | "X-FILENAME" | "FILENAME" | "X-SIZE" | "SIZE"
            ) {
                push_warning(
                    &mut warnings,
                    IcsImportWarning::PropertyParameterDropped {
                        property: "ATTACH".to_string(),
                        parameter: pname.clone(),
                    },
                );
            }
        }
        attachments.push(Attachment { filename, content_type, reference, size_bytes });
    }

    // -- alarms -> reminders ----------------------------------------
    let event_duration = end_ts - start.ts;
    let mut reminders: Vec<Reminder> = Vec::new();
    for alarm_lines in &raw.alarms {
        let mut alarm_props: Vec<IcsProp> = Vec::new();
        for line in alarm_lines {
            if line.trim().is_empty() {
                continue;
            }
            match parse_prop_line(line) {
                Some(p) => alarm_props.push(p),
                None => {
                    return Err(fail(IcsRejectReason::InvalidAlarm {
                        message: format!("malformed content line: {line}"),
                    }))
                }
            }
        }
        let anamed = |name: &str| -> Vec<&IcsProp> {
            alarm_props.iter().filter(|p| p.name == name).collect()
        };
        let Some(action) = anamed("ACTION").into_iter().next() else {
            return Err(fail(IcsRejectReason::InvalidAlarm {
                message: "VALARM has no ACTION".to_string(),
            }));
        };
        let action_value = action.value.trim().to_ascii_uppercase();
        if action_value != "DISPLAY" {
            return Err(fail(IcsRejectReason::UnsupportedAlarmAction {
                action: action_value,
            }));
        }
        let Some(trigger) = anamed("TRIGGER").into_iter().next() else {
            return Err(fail(IcsRejectReason::InvalidAlarm {
                message: "VALARM has no TRIGGER".to_string(),
            }));
        };
        if let Some(vt) = trigger.param("VALUE") {
            if vt.to_ascii_uppercase() != "DURATION" {
                return Err(fail(IcsRejectReason::UnsupportedTrigger {
                    value: format!("VALUE={vt}:{}", trigger.value.trim()),
                }));
            }
        }
        let related = trigger.param("RELATED").unwrap_or("START").to_ascii_uppercase();
        if related != "START" && related != "END" {
            return Err(fail(IcsRejectReason::UnsupportedTrigger {
                value: format!("RELATED={related}"),
            }));
        }
        let Some(trigger_secs) = parse_ics_duration(&trigger.value) else {
            return Err(fail(IcsRejectReason::InvalidTrigger {
                value: trigger.value.clone(),
            }));
        };
        // The core offset is relative to the occurrence START:
        // fire = start - offset. A START-relative trigger fires at
        // start + trigger; an END-relative one at end + trigger —
        // both convert to an offset exactly.
        let offset_seconds = if related == "END" {
            -event_duration - trigger_secs
        } else {
            -trigger_secs
        };
        for p in &alarm_props {
            match p.name.as_str() {
                "ACTION" | "TRIGGER" | "DESCRIPTION" => {}
                "REPEAT" | "DURATION" => {
                    return Err(fail(IcsRejectReason::UnsupportedAlarmProperty {
                        property: p.name.clone(),
                    }))
                }
                other => push_warning(
                    &mut warnings,
                    IcsImportWarning::AlarmPropertyDropped { property: other.to_string() },
                ),
            }
        }
        reminders.push(Reminder { offset_seconds });
    }

    // -- warnings for everything else the model does not carry ------
    if foreign_uid.is_some() {
        push_warning(
            &mut warnings,
            IcsImportWarning::ForeignUidNotPreserved {
                uid: foreign_uid.clone().unwrap_or_default(),
            },
        );
    } else {
        push_warning(&mut warnings, IcsImportWarning::MissingUid);
    }
    if source_dtstamp.is_none() {
        push_warning(&mut warnings, IcsImportWarning::MissingDtstamp);
    }
    const HANDLED: &[&str] = &[
        "UID", "DTSTAMP", "CREATED", "DTSTART", "DTEND", "DURATION", "SUMMARY", "DESCRIPTION",
        "LOCATION", "STATUS", "RRULE", "EXDATE", "ATTENDEE", "ATTACH", "TRANSP", "RECURRENCE-ID",
    ];
    for p in &props {
        if HANDLED.contains(&p.name.as_str()) {
            continue;
        }
        if p.name.starts_with("X-") {
            push_warning(
                &mut warnings,
                IcsImportWarning::UnknownPropertyIgnored { property: p.name.clone() },
            );
        } else {
            push_warning(
                &mut warnings,
                IcsImportWarning::DroppedProperty { property: p.name.clone() },
            );
        }
    }
    for p in &props {
        if matches!(p.name.as_str(), "SUMMARY" | "DESCRIPTION" | "LOCATION") {
            for (pname, _) in &p.params {
                push_warning(
                    &mut warnings,
                    IcsImportWarning::PropertyParameterDropped {
                        property: p.name.clone(),
                        parameter: pname.clone(),
                    },
                );
            }
        }
    }

    let description = named("DESCRIPTION")
        .into_iter()
        .next()
        .map(|p| unescape_ics_text(&p.value));
    let location = named("LOCATION")
        .into_iter()
        .next()
        .map(|p| unescape_ics_text(&p.value));

    Ok(ImportedEvent {
        index,
        foreign_uid,
        source_created_at,
        source_dtstamp,
        draft: EventDraft {
            calendar_id: calendar_id.clone(),
            title,
            start: start.ts,
            end: end_ts,
            all_day,
            // The exporter drops timezone names by design and emits
            // UTC instants; the importer's drafts are therefore UTC,
            // exactly the field the exporter claims to carry.
            timezone: "UTC".to_string(),
            location,
            description,
            recurrence,
            exdates,
            reminders,
            attendees,
            attachments,
            status,
            overrides: Vec::new(),
        },
        warnings,
        recurrence_id,
    })
}

/// Parse an RFC 5545 iCalendar document into the core model — the
/// import half of C-8, pairing [`calendar_to_ics`]. Import is
/// atomic PER EVENT, never per file and never partial within an
/// event: every top-level component lands in exactly one of
/// [`IcsImportReport::imported`] (as a complete [`EventDraft`]) or
/// [`IcsImportReport::rejected`] (with a typed
/// [`IcsRejectReason`]), or is named in the report's calendar-level
/// warnings (`VTIMEZONE` definitions only). A structurally
/// unreadable document (not a VCALENDAR, unterminated, bad folding,
/// a non-2.0 VERSION, a non-GREGORIAN CALSCALE) fails whole with
/// an [`IcsImportError`] and imports nothing.
///
/// What the importer accepts is exactly what the exporter emits,
/// plus the wider foreign forms that map onto the model without
/// changing meaning:
///
/// - Line unfolding (the reverse of the exporter's 75-octet
///   folding), CRLF or LF endings, property parameters, and TEXT
///   unescaping (`\,` `\;` `\n` `\\`) for SUMMARY / DESCRIPTION /
///   LOCATION and the calendar name.
/// - `DTSTART` / `DTEND` as UTC DATE-TIMEs or DATEs, or a
///   `DURATION` in place of DTEND; with neither, the RFC defaults
///   (DATE: one day; DATE-TIME: zero duration). A DATE maps to the
///   UTC-midnight instant and sets `all_day` — exactly the instant
///   the exporter would have emitted for that date.
/// - `RRULE` through the core's OWN [`Recurrence::parse_rrule`]:
///   anything outside the documented subset rejects that event
///   with the parser's typed error — never a degraded rule.
/// - `EXDATE` (repeated properties and comma lists, DATE or UTC
///   DATE-TIME matching DTSTART's kind), `STATUS` (the exporter's
///   three values), `ATTENDEE` as `mailto:` + `PARTSTAT` (absent
///   PARTSTAT is the RFC's NEEDS-ACTION default; CN / ROLE and
///   every other parameter are dropped with a named warning —
///   never invented, mirroring the exporter), and `VALARM` with
///   `ACTION:DISPLAY` and a duration TRIGGER (START- or
///   END-relative; both convert exactly to the core's
///   start-relative reminder offset).
/// - `ATTACH;VALUE=URI` (or with no VALUE, the RFC default) as a
///   reference attachment (C-9): the value is the reference
///   verbatim, `FMTTYPE` the content type, and the filename /
///   declared size ride `X-FILENAME` / `X-SIZE` (the unprefixed
///   `FILENAME` / `SIZE` spellings are accepted as the same
///   data). A URI attachment with no filename parameter derives
///   its filename from the reference's final path segment.
///   Unknown ATTACH parameters are dropped with a named warning.
///
/// Honesty rules — each construct below is a typed per-event
/// REJECTION (the event is not imported at all), because importing
/// it would change its meaning or guess at one:
///
/// - `DTSTART` / `DTEND` / `EXDATE` with a TZID naming a non-UTC
///   zone, or a floating DATE-TIME with no zone at all: the core
///   is UTC-only, and a wall time is never silently read as UTC.
/// - `RDATE` / `EXRULE`,
///   `TRANSP:TRANSPARENT`, an RRULE outside the core subset, a
///   STATUS or PARTSTAT outside the model's values, a VALARM
///   whose ACTION is not DISPLAY or whose TRIGGER is absolute,
///   duplicated single-valued properties, and an end before the
///   start.
/// - `ATTACH` with `VALUE=BINARY` or an `ENCODING` parameter
///   (inline attachment bytes a reference model cannot carry —
///   see [`IcsRejectReason::UnsupportedAttachment`]), an `ATTACH`
///   VALUE type other than URI/BINARY, and a malformed `ATTACH`
///   (empty reference, empty filename parameter, unparsable
///   declared size).
/// - Non-VEVENT components (VTODO, VJOURNAL, VFREEBUSY, …) are
///   rejected as components: the model has no tasks or journals.
///
/// Detached components (L-147): a VEVENT carrying
/// `RECURRENCE-ID` attaches as an override to the master with
/// the same UID in the same document, order-independently (a
/// detached component may precede its master). Its payload is
/// the full replacement field set of the master's draft's
/// `overrides`. A detached component whose UID has no master in
/// the document, whose RECURRENCE-ID is not a generated
/// occurrence of that master, whose RECURRENCE-ID names an
/// EXDATE-excluded occurrence, or duplicating another detached
/// component's RECURRENCE-ID is a typed per-event rejection
/// ([`IcsRejectReason::DetachedWithoutMaster`] and siblings) —
/// never a standalone event, never a silent drop. A detached
/// component carrying its own RRULE or EXDATE is rejected as an
/// unsupported property: it has no honest reading.
///
/// Named WARNINGS (the event imports; the warning names what the
/// model does not carry): the foreign UID (imported events get
/// fresh core ids; the UID is preserved in the report only),
/// unknown / X- properties and known-but-unmodeled properties
/// (ORGANIZER, SEQUENCE, …), ATTENDEE parameters beyond PARTSTAT,
/// extra VALARM properties, a missing UID or DTSTAMP, a dropped
/// VTIMEZONE definition, an unapplied X-WR-TIMEZONE, and an iTIP
/// METHOD. `CREATED` / `DTSTAMP` are reported on each imported
/// event ([`ImportedEvent::source_created_at`] /
/// [`ImportedEvent::source_dtstamp`]), never applied — the
/// importing store stamps its own times. The target calendar's
/// name is never changed: `X-WR-CALNAME` is reported as
/// [`IcsImportReport::calendar_name`] only, and every draft's
/// timezone is `UTC` (the one field the exporter drops by design).
pub fn parse_ics(
    text: &str,
    calendar_id: &CalendarId,
) -> std::result::Result<IcsImportReport, IcsImportError> {
    if text.trim().is_empty() {
        return Err(IcsImportError::Empty);
    }
    let lines = unfold_ics(text)?;
    let mut pos = 0usize;
    let next_line = |pos: &mut usize| -> Option<String> {
        while *pos < lines.len() && lines[*pos].trim().is_empty() {
            *pos += 1;
        }
        if *pos >= lines.len() {
            return None;
        }
        let line = lines[*pos].clone();
        *pos += 1;
        Some(line)
    };
    let first = next_line(&mut pos)
        .ok_or_else(|| IcsImportError::NotCalendar)?;
    let first_prop = parse_prop_line(&first)
        .filter(|p| p.name == "BEGIN" && p.value.trim().eq_ignore_ascii_case("VCALENDAR"))
        .ok_or(IcsImportError::NotCalendar)?;

    let mut report = IcsImportReport {
        calendar_name: None,
        imported: Vec::new(),
        rejected: Vec::new(),
        warnings: Vec::new(),
    };
    let mut component_index: usize = 0;
    let mut closed = false;
    // L-147: converted VEVENTs collect here first; detached
    // components resolve against their masters in a second pass
    // after the whole document is read (order-independent — a
    // detached component may precede its master in the file).
    let mut converted: Vec<ImportedEvent> = Vec::new();
    while let Some(line) = next_line(&mut pos) {
        let Some(prop) = parse_prop_line(&line) else {
            return Err(IcsImportError::MalformedLine(line));
        };
        match prop.name.as_str() {
            "BEGIN" => {
                let component = prop.value.trim().to_ascii_uppercase();
                if component == "VEVENT" {
                    // Collect the raw block, splitting VALARMs out
                    // and noting unknown nested components.
                    let mut raw = RawEvent {
                        lines: Vec::new(),
                        alarms: Vec::new(),
                        nested_unknown: None,
                    };
                    let mut depth = 1usize;
                    let mut terminated = false;
                    while let Some(inner) = next_line(&mut pos) {
                        let Some(ip) = parse_prop_line(&inner) else {
                            raw.lines.push(inner);
                            continue;
                        };
                        if ip.name == "BEGIN" {
                            let nested = ip.value.trim().to_ascii_uppercase();
                            if nested == "VALARM" && depth == 1 {
                                let mut alarm_lines = Vec::new();
                                let mut alarm_closed = false;
                                while let Some(aline) = next_line(&mut pos) {
                                    let ap = parse_prop_line(&aline);
                                    if let Some(ap) = &ap {
                                        if ap.name == "END"
                                            && ap.value.trim().eq_ignore_ascii_case("VALARM")
                                        {
                                            alarm_closed = true;
                                            break;
                                        }
                                        if ap.name == "BEGIN" {
                                            return Err(
                                                IcsImportError::UnterminatedComponent(
                                                    "VALARM".to_string(),
                                                ),
                                            );
                                        }
                                    }
                                    alarm_lines.push(aline);
                                }
                                if !alarm_closed {
                                    return Err(IcsImportError::UnterminatedComponent(
                                        "VALARM".to_string(),
                                    ));
                                }
                                raw.alarms.push(alarm_lines);
                                continue;
                            }
                            if raw.nested_unknown.is_none() {
                                raw.nested_unknown = Some(nested);
                            }
                            depth += 1;
                            continue;
                        }
                        if ip.name == "END" {
                            let ending = ip.value.trim().to_ascii_uppercase();
                            if ending == "VEVENT" && depth == 1 {
                                terminated = true;
                                break;
                            }
                            if ending == "VCALENDAR" {
                                return Err(IcsImportError::UnterminatedComponent(
                                    "VEVENT".to_string(),
                                ));
                            }
                            depth = depth.saturating_sub(1);
                            continue;
                        }
                        if depth == 1 {
                            raw.lines.push(inner);
                        }
                    }
                    if !terminated {
                        return Err(IcsImportError::UnterminatedComponent(
                            "VEVENT".to_string(),
                        ));
                    }
                    match convert_vevent(&raw, component_index, calendar_id) {
                        Ok(imported) => converted.push(imported),
                        Err(rejected) => report.rejected.push(rejected),
                    }
                    component_index += 1;
                } else {
                    // Skip the whole component block, counting
                    // nesting, scanning for a UID for the report.
                    let mut depth = 1usize;
                    let mut foreign_uid: Option<String> = None;
                    let mut terminated = false;
                    while let Some(inner) = next_line(&mut pos) {
                        let ip = parse_prop_line(&inner);
                        if let Some(ip) = &ip {
                            if ip.name == "BEGIN" {
                                depth += 1;
                            } else if ip.name == "END" {
                                depth -= 1;
                                if depth == 0 {
                                    terminated = true;
                                    break;
                                }
                            } else if ip.name == "UID" && foreign_uid.is_none() {
                                let uid = ip.value.trim().to_string();
                                if !uid.is_empty() {
                                    foreign_uid = Some(uid);
                                }
                            }
                        }
                    }
                    if !terminated {
                        return Err(IcsImportError::UnterminatedComponent(component));
                    }
                    if component == "VTIMEZONE" {
                        push_warning(
                            &mut report.warnings,
                            IcsImportWarning::TimezoneDefinitionDropped,
                        );
                    } else {
                        report.rejected.push(RejectedImport {
                            index: component_index,
                            component: component.clone(),
                            foreign_uid,
                            reason: IcsRejectReason::UnsupportedComponent { component },
                        });
                    }
                    component_index += 1;
                }
            }
            "END" => {
                if prop.value.trim().eq_ignore_ascii_case("VCALENDAR") {
                    closed = true;
                    break;
                }
                return Err(IcsImportError::MalformedLine(line));
            }
            "VERSION" => {
                let version = prop.value.trim().to_string();
                if version != "2.0" {
                    return Err(IcsImportError::UnsupportedVersion(version));
                }
            }
            "CALSCALE" => {
                let scale = prop.value.trim().to_ascii_uppercase();
                if scale != "GREGORIAN" {
                    return Err(IcsImportError::UnsupportedCalendarScale(scale));
                }
            }
            "X-WR-CALNAME" => {
                report.calendar_name = Some(unescape_ics_text(&prop.value));
            }
            "X-WR-TIMEZONE" => {
                let tz = prop.value.trim().to_string();
                if tz != "UTC" {
                    push_warning(
                        &mut report.warnings,
                        IcsImportWarning::CalendarTimezoneNotApplied { timezone: tz },
                    );
                }
            }
            "METHOD" => {
                push_warning(
                    &mut report.warnings,
                    IcsImportWarning::MethodNotApplied {
                        method: prop.value.trim().to_string(),
                    },
                );
            }
            "PRODID" => {}
            other => {
                if other.starts_with("X-") {
                    push_warning(
                        &mut report.warnings,
                        IcsImportWarning::UnknownPropertyIgnored {
                            property: other.to_string(),
                        },
                    );
                } else {
                    push_warning(
                        &mut report.warnings,
                        IcsImportWarning::DroppedProperty { property: other.to_string() },
                    );
                }
            }
        }
    }
    if !closed {
        return Err(IcsImportError::UnterminatedComponent("VCALENDAR".to_string()));
    }
    let _ = first_prop;
    // L-147 second pass: attach every detached component to the
    // master with the same UID in this document (the FIRST such
    // master, when a document repeats a UID). A detached
    // component that cannot attach is a typed per-event
    // rejection — never a standalone event, never a silent drop.
    let mut masters: Vec<ImportedEvent> = Vec::new();
    let mut detached_components: Vec<ImportedEvent> = Vec::new();
    for entry in converted {
        if entry.recurrence_id.is_some() {
            detached_components.push(entry);
        } else {
            masters.push(entry);
        }
    }
    for det in detached_components {
        let rid = det.recurrence_id.expect("detached components carry one");
        let reject_det = |reason: IcsRejectReason| RejectedImport {
            index: det.index,
            component: "VEVENT".to_string(),
            foreign_uid: det.foreign_uid.clone(),
            reason,
        };
        let master_pos = det
            .foreign_uid
            .as_deref()
            .and_then(|uid| masters.iter().position(|m| m.foreign_uid.as_deref() == Some(uid)));
        let Some(pos) = master_pos else {
            report.rejected.push(reject_det(IcsRejectReason::DetachedWithoutMaster));
            continue;
        };
        if masters[pos].draft.exdates.contains(&rid) {
            report
                .rejected
                .push(reject_det(IcsRejectReason::DetachedOnExcludedOccurrence {
                    recurrence_id: rid,
                }));
            continue;
        }
        if masters[pos].draft.overrides.iter().any(|o| o.recurrence_id == rid) {
            report
                .rejected
                .push(reject_det(IcsRejectReason::DuplicateDetached { recurrence_id: rid }));
            continue;
        }
        // Membership: the master's own start + rule generate the
        // candidate set (the generator reads nothing else).
        let probe = Event {
            id: EventId("import-probe".to_string()),
            calendar_id: masters[pos].draft.calendar_id.clone(),
            title: masters[pos].draft.title.clone(),
            start: masters[pos].draft.start,
            end: masters[pos].draft.end,
            all_day: masters[pos].draft.all_day,
            timezone: masters[pos].draft.timezone.clone(),
            location: None,
            description: None,
            recurrence: masters[pos].draft.recurrence.clone(),
            exdates: Vec::new(),
            reminders: Vec::new(),
            attendees: Vec::new(),
            attachments: Vec::new(),
            status: masters[pos].draft.status,
            overrides: Vec::new(),
            created_at: 0,
            updated_at: 0,
        };
        if !is_generated_occurrence(&probe, rid) {
            report
                .rejected
                .push(reject_det(IcsRejectReason::DetachedNotAnOccurrence {
                    recurrence_id: rid,
                }));
            continue;
        }
        let master = &mut masters[pos];
        master.draft.overrides.push(EventOverride {
            recurrence_id: rid,
            title: det.draft.title.clone(),
            start: det.draft.start,
            end: det.draft.end,
            all_day: det.draft.all_day,
            timezone: det.draft.timezone.clone(),
            location: det.draft.location.clone(),
            description: det.draft.description.clone(),
            attendees: det.draft.attendees.clone(),
            reminders: det.draft.reminders.clone(),
            attachments: det.draft.attachments.clone(),
            status: det.draft.status,
        });
        for warning in det.warnings.iter() {
            push_warning(&mut master.warnings, warning.clone());
        }
    }
    for master in &mut masters {
        master.draft.overrides.sort_by_key(|o| o.recurrence_id);
    }
    report.imported = masters;
    Ok(report)
}

// ---------------------------------------------------------------------------
// ETag — stable hash of the canonical serialization (C-6)
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Length-prefixed field append: `label=len:value\n`, so no field
/// content can smuggle a boundary and two different events can never
/// share a canonical form by field-splitting.
fn canon_push(buf: &mut String, label: &str, value: &str) {
    buf.push_str(label);
    buf.push('=');
    buf.push_str(&value.len().to_string());
    buf.push(':');
    buf.push_str(value);
    buf.push('\n');
}

fn canon_opt(buf: &mut String, label: &str, value: &Option<String>) {
    match value {
        None => canon_push(buf, label, "\u{0}none"),
        Some(v) => {
            let mut tagged = String::from("\u{0}some:");
            tagged.push_str(v);
            canon_push(buf, label, &tagged);
        }
    }
}

/// The canonical serialization an ETag hashes: every field of the
/// event, in a fixed order, with order-insensitive collections
/// (exdates, reminders, attendees, attachments) sorted first. Identical events
/// serialize identically; ANY field edit — including `updated_at`
/// alone — changes the serialization.
pub fn canonical_event(event: &Event) -> String {
    let mut s = String::new();
    canon_push(&mut s, "id", &event.id.0);
    canon_push(&mut s, "calendar", &event.calendar_id.0);
    canon_push(&mut s, "title", &event.title);
    canon_push(&mut s, "start", &event.start.to_string());
    canon_push(&mut s, "end", &event.end.to_string());
    canon_push(&mut s, "all_day", if event.all_day { "1" } else { "0" });
    canon_push(&mut s, "timezone", &event.timezone);
    canon_opt(&mut s, "location", &event.location);
    canon_opt(&mut s, "description", &event.description);
    match &event.recurrence {
        None => canon_push(&mut s, "recurrence", "\u{0}none"),
        Some(rec) => canon_push(&mut s, "recurrence", &rec.to_rrule_string()),
    }
    let mut exdates = event.exdates.clone();
    exdates.sort_unstable();
    let ex: Vec<String> = exdates.iter().map(|t| t.to_string()).collect();
    canon_push(&mut s, "exdates", &ex.join(","));
    let mut offs: Vec<i64> = event.reminders.iter().map(|r| r.offset_seconds).collect();
    offs.sort_unstable();
    let off: Vec<String> = offs.iter().map(|t| t.to_string()).collect();
    canon_push(&mut s, "reminders", &off.join(","));
    let mut atts: Vec<String> = event
        .attendees
        .iter()
        .map(|a| {
            let st = match a.status {
                AttendeeStatus::NeedsAction => "needs_action",
                AttendeeStatus::Accepted => "accepted",
                AttendeeStatus::Tentative => "tentative",
                AttendeeStatus::Declined => "declined",
            };
            format!("{}:{st}", a.email)
        })
        .collect();
    atts.sort();
    canon_push(&mut s, "attendees", &atts.join(","));
    // Attachments enter the canonical form (C-9), order-insensitive
    // like the other collections: each attachment renders as
    // `reference:filename:content_type:size_bytes` (absent optional
    // fields render empty) and the rendered strings are sorted —
    // the sort key is therefore reference, then filename, then
    // content type, then declared size. Adding or removing an
    // attachment changes the ETag; reordering the list does not.
    let mut files: Vec<String> = event
        .attachments
        .iter()
        .map(|a| {
            format!(
                "{}:{}:{}:{}",
                a.reference,
                a.filename,
                a.content_type.as_deref().unwrap_or(""),
                a.size_bytes.map(|n| n.to_string()).unwrap_or_default()
            )
        })
        .collect();
    files.sort();
    canon_push(&mut s, "attachments", &files.join(","));
    let status = match event.status {
        EventStatus::Confirmed => "confirmed",
        EventStatus::Tentative => "tentative",
        EventStatus::Cancelled => "cancelled",
    };
    canon_push(&mut s, "status", status);
    // Overrides enter the canonical form (L-147): ANY override
    // change changes the ETag. The set is order-insensitive like
    // the other collections — overrides are sorted by
    // recurrence_id and each renders through the same
    // length-prefixed field discipline as the event itself.
    let mut ovs: Vec<&EventOverride> = event.overrides.iter().collect();
    ovs.sort_by_key(|o| o.recurrence_id);
    let mut ov_canon = String::new();
    for ov in ovs {
        let mut one = String::new();
        canon_push(&mut one, "recurrence_id", &ov.recurrence_id.to_string());
        canon_push(&mut one, "title", &ov.title);
        canon_push(&mut one, "start", &ov.start.to_string());
        canon_push(&mut one, "end", &ov.end.to_string());
        canon_push(&mut one, "all_day", if ov.all_day { "1" } else { "0" });
        canon_push(&mut one, "timezone", &ov.timezone);
        canon_opt(&mut one, "location", &ov.location);
        canon_opt(&mut one, "description", &ov.description);
        let mut ooffs: Vec<i64> = ov.reminders.iter().map(|r| r.offset_seconds).collect();
        ooffs.sort_unstable();
        let oo: Vec<String> = ooffs.iter().map(|t| t.to_string()).collect();
        canon_push(&mut one, "reminders", &oo.join(","));
        let mut oatts: Vec<String> = ov
            .attendees
            .iter()
            .map(|a| {
                let st = match a.status {
                    AttendeeStatus::NeedsAction => "needs_action",
                    AttendeeStatus::Accepted => "accepted",
                    AttendeeStatus::Tentative => "tentative",
                    AttendeeStatus::Declined => "declined",
                };
                format!("{}:{st}", a.email)
            })
            .collect();
        oatts.sort();
        canon_push(&mut one, "attendees", &oatts.join(","));
        let mut ofiles: Vec<String> = ov
            .attachments
            .iter()
            .map(|a| {
                format!(
                    "{}:{}:{}:{}",
                    a.reference,
                    a.filename,
                    a.content_type.as_deref().unwrap_or(""),
                    a.size_bytes.map(|n| n.to_string()).unwrap_or_default()
                )
            })
            .collect();
        ofiles.sort();
        canon_push(&mut one, "attachments", &ofiles.join(","));
        let ostatus = match ov.status {
            EventStatus::Confirmed => "confirmed",
            EventStatus::Tentative => "tentative",
            EventStatus::Cancelled => "cancelled",
        };
        canon_push(&mut one, "status", ostatus);
        ov_canon.push_str(&one);
        ov_canon.push_str("--\n");
    }
    canon_push(&mut s, "overrides", &ov_canon);
    canon_push(&mut s, "created_at", &event.created_at.to_string());
    canon_push(&mut s, "updated_at", &event.updated_at.to_string());
    s
}

/// The resource ETag of an event: the quoted hex SHA-256 of its
/// canonical serialization (HTTP strong-ETag form).
pub fn event_etag(event: &Event) -> String {
    format!("\"{}\"", sha256_hex(canonical_event(event).as_bytes()))
}

// ---------------------------------------------------------------------------
// Sharing ACL (C-2)
// ---------------------------------------------------------------------------

/// Access role on a calendar. Declaration order is the privilege
/// order: `Viewer < Editor < Owner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalRole {
    Viewer,
    Editor,
    Owner,
}

/// One access-control grant: `principal` holds `role` on a calendar.
/// Only Viewer/Editor grants are ever stored; Owner is implicit in
/// `Calendar::owner` and is never a grant row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarAclEntry {
    pub calendar: CalendarId,
    pub principal: UserId,
    pub role: CalRole,
}

// ---------------------------------------------------------------------------
// CalDAV-shaped change log + sync tokens (C-6)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    CalendarCreated,
    CalendarUpdated,
    CalendarDeleted,
    EventCreated,
    EventUpdated,
    EventDeleted,
}

/// One entry of the change log. Entries are never removed — a deleted
/// event survives here as a tombstone (`EventDeleted`) so a
/// sync-collection report can tell the client to drop the resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEntry {
    /// Monotonically increasing sequence number; also the sync token
    /// space (`changes_since(token)` returns entries with seq > token).
    pub seq: u64,
    pub calendar_id: CalendarId,
    /// The event resource touched, for event changes.
    pub event_id: Option<EventId>,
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

/// A calendar as a CalDAV collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavCollection {
    pub href: String,
    pub display_name: String,
    /// The collection's current sync token.
    pub sync_token: u64,
}

/// An event as a CalDAV resource inside its calendar's collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DavResource {
    pub href: String,
    pub event_id: EventId,
    pub etag: String,
}

// ---------------------------------------------------------------------------
// The Calendar store
// ---------------------------------------------------------------------------

/// The in-memory Calendar model: every calendar, event, ACL grant and
/// change-log entry it manages, with all invariants enforced at this
/// API boundary. No storage engine and no network live here — a
/// service persists this model and a DAV server wraps it.
#[derive(Debug, Default)]
pub struct CalendarStore {
    calendars: HashMap<CalendarId, Calendar>,
    events: HashMap<EventId, Event>,
    acl: Vec<CalendarAclEntry>,
    change_log: Vec<ChangeEntry>,
    seq: u64,
}

impl CalendarStore {
    pub fn new() -> CalendarStore {
        CalendarStore::default()
    }

    fn log(
        &mut self,
        calendar_id: &CalendarId,
        event_id: Option<EventId>,
        kind: ChangeKind,
        etag: Option<String>,
        now: i64,
    ) {
        self.seq += 1;
        self.change_log.push(ChangeEntry {
            seq: self.seq,
            calendar_id: calendar_id.clone(),
            event_id,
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

    // -- calendars ---------------------------------------------------------

    pub fn create_calendar(
        &mut self,
        owner: &str,
        name: &str,
        color: Option<&str>,
        timezone: &str,
        now: i64,
    ) -> Result<CalendarId> {
        validate_name(name)?;
        validate_timezone(timezone)?;
        let id = CalendarId::fresh();
        self.calendars.insert(
            id.clone(),
            Calendar {
                id: id.clone(),
                owner: owner.to_string(),
                name: name.to_string(),
                color: color.map(|c| c.to_string()),
                timezone: timezone.to_string(),
            },
        );
        self.log(&id, None, ChangeKind::CalendarCreated, None, now);
        Ok(id)
    }

    pub fn get_calendar(&self, id: &CalendarId) -> Option<&Calendar> {
        self.calendars.get(id)
    }

    pub fn calendars_of(&self, owner: &str) -> Vec<&Calendar> {
        let mut out: Vec<&Calendar> =
            self.calendars.values().filter(|c| c.owner == owner).collect();
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        out
    }

    /// Update a calendar's name / color / timezone. Owner only.
    pub fn update_calendar(
        &mut self,
        actor: &str,
        id: &CalendarId,
        name: &str,
        color: Option<&str>,
        timezone: &str,
        now: i64,
    ) -> Result<()> {
        validate_name(name)?;
        validate_timezone(timezone)?;
        if self.effective_role(actor, id) != Some(CalRole::Owner) {
            return Err(CalendarError::PermissionDenied);
        }
        let cal = self.calendars.get_mut(id).ok_or(CalendarError::CalendarNotFound)?;
        cal.name = name.to_string();
        cal.color = color.map(|c| c.to_string());
        cal.timezone = timezone.to_string();
        self.log(id, None, ChangeKind::CalendarUpdated, None, now);
        Ok(())
    }

    /// Delete a calendar, its events and its ACL grants. Owner only.
    /// The change log keeps tombstones for every removed resource, so
    /// `changes_since` still answers for the deleted collection.
    pub fn delete_calendar(&mut self, actor: &str, id: &CalendarId, now: i64) -> Result<()> {
        if !self.calendars.contains_key(id) {
            return Err(CalendarError::CalendarNotFound);
        }
        if self.effective_role(actor, id) != Some(CalRole::Owner) {
            return Err(CalendarError::PermissionDenied);
        }
        let event_ids: Vec<EventId> = self
            .events
            .values()
            .filter(|e| &e.calendar_id == id)
            .map(|e| e.id.clone())
            .collect();
        for eid in &event_ids {
            let etag = self.events.get(eid).map(event_etag);
            self.events.remove(eid);
            self.log(id, Some(eid.clone()), ChangeKind::EventDeleted, etag, now);
        }
        self.acl.retain(|e| &e.calendar != id);
        self.calendars.remove(id);
        self.log(id, None, ChangeKind::CalendarDeleted, None, now);
        Ok(())
    }

    // -- events ------------------------------------------------------------

    fn validate_draft(&self, draft: &EventDraft) -> Result<()> {
        if !self.calendars.contains_key(&draft.calendar_id) {
            return Err(CalendarError::CalendarNotFound);
        }
        validate_name(&draft.title)?;
        validate_timezone(&draft.timezone)?;
        validate_attachments(&draft.attachments)?;
        if draft.end < draft.start {
            return Err(CalendarError::InvalidTimeRange);
        }
        if let Some(rec) = &draft.recurrence {
            rec.validate()?;
        }
        // L-147: the draft's override set validates against the
        // draft's own start/rule/exdates (the generator reads only
        // start + recurrence, so a scratch probe event suffices).
        // This is also the EXDATE-side write path for the
        // EXDATE/override conflict: a draft carrying an occurrence
        // as both EXDATE and override is refused here.
        if !draft.overrides.is_empty() {
            let probe = Event {
                id: EventId("override-probe".to_string()),
                calendar_id: draft.calendar_id.clone(),
                title: draft.title.clone(),
                start: draft.start,
                end: draft.end,
                all_day: draft.all_day,
                timezone: draft.timezone.clone(),
                location: None,
                description: None,
                recurrence: draft.recurrence.clone(),
                exdates: Vec::new(),
                reminders: Vec::new(),
                attendees: Vec::new(),
                attachments: Vec::new(),
                status: draft.status,
                overrides: Vec::new(),
                created_at: 0,
                updated_at: 0,
            };
            validate_override_set(&probe, &draft.exdates, &draft.overrides)?;
        }
        Ok(())
    }

    /// Create an event from a draft; stamps created/updated with `now`
    /// and logs an `EventCreated` change. Returns the new event id.
    pub fn create_event(&mut self, draft: EventDraft, now: i64) -> Result<EventId> {
        self.validate_draft(&draft)?;
        let id = EventId::fresh();
        let event = Event {
            id: id.clone(),
            calendar_id: draft.calendar_id.clone(),
            title: draft.title,
            start: draft.start,
            end: draft.end,
            all_day: draft.all_day,
            timezone: draft.timezone,
            location: draft.location,
            description: draft.description,
            recurrence: draft.recurrence,
            exdates: draft.exdates,
            reminders: draft.reminders,
            attendees: draft.attendees,
            attachments: draft.attachments,
            status: draft.status,
            overrides: draft.overrides,
            created_at: now,
            updated_at: now,
        };
        let etag = event_etag(&event);
        let cal = event.calendar_id.clone();
        self.events.insert(id.clone(), event);
        self.log(&cal, Some(id.clone()), ChangeKind::EventCreated, Some(etag), now);
        Ok(id)
    }

    pub fn get_event(&self, id: &EventId) -> Option<&Event> {
        self.events.get(id)
    }

    /// All events of a calendar, sorted by start then id.
    pub fn events_in_calendar(&self, calendar_id: &CalendarId) -> Vec<&Event> {
        let mut out: Vec<&Event> =
            self.events.values().filter(|e| &e.calendar_id == calendar_id).collect();
        out.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
        out
    }

    /// The current ETag of an event resource, if it exists.
    pub fn etag(&self, id: &EventId) -> Option<String> {
        self.events.get(id).map(event_etag)
    }

    fn check_if_match(&self, id: &EventId, if_match: Option<&str>) -> Result<()> {
        if let Some(expected) = if_match {
            let current = self.etag(id).ok_or(CalendarError::EventNotFound)?;
            if current != expected {
                return Err(CalendarError::PreconditionFailed);
            }
        }
        Ok(())
    }

    /// Replace an event's fields with a draft (a CalDAV PUT). The id
    /// and `created_at` are preserved; `updated_at` becomes `now`. When
    /// `if_match` is given it must equal the resource's current ETag —
    /// a stale writer fails with
    /// [`CalendarError::PreconditionFailed`] and nothing changes.
    /// Returns the NEW ETag.
    pub fn replace_event(
        &mut self,
        id: &EventId,
        if_match: Option<&str>,
        draft: EventDraft,
        now: i64,
    ) -> Result<String> {
        let existing = self.events.get(id).ok_or(CalendarError::EventNotFound)?;
        if draft.calendar_id != existing.calendar_id {
            return Err(CalendarError::CalendarMismatch);
        }
        let created_at = existing.created_at;
        self.check_if_match(id, if_match)?;
        self.validate_draft(&draft)?;
        let event = Event {
            id: id.clone(),
            calendar_id: draft.calendar_id.clone(),
            title: draft.title,
            start: draft.start,
            end: draft.end,
            all_day: draft.all_day,
            timezone: draft.timezone,
            location: draft.location,
            description: draft.description,
            recurrence: draft.recurrence,
            exdates: draft.exdates,
            reminders: draft.reminders,
            attendees: draft.attendees,
            attachments: draft.attachments,
            status: draft.status,
            overrides: draft.overrides,
            created_at,
            updated_at: now,
        };
        let etag = event_etag(&event);
        let cal = event.calendar_id.clone();
        self.events.insert(id.clone(), event);
        self.log(&cal, Some(id.clone()), ChangeKind::EventUpdated, Some(etag.clone()), now);
        Ok(etag)
    }

    /// Split a recurring event's series at the occurrence starting
    /// at `split_at` (the C-4 this-and-following edit): the stored
    /// event is truncated to the occurrences before the split and a
    /// NEW event carrying `changes` takes the split occurrence
    /// onward — see [`split_series`] for the exact semantics. Honors
    /// the same If-Match rule as [`CalendarStore::replace_event`].
    /// Atomic: the If-Match check and every split validation run
    /// before either event is written, so any typed error leaves
    /// the store exactly as it was. Logs an `EventUpdated` for the
    /// truncated original and an `EventCreated` for the tail.
    /// Returns the new event's id and both events' new ETags
    /// (original first, tail second).
    pub fn split_event(
        &mut self,
        id: &EventId,
        if_match: Option<&str>,
        split_at: i64,
        changes: EventDraft,
        now: i64,
    ) -> Result<(EventId, String, String)> {
        let existing = self.events.get(id).ok_or(CalendarError::EventNotFound)?.clone();
        if changes.calendar_id != existing.calendar_id {
            return Err(CalendarError::CalendarMismatch);
        }
        self.check_if_match(id, if_match)?;
        let (original, tail) = split_series(&existing, split_at, &changes, now)?;
        let cal = existing.calendar_id.clone();
        let original_etag = event_etag(&original);
        let tail_etag = event_etag(&tail);
        let tail_id = tail.id.clone();
        self.events.insert(id.clone(), original);
        self.events.insert(tail_id.clone(), tail);
        self.log(&cal, Some(id.clone()), ChangeKind::EventUpdated, Some(original_etag.clone()), now);
        self.log(&cal, Some(tail_id.clone()), ChangeKind::EventCreated, Some(tail_etag.clone()), now);
        Ok((tail_id, original_etag, tail_etag))
    }

    /// Delete an event (a CalDAV DELETE), honoring the same If-Match
    /// rule as [`CalendarStore::replace_event`]. The change log keeps
    /// an `EventDeleted` tombstone.
    pub fn delete_event(
        &mut self,
        id: &EventId,
        if_match: Option<&str>,
        now: i64,
    ) -> Result<()> {
        let existing = self.events.get(id).ok_or(CalendarError::EventNotFound)?;
        let cal = existing.calendar_id.clone();
        let last_etag = event_etag(existing);
        self.check_if_match(id, if_match)?;
        self.events.remove(id);
        self.log(&cal, Some(id.clone()), ChangeKind::EventDeleted, Some(last_etag), now);
        Ok(())
    }

    // -- ACL (C-2) -----------------------------------------------------------

    /// The role `user` effectively holds on a calendar: the owner is
    /// implicitly Owner; otherwise their stored grant, if any. No
    /// inheritance — calendars have no ancestors.
    pub fn effective_role(&self, user: &str, calendar_id: &CalendarId) -> Option<CalRole> {
        let cal = self.calendars.get(calendar_id)?;
        if cal.owner == user {
            return Some(CalRole::Owner);
        }
        self.acl
            .iter()
            .find(|e| &e.calendar == calendar_id && e.principal == user)
            .map(|e| e.role)
    }

    /// Grant Viewer or Editor on a calendar to `principal`. The actor
    /// needs an effective Editor role or better; granting Owner is
    /// rejected outright — ownership is not transferable by grant.
    pub fn grant(
        &mut self,
        actor: &str,
        calendar_id: &CalendarId,
        principal: &str,
        role: CalRole,
    ) -> Result<()> {
        if role == CalRole::Owner {
            return Err(CalendarError::InvalidGrantRole);
        }
        if !self.calendars.contains_key(calendar_id) {
            return Err(CalendarError::CalendarNotFound);
        }
        match self.effective_role(actor, calendar_id) {
            Some(CalRole::Owner) | Some(CalRole::Editor) => {}
            _ => return Err(CalendarError::PermissionDenied),
        }
        self.acl
            .retain(|e| !(&e.calendar == calendar_id && e.principal == principal));
        self.acl.push(CalendarAclEntry {
            calendar: calendar_id.clone(),
            principal: principal.to_string(),
            role,
        });
        Ok(())
    }

    /// Revoke any grant of `principal` on a calendar. Same actor rules
    /// as [`CalendarStore::grant`]; implicit ownership is not a grant
    /// and cannot be revoked.
    pub fn revoke(
        &mut self,
        actor: &str,
        calendar_id: &CalendarId,
        principal: &str,
    ) -> Result<()> {
        if !self.calendars.contains_key(calendar_id) {
            return Err(CalendarError::CalendarNotFound);
        }
        match self.effective_role(actor, calendar_id) {
            Some(CalRole::Owner) | Some(CalRole::Editor) => {}
            _ => return Err(CalendarError::PermissionDenied),
        }
        self.acl
            .retain(|e| !(&e.calendar == calendar_id && e.principal == principal));
        Ok(())
    }

    pub fn acl_entries(&self, calendar_id: &CalendarId) -> Vec<&CalendarAclEntry> {
        self.acl.iter().filter(|e| &e.calendar == calendar_id).collect()
    }

    // -- CalDAV shape: collections, resources, sync (C-6) ---------------------

    /// The calendar as a CalDAV collection (href + current sync token).
    pub fn dav_collection(&self, calendar_id: &CalendarId) -> Option<DavCollection> {
        let cal = self.calendars.get(calendar_id)?;
        Some(DavCollection {
            href: format!("/caldav/{}/", cal.id.0),
            display_name: cal.name.clone(),
            sync_token: self.seq,
        })
    }

    /// Every event of the calendar as a CalDAV resource with its ETag,
    /// sorted by href for determinism.
    pub fn dav_resources(&self, calendar_id: &CalendarId) -> Vec<DavResource> {
        let mut out: Vec<DavResource> = self
            .events
            .values()
            .filter(|e| &e.calendar_id == calendar_id)
            .map(|e| DavResource {
                href: format!("/caldav/{}/{}.ics", calendar_id.0, e.id.0),
                event_id: e.id.clone(),
                etag: event_etag(e),
            })
            .collect();
        out.sort_by(|a, b| a.href.cmp(&b.href));
        out
    }

    /// Answer a sync-collection-style report for one calendar: every
    /// change with `seq > token`, in sequence order, plus the token to
    /// present next time. Token 0 is a full sync (the whole retained
    /// log for this calendar). A token ahead of the log is rejected —
    /// the client must resync from 0 rather than silently miss
    /// tombstones. Works for deleted calendars too: their tombstones
    /// are still in the log.
    pub fn changes_since(&self, calendar_id: &CalendarId, token: u64) -> Result<SyncChanges> {
        if token > self.seq {
            return Err(CalendarError::InvalidSyncToken);
        }
        let changes = self
            .change_log
            .iter()
            .filter(|c| &c.calendar_id == calendar_id && c.seq > token)
            .cloned()
            .collect();
        Ok(SyncChanges { changes, new_token: self.seq })
    }
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.trim() != name {
        return Err(CalendarError::InvalidName);
    }
    Ok(())
}

fn validate_timezone(timezone: &str) -> Result<()> {
    if timezone.is_empty() || timezone.trim() != timezone {
        return Err(CalendarError::InvalidTimezone);
    }
    Ok(())
}

/// The whole attachment validation (see [`Attachment`]): every
/// attachment's filename and reference must be non-empty — an
/// empty (or whitespace-only) value names nothing and references
/// nothing. No count/size bounds exist, per the codebase's
/// collection conventions stated on [`Attachment`].
fn validate_attachments(attachments: &[Attachment]) -> Result<()> {
    for attachment in attachments {
        if attachment.filename.trim().is_empty()
            || attachment.reference.trim().is_empty()
        {
            return Err(CalendarError::InvalidAttachment);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "owner-1";
    const ALICE: &str = "alice";
    const BOB: &str = "bob";

    /// 2027-01-01T00:00:00Z — a Friday. 2027 is not a leap year.
    const JAN1_2027: i64 = 1_798_761_600;
    /// Day-of-year offset (0-based) of the 1st of each month in 2027.
    const MONTH_OFFSET: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

    /// Fixed timestamp helper: 2027, `month` (1-12), `day`, `hour` UTC.
    fn t(month: i64, day: i64, hour: i64) -> i64 {
        JAN1_2027 + (MONTH_OFFSET[(month - 1) as usize] + day - 1) * SECS_PER_DAY + hour * 3600
    }

    fn store_with_calendar() -> (CalendarStore, CalendarId) {
        let mut s = CalendarStore::new();
        let cal = s
            .create_calendar(OWNER, "Personal", Some("#3366ff"), "America/New_York", 100)
            .unwrap();
        (s, cal)
    }

    fn bare_event(cal: &CalendarId, title: &str, start: i64, end: i64) -> Event {
        Event {
            id: EventId("evt-fixture".to_string()),
            calendar_id: cal.clone(),
            title: title.to_string(),
            start,
            end,
            all_day: false,
            timezone: "UTC".to_string(),
            location: None,
            description: None,
            recurrence: None,
            exdates: Vec::new(),
            reminders: Vec::new(),
            attendees: Vec::new(),
            attachments: Vec::new(),
            status: EventStatus::Confirmed,
            overrides: Vec::new(),
            created_at: 0,
            updated_at: 0,
        }
    }

    fn starts(occs: &[Occurrence]) -> Vec<i64> {
        occs.iter().map(|o| o.start).collect()
    }

    #[test]
    fn rrule_daily_count_terminates() {
        let (mut s, cal) = store_with_calendar();
        let mut draft = EventDraft::new(cal.clone(), "Standup", t(1, 1, 12), t(1, 1, 12) + 1800);
        draft.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=5").unwrap());
        let id = s.create_event(draft, 1_000).unwrap();
        let ev = s.get_event(&id).unwrap().clone();

        let occs = expand(&ev, t(1, 1, 0), t(2, 1, 0));
        assert_eq!(
            starts(&occs),
            vec![t(1, 1, 12), t(1, 2, 12), t(1, 3, 12), t(1, 4, 12), t(1, 5, 12)]
        );
        // Duration is preserved on every occurrence.
        assert!(occs.iter().all(|o| o.end - o.start == 1800));
        // COUNT is exhausted: a window after the last occurrence is
        // empty — the rule terminated instead of running on.
        assert!(expand(&ev, t(1, 6, 0), t(3, 1, 0)).is_empty());
        // A window clipping the middle returns exactly that slice.
        assert_eq!(starts(&expand(&ev, t(1, 3, 0), t(1, 4, 0))), vec![t(1, 3, 12)]);
    }

    #[test]
    fn rrule_weekly_byday_expands_correctly() {
        let (_s, cal) = store_with_calendar();
        // DTSTART is Monday 2027-01-04 09:00 UTC.
        let mut ev = bare_event(&cal, "Gym", t(1, 4, 9), t(1, 4, 9) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6").unwrap());
        let occs = expand(&ev, t(1, 1, 0), t(2, 1, 0));
        // Mon/Wed of three consecutive weeks, at 09:00 sharp.
        assert_eq!(
            starts(&occs),
            vec![t(1, 4, 9), t(1, 6, 9), t(1, 11, 9), t(1, 13, 9), t(1, 18, 9), t(1, 20, 9)]
        );

        // BYDAY order in the string does not matter, and DTSTART's week
        // contributes only days on/after DTSTART: a Wednesday DTSTART
        // with BYDAY=MO,WE starts on that Wednesday, then Mon/Wed.
        let mut ev2 = bare_event(&cal, "Gym2", t(1, 6, 9), t(1, 6, 9) + 3600);
        ev2.recurrence =
            Some(Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=WE,MO;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev2, t(1, 1, 0), t(2, 1, 0))),
            vec![t(1, 6, 9), t(1, 11, 9), t(1, 13, 9), t(1, 18, 9)]
        );

        // No BYDAY: recurs on DTSTART's own weekday (Thursday here).
        let mut ev3 = bare_event(&cal, "Weekly", t(1, 7, 9), t(1, 7, 9) + 3600);
        ev3.recurrence = Some(Recurrence::parse_rrule("FREQ=WEEKLY;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev3, t(1, 1, 0), t(2, 1, 0))),
            vec![t(1, 7, 9), t(1, 14, 9), t(1, 21, 9)]
        );

        // INTERVAL=2 skips every other week.
        let mut ev4 = bare_event(&cal, "Biweekly", t(1, 4, 9), t(1, 4, 9) + 3600);
        ev4.recurrence =
            Some(Recurrence::parse_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=TU;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev4, t(1, 1, 0), t(3, 1, 0))),
            vec![t(1, 5, 9), t(1, 19, 9), t(2, 2, 9)]
        );
    }

    #[test]
    fn rrule_until_and_exdate() {
        let (_s, cal) = store_with_calendar();
        let mut ev = bare_event(&cal, "Focus", t(3, 1, 8), t(3, 1, 8) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=DAILY;UNTIL=20270305T080000Z").unwrap());
        // UNTIL is inclusive: Mar 1..5 at 08:00.
        assert_eq!(
            starts(&expand(&ev, t(3, 1, 0), t(3, 10, 0))),
            vec![t(3, 1, 8), t(3, 2, 8), t(3, 3, 8), t(3, 4, 8), t(3, 5, 8)]
        );
        // An EXDATE removes exactly its occurrence.
        ev.exdates = vec![t(3, 3, 8)];
        assert_eq!(
            starts(&expand(&ev, t(3, 1, 0), t(3, 10, 0))),
            vec![t(3, 1, 8), t(3, 2, 8), t(3, 4, 8), t(3, 5, 8)]
        );
        // An EXDATE that matches nothing changes nothing.
        ev.exdates = vec![t(3, 3, 9)];
        assert_eq!(expand(&ev, t(3, 1, 0), t(3, 10, 0)).len(), 5);
    }

    #[test]
    fn monthly_interval() {
        let (_s, cal) = store_with_calendar();
        // Every 2 months on the 15th, 10:00.
        let mut ev = bare_event(&cal, "Review", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;INTERVAL=2;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 15, 10), t(3, 15, 10), t(5, 15, 10), t(7, 15, 10)]
        );
        // The 31st skips months that lack one, without consuming COUNT:
        // Jan 31, Mar 31, May 31 (Feb and Apr have no 31st in the run
        // up to the third valid occurrence).
        let mut ev2 = bare_event(&cal, "MonthEnd", t(1, 31, 10), t(1, 31, 10) + 3600);
        ev2.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev2, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 31, 10), t(3, 31, 10), t(5, 31, 10)]
        );
        // Yearly on Feb 29 skips non-leap years the same way: 2028 is
        // the only leap year in range, so COUNT=2 lands 2028 + 2032.
        let leap_start = JAN1_2027 + (365 + 31 + 28) * SECS_PER_DAY + 10 * 3600; // 2028-02-29 10:00
        let mut ev3 = bare_event(&cal, "Leap", leap_start, leap_start + 3600);
        ev3.recurrence = Some(Recurrence::parse_rrule("FREQ=YEARLY;COUNT=2").unwrap());
        let occs = expand(&ev3, leap_start - SECS_PER_DAY, leap_start + 6 * 365 * SECS_PER_DAY);
        assert_eq!(occs.len(), 2);
        assert_eq!(occs[0].start, leap_start);
        // 2032-02-29: 4 years later, spanning leap 2028->2032 = 1461 days.
        assert_eq!(occs[1].start, leap_start + 1461 * SECS_PER_DAY);
    }

    #[test]
    fn reminder_due_window() {
        let (_s, cal) = store_with_calendar();
        let mut ev = bare_event(&cal, "Dentist", t(6, 10, 9), t(6, 10, 9) + 3600);
        ev.reminders = vec![Reminder { offset_seconds: 3600 }, Reminder { offset_seconds: 600 }];

        // Tick [08:00, 08:30): only the 1-hour reminder fires, at 08:00.
        let due = due_reminders(std::slice::from_ref(&ev), t(6, 10, 8), t(6, 10, 8) + 1800);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].fire_at, t(6, 10, 8));
        assert_eq!(due[0].offset_seconds, 3600);
        assert_eq!(due[0].occurrence_start, t(6, 10, 9));

        // Tick [08:50, 09:00): only the 10-minute reminder fires.
        let due = due_reminders(std::slice::from_ref(&ev), t(6, 10, 9) - 600, t(6, 10, 9));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].offset_seconds, 600);
        assert_eq!(due[0].fire_at, t(6, 10, 9) - 600);

        // A tick an hour earlier catches nothing.
        assert!(due_reminders(std::slice::from_ref(&ev), t(6, 10, 7), t(6, 10, 8)).is_empty());

        // Recurring events remind per occurrence: the daily event's
        // second occurrence fires its reminder on day 2.
        let mut daily = bare_event(&cal, "Pills", t(6, 10, 9), t(6, 10, 9) + 900);
        daily.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=3").unwrap());
        daily.reminders = vec![Reminder { offset_seconds: 3600 }];
        let due = due_reminders(std::slice::from_ref(&daily), t(6, 11, 8), t(6, 11, 8) + 60);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].occurrence_start, t(6, 11, 9));

        // Cancelled events never remind.
        let mut dead = ev.clone();
        dead.status = EventStatus::Cancelled;
        assert!(due_reminders(std::slice::from_ref(&dead), t(6, 10, 8), t(6, 10, 9)).is_empty());
    }

    #[test]
    fn free_busy_merges_overlaps() {
        let (_s, cal) = store_with_calendar();
        let a = bare_event(&cal, "A", t(6, 10, 9), t(6, 10, 10));
        let mut b = bare_event(&cal, "B", t(6, 10, 9) + 1800, t(6, 10, 11));
        b.id = EventId("evt-b".to_string());
        let mut c = bare_event(&cal, "C", t(6, 10, 13), t(6, 10, 14));
        c.id = EventId("evt-c".to_string());
        // A tentative hold spanning both blocks must NOT bridge them:
        // tentative events are excluded from free/busy.
        let mut hold = bare_event(&cal, "Hold", t(6, 10, 9) + 2700, t(6, 10, 15));
        hold.id = EventId("evt-hold".to_string());
        hold.status = EventStatus::Tentative;
        // A cancelled event overlapping C is excluded too.
        let mut dead = bare_event(&cal, "Dead", t(6, 10, 13) + 1800, t(6, 10, 16));
        dead.id = EventId("evt-dead".to_string());
        dead.status = EventStatus::Cancelled;

        let busy = free_busy(&[a, b, c, hold, dead], t(6, 10, 0), t(6, 11, 0));
        assert_eq!(
            busy,
            vec![
                BusyInterval { start: t(6, 10, 9), end: t(6, 10, 11) },
                BusyInterval { start: t(6, 10, 13), end: t(6, 10, 14) },
            ]
        );

        // Recurring confirmed events contribute each occurrence, and
        // intervals are clipped to the window.
        let mut daily = bare_event(&cal, "Daily", t(6, 9, 22), t(6, 9, 23));
        daily.id = EventId("evt-daily".to_string());
        daily.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=3").unwrap());
        let busy = free_busy(&[daily], t(6, 10, 0), t(6, 11, 0));
        assert_eq!(busy, vec![BusyInterval { start: t(6, 10, 22), end: t(6, 10, 23) }]);
    }

    #[test]
    fn etag_changes_on_edit_and_conditional_write_fails_stale() {
        let (mut s, cal) = store_with_calendar();
        let draft = EventDraft::new(cal.clone(), "Dentist", t(6, 10, 9), t(6, 10, 10));
        let id = s.create_event(draft, 1_000).unwrap();
        let etag1 = s.etag(&id).unwrap();
        // Stable for an unchanged resource, quoted strong-ETag form.
        assert_eq!(s.etag(&id).unwrap(), etag1);
        assert!(etag1.starts_with('"') && etag1.ends_with('"') && etag1.len() == 66);
        // The DAV resource view carries the same ETag.
        let resources = s.dav_resources(&cal);
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].etag, etag1);
        assert!(resources[0].href.ends_with(".ics"));

        // An edit under the correct If-Match succeeds and rotates the ETag.
        let mut edit = EventDraft::new(cal.clone(), "Dentist (moved)", t(6, 10, 11), t(6, 10, 12));
        edit.location = Some("Office".to_string());
        let etag2 = s.replace_event(&id, Some(&etag1), edit.clone(), 2_000).unwrap();
        assert_ne!(etag2, etag1);
        assert_eq!(s.etag(&id).unwrap(), etag2);
        // created_at is preserved; updated_at moves.
        let ev = s.get_event(&id).unwrap();
        assert_eq!(ev.created_at, 1_000);
        assert_eq!(ev.updated_at, 2_000);

        // The stale ETag is now rejected for both write and delete,
        // and the resource is untouched.
        assert_eq!(
            s.replace_event(&id, Some(&etag1), edit.clone(), 3_000),
            Err(CalendarError::PreconditionFailed)
        );
        assert_eq!(
            s.delete_event(&id, Some(&etag1), 3_000),
            Err(CalendarError::PreconditionFailed)
        );
        assert_eq!(s.etag(&id).unwrap(), etag2);

        // Unconditional writes still work; a delete under the current
        // ETag succeeds.
        let etag3 = s.replace_event(&id, None, edit, 4_000).unwrap();
        s.delete_event(&id, Some(&etag3), 5_000).unwrap();
        assert!(s.get_event(&id).is_none());
    }

    #[test]
    fn sync_changes_since_token_reports_create_update_delete() {
        let (mut s, cal) = store_with_calendar();
        // Token taken after the calendar exists: only event changes follow.
        let token0 = s.current_sync_token();
        let draft = EventDraft::new(cal.clone(), "Sync me", t(6, 10, 9), t(6, 10, 10));
        let id = s.create_event(draft, 1_000).unwrap();

        let page = s.changes_since(&cal, token0).unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.changes[0].kind, ChangeKind::EventCreated);
        assert_eq!(page.changes[0].event_id, Some(id.clone()));
        assert_eq!(page.changes[0].etag, s.etag(&id));
        assert!(page.new_token > token0);

        let edit = EventDraft::new(cal.clone(), "Sync me v2", t(6, 10, 11), t(6, 10, 12));
        s.replace_event(&id, None, edit, 2_000).unwrap();
        let page = s.changes_since(&cal, page.new_token).unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.changes[0].kind, ChangeKind::EventUpdated);

        s.delete_event(&id, None, 3_000).unwrap();
        let page = s.changes_since(&cal, page.new_token).unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.changes[0].kind, ChangeKind::EventDeleted);
        assert_eq!(page.changes[0].event_id, Some(id.clone()));
        // The tombstone carries the ETag the resource died with.
        assert!(page.changes[0].etag.is_some());

        // From token 0 the whole retained history replays in order:
        // calendar creation, then create / update / delete.
        let full = s.changes_since(&cal, 0).unwrap();
        let kinds: Vec<ChangeKind> = full.changes.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ChangeKind::CalendarCreated,
                ChangeKind::EventCreated,
                ChangeKind::EventUpdated,
                ChangeKind::EventDeleted,
            ]
        );
        let seqs: Vec<u64> = full.changes.iter().map(|c| c.seq).collect();
        assert!(seqs.windows(2).all(|w| w[0] < w[1]));

        // A token from the future is rejected, not silently empty.
        assert_eq!(
            s.changes_since(&cal, s.current_sync_token() + 99),
            Err(CalendarError::InvalidSyncToken)
        );
        // The collection view exposes the same token space.
        assert_eq!(s.dav_collection(&cal).unwrap().sync_token, s.current_sync_token());
    }

    #[test]
    fn acl_grant_revoke_roles() {
        let (mut s, cal) = store_with_calendar();
        // The owner is implicitly Owner; strangers have nothing.
        assert_eq!(s.effective_role(OWNER, &cal), Some(CalRole::Owner));
        assert_eq!(s.effective_role(ALICE, &cal), None);

        // Grant Viewer, then upgrade to Editor (highest grant wins —
        // there is exactly one grant row per principal).
        s.grant(OWNER, &cal, ALICE, CalRole::Viewer).unwrap();
        assert_eq!(s.effective_role(ALICE, &cal), Some(CalRole::Viewer));
        s.grant(OWNER, &cal, ALICE, CalRole::Editor).unwrap();
        assert_eq!(s.effective_role(ALICE, &cal), Some(CalRole::Editor));
        assert_eq!(s.acl_entries(&cal).len(), 1);

        // An Editor may grant Viewer (the drive-core actor rule)...
        s.grant(ALICE, &cal, BOB, CalRole::Viewer).unwrap();
        assert_eq!(s.effective_role(BOB, &cal), Some(CalRole::Viewer));
        // ...but a Viewer may grant nothing.
        assert_eq!(
            s.grant(BOB, &cal, BOB, CalRole::Editor),
            Err(CalendarError::PermissionDenied)
        );
        // Owner can never be granted at all.
        assert_eq!(
            s.grant(OWNER, &cal, BOB, CalRole::Owner),
            Err(CalendarError::InvalidGrantRole)
        );
        assert_eq!(s.effective_role(BOB, &cal), Some(CalRole::Viewer));

        // Revocation removes the role; ownership itself is not a grant
        // and survives revocation attempts.
        s.revoke(OWNER, &cal, ALICE).unwrap();
        assert_eq!(s.effective_role(ALICE, &cal), None);
        s.revoke(OWNER, &cal, OWNER).unwrap();
        assert_eq!(s.effective_role(OWNER, &cal), Some(CalRole::Owner));
    }

    #[test]
    fn rrule_parser_rejects_outside_the_subset() {
        // Unknown / wider-RFC components are typed errors, never
        // silently dropped.
        // L-143 conversion: FREQ=HOURLY was refused here before
        // the C-4 sub-daily widening (Err(UnsupportedFreq));
        // HOURLY/MINUTELY/SECONDLY are now inside the subset —
        // positive coverage lives in the L-143 tests below. What
        // stays refused in this family: a frequency name outside
        // the RFC set entirely.
        assert_eq!(
            Recurrence::parse_rrule("FREQ=BIWEEKLY"),
            Err(RruleError::UnsupportedFreq("BIWEEKLY".to_string()))
        );
        // L-143 conversion: FREQ=DAILY;BYHOUR=3 was refused here
        // as an unsupported component; BYHOUR is now inside the
        // subset. What stays refused in this family: BYSETPOS.
        // L-145 conversion: FREQ=DAILY;BYSETPOS=1 was refused
        // here as an unsupported component; BYSETPOS is now
        // inside the subset — positive coverage lives in the
        // L-145 tests below. What stays refused in this family:
        // WKST.
        // L-146 conversion: FREQ=DAILY;WKST=SU was refused here
        // as an unsupported component; WKST is now inside the
        // subset — positive coverage lives in the L-146 tests
        // below. WKST was the last refused rule part, so what
        // stays refused in this family is an UNKNOWN component,
        // and an invalid WKST token refuses as InvalidValue.
        assert_eq!(
            Recurrence::parse_rrule("FREQ=DAILY;BYFOO=1"),
            Err(RruleError::UnsupportedComponent("BYFOO".to_string()))
        );
        assert_eq!(
            Recurrence::parse_rrule("FREQ=DAILY;WKST=XX"),
            Err(RruleError::InvalidValue {
                component: "WKST".to_string(),
                value: "XX".to_string()
            })
        );
        assert_eq!(
            Recurrence::parse_rrule("COUNT=3"),
            Err(RruleError::MissingFreq)
        );
        assert_eq!(
            Recurrence::parse_rrule("FREQ=DAILY;COUNT=2;UNTIL=20270110T000000Z"),
            Err(RruleError::ConflictingCountUntil)
        );
        // L-140 conversion: FREQ=MONTHLY;BYDAY=MO was refused here
        // before the C-4 BYDAY widening (Err(BydayNotWeekly)); plain
        // BYDAY for MONTHLY is now inside the subset — positive
        // coverage lives in the L-140 BYDAY tests below. What stays
        // refused in this family: BYDAY with FREQ=DAILY.
        assert_eq!(
            Recurrence::parse_rrule("FREQ=DAILY;BYDAY=MO"),
            Err(RruleError::BydayWithDaily)
        );
        // L-140 conversion: ordinal BYDAY with FREQ=WEEKLY was an
        // InvalidValue here ("outside the subset"); the token is
        // well-formed, so the refusal is now the precise ordinal
        // error (ordinals are MONTHLY/YEARLY only).
        assert_eq!(
            Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=1MO"),
            Err(RruleError::OrdinalBydayNotMonthlyYearly)
        );
        assert_eq!(
            Recurrence::parse_rrule("FREQ=DAILY;INTERVAL=0"),
            Err(RruleError::InvalidValue {
                component: "INTERVAL".to_string(),
                value: "0".to_string()
            })
        );
        assert_eq!(
            Recurrence::parse_rrule("FREQ=DAILY;UNTIL=2027-01-10"),
            Err(RruleError::InvalidUntil("2027-01-10".to_string()))
        );
        // The canonical string round-trips through the parser.
        let rec = Recurrence::parse_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=WE,MO;COUNT=6").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=WEEKLY;INTERVAL=2;COUNT=6;BYDAY=MO,WE");
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        // The RRULE: prefix is accepted.
        assert_eq!(
            Recurrence::parse_rrule("RRULE:FREQ=DAILY;COUNT=2").unwrap(),
            Recurrence::parse_rrule("FREQ=DAILY;COUNT=2").unwrap()
        );
    }

    // -- L-140: BYDAY for MONTHLY / YEARLY + ordinal BYDAY ---------------
    //
    // Weekday fixtures below were verified against GNU `date`
    // (TZ=UTC): 2027-01-01 is a Friday; Jan 2027 Mondays are
    // 4/11/18/25, Tuesdays 5/12/19/26, Fridays 1/8/15/22/29;
    // Feb 2027 (Feb 1 = Monday) Mondays 1/8/15/22, Tuesdays
    // 2/9/16/23, Fridays 5/12/19/26; Mar 2027 (Mar 1 = Monday)
    // Mondays 1/8/15/22/29, Tuesdays 2/9/16/23/30, Fridays
    // 5/12/19/26; May 2027 Mondays 3/10/17/24/31, Tuesdays
    // 4/11/18/25; 2027-12-31 is a Friday.

    #[test]
    fn byday_monthly_plain_expands_every_such_weekday() {
        let (_s, cal) = store_with_calendar();
        // DTSTART is Friday Jan 1 — its weekday is NOT in BYDAY;
        // like WEEKLY, generation simply starts at the first
        // selected day on/after DTSTART.
        let mut ev = bare_event(&cal, "Mondays", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;COUNT=6").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 11, 10), t(1, 18, 10), t(1, 25, 10), t(2, 1, 10), t(2, 8, 10)]
        );
    }

    #[test]
    fn byday_monthly_ordinal_positive_negative_and_mixed() {
        let (_s, cal) = store_with_calendar();
        // 2TU: the second Tuesday of each month.
        let mut ev = bare_event(&cal, "2TU", t(1, 12, 10), t(1, 12, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=2TU;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 12, 10), t(2, 9, 10), t(3, 9, 10)]
        );
        // -1FR: the last Friday of each month.
        let mut ev = bare_event(&cal, "-1FR", t(1, 29, 10), t(1, 29, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=-1FR;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 29, 10), t(2, 26, 10), t(3, 26, 10)]
        );
        // Mixed list: the union, chronological — 1MO and -1FR of
        // each month interleaved.
        let mut ev = bare_event(&cal, "Mixed", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=1MO,-1FR;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 29, 10), t(2, 1, 10), t(2, 26, 10)]
        );
    }

    #[test]
    fn byday_monthly_ordinal_missing_position_skips_never_clamps() {
        let (_s, cal) = store_with_calendar();
        // 5MO: Jan, Feb and Apr 2027 have only four Mondays, so
        // they yield NOTHING (never clamped to the 4th Monday);
        // the first two 5th Mondays of 2027 are Mar 29 and May 31,
        // and the skipped months consume no COUNT.
        let mut ev = bare_event(&cal, "5MO", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=5MO;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(3, 29, 10), t(5, 31, 10)]
        );
    }

    #[test]
    fn byday_yearly_plain_and_ordinal_counts_within_the_year() {
        let (_s, cal) = store_with_calendar();
        // Plain: every Monday of the year.
        let mut ev = bare_event(&cal, "Mondays", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=MO;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 11, 10), t(1, 18, 10)]
        );
        // Ordinal with no BYMONTH counts within the YEAR (RFC 5545):
        // 2TU is the second Tuesday of 2027 — Jan 12 — not the
        // second Tuesday of each month.
        let mut ev = bare_event(&cal, "2TU-year", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=2TU;COUNT=1").unwrap());
        assert_eq!(starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))), vec![t(1, 12, 10)]);
        // -1FR is the last Friday of the year: Dec 31, 2027.
        let mut ev = bare_event(&cal, "-1FR-year", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=-1FR;COUNT=1").unwrap());
        assert_eq!(starts(&expand(&ev, t(1, 1, 0), t(12, 31, 23))), vec![t(12, 31, 10)]);
        // Mixed plain + ordinal: the union is deduplicated — the
        // year's 1st Monday (Jan 4) is also a plain Monday and
        // occurs exactly once.
        let mut ev = bare_event(&cal, "Dedup", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=MO,1MO;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 11, 10), t(1, 18, 10)]
        );
    }

    #[test]
    fn byday_dtstart_after_first_period_occurrence_skips_without_count() {
        let (_s, cal) = store_with_calendar();
        // DTSTART Wed Jan 20: the Mondays of Jan 4/11/18 precede it
        // and are not occurrences; COUNT starts at Jan 25.
        let mut ev = bare_event(&cal, "Mondays", t(1, 20, 10), t(1, 20, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 25, 10), t(2, 1, 10), t(2, 8, 10)]
        );
        // Same for an ordinal rule: January's 2TU (Jan 12) precedes
        // DTSTART, so the series starts at February's.
        let mut ev = bare_event(&cal, "2TU", t(1, 20, 10), t(1, 20, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=2TU;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(2, 9, 10), t(3, 9, 10)]
        );
    }

    #[test]
    fn byday_monthly_interval_and_exdate_count_discipline() {
        let (_s, cal) = store_with_calendar();
        // INTERVAL steps months exactly as for day-of-month rules:
        // every 2nd month's 2nd Tuesday from January.
        let mut ev = bare_event(&cal, "2TU-bi", t(1, 12, 10), t(1, 12, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;INTERVAL=2;BYDAY=2TU;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 12, 10), t(3, 9, 10), t(5, 11, 10)]
        );
        // COUNT is counted over GENERATED occurrences, before
        // EXDATE removal: excluding Feb 9 leaves two visible
        // occurrences out of COUNT=3, not three.
        let mut ev = bare_event(&cal, "2TU-ex", t(1, 12, 10), t(1, 12, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=2TU;COUNT=3").unwrap());
        ev.exdates = vec![t(2, 9, 10)];
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 12, 10), t(3, 9, 10)]
        );
    }

    #[test]
    fn byday_parse_render_round_trips_and_canonical_order() {
        // Canonical BYDAY order: weekday Monday-first, plain before
        // ordinals of the same weekday, ordinals ascending.
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=-1FR,1MO,MO,2TU").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;BYDAY=MO,1MO,2TU,-1FR");
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        // Render is byte-stable under re-parse.
        let rendered = rec.to_rrule_string();
        assert_eq!(
            Recurrence::parse_rrule(&rendered).unwrap().to_rrule_string(),
            rendered
        );
        // A `+` sign on a positive ordinal is accepted and dropped
        // in canonical form.
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=+2TU").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;BYDAY=2TU");
        // Duplicate tokens dedup; a plain entry and an ordinal
        // entry for the same weekday are distinct and both kept.
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=2TU,2TU").unwrap();
        assert_eq!(rec.byday.len(), 1);
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,1MO").unwrap();
        assert_eq!(
            rec.byday,
            vec![ByDay::plain(Weekday::Mon), ByDay::ordinal(Weekday::Mon, 1)]
        );
        // Plain WEEKLY rendering is byte-identical to the pre-L-140
        // form (also pinned by the older tests above).
        let rec = Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=SU,MO;COUNT=2").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=WEEKLY;COUNT=2;BYDAY=MO,SU");
    }

    #[test]
    fn byday_refusals_are_typed() {
        // Ordinal with DAILY reports the ordinal refusal (the
        // ordinal check precedes the DAILY check in validate).
        assert_eq!(
            Recurrence::parse_rrule("FREQ=DAILY;BYDAY=1MO"),
            Err(RruleError::OrdinalBydayNotMonthlyYearly)
        );
        // Ordinal 0 and |ordinal| > 53 are the parser's InvalidValue
        // family, as are malformed tokens.
        for bad in ["0MO", "54MO", "-54FR", "1M", "MO1", "+MO", "MOO"] {
            let input = format!("FREQ=MONTHLY;BYDAY={bad}");
            assert!(
                matches!(
                    Recurrence::parse_rrule(&input),
                    Err(RruleError::InvalidValue { .. })
                ),
                "{input}"
            );
        }
        // The RFC range boundary itself parses for YEARLY (a 53rd
        // weekday can exist in a year; generation skips periods
        // where the position does not exist).
        assert!(Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=53FR").is_ok());
        assert!(Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=-53FR").is_ok());
        // validate() enforces the same rules on programmatic rules.
        let mut rec = Recurrence::new(Freq::Weekly);
        rec.byday = vec![ByDay::ordinal(Weekday::Tue, 2)];
        assert_eq!(rec.validate(), Err(RruleError::OrdinalBydayNotMonthlyYearly));
        let mut rec = Recurrence::new(Freq::Daily);
        rec.byday = vec![ByDay::plain(Weekday::Mon)];
        assert_eq!(rec.validate(), Err(RruleError::BydayWithDaily));
        let mut rec = Recurrence::new(Freq::Monthly);
        rec.byday = vec![ByDay::ordinal(Weekday::Mon, 0)];
        assert!(matches!(rec.validate(), Err(RruleError::InvalidValue { .. })));
        let mut rec = Recurrence::new(Freq::Monthly);
        rec.byday = vec![ByDay::ordinal(Weekday::Mon, 54)];
        assert!(matches!(rec.validate(), Err(RruleError::InvalidValue { .. })));
    }

    #[test]
    fn split_monthly_ordinal_byday_series_union_equals_original() {
        let (_s, cal) = store_with_calendar();
        // The shared generator backs split validation, so an
        // ordinal-BYDAY series splits like any other: COUNT stays
        // COUNT and the union of expansions is the original's.
        let mut ev = bare_event(&cal, "2TU", t(1, 12, 10), t(1, 12, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=2TU;COUNT=3").unwrap());
        let pre = starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0)));
        assert_eq!(pre, vec![t(1, 12, 10), t(2, 9, 10), t(3, 9, 10)]);
        let split_at = t(2, 9, 10);
        let changes = split_changes(&ev, split_at, "2TU (tail)", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 9_999).unwrap();
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(1));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(2));
        assert_eq!(tail.recurrence.as_ref().unwrap().byday, ev.recurrence.as_ref().unwrap().byday);
        let mut union = starts(&expand(&head, t(1, 1, 0), t(12, 31, 0)));
        union.extend(starts(&expand(&tail, t(1, 1, 0), t(12, 31, 0))));
        assert_eq!(union, pre);
    }

    // -- L-141: BYMONTHDAY ------------------------------------------------
    //
    // Fixtures verified against GNU `date` (TZ=UTC): 2027 is not a
    // leap year — Feb 2027 has 28 days (Feb 28 = Sunday), Apr has
    // 30 (Apr 30 = Friday); Jan 31 2027 = Sunday, Mar 31 =
    // Wednesday, May 31 = Monday, Jul 31 = Saturday. The 15ths of
    // 2027: Jan Fri, Feb Mon, Mar Mon, Apr Thu, May Sat, Oct Fri,
    // Nov Mon. 2028 IS a leap year: Jan 29 = Saturday, Feb 29 =
    // Tuesday, Mar 29 = Wednesday, Jan 31 = Monday, Mar 31 =
    // Friday. `date -d 2027-02-29` and `date -d 2027-04-31` are
    // invalid dates.

    #[test]
    fn bymonthday_monthly_expand_skips_nonexistent_never_clamps() {
        let (_s, cal) = store_with_calendar();
        // BYMONTHDAY=31: Feb and Apr have no 31st — they yield
        // NOTHING (never clamped to the 30th/28th) and consume no
        // COUNT, so COUNT=3 lands Jan / Mar / May.
        let mut ev = bare_event(&cal, "31st", t(1, 31, 10), t(1, 31, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=31;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 31, 10), t(3, 31, 10), t(5, 31, 10)]
        );
        // BYMONTHDAY=29 in a non-leap year: Feb 29 does not exist
        // in 2027, so February is skipped the same way.
        let mut ev = bare_event(&cal, "29th", t(1, 29, 10), t(1, 29, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=29;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 29, 10), t(3, 29, 10), t(4, 29, 10)]
        );
    }

    #[test]
    fn bymonthday_monthly_negative_counts_from_month_end_and_leap_february() {
        let (_s, cal) = store_with_calendar();
        // -1 is each month's LAST day, following its differing
        // length: Jan 31, Feb 28 (2027 non-leap), Mar 31, Apr 30.
        let mut ev = bare_event(&cal, "Last", t(1, 31, 10), t(1, 31, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 31, 10), t(2, 28, 10), t(3, 31, 10), t(4, 30, 10)]
        );
        // Leap February (2028): BYMONTHDAY=29 EXISTS there, and
        // -1 is Feb 29.
        const JAN1_2028: i64 = JAN1_2027 + 365 * SECS_PER_DAY;
        const M28: [i64; 12] = [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335];
        let t28 = |month: i64, day: i64, hour: i64| {
            JAN1_2028 + (M28[(month - 1) as usize] + day - 1) * SECS_PER_DAY + hour * 3600
        };
        let mut ev = bare_event(&cal, "29th-leap", t28(1, 29, 10), t28(1, 29, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=29;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t28(1, 1, 0), t28(12, 31, 0))),
            vec![t28(1, 29, 10), t28(2, 29, 10), t28(3, 29, 10)]
        );
        let mut ev = bare_event(&cal, "Last-leap", t28(1, 31, 10), t28(1, 31, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t28(1, 1, 0), t28(12, 31, 0))),
            vec![t28(1, 31, 10), t28(2, 29, 10), t28(3, 31, 10)]
        );
    }

    #[test]
    fn bymonthday_yearly_applies_within_every_month() {
        let (_s, cal) = store_with_calendar();
        // YEARLY + BYMONTHDAY (no BYMONTH in this subset): the
        // listed days of EVERY month of the year.
        let mut ev = bare_event(&cal, "15ths", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYMONTHDAY=15;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 15, 10), t(2, 15, 10), t(3, 15, 10), t(4, 15, 10)]
        );
        // A negative value follows each month's differing length
        // across the year: Jan 31, Feb 28, Mar 31, Apr 30.
        let mut ev = bare_event(&cal, "Lasts", t(1, 31, 10), t(1, 31, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYMONTHDAY=-1;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 31, 10), t(2, 28, 10), t(3, 31, 10), t(4, 30, 10)]
        );
        // Nonexistent days skip within the year too: 31 yields
        // only the seven 31-day months, in order.
        let mut ev = bare_event(&cal, "31sts", t(1, 31, 10), t(1, 31, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYMONTHDAY=31;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 31, 10), t(3, 31, 10), t(5, 31, 10), t(7, 31, 10)]
        );
    }

    #[test]
    fn byday_bymonthday_union_monthly_and_yearly_deduped() {
        let (_s, cal) = store_with_calendar();
        // MONTHLY union: BYDAY=1MO (first Monday) and
        // BYMONTHDAY=15 both occur — Jan 4 + Jan 15, Feb 1 + Feb 15.
        let mut ev = bare_event(&cal, "Union", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=1MO;BYMONTHDAY=15;COUNT=4").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 15, 10), t(2, 1, 10), t(2, 15, 10)]
        );
        // Deduped when they coincide: Feb 15 2027 is a Monday, so
        // plain BYDAY=MO and BYMONTHDAY=15 select it once.
        let mut ev = bare_event(&cal, "Dedup", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;BYMONTHDAY=15;COUNT=9").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![
                t(1, 4, 10),
                t(1, 11, 10),
                t(1, 15, 10),
                t(1, 18, 10),
                t(1, 25, 10),
                t(2, 1, 10),
                t(2, 8, 10),
                t(2, 15, 10),
                t(2, 22, 10),
            ]
        );
        // YEARLY union: BYDAY=1MO counts within the YEAR (the
        // year's first Monday, Jan 4, once), BYMONTHDAY=15 gives
        // every month's 15th — the union interleaves them.
        let mut ev = bare_event(&cal, "UnionY", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=1MO;BYMONTHDAY=15;COUNT=4").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 15, 10), t(2, 15, 10), t(3, 15, 10)]
        );
    }

    #[test]
    fn bymonthday_daily_and_weekly_are_limits() {
        let (_s, cal) = store_with_calendar();
        // DAILY LIMIT: daily steps survive only on the 15th.
        let mut ev = bare_event(&cal, "D15", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=DAILY;BYMONTHDAY=15;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 15, 10), t(2, 15, 10), t(3, 15, 10)]
        );
        // DAILY LIMIT with a negative value: month ends only,
        // each at its own month's length, filtered steps
        // consuming no COUNT.
        let mut ev = bare_event(&cal, "DLast", t(1, 31, 10), t(1, 31, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=DAILY;BYMONTHDAY=-1;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 31, 10), t(2, 28, 10), t(3, 31, 10)]
        );
        // WEEKLY LIMIT, no BYDAY: DTSTART is a Monday, so the
        // stepped Mondays survive only when the 15th — in 2027
        // the Monday 15ths are Feb 15, Mar 15 and Nov 15.
        let mut ev = bare_event(&cal, "W15", t(1, 4, 10), t(1, 4, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=WEEKLY;BYMONTHDAY=15;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(2, 15, 10), t(3, 15, 10)]
        );
        // WEEKLY LIMIT over a BYDAY expansion: Mon/Fri candidates
        // survive only on a 15th — Jan 15 (Fri), Feb 15 (Mon),
        // Mar 15 (Mon).
        let mut ev = bare_event(&cal, "WByday15", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO,FR;BYMONTHDAY=15;COUNT=3").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 15, 10), t(2, 15, 10), t(3, 15, 10)]
        );
    }

    #[test]
    fn bymonthday_interval_and_count_pre_exdate_discipline() {
        let (_s, cal) = store_with_calendar();
        // INTERVAL steps months exactly as for other MONTHLY
        // rules: every 2nd month's 15th from January.
        let mut ev = bare_event(&cal, "Bi15", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;INTERVAL=2;BYMONTHDAY=15;COUNT=3").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 15, 10), t(3, 15, 10), t(5, 15, 10)]
        );
        // COUNT is counted over GENERATED occurrences, before
        // EXDATE removal: excluding Feb 15 leaves two visible
        // occurrences out of COUNT=3, not three.
        let mut ev = bare_event(&cal, "15-ex", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;COUNT=3").unwrap());
        ev.exdates = vec![t(2, 15, 10)];
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 15, 10), t(3, 15, 10)]
        );
    }

    #[test]
    fn bymonthday_parse_render_round_trips_and_canonical_order() {
        // Canonical BYMONTHDAY order: signed ascending, deduped;
        // the part renders AFTER BYDAY (their RFC 5545 grammar
        // order), regardless of input order.
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15,-1,1,15").unwrap();
        assert_eq!(rec.bymonthday, vec![-1, 1, 15]);
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;BYMONTHDAY=-1,1,15");
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        let rendered = rec.to_rrule_string();
        assert_eq!(
            Recurrence::parse_rrule(&rendered).unwrap().to_rrule_string(),
            rendered
        );
        // A `+` sign is accepted and dropped in canonical form.
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=+15").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;BYMONTHDAY=15");
        // BYMONTHDAY follows BYDAY in the emitted string even
        // when the input lists it first.
        let rec =
            Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;BYDAY=1MO;COUNT=4").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;COUNT=4;BYDAY=1MO;BYMONTHDAY=15");
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        // A rule without BYMONTHDAY renders byte-identically to
        // the pre-L-141 form.
        let rec = Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=SU,MO;COUNT=2").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=WEEKLY;COUNT=2;BYDAY=MO,SU");
    }

    #[test]
    fn bymonthday_invalid_values_are_typed_in_parser_and_validate() {
        // 0 and |n| > 31 (and non-numeric tokens) are the
        // InvalidValue family for BYMONTHDAY, in the parser.
        for bad in ["0", "32", "-32", "abc", "1.5"] {
            let input = format!("FREQ=MONTHLY;BYMONTHDAY={bad}");
            assert_eq!(
                Recurrence::parse_rrule(&input),
                Err(RruleError::InvalidValue {
                    component: "BYMONTHDAY".to_string(),
                    value: bad.to_string(),
                }),
                "{input}"
            );
        }
        // The RFC range boundaries themselves parse.
        assert!(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=31,-31").is_ok());
        // validate() enforces the same range on programmatic rules.
        for bad in [0, 32, -32] {
            let mut rec = Recurrence::new(Freq::Monthly);
            rec.bymonthday = vec![bad];
            assert!(
                matches!(
                    rec.validate(),
                    Err(RruleError::InvalidValue { ref component, .. })
                        if component == "BYMONTHDAY"
                ),
                "{bad}"
            );
        }
        let mut rec = Recurrence::new(Freq::Daily);
        rec.bymonthday = vec![31, -31];
        assert!(rec.validate().is_ok());
        // The still-unsupported siblings refuse exactly as before.
        // L-142 conversion: this list previously carried
        // ("FREQ=MONTHLY;BYMONTH=1", "BYMONTH") — BYMONTH is
        // inside the subset since L-142, so the still-refused
        // sibling in its place is BYHOUR.
        // L-143 conversion: this list previously carried
        // ("FREQ=MONTHLY;BYHOUR=3", "BYHOUR") — BYHOUR is inside
        // the subset since L-143; the still-refused sibling in
        // its place is WKST.
        // L-144 conversion: this list previously carried the
        // BYWEEKNO and BYYEARDAY entries — both parts are inside
        // the subset since L-144 (positive coverage in the L-144
        // tests below), so the list keeps only the still-refused
        // siblings, BYSETPOS and WKST.
        // L-145 conversion: the BYSETPOS entry is removed for
        // the same reason — BYSETPOS is inside the subset since
        // L-145 (positive coverage in the L-145 tests below);
        // WKST is the only still-refused sibling left in this
        // family.
        // L-146 conversion: the WKST entry is removed for the
        // same reason — WKST is inside the subset since L-146
        // (positive coverage in the L-146 tests below). WKST was
        // the last still-refused rule part, so the family keeps
        // only an UNKNOWN component entry.
        for (input, component) in [
            ("FREQ=DAILY;BYFOO=1", "BYFOO"),
        ] {
            assert_eq!(
                Recurrence::parse_rrule(input),
                Err(RruleError::UnsupportedComponent(component.to_string())),
                "{input}"
            );
        }
    }

    #[test]
    fn split_bymonthday_series_union_equals_original() {
        let (_s, cal) = store_with_calendar();
        // A BYMONTHDAY series splits through the shared generator
        // like any other: COUNT stays COUNT, the BYMONTHDAY list
        // carries verbatim to both halves, and the union of
        // expansions is the original's, occurrence for occurrence.
        let mut ev = bare_event(&cal, "15+last", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15,-1;COUNT=4").unwrap(),
        );
        let pre = starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0)));
        assert_eq!(pre, vec![t(1, 15, 10), t(1, 31, 10), t(2, 15, 10), t(2, 28, 10)]);
        let split_at = t(1, 31, 10);
        let changes = split_changes(&ev, split_at, "15+last (tail)", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 9_999).unwrap();
        // The split point is the SECOND generated occurrence, so
        // one occurrence precedes it: head COUNT=1, tail COUNT=3.
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(1));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(3));
        assert_eq!(
            tail.recurrence.as_ref().unwrap().bymonthday,
            ev.recurrence.as_ref().unwrap().bymonthday
        );
        assert_eq!(tail.recurrence.as_ref().unwrap().bymonthday, vec![-1, 15]);
        let mut union = starts(&expand(&head, t(1, 1, 0), t(12, 31, 0)));
        union.extend(starts(&expand(&tail, t(1, 1, 0), t(12, 31, 0))));
        assert_eq!(union, pre);
    }

    // -- L-142: BYMONTH ---------------------------------------------------
    //
    // Fixtures verified against GNU `date` (TZ=UTC): 2027 is not a
    // leap year, 2028 IS. Tuesdays: the year's first two Tuesdays
    // of 2027 are Jan 5 and Jan 12; March 2027 Tuesdays are Mar 2,
    // 9, 16, 23, 30 (so 2TU of March = Mar 9); March 2028 Tuesdays
    // are Mar 7, 14, 21, 28 (2TU = Mar 14); the second Tuesday of
    // 2028 is Jan 11. Mondays: Jan 2027 Mondays are Jan 4, 11, 18,
    // 25; March 2027 Mondays are Mar 1, 8, 15, 22, 29 (1MO = Mar
    // 1); the first Monday of March 2028 is Mar 6. Fridays: the
    // last Friday of March 2027 is Mar 26; the last Friday of
    // 2027 is Dec 31. Jan 15 falls on Fri (2027), Sat (2028),
    // Mon (2029); Mar 15 2027 is a Monday.

    /// January timestamps of later years on the 2027 helper's
    /// pattern: Jan 1 2028 = JAN1_2027 + 365 days; Jan 1 2029 =
    /// + 365 + 366. (Only January fixtures use this helper —
    /// March fixtures spell out their leap-aware day offsets
    /// inline, since Feb 2028 has 29 days.)
    fn t_y(year_offset_days: i64, month: i64, day: i64, hour: i64) -> i64 {
        JAN1_2027 + year_offset_days * SECS_PER_DAY
            + (MONTH_OFFSET[(month - 1) as usize] + day - 1) * SECS_PER_DAY
            + hour * 3600
    }

    #[test]
    fn bymonth_monthly_limit_fires_only_in_listed_months() {
        let (_s, cal) = store_with_calendar();
        // MONTHLY LIMIT, bare rule: the freq steps every month,
        // the limit passes only January — COUNT=3 lands the
        // Januaries of 2027, 2028 and 2029, the eleven unlisted
        // months between them consuming no COUNT.
        let wide_end = JAN1_2027 + 1100 * SECS_PER_DAY;
        let mut ev = bare_event(&cal, "Jan", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTH=1;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![
                t(1, 15, 10),
                t_y(365, 1, 15, 10),       // 2028-01-15
                t_y(365 + 366, 1, 15, 10), // 2029-01-15
            ]
        );
        // INTERVAL interplay: INTERVAL=2 steps Jan, Mar, May, ...
        // from DTSTART; BYMONTH=3 passes only the stepped Marches
        // — the phase comes from the stepping, not the list.
        let mut ev = bare_event(&cal, "Mar-bi", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;INTERVAL=2;BYMONTH=3;COUNT=2").unwrap(),
        );
        // 2028-03-15: Jan 1 2028 + (31 + 29 + 14) days (leap Feb).
        let mar15_2028 = JAN1_2027 + (365 + 31 + 29 + 14) * SECS_PER_DAY + 10 * 3600;
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![t(3, 15, 10), mar15_2028]
        );
        // The limit composes with BYMONTHDAY's expansion: only
        // March's 15th fires.
        let mut ev = bare_event(&cal, "Mar15", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;BYMONTH=3;COUNT=2").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![t(3, 15, 10), mar15_2028]
        );
    }

    #[test]
    fn bymonth_daily_limit_stops_at_boundary_and_resumes() {
        let (_s, cal) = store_with_calendar();
        // DAILY LIMIT: daily steps from Jan 30 survive only in
        // January and March — the series stops at the February
        // boundary and resumes Mar 1, filtered days consuming
        // no COUNT.
        let mut ev = bare_event(&cal, "D", t(1, 30, 10), t(1, 30, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=DAILY;BYMONTH=1,3;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 30, 10), t(1, 31, 10), t(3, 1, 10), t(3, 2, 10)]
        );
        // BYMONTH and BYMONTHDAY limits compose at DAILY: the
        // 15ths of the listed months only.
        let mut ev = bare_event(&cal, "D15", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=DAILY;BYMONTHDAY=15;BYMONTH=3;COUNT=2").unwrap(),
        );
        let mar15_2028 = JAN1_2027 + (365 + 31 + 29 + 14) * SECS_PER_DAY + 10 * 3600;
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, JAN1_2027 + 1100 * SECS_PER_DAY)),
            vec![t(3, 15, 10), mar15_2028]
        );
    }

    #[test]
    fn bymonth_weekly_limit() {
        let (_s, cal) = store_with_calendar();
        // WEEKLY LIMIT over a BYDAY expansion: the stepped
        // Mondays survive only in January and March — February's
        // Mondays are filtered without consuming COUNT, and the
        // series resumes Mar 1 (a Monday).
        let mut ev = bare_event(&cal, "W", t(1, 4, 10), t(1, 4, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO;BYMONTH=1,3;COUNT=5").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 11, 10), t(1, 18, 10), t(1, 25, 10), t(3, 1, 10)]
        );
        // WEEKLY LIMIT with no BYDAY (DTSTART's weekday) and
        // DTSTART's own month unlisted: the first occurrence is
        // the first listed month's stepped Monday, Feb 1.
        let mut ev = bare_event(&cal, "W2", t(1, 4, 10), t(1, 4, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=WEEKLY;BYMONTH=2;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(2, 1, 10), t(2, 8, 10)]
        );
    }

    #[test]
    fn bymonth_monthly_dtstart_month_unlisted_starts_at_first_listed() {
        let (_s, cal) = store_with_calendar();
        // DTSTART is in June, BYMONTH=1: nothing generates until
        // the first listed month on/after DTSTART — January 2028
        // — under the pre-DTSTART skip discipline (no COUNT is
        // consumed by the unlisted months in between).
        let wide_end = JAN1_2027 + 1100 * SECS_PER_DAY;
        let mut ev = bare_event(&cal, "Jan-from-Jun", t(6, 15, 10), t(6, 15, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTH=1;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![t_y(365, 1, 15, 10), t_y(365 + 366, 1, 15, 10)]
        );
        // Same discipline with a BYDAY selection: DTSTART June
        // 2027, BYMONTH=3 — the first occurrence is March 2028's
        // second Tuesday, Mar 14 (March 2027's precedes DTSTART).
        let mut ev = bare_event(&cal, "2TU-Mar", t(6, 15, 10), t(6, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=2TU;BYMONTH=3;COUNT=1").unwrap(),
        );
        let mar14_2028 = JAN1_2027 + (365 + 31 + 29 + 13) * SECS_PER_DAY + 10 * 3600;
        assert_eq!(starts(&expand(&ev, JAN1_2027, wide_end)), vec![mar14_2028]);
    }

    #[test]
    fn bymonth_yearly_bymonthday_within_listed_months_only() {
        let (_s, cal) = store_with_calendar();
        // YEARLY + BYMONTH + BYMONTHDAY: the 15ths of the listed
        // months of each stepped year, in order, across years.
        let wide_end = JAN1_2027 + 1100 * SECS_PER_DAY;
        let jan15_2028 = t_y(365, 1, 15, 10);
        let mar15_2028 = JAN1_2027 + (365 + 31 + 29 + 14) * SECS_PER_DAY + 10 * 3600;
        let mut ev = bare_event(&cal, "Y15", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYMONTHDAY=15;BYMONTH=1,3;COUNT=4").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![t(1, 15, 10), t(3, 15, 10), jan15_2028, mar15_2028]
        );
        // DTSTART's month unlisted at YEARLY: January's 15th is
        // DTSTART itself but is not generated; the series starts
        // at March 2027's 15th.
        let mut ev = bare_event(&cal, "Y15m", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYMONTHDAY=15;BYMONTH=3;COUNT=2").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![t(3, 15, 10), mar15_2028]
        );
    }

    #[test]
    fn bymonth_yearly_plain_byday_within_listed_months() {
        let (_s, cal) = store_with_calendar();
        // YEARLY + BYMONTH + plain BYDAY: every Monday WITHIN
        // March (the listed month) — Mar 1, 8, 15 — not every
        // Monday of the year (the BYMONTH-absent reading, pinned
        // by the L-140 yearly test: Jan 4, 11, 18).
        let mut ev = bare_event(&cal, "MarMondays", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=MO;BYMONTH=3;COUNT=3").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(3, 1, 10), t(3, 8, 10), t(3, 15, 10)]
        );
    }

    #[test]
    fn bymonth_yearly_ordinal_byday_counts_within_month_not_year() {
        let (_s, cal) = store_with_calendar();
        // THE RFC INTERACTION, pinned side by side. WITHOUT
        // BYMONTH (the L-140 reading, unchanged): BYDAY=2TU at
        // YEARLY counts within the YEAR — the second Tuesdays of
        // 2027 and 2028 are Jan 12 2027 and Jan 11 2028.
        let wide_end = JAN1_2027 + 1100 * SECS_PER_DAY;
        let jan11_2028 = JAN1_2027 + (365 + 10) * SECS_PER_DAY + 10 * 3600;
        let mut ev = bare_event(&cal, "2TU-year", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=2TU;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![t(1, 12, 10), jan11_2028]
        );
        // WITH BYMONTH=3, the SAME ordinal rule counts WITHIN
        // EACH LISTED MONTH: the second Tuesday of March — Mar 9
        // 2027 and Mar 14 2028 — entirely different dates.
        let mar14_2028 = JAN1_2027 + (365 + 31 + 29 + 13) * SECS_PER_DAY + 10 * 3600;
        let mut ev = bare_event(&cal, "2TU-Mar", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=2TU;BYMONTH=3;COUNT=2").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![t(3, 9, 10), mar14_2028]
        );
        // Negative ordinals narrow the same way: -1FR with
        // BYMONTH=3 is the last Friday OF MARCH (Mar 26 2027),
        // not of the year (Dec 31 2027, the L-140 pin).
        let mut ev = bare_event(&cal, "-1FR-Mar", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=-1FR;BYMONTH=3;COUNT=1").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(3, 26, 10)]
        );
    }

    #[test]
    fn bymonth_yearly_union_byday_bymonthday_within_listed_months() {
        let (_s, cal) = store_with_calendar();
        // YEARLY + BYMONTH + BYDAY × BYMONTHDAY: the L-141 union
        // reading, scoped within the listed month — March's
        // first Monday (Mar 1) UNION March's 15th, then the same
        // pair in March 2028 (1MO = Mar 6, the 15th = Mar 15).
        let mar6_2028 = JAN1_2027 + (365 + 31 + 29 + 5) * SECS_PER_DAY + 10 * 3600;
        let mar15_2028 = JAN1_2027 + (365 + 31 + 29 + 14) * SECS_PER_DAY + 10 * 3600;
        let mut ev = bare_event(&cal, "UnionMar", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule(
                "FREQ=YEARLY;BYDAY=1MO;BYMONTHDAY=15;BYMONTH=3;COUNT=4",
            )
            .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, JAN1_2027 + 1100 * SECS_PER_DAY)),
            vec![t(3, 1, 10), t(3, 15, 10), mar6_2028, mar15_2028]
        );
    }

    #[test]
    fn bymonth_yearly_bare_rule_expands_dtstart_day_into_listed_months() {
        let (_s, cal) = store_with_calendar();
        // YEARLY + BYMONTH with neither BYDAY nor BYMONTHDAY:
        // DTSTART's day-of-month in each listed month of each
        // stepped year.
        let wide_end = JAN1_2027 + 1100 * SECS_PER_DAY;
        let mut ev = bare_event(&cal, "Ybare", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYMONTH=1,3;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![t(1, 15, 10), t(3, 15, 10), t_y(365, 1, 15, 10)]
        );
        // DTSTART's month unlisted, bare: March 15 2027 precedes
        // the June DTSTART and is skipped without COUNT; the
        // series runs March 2028, March 2029.
        let mar15_2028 = JAN1_2027 + (365 + 31 + 29 + 14) * SECS_PER_DAY + 10 * 3600;
        let mar15_2029 = JAN1_2027 + (365 + 366 + 31 + 28 + 14) * SECS_PER_DAY + 10 * 3600;
        let mut ev = bare_event(&cal, "Ybare2", t(6, 15, 10), t(6, 15, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYMONTH=3;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, wide_end)),
            vec![mar15_2028, mar15_2029]
        );
    }

    #[test]
    fn bymonth_parse_render_round_trips_and_canonical_order() {
        // Canonical BYMONTH order: ascending, deduped; the part
        // renders AFTER BYMONTHDAY (their RFC 5545 grammar order),
        // regardless of input order.
        let rec = Recurrence::parse_rrule("FREQ=YEARLY;BYMONTH=12,3,1,3").unwrap();
        assert_eq!(rec.bymonth, vec![1, 3, 12]);
        assert_eq!(rec.to_rrule_string(), "FREQ=YEARLY;BYMONTH=1,3,12");
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        let rendered = rec.to_rrule_string();
        assert_eq!(
            Recurrence::parse_rrule(&rendered).unwrap().to_rrule_string(),
            rendered
        );
        // A `+` sign is accepted and dropped in canonical form.
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTH=+3").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;BYMONTH=3");
        // Full part order: BYDAY, then BYMONTHDAY, then BYMONTH,
        // even when the input lists them in the reverse order.
        let rec = Recurrence::parse_rrule(
            "FREQ=MONTHLY;BYMONTH=3;BYMONTHDAY=15;BYDAY=1MO;COUNT=4",
        )
        .unwrap();
        assert_eq!(
            rec.to_rrule_string(),
            "FREQ=MONTHLY;COUNT=4;BYDAY=1MO;BYMONTHDAY=15;BYMONTH=3"
        );
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        // A rule without BYMONTH renders byte-identically to the
        // pre-L-142 form.
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;BYDAY=1MO;COUNT=4").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;COUNT=4;BYDAY=1MO;BYMONTHDAY=15");
    }

    #[test]
    fn bymonth_invalid_values_are_typed_in_parser_and_validate() {
        // 0, 13+, negative and non-numeric tokens are the
        // InvalidValue family for BYMONTH, in the parser.
        for bad in ["0", "13", "-1", "abc", "1.5"] {
            let input = format!("FREQ=MONTHLY;BYMONTH={bad}");
            assert_eq!(
                Recurrence::parse_rrule(&input),
                Err(RruleError::InvalidValue {
                    component: "BYMONTH".to_string(),
                    value: bad.to_string(),
                }),
                "{input}"
            );
        }
        // The RFC range boundaries themselves parse.
        assert!(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTH=1,12").is_ok());
        // validate() enforces the same range on programmatic rules.
        for bad in [0, 13, -1] {
            let mut rec = Recurrence::new(Freq::Monthly);
            rec.bymonth = vec![bad];
            assert!(
                matches!(
                    rec.validate(),
                    Err(RruleError::InvalidValue { ref component, .. })
                        if component == "BYMONTH"
                ),
                "{bad}"
            );
        }
        let mut rec = Recurrence::new(Freq::Yearly);
        rec.bymonth = vec![1, 12];
        assert!(rec.validate().is_ok());
        // The still-unsupported siblings refuse exactly as before.
        // L-143 conversion: this list previously carried the
        // BYHOUR / BYMINUTE / BYSECOND refusals — the BY-time
        // parts are inside the subset since L-143 (positive
        // coverage in the L-143 tests below), so the list keeps
        // only the still-refused siblings.
        // L-144 conversion: the BYWEEKNO / BYYEARDAY entries are
        // removed for the same reason — both parts are inside
        // the subset since L-144.
        // L-145 conversion: the BYSETPOS entry is removed for
        // the same reason — BYSETPOS is inside the subset since
        // L-145 (positive coverage in the L-145 tests below).
        // L-146 conversion: the WKST entry is removed for the
        // same reason — WKST is inside the subset since L-146
        // (positive coverage in the L-146 tests below). WKST was
        // the last still-refused rule part, so the family keeps
        // only an UNKNOWN component entry.
        for (input, component) in [
            ("FREQ=WEEKLY;BYFOO=1", "BYFOO"),
        ] {
            assert_eq!(
                Recurrence::parse_rrule(input),
                Err(RruleError::UnsupportedComponent(component.to_string())),
                "{input}"
            );
        }
        // L-143 conversion: FREQ=HOURLY;BYMONTH=1 was refused
        // here as UnsupportedFreq("HOURLY"); HOURLY is inside the
        // subset since L-143 and BYMONTH LIMITs it (RFC table),
        // so the combination now parses.
        assert!(Recurrence::parse_rrule("FREQ=HOURLY;BYMONTH=1").is_ok());
    }

    #[test]
    fn split_bymonth_series_union_equals_original() {
        let (_s, cal) = store_with_calendar();
        // A BYMONTH series splits through the shared generator
        // like any other (the L-122 machinery): COUNT stays
        // COUNT, the BYMONTH list carries verbatim to both
        // halves, and the union of expansions is the original's,
        // occurrence for occurrence.
        let wide_end = JAN1_2027 + 1100 * SECS_PER_DAY;
        let mut ev = bare_event(&cal, "Jan15", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;BYMONTH=1;COUNT=3").unwrap(),
        );
        let pre = starts(&expand(&ev, JAN1_2027, wide_end));
        assert_eq!(pre, vec![t(1, 15, 10), t_y(365, 1, 15, 10), t_y(365 + 366, 1, 15, 10)]);
        let split_at = t_y(365, 1, 15, 10);
        let changes = split_changes(&ev, split_at, "Jan15 (tail)", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 9_999).unwrap();
        // The split point is the SECOND generated occurrence:
        // head COUNT=1, tail COUNT=2.
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(1));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(2));
        assert_eq!(
            head.recurrence.as_ref().unwrap().bymonth,
            ev.recurrence.as_ref().unwrap().bymonth
        );
        assert_eq!(tail.recurrence.as_ref().unwrap().bymonth, vec![1]);
        assert_eq!(tail.recurrence.as_ref().unwrap().bymonthday, vec![15]);
        let mut union = starts(&expand(&head, JAN1_2027, wide_end));
        union.extend(starts(&expand(&tail, JAN1_2027, wide_end)));
        assert_eq!(union, pre);
    }

    #[test]
    fn non_recurring_event_expands_once() {
        let (_s, cal) = store_with_calendar();
        let ev = bare_event(&cal, "Once", t(6, 10, 9), t(6, 10, 10));
        assert_eq!(starts(&expand(&ev, t(6, 10, 0), t(6, 11, 0))), vec![t(6, 10, 9)]);
        // Outside the window: nothing. Overlapping the window edge: in.
        assert!(expand(&ev, t(6, 11, 0), t(6, 12, 0)).is_empty());
        assert_eq!(expand(&ev, t(6, 10, 9) + 1800, t(6, 11, 0)).len(), 1);
        // Store-level invariants: end before start and events in
        // missing calendars are rejected.
        let mut s2 = CalendarStore::new();
        let cal2 = s2.create_calendar(OWNER, "X", None, "UTC", 0).unwrap();
        let bad = EventDraft::new(cal2.clone(), "Bad", t(6, 10, 10), t(6, 10, 9));
        assert_eq!(s2.create_event(bad, 0), Err(CalendarError::InvalidTimeRange));
        let ghost = EventDraft::new(
            CalendarId("no-such-calendar".to_string()),
            "Ghost",
            t(6, 10, 9),
            t(6, 10, 10),
        );
        assert_eq!(s2.create_event(ghost, 0), Err(CalendarError::CalendarNotFound));
    }

    // -- C-4 sub-daily frequencies + BY-time parts (L-143) -----------------

    /// Minute/second-precision timestamp helper (L-143): 2027,
    /// `month`, `day`, `hour`, `minute`, `second` UTC, on the
    /// `t` helper's pattern.
    fn tms(month: i64, day: i64, hour: i64, minute: i64, second: i64) -> i64 {
        t(month, day, hour) + minute * 60 + second
    }

    #[test]
    fn subdaily_freqs_and_bytime_parse_render_round_trip() {
        // The new frequencies parse and render canonically.
        for (input, freq) in [
            ("FREQ=HOURLY", Freq::Hourly),
            ("FREQ=MINUTELY", Freq::Minutely),
            ("FREQ=SECONDLY", Freq::Secondly),
        ] {
            let rec = Recurrence::parse_rrule(input).unwrap();
            assert_eq!(rec.freq, freq);
            assert_eq!(rec.to_rrule_string(), input);
            assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        }
        // Canonical render (L-143): BY-time parts slot BEFORE
        // BYDAY in RFC grammar order (BYSECOND, BYMINUTE, BYHOUR),
        // values ascending and deduplicated regardless of input
        // order; parse(render(x)) == x.
        let rec = Recurrence::parse_rrule(
            "FREQ=WEEKLY;BYHOUR=17,9,9;BYDAY=MO;BYMINUTE=30;BYSECOND=5,5",
        )
        .unwrap();
        assert_eq!(
            rec.to_rrule_string(),
            "FREQ=WEEKLY;BYSECOND=5;BYMINUTE=30;BYHOUR=9,17;BYDAY=MO"
        );
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        // A rule without the BY-time parts renders byte-identically
        // to the pre-L-143 canonical form.
        assert_eq!(
            Recurrence::parse_rrule("FREQ=DAILY;COUNT=3").unwrap().to_rrule_string(),
            "FREQ=DAILY;COUNT=3"
        );
        assert_eq!(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=1MO;BYMONTHDAY=15;BYMONTH=3")
                .unwrap()
                .to_rrule_string(),
            "FREQ=MONTHLY;BYDAY=1MO;BYMONTHDAY=15;BYMONTH=3"
        );
    }

    #[test]
    fn bytime_values_are_range_validated_in_parser_and_validate() {
        // BYHOUR 0..=23, BYMINUTE/BYSECOND 0..=59 — in the parser,
        // with the InvalidValue family. 60 is NOT accepted for
        // BYMINUTE/BYSECOND: no leap-second value exists in this
        // model (stated on the Recurrence docs).
        for (input, component) in [
            ("FREQ=DAILY;BYHOUR=24", "BYHOUR"),
            ("FREQ=DAILY;BYHOUR=-1", "BYHOUR"),
            ("FREQ=DAILY;BYMINUTE=60", "BYMINUTE"),
            ("FREQ=DAILY;BYMINUTE=-1", "BYMINUTE"),
            ("FREQ=DAILY;BYSECOND=60", "BYSECOND"),
            ("FREQ=HOURLY;BYSECOND=99", "BYSECOND"),
        ] {
            assert_eq!(
                Recurrence::parse_rrule(input),
                Err(RruleError::InvalidValue {
                    component: component.to_string(),
                    value: input.rsplit('=').next().unwrap().to_string(),
                }),
                "{input}"
            );
        }
        // The range boundaries themselves parse.
        assert!(Recurrence::parse_rrule("FREQ=DAILY;BYHOUR=0,23;BYMINUTE=0,59;BYSECOND=0,59").is_ok());
        // validate() enforces the same ranges on programmatic rules.
        for (field, bad) in [("BYHOUR", 24), ("BYMINUTE", 60), ("BYSECOND", 60), ("BYSECOND", -1)] {
            let mut rec = Recurrence::new(Freq::Daily);
            match field {
                "BYHOUR" => rec.byhour = vec![bad],
                "BYMINUTE" => rec.byminute = vec![bad],
                _ => rec.bysecond = vec![bad],
            }
            assert!(
                matches!(
                    rec.validate(),
                    Err(RruleError::InvalidValue { ref component, .. }) if component == field
                ),
                "{field}={bad}"
            );
        }
        let mut rec = Recurrence::new(Freq::Secondly);
        rec.byhour = vec![0, 23];
        rec.byminute = vec![0, 59];
        rec.bysecond = vec![0, 59];
        assert!(rec.validate().is_ok());
    }

    #[test]
    fn hourly_steps_from_dtstart_across_midnight_with_interval() {
        let (_s, cal) = store_with_calendar();
        // INTERVAL=3 from 22:30: steps land at 22:30, then
        // 22:30 + 3h = 01:30 the NEXT day (midnight crossing),
        // 04:30, 07:30 — second-precision stepping at the unit
        // from DTSTART, minute/second carried from DTSTART.
        let mut ev = bare_event(&cal, "Every 3h", tms(1, 1, 22, 30, 0), tms(1, 1, 22, 30, 0) + 900);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=HOURLY;INTERVAL=3;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 3, 0))),
            vec![
                tms(1, 1, 22, 30, 0),
                tms(1, 2, 1, 30, 0),
                tms(1, 2, 4, 30, 0),
                tms(1, 2, 7, 30, 0),
            ]
        );
        // INTERVAL=1 across midnight, on the hour.
        let mut ev = bare_event(&cal, "Hourly", t(1, 1, 23), t(1, 1, 23) + 900);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=HOURLY;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 3, 0))),
            vec![t(1, 1, 23), t(1, 2, 0), t(1, 2, 1)]
        );
    }

    #[test]
    fn minutely_and_secondly_step_at_their_units() {
        let (_s, cal) = store_with_calendar();
        // MINUTELY INTERVAL=15: DTSTART's second (:30) is carried.
        let mut ev = bare_event(&cal, "Quarter", tms(1, 1, 10, 0, 30), tms(1, 1, 10, 0, 30) + 60);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MINUTELY;INTERVAL=15;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 2, 0))),
            vec![tms(1, 1, 10, 0, 30), tms(1, 1, 10, 15, 30), tms(1, 1, 10, 30, 30)]
        );
        // SECONDLY INTERVAL=20 crossing an hour AND midnight:
        // 23:59:50 + 20s = 00:00:10 next day, + 20s = 00:00:30.
        let mut ev = bare_event(&cal, "Ticks", tms(1, 1, 23, 59, 50), tms(1, 1, 23, 59, 50) + 5);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=SECONDLY;INTERVAL=20;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 3, 0))),
            vec![tms(1, 1, 23, 59, 50), tms(1, 2, 0, 0, 10), tms(1, 2, 0, 0, 30)]
        );
    }

    #[test]
    fn subdaily_count_and_until_at_second_precision() {
        let (_s, cal) = store_with_calendar();
        // UNTIL is inclusive at second precision, as for day
        // rules: an occurrence landing exactly ON the UNTIL
        // instant is generated, the next is not.
        let mut ev = bare_event(&cal, "Hourly", t(1, 1, 10), t(1, 1, 10) + 900);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=HOURLY;UNTIL=20270101T130000Z").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 2, 0))),
            vec![t(1, 1, 10), t(1, 1, 11), t(1, 1, 12), t(1, 1, 13)]
        );
        // One second earlier on UNTIL drops the 13:00 occurrence.
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=HOURLY;UNTIL=20270101T125959Z").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 2, 0))),
            vec![t(1, 1, 10), t(1, 1, 11), t(1, 1, 12)]
        );
        // COUNT at second precision: SECONDLY COUNT=3 is three
        // consecutive seconds, and the occurrence END is the
        // generated start + master duration (the standing
        // invariant).
        let mut ev = bare_event(&cal, "Secs", tms(1, 1, 10, 0, 0), tms(1, 1, 10, 0, 0) + 90);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=SECONDLY;COUNT=3").unwrap());
        let occs = expand(&ev, t(1, 1, 0), t(1, 2, 0));
        assert_eq!(
            starts(&occs),
            vec![tms(1, 1, 10, 0, 0), tms(1, 1, 10, 0, 1), tms(1, 1, 10, 0, 2)]
        );
        assert!(occs.iter().all(|o| o.end == o.start + 90));
    }

    #[test]
    fn bytime_expands_within_each_selected_day() {
        let (_s, cal) = store_with_calendar();
        // DAILY + BYHOUR=9,17: two occurrences per selected day,
        // at DTSTART's minute/second (:30:15 inherited — the
        // absent BYMINUTE/BYSECOND parts seed from DTSTART).
        let mut ev = bare_event(&cal, "Twice", tms(1, 1, 9, 30, 15), tms(1, 1, 9, 30, 15) + 600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;BYHOUR=9,17;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 4, 0))),
            vec![
                tms(1, 1, 9, 30, 15),
                tms(1, 1, 17, 30, 15),
                tms(1, 2, 9, 30, 15),
                tms(1, 2, 17, 30, 15),
            ]
        );
        // WEEKLY + BYHOUR: Jan 4 2027 is a Monday (system `date`
        // verified); the expansion applies within each selected
        // week-day.
        let mut ev = bare_event(&cal, "Mon twice", t(1, 4, 8), t(1, 4, 8) + 600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=WEEKLY;BYHOUR=8,20;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(2, 1, 0))),
            vec![t(1, 4, 8), t(1, 4, 20), t(1, 11, 8), t(1, 11, 20)]
        );
        // MONTHLY + BYMINUTE: the hour inherits DTSTART's (10),
        // the minutes expand within each selected month-day.
        let mut ev = bare_event(&cal, "15th", tms(1, 15, 10, 0, 0), tms(1, 15, 10, 0, 0) + 600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMINUTE=0,30;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(3, 1, 0))),
            vec![
                tms(1, 15, 10, 0, 0),
                tms(1, 15, 10, 30, 0),
                tms(2, 15, 10, 0, 0),
                tms(2, 15, 10, 30, 0),
            ]
        );
    }

    #[test]
    fn bytime_zero_values_expand_and_absent_parts_inherit_dtstart() {
        let (_s, cal) = store_with_calendar();
        // BYSECOND=0 REPLACES DTSTART's second (:30) with :00 —
        // a zero value is a real value, never skipped as "unset".
        // Day 1's expansion (10:20:00) precedes DTSTART (10:20:30)
        // and is skipped without consuming COUNT, under the
        // standing pre-DTSTART discipline; the COUNT=2 set is the
        // 10:20:00 occurrences of Jan 2 and Jan 3.
        let mut ev = bare_event(&cal, "On the minute", tms(1, 1, 10, 20, 30), tms(1, 1, 10, 20, 30) + 60);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;BYSECOND=0;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 4, 0))),
            vec![tms(1, 2, 10, 20, 0), tms(1, 3, 10, 20, 0)]
        );
        // BYHOUR=0 + BYMINUTE=0: the day's single occurrence is at
        // 00:00 with DTSTART's second (:45 inherited).
        let mut ev = bare_event(&cal, "Midnight", tms(1, 1, 0, 0, 45), tms(1, 1, 0, 0, 45) + 60);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;BYHOUR=0;BYMINUTE=0;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 3, 0))),
            vec![tms(1, 1, 0, 0, 45), tms(1, 2, 0, 0, 45)]
        );
    }

    #[test]
    fn subdaily_bytime_rfc_table_cells() {
        let (_s, cal) = store_with_calendar();
        // HOURLY + BYMINUTE = EXPAND: each stepped hour yields
        // both minutes (DTSTART's second :00 inherited). The
        // 10:00 expansion precedes DTSTART (10:15) and is skipped
        // without consuming COUNT.
        let mut ev = bare_event(&cal, "Half hours", tms(1, 1, 10, 15, 0), tms(1, 1, 10, 15, 0) + 60);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=HOURLY;BYMINUTE=0,30;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 2, 0))),
            vec![
                tms(1, 1, 10, 30, 0),
                tms(1, 1, 11, 0, 0),
                tms(1, 1, 11, 30, 0),
                tms(1, 1, 12, 0, 0),
            ]
        );
        // HOURLY + BYHOUR = LIMIT: stepped hours survive only at
        // 9 and 17; filtered hours consume no COUNT.
        let mut ev = bare_event(&cal, "9 and 5", t(1, 1, 8), t(1, 1, 8) + 60);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=HOURLY;BYHOUR=9,17;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 3, 0))),
            vec![t(1, 1, 9), t(1, 1, 17), t(1, 2, 9)]
        );
        // MINUTELY + BYSECOND = EXPAND: each stepped minute yields
        // both seconds; the :00 of DTSTART's minute precedes
        // DTSTART (10:00:10) and is skipped without COUNT.
        let mut ev = bare_event(&cal, "Half minutes", tms(1, 1, 10, 0, 10), tms(1, 1, 10, 0, 10) + 5);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MINUTELY;BYSECOND=0,30;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 2, 0))),
            vec![
                tms(1, 1, 10, 0, 30),
                tms(1, 1, 10, 1, 0),
                tms(1, 1, 10, 1, 30),
                tms(1, 1, 10, 2, 0),
            ]
        );
        // SECONDLY + BYSECOND = LIMIT: stepped seconds survive
        // only at :00 and :30.
        let mut ev = bare_event(&cal, "Half secs", tms(1, 1, 10, 0, 0), tms(1, 1, 10, 0, 0) + 5);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=SECONDLY;BYSECOND=0,30;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 2, 0))),
            vec![tms(1, 1, 10, 0, 0), tms(1, 1, 10, 0, 30), tms(1, 1, 10, 1, 0)]
        );
        // MINUTELY + BYMINUTE = LIMIT (the remaining table cell):
        // stepped minutes survive only at :00 and :30.
        let mut ev = bare_event(&cal, "On the half", tms(1, 1, 10, 0, 0), tms(1, 1, 10, 0, 0) + 5);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MINUTELY;BYMINUTE=0,30;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 2, 0))),
            vec![tms(1, 1, 10, 0, 0), tms(1, 1, 10, 30, 0), tms(1, 1, 11, 0, 0)]
        );
    }

    #[test]
    fn subdaily_day_parts_limit_by_day() {
        let (_s, cal) = store_with_calendar();
        // BYMONTHDAY LIMITs a sub-daily frequency (RFC table):
        // hourly steps survive only on the 15th.
        let mut ev = bare_event(&cal, "15th hourly", t(1, 15, 10), t(1, 15, 10) + 60);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=HOURLY;BYMONTHDAY=15;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(3, 1, 0))),
            vec![t(1, 15, 10), t(1, 15, 11), t(1, 15, 12)]
        );
        // Plain BYDAY LIMITs a sub-daily frequency: Jan 4 2027 is
        // a Monday; hourly steps survive only on Mondays.
        let mut ev = bare_event(&cal, "Mon hourly", t(1, 4, 10), t(1, 4, 10) + 60);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=HOURLY;BYDAY=MO;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(2, 1, 0))),
            vec![t(1, 4, 10), t(1, 4, 11), t(1, 4, 12)]
        );
        // Ordinal BYDAY with a sub-daily frequency stays refused
        // typed — ordinals count within a month or a year only.
        assert_eq!(
            Recurrence::parse_rrule("FREQ=HOURLY;BYDAY=1MO"),
            Err(RruleError::OrdinalBydayNotMonthlyYearly)
        );
    }

    #[test]
    fn monthly_byday_with_byhour_time_expansion() {
        let (_s, cal) = store_with_calendar();
        // Composition (L-143 deliverable 4): the day engine
        // selects the first Monday of each month as in L-140
        // (Jan 4 and Feb 1 in 2027 — both Mondays, system `date`
        // verified), and the time stage expands BYHOUR within
        // each selected day.
        let mut ev = bare_event(&cal, "First Mon", t(1, 4, 9), t(1, 4, 9) + 600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=1MO;BYHOUR=9,17;COUNT=4").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(3, 1, 0))),
            vec![t(1, 4, 9), t(1, 4, 17), t(2, 1, 9), t(2, 1, 17)]
        );
    }

    #[test]
    fn exdate_removes_exactly_one_subdaily_expanded_time() {
        let (_s, cal) = store_with_calendar();
        // EXDATE at sub-daily precision (L-143): the Jan 1 17:30:15
        // expansion is removed; the same day's 09:30:15 survives.
        // COUNT still counts the excluded occurrence (COUNT=4
        // generates four, three remain live — no replacement is
        // generated), the standing COUNT-before-EXDATE discipline.
        let mut ev = bare_event(&cal, "Twice", tms(1, 1, 9, 30, 15), tms(1, 1, 9, 30, 15) + 600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;BYHOUR=9,17;COUNT=4").unwrap());
        ev.exdates = vec![tms(1, 1, 17, 30, 15)];
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 4, 0))),
            vec![tms(1, 1, 9, 30, 15), tms(1, 2, 9, 30, 15), tms(1, 2, 17, 30, 15)]
        );
    }

    #[test]
    fn subdaily_step_cap_bounds_generation_like_day_rules() {
        let (_s, cal) = store_with_calendar();
        // Runaway discipline (L-143): a SECONDLY rule is bounded
        // by the expand window, COUNT/UNTIL, and the generator's
        // 100,000-step cap — the SAME cap, with the SAME outcome,
        // as day rules (the generator yields nothing further;
        // expand returns what was generated before the cap — a
        // DAILY rule with COUNT=200_000 is capped identically).
        // This rule's COUNT (200,000) exceeds the cap, so exactly
        // 100,000 occurrences materialize and generation
        // terminates — never an unbounded loop.
        let start = tms(1, 1, 0, 0, 0);
        let mut ev = bare_event(&cal, "Firehose", start, start + 1);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=SECONDLY;COUNT=200000").unwrap());
        let occs = expand(&ev, t(1, 1, 0), t(1, 4, 0));
        assert_eq!(occs.len(), 100_000);
        assert_eq!(occs.first().unwrap().start, start);
        assert_eq!(occs.last().unwrap().start, start + 99_999);
        // An open-ended SECONDLY rule over a one-hour window
        // terminates at the window end: 3,600 occurrences.
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=SECONDLY").unwrap());
        let occs = expand(&ev, start, start + 3600);
        assert_eq!(occs.len(), 3600);
    }

    #[test]
    fn split_subdaily_series_union_equals_original() {
        let (_s, cal) = store_with_calendar();
        // A sub-daily series splits through the shared generator
        // like any other (L-143): COUNT stays COUNT, the tail's
        // stepping phase is the split occurrence itself, and the
        // union of expansions is the original's, occurrence for
        // occurrence.
        let mut ev = bare_event(&cal, "Hourly", t(1, 1, 10), t(1, 1, 10) + 900);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=HOURLY;COUNT=6").unwrap());
        let pre = starts(&expand(&ev, t(1, 1, 0), t(1, 3, 0)));
        assert_eq!(pre.len(), 6);
        let split_at = t(1, 1, 13);
        let changes = split_changes(&ev, split_at, "Hourly (tail)", 900);
        let (head, tail) = split_series(&ev, split_at, &changes, 9_999).unwrap();
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(3));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(3));
        assert_eq!(tail.recurrence.as_ref().unwrap().freq, Freq::Hourly);
        let mut union = starts(&expand(&head, t(1, 1, 0), t(1, 3, 0)));
        union.extend(starts(&expand(&tail, t(1, 1, 0), t(1, 3, 0))));
        assert_eq!(union, pre);
    }

    // -- L-144: BYYEARDAY + BYWEEKNO --------------------------------------
    //
    // Fixtures verified against GNU `date` (TZ=UTC), the oracle:
    // `date -d <date> '+%V %G %u %j'` — 2027-04-10 is yearday 100
    // (a Saturday); in leap 2028 yearday 100 is Apr 9 (a Sunday)
    // and yearday 60 is Feb 29, while in 2027 yearday 60 is Mar 1;
    // 2027-12-31 is yearday 365, 2028-12-31 is yearday 366.
    // ISO weeks: 2026 has 53 ISO weeks, 2027 and 2028 have 52
    // (`date -d 2026-12-28 '+%V'` = 53; 2027-12-28 = 52). Week 1
    // of 2027 is Jan 4–10 (Jan 4 = Monday); week 20 of 2027 is
    // May 17–23, of 2028 begins Mon May 15; week -1 of 2027 is
    // week 52, Dec 27 2027 – Jan 2 2028; week 53 of 2026 is
    // Dec 28 2026 – Jan 3 2027; week 1 of 2026 begins in the
    // previous Gregorian year, Mon Dec 29 2025; week 1 of 2028
    // begins Mon Jan 3 2028, and week 1 of 2029 begins Mon
    // Jan 1 2029. Week 17 of 2027 spans the month boundary:
    // Apr 26 – May 2.

    /// Arbitrary-year timestamp helper (L-144): unix seconds for
    /// `y`-`m`-`d` at `hour`:00 UTC, via the core's civil math.
    fn uy(y: i64, m: u32, d: u32, hour: i64) -> i64 {
        unix_from_civil(y, m, d, hour, 0, 0).unwrap()
    }

    #[test]
    fn iso_week_helpers_match_system_date_fixtures() {
        // Direct pins of the core's own ISO computation against
        // the `date '+%V %G'` values cited above.
        for ((y, m, d), expected) in [
            ((2027, 1, 1), (2026, 53)),
            ((2026, 1, 1), (2026, 1)),
            ((2025, 12, 29), (2026, 1)),
            ((2026, 12, 31), (2026, 53)),
            ((2027, 12, 31), (2027, 52)),
            ((2028, 1, 3), (2028, 1)),
            ((2027, 5, 17), (2027, 20)),
        ] {
            assert_eq!(iso_week_of(days_from_civil(y, m, d)), expected, "{y}-{m}-{d}");
        }
        assert_eq!(iso_weeks_in_year(2026), 53);
        assert_eq!(iso_weeks_in_year(2027), 52);
        assert_eq!(iso_weeks_in_year(2020), 53);
        assert_eq!(iso_weeks_in_year(2024), 52);
    }

    #[test]
    fn byyearday_yearly_expands_listed_days_and_negative_counts_from_year_end() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // EXPAND: yearday 100 and -1 (Dec 31) of each stepped
        // year. In leap 2028 yearday 100 shifts to Apr 9.
        let mut ev = bare_event(&cal, "YD", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=100,-1;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 4, 10, 10), uy(2027, 12, 31, 10), uy(2028, 4, 9, 10)]
        );
        // Yearday 60 follows the leap shift the other way: Mar 1
        // in non-leap 2027, Feb 29 in leap 2028.
        let mut ev = bare_event(&cal, "YD60", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=60;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 3, 1, 10), uy(2028, 2, 29, 10)]
        );
    }

    #[test]
    fn byyearday_366_skips_in_nonleap_year_and_fires_in_leap() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // ±366 in non-leap 2027 names a nonexistent day: it SKIPS
        // (never clamps to Dec 31 / Jan 1) and consumes no COUNT,
        // so COUNT=1 lands in leap 2028 — Dec 31 for +366,
        // Jan 1 for -366.
        let mut ev = bare_event(&cal, "YD366", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=366;COUNT=1").unwrap());
        assert_eq!(starts(&expand(&ev, wide.0, wide.1)), vec![uy(2028, 12, 31, 10)]);
        let mut ev = bare_event(&cal, "YD-366", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=-366;COUNT=1").unwrap());
        assert_eq!(starts(&expand(&ev, wide.0, wide.1)), vec![uy(2028, 1, 1, 10)]);
    }

    #[test]
    fn byyearday_limits_daily_weekly_monthly_and_subdaily() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // DAILY LIMIT: daily steps survive only on yearday 100 —
        // Apr 10 2027, then Apr 9 2028 (the leap shift), filtered
        // days consuming no COUNT.
        let mut ev = bare_event(&cal, "D100", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=DAILY;BYYEARDAY=100;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 4, 10, 10), uy(2028, 4, 9, 10)]
        );
        // WEEKLY LIMIT: DTSTART is Monday Jan 4 2027, so the
        // stepped Mondays survive only on yeardays 46 and 53 —
        // Feb 15 and Feb 22 2027, both Mondays.
        let mut ev = bare_event(&cal, "W46", uy(2027, 1, 4, 10), uy(2027, 1, 4, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=WEEKLY;BYYEARDAY=46,53;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 2, 15, 10), uy(2027, 2, 22, 10)]
        );
        // MONTHLY LIMIT over the bare day-of-month selection:
        // monthly steps on the 10th survive only on yearday 100
        // (Apr 10 2027).
        let mut ev = bare_event(&cal, "M100", uy(2027, 1, 10, 10), uy(2027, 1, 10, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYYEARDAY=100;COUNT=1").unwrap());
        assert_eq!(starts(&expand(&ev, wide.0, wide.1)), vec![uy(2027, 4, 10, 10)]);
        // MONTHLY LIMIT over a BYMONTHDAY expansion: the 15ths
        // survive only on yearday 74 — Mar 15 2027.
        let mut ev = bare_event(&cal, "M15-74", uy(2027, 1, 15, 10), uy(2027, 1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;BYYEARDAY=74;COUNT=1").unwrap(),
        );
        assert_eq!(starts(&expand(&ev, wide.0, wide.1)), vec![uy(2027, 3, 15, 10)]);
        // Sub-daily LIMIT (the L-143 discipline): hourly steps
        // survive only on yearday 100.
        let mut ev = bare_event(&cal, "H100", uy(2027, 4, 10, 10), uy(2027, 4, 10, 10) + 60);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=HOURLY;BYYEARDAY=100;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 4, 10, 10), uy(2027, 4, 10, 11), uy(2027, 4, 10, 12)]
        );
    }

    #[test]
    fn byyearday_yearly_bymonth_limits_and_union_with_byday_bymonthday() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // BYMONTH LIMITs the YEARLY yearday expansion: yearday
        // 100 (April) is excluded by BYMONTH=2, yearday 32
        // (Feb 1) is admitted — in both stepped years.
        let mut ev = bare_event(&cal, "YD-Feb", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=100,32;BYMONTH=2;COUNT=2").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 2, 1, 10), uy(2028, 2, 1, 10)]
        );
        // UNION of the year's EXPAND parts (the established
        // reading): BYDAY=1MO (the year's first Monday, Jan 4),
        // BYMONTHDAY=15 (every month's 15th) and BYYEARDAY=100
        // (Apr 10) interleave in one chronological set.
        let mut ev = bare_event(&cal, "UnionY", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule(
                "FREQ=YEARLY;BYDAY=1MO;BYMONTHDAY=15;BYYEARDAY=100;COUNT=5",
            )
            .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![
                uy(2027, 1, 4, 10),
                uy(2027, 1, 15, 10),
                uy(2027, 2, 15, 10),
                uy(2027, 3, 15, 10),
                uy(2027, 4, 10, 10),
            ]
        );
    }

    #[test]
    fn byweekno_yearly_expands_every_day_of_listed_weeks() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // Week 1 of 2027 is Jan 4–10, all seven days.
        let mut ev = bare_event(&cal, "W1", uy(2027, 1, 4, 10), uy(2027, 1, 4, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=1;COUNT=7").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            (4..=10).map(|d| uy(2027, 1, d, 10)).collect::<Vec<_>>()
        );
        // Week 20 of 2027 begins Mon May 17.
        let mut ev = bare_event(&cal, "W20", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=20;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 5, 17, 10), uy(2027, 5, 18, 10), uy(2027, 5, 19, 10)]
        );
        // Spill at the Gregorian boundary, both directions: the
        // days belong to the ISO week-year. Week 1 of 2026
        // begins Mon Dec 29 2025 (the stepped year is 2026 — the
        // 2025 step's own week 1 precedes DTSTART and is skipped
        // without COUNT).
        let mut ev = bare_event(&cal, "W1-2026", uy(2025, 12, 29, 10), uy(2025, 12, 29, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=1;COUNT=7").unwrap());
        let mut expected: Vec<i64> = (29..=31).map(|d| uy(2025, 12, d, 10)).collect();
        expected.extend((1..=4).map(|d| uy(2026, 1, d, 10)));
        assert_eq!(
            starts(&expand(&ev, uy(2025, 12, 1, 0), uy(2027, 1, 1, 0))),
            expected
        );
        // The last week spills forward: week -1 of 2026 is week
        // 53, Dec 28 2026 – Jan 3 2027.
        let mut ev = bare_event(&cal, "W53-2026", uy(2026, 12, 28, 10), uy(2026, 12, 28, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=-1;COUNT=7").unwrap());
        let mut expected: Vec<i64> = (28..=31).map(|d| uy(2026, 12, d, 10)).collect();
        expected.extend((1..=3).map(|d| uy(2027, 1, d, 10)));
        assert_eq!(
            starts(&expand(&ev, uy(2026, 12, 1, 0), uy(2027, 6, 1, 0))),
            expected
        );
    }

    #[test]
    fn byweekno_negative_counts_from_last_week_and_missing_53_skips() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // -1 in 2027 is week 52 (a 52-week year): Dec 27 2027 –
        // Jan 2 2028; the first two days pin the resolution.
        let mut ev = bare_event(&cal, "W-1", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=-1;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 12, 27, 10), uy(2027, 12, 28, 10)]
        );
        // Week 53 in 52-week 2027 yields NOTHING for that entry —
        // skipped, never clamped to week 52.
        let mut ev = bare_event(&cal, "W53-none", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=53").unwrap());
        assert!(expand(&ev, JAN1_2027, JAN1_2027 + 365 * SECS_PER_DAY).is_empty());
        // The same entry in 53-week 2026 fires: its first day is
        // Mon Dec 28 2026.
        let mut ev = bare_event(&cal, "W53-2026", uy(2026, 1, 1, 10), uy(2026, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=53;COUNT=1").unwrap());
        assert_eq!(
            starts(&expand(&ev, uy(2026, 1, 1, 0), uy(2027, 6, 1, 0))),
            vec![uy(2026, 12, 28, 10)]
        );
    }

    #[test]
    fn byweekno_byday_selects_weekdays_within_listed_weeks() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // BYDAY SELECTS within the listed weeks (it does not
        // union): BYWEEKNO=20;BYDAY=MO is the Monday of week 20
        // only — May 17 2027, then May 15 2028. A union reading
        // would have produced every Monday of the year starting
        // Jan 4, so the first value alone pins the reading.
        let mut ev = bare_event(&cal, "MonW20", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO;COUNT=2").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 5, 17, 10), uy(2028, 5, 15, 10)]
        );
        // Multiple selected weekdays interleave within the week:
        // week 1's Tuesday and Thursday — Jan 5 and Jan 7 2027,
        // then Jan 4 and Jan 6 2028.
        let mut ev = bare_event(&cal, "TuThW1", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=1;BYDAY=TU,TH;COUNT=4").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![
                uy(2027, 1, 5, 10),
                uy(2027, 1, 7, 10),
                uy(2028, 1, 4, 10),
                uy(2028, 1, 6, 10),
            ]
        );
    }

    #[test]
    fn byweekno_bymonth_excludes_outside_days_and_bymonthday_unions() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // Week 17 of 2027 spans Apr 26 – May 2; BYMONTH=5 admits
        // only the May days of the listed week.
        let mut ev = bare_event(&cal, "W17-May", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=17;BYMONTH=5;COUNT=2").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 5, 1, 10), uy(2027, 5, 2, 10)]
        );
        // BYWEEKNO + BYMONTHDAY: both EXPAND at YEARLY, so the
        // set is the UNION (the stated reading) — week 1's seven
        // days plus every month's 15th, interleaved.
        let mut ev = bare_event(&cal, "W1+15", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=1;BYMONTHDAY=15;COUNT=9").unwrap(),
        );
        let mut expected: Vec<i64> = (4..=10).map(|d| uy(2027, 1, d, 10)).collect();
        expected.push(uy(2027, 1, 15, 10));
        expected.push(uy(2027, 2, 15, 10));
        assert_eq!(starts(&expand(&ev, wide.0, wide.1)), expected);
    }

    #[test]
    fn byweekno_refusals_are_typed() {
        // BYWEEKNO with any non-YEARLY frequency refuses typed
        // with the precise error — no LIMIT approximation.
        for input in [
            "FREQ=DAILY;BYWEEKNO=20",
            "FREQ=WEEKLY;BYWEEKNO=20",
            "FREQ=MONTHLY;BYWEEKNO=20",
            "FREQ=HOURLY;BYWEEKNO=20",
        ] {
            assert_eq!(
                Recurrence::parse_rrule(input),
                Err(RruleError::ByweeknoNotYearly),
                "{input}"
            );
        }
        // Ordinal BYDAY combined with BYWEEKNO refuses typed:
        // an ordinal counts within a month or a year, never a
        // week.
        assert_eq!(
            Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=20;BYDAY=2TU"),
            Err(RruleError::ByweeknoWithOrdinalByday)
        );
        // validate() enforces both refusals on programmatic rules.
        let mut rec = Recurrence::new(Freq::Weekly);
        rec.byweekno = vec![20];
        assert_eq!(rec.validate(), Err(RruleError::ByweeknoNotYearly));
        let mut rec = Recurrence::new(Freq::Yearly);
        rec.byweekno = vec![20];
        rec.byday = vec![ByDay::ordinal(Weekday::Tue, 2)];
        assert_eq!(rec.validate(), Err(RruleError::ByweeknoWithOrdinalByday));
        // L-146 conversion: FREQ=YEARLY;BYWEEKNO=20;WKST=SU was
        // refused here as an unsupported component (the L-144
        // caveat: BYWEEKNO support did not imply WKST support);
        // WKST is inside the subset since L-146 and BYWEEKNO
        // numbering follows it — positive coverage lives in the
        // L-146 tests below — so the same string now parses,
        // while an invalid WKST token still refuses typed.
        let rec = Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=20;WKST=SU").unwrap();
        assert_eq!(rec.wkst, Weekday::Sun);
        assert_eq!(
            Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=20;WKST=XX"),
            Err(RruleError::InvalidValue {
                component: "WKST".to_string(),
                value: "XX".to_string()
            })
        );
        // L-145 conversion: FREQ=YEARLY;BYSETPOS=1 was refused
        // here as an unsupported component (BYSETPOS was the last
        // unsupported BYxxx part); it is inside the subset since
        // L-145 — positive coverage lives in the L-145 tests
        // below — so the same string now parses.
        assert!(Recurrence::parse_rrule("FREQ=YEARLY;BYSETPOS=1").is_ok());
    }

    #[test]
    fn byyearday_byweekno_invalid_values_are_typed_in_parser_and_validate() {
        // 0, |n| beyond the RFC range, and non-numeric tokens are
        // the InvalidValue family, per component, in the parser.
        for (input, component, value) in [
            ("FREQ=YEARLY;BYYEARDAY=0", "BYYEARDAY", "0"),
            ("FREQ=YEARLY;BYYEARDAY=367", "BYYEARDAY", "367"),
            ("FREQ=YEARLY;BYYEARDAY=-367", "BYYEARDAY", "-367"),
            ("FREQ=YEARLY;BYYEARDAY=abc", "BYYEARDAY", "abc"),
            ("FREQ=YEARLY;BYWEEKNO=0", "BYWEEKNO", "0"),
            ("FREQ=YEARLY;BYWEEKNO=54", "BYWEEKNO", "54"),
            ("FREQ=YEARLY;BYWEEKNO=-54", "BYWEEKNO", "-54"),
            ("FREQ=YEARLY;BYWEEKNO=abc", "BYWEEKNO", "abc"),
        ] {
            assert_eq!(
                Recurrence::parse_rrule(input),
                Err(RruleError::InvalidValue {
                    component: component.to_string(),
                    value: value.to_string(),
                }),
                "{input}"
            );
        }
        // The RFC range boundaries themselves parse.
        assert!(Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=366,-366").is_ok());
        assert!(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=53,-53").is_ok());
        // validate() enforces the same ranges on programmatic rules.
        for bad in [0, 367, -367] {
            let mut rec = Recurrence::new(Freq::Yearly);
            rec.byyearday = vec![bad];
            assert!(
                matches!(
                    rec.validate(),
                    Err(RruleError::InvalidValue { ref component, .. })
                        if component == "BYYEARDAY"
                ),
                "{bad}"
            );
        }
        for bad in [0, 54, -54] {
            let mut rec = Recurrence::new(Freq::Yearly);
            rec.byweekno = vec![bad];
            assert!(
                matches!(
                    rec.validate(),
                    Err(RruleError::InvalidValue { ref component, .. })
                        if component == "BYWEEKNO"
                ),
                "{bad}"
            );
        }
        let mut rec = Recurrence::new(Freq::Yearly);
        rec.byyearday = vec![366, -366];
        rec.byweekno = vec![53, -53];
        assert!(rec.validate().is_ok());
    }

    #[test]
    fn byyearday_byweekno_parse_render_round_trips_and_canonical_order() {
        // Canonical order: BYYEARDAY and BYWEEKNO slot between
        // BYMONTHDAY and BYMONTH (the RFC grammar order), values
        // signed-ascending and deduplicated regardless of input
        // order; parse(render(x)) == x.
        let rec = Recurrence::parse_rrule(
            "FREQ=YEARLY;BYMONTH=3;BYWEEKNO=20,-1;BYYEARDAY=100,-1,100;BYMONTHDAY=15;COUNT=4",
        )
        .unwrap();
        assert_eq!(rec.byyearday, vec![-1, 100]);
        assert_eq!(rec.byweekno, vec![-1, 20]);
        assert_eq!(
            rec.to_rrule_string(),
            "FREQ=YEARLY;COUNT=4;BYMONTHDAY=15;BYYEARDAY=-1,100;BYWEEKNO=-1,20;BYMONTH=3"
        );
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        let rendered = rec.to_rrule_string();
        assert_eq!(
            Recurrence::parse_rrule(&rendered).unwrap().to_rrule_string(),
            rendered
        );
        // A `+` sign is accepted and dropped in canonical form.
        let rec = Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=+100").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=YEARLY;BYYEARDAY=100");
        // A rule without the new parts renders byte-identically
        // to the pre-L-144 form.
        let rec = Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=SU,MO;COUNT=2").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=WEEKLY;COUNT=2;BYDAY=MO,SU");
    }

    #[test]
    fn byyearday_composes_with_bytime_expansion() {
        let (_s, cal) = store_with_calendar();
        // The L-143 time stage is unchanged over the new day
        // selection: YEARLY;BYYEARDAY=100;BYHOUR=9,17 yields two
        // occurrences on Apr 10 2027, at DTSTART's minute (:30
        // inherited).
        let start = uy(2027, 1, 1, 9) + 30 * 60;
        let mut ev = bare_event(&cal, "YD-times", start, start + 600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=100;BYHOUR=9,17;COUNT=2").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY)),
            vec![uy(2027, 4, 10, 9) + 30 * 60, uy(2027, 4, 10, 17) + 30 * 60]
        );
    }

    #[test]
    fn byyearday_count_pre_exdate_and_byweekno_interval_stepping() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 1200 * SECS_PER_DAY);
        // COUNT is counted over GENERATED occurrences, before
        // EXDATE removal: COUNT=3 generates Apr 10 2027,
        // Apr 9 2028 and Apr 10 2029; excluding the first leaves
        // two visible occurrences, not three.
        let mut ev = bare_event(&cal, "YD-ex", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=100;COUNT=3").unwrap());
        ev.exdates = vec![uy(2027, 4, 10, 10)];
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2028, 4, 9, 10), uy(2029, 4, 10, 10)]
        );
        // INTERVAL=2 steps years in phase (2027, 2029, …): week 1
        // of 2027 contributes seven occurrences, and the eighth
        // is the Monday of week 1 of 2029, Jan 1 2029 — 2028's
        // week 1 is never generated.
        let mut ev = bare_event(&cal, "W1-bi", uy(2027, 1, 4, 10), uy(2027, 1, 4, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;INTERVAL=2;BYWEEKNO=1;COUNT=8").unwrap(),
        );
        let got = starts(&expand(&ev, wide.0, wide.1));
        assert_eq!(got.len(), 8);
        assert_eq!(got[0], uy(2027, 1, 4, 10));
        assert_eq!(got[6], uy(2027, 1, 10, 10));
        assert_eq!(got[7], uy(2029, 1, 1, 10));
    }

    #[test]
    fn split_byweekno_series_union_equals_original() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // A BYWEEKNO series splits through the shared generator
        // like any other: COUNT stays COUNT, the BYWEEKNO list
        // carries verbatim to both halves, and the union of
        // expansions is the original's, occurrence for occurrence.
        let mut ev = bare_event(&cal, "W1-split", uy(2027, 1, 4, 10), uy(2027, 1, 4, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=1;COUNT=10").unwrap());
        let pre = starts(&expand(&ev, wide.0, wide.1));
        assert_eq!(pre.len(), 10);
        assert_eq!(pre[7], uy(2028, 1, 3, 10)); // week 1 of 2028 begins Mon Jan 3
        let split_at = uy(2027, 1, 8, 10);
        let changes = split_changes(&ev, split_at, "W1-split (tail)", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 9_999).unwrap();
        // The split point is the FIFTH generated occurrence:
        // head COUNT=4, tail COUNT=6.
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(4));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(6));
        assert_eq!(tail.recurrence.as_ref().unwrap().byweekno, vec![1]);
        let mut union = starts(&expand(&head, wide.0, wide.1));
        union.extend(starts(&expand(&tail, wide.0, wide.1)));
        assert_eq!(union, pre);
    }

    // -- L-145: BYSETPOS --------------------------------------------------
    //
    // Fixtures verified against GNU `date` (TZ=UTC): Jan 2027
    // weekdays (Mon–Fri) are 1, 4–8, 11–15, 18–22, 25–29 — the
    // first weekday is Fri Jan 1, the last Fri Jan 29; Feb 2027
    // (Feb 1 = Monday) weekdays run Feb 1 .. Fri Feb 26 (the
    // last); Mar 2027 (Mar 1 = Monday) weekdays run Mar 1 .. Wed
    // Mar 31 (the last). Jan 2027 Mondays are 4/11/18/25. Jan 6
    // 2027 is a Wednesday. Yearday 100 is Apr 10 2027 / Apr 9
    // 2028 (leap); Dec 31 is yearday 365 in 2027 and 366 in 2028.

    #[test]
    fn bysetpos_last_weekday_of_month_classic() {
        let (_s, cal) = store_with_calendar();
        // The RFC 5545 §3.3.10 example shape: MONTHLY over the
        // weekday set, BYSETPOS=-1 selects each month's LAST
        // weekday — Jan 29, Feb 26, Mar 31 2027.
        let mut ev = bare_event(&cal, "Last weekday", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 29, 10), t(2, 26, 10), t(3, 31, 10)]
        );
        // Multiple positions select multiple occurrences per
        // period, deduplicated and chronological: first AND last
        // weekday of each month.
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=1,-1;COUNT=4")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 1, 10), t(1, 29, 10), t(2, 1, 10), t(2, 26, 10)]
        );
    }

    #[test]
    fn bysetpos_out_of_range_position_skips_never_clamps() {
        let (_s, cal) = store_with_calendar();
        // Each month's set has exactly three occurrences (the
        // 1st, the 15th, the last day). BYSETPOS=5 — and -4 —
        // name positions the set does not have: every period
        // yields NOTHING (skipped, never clamped to the 3rd
        // occurrence), so the expansion is empty even though the
        // rule never terminates by COUNT.
        for rule in [
            "FREQ=MONTHLY;BYMONTHDAY=1,15,-1;BYSETPOS=5;COUNT=1",
            "FREQ=MONTHLY;BYMONTHDAY=1,15,-1;BYSETPOS=-4;COUNT=1",
        ] {
            let mut ev = bare_event(&cal, "Five?", t(1, 1, 10), t(1, 1, 10) + 3600);
            ev.recurrence = Some(Recurrence::parse_rrule(rule).unwrap());
            assert!(expand(&ev, t(1, 1, 0), t(7, 1, 0)).is_empty(), "{rule}");
        }
        // Positive control over the same 3-occurrence months:
        // position 2 is the 15th of each month.
        let mut ev = bare_event(&cal, "Second", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=1,15,-1;BYSETPOS=2;COUNT=3")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 15, 10), t(2, 15, 10), t(3, 15, 10)]
        );
    }

    #[test]
    fn bysetpos_count_is_post_selection_and_exdate_removes_selected_without_replacement() {
        let (_s, cal) = store_with_calendar();
        // COUNT counts the POST-BYSETPOS occurrences: COUNT=2
        // over the last-weekday rule lands Jan 29 and Feb 26. (If
        // COUNT counted the pre-selection weekday expansion, it
        // would be exhausted inside January's 21-weekday set and
        // produce at most January's selected day.)
        let mut ev = bare_event(&cal, "LW-count", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=2")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 29, 10), t(2, 26, 10)]
        );
        // EXDATE still removes by timestamp AFTER counting, over
        // the selected set: COUNT=3 generates Jan 29, Feb 26 and
        // Mar 31; excluding Jan 29 leaves exactly two visible
        // occurrences — no replacement is selected for the
        // excluded one (February does not gain a second pick).
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3")
                .unwrap(),
        );
        ev.exdates = vec![t(1, 29, 10)];
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(2, 26, 10), t(3, 31, 10)]
        );
    }

    #[test]
    fn bysetpos_until_bounds_selected_occurrences() {
        let (_s, cal) = store_with_calendar();
        // UNTIL (inclusive) bounds the SELECTED occurrences: at
        // exactly Feb 26 10:00 both selected days stand; one
        // second earlier, February's selection is past the bound
        // and generation ends with January's alone.
        let mut ev = bare_event(&cal, "LW-until", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule(
                "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;UNTIL=20270226T100000Z",
            )
            .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 29, 10), t(2, 26, 10)]
        );
        ev.recurrence = Some(
            Recurrence::parse_rrule(
                "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;UNTIL=20270226T095959Z",
            )
            .unwrap(),
        );
        assert_eq!(starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))), vec![t(1, 29, 10)]);
    }

    #[test]
    fn bysetpos_dtstart_mid_period_counts_full_period_set() {
        let (_s, cal) = store_with_calendar();
        // The stated DTSTART reading (see the Recurrence docs):
        // positions count over the period's FULL expanded set,
        // including candidates before DTSTART in the first
        // period. DTSTART is Fri Jan 15 2027; January's first
        // weekday is Jan 1 — BYSETPOS=1 selects Jan 1, which the
        // pre-DTSTART skip then drops without consuming COUNT,
        // so January yields NOTHING and the first occurrences
        // are the first weekdays of February and March. (Under
        // the alternative on/after-DTSTART reading the first
        // occurrence would be Jan 15 itself.)
        let mut ev = bare_event(&cal, "First weekday", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=1;COUNT=2")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(2, 1, 10), t(3, 1, 10)]
        );
        // The same DTSTART with BYSETPOS=-1 is unaffected: the
        // last weekday of January is after DTSTART and stands.
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=2")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 29, 10), t(2, 26, 10)]
        );
        // WEEKLY mid-period, same reading: DTSTART is Wed Jan 6
        // 2027; the week's full set is {Mon Jan 4, Wed Jan 6,
        // Fri Jan 8}, BYSETPOS=1 selects Mon Jan 4 — before
        // DTSTART, dropped — so the first period yields nothing
        // and COUNT lands the Mondays of the following weeks.
        let mut ev = bare_event(&cal, "First of week", t(1, 6, 10), t(1, 6, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO,WE,FR;BYSETPOS=1;COUNT=2").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 11, 10), t(1, 18, 10)]
        );
    }

    #[test]
    fn bysetpos_applies_at_weekly_yearly_daily_and_subdaily_periods() {
        let (_s, cal) = store_with_calendar();
        // WEEKLY: the period is the stepped week — BYSETPOS=-1
        // over {Mon, Wed, Fri} is the week's Friday.
        let mut ev = bare_event(&cal, "Last of week", t(1, 4, 10), t(1, 4, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO,WE,FR;BYSETPOS=-1;COUNT=3").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 8, 10), t(1, 15, 10), t(1, 22, 10)]
        );
        // YEARLY: the period is the whole year — over the
        // BYYEARDAY set {1, 100, -1}, position 2 is yearday 100
        // and -1 is Dec 31, in leap and non-leap years alike.
        let mut ev = bare_event(&cal, "YD-pos", uy(2027, 1, 1, 10), uy(2027, 1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=1,100,-1;BYSETPOS=2;COUNT=2").unwrap(),
        );
        let wide = (JAN1_2027, JAN1_2027 + 1100 * SECS_PER_DAY);
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 4, 10, 10), uy(2028, 4, 9, 10)]
        );
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=1,100,-1;BYSETPOS=-1;COUNT=2")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 12, 31, 10), uy(2028, 12, 31, 10)]
        );
        // DAILY: the period is the day, whose set is the L-143
        // time expansion {09:00, 17:00} — BYSETPOS=-1 selects
        // the day's second time, every day.
        let mut ev = bare_event(&cal, "Day-pos", t(1, 1, 9), t(1, 1, 9) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=DAILY;BYHOUR=9,17;BYSETPOS=-1;COUNT=3").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 10, 0))),
            vec![t(1, 1, 17), t(1, 2, 17), t(1, 3, 17)]
        );
        // HOURLY: the period is the stepped hour, whose set is
        // the BYMINUTE expansion {:00, :30} — BYSETPOS=-1 is
        // each hour's :30.
        let start = tms(1, 1, 10, 0, 0);
        let mut ev = bare_event(&cal, "Hour-pos", start, start + 900);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=HOURLY;BYMINUTE=0,30;BYSETPOS=-1;COUNT=3").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 2, 0))),
            vec![tms(1, 1, 10, 30, 0), tms(1, 1, 11, 30, 0), tms(1, 1, 12, 30, 0)]
        );
        // SECONDLY: each period's set is the single stepped
        // second — position 1 selects it; position 2 names
        // nothing in any period, so the rule yields nothing and
        // still terminates (at the step cap).
        let start = tms(1, 1, 0, 0, 0);
        let mut ev = bare_event(&cal, "Sec-pos", start, start + 1);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=SECONDLY;BYSETPOS=1;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, start, start + 3600)),
            vec![start, start + 1, start + 2]
        );
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=SECONDLY;BYSETPOS=2").unwrap());
        assert!(expand(&ev, start, start + 3600).is_empty());
    }

    #[test]
    fn bysetpos_without_other_by_parts_applies_to_stepped_period_set() {
        let (_s, cal) = store_with_calendar();
        // The stated no-other-BYxxx rule (see the Recurrence
        // docs): BYSETPOS alone is ACCEPTED, applying to the
        // period set DTSTART-stepping produces. A bare MONTHLY
        // rule's per-month set is the singleton {DTSTART's
        // day-of-month} — both 1 and -1 select it.
        for rule in [
            "FREQ=MONTHLY;BYSETPOS=-1;COUNT=3",
            "FREQ=MONTHLY;BYSETPOS=1;COUNT=3",
        ] {
            let mut ev = bare_event(&cal, "Bare-pos", t(1, 15, 10), t(1, 15, 10) + 3600);
            ev.recurrence = Some(Recurrence::parse_rrule(rule).unwrap());
            assert_eq!(
                starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
                vec![t(1, 15, 10), t(2, 15, 10), t(3, 15, 10)],
                "{rule}"
            );
        }
        // Position 2 over the same singleton sets yields nothing.
        let mut ev = bare_event(&cal, "Bare-pos-2", t(1, 15, 10), t(1, 15, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYSETPOS=2;COUNT=1").unwrap());
        assert!(expand(&ev, t(1, 1, 0), t(7, 1, 0)).is_empty());
        // Coincident positions deduplicate: over a DAILY
        // singleton set, BYSETPOS=1,-1 selects the day's one
        // occurrence ONCE — COUNT=2 lands two days, not the same
        // day twice.
        let mut ev = bare_event(&cal, "Bare-pos-dedup", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;BYSETPOS=1,-1;COUNT=2").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(1, 10, 0))),
            vec![t(1, 1, 10), t(1, 2, 10)]
        );
    }

    #[test]
    fn bysetpos_composes_with_time_expansion_within_period() {
        let (_s, cal) = store_with_calendar();
        // The period set includes the L-143 time-of-day
        // expansion: January 2027's Mondays (4/11/18/25) at
        // BYHOUR=9,17 (minute :30 inherited from DTSTART) form
        // an 8-occurrence chronological set; BYSETPOS=-1 is its
        // last entry — Mon Jan 25 at 17:30 — and BYSETPOS=1 its
        // first, DTSTART itself.
        let start = t(1, 4, 9) + 30 * 60;
        let mut ev = bare_event(&cal, "Mon-times-last", start, start + 600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;BYHOUR=9,17;BYSETPOS=-1;COUNT=1")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(3, 1, 0))),
            vec![t(1, 25, 17) + 30 * 60]
        );
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;BYHOUR=9,17;BYSETPOS=1;COUNT=1")
                .unwrap(),
        );
        assert_eq!(starts(&expand(&ev, t(1, 1, 0), t(3, 1, 0))), vec![start]);
    }

    #[test]
    fn bysetpos_interval_steps_periods_in_phase() {
        let (_s, cal) = store_with_calendar();
        // INTERVAL steps the periods themselves: with
        // INTERVAL=2 the selected months are Jan, Mar, May, … —
        // BYSETPOS picks the last weekday of each STEPPED month
        // (Jan 29, then Mar 31; February is never a period).
        let mut ev = bare_event(&cal, "LW-bi", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule(
                "FREQ=MONTHLY;INTERVAL=2;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=2",
            )
            .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 29, 10), t(3, 31, 10)]
        );
    }

    #[test]
    fn bysetpos_parse_render_round_trips_and_canonical_order() {
        // Canonical order: BYSETPOS renders AFTER BYMONTH — last
        // of the BY parts (its RFC grammar position) — values
        // signed-ascending and deduplicated regardless of input
        // order; parse(render(x)) == x.
        let rec = Recurrence::parse_rrule(
            "FREQ=MONTHLY;BYSETPOS=1,-1,1;BYMONTH=3;BYDAY=MO;COUNT=4",
        )
        .unwrap();
        assert_eq!(rec.bysetpos, vec![-1, 1]);
        assert_eq!(
            rec.to_rrule_string(),
            "FREQ=MONTHLY;COUNT=4;BYDAY=MO;BYMONTH=3;BYSETPOS=-1,1"
        );
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        let rendered = rec.to_rrule_string();
        assert_eq!(
            Recurrence::parse_rrule(&rendered).unwrap().to_rrule_string(),
            rendered
        );
        // A `+` sign is accepted and dropped in canonical form.
        let rec = Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;BYSETPOS=+2").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=2");
        // A rule without BYSETPOS renders byte-identically to
        // the pre-L-145 form.
        let rec = Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=SU,MO;COUNT=2").unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=WEEKLY;COUNT=2;BYDAY=MO,SU");
    }

    #[test]
    fn bysetpos_invalid_values_are_typed_in_parser_and_validate() {
        // 0, |n| beyond the RFC range, and non-numeric tokens
        // are the InvalidValue family for BYSETPOS in the
        // parser.
        for (input, value) in [
            ("FREQ=MONTHLY;BYDAY=MO;BYSETPOS=0", "0"),
            ("FREQ=MONTHLY;BYDAY=MO;BYSETPOS=367", "367"),
            ("FREQ=MONTHLY;BYDAY=MO;BYSETPOS=-367", "-367"),
            ("FREQ=MONTHLY;BYDAY=MO;BYSETPOS=abc", "abc"),
        ] {
            assert_eq!(
                Recurrence::parse_rrule(input),
                Err(RruleError::InvalidValue {
                    component: "BYSETPOS".to_string(),
                    value: value.to_string(),
                }),
                "{input}"
            );
        }
        // The RFC range boundaries themselves parse.
        assert!(Recurrence::parse_rrule("FREQ=YEARLY;BYSETPOS=366,-366").is_ok());
        // validate() enforces the same range on programmatic
        // rules.
        for bad in [0, 367, -367] {
            let mut rec = Recurrence::new(Freq::Monthly);
            rec.bysetpos = vec![bad];
            assert!(
                matches!(
                    rec.validate(),
                    Err(RruleError::InvalidValue { ref component, .. })
                        if component == "BYSETPOS"
                ),
                "{bad}"
            );
        }
        let mut rec = Recurrence::new(Freq::Monthly);
        rec.bysetpos = vec![366, -366];
        assert!(rec.validate().is_ok());
        // L-146 conversion: FREQ=MONTHLY;BYDAY=MO;BYSETPOS=-1;
        // WKST=SU was refused here as an unsupported component
        // (BYSETPOS support did not imply WKST support); WKST is
        // inside the subset since L-146 — positive coverage
        // lives in the L-146 tests below — so the same string
        // now parses, while an invalid WKST token alongside a
        // valid BYSETPOS still refuses typed.
        assert!(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;BYSETPOS=-1;WKST=SU").is_ok()
        );
        assert_eq!(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;BYSETPOS=-1;WKST=XX"),
            Err(RruleError::InvalidValue {
                component: "WKST".to_string(),
                value: "XX".to_string()
            })
        );
    }

    #[test]
    fn bysetpos_step_cap_terminates_like_the_unselected_rule() {
        let (_s, cal) = store_with_calendar();
        // The step-cap joint (see the Recurrence docs): the
        // buffering stage consumes the same stepped periods
        // under the same 100,000-step cap, so a runaway
        // BYSETPOS rule ends generation with exactly the
        // unselected rule's outcome — the L-143 firehose with
        // BYSETPOS=1 (each SECONDLY period's singleton set,
        // position 1 selects it) yields exactly 100,000
        // occurrences and terminates.
        let start = tms(1, 1, 0, 0, 0);
        let mut ev = bare_event(&cal, "Firehose-pos", start, start + 1);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=SECONDLY;COUNT=200000;BYSETPOS=1").unwrap());
        let occs = expand(&ev, t(1, 1, 0), t(1, 4, 0));
        assert_eq!(occs.len(), 100_000);
        assert_eq!(occs.first().unwrap().start, start);
        assert_eq!(occs.last().unwrap().start, start + 99_999);
    }

    #[test]
    fn split_bysetpos_series_union_equals_original() {
        let (_s, cal) = store_with_calendar();
        let wide = (t(1, 1, 0), t(12, 31, 0));
        // A BYSETPOS series splits through the shared generator
        // like any other: COUNT stays COUNT (counting the
        // post-selection occurrences on both sides), the
        // BYSETPOS list carries verbatim to both halves, and the
        // union of expansions is the original's, occurrence for
        // occurrence. The split point is mid-period — February's
        // SECOND selected occurrence: the tail recomputes
        // February's full period set {Feb 1, Feb 26}, selects
        // both positions again, and its pre-DTSTART skip drops
        // Feb 1 (the full-set DTSTART reading is what makes this
        // union exact; see the Recurrence docs).
        let mut ev = bare_event(&cal, "First+last", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=1,-1;COUNT=6")
                .unwrap(),
        );
        let pre = starts(&expand(&ev, wide.0, wide.1));
        assert_eq!(
            pre,
            vec![t(1, 1, 10), t(1, 29, 10), t(2, 1, 10), t(2, 26, 10), t(3, 1, 10), t(3, 31, 10)]
        );
        let split_at = t(2, 26, 10);
        let changes = split_changes(&ev, split_at, "First+last (tail)", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 9_999).unwrap();
        // The split point is the FOURTH generated occurrence:
        // head COUNT=3, tail COUNT=3.
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(3));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(3));
        assert_eq!(tail.recurrence.as_ref().unwrap().bysetpos, vec![-1, 1]);
        // The tail alone yields exactly the split point onward.
        assert_eq!(
            starts(&expand(&tail, wide.0, wide.1)),
            vec![t(2, 26, 10), t(3, 1, 10), t(3, 31, 10)]
        );
        let mut union = starts(&expand(&head, wide.0, wide.1));
        union.extend(starts(&expand(&tail, wide.0, wide.1)));
        assert_eq!(union, pre);
    }

    // -- L-146: WKST -------------------------------------------------------
    //
    // Fixtures: weekday facts verified against GNU `date`
    // (TZ=UTC): 2027-01-01 is a Friday, 2027-01-03 is a Sunday,
    // 2027-01-04 is a Monday; Jan 2027 Mondays are 4/11/18/25,
    // Sundays 3/10/17/24/31; Feb 1/8/15 2027 are Mondays, as are
    // Mar 1/15; May 16 2027 is a Sunday, May 17 a Monday, May 23
    // a Sunday; Dec 26 2027 is a Sunday, Dec 27/28 Mon/Tue;
    // 2028-01-01 is a Saturday, 2028-01-02 a Sunday. GNU `date`
    // cannot oracle non-Monday week numbering (its %V/%G are
    // ISO/Monday only), so every WKST=SU week-numbering fixture
    // below is derived by hand from the RFC 5545 ≥4-days rule,
    // with the derivation in the test comment — the RFC
    // definition is the authority for those cases.

    #[test]
    fn wkst_parse_render_and_canonicalization() {
        // WKST=MO is the default: it parses, and renders back
        // WITHOUT the WKST part (canonicalization — the
        // canonical form omits defaults), byte-identical to the
        // rule with WKST absent, and the two rules are EQUAL.
        let mo = Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO;WKST=MO").unwrap();
        let absent = Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO").unwrap();
        assert_eq!(mo, absent);
        assert_eq!(mo.wkst, Weekday::Mon);
        assert_eq!(mo.to_rrule_string(), "FREQ=WEEKLY;BYDAY=MO");
        // A non-default WKST renders LAST — after BYSETPOS, its
        // RFC grammar position — regardless of input order, and
        // parse(render(x)) == x.
        let rec =
            Recurrence::parse_rrule("WKST=SU;FREQ=WEEKLY;BYSETPOS=-1;BYDAY=SU,MO").unwrap();
        assert_eq!(rec.wkst, Weekday::Sun);
        assert_eq!(
            rec.to_rrule_string(),
            "FREQ=WEEKLY;BYDAY=MO,SU;BYSETPOS=-1;WKST=SU"
        );
        assert_eq!(Recurrence::parse_rrule(&rec.to_rrule_string()).unwrap(), rec);
        // The token is case-insensitive, like the other codes.
        assert_eq!(
            Recurrence::parse_rrule("FREQ=WEEKLY;WKST=su").unwrap().wkst,
            Weekday::Sun
        );
        // Every weekday token parses to its weekday.
        for (code, day) in [
            ("MO", Weekday::Mon),
            ("TU", Weekday::Tue),
            ("WE", Weekday::Wed),
            ("TH", Weekday::Thu),
            ("FR", Weekday::Fri),
            ("SA", Weekday::Sat),
            ("SU", Weekday::Sun),
        ] {
            let rec = Recurrence::parse_rrule(&format!("FREQ=DAILY;WKST={code}")).unwrap();
            assert_eq!(rec.wkst, day, "{code}");
            assert!(rec.validate().is_ok());
        }
    }

    #[test]
    fn wkst_invalid_tokens_are_typed_in_parser() {
        // A bad code, a list, a number and an empty value are
        // all the InvalidValue family for the WKST component.
        for (input, value) in [
            ("FREQ=DAILY;WKST=XX", "XX"),
            ("FREQ=DAILY;WKST=SU,MO", "SU,MO"),
            ("FREQ=DAILY;WKST=1", "1"),
            ("FREQ=DAILY;WKST=", ""),
        ] {
            assert_eq!(
                Recurrence::parse_rrule(input),
                Err(RruleError::InvalidValue {
                    component: "WKST".to_string(),
                    value: value.to_string()
                }),
                "{input}"
            );
        }
        // validate() has no WKST refusal to enforce: the field
        // is a Weekday, so every programmatic value is a legal
        // week start by construction — each one validates.
        for day in [
            Weekday::Mon,
            Weekday::Tue,
            Weekday::Wed,
            Weekday::Thu,
            Weekday::Fri,
            Weekday::Sat,
            Weekday::Sun,
        ] {
            let mut rec = Recurrence::new(Freq::Weekly);
            rec.wkst = day;
            assert!(rec.validate().is_ok(), "{day:?}");
        }
    }

    #[test]
    fn wkst_weekly_interval_two_phase_differs_mo_vs_su() {
        let (_s, cal) = store_with_calendar();
        // DTSTART is Sunday Jan 3 2027, 10:00 UTC. The RFC 5545
        // §3.8.5.3 example family (INTERVAL=2 WEEKLY rules whose
        // stepped weeks are phased by WKST — the RFC's own
        // printed examples carry WKST=SU on exactly such a
        // rule), worked by hand for BYDAY=MO:
        // - WKST=SU: DTSTART's week is Sun Jan 3 – Sat Jan 9;
        //   stepped weeks start Jan 3, Jan 17, Jan 31, … and
        //   their Mondays are Jan 4, Jan 18, Feb 1.
        // - WKST=MO (and absent): DTSTART's week is Mon Dec 28
        //   – Sun Jan 3; stepped weeks start Dec 28, Jan 11,
        //   Jan 25, … and their Mondays are Dec 28 (before
        //   DTSTART — skipped, no COUNT), Jan 11, Jan 25, Feb 8.
        // The two occurrence sets are disjoint in phase: the
        // observable WKST effect on WEEKLY.
        let mut ev = bare_event(&cal, "Phase-SU", t(1, 3, 10), t(1, 3, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO;WKST=SU;COUNT=3").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 18, 10), t(2, 1, 10)]
        );
        let mut ev = bare_event(&cal, "Phase-MO", t(1, 3, 10), t(1, 3, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO;WKST=MO;COUNT=3").unwrap(),
        );
        let mo_starts = starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0)));
        assert_eq!(mo_starts, vec![t(1, 11, 10), t(1, 25, 10), t(2, 8, 10)]);
        // Absent WKST produces the WKST=MO set, occurrence for
        // occurrence (the default is a true no-op).
        let mut ev = bare_event(&cal, "Phase-absent", t(1, 3, 10), t(1, 3, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO;COUNT=3").unwrap());
        assert_eq!(starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))), mo_starts);
    }

    #[test]
    fn wkst_week_helpers_mo_matches_iso_and_su_derived_by_hand() {
        // For WKST=MO the generalized helpers are the L-144 ISO
        // helpers, day for day over three years (the L-144 GNU
        // `date` fixtures pin the ISO side; this pins the
        // generalization against it).
        let first = days_from_civil(2026, 1, 1);
        let last = days_from_civil(2028, 12, 31);
        for day in first..=last {
            assert_eq!(wkst_week_of(day, Weekday::Mon), iso_week_of(day), "{day}");
        }
        for y in 2020..=2030 {
            assert_eq!(wkst_weeks_in_year(y, Weekday::Mon), iso_weeks_in_year(y), "{y}");
            assert_eq!(wkst_week_days(y, 1, Weekday::Mon), iso_week_days(y, 1), "{y}");
            assert_eq!(wkst_week_days(y, -1, Weekday::Mon), iso_week_days(y, -1), "{y}");
        }
        // WKST=SU, derived by hand from the ≥4-days rule (the
        // RFC definition is the authority; GNU `date` has no
        // Sunday-first week numbering to oracle against):
        // the Sunday week Dec 27 2026 – Jan 2 2027 has only TWO
        // days (Jan 1–2) in 2027, fewer than four, so it is NOT
        // week 1 of 2027 — it is week 52 of 2026 (2026 has 52
        // Sunday-first weeks: week 1 starts Sun Jan 4 2026).
        // Week 1 of 2027 is the next week, Jan 3–9. The last
        // Sunday-first week of 2027 is Dec 26 2027 – Jan 1 2028
        // (week 1 of 2028 starts Sun Jan 2 2028, the week
        // Dec 26 – Jan 1 having five days in 2027).
        assert_eq!(wkst_week_of(days_from_civil(2027, 1, 1), Weekday::Sun), (2026, 52));
        assert_eq!(wkst_week_of(days_from_civil(2027, 1, 3), Weekday::Sun), (2027, 1));
        assert_eq!(wkst_week_of(days_from_civil(2027, 12, 26), Weekday::Sun), (2027, 52));
        assert_eq!(wkst_week_of(days_from_civil(2028, 1, 1), Weekday::Sun), (2027, 52));
        assert_eq!(wkst_week_of(days_from_civil(2027, 5, 16), Weekday::Sun), (2027, 20));
        assert_eq!(wkst_weeks_in_year(2027, Weekday::Sun), 52);
        assert_eq!(wkst_weeks_in_year(2026, Weekday::Sun), 52);
        assert_eq!(
            wkst_week_days(2027, 1, Weekday::Sun),
            (0..7).map(|off| days_from_civil(2027, 1, 3) + off).collect::<Vec<i64>>()
        );
        assert_eq!(
            wkst_week_days(2027, -1, Weekday::Sun),
            (0..7).map(|off| days_from_civil(2027, 12, 26) + off).collect::<Vec<i64>>()
        );
        // A week the year does not have yields nothing.
        assert!(wkst_week_days(2027, 53, Weekday::Sun).is_empty());
    }

    #[test]
    fn wkst_byweekno_year_boundary_and_selection_follow_su_weeks() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // YEARLY BYWEEKNO=1 under WKST=SU, from the hand
        // derivation above: week 1 of 2027 is Jan 3–9 (NOT the
        // Dec 27 – Jan 2 week, which belongs to 2026), and
        // week 1 of 2028 is Jan 2–8 (the Dec 26 2027 – Jan 1
        // 2028 week belongs to 2027). COUNT=9 takes all seven
        // days of 2027's week 1, then the first two of 2028's.
        let mut ev = bare_event(&cal, "W1-SU", uy(2027, 1, 3, 10), uy(2027, 1, 3, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=1;WKST=SU;COUNT=9").unwrap());
        let mut expected: Vec<i64> = (0..7).map(|off| uy(2027, 1, 3, 10) + off * SECS_PER_DAY).collect();
        expected.push(uy(2028, 1, 2, 10));
        expected.push(uy(2028, 1, 3, 10));
        assert_eq!(starts(&expand(&ev, wide.0, wide.1)), expected);
        // The same rule at the default WKST keeps the L-144 ISO
        // numbering: week 1 of 2027 is Jan 4–10.
        let mut ev = bare_event(&cal, "W1-MO", uy(2027, 1, 4, 10), uy(2027, 1, 4, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=1;COUNT=7").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            (0..7).map(|off| uy(2027, 1, 4, 10) + off * SECS_PER_DAY).collect::<Vec<i64>>()
        );
        // BYDAY selects within the WKST week: the Sunday of
        // Sunday-first week 20 of 2027 is the week's FIRST day,
        // May 16; the Sunday of ISO week 20 is its LAST day,
        // May 23 (week 20 = May 17–23). Same rule text apart
        // from WKST, different occurrence.
        let mut ev = bare_event(&cal, "W20-SU", uy(2027, 1, 3, 10), uy(2027, 1, 3, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=20;BYDAY=SU;WKST=SU;COUNT=1").unwrap(),
        );
        assert_eq!(starts(&expand(&ev, wide.0, wide.1)), vec![uy(2027, 5, 16, 10)]);
        let mut ev = bare_event(&cal, "W20-MO", uy(2027, 1, 3, 10), uy(2027, 1, 3, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=20;BYDAY=SU;COUNT=1").unwrap(),
        );
        assert_eq!(starts(&expand(&ev, wide.0, wide.1)), vec![uy(2027, 5, 23, 10)]);
    }

    #[test]
    fn wkst_byweekno_negative_counts_from_last_su_week() {
        let (_s, cal) = store_with_calendar();
        let wide = (JAN1_2027, JAN1_2027 + 800 * SECS_PER_DAY);
        // BYWEEKNO=-1 under WKST=SU counts from 2027's last
        // Sunday-first week (hand derivation above): Dec 26
        // 2027 – Jan 1 2028. COUNT=3 takes its first three
        // days. (At the default WKST the last ISO week of 2027
        // starts a day later, Mon Dec 27 — the L-144 pin.)
        let mut ev = bare_event(&cal, "W-1-SU", uy(2027, 1, 3, 10), uy(2027, 1, 3, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=-1;WKST=SU;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, wide.0, wide.1)),
            vec![uy(2027, 12, 26, 10), uy(2027, 12, 27, 10), uy(2027, 12, 28, 10)]
        );
    }

    #[test]
    fn wkst_bysetpos_weekly_grouping_follows_the_wkst_week() {
        let (_s, cal) = store_with_calendar();
        // The BYSETPOS period for WEEKLY is the generator's
        // step, and after L-146 a step IS one WKST-anchored
        // week — so the grouping follows WKST by construction.
        // Pinned observably: BYDAY=SU,MO with BYSETPOS=-1 (the
        // LAST of the week's {Sunday, Monday} pair):
        // - WKST=SU: each week's set is {Sun, Mon} in that
        //   order, so -1 selects the MONDAYS Jan 4, 11, 18.
        // - WKST=MO: each week's set is {Mon, Sun}, so -1
        //   selects the SUNDAYS Jan 3, 10, 17 (the first week's
        //   set is {Mon Dec 28, Sun Jan 3} — positions count
        //   over the full set incl. the pre-DTSTART Monday, and
        //   the selected Sunday is DTSTART itself).
        // DTSTART is Sunday Jan 3 2027 for both rules.
        let mut ev = bare_event(&cal, "SP-SU", t(1, 3, 10), t(1, 3, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=SU,MO;BYSETPOS=-1;WKST=SU;COUNT=3")
                .unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 11, 10), t(1, 18, 10)]
        );
        let mut ev = bare_event(&cal, "SP-MO", t(1, 3, 10), t(1, 3, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=SU,MO;BYSETPOS=-1;COUNT=3").unwrap(),
        );
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 3, 10), t(1, 10, 10), t(1, 17, 10)]
        );
    }

    #[test]
    fn wkst_does_not_shift_monthly_periods() {
        let (_s, cal) = store_with_calendar();
        // WKST's only effects are the WEEKLY anchor and the
        // BYWEEKNO numbering: a MONTHLY BYDAY rule under
        // WKST=SU expands exactly as at the default.
        let mut ev = bare_event(&cal, "M-SU", t(1, 1, 10), t(1, 1, 10) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;WKST=SU;COUNT=3").unwrap());
        assert_eq!(
            starts(&expand(&ev, t(1, 1, 0), t(12, 31, 0))),
            vec![t(1, 4, 10), t(1, 11, 10), t(1, 18, 10)]
        );
    }

    #[test]
    fn split_wkst_weekly_series_union_equals_original() {
        let (_s, cal) = store_with_calendar();
        let wide = (t(1, 1, 0), t(12, 31, 0));
        // A WKST=SU WEEKLY series splits through the shared
        // generator like any other: COUNT stays COUNT, WKST
        // carries verbatim to both halves (the tail's DTSTART
        // is itself a generated occurrence of the SU-phased
        // rule, so the tail keeps the phase), and the union of
        // expansions is the original's, occurrence for
        // occurrence. The original is the phase test's rule
        // with COUNT=6: Jan 4, Jan 18, Feb 1, Feb 15, Mar 1,
        // Mar 15.
        let mut ev = bare_event(&cal, "Phase-split", t(1, 3, 10), t(1, 3, 10) + 3600);
        ev.recurrence = Some(
            Recurrence::parse_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO;WKST=SU;COUNT=6").unwrap(),
        );
        let pre = starts(&expand(&ev, wide.0, wide.1));
        assert_eq!(
            pre,
            vec![t(1, 4, 10), t(1, 18, 10), t(2, 1, 10), t(2, 15, 10), t(3, 1, 10), t(3, 15, 10)]
        );
        let split_at = t(2, 1, 10);
        let changes = split_changes(&ev, split_at, "Phase-split (tail)", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 9_999).unwrap();
        // The split point is the THIRD generated occurrence:
        // head COUNT=2, tail COUNT=4.
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(2));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(4));
        assert_eq!(head.recurrence.as_ref().unwrap().wkst, Weekday::Sun);
        assert_eq!(tail.recurrence.as_ref().unwrap().wkst, Weekday::Sun);
        assert_eq!(
            tail.recurrence.as_ref().unwrap().to_rrule_string(),
            "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=MO;WKST=SU"
        );
        let mut union = starts(&expand(&head, wide.0, wide.1));
        union.extend(starts(&expand(&tail, wide.0, wide.1)));
        assert_eq!(union, pre);
    }

    // -- C-4 this-and-following split -------------------------------------

    /// A changes draft for a split at `split_at`, based on `ev`'s own
    /// fields with a new title and duration — the common edit shape.
    fn split_changes(ev: &Event, split_at: i64, title: &str, duration: i64) -> EventDraft {
        EventDraft {
            calendar_id: ev.calendar_id.clone(),
            title: title.to_string(),
            start: split_at,
            end: split_at + duration,
            all_day: ev.all_day,
            timezone: ev.timezone.clone(),
            location: ev.location.clone(),
            description: ev.description.clone(),
            recurrence: None,
            exdates: Vec::new(),
            reminders: ev.reminders.clone(),
            attendees: ev.attendees.clone(),
            attachments: ev.attachments.clone(),
            status: ev.status,
            overrides: Vec::new(),
        }
    }

    /// The expansion-proof helper: the starts of `expand` over a wide
    /// window, sorted (expansion is already chronological).
    fn wide_starts(ev: &Event) -> Vec<i64> {
        starts(&expand(ev, t(1, 1, 0), t(12, 31, 0)))
    }

    #[test]
    fn split_count_series_union_equals_original() {
        let (_s, cal) = store_with_calendar();
        // Daily x5 from Jan 1 12:00, one hour each.
        let mut ev = bare_event(&cal, "Standup", t(1, 1, 12), t(1, 1, 12) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=5").unwrap());
        let pre = wide_starts(&ev);
        assert_eq!(pre.len(), 5);

        // Split at the third occurrence (Jan 3), retitle + lengthen.
        let split_at = t(1, 3, 12);
        let changes = split_changes(&ev, split_at, "Standup (long)", 5400);
        let (head, tail) = split_series(&ev, split_at, &changes, 9_999).unwrap();

        // COUNT stays COUNT on both halves: 2 before, 3 remaining.
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(2));
        assert_eq!(head.recurrence.as_ref().unwrap().until, None);
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(3));
        // The head is the same event, truncated; the tail is a new
        // event starting at the split with the caller's changes.
        assert_eq!(head.id, ev.id);
        assert_eq!(head.title, "Standup");
        assert_ne!(tail.id, ev.id);
        assert_eq!(tail.start, split_at);
        assert_eq!(tail.end, split_at + 5400);
        assert_eq!(tail.title, "Standup (long)");
        assert_eq!(tail.created_at, 9_999);
        assert_eq!(head.updated_at, 9_999);
        assert_eq!(head.created_at, ev.created_at);

        // Union of expansions == pre-split expansion, occurrence for
        // occurrence; the tail's occurrences carry the new duration.
        let mut union = wide_starts(&head);
        assert!(expand(&tail, t(1, 1, 0), t(12, 31, 0)).iter().all(|o| o.end - o.start == 5400));
        union.extend(wide_starts(&tail));
        assert_eq!(union, pre);
    }

    #[test]
    fn split_until_series_keeps_until_on_tail() {
        let (_s, cal) = store_with_calendar();
        let mut ev = bare_event(&cal, "Focus", t(3, 1, 8), t(3, 1, 8) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=DAILY;UNTIL=20270305T080000Z").unwrap());
        let pre = wide_starts(&ev);
        assert_eq!(pre.len(), 5);

        let split_at = t(3, 3, 8);
        let changes = split_changes(&ev, split_at, "Focus", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 100).unwrap();

        // UNTIL stays UNTIL: the head's is one second before the
        // split instant; the tail keeps the original UNTIL verbatim.
        assert_eq!(head.recurrence.as_ref().unwrap().until, Some(split_at - 1));
        assert_eq!(head.recurrence.as_ref().unwrap().count, None);
        assert_eq!(
            tail.recurrence.as_ref().unwrap().until,
            ev.recurrence.as_ref().unwrap().until
        );
        assert_eq!(wide_starts(&head), vec![t(3, 1, 8), t(3, 2, 8)]);
        let mut union = wide_starts(&head);
        union.extend(wide_starts(&tail));
        assert_eq!(union, pre);
    }

    #[test]
    fn split_open_ended_series_stays_open_on_tail() {
        let (_s, cal) = store_with_calendar();
        // Weekly on Thursdays, no COUNT/UNTIL.
        let mut ev = bare_event(&cal, "Weekly", t(1, 7, 9), t(1, 7, 9) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=WEEKLY").unwrap());

        let split_at = t(1, 21, 9); // the third Thursday
        let changes = split_changes(&ev, split_at, "Weekly", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 100).unwrap();

        // The head gains UNTIL = split - 1s; the tail stays open.
        assert_eq!(head.recurrence.as_ref().unwrap().until, Some(split_at - 1));
        assert_eq!(tail.recurrence.as_ref().unwrap().until, None);
        assert_eq!(tail.recurrence.as_ref().unwrap().count, None);
        // In any bounded window the union equals the pre-split
        // expansion (window Mar 31 cuts both views identically).
        let window = |e: &Event| starts(&expand(e, t(1, 1, 0), t(3, 31, 0)));
        let mut union = window(&head);
        union.extend(window(&tail));
        assert_eq!(union, window(&ev));
        assert_eq!(window(&head), vec![t(1, 7, 9), t(1, 14, 9)]);
    }

    #[test]
    fn split_weekly_byday_midweek_keeps_phase_and_count() {
        let (_s, cal) = store_with_calendar();
        // Mon/Wed x6 from Monday Jan 4; split at the Wednesday of the
        // second week — mid-week, so the tail's week phase and its
        // remaining COUNT must both line up with the original's.
        let mut ev = bare_event(&cal, "Gym", t(1, 4, 9), t(1, 4, 9) + 3600);
        ev.recurrence =
            Some(Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6").unwrap());
        let pre = wide_starts(&ev);
        let split_at = t(1, 13, 9);
        let changes = split_changes(&ev, split_at, "Gym", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 100).unwrap();
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(3));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(3));
        assert_eq!(tail.recurrence.as_ref().unwrap().byday, ev.recurrence.as_ref().unwrap().byday);
        let mut union = wide_starts(&head);
        union.extend(wide_starts(&tail));
        assert_eq!(union, pre);
    }

    #[test]
    fn split_exdates_partition_and_excluded_split_point() {
        let (_s, cal) = store_with_calendar();
        // Daily x6 from Mar 1 08:00; Mar 2 excluded (before the
        // split), Mar 4 excluded (after it).
        let mut ev = bare_event(&cal, "Focus", t(3, 1, 8), t(3, 1, 8) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=6").unwrap());
        ev.exdates = vec![t(3, 2, 8), t(3, 4, 8)];
        let pre = wide_starts(&ev);
        assert_eq!(pre, vec![t(3, 1, 8), t(3, 3, 8), t(3, 5, 8), t(3, 6, 8)]);

        let split_at = t(3, 3, 8);
        let changes = split_changes(&ev, split_at, "Focus", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 100).unwrap();
        // COUNT counts generated occurrences (exdates included):
        // Mar 1 + Mar 2 generated before the split => head COUNT=2,
        // tail COUNT=4. Exdates partition by instant, verbatim.
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(2));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(4));
        assert_eq!(head.exdates, vec![t(3, 2, 8)]);
        assert_eq!(tail.exdates, vec![t(3, 4, 8)]);
        let mut union = wide_starts(&head);
        union.extend(wide_starts(&tail));
        assert_eq!(union, pre);

        // Splitting AT an excluded occurrence is a typed error —
        // pinned behavior: the split is NOT silently moved to the
        // next live occurrence.
        let changes2 = split_changes(&ev, t(3, 4, 8), "Focus", 3600);
        assert_eq!(
            split_series(&ev, t(3, 4, 8), &changes2, 100),
            Err(CalendarError::SplitPointExcluded)
        );
    }

    #[test]
    fn split_at_first_and_last_occurrence() {
        let (_s, cal) = store_with_calendar();
        let mut ev = bare_event(&cal, "Daily", t(1, 1, 12), t(1, 1, 12) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=3").unwrap());

        // First occurrence: typed error (pinned) — a whole-series
        // replace is the honest operation there, not a split leaving
        // a zero-occurrence original.
        let changes = split_changes(&ev, t(1, 1, 12), "Daily", 3600);
        assert_eq!(
            split_series(&ev, t(1, 1, 12), &changes, 100),
            Err(CalendarError::SplitAtFirstOccurrence)
        );

        // Last occurrence: head keeps COUNT=2, tail is a single
        // occurrence with COUNT=1; the union is the whole series.
        let split_at = t(1, 3, 12);
        let changes = split_changes(&ev, split_at, "Daily (last)", 3600);
        let (head, tail) = split_series(&ev, split_at, &changes, 100).unwrap();
        assert_eq!(head.recurrence.as_ref().unwrap().count, Some(2));
        assert_eq!(tail.recurrence.as_ref().unwrap().count, Some(1));
        assert_eq!(wide_starts(&tail), vec![split_at]);
        let mut union = wide_starts(&head);
        union.extend(wide_starts(&tail));
        assert_eq!(union, wide_starts(&ev));
    }

    #[test]
    fn split_rejects_bad_points_and_non_recurring() {
        let (_s, cal) = store_with_calendar();
        let mut ev = bare_event(&cal, "Daily", t(1, 1, 12), t(1, 1, 12) + 3600);
        ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=3").unwrap());

        // Not an occurrence start (one hour after one).
        let bad = t(1, 2, 12) + 3600;
        let changes = split_changes(&ev, bad, "Daily", 3600);
        assert_eq!(
            split_series(&ev, bad, &changes, 100),
            Err(CalendarError::InvalidSplitPoint)
        );
        // After the rule has ended (COUNT exhausted on Jan 3).
        let late = t(1, 10, 12);
        let changes = split_changes(&ev, late, "Daily", 3600);
        assert_eq!(
            split_series(&ev, late, &changes, 100),
            Err(CalendarError::InvalidSplitPoint)
        );
        // A changes draft whose start disagrees with the split point.
        let mut changes = split_changes(&ev, t(1, 2, 12), "Daily", 3600);
        changes.start = t(1, 2, 13);
        changes.end = t(1, 2, 13) + 3600;
        assert_eq!(
            split_series(&ev, t(1, 2, 12), &changes, 100),
            Err(CalendarError::SplitStartMismatch)
        );
        // Invalid changes (empty title) fail before anything is built.
        let mut changes = split_changes(&ev, t(1, 2, 12), "Daily", 3600);
        changes.title = String::new();
        assert_eq!(
            split_series(&ev, t(1, 2, 12), &changes, 100),
            Err(CalendarError::InvalidName)
        );
        // A non-recurring event has no series to split.
        let once = bare_event(&cal, "Once", t(1, 1, 12), t(1, 1, 12) + 3600);
        let changes = split_changes(&once, t(1, 1, 12), "Once", 3600);
        assert_eq!(
            split_series(&once, t(1, 1, 12), &changes, 100),
            Err(CalendarError::NotRecurring)
        );
    }

    #[test]
    fn store_split_is_atomic_and_logs_both_halves() {
        let (mut s, cal) = store_with_calendar();
        let mut draft = EventDraft::new(cal.clone(), "Standup", t(1, 1, 12), t(1, 1, 12) + 1800);
        draft.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=5").unwrap());
        let id = s.create_event(draft, 1_000).unwrap();
        let etag_before = s.etag(&id).unwrap();
        let token0 = s.current_sync_token();

        // A bad split point changes nothing: same ETag, no new event,
        // no change-log entries.
        let ev = s.get_event(&id).unwrap().clone();
        let bad_changes = split_changes(&ev, t(1, 2, 13), "Nope", 1800);
        assert_eq!(
            s.split_event(&id, None, t(1, 2, 13), bad_changes, 2_000),
            Err(CalendarError::InvalidSplitPoint)
        );
        assert_eq!(s.etag(&id).unwrap(), etag_before);
        assert_eq!(s.events_in_calendar(&cal).len(), 1);
        assert_eq!(s.current_sync_token(), token0);

        // A stale If-Match also changes nothing.
        let changes = split_changes(&ev, t(1, 3, 12), "Standup (long)", 3600);
        assert_eq!(
            s.split_event(&id, Some("\"stale\""), t(1, 3, 12), changes.clone(), 2_000),
            Err(CalendarError::PreconditionFailed)
        );
        assert_eq!(s.events_in_calendar(&cal).len(), 1);
        assert_eq!(s.etag(&id).unwrap(), etag_before);

        // The real split under the current ETag: both halves stored,
        // each with its own ETag, and the change log carries
        // EventUpdated (head) + EventCreated (tail).
        let (tail_id, head_etag, tail_etag) =
            s.split_event(&id, Some(&etag_before), t(1, 3, 12), changes, 2_000).unwrap();
        assert_ne!(tail_id, id);
        assert_ne!(head_etag, etag_before);
        assert_ne!(tail_etag, head_etag);
        assert_eq!(s.etag(&id).unwrap(), head_etag);
        assert_eq!(s.etag(&tail_id).unwrap(), tail_etag);
        assert_eq!(s.events_in_calendar(&cal).len(), 2);
        let page = s.changes_since(&cal, token0).unwrap();
        let kinds: Vec<ChangeKind> = page.changes.iter().map(|c| c.kind).collect();
        assert_eq!(kinds, vec![ChangeKind::EventUpdated, ChangeKind::EventCreated]);
        assert_eq!(page.changes[1].event_id, Some(tail_id.clone()));
        // The stored pair expands to the original series.
        let head = s.get_event(&id).unwrap().clone();
        let tail = s.get_event(&tail_id).unwrap().clone();
        let mut union = wide_starts(&head);
        union.extend(wide_starts(&tail));
        assert_eq!(
            union,
            vec![t(1, 1, 12), t(1, 2, 12), t(1, 3, 12), t(1, 4, 12), t(1, 5, 12)]
        );
        assert_eq!(tail.title, "Standup (long)");
    }

    // -- C-9 attachments ---------------------------------------------------

    fn attachment(filename: &str, reference: &str) -> Attachment {
        Attachment {
            filename: filename.to_string(),
            content_type: Some("application/pdf".to_string()),
            reference: reference.to_string(),
            size_bytes: Some(1234),
        }
    }

    #[test]
    fn attachment_validation_is_typed() {
        let (mut s, cal) = store_with_calendar();
        // Empty and whitespace-only filename / reference are the
        // typed InvalidAttachment error, on create and on replace.
        for bad in [
            attachment("", "drive:node-1"),
            attachment("   ", "drive:node-1"),
            attachment("agenda.pdf", ""),
            attachment("agenda.pdf", "  "),
        ] {
            let mut draft = EventDraft::new(cal.clone(), "Meet", t(6, 10, 9), t(6, 10, 10));
            draft.attachments = vec![bad];
            assert_eq!(s.create_event(draft, 0), Err(CalendarError::InvalidAttachment));
        }
        // A well-formed reference attachment stores verbatim: the
        // reference is opaque and the size is declared data, taken
        // as given (no bytes exist here to verify it against).
        let mut draft = EventDraft::new(cal.clone(), "Meet", t(6, 10, 9), t(6, 10, 10));
        draft.attachments = vec![attachment("agenda.pdf", "drive:node-1")];
        let id = s.create_event(draft, 0).unwrap();
        let stored = &s.get_event(&id).unwrap().attachments;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].reference, "drive:node-1");
        assert_eq!(stored[0].size_bytes, Some(1234));
    }

    #[test]
    fn attachments_enter_the_etag_order_insensitively() {
        let (_s, cal) = store_with_calendar();
        let plain = bare_event(&cal, "Meet", t(6, 10, 9), t(6, 10, 10));
        let a = attachment("agenda.pdf", "drive:node-1");
        let mut b = attachment("notes.txt", "https://example.com/notes.txt");
        b.content_type = None;
        b.size_bytes = None;

        // Same event ± one attachment -> different ETags, so a DAV
        // sync client sees an attachment change as an update.
        let mut with_one = plain.clone();
        with_one.attachments = vec![a.clone()];
        assert_ne!(event_etag(&plain), event_etag(&with_one));
        let mut with_two = plain.clone();
        with_two.attachments = vec![a.clone(), b.clone()];
        assert_ne!(event_etag(&with_one), event_etag(&with_two));
        // Removing it returns to the original ETag.
        let mut removed = with_one.clone();
        removed.attachments.clear();
        assert_eq!(event_etag(&removed), event_etag(&plain));
        // A changed declared size is a changed attachment.
        let mut resized = with_one.clone();
        resized.attachments[0].size_bytes = Some(9999);
        assert_ne!(event_etag(&resized), event_etag(&with_one));
        // Reordering the attachment list does NOT change the ETag:
        // the canonical form sorts attachments (by reference, then
        // filename, then content type, then declared size).
        let mut reordered = with_two.clone();
        reordered.attachments.reverse();
        assert_eq!(event_etag(&reordered), event_etag(&with_two));
        assert_eq!(canonical_event(&reordered), canonical_event(&with_two));
    }
}
