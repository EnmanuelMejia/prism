//! `il-meet-service` -- Interstitium Meet: the scheduling / lifecycle
//! service layer over `il-meet-core` (spec section 2.10, register G-T1,
//! rows T-1..T-7).
//!
//! Implemented in this slice (Lane L-14, 2026-11-17):
//!
//! - **Rooms** -- `POST /api/v1/rooms`, `GET /api/v1/rooms`,
//!   `GET /api/v1/rooms/{id}`: persistent named spaces with default
//!   settings that meetings can point at.
//! - **Meetings (CRUD)** -- `POST /api/v1/meetings`,
//!   `GET /api/v1/meetings`, `GET /api/v1/meetings/{id}`,
//!   `PATCH /api/v1/meetings/{id}`, `DELETE /api/v1/meetings/{id}`.
//!   A meeting password, when set, is stored ONLY as its SHA-256 hash
//!   (via `il-meet-core`); the hash is never returned by the API and
//!   the raw password never touches the store file.
//! - **Recurrence (structured rule, L-111)** -- a meeting may carry
//!   a structured recurrence rule from `il-meet-core`
//!   (`MeetingRecurrence`: Daily/Weekly frequency, interval, and a
//!   count OR until end condition), accepted on creation as
//!   `recurrence: {frequency, interval, count|until}` and validated
//!   by the core before anything is stored -- an invalid rule
//!   (interval 0, count 0, until at/before the first start, or a
//!   rule yielding more than the core's series occurrence cap) is a
//!   typed 400 (`invalid_recurrence`) and creates nothing. The
//!   older `series_id` link and free-text `recurrence_note` stay:
//!   the note remains free-text documentation of the series.
//! - **Calendar integration (T-6, L-109)** -- when a calendar seam is
//!   configured (see [`CalendarClient`]), scheduling a meeting mirrors
//!   it into `il-calendar-service` over HTTP: the client ensures a
//!   calendar named `Interstitium Meet` exists for the caller and
//!   creates one event in it whose window is the meeting's scheduled
//!   start/end and whose `location` + `description` carry the
//!   meeting's join link. The join link is the existing join endpoint
//!   (`/api/v1/meetings/{id}/join`) carrying ONE Guest capability
//!   token issued through the core's existing `issue_join_token` at
//!   creation -- the same token form guests already present, stored
//!   hash-only as always; its raw form is returned exactly once, in
//!   the creation response's `join_link`, and the calendar event
//!   carries that same link. No second token is invented. The meeting
//!   record stores `calendar_event_id` / `calendar_id` and a
//!   `calendar_sync` state (`synced` /
//!   `not_wired_calendar_seam_only` / `failed` + a typed
//!   `calendar_sync_error` code). A calendar failure NEVER fails
//!   meeting creation: the meeting stands and the state records the
//!   failure honestly. Deleting a meeting attempts the mirrored
//!   event's deletion through the same seam, with the same honesty
//!   (the outcome rides the DELETE response; a calendar failure never
//!   blocks the deletion). With no seam configured the meeting is
//!   created normally, records `not_wired_calendar_seam_only`, and no
//!   HTTP call is attempted and no join token is issued. Joining FROM
//!   the calendar is then possible because the event carries the
//!   link; no client UI is built here.
//! - **Series sync (T-6, L-111)** -- a meeting with a structured
//!   recurrence rule mirrors as ONE calendar event carrying the
//!   rule in the calendar's own native recurrence model (the event
//!   body gains an `rrule` rendered by the core from the rule) plus
//!   the series' first window; the meeting record stores the single
//!   event id exactly as a one-off meeting does, and the SAME
//!   creation join link serves every occurrence (no per-occurrence
//!   tokens exist). The sync bookkeeping reflects the occurrence
//!   set as a whole: the record stores
//!   `calendar_occurrences_expected` (the count the core computes
//!   for the rule) and `calendar_occurrences_mirrored`, and the
//!   series is `synced` only when the calendar's creation response
//!   proves the event carries the rule (its `rrule` view matches
//!   the rule sent), i.e. all occurrences are mirrored. An event
//!   that stands WITHOUT the rule records `partial` with mirrored =
//!   1 (only the first window is on the calendar) and the typed
//!   reason `calendar_recurrence_not_carried` -- never `synced`.
//!   A failed creation records `failed` with mirrored = 0. Deleting
//!   a series meeting deletes the one recurring event, which
//!   removes the whole mirrored series. Non-series meetings are
//!   completely unaffected: no `rrule` is sent, no occurrence
//!   bookkeeping is recorded, and no calendar call changes.
//! - **Reschedule re-sync (T-6 remainder, L-110)** -- `PATCH` on a
//!   meeting whose `calendar_sync` is `synced` and whose title or
//!   scheduled window changes re-syncs the mirrored event through
//!   the calendar service's native event-replacement call (a `PUT`
//!   on the event, which keeps the same event id; no
//!   delete-and-recreate composition is used). Updates that change
//!   nothing the event carries (e.g. `waiting_room` / `locked`
//!   only, or the same title/window re-sent), and updates to a
//!   meeting that is not `synced`, make NO calendar call. The
//!   meeting update is validated first -- including the plan
//!   duration cap, which creation already enforced -- so a
//!   cap-violating reschedule is rejected before any calendar call
//!   and the meeting is unchanged. A calendar failure NEVER fails
//!   the meeting update: the new title/window stand and the record
//!   shows `failed` + the typed `calendar_sync_error` code, with
//!   the stored event id left intact (the native replacement is
//!   atomic on the calendar side, so a failed re-sync leaves the
//!   old event in place, never a missing one). A synced meeting
//!   updated while the seam is unwired keeps its stored calendar /
//!   event ids and is marked `not_wired_calendar_seam_only`: the
//!   ids are kept because the event may still exist there, but no
//!   sync is claimed for the new window. The join link is NOT
//!   rotated by a reschedule: while the creation token's expiry
//!   still covers the new scheduled end, the existing event's link
//!   is read back from the calendar and carried into the
//!   replacement unchanged. When the new end runs past that
//!   token's expiry, a fresh Guest token is issued through the
//!   same `issue_join_token` path, the event's link is updated to
//!   it (the new raw link rides the PATCH response exactly once,
//!   as the creation link rode the creation response), and the old
//!   token is revoked once the replacement has landed -- if the
//!   replacement fails, the new token is revoked instead and the
//!   old link stays the live one.
//! - **Series reschedule (T-6, L-111)** -- rescheduling a series
//!   meeting re-syncs its occurrence set through the same L-110
//!   native replacement: the `PUT` carries the (unchanged) rule as
//!   `rrule` with the new first window, so the calendar re-expands
//!   the series from the new start; the occurrence counts are
//!   recomputed for the new window (an until-rule's count can move
//!   with its start) and the carriage verdict is recorded exactly
//!   as at creation. A candidate window that invalidates the rule
//!   (e.g. a start at/after an until end) is rejected with the
//!   typed 400 before any mutation or calendar call. A `partial`
//!   series (its event stands, rule not carried) is re-synced by a
//!   reschedule like a `synced` one -- the replacement is its
//!   repair path -- while a `failed` series, which may have no
//!   event at all, keeps the L-110 no-call rule. The L-110
//!   token/TTL rule applies unchanged: the one series link is the
//!   creation token's, rotated only when the new end outlives it.
//! - **Join capability tokens (T-2 slice)** --
//!   `POST /api/v1/meetings/{id}/join-tokens` issues a role-scoped
//!   (Guest | Participant | CoHost), single-meeting, expiring token;
//!   the raw token is returned exactly once and only its SHA-256 hash
//!   is stored. Account-less guests join by presenting the token, so
//!   no suite account is needed to join.
//! - **Join + participant lifecycle (T-3 slice)** --
//!   `POST /api/v1/meetings/{id}/join` accepts `{token}` or
//!   `{password}` (or neither, for an open meeting) and runs the core
//!   state machine: waiting-room meetings park the participant at
//!   JoinRequested until the host admits
//!   (`POST /api/v1/meetings/{id}/participants/{pid}/admit`) or denies
//!   (`.../deny`, which also revokes the participant's join token, so
//!   a denied guest cannot re-request with the same token). Hosts and
//!   co-hosts bypass the waiting room. Host controls also include
//!   lock/unlock (`POST /api/v1/meetings/{id}/lock` / `/unlock`),
//!   mute (`POST .../participants/{pid}/mute`) and remove
//!   (`POST .../participants/{pid}/remove`). Leaving is
//!   `POST .../participants/{pid}/leave`.
//! - **Recording records (T-5 slice)** --
//!   `POST /api/v1/meetings/{id}/recordings` starts a recording
//!   RECORD (host-only, refused when the meeting's recording mode is
//!   Off), `POST .../recordings/{rid}/stop` stops it with final size
//!   and an opaque blob reference, `GET .../recordings` lists them.
//!   Records only: no media is captured, moved or stored here.
//! - **Plan caps (T-7)** -- caps are configuration in `il-meet-core`
//!   (`PlanCaps` presets); meeting creation validates duration against
//!   the top-tier default and join enforces the participant cap.
//!   L-104 adds the remaining two limiters: creation also enforces
//!   the plan's new-links-per-day cap per organizer
//!   (`new_links_per_day`; `None` = unlimited), counted over meeting
//!   records created on the same UTC day, and the new
//!   `POST /api/v1/meetings/{id}/start` / `/end` lifecycle endpoints
//!   enforce the plan's concurrently-active-meetings cap per
//!   organizer (`max_active_meetings`) at the start transition.
//!   Defaults stay the top tier (unlimited links, 2 active), so the
//!   limiters bind only under a lower-tier `PlanCaps` configuration.
//!   These are service-layer limiters over meeting records -- no
//!   media exists, and starting a meeting connects no call.
//!
//! - **Media plane (T-1/T-4 slice, L-157)** --
//!   `POST /api/v1/meetings/{id}/tracks` publishes a track (Audio |
//!   Video | ScreenShare) for an Admitted participant;
//!   `POST .../tracks/{tid}/frames` publishes one frame and
//!   `GET .../tracks/{tid}/frames?participant_id=..&after_seq=..`
//!   pulls retained frames after a sequence. This is an **SFU-style
//!   relay over this HTTP surface**: frame payloads are **opaque
//!   ciphertext by contract** and are relayed **byte-verbatim**;
//!   per-track retention is bounded by the core's
//!   `MAX_FRAMES_PER_TRACK` with the eviction gap signalled on the
//!   pull response. Authorization: only Admitted participants of
//!   the meeting may publish or pull, and only a track's publisher
//!   may publish frames to it. Host controls gain real media
//!   effect: `POST .../tracks/{tid}/mute` (host actor) sets
//!   `MutedByHost` and the relay stops serving that track's frames;
//!   the participant-level mute does the same to that participant's
//!   live tracks; `POST .../tracks/{tid}/end` ends a track (the
//!   publisher, or the host for another participant's track), and
//!   removing a participant ends their tracks.
//! - **E2EE chat relay (T-1 slice, L-157)** --
//!   `POST /api/v1/meetings/{id}/chat` stores one `ChatEnvelope`
//!   `{sender, epoch, counter, ciphertext_hex}` from an Admitted
//!   participant and `GET .../chat?participant_id=..` returns the
//!   meeting's envelopes. **The service is cryptographically
//!   blind**: it never sees the meeting password or any key (the
//!   post body carries no key material), it stores and returns
//!   ciphertext envelopes only, and clients seal/open locally with
//!   `il-meet-core`'s sender-key ratchet, deriving the content key
//!   from the meeting password -- the service holds only the
//!   password's SHA-256 verifier, from which that key cannot be
//!   derived. **Password-protected meetings only**: for a
//!   passwordless meeting both chat endpoints refuse with the typed
//!   `chat_requires_password` error (no participant-held shared
//!   secret exists there; passwordless E2EE chat is a named
//!   remainder, never a silent downgrade). The meeting's
//!   `membership_epoch` (exposed on the meeting view) bumps on
//!   participant removal; a chat post naming any other epoch is
//!   refused typed (`chat_epoch_mismatch`), and envelopes are
//!   AAD-bound to their epoch client-side.
//!
//! NOT claimed here -- the remainders, stated plainly: **WebRTC
//! transport is NOT built** (no ICE/DTLS/SRTP, no browser interop;
//! the media plane above is a relay model over HTTP, not real-time
//! transport); **RFC 9420 MLS is NOT built** (the chat construction
//! is a sender-key ratchet -- see `il-meet-core` for its exact
//! guarantees and its named limitation: post-removal secrecy is
//! NOT guaranteed against a removed participant who knew the
//! password); **T-4's background blur and noise reduction are NOT
//! built** (client DSP; the ScreenShare track kind IS built);
//! **passwordless-meeting E2EE chat is NOT built** (refused typed,
//! above); T-5's actual media capture and host-key-encrypted
//! storage are NOT built (only the recording record is). T-6's
//! remaining gap after L-111 is: no calendar client UI. (Series
//! sync itself is built: a recurring meeting mirrors as one
//! calendar event carrying the rule in the calendar's native
//! recurrence model -- see the series-sync note above.)
//! No endpoint in this service connects a browser call; the media
//! plane is a relay of opaque frames between Admitted participants
//! over this service's HTTP surface.
//!
//! Auth: Bearer tokens, the suite pattern -- validated against the
//! auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against service
//! tokens injected via configuration (`IL_MEET_SERVICE_TOKENS`,
//! comma-separated; tests inject theirs directly). Missing/invalid
//! token -> 401 on every API route. Join is the one deliberate
//! exception: joining is authorized by the join capability token or
//! the meeting password, not by a suite Bearer token, because T-2
//! guests have no account.
//!
//! Tenant isolation is by 404, not 403: another tenant's meeting,
//! room, participant or recording does not exist as far as the
//! requester is told.
//!
//! Persistence rides `il-platform`'s JSON document store: one JSON
//! document, atomically rewritten per mutation.

use il_meet_core::{
    check_active_meeting_cap, check_new_link_cap, check_participant_cap, hex_decode,
    hex_encode_pub, issue_join_token, revoke_join_token, validate_join_token, CalendarSyncState,
    ChatEnvelope, ConsentFlags, JoinToken, MediaFrame, MediaTrack, MediaTrackKind, MeetError,
    Meeting, MeetingRecurrence, MeetingSettings, Participant, ParticipantState, PlanCaps,
    Recording, RecordingMode, RecurrenceEnd, RecurrenceFreq, Role, Room,
};
use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;

/// Tenant used when a request does not name one (the launch business
/// tenant, spec section 2.12/2.13).
pub const DEFAULT_TENANT: &str = "interstitium-labs";

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, same as il-messaging-service)
// ---------------------------------------------------------------------------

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
        let tokens: Vec<String> = std::env::var("IL_MEET_SERVICE_TOKENS")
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

pub struct MeetConfig {
    pub auth: ServiceAuth,
    pub caps: PlanCaps,
    /// The T-6 calendar seam (L-109); `None` = not wired, and
    /// meetings then record `not_wired_calendar_seam_only`.
    pub calendar: Option<CalendarClient>,
}

impl MeetConfig {
    pub fn from_env() -> MeetConfig {
        MeetConfig {
            auth: ServiceAuth::from_env(),
            caps: PlanCaps::top_tier(),
            calendar: Some(CalendarClient::from_env()),
        }
    }

    pub fn new(auth: ServiceAuth) -> MeetConfig {
        MeetConfig { auth, caps: PlanCaps::top_tier(), calendar: None }
    }

    /// A config with explicit plan caps (e.g. `PlanCaps::free()`),
    /// for lower-tier deployments and for limiter tests. The spec's
    /// default posture is the top tier; this constructor is how a
    /// non-default tier is configured, never a code change.
    pub fn with_caps(auth: ServiceAuth, caps: PlanCaps) -> MeetConfig {
        MeetConfig { auth, caps, calendar: None }
    }

    /// A config with explicit caps and an explicit calendar seam
    /// (`None` leaves the seam unwired). The seam tests drive this
    /// constructor, in the L-101 / P-11 style.
    pub fn with_calendar(
        auth: ServiceAuth,
        caps: PlanCaps,
        calendar: Option<CalendarClient>,
    ) -> MeetConfig {
        MeetConfig { auth, caps, calendar }
    }
}

// ---------------------------------------------------------------------------
// Calendar client seam (T-6, L-109): il-meet-service -> il-calendar-service
//
// A typed HTTP client in the exact style of il-pass-service's L-101 /
// P-11 alias delegation: hand-rolled HTTP/1.1 over std TcpStream, the
// caller's Bearer token forwarded verbatim, and typed outcomes for
// every failure. The calendar service's auth (read from its code) is
// Bearer -> account identity: a token->identity pair configured there
// (`IL_CALENDAR_SERVICE_TOKENS`), or a suite session it resolves via
// `IL_AUTH_INTROSPECT_URL`. The Bearer identity IS the calendar
// account, so the mirrored calendar/event are owned by whoever the
// forwarded token resolves to there -- the organizer's suite account
// when the caller presents the organizer's suite token, exactly as
// the P-11 delegation rides suite sessions. There is no service
// credential of meet's own to configure, and none is invented.
//
// Address configuration: `IL_CALENDAR_SERVICE_ADDR` (the calendar
// service's own env var, servers/PORTS.md), default
// `127.0.0.1:8754`. A full `http://host[:port][/prefix]` base URL is
// also accepted, as in the alias client.
// ---------------------------------------------------------------------------

/// Default `il-calendar-service` address (servers/PORTS.md).
pub const DEFAULT_CALENDAR_SERVICE_ADDR: &str = "127.0.0.1:8754";

/// Name of the calendar the seam mirrors meetings into, created on
/// first use in the caller's calendar account.
pub const MEET_CALENDAR_NAME: &str = "Interstitium Meet";

#[derive(Debug, Clone)]
pub struct CalendarClient {
    base_url: String,
}

impl CalendarClient {
    /// A client for `addr_or_url`: a bare `host:port` (the PORTS.md
    /// form) or a full `http://...` base URL. Empty input yields
    /// `None` -- the unwired seam.
    pub fn new(addr_or_url: &str) -> Option<CalendarClient> {
        let base = addr_or_url.trim().trim_end_matches('/').to_string();
        if base.is_empty() {
            None
        } else {
            Some(CalendarClient { base_url: base })
        }
    }

    /// From `IL_CALENDAR_SERVICE_ADDR`, defaulting to the calendar
    /// service's registered default address (PORTS.md).
    pub fn from_env() -> CalendarClient {
        let raw = std::env::var("IL_CALENDAR_SERVICE_ADDR")
            .unwrap_or_else(|_| DEFAULT_CALENDAR_SERVICE_ADDR.to_string());
        CalendarClient::new(&raw).unwrap_or_else(|| CalendarClient {
            base_url: DEFAULT_CALENDAR_SERVICE_ADDR.to_string(),
        })
    }

    /// One raw HTTP/1.1 call to the calendar service, in the same
    /// style as the suite-introspection and P-11 alias calls: the
    /// Bearer token is forwarded verbatim, and any failure to reach
    /// the service is a typed outcome, never a faked success.
    fn call(
        &self,
        method: &str,
        path: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> CalendarCall {
        let rest = self.base_url.strip_prefix("http://").unwrap_or(&self.base_url);
        let (host, prefix) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{p}")),
            None => (rest, String::new()),
        };
        let full_path = format!("{prefix}{path}");
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let mut stream = match TcpStream::connect(host) {
            Ok(s) => s,
            Err(_) => return CalendarCall::Unreachable,
        };
        let request = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
        );
        if stream.write_all(request.as_bytes()).is_err() {
            return CalendarCall::Unreachable;
        }
        let mut raw = String::new();
        if stream.read_to_string(&mut raw).is_err() {
            return CalendarCall::Unreachable;
        }
        let status: u16 = raw
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status == 0 {
            return CalendarCall::Malformed;
        }
        let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        match serde_json::from_str::<Value>(body_text) {
            Ok(value) => CalendarCall::Responded(status, value),
            Err(_) => CalendarCall::Malformed,
        }
    }

    /// Resolve a 2xx response body, or the typed failure it carries:
    /// a non-2xx is `Rejected` (the calendar service's own typed
    /// `code` is preserved when it sent one).
    fn ok_body(call: CalendarCall) -> Result<Value, CalendarSyncError> {
        match call {
            CalendarCall::Responded(status, body) if (200..300).contains(&status) => Ok(body),
            CalendarCall::Responded(status, body) => Err(CalendarSyncError::Rejected {
                status,
                code: body["code"]
                    .as_str()
                    .unwrap_or("calendar_rejected")
                    .to_string(),
            }),
            CalendarCall::Unreachable => Err(CalendarSyncError::Unreachable),
            CalendarCall::Malformed => Err(CalendarSyncError::Malformed),
        }
    }

    /// Ensure the caller's `Interstitium Meet` calendar exists and
    /// return its id: list the account's calendars, reuse the named
    /// one, create it when absent.
    fn ensure_calendar(&self, bearer: &str) -> Result<String, CalendarSyncError> {
        let list = Self::ok_body(self.call("GET", "/api/v1/calendars", bearer, None))?;
        let calendars = list["calendars"]
            .as_array()
            .ok_or(CalendarSyncError::Malformed)?;
        for cal in calendars {
            if cal["name"].as_str() == Some(MEET_CALENDAR_NAME) {
                return cal["id"]
                    .as_str()
                    .map(|s| s.to_string())
                    .ok_or(CalendarSyncError::Malformed);
            }
        }
        let created = Self::ok_body(self.call(
            "POST",
            "/api/v1/calendars",
            bearer,
            Some(&json!({ "name": MEET_CALENDAR_NAME, "timezone": "UTC" })),
        ))?;
        created["id"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or(CalendarSyncError::Malformed)
    }

    /// The mirrored event's body, shared by creation and by the
    /// L-110 reschedule replacement so both carry exactly the same
    /// fields: the window is the meeting's own scheduled start/end;
    /// the join link rides in `location` (the calendar model's
    /// conferencing-field slot) and in `description`, and the
    /// organizer rides as an attendee, so the event names its owner
    /// context inside the caller's account. A series meeting's body
    /// additionally carries its recurrence rule as `rrule` (L-111):
    /// the calendar service parses it into its own native
    /// recurrence model, so the ONE event expands there into the
    /// whole occurrence set.
    fn event_body(meeting: &Meeting, join_link: &str) -> Value {
        let description = format!(
            "Interstitium Meet meeting\nOrganizer: {}\nTenant: {}\nJoin: {}",
            meeting.organizer, meeting.tenant, join_link
        );
        let mut body = json!({
            "title": meeting.title,
            "start": meeting.scheduled_start,
            "end": meeting.scheduled_end,
            "timezone": "UTC",
            "location": join_link,
            "description": description,
            "attendees": [{ "email": meeting.organizer }],
        });
        if let Some(recurrence) = &meeting.recurrence {
            body["rrule"] = json!(recurrence.to_rrule_string());
        }
        body
    }

    /// Whether an event view the calendar returned proves the event
    /// carries `meeting`'s recurrence rule: the calendar's event
    /// view renders the stored recurrence back as its canonical
    /// `rrule` string, so equality with the rule sent is the proof
    /// the whole occurrence set is mirrored. `None` for a one-off
    /// meeting (nothing to carry); `Some(false)` when the event
    /// stands without the rule (or does not report one).
    fn recurrence_carried(meeting: &Meeting, event_view: &Value) -> Option<bool> {
        meeting
            .recurrence
            .as_ref()
            .map(|rec| event_view["rrule"].as_str() == Some(rec.to_rrule_string().as_str()))
    }

    /// Create the mirrored event for `meeting` (T-6; series shape
    /// L-111: one recurring event, not one event per occurrence).
    pub fn create_event(
        &self,
        bearer: &str,
        meeting: &Meeting,
        join_link: &str,
    ) -> Result<CalendarMirror, CalendarSyncError> {
        let calendar_id = self.ensure_calendar(bearer)?;
        let body = Self::event_body(meeting, join_link);
        let created = Self::ok_body(self.call(
            "POST",
            &format!("/api/v1/calendars/{calendar_id}/events"),
            bearer,
            Some(&body),
        ))?;
        let event_id = created["id"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or(CalendarSyncError::Malformed)?;
        let recurrence_carried = Self::recurrence_carried(meeting, &created);
        Ok(CalendarMirror { calendar_id, event_id, recurrence_carried })
    }

    /// Read one mirrored event back (L-110). The reschedule path
    /// uses this to recover the join link the event currently
    /// carries: the raw token behind that link is stored hash-only
    /// on this side, so the event itself is the only place the
    /// live link can be read from when it must be carried into a
    /// replacement unchanged.
    pub fn get_event(
        &self,
        bearer: &str,
        calendar_id: &str,
        event_id: &str,
    ) -> Result<Value, CalendarSyncError> {
        Self::ok_body(self.call(
            "GET",
            &format!("/api/v1/calendars/{calendar_id}/events/{event_id}"),
            bearer,
            None,
        ))
    }

    /// Re-sync a mirrored event after a reschedule (T-6, L-110),
    /// through the calendar service's native event replacement: a
    /// `PUT` on the event replaces its content in place and keeps
    /// the same event id. No delete-and-recreate composition is
    /// used, so a failed replacement leaves the old event standing
    /// -- there is no intermediate state with no event. A response
    /// naming a different event id is `Malformed`: the replacement
    /// must be the event the meeting record points at.
    pub fn update_event(
        &self,
        bearer: &str,
        calendar_id: &str,
        event_id: &str,
        meeting: &Meeting,
        join_link: &str,
    ) -> Result<Option<bool>, CalendarSyncError> {
        let body = Self::event_body(meeting, join_link);
        let updated = Self::ok_body(self.call(
            "PUT",
            &format!("/api/v1/calendars/{calendar_id}/events/{event_id}"),
            bearer,
            Some(&body),
        ))?;
        match updated["id"].as_str() {
            Some(id) if id != event_id => Err(CalendarSyncError::Malformed),
            _ => Ok(Self::recurrence_carried(meeting, &updated)),
        }
    }

    /// Delete a mirrored event (cancellation symmetry). An event
    /// already absent there (404) counts as deleted: the end state
    /// the caller asked for already holds.
    pub fn delete_event(
        &self,
        bearer: &str,
        calendar_id: &str,
        event_id: &str,
    ) -> Result<(), CalendarSyncError> {
        match self.call(
            "DELETE",
            &format!("/api/v1/calendars/{calendar_id}/events/{event_id}"),
            bearer,
            None,
        ) {
            CalendarCall::Responded(404, _) => Ok(()),
            call => Self::ok_body(call).map(|_| ()),
        }
    }
}

/// Outcome of one raw call to `il-calendar-service`.
enum CalendarCall {
    Responded(u16, Value),
    Unreachable,
    Malformed,
}

/// A typed calendar sync failure. Every variant is recorded on the
/// meeting record (`calendar_sync_error`) -- a failure is never
/// hidden and never fails the meeting operation itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalendarSyncError {
    Unreachable,
    Rejected { status: u16, code: String },
    Malformed,
}

impl CalendarSyncError {
    /// Stable machine code stored on the meeting record.
    pub fn code(&self) -> String {
        match self {
            CalendarSyncError::Unreachable => "calendar_unreachable".to_string(),
            CalendarSyncError::Rejected { code, .. } => code.clone(),
            CalendarSyncError::Malformed => "calendar_malformed_response".to_string(),
        }
    }
}

/// What a successful mirror creation established (L-111):
/// the calendar and event ids (the single stored event id, exactly
/// as for a one-off meeting), plus -- for a series meeting -- the
/// recurrence-carriage verdict read from the calendar's creation
/// response. `recurrence_carried` is `None` for one-off meetings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarMirror {
    pub calendar_id: String,
    pub event_id: String,
    pub recurrence_carried: Option<bool>,
}

/// Typed reason recorded on a series meeting whose mirrored event
/// stands without its recurrence rule (`partial` sync, L-111).
pub const CALENDAR_RECURRENCE_NOT_CARRIED: &str = "calendar_recurrence_not_carried";

/// Record a series meeting's occurrence bookkeeping after a mirror
/// attempt whose event now stands on the calendar (creation, or an
/// L-110/L-111 reschedule replacement): `expected` is the
/// occurrence count the core computes for the rule at the mirrored
/// window. The series is `Synced` only when the calendar proved it
/// carries the rule -- all occurrences mirrored; otherwise it is
/// `Partial` with exactly the first window mirrored, and the typed
/// reason recorded. Never a rounding-up.
fn record_series_mirror(m: &mut Meeting, expected: u32, carried: Option<bool>) {
    m.calendar_occurrences_expected = Some(expected);
    if carried == Some(true) {
        m.calendar_sync = CalendarSyncState::Synced;
        m.calendar_occurrences_mirrored = Some(expected);
        m.calendar_sync_error = None;
    } else {
        m.calendar_sync = CalendarSyncState::Partial;
        m.calendar_occurrences_mirrored = Some(1);
        m.calendar_sync_error = Some(CALENDAR_RECURRENCE_NOT_CARRIED.to_string());
    }
}

/// The occurrence count a meeting's recurrence rule yields at its
/// current scheduled start, when it has one. The rule was validated
/// when attached, so this is the stored series size; `None` for a
/// one-off meeting.
fn series_expected_occurrences(meeting: &Meeting) -> Option<u32> {
    meeting
        .recurrence
        .as_ref()
        .and_then(|rec| rec.occurrence_count(meeting.scheduled_start).ok())
        .map(|n| n as u32)
}

/// The meeting's join link: the existing join endpoint for this
/// meeting, carrying the capability token a guest presents to it.
/// The token in the link is the ONE token issued at creation through
/// the core's `issue_join_token` (hash-only in storage, as always);
/// this function only spells the link, it mints nothing.
fn join_link(meeting_id: &str, raw_token: &str) -> String {
    format!("/api/v1/meetings/{meeting_id}/join?token={raw_token}")
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default)]
struct Store {
    rooms: Vec<Room>,
    meetings: Vec<Meeting>,
    participants: Vec<Participant>,
    tokens: Vec<JoinToken>,
    recordings: Vec<Recording>,
    /// Media-plane tracks with their retained frames (L-157).
    /// `#[serde(default)]` so store files written before this field
    /// existed load with no tracks.
    #[serde(default)]
    tracks: Vec<MediaTrack>,
    /// E2EE chat envelopes (L-157): ciphertext only, by
    /// construction -- no plaintext, password or key material is
    /// ever stored here (pinned by test).
    #[serde(default)]
    chat_envelopes: Vec<ChatEnvelope>,
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Typed errors: {error, code}
// ---------------------------------------------------------------------------

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn meet_error_response(err: &MeetError) -> Response {
    typed_response(meet_error_status(err), err.code(), &err.to_string())
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').filter_map(|pair| pair.split_once('=')).find_map(|(k, v)| {
        if k == key && !v.is_empty() {
            Some(url_decode(v))
        } else {
            None
        }
    })
}

fn url_decode(s: &str) -> String {
    // Minimal percent-decoding for tenant / name query values.
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn tenant_param(request: &Request) -> String {
    query_param(&request.query, "tenant").unwrap_or_else(|| DEFAULT_TENANT.to_string())
}

fn parse_role(s: &str) -> Option<Role> {
    match s {
        "Guest" | "guest" => Some(Role::Guest),
        "Participant" | "participant" => Some(Role::Participant),
        "CoHost" | "cohost" | "co-host" => Some(Role::CoHost),
        _ => None,
    }
}

fn role_str(r: Role) -> &'static str {
    match r {
        Role::Guest => "Guest",
        Role::Participant => "Participant",
        Role::CoHost => "CoHost",
    }
}

fn parse_recording_mode(s: &str) -> Option<RecordingMode> {
    match s {
        "Off" | "off" => Some(RecordingMode::Off),
        "Manual" | "manual" => Some(RecordingMode::Manual),
        "Auto" | "auto" => Some(RecordingMode::Auto),
        _ => None,
    }
}

fn recording_mode_str(m: RecordingMode) -> &'static str {
    match m {
        RecordingMode::Off => "Off",
        RecordingMode::Manual => "Manual",
        RecordingMode::Auto => "Auto",
    }
}

fn settings_from(mute_on_entry: Option<bool>, recording_mode: Option<&str>, base: MeetingSettings) -> Result<MeetingSettings, Response> {
    let mut settings = base;
    if let Some(m) = mute_on_entry {
        settings.mute_on_entry = m;
    }
    if let Some(raw) = recording_mode {
        match parse_recording_mode(raw) {
            Some(mode) => settings.recording_mode = mode,
            None => return Err(typed_response(400, "bad_recording_mode", "recording_mode must be Off, Manual or Auto")),
        }
    }
    Ok(settings)
}

// ---------------------------------------------------------------------------
// JSON views (the password hash is never exposed)
// ---------------------------------------------------------------------------

fn room_json(r: &Room) -> Value {
    json!({
        "id": r.id,
        "tenant_id": r.tenant,
        "name": r.name,
        "waiting_room": r.waiting_room,
        "settings": {
            "mute_on_entry": r.settings.mute_on_entry,
            "recording_mode": recording_mode_str(r.settings.recording_mode),
        },
        "created_at": r.created_at,
    })
}

/// The structured recurrence rule's API view (L-111): the same
/// shape creation accepts (`count` XOR `until`).
fn recurrence_json(recurrence: &Option<MeetingRecurrence>) -> Value {
    match recurrence {
        None => Value::Null,
        Some(rec) => {
            let mut view = json!({
                "frequency": match rec.frequency {
                    RecurrenceFreq::Daily => "Daily",
                    RecurrenceFreq::Weekly => "Weekly",
                },
                "interval": rec.interval,
            });
            match rec.end {
                RecurrenceEnd::Count(count) => view["count"] = json!(count),
                RecurrenceEnd::Until(until) => view["until"] = json!(until),
            }
            view
        }
    }
}

fn meeting_json(m: &Meeting) -> Value {
    json!({
        "id": m.id,
        "tenant_id": m.tenant,
        "organizer": m.organizer,
        "title": m.title,
        "scheduled_start": m.scheduled_start,
        "scheduled_end": m.scheduled_end,
        "room_id": m.room_id,
        "series_id": m.series_id,
        "recurrence_note": m.recurrence_note,
        "recurrence": recurrence_json(&m.recurrence),
        "calendar_id": m.calendar_id,
        "calendar_event_id": m.calendar_event_id,
        "calendar_sync": m.calendar_sync.as_str(),
        "calendar_sync_error": m.calendar_sync_error,
        "calendar_occurrences_expected": m.calendar_occurrences_expected,
        "calendar_occurrences_mirrored": m.calendar_occurrences_mirrored,
        "has_password": m.password_hash.is_some(),
        "membership_epoch": m.membership_epoch,
        "waiting_room": m.waiting_room,
        "locked": m.locked,
        "state": m.state.as_str(),
        "started_at": m.started_at,
        "ended_at": m.ended_at,
        "settings": {
            "mute_on_entry": m.settings.mute_on_entry,
            "recording_mode": recording_mode_str(m.settings.recording_mode),
        },
        "created_at": m.created_at,
    })
}

fn participant_json(p: &Participant) -> Value {
    json!({
        "id": p.id,
        "meeting_id": p.meeting_id,
        "tenant_id": p.tenant,
        "display_name": p.display_name,
        "role": role_str(p.role),
        "is_host": p.is_host,
        "state": p.state.as_str(),
        "muted": p.muted,
        "requested_at": p.requested_at,
        "admitted_at": p.admitted_at,
        "left_at": p.left_at,
    })
}

fn recording_json(r: &Recording) -> Value {
    json!({
        "id": r.id,
        "meeting_id": r.meeting_id,
        "tenant_id": r.tenant,
        "state": format!("{:?}", r.state),
        "started_at": r.started_at,
        "stopped_at": r.stopped_at,
        "size_bytes": r.size_bytes,
        "blob_ref": r.blob_ref,
        "consent_flags": {
            "host_initiated": r.consent_flags.host_initiated,
            "announced": r.consent_flags.announced,
            "participants_consented": r.consent_flags.participants_consented,
        },
    })
}

// ---------------------------------------------------------------------------
// Rooms
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateRoomRequest {
    name: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    waiting_room: Option<bool>,
    #[serde(default)]
    mute_on_entry: Option<bool>,
    #[serde(default)]
    recording_mode: Option<String>,
}

fn create_room(store: &Shared, config: &MeetConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateRoomRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let settings = match settings_from(req.mute_on_entry, req.recording_mode.as_deref(), MeetingSettings::default()) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    let room = match Room::new(&tenant, &req.name, req.waiting_room.unwrap_or(false), settings, now_unix()) {
        Ok(r) => r,
        Err(e) => return meet_error_response(&e),
    };
    let body = room_json(&room);
    let stored = room;
    match store.mutate(|s| {
        s.rooms.push(stored);
        Ok(())
    }) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_rooms(store: &Shared, config: &MeetConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let rooms: Vec<Value> = s.rooms.iter().filter(|r| r.tenant == tenant).map(room_json).collect();
        Response::json(200, json!(rooms))
    })
}

fn get_room(store: &Shared, config: &MeetConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| match s.rooms.iter().find(|r| r.id == id && r.tenant == tenant) {
        Some(r) => Response::json(200, room_json(r)),
        None => typed_response(404, "room_not_found", "room not found"),
    })
}

// ---------------------------------------------------------------------------
// Meetings
// ---------------------------------------------------------------------------

/// The structured recurrence rule as creation accepts it (L-111):
/// `{"frequency": "Daily"|"Weekly", "interval": n, "count": n}` or
/// `{"frequency": ..., "interval": n, "until": ts}` -- exactly one
/// of `count` / `until`, mirroring the core's `RecurrenceEnd` enum.
#[derive(Deserialize)]
struct RecurrenceInput {
    frequency: String,
    #[serde(default)]
    interval: Option<u32>,
    #[serde(default)]
    count: Option<u32>,
    #[serde(default)]
    until: Option<i64>,
}

/// Convert the request's recurrence input to the core rule. Shape
/// errors (unknown frequency, both/neither end condition) are
/// typed 400s here; the rule's own validation (interval / count /
/// until / cap) runs in the core via `Meeting::set_recurrence`.
fn recurrence_from_input(input: &RecurrenceInput) -> Result<MeetingRecurrence, Response> {
    let frequency = match input.frequency.as_str() {
        "Daily" | "daily" => RecurrenceFreq::Daily,
        "Weekly" | "weekly" => RecurrenceFreq::Weekly,
        _ => {
            return Err(typed_response(
                400,
                "bad_recurrence_frequency",
                "recurrence frequency must be Daily or Weekly",
            ))
        }
    };
    let end = match (input.count, input.until) {
        (Some(count), None) => RecurrenceEnd::Count(count),
        (None, Some(until)) => RecurrenceEnd::Until(until),
        _ => {
            return Err(typed_response(
                400,
                "bad_recurrence_end",
                "recurrence must carry exactly one of count or until",
            ))
        }
    };
    Ok(MeetingRecurrence { frequency, interval: input.interval.unwrap_or(1), end })
}

#[derive(Deserialize)]
struct CreateMeetingRequest {
    organizer: String,
    title: String,
    scheduled_start: i64,
    scheduled_end: i64,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    room_id: Option<String>,
    #[serde(default)]
    series_id: Option<String>,
    #[serde(default)]
    recurrence_note: Option<String>,
    #[serde(default)]
    recurrence: Option<RecurrenceInput>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    waiting_room: Option<bool>,
    #[serde(default)]
    mute_on_entry: Option<bool>,
    #[serde(default)]
    recording_mode: Option<String>,
}

fn create_meeting(store: &Shared, config: &MeetConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateMeetingRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| DEFAULT_TENANT.to_string());
    // Room defaults seed the meeting when a room is named; the room
    // must belong to the same tenant (404-style isolation).
    let mut base_settings = MeetingSettings::default();
    let mut waiting_room = req.waiting_room.unwrap_or(false);
    if let Some(room_id) = &req.room_id {
        let room = store.read(|s| s.rooms.iter().find(|r| &r.id == room_id && r.tenant == tenant).cloned());
        match room {
            Some(room) => {
                base_settings = room.settings;
                if req.waiting_room.is_none() {
                    waiting_room = room.waiting_room;
                }
            }
            None => return typed_response(404, "room_not_found", "room not found"),
        }
    }
    let settings = match settings_from(req.mute_on_entry, req.recording_mode.as_deref(), base_settings) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let now = now_unix();
    let mut meeting = match Meeting::new(
        &tenant,
        &req.organizer,
        &req.title,
        req.scheduled_start,
        req.scheduled_end,
        req.room_id.clone(),
        req.series_id.clone(),
        req.recurrence_note.clone(),
        req.password.as_deref(),
        waiting_room,
        settings,
        now,
    ) {
        Ok(m) => m,
        Err(e) => return meet_error_response(&e),
    };
    if let Err(e) = meeting.check_duration(&config.caps) {
        return meet_error_response(&e);
    }
    // Structured recurrence (L-111): the core validates the rule
    // against the meeting's window BEFORE anything is stored or any
    // token is issued -- an invalid rule is a typed 400 and creates
    // nothing, exactly like the duration-cap rejection above.
    if let Some(input) = &req.recurrence {
        let recurrence = match recurrence_from_input(input) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        if let Err(e) = meeting.set_recurrence(recurrence) {
            return meet_error_response(&e);
        }
    }
    // T-7 links/day limiter (L-104): count this organizer's meeting
    // records created on the UTC day containing `now`. The core
    // check is pure -- `now` is passed in, no clock is read there.
    let link_check = store.read(|s| {
        check_new_link_cap(&config.caps, &s.meetings, &tenant, &req.organizer, now)
    });
    if let Err(e) = link_check {
        return meet_error_response(&e);
    }
    // T-6 calendar sync (L-109). With a wired seam, issue the ONE
    // Guest join token whose link the calendar event will carry --
    // through the core's existing issuance, so only its hash is
    // stored, exactly as for a token from the join-tokens endpoint.
    // Its TTL runs at least to the meeting's scheduled end (with a
    // one-hour floor, the existing default TTL, so a link for a
    // meeting whose window has already passed still works). With no
    // seam, no token is issued and no HTTP call is attempted: the
    // meeting records `not_wired_calendar_seam_only` by default.
    let mut join_token_record: Option<JoinToken> = None;
    let mut link: Option<String> = None;
    if config.calendar.is_some() {
        let ttl = (meeting.scheduled_end - now).max(3600);
        match issue_join_token(&meeting, Role::Guest, ttl, now) {
            Ok((record, raw)) => {
                link = Some(join_link(&meeting.id, &raw));
                join_token_record = Some(record);
            }
            Err(e) => return meet_error_response(&e),
        }
    }
    // The meeting persists FIRST: a calendar failure can never fail
    // creation, because the record already stands when the seam is
    // called (the seam call itself runs with no store access held).
    let meeting_id = meeting.id.clone();
    let stored = meeting.clone();
    match store.mutate(|s| {
        s.meetings.push(stored);
        if let Some(record) = join_token_record {
            s.tokens.push(record);
        }
        Ok(())
    }) {
        Ok(()) => {}
        Err(e) => return Response::from_error(&e),
    }
    // Attempt the mirrored calendar event, then record the outcome
    // on the meeting: synced + the returned ids, or failed + the
    // typed reason. The caller's Bearer token is forwarded verbatim
    // (the calendar service resolves it to the calendar account).
    if let (Some(client), Some(link_str)) = (&config.calendar, &link) {
        let bearer = request.bearer_token().unwrap_or_default().to_string();
        let outcome = client.create_event(&bearer, &meeting, link_str);
        // A series meeting's bookkeeping reflects its occurrence
        // set as a whole (L-111): the expected count comes from the
        // core's computation over the stored rule.
        let series_expected = series_expected_occurrences(&meeting);
        let _ = store.mutate(|s| {
            if let Some(m) = s.meetings.iter_mut().find(|m| m.id == meeting_id) {
                match &outcome {
                    Ok(mirror) => {
                        m.calendar_id = Some(mirror.calendar_id.clone());
                        m.calendar_event_id = Some(mirror.event_id.clone());
                        match series_expected {
                            Some(expected) => {
                                record_series_mirror(m, expected, mirror.recurrence_carried)
                            }
                            None => {
                                m.calendar_sync = CalendarSyncState::Synced;
                                m.calendar_sync_error = None;
                            }
                        }
                    }
                    Err(e) => {
                        m.calendar_sync = CalendarSyncState::Failed;
                        m.calendar_sync_error = Some(e.code());
                        if let Some(expected) = series_expected {
                            m.calendar_occurrences_expected = Some(expected);
                            m.calendar_occurrences_mirrored = Some(0);
                        }
                    }
                }
            }
            Ok(())
        });
    }
    // Read back the persisted record so the response carries the
    // sync state that was actually stored. The join link rides the
    // creation response exactly once (its raw token is never stored,
    // so no later read can reproduce it).
    let body = store.read(|s| match find_meeting(s, &meeting_id, &tenant) {
        Some(m) => {
            let mut body = meeting_json(&m);
            if let Some(link_str) = &link {
                body["join_link"] = json!(link_str);
            }
            body
        }
        None => meeting_json(&meeting),
    });
    Response::json(201, body)
}

fn find_meeting(s: &Store, id: &str, tenant: &str) -> Option<Meeting> {
    s.meetings.iter().find(|m| m.id == id && m.tenant == tenant).cloned()
}

fn list_meetings(store: &Shared, config: &MeetConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        let meetings: Vec<Value> = s.meetings.iter().filter(|m| m.tenant == tenant).map(meeting_json).collect();
        Response::json(200, json!(meetings))
    })
}

fn get_meeting(store: &Shared, config: &MeetConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| match find_meeting(s, id, &tenant) {
        Some(m) => Response::json(200, meeting_json(&m)),
        None => typed_response(404, "meeting_not_found", "meeting not found"),
    })
}

#[derive(Deserialize)]
struct PatchMeetingRequest {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    scheduled_start: Option<i64>,
    #[serde(default)]
    scheduled_end: Option<i64>,
    #[serde(default)]
    waiting_room: Option<bool>,
    #[serde(default)]
    locked: Option<bool>,
    #[serde(default)]
    tenant: Option<String>,
}

fn patch_meeting(store: &Shared, config: &MeetConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PatchMeetingRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    // Phase 1 (read): resolve the meeting and validate the CANDIDATE
    // record before anything mutates or any calendar call is made.
    // The plan duration cap binds a reschedule exactly as it bound
    // creation (L-104): a cap-violating candidate is rejected here,
    // the stored meeting is unchanged, and no calendar call follows.
    let existing = match store.read(|s| find_meeting(s, id, &tenant)) {
        Some(m) => m,
        None => return typed_response(404, "meeting_not_found", "meeting not found"),
    };
    let mut candidate = existing.clone();
    if let Some(t) = &req.title {
        if t.trim().is_empty() {
            return Response::from_error(&PlatformError::bad_request("title must not be empty"));
        }
        candidate.title = t.clone();
    }
    if let Some(v) = req.scheduled_start {
        candidate.scheduled_start = v;
    }
    if let Some(v) = req.scheduled_end {
        candidate.scheduled_end = v;
    }
    if candidate.scheduled_end <= candidate.scheduled_start {
        return Response::from_error(&PlatformError::bad_request(
            "scheduled_end must be after scheduled_start",
        ));
    }
    if let Err(e) = candidate.check_duration(&config.caps) {
        return meet_error_response(&e);
    }
    // A series candidate is validated against its rule too (L-111):
    // moving the first window can invalidate an until-rule (a start
    // at/after the until) or push an until-rule over the occurrence
    // cap. Rejected here -- before any mutation or calendar call --
    // with the core's typed error, like the duration cap above.
    if let Some(recurrence) = &candidate.recurrence {
        if let Err(e) = recurrence.validate(candidate.scheduled_start) {
            return meet_error_response(&MeetError::InvalidRecurrence(e));
        }
    }
    // What the mirrored calendar event carries is the title, the
    // scheduled window, and the join link in location/description.
    // Only a change to the title or the window can require a
    // re-sync; `waiting_room` / `locked` never reach the event.
    let mirrored_changed = candidate.title != existing.title
        || candidate.scheduled_start != existing.scheduled_start
        || candidate.scheduled_end != existing.scheduled_end;
    // Phase 2 (mutate): apply the patch. The meeting update stands
    // on its own from here -- nothing the calendar does below can
    // fail it (the L-109 honesty rule, extended to reschedules).
    let applied = store.mutate(|s| {
        let m = s
            .meetings
            .iter_mut()
            .find(|m| m.id == id && m.tenant == tenant)
            .ok_or_else(|| PlatformError::not_found("meeting not found"))?;
        m.title = candidate.title.clone();
        m.scheduled_start = candidate.scheduled_start;
        m.scheduled_end = candidate.scheduled_end;
        if let Some(v) = req.waiting_room {
            m.waiting_room = v;
        }
        if let Some(v) = req.locked {
            m.locked = v;
        }
        Ok(meeting_json(m))
    });
    let mut body = match applied {
        Ok(body) => body,
        Err(e) if e.status == 404 => {
            return typed_response(404, "meeting_not_found", "meeting not found")
        }
        Err(e) => return Response::from_error(&e),
    };
    // Phase 3 (T-6 re-sync, L-110): only a `synced` meeting whose
    // mirrored content changed touches the calendar at all. A
    // meeting in any other sync state (never wired, or a creation
    // sync that already failed) keeps its state exactly as stored
    // and no call is attempted. L-111 adds one eligibility: a
    // `partial` series meeting is re-synced too -- its event stands
    // (the stored ids are live), so the native replacement is its
    // repair path back to a fully mirrored series.
    if !mirrored_changed
        || (existing.calendar_sync != CalendarSyncState::Synced
            && existing.calendar_sync != CalendarSyncState::Partial)
        || existing.calendar_id.is_none()
        || existing.calendar_event_id.is_none()
    {
        return Response::json(200, body);
    }
    let calendar_id = existing.calendar_id.clone().unwrap();
    let event_id = existing.calendar_event_id.clone().unwrap();
    let Some(client) = &config.calendar else {
        // The seam is unwired at update time: no call is possible.
        // The stored ids stay (the event may still exist there with
        // the OLD window) and the state honestly drops back to
        // not-wired -- no sync is claimed for the new window.
        let _ = store.mutate(|s| {
            if let Some(m) = s.meetings.iter_mut().find(|m| m.id == id && m.tenant == tenant) {
                m.calendar_sync = CalendarSyncState::NotWired;
                m.calendar_sync_error = None;
            }
            Ok(())
        });
        if let Some(m) = store.read(|s| find_meeting(s, id, &tenant)) {
            body = meeting_json(&m);
        }
        return Response::json(200, body);
    };
    // The join-link rule: a reschedule does NOT rotate the creation
    // token while its expiry still covers the new scheduled end --
    // the live link is read back from the event itself (the raw
    // token is stored hash-only here) and carried into the
    // replacement unchanged. The creation token is the earliest
    // live Guest token on the meeting: it was issued at creation,
    // before any token the join-tokens endpoint can have added.
    let now = now_unix();
    let bearer = request.bearer_token().unwrap_or_default().to_string();
    let creation_token = store.read(|s| {
        s.tokens
            .iter()
            .filter(|t| {
                t.meeting_id == id && t.tenant == tenant && t.role == Role::Guest && !t.revoked
            })
            .min_by_key(|t| t.created_at)
            .cloned()
    });
    let mut reissued: Option<(String, String)> = None; // (token record id, raw link)
    let link_result: Result<String, CalendarSyncError> =
        match &creation_token {
            Some(token) if token.expires_at >= candidate.scheduled_end => {
                match client.get_event(&bearer, &calendar_id, &event_id) {
                    Ok(event) => match event["location"].as_str() {
                        Some(link) if !link.is_empty() => Ok(link.to_string()),
                        _ => Err(CalendarSyncError::Malformed),
                    },
                    Err(e) => Err(e),
                }
            }
            _ => {
                // The new end runs past the creation token's expiry
                // (or no live creation token remains): reissue
                // through the same issuance path creation used, with
                // a TTL that covers the new end. The new record is
                // stored now; which of the old/new tokens is revoked
                // is decided by the replacement's outcome below, so
                // the event's live link is never the revoked one.
                let ttl = (candidate.scheduled_end - now).max(3600);
                match issue_join_token(&candidate, Role::Guest, ttl, now) {
                    Ok((record, raw)) => {
                        let link = join_link(id, &raw);
                        let record_id = record.id.clone();
                        let _ = store.mutate(|s| {
                            s.tokens.push(record);
                            Ok(())
                        });
                        reissued = Some((record_id, link.clone()));
                        Ok(link)
                    }
                    Err(e) => return meet_error_response(&e),
                }
            }
        };
    let outcome = link_result.and_then(|link| {
        client.update_event(&bearer, &calendar_id, &event_id, &candidate, &link)
    });
    // Token bookkeeping follows the replacement's outcome: on
    // success the old creation token is revoked (the event now
    // carries the reissued link, which rides this response exactly
    // once); on failure the NEW token is revoked and the old link
    // stays the live one.
    if let Some((new_record_id, _)) = &reissued {
        let revoke_id = match &outcome {
            Ok(_) => creation_token.as_ref().map(|t| t.id.clone()),
            Err(_) => Some(new_record_id.clone()),
        };
        if let Some(revoke_id) = revoke_id {
            let _ = store.mutate(|s| {
                let _ = revoke_join_token(&mut s.tokens, &revoke_id);
                Ok(())
            });
        }
    }
    // Record the outcome exactly as L-109 recorded creation's: the
    // native replacement keeps the same event id in every case, so
    // the stored ids never change here -- on failure the old event
    // still stands on the calendar with the old window, and the
    // record says `failed` + the typed reason rather than claiming
    // a sync that did not happen. For a series meeting (L-111), a
    // successful replacement records the occurrence bookkeeping for
    // the NEW window (an until-rule's count is recomputed at the
    // new start) with the replacement's carriage verdict; on
    // failure the previous counts stand, since they describe the
    // old occurrence set that is still mirrored.
    let _ = store.mutate(|s| {
        if let Some(m) = s.meetings.iter_mut().find(|m| m.id == id && m.tenant == tenant) {
            match &outcome {
                Ok(carried) => match series_expected_occurrences(&candidate) {
                    Some(expected) => record_series_mirror(m, expected, *carried),
                    None => {
                        m.calendar_sync = CalendarSyncState::Synced;
                        m.calendar_sync_error = None;
                    }
                },
                Err(e) => {
                    m.calendar_sync = CalendarSyncState::Failed;
                    m.calendar_sync_error = Some(e.code());
                }
            }
        }
        Ok(())
    });
    if let Some(m) = store.read(|s| find_meeting(s, id, &tenant)) {
        body = meeting_json(&m);
    }
    if outcome.is_ok() {
        if let Some((_, link)) = &reissued {
            body["join_link"] = json!(link);
        }
    }
    Response::json(200, body)
}

fn delete_meeting(store: &Shared, config: &MeetConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    // Cancellation symmetry (T-6, L-109): a meeting with a mirrored
    // calendar event attempts that event's deletion through the seam
    // BEFORE the meeting record goes, with the same honesty as
    // creation -- the outcome rides this response, and a calendar
    // failure never blocks the deletion. A meeting that was never
    // synced has nothing to delete there.
    let existing = store.read(|s| find_meeting(s, id, &tenant));
    let existing = match existing {
        Some(m) => m,
        None => return typed_response(404, "meeting_not_found", "meeting not found"),
    };
    let (cal_sync, cal_error): (&str, Option<String>) =
        match (&existing.calendar_id, &existing.calendar_event_id) {
            (Some(calendar_id), Some(event_id)) => match &config.calendar {
                Some(client) => {
                    let bearer = request.bearer_token().unwrap_or_default().to_string();
                    match client.delete_event(&bearer, calendar_id, event_id) {
                        Ok(()) => ("deleted", None),
                        Err(e) => ("failed", Some(e.code())),
                    }
                }
                None => (CalendarSyncState::NotWired.as_str(), None),
            },
            _ => (CalendarSyncState::NotWired.as_str(), None),
        };
    let event_id = existing.calendar_event_id.clone();
    let result = store.mutate(|s| {
        let before = s.meetings.len();
        s.meetings.retain(|m| !(m.id == id && m.tenant == tenant));
        if s.meetings.len() == before {
            return Err(PlatformError::not_found("meeting not found"));
        }
        s.participants.retain(|p| p.meeting_id != id);
        s.tokens.retain(|t| t.meeting_id != id);
        s.recordings.retain(|r| r.meeting_id != id);
        s.tracks.retain(|t| t.meeting_id != id);
        s.chat_envelopes.retain(|e| e.meeting_id != id);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(
            200,
            json!({
                "deleted": true,
                "id": id,
                "calendar_event_id": event_id,
                "calendar_sync": cal_sync,
                "calendar_sync_error": cal_error,
            }),
        ),
        Err(e) if e.status == 404 => typed_response(404, "meeting_not_found", "meeting not found"),
        Err(e) => Response::from_error(&e),
    }
}

fn set_lock(store: &Shared, config: &MeetConfig, request: &Request, id: &str, locked: bool) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let result = store.mutate(|s| {
        let m = s
            .meetings
            .iter_mut()
            .find(|m| m.id == id && m.tenant == tenant)
            .ok_or_else(|| PlatformError::not_found("meeting not found"))?;
        m.locked = locked;
        Ok(meeting_json(m))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => typed_response(404, "meeting_not_found", "meeting not found"),
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// Meeting start / end (active-meeting limiter, T-7 / L-104)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct LifecycleBody {
    #[serde(default)]
    tenant: Option<String>,
}

fn lifecycle_tenant(request: &Request) -> String {
    let body: LifecycleBody = if request.body.is_empty() {
        LifecycleBody::default()
    } else {
        request.json_body().unwrap_or_default()
    };
    body.tenant.unwrap_or_else(|| tenant_param(request))
}

/// Shared start/end handler. `starting` selects the transition.
/// The active-meeting cap is checked in a read phase before the
/// mutation (the same two-phase shape as the join flow), so a
/// rejected start returns the distinct typed cap error and leaves
/// the meeting `Scheduled`.
fn meeting_lifecycle(
    store: &Shared,
    config: &MeetConfig,
    request: &Request,
    id: &str,
    starting: bool,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = lifecycle_tenant(request);
    let now = now_unix();
    // Phase 1 (read): resolve the meeting, validate the transition,
    // and -- for a start -- enforce the organizer's active cap.
    let precheck = store.read(|s| {
        let meeting = match find_meeting(s, id, &tenant) {
            Some(m) => m,
            None => return Err(typed_response(404, "meeting_not_found", "meeting not found")),
        };
        if starting {
            if meeting.state != il_meet_core::MeetingState::Scheduled {
                return Err(meet_error_response(&MeetError::IllegalTransition {
                    from: meeting.state.as_str().to_string(),
                    action: "start_meeting".to_string(),
                }));
            }
            if let Err(e) = check_active_meeting_cap(
                &config.caps,
                &s.meetings,
                &tenant,
                &meeting.organizer,
                Some(&meeting.id),
            ) {
                return Err(meet_error_response(&e));
            }
        } else if meeting.state != il_meet_core::MeetingState::Active {
            return Err(meet_error_response(&MeetError::IllegalTransition {
                from: meeting.state.as_str().to_string(),
                action: "end_meeting".to_string(),
            }));
        }
        Ok(())
    });
    if let Err(resp) = precheck {
        return resp;
    }
    // Phase 2 (mutate): apply the core transition.
    let result = store.mutate(|s| {
        let m = s
            .meetings
            .iter_mut()
            .find(|m| m.id == id && m.tenant == tenant)
            .ok_or_else(|| PlatformError::not_found("meeting not found"))?;
        let outcome = if starting { m.start(now) } else { m.end(now) };
        outcome.map_err(|e| PlatformError::new(meet_error_status(&e), e.to_string()))?;
        Ok(meeting_json(m))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => typed_response(404, "meeting_not_found", "meeting not found"),
        Err(e) if e.status == 409 => typed_response(409, "illegal_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// Join tokens + join flow
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct IssueTokenRequest {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    ttl_secs: Option<i64>,
    #[serde(default)]
    tenant: Option<String>,
}

fn issue_token(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: IssueTokenRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let role = match req.role.as_deref() {
        Some(raw) => match parse_role(raw) {
            Some(r) => r,
            None => return typed_response(400, "bad_role", "role must be Guest, Participant or CoHost"),
        },
        None => Role::Guest,
    };
    let meeting = match store.read(|s| find_meeting(s, meeting_id, &tenant)) {
        Some(m) => m,
        None => return typed_response(404, "meeting_not_found", "meeting not found"),
    };
    let (record, raw) = match issue_join_token(&meeting, role, req.ttl_secs.unwrap_or(3600), now_unix()) {
        Ok(v) => v,
        Err(e) => return meet_error_response(&e),
    };
    let body = json!({
        "token": raw,
        "token_id": record.id,
        "meeting_id": record.meeting_id,
        "tenant_id": record.tenant,
        "role": role_str(record.role),
        "expires_at": record.expires_at,
    });
    match store.mutate(|s| {
        s.tokens.push(record);
        Ok(())
    }) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct JoinRequest {
    display_name: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    password: Option<String>,
    /// Identity of the joiner; equal to the meeting organizer means
    /// this joiner is the host (waiting-room bypass).
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn join_meeting(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    // Deliberately NOT Bearer-gated: guests join with a capability
    // token or the meeting password (T-2, no account needed).
    let req: JoinRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.display_name.trim().is_empty() {
        return typed_response(400, "bad_request", "a display_name is required");
    }
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let now = now_unix();
    // Phase 1 (read): resolve the meeting and the presented credential.
    let resolved = store.read(|s| {
        let meeting = match find_meeting(s, meeting_id, &tenant) {
            Some(m) => m,
            None => return Err(typed_response(404, "meeting_not_found", "meeting not found")),
        };
        let mut role = Role::Guest;
        let mut token_id: Option<String> = None;
        if let Some(raw) = &req.token {
            match validate_join_token(&s.tokens, raw, meeting_id, now) {
                Ok(record) => {
                    role = record.role;
                    token_id = Some(record.id.clone());
                }
                Err(e) => return Err(meet_error_response(&e)),
            }
        } else if meeting.password_hash.is_some() {
            if let Err(e) = meeting.verify_password(req.password.as_deref()) {
                return Err(meet_error_response(&e));
            }
            role = Role::Participant;
        }
        Ok((meeting, role, token_id))
    });
    let (meeting, role, token_id) = match resolved {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let is_host = req.identity.as_deref() == Some(meeting.organizer.as_str());
    if meeting.locked && !is_host && role != Role::CoHost {
        return meet_error_response(&MeetError::MeetingLocked);
    }
    // Pre-checks (read phase): a denied participant presenting the
    // same token, and the plan participant cap. The deny path revokes
    // the token, so the denied check normally fires as TokenRevoked
    // in validation above; this is the belt-and-braces arm.
    let precheck = store.read(|s| {
        if let Some(tid) = &token_id {
            if let Some(existing) = s
                .participants
                .iter()
                .find(|p| p.meeting_id == meeting_id && p.token_id.as_deref() == Some(tid.as_str()))
            {
                if existing.state == ParticipantState::Denied {
                    return Err(MeetError::ParticipantDenied);
                }
            }
        }
        let admitted = s
            .participants
            .iter()
            .filter(|p| p.meeting_id == meeting_id && p.state == ParticipantState::Admitted)
            .count();
        Ok(admitted)
    });
    let admitted = match precheck {
        Ok(n) => n,
        Err(e) => return meet_error_response(&e),
    };
    let mut participant = match Participant::invited(&meeting, &req.display_name, role, is_host, token_id.clone()) {
        Ok(p) => p,
        Err(e) => return meet_error_response(&e),
    };
    let state = match participant.request_join(&meeting, now) {
        Ok(st) => st,
        Err(e) => return meet_error_response(&e),
    };
    if state == ParticipantState::Admitted {
        if let Err(e) = check_participant_cap(&config.caps, admitted) {
            return meet_error_response(&e);
        }
    }
    let body = participant_json(&participant);
    match store.mutate(|s| {
        s.participants.push(participant);
        Ok(())
    }) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn meet_error_status(err: &MeetError) -> u16 {
    match err {
        MeetError::Validation(_) | MeetError::InvalidRecurrence(_) => 400,
        MeetError::NotFound(_) => 404,
        MeetError::IllegalTransition { .. } | MeetError::IllegalRecordingTransition(_)
        | MeetError::TrackNotLive(_) | MeetError::ChatOutOfOrder { .. }
        | MeetError::ChatEpochMismatch { .. } => 409,
        MeetError::TokenInvalid | MeetError::TokenExpired | MeetError::TokenRevoked
        | MeetError::PasswordRequired => 401,
        MeetError::TokenWrongMeeting | MeetError::WrongPassword | MeetError::ParticipantDenied
        | MeetError::MeetingLocked | MeetError::RecordingDisabled | MeetError::HostOnly
        | MeetError::NotAdmitted | MeetError::NotTrackPublisher
        | MeetError::ChatRequiresPassword | MeetError::ChatAuthenticationFailed => 403,
        MeetError::ParticipantCapReached | MeetError::LinkLimitReached
        | MeetError::ActiveMeetingLimitReached => 409,
        MeetError::ChatCrypto(_) => 500,
    }
}

// ---------------------------------------------------------------------------
// Participant actions
// ---------------------------------------------------------------------------

fn list_participants(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        if find_meeting(s, meeting_id, &tenant).is_none() {
            return typed_response(404, "meeting_not_found", "meeting not found");
        }
        let parts: Vec<Value> = s
            .participants
            .iter()
            .filter(|p| p.meeting_id == meeting_id && p.tenant == tenant)
            .map(participant_json)
            .collect();
        Response::json(200, json!(parts))
    })
}

fn participant_action(
    store: &Shared,
    config: &MeetConfig,
    request: &Request,
    meeting_id: &str,
    participant_id: &str,
    action: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    #[derive(Deserialize, Default)]
    struct ActionBody {
        #[serde(default)]
        tenant: Option<String>,
        #[serde(default)]
        muted: Option<bool>,
    }
    let body: ActionBody = if request.body.is_empty() {
        ActionBody::default()
    } else {
        match request.json_body() {
            Ok(b) => b,
            Err(e) => return Response::from_error(&e),
        }
    };
    let tenant = body.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let now = now_unix();
    let result = store.mutate(|s| {
        if find_meeting(s, meeting_id, &tenant).is_none() {
            return Err(PlatformError::not_found("meeting not found"));
        }
        let idx = s
            .participants
            .iter()
            .position(|p| p.id == participant_id && p.meeting_id == meeting_id && p.tenant == tenant)
            .ok_or_else(|| PlatformError::not_found("participant not found"))?;
        let mut token_to_revoke: Option<String> = None;
        {
            let p = &mut s.participants[idx];
            let outcome = match action {
                "admit" => p.admit(now),
                "deny" => {
                    let r = p.deny();
                    if r.is_ok() {
                        token_to_revoke = p.token_id.clone();
                    }
                    r
                }
                "leave" => p.leave(now),
                "remove" => p.remove(now),
                "mute" => {
                    p.muted = body.muted.unwrap_or(true);
                    Ok(())
                }
                _ => Err(MeetError::Validation(format!("unknown action {action}"))),
            };
            outcome.map_err(|e| PlatformError::new(meet_error_status(&e), e.to_string()))?;
        }
        // Deny revokes the participant's join token, so the same
        // token cannot be used to re-request (core rule, service arm).
        if let Some(tid) = token_to_revoke {
            let _ = revoke_join_token(&mut s.tokens, &tid);
        }
        // Media-plane effects of the host controls (L-157): the
        // participant-level mute also host-mutes that participant's
        // live tracks (the relay stops serving their frames), and a
        // removal ends the removed participant's tracks AND bumps
        // the meeting's membership epoch (chat envelopes sealed
        // under the prior epoch no longer open -- see il-meet-core).
        if action == "mute" && body.muted.unwrap_or(true) {
            for t in s
                .tracks
                .iter_mut()
                .filter(|t| t.meeting_id == meeting_id && t.publisher == participant_id)
            {
                let _ = t.mute_by_host();
            }
        }
        if action == "remove" {
            for t in s
                .tracks
                .iter_mut()
                .filter(|t| t.meeting_id == meeting_id && t.publisher == participant_id)
            {
                let _ = t.end();
            }
            if let Some(m) = s
                .meetings
                .iter_mut()
                .find(|m| m.id == meeting_id && m.tenant == tenant)
            {
                m.record_participant_removal();
            }
        }
        Ok(participant_json(&s.participants[idx]))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            if e.message.contains("participant") {
                typed_response(404, "participant_not_found", "participant not found")
            } else {
                typed_response(404, "meeting_not_found", "meeting not found")
            }
        }
        Err(e) if e.status == 409 => typed_response(409, "illegal_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// Recording records
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct StartRecordingRequest {
    #[serde(default)]
    requested_by: Option<String>,
    #[serde(default)]
    host_initiated: Option<bool>,
    #[serde(default)]
    announced: Option<bool>,
    #[serde(default)]
    participants_consented: Option<bool>,
    #[serde(default)]
    tenant: Option<String>,
}

fn start_recording(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: StartRecordingRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let meeting = match store.read(|s| find_meeting(s, meeting_id, &tenant)) {
        Some(m) => m,
        None => return typed_response(404, "meeting_not_found", "meeting not found"),
    };
    let consent = ConsentFlags {
        host_initiated: req.host_initiated.unwrap_or(true),
        announced: req.announced.unwrap_or(false),
        participants_consented: req.participants_consented.unwrap_or(false),
    };
    let recording = match Recording::start(&meeting, req.requested_by.as_deref(), consent, now_unix()) {
        Ok(r) => r,
        Err(e) => return meet_error_response(&e),
    };
    let body = recording_json(&recording);
    let stored = recording;
    match store.mutate(|s| {
        s.recordings.push(stored);
        Ok(())
    }) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct StopRecordingRequest {
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    blob_ref: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
}

fn stop_recording(
    store: &Shared,
    config: &MeetConfig,
    request: &Request,
    meeting_id: &str,
    recording_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: StopRecordingRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let result = store.mutate(|s| {
        if find_meeting(s, meeting_id, &tenant).is_none() {
            return Err(PlatformError::not_found("meeting not found"));
        }
        let rec = s
            .recordings
            .iter_mut()
            .find(|r| r.id == recording_id && r.meeting_id == meeting_id && r.tenant == tenant)
            .ok_or_else(|| PlatformError::not_found("recording not found"))?;
        rec.stop(req.size_bytes, req.blob_ref.clone(), now_unix())
            .map_err(|e| PlatformError::new(meet_error_status(&e), e.to_string()))?;
        Ok(recording_json(rec))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            if e.message.contains("recording") {
                typed_response(404, "recording_not_found", "recording not found")
            } else {
                typed_response(404, "meeting_not_found", "meeting not found")
            }
        }
        Err(e) if e.status == 409 => typed_response(409, "illegal_recording_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

fn list_recordings(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    store.read(|s| {
        if find_meeting(s, meeting_id, &tenant).is_none() {
            return typed_response(404, "meeting_not_found", "meeting not found");
        }
        let recs: Vec<Value> = s
            .recordings
            .iter()
            .filter(|r| r.meeting_id == meeting_id && r.tenant == tenant)
            .map(recording_json)
            .collect();
        Response::json(200, json!(recs))
    })
}

// ---------------------------------------------------------------------------
// Media plane (T-1/T-4 slice, L-157): SFU-style relay of opaque frames
//
// Authorization model for every endpoint in this section: the
// caller names a participant of the meeting, and that participant
// must be Admitted -- a waiting-room, invited, denied or left
// participant, and any non-member, is refused typed
// (`not_admitted`). Frame payloads are opaque ciphertext by
// contract and are relayed byte-verbatim (hex on the wire).
// ---------------------------------------------------------------------------

fn track_json(t: &MediaTrack) -> Value {
    json!({
        "id": t.id,
        "meeting_id": t.meeting_id,
        "tenant_id": t.tenant,
        "publisher": t.publisher,
        "kind": t.kind.as_str(),
        "state": t.state.as_str(),
        "retained_frames": t.frames.len(),
        "first_retained_seq": t.frames.first().map(|f| f.seq),
        "last_seq": t.frames.last().map(|f| f.seq),
        "created_at": t.created_at,
    })
}

fn frame_json(f: &MediaFrame) -> Value {
    json!({
        "track_id": f.track_id,
        "seq": f.seq,
        "timestamp_ms": f.timestamp_ms,
        "payload_hex": hex_encode_pub(&f.payload),
    })
}

fn chat_json(e: &ChatEnvelope) -> Value {
    json!({
        "meeting_id": e.meeting_id,
        "sender": e.sender,
        "epoch": e.epoch,
        "counter": e.counter,
        "ciphertext_hex": hex_encode_pub(&e.ciphertext),
    })
}

/// Resolve `(meeting, participant)` and require the participant to
/// be Admitted to the meeting. Tenant isolation is by 404, as
/// everywhere in this service; a non-Admitted participant is the
/// typed `not_admitted` refusal.
fn require_admitted(
    s: &Store,
    meeting_id: &str,
    tenant: &str,
    participant_id: &str,
) -> std::result::Result<(Meeting, Participant), Response> {
    let meeting = match find_meeting(s, meeting_id, tenant) {
        Some(m) => m,
        None => return Err(typed_response(404, "meeting_not_found", "meeting not found")),
    };
    let participant = match s
        .participants
        .iter()
        .find(|p| p.id == participant_id && p.meeting_id == meeting_id && p.tenant == tenant)
    {
        Some(p) => p.clone(),
        None => {
            return Err(typed_response(404, "participant_not_found", "participant not found"))
        }
    };
    if participant.state != ParticipantState::Admitted {
        return Err(meet_error_response(&MeetError::NotAdmitted));
    }
    Ok((meeting, participant))
}

#[derive(Deserialize)]
struct PublishTrackRequest {
    participant_id: String,
    kind: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn publish_track(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PublishTrackRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let kind = match MediaTrackKind::parse(&req.kind) {
        Some(k) => k,
        None => {
            return typed_response(
                400,
                "bad_track_kind",
                "kind must be Audio, Video or ScreenShare",
            )
        }
    };
    let resolved = store.read(|s| require_admitted(s, meeting_id, &tenant, &req.participant_id));
    let (meeting, participant) = match resolved {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let track = match MediaTrack::publish(&meeting, &participant, kind, now_unix()) {
        Ok(t) => t,
        Err(e) => return meet_error_response(&e),
    };
    let body = track_json(&track);
    match store.mutate(|s| {
        s.tracks.push(track);
        Ok(())
    }) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_tracks(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let participant_id = match query_param(&request.query, "participant_id") {
        Some(p) => p,
        None => {
            return typed_response(400, "bad_request", "a participant_id query parameter is required")
        }
    };
    store.read(|s| {
        if let Err(resp) = require_admitted(s, meeting_id, &tenant, &participant_id) {
            return resp;
        }
        let tracks: Vec<Value> = s
            .tracks
            .iter()
            .filter(|t| t.meeting_id == meeting_id && t.tenant == tenant)
            .map(track_json)
            .collect();
        Response::json(200, json!(tracks))
    })
}

#[derive(Deserialize)]
struct TrackActorRequest {
    participant_id: String,
    #[serde(default)]
    tenant: Option<String>,
}

/// Shared end/mute handler. `muting` selects the host mute; ending
/// is allowed for the track's publisher or a host participant,
/// muting is host-only.
fn track_actor_action(
    store: &Shared,
    config: &MeetConfig,
    request: &Request,
    meeting_id: &str,
    track_id: &str,
    muting: bool,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TrackActorRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let result = store.mutate(|s| {
        let (_, actor) = require_admitted(s, meeting_id, &tenant, &req.participant_id)
            .map_err(|r| PlatformError::new(r.status, "actor not admitted".to_string()))?;
        let track = s
            .tracks
            .iter_mut()
            .find(|t| t.id == track_id && t.meeting_id == meeting_id && t.tenant == tenant)
            .ok_or_else(|| PlatformError::not_found("track not found"))?;
        if muting {
            if !actor.is_host {
                return Err(PlatformError::new(
                    meet_error_status(&MeetError::HostOnly),
                    MeetError::HostOnly.to_string(),
                ));
            }
            track
                .mute_by_host()
                .map_err(|e| PlatformError::new(meet_error_status(&e), e.to_string()))?;
        } else {
            if actor.id != track.publisher && !actor.is_host {
                return Err(PlatformError::new(
                    meet_error_status(&MeetError::NotTrackPublisher),
                    MeetError::NotTrackPublisher.to_string(),
                ));
            }
            track
                .end()
                .map_err(|e| PlatformError::new(meet_error_status(&e), e.to_string()))?;
        }
        Ok(track_json(track))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.message == "actor not admitted" => {
            // Distinguish a missing actor from a non-admitted one
            // with the read-side typed responses.
            store.read(|s| match require_admitted(s, meeting_id, &tenant, &req.participant_id) {
                Err(resp) => resp,
                Ok(_) => typed_response(403, "not_admitted", "participant is not admitted"),
            })
        }
        Err(e) if e.status == 404 => {
            if e.message.contains("track") {
                typed_response(404, "track_not_found", "track not found")
            } else {
                typed_response(404, "meeting_not_found", "meeting not found")
            }
        }
        Err(e) if e.status == 403 => {
            if e.message == MeetError::HostOnly.to_string() {
                typed_response(403, "host_only", &e.message)
            } else {
                typed_response(403, "not_track_publisher", &e.message)
            }
        }
        Err(e) if e.status == 409 => typed_response(409, "illegal_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct PublishFrameRequest {
    participant_id: String,
    seq: u64,
    timestamp_ms: i64,
    payload_hex: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn publish_frame(
    store: &Shared,
    config: &MeetConfig,
    request: &Request,
    meeting_id: &str,
    track_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PublishFrameRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let payload = match hex_decode(&req.payload_hex) {
        Ok(p) => p,
        Err(e) => return meet_error_response(&e),
    };
    let result = store.mutate(|s| {
        let (_, actor) = require_admitted(s, meeting_id, &tenant, &req.participant_id)
            .map_err(|r| PlatformError::new(r.status, "actor not admitted".to_string()))?;
        let track = s
            .tracks
            .iter_mut()
            .find(|t| t.id == track_id && t.meeting_id == meeting_id && t.tenant == tenant)
            .ok_or_else(|| PlatformError::not_found("track not found"))?;
        if actor.id != track.publisher {
            return Err(PlatformError::new(
                meet_error_status(&MeetError::NotTrackPublisher),
                MeetError::NotTrackPublisher.to_string(),
            ));
        }
        let frame = MediaFrame {
            track_id: track_id.to_string(),
            seq: req.seq,
            timestamp_ms: req.timestamp_ms,
            payload,
        };
        track
            .push_frame(frame)
            .map_err(|e| PlatformError::new(meet_error_status(&e), e.to_string()))?;
        Ok(frame_json(track.frames.last().unwrap()))
    });
    match result {
        Ok(body) => Response::json(201, body),
        Err(e) if e.message == "actor not admitted" => store.read(|s| {
            match require_admitted(s, meeting_id, &tenant, &req.participant_id) {
                Err(resp) => resp,
                Ok(_) => typed_response(403, "not_admitted", "participant is not admitted"),
            }
        }),
        Err(e) if e.status == 404 => {
            if e.message.contains("track") {
                typed_response(404, "track_not_found", "track not found")
            } else {
                typed_response(404, "meeting_not_found", "meeting not found")
            }
        },
        Err(e) if e.status == 403 => typed_response(403, "not_track_publisher", &e.message),
        Err(e) if e.status == 409 => typed_response(409, "track_not_live", &e.message),
        Err(e) if e.status == 400 => typed_response(400, "validation", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

fn pull_frames(
    store: &Shared,
    config: &MeetConfig,
    request: &Request,
    meeting_id: &str,
    track_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let participant_id = match query_param(&request.query, "participant_id") {
        Some(p) => p,
        None => {
            return typed_response(400, "bad_request", "a participant_id query parameter is required")
        }
    };
    let after_seq: Option<u64> = match query_param(&request.query, "after_seq") {
        Some(raw) => match raw.parse() {
            Ok(n) => Some(n),
            Err(_) => return typed_response(400, "bad_request", "after_seq must be a number"),
        },
        None => None,
    };
    store.read(|s| {
        if let Err(resp) = require_admitted(s, meeting_id, &tenant, &participant_id) {
            return resp;
        }
        let track = match s
            .tracks
            .iter()
            .find(|t| t.id == track_id && t.meeting_id == meeting_id && t.tenant == tenant)
        {
            Some(t) => t,
            None => return typed_response(404, "track_not_found", "track not found"),
        };
        match track.frames_after(after_seq) {
            Ok(pull) => Response::json(
                200,
                json!({
                    "track_id": track.id,
                    "gap": pull.gap,
                    "first_available_seq": pull.first_available_seq,
                    "frames": pull.frames.iter().map(frame_json).collect::<Vec<Value>>(),
                }),
            ),
            Err(e) => meet_error_response(&e),
        }
    })
}

// ---------------------------------------------------------------------------
// E2EE chat relay (T-1 slice, L-157): ciphertext envelopes only
//
// The service never sees the meeting password or any key: the post
// body carries exactly {participant_id, epoch, counter,
// ciphertext_hex}. Passwordless meetings refuse typed on both
// endpoints (il-meet-core's require_chat_available).
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PostChatRequest {
    participant_id: String,
    epoch: u64,
    counter: u64,
    ciphertext_hex: String,
    #[serde(default)]
    tenant: Option<String>,
}

fn post_chat(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PostChatRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = req.tenant.clone().unwrap_or_else(|| tenant_param(request));
    let ciphertext = match hex_decode(&req.ciphertext_hex) {
        Ok(c) => c,
        Err(e) => return meet_error_response(&e),
    };
    if ciphertext.is_empty() {
        return meet_error_response(&MeetError::Validation(
            "ciphertext must not be empty".to_string(),
        ));
    }
    let resolved = store.read(|s| {
        let (meeting, _) = require_admitted(s, meeting_id, &tenant, &req.participant_id)?;
        meeting.require_chat_available().map_err(|e| meet_error_response(&e))?;
        if req.epoch != meeting.membership_epoch {
            return Err(meet_error_response(&MeetError::ChatEpochMismatch {
                expected: meeting.membership_epoch,
                got: req.epoch,
            }));
        }
        Ok(())
    });
    if let Err(resp) = resolved {
        return resp;
    }
    let envelope = ChatEnvelope {
        meeting_id: meeting_id.to_string(),
        sender: req.participant_id.clone(),
        epoch: req.epoch,
        counter: req.counter,
        ciphertext,
    };
    let body = chat_json(&envelope);
    match store.mutate(|s| {
        s.chat_envelopes.push(envelope);
        Ok(())
    }) {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn fetch_chat(store: &Shared, config: &MeetConfig, request: &Request, meeting_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = tenant_param(request);
    let participant_id = match query_param(&request.query, "participant_id") {
        Some(p) => p,
        None => {
            return typed_response(400, "bad_request", "a participant_id query parameter is required")
        }
    };
    store.read(|s| {
        let (meeting, _) = match require_admitted(s, meeting_id, &tenant, &participant_id) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        if let Err(e) = meeting.require_chat_available() {
            return meet_error_response(&e);
        }
        let envelopes: Vec<Value> = s
            .chat_envelopes
            .iter()
            .filter(|e| e.meeting_id == meeting_id)
            .map(chat_json)
            .collect();
        Response::json(200, json!(envelopes))
    })
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Meet</title></head>
<body>
<h1>Interstitium Meet</h1>
<p>Scheduling, rooms, join-by-link capability tokens, participant
lifecycle (waiting room, host controls), recording records, an
SFU-style relay of opaque media frames between admitted
participants, and ciphertext-only E2EE chat relay for
password-protected meetings. An Interstitium Labs product. This is
a media-plane relay model over HTTP: it is not WebRTC transport,
and the chat construction is not RFC 9420 MLS.</p>
</body>
</html>"#;

fn route(store: &Shared, config: &MeetConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-meet-service", "Interstitium Meet", env!("CARGO_PKG_VERSION")),
        ),
        ("POST", ["api", "v1", "rooms"]) => create_room(store, config, request),
        ("GET", ["api", "v1", "rooms"]) => list_rooms(store, config, request),
        ("GET", ["api", "v1", "rooms", id]) => get_room(store, config, request, id),
        ("POST", ["api", "v1", "meetings"]) => create_meeting(store, config, request),
        ("GET", ["api", "v1", "meetings"]) => list_meetings(store, config, request),
        ("GET", ["api", "v1", "meetings", id]) => get_meeting(store, config, request, id),
        ("PATCH", ["api", "v1", "meetings", id]) => patch_meeting(store, config, request, id),
        ("DELETE", ["api", "v1", "meetings", id]) => delete_meeting(store, config, request, id),
        ("POST", ["api", "v1", "meetings", id, "start"]) => {
            meeting_lifecycle(store, config, request, id, true)
        }
        ("POST", ["api", "v1", "meetings", id, "end"]) => {
            meeting_lifecycle(store, config, request, id, false)
        }
        ("POST", ["api", "v1", "meetings", id, "lock"]) => set_lock(store, config, request, id, true),
        ("POST", ["api", "v1", "meetings", id, "unlock"]) => set_lock(store, config, request, id, false),
        ("POST", ["api", "v1", "meetings", id, "join-tokens"]) => issue_token(store, config, request, id),
        ("POST", ["api", "v1", "meetings", id, "join"]) => join_meeting(store, config, request, id),
        ("GET", ["api", "v1", "meetings", id, "participants"]) => {
            list_participants(store, config, request, id)
        }
        ("POST", ["api", "v1", "meetings", id, "participants", pid, action]) => {
            participant_action(store, config, request, id, pid, action)
        }
        ("POST", ["api", "v1", "meetings", id, "recordings"]) => {
            start_recording(store, config, request, id)
        }
        ("GET", ["api", "v1", "meetings", id, "recordings"]) => {
            list_recordings(store, config, request, id)
        }
        ("POST", ["api", "v1", "meetings", id, "recordings", rid, "stop"]) => {
            stop_recording(store, config, request, id, rid)
        }
        ("POST", ["api", "v1", "meetings", id, "tracks"]) => {
            publish_track(store, config, request, id)
        }
        ("GET", ["api", "v1", "meetings", id, "tracks"]) => {
            list_tracks(store, config, request, id)
        }
        ("POST", ["api", "v1", "meetings", id, "tracks", tid, "end"]) => {
            track_actor_action(store, config, request, id, tid, false)
        }
        ("POST", ["api", "v1", "meetings", id, "tracks", tid, "mute"]) => {
            track_actor_action(store, config, request, id, tid, true)
        }
        ("POST", ["api", "v1", "meetings", id, "tracks", tid, "frames"]) => {
            publish_frame(store, config, request, id, tid)
        }
        ("GET", ["api", "v1", "meetings", id, "tracks", tid, "frames"]) => {
            pull_frames(store, config, request, id, tid)
        }
        ("POST", ["api", "v1", "meetings", id, "chat"]) => post_chat(store, config, request, id),
        ("GET", ["api", "v1", "meetings", id, "chat"]) => fetch_chat(store, config, request, id),
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: MeetConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Meet", "il-meet-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meeting_json_never_exposes_password_hash() {
        let m = Meeting::new(
            "t", "o", "x", 100, 200, None, None, None, Some("pw-value"), false,
            MeetingSettings::default(), 100,
        )
        .unwrap();
        let j = meeting_json(&m);
        assert_eq!(j["has_password"], true);
        let text = j.to_string();
        assert!(!text.contains("pw-value"));
        assert!(!text.contains(&m.password_hash.clone().unwrap()));
    }

    #[test]
    fn with_caps_configures_non_default_tier() {
        // Default posture stays the top tier (spec T-7); a lower
        // tier is configuration, via this constructor.
        assert_eq!(MeetConfig::new(ServiceAuth::new(&[], None)).caps, PlanCaps::top_tier());
        let free = MeetConfig::with_caps(ServiceAuth::new(&[], None), PlanCaps::free());
        assert_eq!(free.caps.new_links_per_day, Some(5));
        assert_eq!(free.caps.max_active_meetings, 1);
        // The two L-104 limiter errors are distinct, typed, and 409.
        assert_eq!(MeetError::LinkLimitReached.code(), "link_limit_reached");
        assert_eq!(MeetError::ActiveMeetingLimitReached.code(), "active_meeting_limit_reached");
        assert_eq!(meet_error_status(&MeetError::LinkLimitReached), 409);
        assert_eq!(meet_error_status(&MeetError::ActiveMeetingLimitReached), 409);
    }

    #[test]
    fn calendar_seam_typed_outcomes_and_link_form() {
        // The link is the existing join endpoint + the one token.
        assert_eq!(
            join_link("m-1", "rawtok"),
            "/api/v1/meetings/m-1/join?token=rawtok"
        );
        // Typed failure codes are the values stored on the record.
        assert_eq!(CalendarSyncError::Unreachable.code(), "calendar_unreachable");
        assert_eq!(
            CalendarSyncError::Malformed.code(),
            "calendar_malformed_response"
        );
        assert_eq!(
            CalendarSyncError::Rejected { status: 403, code: "forbidden".to_string() }.code(),
            "forbidden",
            "a rejection preserves the calendar service's own typed code"
        );
        // An empty address is the unwired seam; a bare host:port and
        // a full base URL both wire one.
        assert!(CalendarClient::new("").is_none());
        assert!(CalendarClient::new("  ").is_none());
        assert!(CalendarClient::new(DEFAULT_CALENDAR_SERVICE_ADDR).is_some());
        assert!(CalendarClient::new("http://127.0.0.1:8754").is_some());
        // Default config posture: constructors without a calendar
        // leave the seam unwired (from_env is the wired one).
        assert!(MeetConfig::new(ServiceAuth::new(&[], None)).calendar.is_none());
        let wired = MeetConfig::with_calendar(
            ServiceAuth::new(&[], None),
            PlanCaps::top_tier(),
            CalendarClient::new(DEFAULT_CALENDAR_SERVICE_ADDR),
        );
        assert!(wired.calendar.is_some());
    }

    #[test]
    fn pre_l109_meeting_records_load_with_not_wired_calendar_state() {
        // A meeting JSON persisted before the calendar fields
        // existed: every calendar field defaults, and the sync state
        // reads as the honest not-wired value, never as synced.
        let old = json!({
            "id": "m-old", "tenant": "t", "organizer": "o", "title": "x",
            "scheduled_start": 100, "scheduled_end": 200,
            "room_id": null, "series_id": null, "recurrence_note": null,
            "password_hash": null, "waiting_room": false, "locked": false,
            "settings": { "mute_on_entry": false, "recording_mode": "Manual" },
            "created_at": 100
        });
        let m: Meeting = serde_json::from_value(old).unwrap();
        assert_eq!(m.calendar_sync, CalendarSyncState::NotWired);
        assert_eq!(m.calendar_sync.as_str(), "not_wired_calendar_seam_only");
        assert_eq!(m.calendar_event_id, None);
        let view = meeting_json(&m);
        assert_eq!(view["calendar_sync"], "not_wired_calendar_seam_only");
        assert_eq!(view["calendar_event_id"], Value::Null);
    }

    #[test]
    fn pre_l111_meeting_records_load_as_one_off_with_no_occurrence_counts() {
        // A meeting JSON persisted before the L-111 fields existed:
        // no recurrence rule (a one-off), no occurrence bookkeeping,
        // and the API view says exactly that.
        let old = json!({
            "id": "m-old", "tenant": "t", "organizer": "o", "title": "x",
            "scheduled_start": 100, "scheduled_end": 200,
            "room_id": null, "series_id": null, "recurrence_note": null,
            "password_hash": null, "waiting_room": false, "locked": false,
            "settings": { "mute_on_entry": false, "recording_mode": "Manual" },
            "created_at": 100
        });
        let m: Meeting = serde_json::from_value(old).unwrap();
        assert_eq!(m.recurrence, None);
        assert_eq!(m.calendar_occurrences_expected, None);
        assert_eq!(m.calendar_occurrences_mirrored, None);
        let view = meeting_json(&m);
        assert_eq!(view["recurrence"], Value::Null);
        assert_eq!(view["calendar_occurrences_expected"], Value::Null);
        assert_eq!(view["calendar_occurrences_mirrored"], Value::Null);
    }

    #[test]
    fn role_and_mode_parsing() {
        assert_eq!(parse_role("Guest"), Some(Role::Guest));
        assert_eq!(parse_role("cohost"), Some(Role::CoHost));
        assert_eq!(parse_role("nope"), None);
        assert_eq!(parse_recording_mode("Auto"), Some(RecordingMode::Auto));
        assert_eq!(parse_recording_mode("nope"), None);
    }
}
