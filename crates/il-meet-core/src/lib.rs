//! `il-meet-core` -- Meet domain core: everything around the media.
//!
//! Implemented (Lane L-14, 2026-11-17), spec section 2.10, register G-T1,
//! rows T-1..T-7 (see the service crate for the per-row accounting):
//!
//! - **Scheduling** -- [`Meeting`]: a titled, tenant-scoped scheduled
//!   meeting with an organizer, a start/end window, an optional room,
//!   an optional meeting password stored ONLY as a SHA-256 hash, a
//!   waiting-room flag, a lock flag (host control), and settings
//!   (mute-on-entry, recording mode).
//! - **Recurrence (structured rule, L-111)** -- alongside the older
//!   `series_id` link and free-text `recurrence_note` (which stay,
//!   the note as free-text documentation), a meeting may carry a
//!   structured [`MeetingRecurrence`]: a Daily/Weekly frequency, an
//!   interval >= 1, and an end condition (an occurrence count OR an
//!   until-timestamp, never both -- the end is an enum, so the
//!   conflict is unrepresentable). Validation is typed
//!   ([`RecurrenceError`]): interval 0, count 0, and an until at or
//!   before the first occurrence start are all rejected, and so is
//!   any rule producing more than [`MAX_SERIES_OCCURRENCES`]
//!   occurrences -- the cap is a rejection, never a silent
//!   truncation. [`MeetingRecurrence::occurrences`] is the pure,
//!   deterministic occurrence computation (rule + first window ->
//!   the occurrence windows). The rule also renders as the RRULE
//!   string the calendar mirror carries
//!   ([`MeetingRecurrence::to_rrule_string`]): the calendar service
//!   owns recurrence natively in its own model, so the service
//!   layer mirrors a series as ONE calendar event carrying this
//!   rule plus the series' first window -- see `il-meet-service`.
//! - **Calendar sync state (T-6, L-109)** -- a meeting record carries
//!   the outcome of the service layer's attempt to mirror it into the
//!   suite calendar ([`CalendarSyncState`] plus the linked calendar /
//!   event ids and, on failure, a typed reason code). This core holds
//!   only the state vocabulary; the HTTP sync itself lives in
//!   `il-meet-service`. `NotWired` is the honest default: no calendar
//!   seam was configured, so no sync is claimed.
//! - **Rooms** -- [`Room`]: a persistent named space with its own id and
//!   default settings that meetings can point at.
//! - **Participant lifecycle** -- [`Participant`] state machine:
//!   Invited -> JoinRequested (waiting room) -> Admitted -> Left, with
//!   Denied as the host's refusal of a join request. Illegal moves are
//!   typed errors, never silent no-ops. A host bypasses the waiting
//!   room. A denied participant cannot re-request.
//! - **Join capability tokens** -- [`JoinToken`]: random 32-byte
//!   capability tokens, single-meeting scope, role-scoped
//!   (Guest | Participant | CoHost), with expiry and revocation. Only
//!   the SHA-256 hash of a token is ever stored; the raw token is
//!   returned to the caller exactly once at issue time.
//! - **Recording records** -- [`Recording`]: start/stop timestamps,
//!   optional size and an opaque blob reference, and consent flags.
//!   Records only: this crate holds no media bytes.
//! - **Plan caps as configuration (T-7 / Q-25)** -- [`PlanCaps`] presets
//!   for the Free, Visionary/Professional, Workspace Premium and
//!   account-less-hosted tiers. Duration and participant caps were
//!   enforced in L-14; L-104 adds the two remaining T-7 limiters:
//!   new-links-per-day (counted per organizer per UTC day) and
//!   concurrently-active meetings (counted per organizer), both as
//!   pure checks over meeting records with the current time passed
//!   in explicitly -- this crate never reads the system clock. The
//!   meeting lifecycle that "active" counts is [`MeetingState`]:
//!   Scheduled -> Active (via [`Meeting::start`]) -> Ended
//!   (via [`Meeting::end`]). These are service-layer limiters over
//!   records: they say nothing about real calls, of which there are
//!   none here.
//!
//! - **Media plane (T-1/T-4 slice, L-157)** -- [`MediaTrack`] /
//!   [`MediaFrame`]: an SFU-style relay model. A track is one
//!   Admitted participant's published Audio, Video or ScreenShare
//!   stream; frames carry an **opaque ciphertext payload by
//!   contract** (this crate never inspects, decrypts or transcodes
//!   a payload) and are relayed **byte-verbatim**. Per-track frame
//!   retention is bounded ([`MAX_FRAMES_PER_TRACK`], oldest evicted
//!   first; a pull that starts behind the retained window reports
//!   the gap as a typed signal on [`FramePull`]). Host mute moves a
//!   track to `MutedByHost` and the relay stops serving its frames;
//!   the host may end another participant's track, and a participant
//!   may end their own.
//! - **E2EE chat for password-protected meetings (T-1 slice,
//!   L-157)** -- [`MeetingChatKeys`] / [`ChatSender`] /
//!   [`ChatReceiver`] / [`ChatEnvelope`]: a **sender-key ratchet**.
//!   Clients derive the meeting content key from the meeting
//!   password via `il-crypto`'s Argon2id KDF under the distinct
//!   domain [`CHAT_CONTENT_KEY_DOMAIN`], with the meeting id bound
//!   into the KDF salt. The service holds only the meeting
//!   password's SHA-256 verifier, from which this key cannot be
//!   derived, and no key ever transits the service API. Each sender
//!   has an independent HKDF chain key; each message key is a
//!   one-way HKDF ratchet step off the chain (the chain advances and
//!   the prior chain key is dropped), sealed with AES-256-GCM AEAD
//!   under AAD = meeting id || sender || counter || membership
//!   epoch.
//!
//! ## Exact guarantees of the chat construction (L-157)
//!
//! - Confidentiality against the server and against
//!   non-participants: the service stores and returns ciphertext
//!   envelopes only; without the meeting password there is no way
//!   to derive the content key from anything the service holds.
//! - Per-message ratchet forward secrecy: once a sender's chain has
//!   advanced past message N, message N's key cannot be re-derived
//!   from the later chain state (the ratchet is one-way HKDF and
//!   the prior chain key is overwritten).
//! - Epoch binding: envelopes are AAD-bound to the meeting's
//!   membership epoch, which bumps on participant removal, so an
//!   envelope sealed under a prior epoch fails to open under a
//!   later epoch's context.
//!
//! ## Exact limitations (named remainders, never oversold)
//!
//! - **Post-removal secrecy is NOT guaranteed.** A removed
//!   participant who knew the meeting password can re-derive the
//!   content key and later epochs' chains. The epoch binding stops
//!   *old envelopes* being replayed into a new epoch; it does not
//!   evict a password-knowing ex-participant. Real group key
//!   agreement (RFC 9420 MLS) would fix this; **MLS is NOT built**
//!   and this construction is not MLS.
//! - **Passwordless meetings have NO E2EE chat.** There is no
//!   participant-held shared secret there (join tokens are
//!   server-issued, so token-derived keys would be server-derivable
//!   -- claiming E2EE would be false). Chat for a passwordless
//!   meeting is refused with the typed
//!   [`MeetError::ChatRequiresPassword`]; it is a named remainder,
//!   never a silent downgrade.
//! - **This is NOT WebRTC.** The media plane is a relay model over
//!   the service's HTTP surface: no ICE, no DTLS/SRTP, no browser
//!   interop, no real-time transport guarantees. WebRTC transport
//!   is a named remainder.
//! - **T-4 client DSP is NOT built:** background blur and noise
//!   reduction are client-side DSP and are named remainders. The
//!   ScreenShare *track kind* is built (it is just another relayed
//!   track).
//! - A participant reaching the `Admitted` state is the
//!   scheduling/lifecycle layer's admission; the media plane keys
//!   off that state for authorization, and nothing here claims a
//!   browser call connected.

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MeetError {
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("illegal participant transition: {from} -> {action}")]
    IllegalTransition { from: String, action: String },
    #[error("join token is invalid")]
    TokenInvalid,
    #[error("join token has expired")]
    TokenExpired,
    #[error("join token has been revoked")]
    TokenRevoked,
    #[error("join token was issued for a different meeting")]
    TokenWrongMeeting,
    #[error("a meeting password is required")]
    PasswordRequired,
    #[error("meeting password is incorrect")]
    WrongPassword,
    #[error("participant was denied and cannot re-request with this credential")]
    ParticipantDenied,
    #[error("meeting is locked by the host")]
    MeetingLocked,
    #[error("recording is disabled for this meeting")]
    RecordingDisabled,
    #[error("only the host may perform this action")]
    HostOnly,
    #[error("participant cap reached for this plan")]
    ParticipantCapReached,
    #[error("new link limit reached for this plan for today")]
    LinkLimitReached,
    #[error("active meeting limit reached for this plan")]
    ActiveMeetingLimitReached,
    #[error("illegal recording transition: {0}")]
    IllegalRecordingTransition(String),
    #[error("invalid recurrence: {0}")]
    InvalidRecurrence(#[from] RecurrenceError),
    #[error("participant is not admitted to this meeting")]
    NotAdmitted,
    #[error("media track is not live: {0}")]
    TrackNotLive(String),
    #[error("only the track's publisher may perform this action")]
    NotTrackPublisher,
    #[error("E2EE chat requires a password-protected meeting")]
    ChatRequiresPassword,
    #[error("chat envelope authentication failed")]
    ChatAuthenticationFailed,
    #[error("chat envelope out of order: expected counter {expected}, got {got}")]
    ChatOutOfOrder { expected: u64, got: u64 },
    #[error("chat envelope epoch {got} does not match the expected epoch {expected}")]
    ChatEpochMismatch { expected: u64, got: u64 },
    #[error("chat crypto failure: {0}")]
    ChatCrypto(String),
}

impl MeetError {
    /// Stable machine code for the service layer's `{error, code}` body.
    pub fn code(&self) -> &'static str {
        match self {
            MeetError::Validation(_) => "validation",
            MeetError::NotFound(_) => "not_found",
            MeetError::IllegalTransition { .. } => "illegal_transition",
            MeetError::TokenInvalid => "token_invalid",
            MeetError::TokenExpired => "token_expired",
            MeetError::TokenRevoked => "token_revoked",
            MeetError::TokenWrongMeeting => "token_wrong_meeting",
            MeetError::PasswordRequired => "password_required",
            MeetError::WrongPassword => "wrong_password",
            MeetError::ParticipantDenied => "participant_denied",
            MeetError::MeetingLocked => "meeting_locked",
            MeetError::RecordingDisabled => "recording_disabled",
            MeetError::HostOnly => "host_only",
            MeetError::ParticipantCapReached => "participant_cap_reached",
            MeetError::LinkLimitReached => "link_limit_reached",
            MeetError::ActiveMeetingLimitReached => "active_meeting_limit_reached",
            MeetError::IllegalRecordingTransition(_) => "illegal_recording_transition",
            MeetError::InvalidRecurrence(_) => "invalid_recurrence",
            MeetError::NotAdmitted => "not_admitted",
            MeetError::TrackNotLive(_) => "track_not_live",
            MeetError::NotTrackPublisher => "not_track_publisher",
            MeetError::ChatRequiresPassword => "chat_requires_password",
            MeetError::ChatAuthenticationFailed => "chat_authentication_failed",
            MeetError::ChatOutOfOrder { .. } => "chat_out_of_order",
            MeetError::ChatEpochMismatch { .. } => "chat_epoch_mismatch",
            MeetError::ChatCrypto(_) => "chat_crypto_failure",
        }
    }
}

pub type Result<T> = std::result::Result<T, MeetError>;

fn require_non_empty(field: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(MeetError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Hashing helpers
// ---------------------------------------------------------------------------

/// Hex SHA-256 of a string. Used for meeting passwords and join tokens:
/// only this digest is ever stored, never the raw value.
pub fn sha256_hex(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex_encode(&hasher.finalize())
}

/// Hash a meeting password for storage.
pub fn hash_password(password: &str) -> String {
    sha256_hex(password)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Lowercase hex encoding -- the wire form for opaque media-frame
/// payloads and chat ciphertexts on the service's HTTP surface
/// (L-157). Hex is used so no new encoding crate is needed; the
/// bytes it carries are opaque ciphertext by contract either way.
pub fn hex_encode_pub(bytes: &[u8]) -> String {
    hex_encode(bytes)
}

/// Decode a hex string (the inverse of [`hex_encode_pub`]). Odd
/// length or non-hex input is a typed validation error.
pub fn hex_decode(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 {
        return Err(MeetError::Validation("hex value must have even length".to_string()));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let s = std::str::from_utf8(pair)
            .map_err(|_| MeetError::Validation("invalid hex value".to_string()))?;
        let b = u8::from_str_radix(s, 16)
            .map_err(|_| MeetError::Validation("invalid hex value".to_string()))?;
        out.push(b);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Settings + plan caps (T-7 / Q-25: caps are plan data, not constants)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordingMode {
    Off,
    Manual,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeetingSettings {
    pub mute_on_entry: bool,
    pub recording_mode: RecordingMode,
}

impl Default for MeetingSettings {
    fn default() -> Self {
        MeetingSettings { mute_on_entry: false, recording_mode: RecordingMode::Manual }
    }
}

/// Plan-data caps (spec T-7, quirk Q-25). `None` means unlimited --
/// unlimited is modelled explicitly as `None`, never as a large
/// magic number.
///
/// The two L-104 limiters read two of these fields:
/// `new_links_per_day` (Free `Some(5)`; Visionary/Professional and
/// Workspace Premium `None` = unlimited links) and
/// `max_active_meetings` (Free 1; Visionary/Professional 2).
/// Workspace Premium defines no active-meeting number of its own in
/// the spec, so it follows the spec's stated posture -- "defaults
/// set to the top tier": `workspace_premium()` inherits the top
/// tier's 2 active meetings (and its unlimited links), overriding
/// only the 250-participant cap the spec does name for Premium.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCaps {
    pub max_participants: u32,
    pub max_duration_minutes: u32,
    pub max_active_meetings: u32,
    pub new_links_per_day: Option<u32>,
}

impl PlanCaps {
    /// Free: 5 new links/day, 50 participants, 60-min calls, 1 active.
    pub fn free() -> PlanCaps {
        PlanCaps { max_participants: 50, max_duration_minutes: 60, max_active_meetings: 1, new_links_per_day: Some(5) }
    }
    /// Visionary / Professional (the top tier; the service default):
    /// unlimited links, 100 participants, 24-h calls, 2 active.
    pub fn top_tier() -> PlanCaps {
        PlanCaps { max_participants: 100, max_duration_minutes: 24 * 60, max_active_meetings: 2, new_links_per_day: None }
    }
    /// Workspace Premium: 250 participants, otherwise the top tier.
    pub fn workspace_premium() -> PlanCaps {
        PlanCaps { max_participants: 250, ..PlanCaps::top_tier() }
    }
    /// A meeting hosted without any account caps at 4 participants (Q-25).
    pub fn accountless_host() -> PlanCaps {
        PlanCaps { max_participants: 4, ..PlanCaps::free() }
    }
}

// ---------------------------------------------------------------------------
// Room: a persistent named space with default settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Room {
    pub id: String,
    pub tenant: String,
    pub name: String,
    pub waiting_room: bool,
    pub settings: MeetingSettings,
    pub created_at: i64,
}

impl Room {
    pub fn new(tenant: &str, name: &str, waiting_room: bool, settings: MeetingSettings, now: i64) -> Result<Room> {
        require_non_empty("tenant", tenant)?;
        require_non_empty("name", name)?;
        Ok(Room {
            id: Uuid::new_v4().to_string(),
            tenant: tenant.to_string(),
            name: name.to_string(),
            waiting_room,
            settings,
            created_at: now,
        })
    }
}

// ---------------------------------------------------------------------------
// Meeting
// ---------------------------------------------------------------------------

/// Meeting lifecycle for the active-meeting limiter (T-7, L-104):
/// a meeting is `Scheduled` from creation, becomes `Active` when it
/// is started, and `Ended` when it ends. Only `Active` meetings
/// consume an organizer's active-meeting allowance. This is a
/// record lifecycle only -- starting a meeting here connects no
/// media (there is none in this crate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MeetingState {
    #[default]
    Scheduled,
    Active,
    Ended,
}

impl MeetingState {
    pub fn as_str(&self) -> &'static str {
        match self {
            MeetingState::Scheduled => "Scheduled",
            MeetingState::Active => "Active",
            MeetingState::Ended => "Ended",
        }
    }
}

/// Calendar sync state for a meeting record (T-6, L-109): the
/// service layer's honest record of what happened when it tried to
/// mirror this meeting into `il-calendar-service`. `NotWired` is the
/// default and means no calendar seam was configured -- it is never
/// presented as a synced state. `Failed` is always accompanied by a
/// typed reason code in [`Meeting::calendar_sync_error`]; a failed
/// sync never fails the meeting itself.
///
/// `Partial` (L-111) is the series state: the mirrored calendar
/// event exists but does NOT carry the series' recurrence, so only
/// part of the occurrence set is mirrored. It is recorded with the
/// occurrence counts in [`Meeting::calendar_occurrences_expected`]
/// / [`Meeting::calendar_occurrences_mirrored`] and a typed reason
/// in `calendar_sync_error` -- a partial set is never rounded up to
/// `Synced`: a series is `Synced` only when ALL of its occurrences
/// are mirrored (which, in the calendar's native recurrence model,
/// means the one mirrored event provably carries the rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CalendarSyncState {
    #[default]
    NotWired,
    Synced,
    Failed,
    Partial,
}

impl CalendarSyncState {
    pub fn as_str(&self) -> &'static str {
        match self {
            // The codebase's seam-naming style (cf. il-pass-service's
            // `not_wired_resolver_seam_only`): an unwired seam says so.
            CalendarSyncState::NotWired => "not_wired_calendar_seam_only",
            CalendarSyncState::Synced => "synced",
            CalendarSyncState::Failed => "failed",
            CalendarSyncState::Partial => "partial",
        }
    }
}

// ---------------------------------------------------------------------------
// Structured recurrence (T-6 series sync, L-111)
// ---------------------------------------------------------------------------

/// Hard cap on the number of occurrences one meeting series may
/// produce. A rule that would exceed it is REJECTED with
/// [`RecurrenceError::TooManyOccurrences`] -- never silently
/// truncated -- so a stored series' occurrence set is always the
/// complete set its rule describes.
pub const MAX_SERIES_OCCURRENCES: usize = 52;

/// How often a series repeats. Deliberately exactly the two
/// frequencies the meet product promises; the calendar mirror
/// renders them into the calendar's own recurrence model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecurrenceFreq {
    Daily,
    Weekly,
}

/// When a series ends: after exactly this many occurrences, or at
/// the last occurrence whose start is at or before this unix-second
/// timestamp (inclusive, the RRULE UNTIL semantics the calendar
/// model uses). An enum, so a rule can never carry both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecurrenceEnd {
    Count(u32),
    Until(i64),
}

/// A typed recurrence validation failure. Every variant is a rule
/// the caller must fix -- none is ever repaired silently.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecurrenceError {
    #[error("recurrence interval must be at least 1")]
    IntervalZero,
    #[error("recurrence count must be at least 1")]
    CountZero,
    #[error("recurrence until must be after the first occurrence start")]
    UntilNotAfterStart,
    #[error(
        "recurrence would produce {occurrences} occurrences, exceeding the series cap of {max}"
    )]
    TooManyOccurrences { occurrences: usize, max: usize },
}

/// A structured recurrence rule on a meeting (L-111), alongside the
/// meeting's `series_id` link and free-text `recurrence_note`. The
/// first occurrence is the meeting's own scheduled window; every
/// later occurrence is that window shifted by a whole number of
/// steps of `interval` days (Daily) or weeks (Weekly) -- all math
/// is in unix seconds on UTC days, matching the calendar model's
/// civil-date expansion for day/week steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeetingRecurrence {
    pub frequency: RecurrenceFreq,
    /// Step multiplier: every `interval`-th day / week. Must be >= 1.
    pub interval: u32,
    pub end: RecurrenceEnd,
}

impl MeetingRecurrence {
    /// Seconds between consecutive occurrence starts, for a valid
    /// (>= 1) interval; an interval of 0 is clamped to 1 here so the
    /// arithmetic below can never divide by zero -- validation
    /// rejects 0 before any of this is used.
    fn step_seconds(&self) -> i64 {
        let days: i64 = match self.frequency {
            RecurrenceFreq::Daily => 1,
            RecurrenceFreq::Weekly => 7,
        };
        days * SECONDS_PER_DAY * i64::from(self.interval.max(1))
    }

    /// The occurrence count this rule yields from `first_start`,
    /// computed arithmetically (no iteration), assuming the rule's
    /// shape checks in [`MeetingRecurrence::validate`] pass.
    fn raw_occurrence_count(&self, first_start: i64) -> usize {
        match self.end {
            RecurrenceEnd::Count(count) => count as usize,
            RecurrenceEnd::Until(until) => {
                // Occurrence starts are first_start + k*step for
                // k = 0,1,2,...; the count is the number of starts
                // <= until. i128 so an extreme until cannot overflow.
                let span = i128::from(until) - i128::from(first_start);
                let total = span / i128::from(self.step_seconds()) + 1;
                if total <= 0 {
                    0
                } else {
                    usize::try_from(total).unwrap_or(usize::MAX)
                }
            }
        }
    }

    /// Validate this rule for a series whose first occurrence starts
    /// at `first_start`: interval >= 1, count >= 1, an until strictly
    /// after the first start, and the occurrence total within
    /// [`MAX_SERIES_OCCURRENCES`].
    pub fn validate(&self, first_start: i64) -> std::result::Result<(), RecurrenceError> {
        if self.interval == 0 {
            return Err(RecurrenceError::IntervalZero);
        }
        match self.end {
            RecurrenceEnd::Count(0) => return Err(RecurrenceError::CountZero),
            RecurrenceEnd::Count(_) => {}
            RecurrenceEnd::Until(until) => {
                if until <= first_start {
                    return Err(RecurrenceError::UntilNotAfterStart);
                }
            }
        }
        let occurrences = self.raw_occurrence_count(first_start);
        if occurrences > MAX_SERIES_OCCURRENCES {
            return Err(RecurrenceError::TooManyOccurrences {
                occurrences,
                max: MAX_SERIES_OCCURRENCES,
            });
        }
        Ok(())
    }

    /// How many occurrences this rule yields from `first_start`,
    /// after full validation (including the series cap).
    pub fn occurrence_count(
        &self,
        first_start: i64,
    ) -> std::result::Result<usize, RecurrenceError> {
        self.validate(first_start)?;
        Ok(self.raw_occurrence_count(first_start))
    }

    /// The deterministic occurrence computation: rule + the first
    /// occurrence's window (`first_start`, `first_end`) -> every
    /// occurrence window, in chronological order. Pure: no clock, no
    /// state. The first window must be a valid window
    /// (`first_end > first_start`), as `Meeting` already guarantees
    /// for its own window.
    pub fn occurrences(
        &self,
        first_start: i64,
        first_end: i64,
    ) -> std::result::Result<Vec<(i64, i64)>, RecurrenceError> {
        let count = self.occurrence_count(first_start)?;
        let step = self.step_seconds();
        let duration = first_end - first_start;
        Ok((0..count)
            .map(|k| {
                let start = first_start + k as i64 * step;
                (start, start + duration)
            })
            .collect())
    }

    /// The RRULE string form of exactly this rule, in the canonical
    /// component order the calendar model emits (FREQ, INTERVAL when
    /// not 1, then COUNT or UNTIL): the form the meet service hands
    /// to `il-calendar-service`, whose core parses it into its own
    /// native `Recurrence` -- the mirror carries the rule in the
    /// calendar's model, not in a meet-side encoding.
    pub fn to_rrule_string(&self) -> String {
        let freq = match self.frequency {
            RecurrenceFreq::Daily => "DAILY",
            RecurrenceFreq::Weekly => "WEEKLY",
        };
        let mut out = format!("FREQ={freq}");
        if self.interval != 1 {
            out.push_str(&format!(";INTERVAL={}", self.interval));
        }
        match self.end {
            RecurrenceEnd::Count(count) => out.push_str(&format!(";COUNT={count}")),
            RecurrenceEnd::Until(until) => {
                out.push_str(&format!(";UNTIL={}", format_until_utc(until)))
            }
        }
        out
    }
}

/// Format a unix timestamp as `YYYYMMDDTHHMMSSZ` (UTC), the RRULE
/// UNTIL form. Civil-date conversion is the standard
/// days-from-civil inverse (Howard Hinnant's algorithm), the same
/// math the calendar core performs for its own UNTIL rendering.
fn format_until_utc(ts: i64) -> String {
    let days = ts.div_euclid(SECONDS_PER_DAY);
    let secs = ts.rem_euclid(SECONDS_PER_DAY);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// (year, month, day) for a count of days since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Meeting {
    pub id: String,
    pub tenant: String,
    pub organizer: String,
    pub title: String,
    pub scheduled_start: i64,
    pub scheduled_end: i64,
    /// Id of the `il-calendar-service` calendar holding the mirrored
    /// event, when one was created (T-6, L-109). `#[serde(default)]`
    /// so records persisted before this field existed load as `None`.
    #[serde(default)]
    pub calendar_id: Option<String>,
    /// Id of the mirrored calendar event, when one was created
    /// (T-6, L-109).
    #[serde(default)]
    pub calendar_event_id: Option<String>,
    /// Outcome of the last calendar sync attempt (T-6, L-109).
    #[serde(default)]
    pub calendar_sync: CalendarSyncState,
    /// Typed reason code for a `Failed` sync (e.g.
    /// `calendar_unreachable`) or a `Partial` series sync (L-111);
    /// `None` for a `Synced` / `NotWired` record.
    #[serde(default)]
    pub calendar_sync_error: Option<String>,
    /// Structured recurrence rule for a series meeting (L-111),
    /// alongside `series_id` / `recurrence_note`. `#[serde(default)]`
    /// so records persisted before this field existed load as `None`
    /// (a one-off meeting). Set via [`Meeting::set_recurrence`],
    /// which validates the rule against the meeting's window.
    #[serde(default)]
    pub recurrence: Option<MeetingRecurrence>,
    /// For a series meeting: how many occurrences the rule yields
    /// (the complete occurrence set). `None` for one-off meetings,
    /// whose sync bookkeeping needs no occurrence accounting.
    #[serde(default)]
    pub calendar_occurrences_expected: Option<u32>,
    /// For a series meeting: how many of the expected occurrences
    /// the last sync actually mirrored -- equal to
    /// `calendar_occurrences_expected` exactly when the series is
    /// `Synced`; less when `Partial` or `Failed`.
    #[serde(default)]
    pub calendar_occurrences_mirrored: Option<u32>,
    /// Lifecycle state (L-104). `#[serde(default)]` so meeting
    /// records persisted before this field existed load as
    /// `Scheduled`.
    #[serde(default)]
    pub state: MeetingState,
    #[serde(default)]
    pub started_at: Option<i64>,
    #[serde(default)]
    pub ended_at: Option<i64>,
    pub room_id: Option<String>,
    /// Link to a recurring series, if any. The structured rule, when
    /// one is set, lives in [`Meeting::recurrence`] (L-111); this
    /// link and the note below stay as the series' identity and its
    /// free-text documentation.
    pub series_id: Option<String>,
    pub recurrence_note: Option<String>,
    /// SHA-256 hex of the meeting password. The raw password is never
    /// stored anywhere.
    pub password_hash: Option<String>,
    /// Membership epoch (L-157): bumps by one on every host removal
    /// of a participant. Chat envelopes are AAD-bound to the epoch
    /// they were sealed under, so an envelope from a prior epoch
    /// fails to open after a removal. `#[serde(default)]` so records
    /// persisted before this field existed load as epoch 0. NOTE
    /// the documented limitation: this does NOT give post-removal
    /// secrecy against a removed participant who knew the password
    /// (see the crate docs) -- only MLS would.
    #[serde(default)]
    pub membership_epoch: u64,
    pub waiting_room: bool,
    pub locked: bool,
    pub settings: MeetingSettings,
    pub created_at: i64,
}

impl Meeting {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tenant: &str,
        organizer: &str,
        title: &str,
        scheduled_start: i64,
        scheduled_end: i64,
        room_id: Option<String>,
        series_id: Option<String>,
        recurrence_note: Option<String>,
        password: Option<&str>,
        waiting_room: bool,
        settings: MeetingSettings,
        now: i64,
    ) -> Result<Meeting> {
        require_non_empty("tenant", tenant)?;
        require_non_empty("organizer", organizer)?;
        require_non_empty("title", title)?;
        if scheduled_end <= scheduled_start {
            return Err(MeetError::Validation("scheduled_end must be after scheduled_start".to_string()));
        }
        Ok(Meeting {
            id: Uuid::new_v4().to_string(),
            tenant: tenant.to_string(),
            organizer: organizer.to_string(),
            title: title.to_string(),
            scheduled_start,
            scheduled_end,
            room_id,
            series_id,
            recurrence_note,
            password_hash: password.filter(|p| !p.is_empty()).map(hash_password),
            membership_epoch: 0,
            waiting_room,
            locked: false,
            settings,
            created_at: now,
            state: MeetingState::Scheduled,
            started_at: None,
            ended_at: None,
            calendar_id: None,
            calendar_event_id: None,
            calendar_sync: CalendarSyncState::NotWired,
            calendar_sync_error: None,
            recurrence: None,
            calendar_occurrences_expected: None,
            calendar_occurrences_mirrored: None,
        })
    }

    /// Attach a structured recurrence rule to this meeting (L-111),
    /// validated against the meeting's own scheduled window: an
    /// invalid rule is a typed [`MeetError::InvalidRecurrence`] and
    /// leaves the meeting unchanged.
    pub fn set_recurrence(&mut self, recurrence: MeetingRecurrence) -> Result<()> {
        recurrence.validate(self.scheduled_start)?;
        self.recurrence = Some(recurrence);
        Ok(())
    }

    /// This meeting's occurrence windows: the full series set when
    /// a recurrence rule is attached, or the meeting's own single
    /// window when it is a one-off.
    pub fn occurrence_windows(&self) -> Result<Vec<(i64, i64)>> {
        match &self.recurrence {
            Some(rule) => rule
                .occurrences(self.scheduled_start, self.scheduled_end)
                .map_err(MeetError::from),
            None => Ok(vec![(self.scheduled_start, self.scheduled_end)]),
        }
    }

    pub fn is_active(&self) -> bool {
        self.state == MeetingState::Active
    }

    /// Scheduled -> Active. Starting an already-active or ended
    /// meeting is a typed illegal-transition error, in the same
    /// style as the participant lifecycle.
    pub fn start(&mut self, now: i64) -> Result<()> {
        match self.state {
            MeetingState::Scheduled => {
                self.state = MeetingState::Active;
                self.started_at = Some(now);
                Ok(())
            }
            other => Err(MeetError::IllegalTransition {
                from: other.as_str().to_string(),
                action: "start_meeting".to_string(),
            }),
        }
    }

    /// Active -> Ended, freeing the organizer's active-meeting slot.
    pub fn end(&mut self, now: i64) -> Result<()> {
        match self.state {
            MeetingState::Active => {
                if let Some(started) = self.started_at {
                    if now < started {
                        return Err(MeetError::Validation(
                            "ended_at must not precede started_at".to_string(),
                        ));
                    }
                }
                self.state = MeetingState::Ended;
                self.ended_at = Some(now);
                Ok(())
            }
            other => Err(MeetError::IllegalTransition {
                from: other.as_str().to_string(),
                action: "end_meeting".to_string(),
            }),
        }
    }

    /// Record a host removal of a participant: the membership
    /// epoch bumps by one, so chat envelopes sealed under the prior
    /// epoch no longer open (L-157; see the crate docs for the
    /// exact, limited guarantee this gives).
    pub fn record_participant_removal(&mut self) {
        self.membership_epoch += 1;
    }

    /// Whether E2EE chat is available for this meeting at all:
    /// password-protected meetings only (L-157). A passwordless
    /// meeting has no participant-held shared secret, so chat there
    /// is refused typed rather than silently downgraded.
    pub fn require_chat_available(&self) -> Result<()> {
        if self.password_hash.is_some() {
            Ok(())
        } else {
            Err(MeetError::ChatRequiresPassword)
        }
    }

    pub fn duration_minutes(&self) -> i64 {
        (self.scheduled_end - self.scheduled_start) / 60
    }

    /// Check a presented password against the stored hash. A meeting
    /// with no password accepts any (or no) presentation.
    pub fn verify_password(&self, presented: Option<&str>) -> Result<()> {
        match &self.password_hash {
            None => Ok(()),
            Some(hash) => match presented {
                None => Err(MeetError::PasswordRequired),
                Some(p) if sha256_hex(p) == *hash => Ok(()),
                Some(_) => Err(MeetError::WrongPassword),
            },
        }
    }

    /// Whether this meeting's duration fits a plan's caps.
    pub fn check_duration(&self, caps: &PlanCaps) -> Result<()> {
        if self.duration_minutes() > caps.max_duration_minutes as i64 {
            return Err(MeetError::Validation(format!(
                "meeting duration {}m exceeds plan cap {}m",
                self.duration_minutes(),
                caps.max_duration_minutes
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Participant lifecycle
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Guest,
    Participant,
    CoHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParticipantState {
    Invited,
    JoinRequested,
    Admitted,
    Left,
    Denied,
}

impl ParticipantState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ParticipantState::Invited => "Invited",
            ParticipantState::JoinRequested => "JoinRequested",
            ParticipantState::Admitted => "Admitted",
            ParticipantState::Left => "Left",
            ParticipantState::Denied => "Denied",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Participant {
    pub id: String,
    pub meeting_id: String,
    pub tenant: String,
    pub display_name: String,
    pub role: Role,
    /// The meeting host (organizer). Hosts bypass the waiting room.
    pub is_host: bool,
    pub state: ParticipantState,
    /// The join token this participant presented, if any (id only).
    pub token_id: Option<String>,
    pub muted: bool,
    pub requested_at: Option<i64>,
    pub admitted_at: Option<i64>,
    pub left_at: Option<i64>,
}

impl Participant {
    pub fn invited(
        meeting: &Meeting,
        display_name: &str,
        role: Role,
        is_host: bool,
        token_id: Option<String>,
    ) -> Result<Participant> {
        require_non_empty("display_name", display_name)?;
        Ok(Participant {
            id: Uuid::new_v4().to_string(),
            meeting_id: meeting.id.clone(),
            tenant: meeting.tenant.clone(),
            display_name: display_name.to_string(),
            role,
            is_host,
            state: ParticipantState::Invited,
            token_id,
            muted: meeting.settings.mute_on_entry && !is_host,
            requested_at: None,
            admitted_at: None,
            left_at: None,
        })
    }

    /// Whether this participant bypasses the waiting room: the host,
    /// and co-hosts acting for the host.
    pub fn bypasses_waiting_room(&self) -> bool {
        self.is_host || self.role == Role::CoHost
    }

    /// Invited -> JoinRequested (waiting room on), or Invited ->
    /// Admitted directly (waiting room off, or host/co-host bypass).
    pub fn request_join(&mut self, meeting: &Meeting, now: i64) -> Result<ParticipantState> {
        match self.state {
            ParticipantState::Invited => {
                self.requested_at = Some(now);
                if meeting.waiting_room && !self.bypasses_waiting_room() {
                    self.state = ParticipantState::JoinRequested;
                } else {
                    self.state = ParticipantState::Admitted;
                    self.admitted_at = Some(now);
                }
                Ok(self.state)
            }
            ParticipantState::Denied => Err(MeetError::ParticipantDenied),
            other => Err(MeetError::IllegalTransition {
                from: other.as_str().to_string(),
                action: "request_join".to_string(),
            }),
        }
    }

    /// JoinRequested -> Admitted. Admitting a participant who has not
    /// requested (e.g. still Invited) is a typed error.
    pub fn admit(&mut self, now: i64) -> Result<()> {
        match self.state {
            ParticipantState::JoinRequested => {
                self.state = ParticipantState::Admitted;
                self.admitted_at = Some(now);
                Ok(())
            }
            other => Err(MeetError::IllegalTransition {
                from: other.as_str().to_string(),
                action: "admit".to_string(),
            }),
        }
    }

    /// JoinRequested -> Denied.
    pub fn deny(&mut self) -> Result<()> {
        match self.state {
            ParticipantState::JoinRequested => {
                self.state = ParticipantState::Denied;
                Ok(())
            }
            other => Err(MeetError::IllegalTransition {
                from: other.as_str().to_string(),
                action: "deny".to_string(),
            }),
        }
    }

    /// Admitted -> Left.
    pub fn leave(&mut self, now: i64) -> Result<()> {
        match self.state {
            ParticipantState::Admitted => {
                self.state = ParticipantState::Left;
                self.left_at = Some(now);
                Ok(())
            }
            other => Err(MeetError::IllegalTransition {
                from: other.as_str().to_string(),
                action: "leave".to_string(),
            }),
        }
    }

    /// Host removal: Admitted or JoinRequested -> Left (ejected).
    pub fn remove(&mut self, now: i64) -> Result<()> {
        match self.state {
            ParticipantState::Admitted | ParticipantState::JoinRequested => {
                self.state = ParticipantState::Left;
                self.left_at = Some(now);
                Ok(())
            }
            other => Err(MeetError::IllegalTransition {
                from: other.as_str().to_string(),
                action: "remove".to_string(),
            }),
        }
    }
}

/// Enforce a plan's participant cap against the admitted count.
pub fn check_participant_cap(caps: &PlanCaps, admitted_count: usize) -> Result<()> {
    if admitted_count >= caps.max_participants as usize {
        return Err(MeetError::ParticipantCapReached);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Plan-cap limiters (T-7, L-104): links/day + active meetings
//
// Both limiters are pure functions over meeting records: the caller
// passes the current time in (`now`, unix seconds) exactly as the
// rest of this crate takes time, so day boundaries are
// deterministic in tests and no system clock is read here. Counts
// are scoped per (tenant, organizer): one organizer's links or
// active meetings never consume another organizer's allowance.
// ---------------------------------------------------------------------------

/// Seconds in the day window used by the links/day limiter.
pub const SECONDS_PER_DAY: i64 = 86_400;

/// The UTC day index containing `now`. The links/day window is the
/// UTC calendar day -- a deliberate, deterministic choice (the
/// codebase's timestamps are unix seconds throughout; no local
/// timezone exists at this layer).
pub fn utc_day_index(now: i64) -> i64 {
    now.div_euclid(SECONDS_PER_DAY)
}

/// How many new meeting links `organizer` in `tenant` has created
/// on the UTC day containing `now`, counted from meeting records'
/// `created_at`.
pub fn count_links_created_on_day(
    meetings: &[Meeting],
    tenant: &str,
    organizer: &str,
    now: i64,
) -> usize {
    let day = utc_day_index(now);
    meetings
        .iter()
        .filter(|m| {
            m.tenant == tenant && m.organizer == organizer && utc_day_index(m.created_at) == day
        })
        .count()
}

/// Enforce a plan's new-links-per-day cap for one more creation by
/// `organizer` in `tenant` on the day containing `now`.
/// `new_links_per_day == None` is unlimited and always passes.
pub fn check_new_link_cap(
    caps: &PlanCaps,
    meetings: &[Meeting],
    tenant: &str,
    organizer: &str,
    now: i64,
) -> Result<()> {
    if let Some(limit) = caps.new_links_per_day {
        if count_links_created_on_day(meetings, tenant, organizer, now) >= limit as usize {
            return Err(MeetError::LinkLimitReached);
        }
    }
    Ok(())
}

/// How many meetings `organizer` in `tenant` currently has in the
/// `Active` state, excluding `exclude_meeting_id` (the meeting
/// being started, when the caller checks on its behalf).
pub fn count_active_meetings(
    meetings: &[Meeting],
    tenant: &str,
    organizer: &str,
    exclude_meeting_id: Option<&str>,
) -> usize {
    meetings
        .iter()
        .filter(|m| {
            m.tenant == tenant
                && m.organizer == organizer
                && m.is_active()
                && Some(m.id.as_str()) != exclude_meeting_id
        })
        .count()
}

/// Enforce a plan's concurrently-active-meetings cap for starting
/// one more meeting for `organizer` in `tenant`.
pub fn check_active_meeting_cap(
    caps: &PlanCaps,
    meetings: &[Meeting],
    tenant: &str,
    organizer: &str,
    exclude_meeting_id: Option<&str>,
) -> Result<()> {
    if count_active_meetings(meetings, tenant, organizer, exclude_meeting_id)
        >= caps.max_active_meetings as usize
    {
        return Err(MeetError::ActiveMeetingLimitReached);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Join capability tokens
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JoinToken {
    pub id: String,
    pub meeting_id: String,
    pub tenant: String,
    /// SHA-256 hex of the raw token. The raw token is never stored.
    pub token_hash: String,
    pub role: Role,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}

/// Issue a join token for one meeting. Returns the stored record and
/// the raw token; the raw token exists only in this return value and
/// must be handed to the guest exactly once.
pub fn issue_join_token(
    meeting: &Meeting,
    role: Role,
    ttl_secs: i64,
    now: i64,
) -> Result<(JoinToken, String)> {
    if ttl_secs <= 0 {
        return Err(MeetError::Validation("token ttl must be positive".to_string()));
    }
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let raw = hex_encode(&bytes);
    let record = JoinToken {
        id: Uuid::new_v4().to_string(),
        meeting_id: meeting.id.clone(),
        tenant: meeting.tenant.clone(),
        token_hash: sha256_hex(&raw),
        role,
        created_at: now,
        expires_at: now + ttl_secs,
        revoked: false,
    };
    Ok((record, raw))
}

/// Validate a presented raw token against the stored records for the
/// meeting it is presented to. Check order is deliberate: an unknown
/// token is `TokenInvalid`; a known token for another meeting is
/// `TokenWrongMeeting`; then revocation, then expiry.
pub fn validate_join_token<'a>(
    tokens: &'a [JoinToken],
    raw: &str,
    meeting_id: &str,
    now: i64,
) -> Result<&'a JoinToken> {
    let hash = sha256_hex(raw);
    let record = tokens
        .iter()
        .find(|t| t.token_hash == hash)
        .ok_or(MeetError::TokenInvalid)?;
    if record.meeting_id != meeting_id {
        return Err(MeetError::TokenWrongMeeting);
    }
    if record.revoked {
        return Err(MeetError::TokenRevoked);
    }
    if now >= record.expires_at {
        return Err(MeetError::TokenExpired);
    }
    Ok(record)
}

/// Revoke a stored token by id.
pub fn revoke_join_token(tokens: &mut [JoinToken], token_id: &str) -> Result<()> {
    let record = tokens
        .iter_mut()
        .find(|t| t.id == token_id)
        .ok_or_else(|| MeetError::NotFound(format!("join token {token_id}")))?;
    record.revoked = true;
    Ok(())
}

// ---------------------------------------------------------------------------
// Recording records (records only -- no media)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentFlags {
    /// The recording was started by the host (host-only, T-5).
    pub host_initiated: bool,
    /// Participants consented / were announced to, per policy (Q-43).
    pub announced: bool,
    pub participants_consented: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordingState {
    Recording,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recording {
    pub id: String,
    pub meeting_id: String,
    pub tenant: String,
    pub state: RecordingState,
    pub started_at: i64,
    pub stopped_at: Option<i64>,
    pub size_bytes: Option<u64>,
    /// Opaque reference to wherever the media blob lives. This core
    /// never sees, moves or stores media bytes.
    pub blob_ref: Option<String>,
    pub consent_flags: ConsentFlags,
}

impl Recording {
    /// Start a recording record. Host-only and mode-gated: a meeting
    /// whose recording mode is Off refuses, and a non-host requester
    /// is refused when `requested_by` names someone other than the
    /// organizer.
    pub fn start(
        meeting: &Meeting,
        requested_by: Option<&str>,
        consent_flags: ConsentFlags,
        now: i64,
    ) -> Result<Recording> {
        if meeting.settings.recording_mode == RecordingMode::Off {
            return Err(MeetError::RecordingDisabled);
        }
        if let Some(who) = requested_by {
            if who != meeting.organizer {
                return Err(MeetError::HostOnly);
            }
        }
        if !consent_flags.host_initiated {
            return Err(MeetError::HostOnly);
        }
        Ok(Recording {
            id: Uuid::new_v4().to_string(),
            meeting_id: meeting.id.clone(),
            tenant: meeting.tenant.clone(),
            state: RecordingState::Recording,
            started_at: now,
            stopped_at: None,
            size_bytes: None,
            blob_ref: None,
            consent_flags,
        })
    }

    /// Stop a recording record, attaching final size / blob reference.
    pub fn stop(&mut self, size_bytes: Option<u64>, blob_ref: Option<String>, now: i64) -> Result<()> {
        if self.state != RecordingState::Recording {
            return Err(MeetError::IllegalRecordingTransition(format!(
                "cannot stop a recording in state {:?}",
                self.state
            )));
        }
        if now < self.started_at {
            return Err(MeetError::Validation("stopped_at must not precede started_at".to_string()));
        }
        self.state = RecordingState::Stopped;
        self.stopped_at = Some(now);
        self.size_bytes = size_bytes;
        self.blob_ref = blob_ref;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Media plane (T-1/T-4 slice, L-157): SFU-style relay of opaque frames
//
// A track is one Admitted participant's published stream in one
// meeting. Frames are relayed byte-verbatim by the service; their
// payloads are opaque ciphertext BY CONTRACT -- media is expected to
// be sealed by the publishing client (e.g. with keys only call
// participants hold), and neither this core nor the service ever
// inspects, decrypts or transcodes a payload. This is a relay MODEL
// over the service's HTTP surface, NOT WebRTC: no ICE/DTLS/SRTP, no
// browser interop (named remainder, see the crate docs).
// ---------------------------------------------------------------------------

/// What a published track carries. ScreenShare is a track kind like
/// any other here -- it is just another relayed stream. (T-4's
/// background blur / noise reduction are client DSP, NOT built.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaTrackKind {
    Audio,
    Video,
    ScreenShare,
}

impl MediaTrackKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            MediaTrackKind::Audio => "Audio",
            MediaTrackKind::Video => "Video",
            MediaTrackKind::ScreenShare => "ScreenShare",
        }
    }

    pub fn parse(s: &str) -> Option<MediaTrackKind> {
        match s {
            "Audio" | "audio" => Some(MediaTrackKind::Audio),
            "Video" | "video" => Some(MediaTrackKind::Video),
            "ScreenShare" | "screen_share" | "screenshare" | "screen-share" => {
                Some(MediaTrackKind::ScreenShare)
            }
            _ => None,
        }
    }
}

/// Track state. `MutedByHost` is the host-mute media effect: the
/// relay stops serving the track's frames while it is set (typed,
/// pinned by tests). `Ended` is terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaTrackState {
    Live,
    MutedByHost,
    Ended,
}

impl MediaTrackState {
    pub fn as_str(&self) -> &'static str {
        match self {
            MediaTrackState::Live => "Live",
            MediaTrackState::MutedByHost => "MutedByHost",
            MediaTrackState::Ended => "Ended",
        }
    }
}

/// Per-track frame retention cap: a track retains at most this many
/// most-recent frames; older frames are evicted oldest-first. The
/// cap bounds relay memory per track; eviction is visible to a
/// puller as the gap signal on [`FramePull`], never silent.
pub const MAX_FRAMES_PER_TRACK: usize = 128;

/// Maximum payload bytes in one media frame (1 MiB). A larger frame
/// is a typed validation error, never a truncation.
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 1_048_576;

/// One relayed media frame. `payload` is opaque ciphertext by
/// contract (see the section docs): the relay moves these bytes
/// verbatim and attaches no meaning to them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaFrame {
    pub track_id: String,
    /// Publisher-assigned sequence number, strictly increasing per
    /// track. Gaps after eviction are how a puller detects loss.
    pub seq: u64,
    pub timestamp_ms: i64,
    pub payload: Vec<u8>,
}

/// The result of pulling frames from a track: the retained frames
/// after the requested sequence, plus the eviction signal. `gap` is
/// true when the puller asked from a sequence whose next frame has
/// already been evicted -- the retained window no longer reaches
/// back to the request, and the missing range is
/// `(after_seq, first_available_seq)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FramePull {
    pub frames: Vec<MediaFrame>,
    /// Seq of the oldest frame the track still retains, if any.
    pub first_available_seq: Option<u64>,
    pub gap: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaTrack {
    pub id: String,
    pub meeting_id: String,
    pub tenant: String,
    /// Participant id of the publisher. Only that participant may
    /// publish frames to, or end, this track (the host may also end
    /// or mute it -- host controls, enforced by the service calling
    /// [`MediaTrack::mute_by_host`] / [`MediaTrack::end`]).
    pub publisher: String,
    pub kind: MediaTrackKind,
    pub state: MediaTrackState,
    pub created_at: i64,
    /// Retained frames, oldest first, bounded by
    /// [`MAX_FRAMES_PER_TRACK`].
    pub frames: Vec<MediaFrame>,
}

impl MediaTrack {
    /// Publish a new track. The publisher must be an Admitted
    /// participant of this meeting -- anyone else (waiting-room,
    /// invited, denied, left, or a participant of another meeting)
    /// is refused with the typed [`MeetError::NotAdmitted`].
    pub fn publish(
        meeting: &Meeting,
        publisher: &Participant,
        kind: MediaTrackKind,
        now: i64,
    ) -> Result<MediaTrack> {
        if publisher.meeting_id != meeting.id || publisher.state != ParticipantState::Admitted {
            return Err(MeetError::NotAdmitted);
        }
        Ok(MediaTrack {
            id: Uuid::new_v4().to_string(),
            meeting_id: meeting.id.clone(),
            tenant: meeting.tenant.clone(),
            publisher: publisher.id.clone(),
            kind,
            state: MediaTrackState::Live,
            created_at: now,
            frames: Vec::new(),
        })
    }

    fn require_live(&self) -> Result<()> {
        match self.state {
            MediaTrackState::Live => Ok(()),
            other => Err(MeetError::TrackNotLive(other.as_str().to_string())),
        }
    }

    /// Append one frame to the relay. Only a Live track accepts
    /// frames: a host-muted or ended track refuses typed. Sequence
    /// numbers must strictly increase per track. When retention is
    /// full the oldest frame is evicted (see
    /// [`MAX_FRAMES_PER_TRACK`]). The payload is stored verbatim --
    /// byte-for-byte what the puller later receives.
    pub fn push_frame(&mut self, frame: MediaFrame) -> Result<()> {
        self.require_live()?;
        if frame.track_id != self.id {
            return Err(MeetError::Validation(
                "frame track_id does not match this track".to_string(),
            ));
        }
        if frame.payload.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(MeetError::Validation(format!(
                "frame payload of {} bytes exceeds the {}-byte cap",
                frame.payload.len(),
                MAX_FRAME_PAYLOAD_BYTES
            )));
        }
        if let Some(last) = self.frames.last() {
            if frame.seq <= last.seq {
                return Err(MeetError::Validation(format!(
                    "frame seq {} must exceed the track's last seq {}",
                    frame.seq, last.seq
                )));
            }
        }
        self.frames.push(frame);
        while self.frames.len() > MAX_FRAMES_PER_TRACK {
            self.frames.remove(0);
        }
        Ok(())
    }

    /// Pull the retained frames after `after_seq` (`None` = from
    /// the oldest retained frame). A non-Live track serves nothing:
    /// host mute and track end both stop the relay, typed as
    /// [`MeetError::TrackNotLive`]. Frames are returned verbatim,
    /// in seq order.
    pub fn frames_after(&self, after_seq: Option<u64>) -> Result<FramePull> {
        self.require_live()?;
        let first_available_seq = self.frames.first().map(|f| f.seq);
        let gap = match (after_seq, first_available_seq) {
            (Some(after), Some(first)) => first > after.saturating_add(1),
            _ => false,
        };
        let frames = self
            .frames
            .iter()
            .filter(|f| after_seq.map(|a| f.seq > a).unwrap_or(true))
            .cloned()
            .collect();
        Ok(FramePull { frames, first_available_seq, gap })
    }

    /// Host mute: Live -> MutedByHost. The relay stops serving this
    /// track's frames (and it accepts no new ones) while muted.
    pub fn mute_by_host(&mut self) -> Result<()> {
        match self.state {
            MediaTrackState::Live => {
                self.state = MediaTrackState::MutedByHost;
                Ok(())
            }
            other => Err(MeetError::IllegalTransition {
                from: other.as_str().to_string(),
                action: "mute_track".to_string(),
            }),
        }
    }

    /// End the track (the publisher ending their own track, or the
    /// host ending another participant's). Terminal: an ended track
    /// serves and accepts no frames.
    pub fn end(&mut self) -> Result<()> {
        match self.state {
            MediaTrackState::Ended => Err(MeetError::IllegalTransition {
                from: MediaTrackState::Ended.as_str().to_string(),
                action: "end_track".to_string(),
            }),
            _ => {
                self.state = MediaTrackState::Ended;
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// E2EE chat for password-protected meetings (T-1 slice, L-157)
//
// Sender-key ratchet construction (NOT RFC 9420 MLS -- see the crate
// docs for the exact guarantees and the post-removal limitation):
//
//   content_key = Argon2id(password, salt = SHA256(domain || meeting_id))
//                 then HKDF-expanded under CHAT_CONTENT_KEY_DOMAIN
//   sender chain_0 = HKDF(content_key, "…/chat-sender/v1" || sender)
//   message key_N  = HKDF(chain_N, "…/chat-msg/v1" || N)
//   chain_{N+1}    = HKDF(chain_N, "…/chat-next/v1" || N)  (chain_N dropped)
//   seal           = AES-256-GCM(message key_N, plaintext,
//                    AAD = meeting_id || sender || N || epoch)
//
// The server holds only the meeting password's SHA-256 verifier
// (Meeting::password_hash), which is a different, one-way value:
// it cannot be used to derive the content key, and no key material
// ever transits the service API -- clients run this code locally.
// ---------------------------------------------------------------------------

/// Domain label for the meeting chat content key. Distinct from the
/// join verifier (a bare SHA-256 of the password) and from every
/// other suite domain, so the chat key is independent of anything
/// the server stores.
pub const CHAT_CONTENT_KEY_DOMAIN: &str = "interstitium-meet/chat-content/v1";
const CHAT_SENDER_INFO_PREFIX: &str = "interstitium-meet/chat-sender/v1";
const CHAT_MSG_INFO_PREFIX: &[u8] = b"interstitium-meet/chat-msg/v1";
const CHAT_NEXT_INFO_PREFIX: &[u8] = b"interstitium-meet/chat-next/v1";

fn chat_crypto<T>(r: std::result::Result<T, il_crypto::CryptoError>) -> Result<T> {
    r.map_err(|e| MeetError::ChatCrypto(e.to_string()))
}

/// The meeting content key for E2EE chat, derived client-side from
/// the meeting password. Holding this value is what makes a client
/// a chat participant; the service never sees it.
#[derive(Debug, Clone)]
pub struct MeetingChatKeys {
    meeting_id: String,
    content_key: [u8; il_crypto::KEY_LEN],
}

impl MeetingChatKeys {
    /// Derive from `(password, meeting_id)` with the suite-default
    /// Argon2id parameters.
    pub fn derive(password: &str, meeting_id: &str) -> Result<MeetingChatKeys> {
        Self::derive_with_params(password, meeting_id, &il_crypto::KdfParams::suite_default())
    }

    /// Derive with `il-crypto`'s reduced KDF parameters -- for
    /// tests and constrained devices, never a deployment default.
    /// Equivalent to `derive_with_params(.., &KdfParams::reduced())`.
    pub fn derive_reduced(password: &str, meeting_id: &str) -> Result<MeetingChatKeys> {
        Self::derive_with_params(password, meeting_id, &il_crypto::KdfParams::reduced())
    }

    /// Derive with explicit KDF parameters (the parameters are part
    /// of the key schedule, exactly as in `il-crypto`: the same
    /// password under different parameters is a different key).
    /// Tests and constrained devices use `KdfParams::reduced()`.
    pub fn derive_with_params(
        password: &str,
        meeting_id: &str,
        params: &il_crypto::KdfParams,
    ) -> Result<MeetingChatKeys> {
        // Salt binds the key to this meeting under the chat domain:
        // SHA-256(domain || 0x00 || meeting_id), first SALT_LEN bytes.
        let mut hasher = Sha256::new();
        hasher.update(CHAT_CONTENT_KEY_DOMAIN.as_bytes());
        hasher.update([0u8]);
        hasher.update(meeting_id.as_bytes());
        let digest = hasher.finalize();
        let salt = &digest[..il_crypto::SALT_LEN];
        let master = chat_crypto(il_crypto::derive_key(password.as_bytes(), salt, params))?;
        let content_key = chat_crypto(il_crypto::hkdf_expand(
            &*master,
            CHAT_CONTENT_KEY_DOMAIN.as_bytes(),
        ))?;
        Ok(MeetingChatKeys { meeting_id: meeting_id.to_string(), content_key })
    }

    pub fn meeting_id(&self) -> &str {
        &self.meeting_id
    }

    /// The initial chain key for one sender: an HKDF expansion of
    /// the content key bound to the sender's participant id.
    /// Distinct senders have independent chains.
    fn sender_chain0(&self, sender: &str) -> Result<[u8; il_crypto::KEY_LEN]> {
        let info = format!("{CHAT_SENDER_INFO_PREFIX}\u{0}{sender}");
        chat_crypto(il_crypto::hkdf_expand(&self.content_key, info.as_bytes()))
    }

    /// A sealing endpoint for `sender` at membership `epoch`,
    /// starting at counter 0.
    pub fn sender(&self, sender: &str, epoch: u64) -> Result<ChatSender> {
        Ok(ChatSender {
            meeting_id: self.meeting_id.clone(),
            sender: sender.to_string(),
            epoch,
            chain_key: self.sender_chain0(sender)?,
            next_counter: 0,
        })
    }

    /// An opening endpoint for envelopes from `sender` at
    /// membership `epoch`, expecting counter 0 first. Receiving is
    /// strictly in-order: the ratchet cannot skip a message without
    /// losing the chain state that opens it.
    pub fn receiver(&self, sender: &str, epoch: u64) -> Result<ChatReceiver> {
        Ok(ChatReceiver {
            meeting_id: self.meeting_id.clone(),
            sender: sender.to_string(),
            epoch,
            chain_key: self.sender_chain0(sender)?,
            next_counter: 0,
        })
    }
}

/// One sealed chat message as the service stores and relays it:
/// ciphertext only. The plaintext, the password and every key are
/// client-side only and never appear in this value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatEnvelope {
    pub meeting_id: String,
    /// Participant id of the sender (their chain's identity).
    pub sender: String,
    /// Membership epoch the envelope was sealed under (AAD-bound).
    pub epoch: u64,
    /// Per-sender message counter (the ratchet position).
    pub counter: u64,
    /// `il-crypto` AEAD wire form: nonce(12) || ciphertext || tag(16).
    pub ciphertext: Vec<u8>,
}

fn chat_aad(meeting_id: &str, sender: &str, counter: u64, epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(meeting_id.len() + sender.len() + 24);
    aad.extend_from_slice(meeting_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(sender.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

fn chat_msg_key(chain_key: &[u8; il_crypto::KEY_LEN], counter: u64) -> Result<[u8; il_crypto::KEY_LEN]> {
    let mut info = CHAT_MSG_INFO_PREFIX.to_vec();
    info.push(0);
    info.extend_from_slice(&counter.to_be_bytes());
    chat_crypto(il_crypto::hkdf_expand(chain_key, &info))
}

fn chat_next_chain(chain_key: &[u8; il_crypto::KEY_LEN], counter: u64) -> Result<[u8; il_crypto::KEY_LEN]> {
    let mut info = CHAT_NEXT_INFO_PREFIX.to_vec();
    info.push(0);
    info.extend_from_slice(&counter.to_be_bytes());
    chat_crypto(il_crypto::hkdf_expand(chain_key, &info))
}

/// The sealing side of one sender's ratchet. Each `seal` derives
/// the message key for the current counter, seals, then advances
/// the chain one-way and drops the prior chain key -- so this
/// endpoint's later state cannot re-derive an earlier message key
/// (per-message forward secrecy, see the crate docs).
#[derive(Debug, Clone)]
pub struct ChatSender {
    meeting_id: String,
    sender: String,
    epoch: u64,
    chain_key: [u8; il_crypto::KEY_LEN],
    next_counter: u64,
}

impl ChatSender {
    pub fn next_counter(&self) -> u64 {
        self.next_counter
    }

    /// Seal one message and advance the ratchet.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<ChatEnvelope> {
        let counter = self.next_counter;
        let msg_key = chat_msg_key(&self.chain_key, counter)?;
        let ciphertext = il_crypto::aead_encrypt(
            &msg_key,
            plaintext,
            &chat_aad(&self.meeting_id, &self.sender, counter, self.epoch),
        );
        // One-way ratchet: the next chain key replaces this one;
        // the prior chain key is overwritten, never retained.
        self.chain_key = chat_next_chain(&self.chain_key, counter)?;
        self.next_counter += 1;
        Ok(ChatEnvelope {
            meeting_id: self.meeting_id.clone(),
            sender: self.sender.clone(),
            epoch: self.epoch,
            counter,
            ciphertext,
        })
    }
}

/// The opening side of one sender's ratchet, held by every other
/// participant for that sender. Opens envelopes strictly in counter
/// order, advancing the same one-way ratchet; an envelope replayed
/// after the chain has passed it fails (its key is gone), as does
/// any tampering, wrong sender, wrong epoch or wrong password key.
#[derive(Debug, Clone)]
pub struct ChatReceiver {
    meeting_id: String,
    sender: String,
    epoch: u64,
    chain_key: [u8; il_crypto::KEY_LEN],
    next_counter: u64,
}

impl ChatReceiver {
    pub fn next_counter(&self) -> u64 {
        self.next_counter
    }

    /// Open the next envelope from this receiver's sender.
    pub fn open(&mut self, envelope: &ChatEnvelope) -> Result<Vec<u8>> {
        if envelope.meeting_id != self.meeting_id || envelope.sender != self.sender {
            return Err(MeetError::ChatAuthenticationFailed);
        }
        if envelope.epoch != self.epoch {
            return Err(MeetError::ChatEpochMismatch {
                expected: self.epoch,
                got: envelope.epoch,
            });
        }
        if envelope.counter != self.next_counter {
            return Err(MeetError::ChatOutOfOrder {
                expected: self.next_counter,
                got: envelope.counter,
            });
        }
        let msg_key = chat_msg_key(&self.chain_key, envelope.counter)?;
        let plaintext = il_crypto::aead_decrypt(
            &msg_key,
            &envelope.ciphertext,
            &chat_aad(&self.meeting_id, &self.sender, envelope.counter, self.epoch),
        )
        .map_err(|_| MeetError::ChatAuthenticationFailed)?;
        self.chain_key = chat_next_chain(&self.chain_key, envelope.counter)?;
        self.next_counter += 1;
        Ok(plaintext.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn meeting(waiting_room: bool) -> Meeting {
        Meeting::new(
            "interstitium-labs",
            "host@example.com",
            "Weekly sync",
            NOW,
            NOW + 3600,
            None,
            None,
            None,
            None,
            waiting_room,
            MeetingSettings::default(),
            NOW,
        )
        .unwrap()
    }

    #[test]
    fn meeting_validation_and_duration() {
        assert!(Meeting::new("t", "o", "x", NOW, NOW, None, None, None, None, false, MeetingSettings::default(), NOW).is_err());
        assert!(Meeting::new("t", "o", "  ", NOW, NOW + 60, None, None, None, None, false, MeetingSettings::default(), NOW).is_err());
        let m = meeting(false);
        assert_eq!(m.duration_minutes(), 60);
        assert!(m.check_duration(&PlanCaps::free()).is_ok());
        let long = Meeting::new("t", "o", "x", NOW, NOW + 7200, None, None, None, None, false, MeetingSettings::default(), NOW).unwrap();
        assert!(long.check_duration(&PlanCaps::free()).is_err());
        assert!(long.check_duration(&PlanCaps::top_tier()).is_ok());
    }

    #[test]
    fn password_is_hashed_and_verified() {
        let m = Meeting::new("t", "o", "x", NOW, NOW + 60, None, None, None, Some("s3cret-pw"), false, MeetingSettings::default(), NOW).unwrap();
        let hash = m.password_hash.clone().unwrap();
        assert_ne!(hash, "s3cret-pw");
        assert_eq!(hash.len(), 64);
        assert!(m.verify_password(Some("s3cret-pw")).is_ok());
        assert_eq!(m.verify_password(Some("wrong")), Err(MeetError::WrongPassword));
        assert_eq!(m.verify_password(None), Err(MeetError::PasswordRequired));
        let open = meeting(false);
        assert!(open.verify_password(None).is_ok());
    }

    #[test]
    fn lifecycle_waiting_room_flow() {
        let m = meeting(true);
        let mut p = Participant::invited(&m, "Guest One", Role::Guest, false, None).unwrap();
        assert_eq!(p.request_join(&m, NOW).unwrap(), ParticipantState::JoinRequested);
        p.admit(NOW + 10).unwrap();
        assert_eq!(p.state, ParticipantState::Admitted);
        p.leave(NOW + 20).unwrap();
        assert_eq!(p.state, ParticipantState::Left);
    }

    #[test]
    fn lifecycle_admit_before_request_is_typed_error() {
        let m = meeting(true);
        let mut p = Participant::invited(&m, "Guest", Role::Guest, false, None).unwrap();
        let err = p.admit(NOW).unwrap_err();
        assert_eq!(err.code(), "illegal_transition");
        // Deny before a request is likewise illegal.
        assert!(p.deny().is_err());
        // Leave before admission is illegal too.
        assert!(p.leave(NOW).is_err());
    }

    #[test]
    fn lifecycle_no_waiting_room_admits_directly() {
        let m = meeting(false);
        let mut p = Participant::invited(&m, "Guest", Role::Participant, false, None).unwrap();
        assert_eq!(p.request_join(&m, NOW).unwrap(), ParticipantState::Admitted);
    }

    #[test]
    fn lifecycle_host_bypasses_waiting_room() {
        let m = meeting(true);
        let mut host = Participant::invited(&m, "Host", Role::Participant, true, None).unwrap();
        assert_eq!(host.request_join(&m, NOW).unwrap(), ParticipantState::Admitted);
        let mut cohost = Participant::invited(&m, "Co", Role::CoHost, false, None).unwrap();
        assert_eq!(cohost.request_join(&m, NOW).unwrap(), ParticipantState::Admitted);
        // Mute-on-entry does not mute the host.
        let m2 = Meeting::new("t", "o", "x", NOW, NOW + 60, None, None, None, None, true, MeetingSettings { mute_on_entry: true, recording_mode: RecordingMode::Manual }, NOW).unwrap();
        let guest = Participant::invited(&m2, "G", Role::Guest, false, None).unwrap();
        assert!(guest.muted);
        let host2 = Participant::invited(&m2, "H", Role::Participant, true, None).unwrap();
        assert!(!host2.muted);
    }

    #[test]
    fn lifecycle_denied_cannot_re_request() {
        let m = meeting(true);
        let mut p = Participant::invited(&m, "Guest", Role::Guest, false, None).unwrap();
        p.request_join(&m, NOW).unwrap();
        p.deny().unwrap();
        assert_eq!(p.state, ParticipantState::Denied);
        assert_eq!(p.request_join(&m, NOW).unwrap_err(), MeetError::ParticipantDenied);
    }

    #[test]
    fn token_issue_validate_expire_revoke() {
        let m = meeting(false);
        let other = Meeting::new("t", "o", "y", NOW, NOW + 60, None, None, None, None, false, MeetingSettings::default(), NOW).unwrap();
        let (record, raw) = issue_join_token(&m, Role::Guest, 600, NOW).unwrap();
        assert_eq!(raw.len(), 64, "32 random bytes hex-encoded");
        assert_ne!(record.token_hash, raw, "only the hash is stored");
        assert_eq!(record.token_hash, sha256_hex(&raw));
        let tokens = vec![record.clone()];
        let found = validate_join_token(&tokens, &raw, &m.id, NOW + 1).unwrap();
        assert_eq!(found.role, Role::Guest);
        // Wrong meeting.
        assert_eq!(validate_join_token(&tokens, &raw, &other.id, NOW + 1).unwrap_err(), MeetError::TokenWrongMeeting);
        // Unknown token.
        assert_eq!(validate_join_token(&tokens, "deadbeef", &m.id, NOW + 1).unwrap_err(), MeetError::TokenInvalid);
        // Expiry (now == expires_at is expired).
        assert_eq!(validate_join_token(&tokens, &raw, &m.id, NOW + 600).unwrap_err(), MeetError::TokenExpired);
        // Revocation.
        let mut tokens = tokens;
        revoke_join_token(&mut tokens, &record.id).unwrap();
        assert_eq!(validate_join_token(&tokens, &raw, &m.id, NOW + 1).unwrap_err(), MeetError::TokenRevoked);
        // Bad ttl.
        assert!(issue_join_token(&m, Role::Guest, 0, NOW).is_err());
    }

    #[test]
    fn plan_caps_presets_match_spec() {
        let free = PlanCaps::free();
        assert_eq!((free.max_participants, free.max_duration_minutes, free.max_active_meetings, free.new_links_per_day), (50, 60, 1, Some(5)));
        let top = PlanCaps::top_tier();
        assert_eq!((top.max_participants, top.max_duration_minutes, top.max_active_meetings, top.new_links_per_day), (100, 1440, 2, None));
        assert_eq!(PlanCaps::workspace_premium().max_participants, 250);
        assert_eq!(PlanCaps::accountless_host().max_participants, 4);
        assert!(check_participant_cap(&PlanCaps::accountless_host(), 3).is_ok());
        assert_eq!(check_participant_cap(&PlanCaps::accountless_host(), 4).unwrap_err(), MeetError::ParticipantCapReached);
    }

    // -- L-104: T-7 links/day + active-meeting limiters ------------

    /// A day boundary at a fixed UTC midnight, so the day tests are
    /// deterministic: DAY0 is an exact multiple of 86_400.
    const DAY0: i64 = 1_699_920_000; // 2023-11-14T00:00:00Z

    fn link(meetings: &mut Vec<Meeting>, caps: &PlanCaps, organizer: &str, now: i64) -> Result<()> {
        // The creation flow the service runs: check, then record.
        check_new_link_cap(caps, meetings, "t", organizer, now)?;
        meetings.push(
            Meeting::new(
                "t", organizer, "x", now, now + 3600, None, None, None, None, false,
                MeetingSettings::default(), now,
            )
            .unwrap(),
        );
        Ok(())
    }

    fn start_meeting(
        meetings: &mut Vec<Meeting>,
        caps: &PlanCaps,
        idx: usize,
        now: i64,
    ) -> Result<()> {
        // The start flow the service runs: check (excluding self),
        // then transition.
        let (tenant, organizer, id) = {
            let m = &meetings[idx];
            (m.tenant.clone(), m.organizer.clone(), m.id.clone())
        };
        check_active_meeting_cap(caps, meetings, &tenant, &organizer, Some(&id))?;
        meetings[idx].start(now)
    }

    #[test]
    fn links_per_day_free_fifth_succeeds_sixth_rejected_new_day_resets() {
        assert_eq!(utc_day_index(DAY0), DAY0 / SECONDS_PER_DAY);
        let caps = PlanCaps::free();
        let mut meetings = Vec::new();
        // Links 1..=5 on the day succeed (the 5th included).
        for i in 0..5 {
            link(&mut meetings, &caps, "host@example.com", DAY0 + 3600 + i).unwrap();
        }
        assert_eq!(count_links_created_on_day(&meetings, "t", "host@example.com", DAY0 + 7200), 5);
        // The 6th is rejected with the distinct link-limit error,
        // anywhere in the same UTC day (last second included).
        let err = link(&mut meetings, &caps, "host@example.com", DAY0 + 7200).unwrap_err();
        assert_eq!(err, MeetError::LinkLimitReached);
        assert_eq!(err.code(), "link_limit_reached");
        assert_ne!(err, MeetError::ActiveMeetingLimitReached);
        assert_eq!(
            link(&mut meetings, &caps, "host@example.com", DAY0 + SECONDS_PER_DAY - 1),
            Err(MeetError::LinkLimitReached)
        );
        assert_eq!(meetings.len(), 5, "a rejected creation records nothing");
        // A new day (explicit parameter) resets the count.
        let next_day = DAY0 + SECONDS_PER_DAY;
        assert_eq!(count_links_created_on_day(&meetings, "t", "host@example.com", next_day), 0);
        link(&mut meetings, &caps, "host@example.com", next_day).unwrap();
        assert_eq!(count_links_created_on_day(&meetings, "t", "host@example.com", next_day), 1);
    }

    #[test]
    fn links_per_day_unlimited_tiers_never_reject() {
        for caps in [PlanCaps::top_tier(), PlanCaps::workspace_premium()] {
            assert_eq!(caps.new_links_per_day, None, "unlimited is None, not a magic number");
            let mut meetings = Vec::new();
            for i in 0..32 {
                link(&mut meetings, &caps, "host@example.com", DAY0 + i).unwrap();
            }
            assert_eq!(count_links_created_on_day(&meetings, "t", "host@example.com", DAY0 + 60), 32);
        }
    }

    #[test]
    fn active_meetings_free_one_allowed_second_rejected_after_end_succeeds() {
        let caps = PlanCaps::free();
        let mut meetings = vec![meeting(false), meeting(false)];
        start_meeting(&mut meetings, &caps, 0, NOW).unwrap();
        assert!(meetings[0].is_active());
        // Second start while the first is active: distinct error,
        // and the second meeting stays Scheduled.
        let err = start_meeting(&mut meetings, &caps, 1, NOW + 10).unwrap_err();
        assert_eq!(err, MeetError::ActiveMeetingLimitReached);
        assert_eq!(err.code(), "active_meeting_limit_reached");
        assert_ne!(err, MeetError::LinkLimitReached);
        assert_eq!(meetings[1].state, MeetingState::Scheduled);
        // After the first ends, starting succeeds.
        meetings[0].end(NOW + 100).unwrap();
        assert_eq!(meetings[0].state, MeetingState::Ended);
        start_meeting(&mut meetings, &caps, 1, NOW + 110).unwrap();
        assert!(meetings[1].is_active());
    }

    #[test]
    fn active_meetings_two_active_tiers_allow_two_reject_third() {
        // Visionary/Professional and Workspace Premium both carry
        // the top tier's 2-active limit (Premium inherits it).
        for caps in [PlanCaps::top_tier(), PlanCaps::workspace_premium()] {
            assert_eq!(caps.max_active_meetings, 2);
            let mut meetings = vec![meeting(false), meeting(false), meeting(false)];
            start_meeting(&mut meetings, &caps, 0, NOW).unwrap();
            start_meeting(&mut meetings, &caps, 1, NOW).unwrap();
            assert_eq!(
                start_meeting(&mut meetings, &caps, 2, NOW),
                Err(MeetError::ActiveMeetingLimitReached)
            );
            assert_eq!(count_active_meetings(&meetings, "interstitium-labs", "host@example.com", None), 2);
        }
    }

    #[test]
    fn limiters_are_isolated_per_organizer() {
        let caps = PlanCaps::free();
        let mut meetings = Vec::new();
        // Organizer A exhausts both Free allowances.
        for i in 0..5 {
            link(&mut meetings, &caps, "a@example.com", DAY0 + i).unwrap();
        }
        assert_eq!(
            link(&mut meetings, &caps, "a@example.com", DAY0 + 10),
            Err(MeetError::LinkLimitReached)
        );
        start_meeting(&mut meetings, &caps, 0, DAY0 + 20).unwrap();
        assert_eq!(
            start_meeting(&mut meetings, &caps, 1, DAY0 + 30),
            Err(MeetError::ActiveMeetingLimitReached)
        );
        // Organizer B, same tenant and same day, is untouched by
        // A's usage: links and an active slot are fully available.
        link(&mut meetings, &caps, "b@example.com", DAY0 + 40).unwrap();
        let b_idx = meetings.len() - 1;
        start_meeting(&mut meetings, &caps, b_idx, DAY0 + 50).unwrap();
        assert!(meetings[b_idx].is_active());
        // A different tenant is likewise a separate count.
        assert_eq!(count_links_created_on_day(&meetings, "other-tenant", "a@example.com", DAY0 + 60), 0);
        assert_eq!(count_active_meetings(&meetings, "other-tenant", "a@example.com", None), 0);
    }

    #[test]
    fn meeting_start_end_illegal_transitions_are_typed() {
        let mut m = meeting(false);
        assert_eq!(m.state, MeetingState::Scheduled);
        // End before start, double start, double end: all typed.
        assert_eq!(
            m.end(NOW).unwrap_err(),
            MeetError::IllegalTransition { from: "Scheduled".to_string(), action: "end_meeting".to_string() }
        );
        m.start(NOW).unwrap();
        assert_eq!(m.started_at, Some(NOW));
        assert_eq!(
            m.start(NOW).unwrap_err(),
            MeetError::IllegalTransition { from: "Active".to_string(), action: "start_meeting".to_string() }
        );
        m.end(NOW + 60).unwrap();
        assert_eq!(m.ended_at, Some(NOW + 60));
        assert!(m.end(NOW + 120).is_err());
        assert!(m.start(NOW + 120).is_err());
    }

    #[test]
    fn premium_caps_follow_top_tier_except_participants() {
        // The documented Premium choice: spec names only 250
        // participants for Workspace Premium; links stay unlimited
        // (None) and active meetings stay at the top tier's 2.
        let premium = PlanCaps::workspace_premium();
        assert_eq!(premium.max_participants, 250);
        assert_eq!(premium.new_links_per_day, None);
        assert_eq!(premium.max_active_meetings, 2);
        assert_eq!(premium.max_duration_minutes, PlanCaps::top_tier().max_duration_minutes);
    }

    #[test]
    fn recording_record_round_trip_and_gates() {
        let m = meeting(false);
        let consent = ConsentFlags { host_initiated: true, announced: true, participants_consented: true };
        let mut rec = Recording::start(&m, Some("host@example.com"), consent, NOW).unwrap();
        assert_eq!(rec.state, RecordingState::Recording);
        rec.stop(Some(12345), Some("garage://rec/abc".to_string()), NOW + 900).unwrap();
        assert_eq!(rec.state, RecordingState::Stopped);
        assert_eq!(rec.stopped_at, Some(NOW + 900));
        assert_eq!(rec.size_bytes, Some(12345));
        assert_eq!(rec.blob_ref.as_deref(), Some("garage://rec/abc"));
        // Double stop is a typed error.
        assert!(rec.stop(None, None, NOW + 1000).is_err());
        // Non-host start is refused.
        assert_eq!(Recording::start(&m, Some("guest@example.com"), consent, NOW).unwrap_err(), MeetError::HostOnly);
        // Mode Off refuses.
        let off = Meeting::new("t", "o", "x", NOW, NOW + 60, None, None, None, None, false, MeetingSettings { mute_on_entry: false, recording_mode: RecordingMode::Off }, NOW).unwrap();
        assert_eq!(Recording::start(&off, Some("o"), consent, NOW).unwrap_err(), MeetError::RecordingDisabled);
    }

    #[test]
    fn calendar_sync_state_defaults_to_not_wired() {
        // A fresh meeting has attempted no sync and claims none: the
        // honest seam state, with no calendar/event ids and no error.
        let m = meeting(false);
        assert_eq!(m.calendar_sync, CalendarSyncState::NotWired);
        assert_eq!(m.calendar_sync.as_str(), "not_wired_calendar_seam_only");
        assert_eq!(m.calendar_id, None);
        assert_eq!(m.calendar_event_id, None);
        assert_eq!(m.calendar_sync_error, None);
        // The other states' wire names are the T-6 vocabulary.
        assert_eq!(CalendarSyncState::Synced.as_str(), "synced");
        assert_eq!(CalendarSyncState::Failed.as_str(), "failed");
        assert_eq!(CalendarSyncState::default(), CalendarSyncState::NotWired);
    }

    // -- L-111: structured recurrence ------------------------------

    const DAY: i64 = 86_400;
    /// 2023-11-14T22:13:20Z -- a fixed first-occurrence start.
    const S0: i64 = 1_700_000_000;

    fn rule(freq: RecurrenceFreq, interval: u32, end: RecurrenceEnd) -> MeetingRecurrence {
        MeetingRecurrence { frequency: freq, interval, end }
    }

    #[test]
    fn recurrence_daily_count_occurrences_are_exact() {
        let r = rule(RecurrenceFreq::Daily, 1, RecurrenceEnd::Count(3));
        let occ = r.occurrences(S0, S0 + 3600).unwrap();
        assert_eq!(
            occ,
            vec![
                (S0, S0 + 3600),
                (S0 + DAY, S0 + DAY + 3600),
                (S0 + 2 * DAY, S0 + 2 * DAY + 3600),
            ]
        );
        assert_eq!(r.occurrence_count(S0).unwrap(), 3);
    }

    #[test]
    fn recurrence_weekly_interval_and_count_are_exact() {
        // Every second week, four occurrences: starts land on the
        // same weekday, fourteen days apart.
        let r = rule(RecurrenceFreq::Weekly, 2, RecurrenceEnd::Count(4));
        let occ = r.occurrences(S0, S0 + 1800).unwrap();
        assert_eq!(
            occ,
            vec![
                (S0, S0 + 1800),
                (S0 + 14 * DAY, S0 + 14 * DAY + 1800),
                (S0 + 28 * DAY, S0 + 28 * DAY + 1800),
                (S0 + 42 * DAY, S0 + 42 * DAY + 1800),
            ]
        );
        // Daily with an interval steps by whole interval days.
        let r = rule(RecurrenceFreq::Daily, 3, RecurrenceEnd::Count(2));
        assert_eq!(
            r.occurrences(S0, S0 + 60).unwrap(),
            vec![(S0, S0 + 60), (S0 + 3 * DAY, S0 + 3 * DAY + 60)]
        );
    }

    #[test]
    fn recurrence_until_end_condition_is_inclusive_of_the_last_start() {
        // Until exactly at the third daily start: three occurrences.
        let r = rule(RecurrenceFreq::Daily, 1, RecurrenceEnd::Until(S0 + 2 * DAY));
        assert_eq!(r.occurrence_count(S0).unwrap(), 3);
        assert_eq!(r.occurrences(S0, S0 + 3600).unwrap().len(), 3);
        // One second earlier: the third start is past the until.
        let r = rule(RecurrenceFreq::Daily, 1, RecurrenceEnd::Until(S0 + 2 * DAY - 1));
        assert_eq!(r.occurrence_count(S0).unwrap(), 2);
        // Weekly until spanning exactly two steps.
        let r = rule(RecurrenceFreq::Weekly, 1, RecurrenceEnd::Until(S0 + 14 * DAY));
        assert_eq!(r.occurrence_count(S0).unwrap(), 3);
    }

    #[test]
    fn recurrence_invalid_rules_are_rejected_typed() {
        // Interval 0.
        let r = rule(RecurrenceFreq::Daily, 0, RecurrenceEnd::Count(3));
        assert_eq!(r.validate(S0), Err(RecurrenceError::IntervalZero));
        assert_eq!(r.occurrences(S0, S0 + 60), Err(RecurrenceError::IntervalZero));
        // Count 0.
        let r = rule(RecurrenceFreq::Weekly, 1, RecurrenceEnd::Count(0));
        assert_eq!(r.validate(S0), Err(RecurrenceError::CountZero));
        // Until at or before the first start.
        for until in [S0, S0 - 1] {
            let r = rule(RecurrenceFreq::Daily, 1, RecurrenceEnd::Until(until));
            assert_eq!(r.validate(S0), Err(RecurrenceError::UntilNotAfterStart));
        }
        // The MeetError surface: stable code + the typed source.
        let mut m = meeting(false);
        let bad = rule(RecurrenceFreq::Daily, 0, RecurrenceEnd::Count(2));
        let err = m.set_recurrence(bad).unwrap_err();
        assert_eq!(err.code(), "invalid_recurrence");
        assert_eq!(
            err,
            MeetError::InvalidRecurrence(RecurrenceError::IntervalZero)
        );
        assert_eq!(m.recurrence, None, "a rejected rule changes nothing");
    }

    #[test]
    fn recurrence_cap_rejects_over_max_and_admits_exactly_max() {
        assert_eq!(MAX_SERIES_OCCURRENCES, 52);
        // Count one over the cap: rejected with the exact totals,
        // never truncated to the cap.
        let r = rule(RecurrenceFreq::Weekly, 1, RecurrenceEnd::Count(53));
        assert_eq!(
            r.validate(S0),
            Err(RecurrenceError::TooManyOccurrences {
                occurrences: 53,
                max: MAX_SERIES_OCCURRENCES,
            })
        );
        // Exactly at the cap: admitted in full.
        let r = rule(RecurrenceFreq::Weekly, 1, RecurrenceEnd::Count(52));
        assert_eq!(r.occurrences(S0, S0 + 3600).unwrap().len(), 52);
        // An until-rule is capped the same way: 101 daily starts.
        let r = rule(RecurrenceFreq::Daily, 1, RecurrenceEnd::Until(S0 + 100 * DAY));
        assert_eq!(
            r.validate(S0),
            Err(RecurrenceError::TooManyOccurrences {
                occurrences: 101,
                max: MAX_SERIES_OCCURRENCES,
            })
        );
        // An extreme until cannot overflow the count arithmetic.
        let r = rule(RecurrenceFreq::Daily, 1, RecurrenceEnd::Until(i64::MAX));
        assert!(matches!(
            r.validate(S0),
            Err(RecurrenceError::TooManyOccurrences { .. })
        ));
    }

    #[test]
    fn recurrence_rrule_string_matches_the_calendar_canonical_form() {
        // Interval 1 is omitted; COUNT rides after FREQ.
        let r = rule(RecurrenceFreq::Weekly, 1, RecurrenceEnd::Count(4));
        assert_eq!(r.to_rrule_string(), "FREQ=WEEKLY;COUNT=4");
        let r = rule(RecurrenceFreq::Daily, 2, RecurrenceEnd::Count(3));
        assert_eq!(r.to_rrule_string(), "FREQ=DAILY;INTERVAL=2;COUNT=3");
        // UNTIL renders as the UTC basic format of the timestamp:
        // S0 is 2023-11-14T22:13:20Z.
        let r = rule(RecurrenceFreq::Daily, 1, RecurrenceEnd::Until(S0));
        assert_eq!(r.to_rrule_string(), "FREQ=DAILY;UNTIL=20231114T221320Z");
        // A leap-day and a year boundary render correctly.
        let r = rule(RecurrenceFreq::Weekly, 1, RecurrenceEnd::Until(1_709_164_800));
        assert_eq!(r.to_rrule_string(), "FREQ=WEEKLY;UNTIL=20240229T000000Z");
        let r = rule(RecurrenceFreq::Daily, 1, RecurrenceEnd::Until(1_735_689_600));
        assert_eq!(r.to_rrule_string(), "FREQ=DAILY;UNTIL=20250101T000000Z");
    }

    #[test]
    fn meeting_recurrence_windows_and_partial_state_name() {
        // A one-off meeting has exactly its own window.
        let m = meeting(false);
        assert_eq!(m.recurrence, None);
        assert_eq!(m.occurrence_windows().unwrap(), vec![(NOW, NOW + 3600)]);
        assert_eq!(m.calendar_occurrences_expected, None);
        assert_eq!(m.calendar_occurrences_mirrored, None);
        // A series meeting expands through its rule.
        let mut m = meeting(false);
        m.set_recurrence(rule(RecurrenceFreq::Weekly, 1, RecurrenceEnd::Count(2)))
            .unwrap();
        assert_eq!(
            m.occurrence_windows().unwrap(),
            vec![(NOW, NOW + 3600), (NOW + 7 * DAY, NOW + 7 * DAY + 3600)]
        );
        // The Partial state's wire name joins the T-6 vocabulary.
        assert_eq!(CalendarSyncState::Partial.as_str(), "partial");
    }

    #[test]
    fn room_defaults() {
        let room = Room::new("t", "Board Room", true, MeetingSettings::default(), NOW).unwrap();
        assert!(room.waiting_room);
        assert!(Room::new("t", " ", false, MeetingSettings::default(), NOW).is_err());
    }

    // -- L-157: media plane -------------------------------------------------

    fn admitted_participant(m: &Meeting, name: &str) -> Participant {
        let mut p = Participant::invited(m, name, Role::Participant, false, None).unwrap();
        p.request_join(m, NOW).unwrap();
        assert_eq!(p.state, ParticipantState::Admitted);
        p
    }

    fn frame(track_id: &str, seq: u64, payload: &[u8]) -> MediaFrame {
        MediaFrame { track_id: track_id.to_string(), seq, timestamp_ms: NOW * 1000 + seq as i64, payload: payload.to_vec() }
    }

    #[test]
    fn media_track_lifecycle_and_verbatim_relay() {
        let m = meeting(false);
        let alice = admitted_participant(&m, "Alice");
        let mut track = MediaTrack::publish(&m, &alice, MediaTrackKind::Video, NOW).unwrap();
        assert_eq!(track.state, MediaTrackState::Live);
        assert_eq!(track.publisher, alice.id);
        track.push_frame(frame(&track.id, 0, b"ciphertext-0")).unwrap();
        track.push_frame(frame(&track.id, 1, &[0u8, 1, 2, 250, 251, 252])).unwrap();
        let pull = track.frames_after(None).unwrap();
        assert!(!pull.gap);
        assert_eq!(pull.frames.len(), 2);
        // Byte-verbatim: frames out == frames in, exactly.
        assert_eq!(pull.frames[0].payload, b"ciphertext-0");
        assert_eq!(pull.frames[1].payload, vec![0u8, 1, 2, 250, 251, 252]);
        let pull = track.frames_after(Some(0)).unwrap();
        assert_eq!(pull.frames.len(), 1);
        assert_eq!(pull.frames[0].seq, 1);
        // Non-monotonic seq and foreign-track frames are typed errors.
        assert_eq!(
            track.push_frame(frame(&track.id, 1, b"x")).unwrap_err().code(),
            "validation"
        );
        assert!(track.push_frame(frame("other-track", 2, b"x")).is_err());
        // End is terminal for both push and pull.
        track.end().unwrap();
        assert_eq!(track.push_frame(frame(&track.id, 2, b"x")).unwrap_err().code(), "track_not_live");
        assert_eq!(track.frames_after(None).unwrap_err().code(), "track_not_live");
        assert!(track.end().is_err(), "ending an ended track is a typed error");
    }

    #[test]
    fn media_track_publish_requires_admitted_participant() {
        let m = meeting(true); // waiting room on: a fresh invitee is not admitted
        let waiting = Participant::invited(&m, "Waiter", Role::Guest, false, None).unwrap();
        assert_eq!(
            MediaTrack::publish(&m, &waiting, MediaTrackKind::Audio, NOW).unwrap_err(),
            MeetError::NotAdmitted
        );
        let mut requested = waiting.clone();
        requested.request_join(&m, NOW).unwrap();
        assert_eq!(requested.state, ParticipantState::JoinRequested);
        assert_eq!(
            MediaTrack::publish(&m, &requested, MediaTrackKind::Audio, NOW).unwrap_err().code(),
            "not_admitted"
        );
        // A participant of a DIFFERENT meeting is not admitted here.
        let other = meeting(false);
        let foreigner = admitted_participant(&other, "Foreigner");
        assert_eq!(
            MediaTrack::publish(&m, &foreigner, MediaTrackKind::Audio, NOW).unwrap_err(),
            MeetError::NotAdmitted
        );
    }

    #[test]
    fn media_track_retention_cap_evicts_oldest_with_gap_signal() {
        let m = meeting(false);
        let alice = admitted_participant(&m, "Alice");
        let mut track = MediaTrack::publish(&m, &alice, MediaTrackKind::ScreenShare, NOW).unwrap();
        let total = MAX_FRAMES_PER_TRACK as u64 + 10;
        for seq in 0..total {
            track.push_frame(frame(&track.id, seq, format!("f{seq}").as_bytes())).unwrap();
        }
        assert_eq!(track.frames.len(), MAX_FRAMES_PER_TRACK);
        let pull = track.frames_after(None).unwrap();
        assert_eq!(pull.first_available_seq, Some(10));
        assert_eq!(pull.frames.len(), MAX_FRAMES_PER_TRACK);
        // A puller at seq 3 has lost frames 4..=9: the gap is typed
        // signal on the pull, not silent loss.
        let pull = track.frames_after(Some(3)).unwrap();
        assert!(pull.gap);
        assert_eq!(pull.first_available_seq, Some(10));
        // A puller at seq 9 is contiguous with the retained window.
        let pull = track.frames_after(Some(9)).unwrap();
        assert!(!pull.gap);
    }

    #[test]
    fn media_track_host_mute_stops_relay() {
        let m = meeting(false);
        let alice = admitted_participant(&m, "Alice");
        let mut track = MediaTrack::publish(&m, &alice, MediaTrackKind::Audio, NOW).unwrap();
        track.push_frame(frame(&track.id, 0, b"before-mute")).unwrap();
        track.mute_by_host().unwrap();
        assert_eq!(track.state, MediaTrackState::MutedByHost);
        // The relay serves nothing and accepts nothing while muted.
        assert_eq!(track.frames_after(None).unwrap_err().code(), "track_not_live");
        assert_eq!(track.push_frame(frame(&track.id, 1, b"x")).unwrap_err().code(), "track_not_live");
        // Host end from the muted state closes the track.
        track.end().unwrap();
        assert_eq!(track.state, MediaTrackState::Ended);
    }

    // -- L-157: E2EE chat (sender-key ratchet) ------------------------------

    fn chat_keys(password: &str, meeting_id: &str) -> MeetingChatKeys {
        MeetingChatKeys::derive_with_params(password, meeting_id, &il_crypto::KdfParams::reduced())
            .unwrap()
    }

    #[test]
    fn chat_seal_open_round_trip_between_participant_views() {
        let m = Meeting::new("t", "o", "x", NOW, NOW + 60, None, None, None, Some("pw-123"), false, MeetingSettings::default(), NOW).unwrap();
        // Two participants derive independently from the password.
        let alice_keys = chat_keys("pw-123", &m.id);
        let bob_keys = chat_keys("pw-123", &m.id);
        let mut alice = alice_keys.sender("participant-a", 0).unwrap();
        let mut bob_opens_alice = bob_keys.receiver("participant-a", 0).unwrap();
        let env0 = alice.seal(b"hello bob").unwrap();
        let env1 = alice.seal(b"second message").unwrap();
        assert_eq!(env0.counter, 0);
        assert_eq!(env1.counter, 1);
        assert_eq!(bob_opens_alice.open(&env0).unwrap(), b"hello bob");
        assert_eq!(bob_opens_alice.open(&env1).unwrap(), b"second message");
        // The envelope carries no plaintext.
        assert!(!env0.ciphertext.windows(5).any(|w| w == b"hello"));
    }

    #[test]
    fn chat_wrong_password_and_tamper_fail_typed() {
        let right = chat_keys("pw-right", "meeting-1");
        let wrong = chat_keys("pw-wrong", "meeting-1");
        let mut sender = right.sender("participant-a", 0).unwrap();
        let env = sender.seal(b"secret").unwrap();
        // Wrong-password keys cannot open it.
        let mut wrong_receiver = wrong.receiver("participant-a", 0).unwrap();
        assert_eq!(wrong_receiver.open(&env).unwrap_err(), MeetError::ChatAuthenticationFailed);
        // Tampered ciphertext fails.
        let mut receiver = right.receiver("participant-a", 0).unwrap();
        let mut bad = env.clone();
        let n = bad.ciphertext.len();
        bad.ciphertext[n - 1] ^= 1;
        assert_eq!(receiver.open(&bad).unwrap_err(), MeetError::ChatAuthenticationFailed);
        // Tampered AAD-bound fields (counter re-labelled) fail too:
        // the counter is checked, and a forged epoch is typed.
        let mut receiver = right.receiver("participant-a", 0).unwrap();
        let mut bad_epoch = env.clone();
        bad_epoch.epoch = 9;
        assert_eq!(
            receiver.open(&bad_epoch).unwrap_err(),
            MeetError::ChatEpochMismatch { expected: 0, got: 9 }
        );
        // The genuine envelope still opens under the right view.
        let mut receiver = right.receiver("participant-a", 0).unwrap();
        assert_eq!(receiver.open(&env).unwrap(), b"secret");
    }

    #[test]
    fn chat_ratchet_forward_secrecy_earlier_envelope_unrecoverable() {
        let keys = chat_keys("pw", "meeting-1");
        let mut sender = keys.sender("participant-a", 0).unwrap();
        let env0 = sender.seal(b"message zero").unwrap();
        let env1 = sender.seal(b"message one").unwrap();
        let mut receiver = keys.receiver("participant-a", 0).unwrap();
        assert_eq!(receiver.open(&env0).unwrap(), b"message zero");
        assert_eq!(receiver.open(&env1).unwrap(), b"message one");
        // The chain has advanced past both: replaying message 0's
        // envelope cannot open -- its message key is unrecoverable
        // from the current chain state (typed out-of-order, and the
        // ratchet holds no earlier key to retry with).
        assert_eq!(
            receiver.open(&env0).unwrap_err(),
            MeetError::ChatOutOfOrder { expected: 2, got: 0 }
        );
        // A fresh receiver whose chain is advanced past message 0 by
        // opening a LATER-positioned dummy stream likewise cannot
        // reach back: skipping ahead is itself refused typed.
        let mut skipping = keys.receiver("participant-a", 0).unwrap();
        assert_eq!(
            skipping.open(&env1).unwrap_err(),
            MeetError::ChatOutOfOrder { expected: 0, got: 1 }
        );
    }

    #[test]
    fn chat_distinct_senders_have_distinct_chains() {
        let keys = chat_keys("pw", "meeting-1");
        let mut alice = keys.sender("participant-a", 0).unwrap();
        let env = alice.seal(b"from alice").unwrap();
        // Bob's chain does not open Alice's envelope.
        let mut as_bob = keys.receiver("participant-b", 0).unwrap();
        assert_eq!(as_bob.open(&env).unwrap_err(), MeetError::ChatAuthenticationFailed);
        // Alice's own chain view opens it.
        let mut as_alice = keys.receiver("participant-a", 0).unwrap();
        assert_eq!(as_alice.open(&env).unwrap(), b"from alice");
    }

    #[test]
    fn chat_epoch_bump_invalidates_prior_epoch_envelopes() {
        let mut m = Meeting::new("t", "o", "x", NOW, NOW + 60, None, None, None, Some("pw"), false, MeetingSettings::default(), NOW).unwrap();
        assert_eq!(m.membership_epoch, 0);
        let keys = chat_keys("pw", &m.id);
        let mut sender = keys.sender("participant-a", m.membership_epoch).unwrap();
        let env = sender.seal(b"pre-removal").unwrap();
        // A removal bumps the epoch; the prior-epoch envelope no
        // longer opens in the new epoch's context.
        m.record_participant_removal();
        assert_eq!(m.membership_epoch, 1);
        let mut receiver = keys.receiver("participant-a", m.membership_epoch).unwrap();
        assert_eq!(
            receiver.open(&env).unwrap_err(),
            MeetError::ChatEpochMismatch { expected: 1, got: 0 }
        );
        // New envelopes under the new epoch open fine.
        let mut sender1 = keys.sender("participant-a", 1).unwrap();
        let env1 = sender1.seal(b"post-removal").unwrap();
        let mut receiver1 = keys.receiver("participant-a", 1).unwrap();
        assert_eq!(receiver1.open(&env1).unwrap(), b"post-removal");
    }

    #[test]
    fn chat_requires_password_protected_meeting() {
        let open = meeting(false);
        assert_eq!(open.require_chat_available().unwrap_err(), MeetError::ChatRequiresPassword);
        assert_eq!(MeetError::ChatRequiresPassword.code(), "chat_requires_password");
        let protected = Meeting::new("t", "o", "x", NOW, NOW + 60, None, None, None, Some("pw"), false, MeetingSettings::default(), NOW).unwrap();
        assert!(protected.require_chat_available().is_ok());
        // The chat content key is NOT the join verifier: knowing the
        // stored SHA-256 hash gives no chat key (different domain,
        // KDF-derived), and a different meeting id gives a different
        // key for the same password.
        let a = chat_keys("pw", "meeting-a");
        let b = chat_keys("pw", "meeting-b");
        let mut sa = a.sender("p", 0).unwrap();
        let env = sa.seal(b"x").unwrap();
        let mut rb = b.receiver("p", 0).unwrap();
        assert!(rb.open(&env).is_err());
    }

    #[test]
    fn hex_round_trip_and_typed_errors() {
        assert_eq!(hex_encode_pub(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(hex_decode("deadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }
}
