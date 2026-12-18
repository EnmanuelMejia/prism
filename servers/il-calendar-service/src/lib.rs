//! `il-calendar-service` — Interstitium Calendar: the account-scoped
//! calendar service over `il-calendar-core` (spec §2.3, rows C-1..C-11).
//!
//! Implemented in this slice (Prism acceleration lane L-62, 2026-11-17):
//!
//! - **C-1 calendars** — create / get / list / update / delete over the
//!   core's [`Calendar`] (name, color, timezone). The core's `Calendar`
//!   has **no visibility field**, so per-calendar `visibility`
//!   (`private` | `shared` | `public`) is a service-level field stored
//!   alongside the core record and returned in every calendar view; it
//!   is descriptive metadata here — access is governed by the ACL
//!   below, never by the visibility label alone.
//! - **C-2 sharing** — per-calendar grants of the core's [`CalRole`]
//!   `Viewer` / `Editor`, stored as the core's [`CalendarAclEntry`]
//!   records (`POST/GET /api/v1/calendars/{id}/shares`,
//!   `DELETE .../shares/{principal}`) and enforced on every read and
//!   write: a Viewer may read, expand, export and RSVP but may not
//!   create / edit / delete events, manage shares or modify the
//!   calendar (`403`); an Editor may do everything except update /
//!   delete the calendar itself and is, per the core's grant rule,
//!   allowed to grant and revoke; a caller with no access cannot
//!   distinguish the calendar from a nonexistent one (`404`
//!   isolation, the suite pattern). The owner is implicitly `Owner`
//!   and can never be granted or revoked, exactly as in the core.
//! - **C-4 events + recurrence** — event CRUD on the core's [`Event`] /
//!   [`EventDraft`] model. A recurrence is accepted either as an RRULE
//!   string (`rrule`, or `recurrence` as a string) parsed **only** by
//!   the core's [`Recurrence::parse_rrule`], or as a structured
//!   [`Recurrence`] object checked by the core's `validate`. Draft
//!   validation (name, timezone, time range, rule invariants) is run
//!   through a scratch core [`CalendarStore`] so the core — not this
//!   service — is the validator. Range queries
//!   (`GET /api/v1/calendars/{id}/occurrences` and
//!   `.../events/{eid}/occurrences?start=&end=`) materialize
//!   occurrences **only** through the core's [`expand`] — this service
//!   contains no recurrence engine of its own. Event views carry the
//!   core's [`event_etag`] and the rule's canonical
//!   `to_rrule_string()` form; `PUT` / `DELETE` on an event honor an
//!   `If-Match` header against that ETag (stale → `412`).
//!   **This-and-following edits (C-4):** a `PUT` carrying
//!   `"scope": "this_and_following"` and `"from": <occurrence start>`
//!   splits the series at that occurrence through the core's
//!   [`split_series`]: the stored event is truncated to the
//!   occurrences before `from` and a NEW event (own id, own ETag)
//!   carrying the request body's fields takes `from` onward, with
//!   the rule and EXDATE partition the core computes. The body's
//!   `start` must equal `from`; its recurrence/exdates fields are
//!   not taken for the tail (the core computes both). The response
//!   carries both halves (`original` / `new_event`, plus `event` as
//!   the truncated original — the PUT target). ACL and `If-Match`
//!   are enforced exactly as for a whole-series replace, and a
//!   typed split error (non-occurrence / EXDATE-excluded / first
//!   occurrence / non-recurring → `400` with the core's code)
//!   changes nothing. No scope (or `"series"`) is the unchanged
//!   whole-series replace; an unknown scope is a `400`, never a
//!   silent replace.
//! - **C-5 reminders** — multiple core [`Reminder`]s per event, set at
//!   create / replace, attached afterwards
//!   (`POST .../events/{eid}/reminders`), listed, removed by offset,
//!   and answerable as due firings through the core's
//!   [`due_reminders`] tick function
//!   (`GET /api/v1/calendars/{id}/reminders/due?start=&end=`).
//!   Free/busy over a range is the core's [`free_busy`]
//!   (`GET /api/v1/calendars/{id}/freebusy?start=&end=`). All-day
//!   flags and timezone names ride the core model unchanged.
//! - **C-3 RSVP tracking** — attendees ride the core model
//!   ([`Attendee`] + [`AttendeeStatus`]);
//!   `POST .../events/{eid}/rsvp` updates an existing attendee's
//!   status and reads it back. The RSVP operation generates no
//!   organizer notification, so its response's `"email_sent":
//!   false` is the service-wide semantics (see below), not a
//!   missing seam.
//! - **C-3 invitations + iTIP scheduling (lane L-135)** — the
//!   scheduling layer behind a mail seam ([`CalendarMailAdapter`],
//!   mirroring the fax service's F-3 seam: trait + unconfigured
//!   default; a plain-SMTP submission binding
//!   ([`SmtpCalendarMailAdapter`], lane L-148) is wired when
//!   `IL_CALENDAR_SMTP_HOST` is set — STARTTLS and SMTP AUTH
//!   remain unbuilt).
//!   On JSON-API event create / replace (incl. a split's head +
//!   tail) / delete, one invitation payload per attendee is
//!   generated: `METHOD:REQUEST` (create/update) or
//!   `METHOD:CANCEL` (delete), rendered by the core's additive
//!   [`event_to_itip_ics`] (the serializer's own VEVENT body plus
//!   `SEQUENCE` + `ORGANIZER`; `UID` is the event id verbatim).
//!   `ORGANIZER` is the calendar owner's identity — the model's
//!   only organizer representation; the core has no organizer
//!   field and none is invented. `SEQUENCE` is a per-event
//!   service-persisted counter (create 0, each later update or
//!   delete +1; the core model has no sequence field, and neither
//!   its global sync `seq` nor `updated_at` is one). Each payload
//!   attempt persists a delivery record (attendee, method,
//!   sequence, outcome `sent` | `not_wired` | `adapter_error`),
//!   listed at `GET .../events/{eid}/invitations` — including
//!   after deletion, so CANCELs stay auditable. With the default
//!   unconfigured adapter every record is `not_wired` and no
//!   email is sent. `email_sent` semantics, service-wide and
//!   pinned: true iff the operation that returned it generated
//!   at least one invitation/notification the configured adapter
//!   accepted (see [`email_sent_of`]). DAV PUT/DELETE and .ics
//!   import generate NO invitations — they are inbound sync, not
//!   organizer mail flow. (The DAV surface's own delivery
//!   trigger is the scheduling POST, landed L-137 — see the
//!   C-6 scheduling bullet below; it writes records in this
//!   same family, with the added `delivered_local` outcome for
//!   inbox delivery to local users.)
//!   **Inbound REPLY:** `POST .../events/{eid}/itip-reply` with a
//!   `text/calendar` iTIP body, parsed by the core's
//!   [`parse_ics`]: `METHOD` must be `REPLY` (anything else is a
//!   typed refusal — inbound `REQUEST` is organizer-side and out
//!   of scope), the VEVENT's `UID` must name the path event,
//!   its single `ATTENDEE` must be an attendee of the event, and
//!   its `PARTSTAT` updates that attendee's status (the field
//!   the RSVP endpoint writes). A REPLY with a `SEQUENCE` older
//!   than the event's current invitation sequence is refused
//!   `409 stale_itip_sequence` (an old reply must not resurrect
//!   a superseded state); one with no `SEQUENCE` is applied and
//!   the absence is on its audit record. A REPLY for a deleted
//!   or unknown event is a typed `404`, never a resurrection.
//!   Every parsed reply appends one audit record (applied, or
//!   refused with its reason), listed at
//!   `GET .../events/{eid}/itip-replies`. File import semantics
//!   are unchanged: [`parse_ics`] still reports `METHOD` as
//!   not-applied there — the REPLY path is separate from import.
//! - **C-9 event attachments** — events carry the core's
//!   [`Attachment`] records (reference-only: filename, optional
//!   content type, opaque Drive/URI reference, optional DECLARED
//!   size in bytes — declared data, never verified against bytes
//!   this service does not hold) in create / replace / read JSON,
//!   in the core's own field shape. Update semantics are the
//!   existing whole-event replace idiom: a PUT's `attachments`
//!   replace the event's attachments with the event (an absent
//!   field means none) — no sub-resource endpoints are invented,
//!   exactly as attendees and reminders-at-create already work.
//!   An attachment with an empty filename or reference is a typed
//!   `400 invalid_attachment` (the core's validation, run through
//!   the scratch-store draft validation like every other field).
//!   Attachments enter the core's ETag canonical form, ride the
//!   .ics export/import as `ATTACH;VALUE=URI` (an inline
//!   `VALUE=BINARY` attachment is a typed import rejection,
//!   `unsupported_attachment` — its bytes are never stored as a
//!   reference), and ride CalDAV resources with no DAV-specific
//!   code: a DAV PUT carrying `ATTACH` creates an event whose
//!   attachments the JSON API returns, and vice versa (pinned by
//!   test). **Conferencing links** are NOT a new field: the model
//!   has no URL-shaped event field, and Meet's sync (lane L-109)
//!   already carries the join link in `location` with the link
//!   repeated in `description` — C-9's conferencing clause is
//!   served by that existing location/description pattern, and
//!   inventing a parallel field Meet would ignore is refused.
//! - **C-10 invitee-only visibility (lane L-138)** — event
//!   details (title, description, location, attendee list,
//!   attachment metadata) are visible only to users with a
//!   legitimate relationship to the event: the calendar owner
//!   and the principals holding a C-2 sharing grant. The one
//!   ACL above is enforced on every read surface — the JSON
//!   API (calendar/event get + list, occurrence range queries,
//!   reminder lists + the due list, free/busy, RSVP reads,
//!   invitation and reply-audit lists, JSON + .ics export),
//!   the CalDAV surface (resource GET/PROPFIND, PROPFIND
//!   Depth-1 home enumeration, sync-collection, calendar-query
//!   incl. the expanded-recurrence form, calendar-multiget,
//!   the free-busy REPORT, principal/home discovery and
//!   .well-known) and cross-service reads (il-meet-service's
//!   calendar client forwards the caller's own Bearer token,
//!   so the same ACL decides there too — it holds no service
//!   credential of its own). The C-7 subscription feed is the
//!   one deliberate exception in shape, not in rule: it is
//!   unauthenticated because its URL token IS the credential
//!   (a capability the calendar's readers mint and its
//!   managers revoke). A scheduling-inbox deposit is the
//!   recipient's own copy: an attendee reads the message
//!   delivered to THEIR inbox and no one else's — and that is
//!   the only event copy attendee status alone confers, since
//!   JSON/DAV reads, RSVP and iTIP REPLY all follow the
//!   calendar ACL and there is no attendee-read grant.
//!   Free/busy answers carry intervals only, never details,
//!   on every surface that serves them (the core's
//!   [`free_busy`] returns bare start/end intervals; the JSON
//!   form renders exactly those and the VFREEBUSY document
//!   renders nothing else). A caller with no access cannot
//!   distinguish a calendar or event from a nonexistent one
//!   (`404` isolation), and the negative cases are pinned by
//!   two-user tests (tests/c10_visibility.rs, plus the
//!   per-lane pins it cites). **Honest note, in spec row
//!   M-19's pattern:** this property is access control, not
//!   encryption — event content is stored readable by the
//!   server operator (on this self-hosted server the operator
//!   is the owner), and what is invitee-only is visibility
//!   between USERS. No zero-knowledge or end-to-end
//!   encryption of event content is built or claimed.
//!   External invitees are served by the standard iMIP flow —
//!   the C-3 mail seam above, `not_wired` unless the env-gated
//!   SMTP binding (lane L-148) is configured.
//! - **C-7 subscription links** — tokenized read-only ICS feeds.
//!   `POST /api/v1/calendars/{id}/subscription-links` (any caller who
//!   can read the calendar; see the handler) creates a link and
//!   returns the raw token and its feed path **exactly once**; only
//!   the token's hash (`il-platform`'s `session_hash`, the same
//!   helper this service's Bearer auth uses) is stored, following
//!   the Drive share-link discipline. The token itself is two
//!   UUIDv4 simple forms joined by a dash — the token construction
//!   `il-drive-core` uses for its share links, built from this
//!   service's existing `uuid` dependency, so it is URL-safe as a
//!   single path segment. The feed itself is
//!   `GET /api/v1/subscription-links/{token}` (also accepted with a
//!   trailing `/ics`), **unauthenticated**: the token IS the
//!   credential. It renders the calendar's CURRENT state through
//!   the same core serializer as the authenticated `.ics` export,
//!   so an event added after link creation appears in the next
//!   fetch. Unknown, revoked and expired tokens all return the
//!   identical `404` — the feed never reveals which. Expiry is
//!   caller-set at creation (`expires_at`, unix seconds; valid
//!   strictly before it, the Drive validation rule; none = no
//!   expiry); a past expiry is accepted at creation and the link is
//!   simply born expired (the Pass Send precedent), keeping expiry
//!   handling in the feed alone. Links may carry an optional
//!   caller `label`. Management —
//!   `GET /api/v1/calendars/{id}/subscription-links` and
//!   `DELETE /api/v1/calendars/{id}/subscription-links/{link_id}` —
//!   follows the share-management rule: a caller with no access
//!   gets the usual `404` isolation, a Viewer gets `403`, and
//!   Owner/Editor may list and revoke; revocation takes effect
//!   immediately. Link views are metadata only (id, calendar id,
//!   created/expiry/revoked state, label) and **never carry the
//!   token hash** — the alias/org services' public-view precedent,
//!   whose domain views omit their verification-token hashes.
//! - **C-8 export (JSON + .ics)** —
//!   `GET /api/v1/calendars/{id}/export` returns the calendar and its
//!   events as this service's JSON (with `"ics_available": true`),
//!   and `.../export/ics` (or `?format=ics`) returns the core's
//!   iCalendar serializer output ([`calendar_to_ics`]) with content
//!   type `text/calendar`. Both forms pass through the exact same
//!   access check (`visible`): export is not an ACL back door — a
//!   caller with no access gets the same 404 isolation from both,
//!   and a Viewer (who may export, per C-2) gets both.
//! - **C-8 import (.ics)** —
//!   `POST /api/v1/calendars/{id}/import` with a `text/calendar`
//!   body runs the core's [`parse_ics`] against the target
//!   calendar and stores every event it imports. Write access is
//!   required exactly as for event creation (a Viewer gets `403`,
//!   a caller with no access the usual `404` isolation). The
//!   response carries the core's per-event report verbatim in
//!   shape: `imported` (each with the stored event's view, the
//!   foreign UID and source stamps the core reported, and its
//!   named warnings) and `rejected` (each with the core reason's
//!   stable `code` and message). Import is **atomic per event**:
//!   one bad VEVENT never rolls back the good ones — the report
//!   says exactly which landed — while a document the core refuses
//!   whole (not ICS at all, unterminated, wrong VERSION) is a
//!   `400` (`invalid_ics`) and imports nothing. Imported events
//!   are ordinary stored events (fresh service ids, stamped with
//!   the import time), so they persist and rebuild on restart
//!   like any other event.
//! - **C-8 provider import (lane L-149)** —
//!   `POST /api/v1/calendars/{id}/import-from-provider` pulls a
//!   live provider account's calendar through the provider seam
//!   ([`CalendarProviderAdapter`], mirroring the C-3 mail seam:
//!   trait + unconfigured default) and runs the fetched document
//!   through the exact same parse + store path as file import —
//!   same ACL rule (a Viewer gets `403`), same per-event report,
//!   plus `"source": "provider"` and the binding's name (file
//!   import carries `"source": "file"`). A fetch failure is a
//!   typed `502` and imports nothing; with no binding configured
//!   the outcome is a typed `502 provider_not_configured` and no
//!   network call is made. The first real binding is
//!   [`CalDavProviderAdapter`]: a hand-rolled CalDAV
//!   `calendar-query` REPORT client over plain HTTP with HTTP
//!   Basic auth, env-gated on `IL_CALENDAR_PROVIDER_URL`.
//!   Imported events generate NO invitations — inbound sync,
//!   exactly as file import. **Named remainders, stated
//!   plainly:** a native Google Calendar API (OAuth) binding is
//!   NOT built — it is credentials-gated — and `https://`
//!   provider URLs are refused with a typed error naming TLS,
//!   because this tree has no TLS stack; HTTPS provider URLs
//!   await one. An `https://` URL is never silently downgraded
//!   to plain HTTP.
//! - **C-6 CalDAV two-way sync (lane L-126)** — the core's
//!   DAV-shaped model wrapped in real HTTP under `/caldav/`:
//!   each calendar is the collection `/caldav/{calendar_id}/` and
//!   each event the resource `/caldav/{calendar_id}/{event_id}.ics`
//!   (the core's href shape verbatim; the resource name is the
//!   event id, which is also the iCalendar UID). `GET` returns
//!   the single-event iCalendar document (the core serializer
//!   over the one event) with the core ETag in the `ETag`
//!   header; `PUT` consumes that same form through the core's
//!   file-level parser (a document accounting for != 1 VEVENT →
//!   `400 expected_single_event`; a parser rejection surfaces
//!   with its reason code, nothing stored; a UID that disagrees
//!   with the resource name → `400 uid_mismatch`) and enforces
//!   `If-Match` / `If-None-Match: *` (stale → `412`); `DELETE`
//!   removes the resource outright under the same `If-Match`
//!   rule, leaving a change-log tombstone. A recurring resource
//!   is the MASTER event (RRULE + EXDATEs as stored) — GET
//!   returns the master, never an expansion, and the L-122 split
//!   halves are two ordinary resources. `PROPFIND` answers `207`
//!   Multi-Status (Depth `0` = collection only, `1` = members,
//!   absent = `0`, anything else incl. `infinity` → `403`
//!   `propfind-finite-depth`; the collection carries sync-token
//!   + getctag and a supported-report-set naming sync-collection),
//!   and `REPORT sync-collection` (RFC 6578) answers deltas
//!   driven by a persisted change log in the core's `ChangeEntry`
//!   form with the core's token semantics (token 0 / empty =
//!   initial sync; a token ahead of the log → `403` with the
//!   `valid-sync-token` error, the recoverable restart signal).
//!   ACL is the JSON endpoints' own: no access → `404`
//!   isolation, Viewer read-only (`403` on PUT/DELETE). DAV and
//!   the JSON API operate on the SAME store, so a change through
//!   either surface is visible through the other. Because
//!   `il_platform::Response` cannot carry headers, this service
//!   serves through its own loop (see the CalDAV section below)
//!   — connection semantics are il-platform's. NOT in this
//!   slice, named plainly: the `calendar-query` and
//!   `calendar-multiget` REPORTs (both landed L-127), the
//!   free-busy REPORT and principal discovery (both landed
//!   L-128), scheduling via DAV POST (landed L-137 — see the
//!   C-6 scheduling bullet below), and
//!   time-range expansion on resources (the expanded-recurrence
//!   form — landed L-136, see the C-6 expansion bullet below).
//! - **C-6 CalDAV query REPORTs (lane L-127)** — the two REPORTs
//!   L-126 named as exclusions, built on a hand-rolled minimal
//!   XML tree parser (the DAV section's shape, extended from the
//!   flat element-text scan). `REPORT calendar-query` (RFC 4791
//!   §9.7): a VEVENT comp-filter whose time-range matches when
//!   the core's [`expand`] materializes an occurrence
//!   overlapping the range — recurring masters match on any
//!   occurrence and the MASTER resource is returned, exactly
//!   the JSON range endpoint's set for the same range — ANDed
//!   with prop-filters (text-match over SUMMARY / DESCRIPTION /
//!   LOCATION / STATUS / UID / ATTENDEE, is-not-defined against
//!   the model's real definedness). Anything outside that
//!   subset (param-filters, nested comp-filters, text-match on
//!   non-text properties) is refused `403` `unsupported-filter`,
//!   and a malformed or misplaced filter is `403`
//!   `valid-filter` — never a silently widened result. (The
//!   `expand` / `limit-recurrence-set` elements this slice
//!   refused alongside them landed L-136 — see the C-6
//!   expansion bullet below.) `REPORT
//!   calendar-multiget` (§9.8): one response per requested href
//!   in request order, live resources with their data, unknown
//!   or foreign-collection hrefs as per-href `404` entries in
//!   the same multistatus. Both honor the request's property
//!   selection (allprop / propname / named props, unknown props
//!   answered with a `404` propstat) and the PROPFIND
//!   supported-report-set now advertises exactly these three
//!   REPORTs, pinned by test. ACL is the DAV surface's own
//!   (queries are reads: Viewer included, stranger `404`, no
//!   token `401`). Still NOT in this service after this
//!   slice, named plainly: scheduling via DAV POST (landed
//!   L-137 — see the C-6 scheduling bullet below) and the
//!   expanded-recurrence form of calendar-data (the free-busy
//!   REPORT and principal discovery landed L-128, below; the
//!   expanded form itself landed L-136).
//! - **C-6 CalDAV free-busy REPORT + discovery (lane L-128)** —
//!   `REPORT free-busy-query` (RFC 4791 §9.9) on a calendar
//!   collection (that calendar only) or on the calendar home
//!   `/caldav/` (every calendar the caller can access, pooled
//!   into ONE core [`free_busy`] call): `200` with a
//!   `text/calendar` VFREEBUSY document whose `FREEBUSY`
//!   intervals are the core's busy intervals verbatim —
//!   CONFIRMED events only (tentative and cancelled excluded,
//!   the core's documented policy), overlapping or touching
//!   intervals merged by the core, recurring occurrences from
//!   the core's [`expand`]. The core model has NO transparency
//!   (TRANSP) concept — its importer rejects
//!   `TRANSP:TRANSPARENT` rather than carrying it — so every
//!   non-cancelled, confirmed event is `FBTYPE=BUSY` and no
//!   other busy type is ever emitted. `UID` is minted fresh
//!   per response and `DTSTAMP` is the response time. A
//!   malformed, missing or inverted time-range is a typed
//!   `400 invalid_time_range`; a collection the caller cannot
//!   access is the usual `404` isolation. Discovery (RFC 5397
//!   + RFC 6764 shape): the principal URL is
//!   `/principals/{identity}/`, derived ONLY from the
//!   authenticated Bearer identity — a principal path naming
//!   anyone else is a `404`. `PROPFIND` on `/`, on `/caldav/`
//!   or on the principal URL returns `current-user-principal`;
//!   the principal URL also returns `calendar-home-set`
//!   (`/caldav/`, the collection root under which the caller's
//!   calendars live), and `PROPFIND` Depth `1` on the home
//!   lists exactly the calendars the caller's ACL can see —
//!   the same [`effective_access`] filter the JSON calendar
//!   list uses, no second ACL path. `GET /.well-known/caldav`
//!   answers `308` (chosen over `301`: it preserves the
//!   request method across the redirect) with `Location` set
//!   to the caller's principal URL. Unauthenticated discovery
//!   of any of these is `401` — home sets are never leaked.
//!   The PROPFIND supported-report-set now advertises exactly
//!   the four implemented REPORTs (sync-collection,
//!   calendar-query, calendar-multiget, free-busy-query).
//!   Still NOT in this service after this slice, named plainly:
//!   scheduling via DAV POST (landed L-137 — see the C-6
//!   scheduling bullet below). (The iMIP email scheduling flow
//!   itself landed L-135 — see the C-3 bullet above; the
//!   expanded-recurrence form this slice still named as a
//!   remainder landed L-136, below.)
//! - **C-6 CalDAV expanded recurrence (lane L-136)** — the
//!   `expand` and `limit-recurrence-set` elements of
//!   `calendar-data` (RFC 4791 §9.6.5 / §9.6.6), the form
//!   L-127 refused typed as a named remainder, now served by
//!   `calendar-query` and `calendar-multiget` — the two REPORTs
//!   that return calendar-data (sync-collection, PROPFIND and
//!   free-busy carry none and are untouched; the
//!   supported-report-set does not change, these being
//!   calendar-data elements, not REPORTs). With `expand`, a
//!   selected recurring event's data is ONE VEVENT PER
//!   OCCURRENCE overlapping the expand range INSTEAD of the
//!   master, rendered by the core's new additive
//!   [`calendar_to_expanded_ics`]: shared master UID and
//!   DTSTAMP, `RECURRENCE-ID` = the occurrence's generated
//!   start (an EXDATEd occurrence simply never appears —
//!   expansion is the core's [`expand`], which generates then
//!   EXDATE-filters), DTSTART/DTEND = the occurrence's own
//!   window (generated start + the master's duration), no
//!   RRULE/EXDATE, and the master's SUMMARY / attendees /
//!   attachments / reminders carried on every instance.
//!   Non-recurring events return in master form as always.
//!   The query filter still selects WHICH resources answer;
//!   expand bounds only their instances (the two ranges are
//!   independent, pinned by test). `limit-recurrence-set`
//!   bounds the recurrence set considered: without expand, a
//!   master whose set never intersects the limit range is
//!   excluded (an intersecting master returns whole, never
//!   truncated); with expand, instances are clipped to the
//!   two ranges' intersection. Both ranges are REQUIRED and
//!   strict — a missing, unparseable or inverted range is
//!   `403` `valid-filter`. Determinism + size honesty:
//!   instances are chronological (the core's generation
//!   order), and a per-resource cap of 1,000 instances fails
//!   the REPORT with a typed `400 expansion_too_large` —
//!   never a silent truncation. Plain calendar-data responses
//!   are byte-identical to before this lane. The DAV remainder
//!   after this slice is DAV POST scheduling only (landed
//!   L-137, below — no named DAV remainder remains).
//! - **C-6 CalDAV scheduling via DAV POST (lane L-137)** —
//!   RFC 6638 scheduling, the last named DAV remainder.
//!   `POST /principals/{identity}/outbox/` — the scheduling
//!   outbox as a principal collection (RFC 6638 §2.1's model;
//!   the principal URL is this service's principal surface,
//!   while the `/caldav/` home's children are calendar
//!   collections addressed by server-minted ids) — with
//!   `Originator` / `Recipient` headers and a `text/calendar`
//!   body carrying exactly one iTIP message. The principal's
//!   PROPFIND advertises `schedule-outbox-URL` and
//!   `schedule-inbox-URL`; scheduling POST is not a REPORT and
//!   no supported-report-set changes. The Originator
//!   (whitespace-trimmed, `mailto:` stripped — the service's
//!   only address normalization; identities compare verbatim)
//!   must equal the authenticated identity: a mismatch is a
//!   typed `403 originator_mismatch` and nothing is processed.
//!   The message names a STORED event by UID — the POST is the
//!   delivery trigger for an event the organizer already
//!   created (DAV PUT/DELETE and import still generate no
//!   invitations, L-135 rule unchanged); an unknown UID is a
//!   typed `404` and the POST never creates an event.
//!   `REQUEST` delivers per Recipient at the event's current
//!   invitation sequence (a body SEQUENCE older than current
//!   is a whole-request `409 stale_itip_sequence`); `CANCEL`
//!   delivers at the next sequence and then removes the event
//!   with its change-log tombstone, exactly the JSON delete's
//!   end state. Delivery branches per recipient: a LOCAL
//!   calendar user (an auth-map identity, a calendar owner, or
//!   an ACL principal) gets the message deposited in their
//!   scheduling inbox — persisted records readable by
//!   PROPFIND/GET under `/principals/{identity}/inbox/` — and
//!   the delivery record reads `delivered_local`; any other
//!   recipient goes through the C-3 mail seam, so under the
//!   default unconfigured adapter their record is `not_wired`,
//!   never `sent`. Every record lands in the same
//!   [`InvitationDelivery`] family, and every payload renders
//!   from the stored event through the core's
//!   [`event_to_itip_ics`] — no second iTIP engine, no second
//!   renderer. `REPLY` is applied once through the JSON
//!   itip-reply endpoint's own application path (one shared
//!   function: same PARTSTAT field, same audit record, same
//!   stale-sequence refusal), only when the organizer is among
//!   the Recipients, with one DAV-added check — the Originator
//!   must be the reply's own ATTENDEE. Any other METHOD is a
//!   whole-request typed `400 unsupported_itip_method`. The
//!   answer is an RFC 6638 schedule-response document, one
//!   response per Recipient, whose request-status tells that
//!   recipient's truth (RFC 6638 §3.2.9 codes: `2.0` only on
//!   an actual delivery/application, `5.2` for the unwired
//!   seam, `5.1` for an adapter failure, `5.3` for a rejected
//!   or misaddressed REPLY, `3.7` for a REPLY from a
//!   non-attendee) — a mixed recipient list therefore reports
//!   differing statuses, pinned by test. Honestly still not
//!   built, named plainly: free-busy via scheduling POST (a
//!   VFREEBUSY message is refused `expected_single_event`;
//!   the free-busy REPORT is the free-busy surface), and
//!   inbox materialization — a deposit is the delivered
//!   message in the recipient's inbox collection, NOT a copy
//!   in an attendee-side calendar (this service has no
//!   default-calendar concept to materialize into).
//!
//! Named remainders (not in this slice, never faked): **C-3**'s
//! transport security and authentication for the invitation
//! adapter (the seam, payloads, records and REPLY processing
//! are built, L-135, and the plain-SMTP submission binding
//! landed L-148 — STARTTLS and SMTP AUTH are the remaining
//! binding work, and no Stalwart hook is wired), free-busy via scheduling
//! POST and scheduling-inbox materialization into attendee
//! calendars (see the C-6 scheduling bullet above), and
//! inbound iTIP REQUEST processing that would CREATE an
//! attendee-side event from a message (DAV POST REQUEST
//! delivers for stored events; it creates none), **C-9**'s client-side
//! attachment upload/download experience (the service carries
//! attachment REFERENCES only — the bytes live in Drive, and no
//! upload seam is wired here; conferencing is served by the
//! location/description pattern, see the C-9 bullet above),
//! **C-11**
//! search and agenda/day/week/month views (client concerns; the
//! range-occurrence query above is the server primitive they build
//! on). C-4's remaining gap is the RRULE set wider than the core's
//! documented subset (see the core's `Recurrence` docs).
//!
//! Persistence: `il-platform`'s JSON document store (the sibling
//! approach) — one snapshot of every calendar record, event, ACL
//! grant and (C-6) the CalDAV change log, atomically rewritten
//! per mutation, so a restart restores the exact state. The core's [`CalendarStore`] is deliberately
//! **not** the persisted state: it is not serializable and assigns
//! fresh ids on every create, so it cannot be rebuilt with stable
//! ids. This service therefore persists the core's serializable
//! record types ([`Calendar`], [`Event`], [`CalendarAclEntry`])
//! directly — exactly as `il-docs-service` persists core `Document`s
//! rather than a core store — and delegates recurrence, reminder,
//! free/busy, ETag and validation logic to the core's functions.
//!
//! Auth: Bearer tokens, the suite pattern (as `il-docs-service`) —
//! validated against the auth service's introspection endpoint when
//! `IL_AUTH_INTROSPECT_URL` is configured, and/or against configured
//! token→identity pairs (`IL_CALENDAR_SERVICE_TOKENS`,
//! comma-separated `token=identity` entries; a bare token maps to
//! `service-token`). The Bearer identity IS the account. The core
//! principal is that identity string (sharing grants name suite
//! identities; attendees are named by email, as the core models
//! them). Missing/invalid token → 401 on every API route except
//! the C-7 subscription feed, which is unauthenticated by design:
//! its URL token is the credential (see above).
//!
//! Errors: typed JSON `{error, code}` everywhere. Core
//! [`CalendarError`]s map as: not-found class → 404, invalid
//! name/time-range/timezone/rule → 400, permission → 403,
//! precondition (stale ETag) → 412.

use il_calendar_core::{
    calendar_to_expanded_ics, calendar_to_ics, due_reminders, event_etag, event_to_itip_ics,
    expand, free_busy, parse_ics,
    split_series, Attachment, Attendee, AttendeeStatus, CalRole, Calendar, CalendarAclEntry,
    CalendarError, CalendarId, CalendarStore, ChangeEntry, ChangeKind, Event, EventDraft, EventId,
    EventOverride, EventStatus, IcsImportWarning, Recurrence, RejectedImport, Reminder,
    SyncChanges,
};
use il_platform::{
    constant_time_eq, health_json, now_unix, session_hash, JsonStore, PlatformError, Request,
    Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, token -> identity)
// ---------------------------------------------------------------------------

/// Bearer-token validation mapping each accepted token to the calendar
/// account identity it acts as. Only SHA-256 hashes of tokens are held.
#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    token_hashes: Vec<(String, String)>, // (token hash, identity id)
    introspect_url: Option<String>,
}

impl ServiceAuth {
    pub fn new(pairs: &[(&str, &str)], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth {
            token_hashes: pairs
                .iter()
                .map(|(t, id)| (session_hash(t), id.to_string()))
                .collect(),
            introspect_url,
        }
    }

    pub fn from_env() -> ServiceAuth {
        let mut pairs = Vec::new();
        for entry in std::env::var("IL_CALENDAR_SERVICE_TOKENS")
            .unwrap_or_default()
            .split(',')
        {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            match entry.split_once('=') {
                Some((token, identity)) => {
                    pairs.push((session_hash(token.trim()), identity.trim().to_string()))
                }
                None => pairs.push((session_hash(entry), "service-token".to_string())),
            }
        }
        ServiceAuth {
            token_hashes: pairs,
            introspect_url: std::env::var("IL_AUTH_INTROSPECT_URL").ok(),
        }
    }

    fn authenticate(&self, request: &Request) -> Result<String, Response> {
        let Some(token) = request.bearer_token() else {
            return Err(typed(401, "unauthorized", "missing or malformed session token"));
        };
        let hash = session_hash(token);
        if let Some((_, identity)) = self.token_hashes.iter().find(|(h, _)| h == &hash) {
            return Ok(identity.clone());
        }
        if let Some(url) = &self.introspect_url {
            if let Some(identity_id) = introspect(url, token) {
                return Ok(identity_id);
            }
        }
        Err(typed(401, "unauthorized", "invalid or expired session"))
    }
}

/// Ask the suite auth service whether `token` is a live suite session
/// (same mechanism as `il-pass-service` / `il-docs-service`).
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

pub struct CalendarConfig {
    pub auth: ServiceAuth,
    /// C-3 mail seam (iMIP invitations). Unconfigured by default;
    /// [`CalendarConfig::from_env`] wires the plain-SMTP binding
    /// ([`SmtpCalendarMailAdapter`]) when `IL_CALENDAR_SMTP_HOST`
    /// is set.
    pub mail_adapter: Arc<dyn CalendarMailAdapter + Send + Sync>,
    /// C-8 provider seam (live provider account import).
    /// Unconfigured by default; [`CalendarConfig::from_env`] wires
    /// the CalDAV binding ([`CalDavProviderAdapter`]) when
    /// `IL_CALENDAR_PROVIDER_URL` is set.
    pub provider_adapter: Arc<dyn CalendarProviderAdapter + Send + Sync>,
}

impl CalendarConfig {
    pub fn from_env() -> CalendarConfig {
        let mail_adapter: Arc<dyn CalendarMailAdapter + Send + Sync> =
            match SmtpCalendarMailAdapter::from_env() {
                Some(adapter) => Arc::new(adapter),
                None => Arc::new(UnconfiguredCalendarMailAdapter),
            };
        let provider_adapter: Arc<dyn CalendarProviderAdapter + Send + Sync> =
            match CalDavProviderAdapter::from_env() {
                Some(adapter) => Arc::new(adapter),
                None => Arc::new(UnconfiguredCalendarProviderAdapter),
            };
        CalendarConfig { auth: ServiceAuth::from_env(), mail_adapter, provider_adapter }
    }

    /// Constructor with an explicit auth setup; both seams stay
    /// unconfigured (the fax-service `with_adapter` shape).
    pub fn with_auth(auth: ServiceAuth) -> CalendarConfig {
        CalendarConfig {
            auth,
            mail_adapter: Arc::new(UnconfiguredCalendarMailAdapter),
            provider_adapter: Arc::new(UnconfiguredCalendarProviderAdapter),
        }
    }

    /// Constructor with the mail seam explicit; the provider seam
    /// stays unconfigured.
    pub fn with_mail_adapter(
        auth: ServiceAuth,
        mail_adapter: Arc<dyn CalendarMailAdapter + Send + Sync>,
    ) -> CalendarConfig {
        CalendarConfig {
            auth,
            mail_adapter,
            provider_adapter: Arc::new(UnconfiguredCalendarProviderAdapter),
        }
    }

    /// Constructor with the provider seam explicit; the mail seam
    /// stays unconfigured.
    pub fn with_provider_adapter(
        auth: ServiceAuth,
        provider_adapter: Arc<dyn CalendarProviderAdapter + Send + Sync>,
    ) -> CalendarConfig {
        CalendarConfig {
            auth,
            mail_adapter: Arc::new(UnconfiguredCalendarMailAdapter),
            provider_adapter,
        }
    }

    /// Constructor with every seam explicit (test doubles in
    /// tests; real adapters in a deployment).
    pub fn with_adapters(
        auth: ServiceAuth,
        mail_adapter: Arc<dyn CalendarMailAdapter + Send + Sync>,
        provider_adapter: Arc<dyn CalendarProviderAdapter + Send + Sync>,
    ) -> CalendarConfig {
        CalendarConfig { auth, mail_adapter, provider_adapter }
    }
}

// ---------------------------------------------------------------------------
// C-3 mail seam — same honesty discipline as the fax service's F-3
// seam (`FaxMailAdapter`): unconfigured adapters make NO network
// call and confirm NOTHING; a delivery is `sent` only when an
// adapter returns `Ok`. The live binding is
// [`SmtpCalendarMailAdapter`] (lane L-148): a plain-SMTP submission
// client, wired by [`CalendarConfig::from_env`] only when
// `IL_CALENDAR_SMTP_HOST` is set. STARTTLS and SMTP AUTH are NOT
// implemented — they are the named remaining binding work, along
// with any Stalwart hook; nothing in this build claims them.
// ---------------------------------------------------------------------------

/// A named seam failure: the operation stopped at the seam, or the
/// adapter reported a real failure. Never a silent success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalendarSeamError {
    NotConfigured { operation: &'static str },
    Failed { operation: &'static str, reason: String },
}

impl std::fmt::Display for CalendarSeamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CalendarSeamError::NotConfigured { operation } => {
                write!(f, "seam not configured (operation: {operation})")
            }
            CalendarSeamError::Failed { operation, reason } => {
                write!(f, "seam operation {operation} failed: {reason}")
            }
        }
    }
}

impl std::error::Error for CalendarSeamError {}

pub type CalendarMailSeamResult<T> = Result<T, CalendarSeamError>;

/// One outbound iTIP invitation message, addressed to ONE attendee
/// (iMIP is per-recipient mail). `ics` is the full scheduling
/// message rendered by the core's [`event_to_itip_ics`]: it carries
/// `METHOD`, this delivery's `SEQUENCE`, the `ORGANIZER` (the
/// calendar owner's identity) and the event's `UID` (the core
/// event id, the exporter's UID form verbatim).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationPayload {
    pub to: String,
    pub organizer: String,
    pub calendar_id: String,
    pub event_id: String,
    /// `"REQUEST"` | `"CANCEL"`.
    pub method: String,
    pub sequence: u64,
    pub subject: String,
    pub ics: String,
}

/// C-3 mail seam: hand one invitation to the mail system
/// (an SMTP submission server via [`SmtpCalendarMailAdapter`],
/// or another deployment binding). `Ok` means the mail
/// system accepted the message — the only way a delivery record
/// reaches the `sent` outcome.
pub trait CalendarMailAdapter {
    /// Adapter name recorded on deliveries it confirms (test
    /// doubles are named as test doubles).
    fn name(&self) -> &str;
    fn send_invitation(&self, payload: &InvitationPayload) -> CalendarMailSeamResult<()>;
}

/// The fallback mail adapter, used when no SMTP submission host
/// is configured (`IL_CALENDAR_SMTP_HOST` unset or invalid): it
/// makes NO network call, so every invitation stops at the seam
/// with the `not_wired` outcome.
pub struct UnconfiguredCalendarMailAdapter;

impl CalendarMailAdapter for UnconfiguredCalendarMailAdapter {
    fn name(&self) -> &str {
        "unconfigured-mail"
    }
    fn send_invitation(&self, _payload: &InvitationPayload) -> CalendarMailSeamResult<()> {
        Err(CalendarSeamError::NotConfigured { operation: "send_invitation" })
    }
}

/// C-3 live mail binding (lane L-148): a plain-SMTP submission
/// client — the tree's first SMTP client, hand-rolled over
/// `std::net::TcpStream` in the same style as this service's
/// auth introspection call. One connection per invitation:
/// greeting → `EHLO` (with `HELO` fallback) → `MAIL FROM` →
/// `RCPT TO` → `DATA` → `QUIT`, with the reply code checked at
/// every step; any refusal, I/O error or timeout is a typed
/// [`CalendarSeamError::Failed`] — never a silent success, and
/// `Ok` only after the server accepts the message body (250
/// after DATA).
///
/// The message is a single `text/calendar` part (iMIP): `From`
/// is the payload's organizer, `To` the attendee, `Subject` the
/// payload's subject, and the body is the payload's ICS with
/// line endings normalized to CRLF and leading dots stuffed
/// per RFC 5321 §4.5.2. Envelope and header values are refused
/// (typed, before any connection) when they carry characters
/// that could break out of their field (`<`, `>`, CR, LF in an
/// address; CR/LF in the subject).
///
/// Env-gated configuration (read by [`CalendarConfig::from_env`]
/// through [`SmtpCalendarMailAdapter::from_env`]):
/// - `IL_CALENDAR_SMTP_HOST` — the gate: unset/empty ⇒ NOT wired
///   (the unconfigured adapter serves, outcomes stay `not_wired`).
/// - `IL_CALENDAR_SMTP_PORT` — default 25; an unparsable or zero
///   value leaves the binding unwired rather than guessing.
/// - `IL_CALENDAR_SMTP_HELO` — EHLO/HELO name, default
///   `localhost`.
/// - `IL_CALENDAR_SMTP_TIMEOUT_SECS` — per-read/write timeout,
///   default 10; unparsable or zero falls back to the default.
///
/// NOT implemented, named as the remaining binding work:
/// STARTTLS (the connection is plaintext) and SMTP AUTH (no
/// credentials are sent; the adapter targets a submission
/// server that accepts mail from this host, e.g. a local
/// relay). A deployment that needs either must not treat this
/// adapter as sufficient.
pub struct SmtpCalendarMailAdapter {
    host: String,
    port: u16,
    helo_name: String,
    timeout: std::time::Duration,
}

/// Default SMTP submission port when `IL_CALENDAR_SMTP_PORT` is
/// unset.
pub const SMTP_DEFAULT_PORT: u16 = 25;
/// Default per-operation SMTP timeout, in seconds.
pub const SMTP_DEFAULT_TIMEOUT_SECS: u64 = 10;

impl SmtpCalendarMailAdapter {
    pub fn new(
        host: String,
        port: u16,
        helo_name: String,
        timeout: std::time::Duration,
    ) -> SmtpCalendarMailAdapter {
        SmtpCalendarMailAdapter { host, port, helo_name, timeout }
    }

    /// Build from the process environment; `None` ⇒ not wired
    /// (see the type docs for the gate semantics).
    pub fn from_env() -> Option<SmtpCalendarMailAdapter> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// The testable core of [`SmtpCalendarMailAdapter::from_env`]:
    /// build from an arbitrary variable lookup.
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
    ) -> Option<SmtpCalendarMailAdapter> {
        let host = get("IL_CALENDAR_SMTP_HOST")?.trim().to_string();
        if host.is_empty() {
            return None;
        }
        let port = match get("IL_CALENDAR_SMTP_PORT") {
            None => SMTP_DEFAULT_PORT,
            Some(raw) => raw.trim().parse::<u16>().ok().filter(|p| *p != 0)?,
        };
        let helo_name = get("IL_CALENDAR_SMTP_HELO")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".to_string());
        let timeout_secs = get("IL_CALENDAR_SMTP_TIMEOUT_SECS")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|s| *s > 0)
            .unwrap_or(SMTP_DEFAULT_TIMEOUT_SECS);
        Some(SmtpCalendarMailAdapter {
            host,
            port,
            helo_name,
            timeout: std::time::Duration::from_secs(timeout_secs),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn helo_name(&self) -> &str {
        &self.helo_name
    }

    fn failed(reason: String) -> CalendarSeamError {
        CalendarSeamError::Failed { operation: "send_invitation", reason }
    }

    /// Render the wire message (headers + ICS body) for one
    /// payload. Refuses header/envelope breakout characters
    /// before any network call is made.
    fn render_message(payload: &InvitationPayload) -> CalendarMailSeamResult<String> {
        for (field, value) in
            [("organizer", &payload.organizer), ("recipient", &payload.to)]
        {
            if value.chars().any(|c| matches!(c, '<' | '>' | '\r' | '\n')) {
                return Err(Self::failed(format!(
                    "{field} address {value:?} carries a character that cannot appear in an SMTP envelope address"
                )));
            }
        }
        if payload.subject.chars().any(|c| matches!(c, '\r' | '\n')) {
            return Err(Self::failed(
                "subject carries a line break; refusing to build the message".to_string(),
            ));
        }
        let mut msg = String::new();
        msg.push_str(&format!("From: {}\r\n", payload.organizer));
        msg.push_str(&format!("To: {}\r\n", payload.to));
        msg.push_str(&format!("Subject: {}\r\n", payload.subject));
        msg.push_str("MIME-Version: 1.0\r\n");
        msg.push_str(&format!(
            "Content-Type: text/calendar; method={}; charset=\"UTF-8\"\r\n",
            payload.method
        ));
        msg.push_str("Content-Transfer-Encoding: 8bit\r\n");
        msg.push_str("\r\n");
        // `str::lines` accepts LF and CRLF input and strips the
        // terminator; every line is re-emitted CRLF-terminated,
        // and a leading dot is stuffed (RFC 5321 §4.5.2).
        for line in payload.ics.lines() {
            if line.starts_with('.') {
                msg.push('.');
            }
            msg.push_str(line);
            msg.push_str("\r\n");
        }
        Ok(msg)
    }
}

/// One SMTP reply: the three-digit code and the final line's
/// text (multi-line `250-…` continuations are consumed).
fn read_smtp_reply(
    reader: &mut BufReader<TcpStream>,
) -> Result<(u16, String), String> {
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("reading the SMTP reply failed: {e}"))?;
        if n == 0 {
            return Err("the SMTP server closed the connection mid-reply".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let bytes = trimmed.as_bytes();
        if bytes.len() < 3 || !bytes[..3].iter().all(|b| b.is_ascii_digit()) {
            return Err(format!("malformed SMTP reply line: {trimmed:?}"));
        }
        let code: u16 = trimmed[..3]
            .parse()
            .map_err(|_| format!("malformed SMTP reply code in line: {trimmed:?}"))?;
        // `250-text` continues; `250 text` (or a bare `250`) ends.
        if bytes.len() > 3 && bytes[3] == b'-' {
            continue;
        }
        let text = if bytes.len() > 4 { trimmed[4..].to_string() } else { String::new() };
        return Ok((code, text));
    }
}

/// Send one command line and require one of `expected` codes.
fn smtp_command(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
    command: &str,
    expected: &[u16],
    step: &str,
) -> Result<(u16, String), String> {
    writer
        .write_all(format!("{command}\r\n").as_bytes())
        .map_err(|e| format!("sending {step} failed: {e}"))?;
    let (code, text) = read_smtp_reply(reader)?;
    if expected.contains(&code) {
        Ok((code, text))
    } else {
        Err(format!("{step} refused: SMTP {code} {text}"))
    }
}

impl CalendarMailAdapter for SmtpCalendarMailAdapter {
    fn name(&self) -> &str {
        "smtp-submission"
    }

    fn send_invitation(&self, payload: &InvitationPayload) -> CalendarMailSeamResult<()> {
        let message = Self::render_message(payload)?;
        let target = format!("{}:{}", self.host, self.port);
        let stream = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|e| Self::failed(format!("connecting to {target} failed: {e}")))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| Self::failed(format!("configuring the SMTP stream failed: {e}")))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| Self::failed(format!("configuring the SMTP stream failed: {e}")))?;
        let mut writer = stream
            .try_clone()
            .map_err(|e| Self::failed(format!("configuring the SMTP stream failed: {e}")))?;
        let mut reader = BufReader::new(stream);
        let session = (|| -> Result<(), String> {
            let (code, text) = read_smtp_reply(&mut reader)?;
            if code != 220 {
                return Err(format!("the SMTP greeting was refused: SMTP {code} {text}"));
            }
            // EHLO first; servers that refuse it (500/502/504)
            // get the HELO fallback.
            writer
                .write_all(format!("EHLO {}\r\n", self.helo_name).as_bytes())
                .map_err(|e| format!("sending EHLO failed: {e}"))?;
            let (code, text) = read_smtp_reply(&mut reader)?;
            if code != 250 {
                if matches!(code, 500 | 502 | 504) {
                    smtp_command(
                        &mut reader,
                        &mut writer,
                        &format!("HELO {}", self.helo_name),
                        &[250],
                        "HELO",
                    )?;
                } else {
                    return Err(format!("EHLO refused: SMTP {code} {text}"));
                }
            }
            smtp_command(
                &mut reader,
                &mut writer,
                &format!("MAIL FROM:<{}>", payload.organizer),
                &[250],
                "MAIL FROM",
            )?;
            smtp_command(
                &mut reader,
                &mut writer,
                &format!("RCPT TO:<{}>", payload.to),
                &[250, 251],
                "RCPT TO",
            )?;
            smtp_command(&mut reader, &mut writer, "DATA", &[354], "DATA")?;
            writer
                .write_all(message.as_bytes())
                .and_then(|_| writer.write_all(b".\r\n"))
                .map_err(|e| format!("sending the message body failed: {e}"))?;
            let (code, text) = read_smtp_reply(&mut reader)?;
            if code != 250 {
                return Err(format!("the message body was refused: SMTP {code} {text}"));
            }
            Ok(())
        })();
        // QUIT is best-effort politeness: its outcome never
        // changes an acceptance the server already gave.
        let _ = writer.write_all(b"QUIT\r\n");
        session.map_err(Self::failed)
    }
}

/// Delivery outcome: the adapter accepted the send.
pub const INVITATION_SENT: &str = "sent";
/// Delivery outcome (lane L-137): the recipient is a LOCAL
/// calendar user, so a DAV scheduling POST delivered the message
/// into their scheduling inbox inside this service — no email
/// was involved and none is claimed (this outcome never counts
/// toward `email_sent`).
pub const INVITATION_DELIVERED_LOCAL: &str = "delivered_local";
/// Delivery outcome: no mail adapter is wired; the payload was
/// generated and recorded, and NO email was sent.
pub const INVITATION_NOT_WIRED: &str = "not_wired";
/// Delivery outcome: a wired adapter reported a failure.
pub const INVITATION_ADAPTER_ERROR: &str = "adapter_error";

/// One persisted C-3 delivery record: one invitation payload, for
/// one attendee, and what the mail seam did with it. Records are
/// persisted with the service store and survive restart; they are
/// listed at `GET .../events/{eid}/invitations` (including after
/// the event's deletion — the `CANCEL` records are the point).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvitationDelivery {
    pub id: String,
    pub calendar_id: String,
    pub event_id: String,
    pub attendee: String,
    /// `"REQUEST"` | `"CANCEL"`.
    pub method: String,
    pub sequence: u64,
    /// `sent` | `not_wired` | `adapter_error` (the `INVITATION_*`
    /// constants).
    pub outcome: String,
    pub organizer: String,
    #[serde(default)]
    pub mail_adapter: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    /// The full iTIP message that was (or would have been) sent.
    pub ics: String,
    pub created_at: i64,
}

fn invitation_json(delivery: &InvitationDelivery) -> Value {
    serde_json::to_value(delivery).unwrap()
}

/// One scheduling message deposited in a LOCAL recipient's
/// scheduling inbox by a DAV scheduling POST (lane L-137,
/// RFC 6638 §2.2's collection, modeled as persisted records):
/// the full iTIP message exactly as rendered for delivery, so
/// the recipient's client reads from the inbox what a mail
/// client would have received by iMIP. Deposits are the ONLY
/// local-delivery mechanism: a deposit does not create an
/// attendee-side calendar copy (this service has no
/// default-calendar materialization — see the crate docs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleInboxItem {
    pub id: String,
    /// The local calendar user the message was delivered to.
    pub recipient: String,
    /// The originator identity that submitted the message.
    pub originator: String,
    pub calendar_id: String,
    pub event_id: String,
    /// `"REQUEST"` | `"CANCEL"` (a REPLY is applied to the
    /// organizer's event, never deposited).
    pub method: String,
    pub sequence: u64,
    /// The event's title at delivery time (the inbox listing's
    /// displayname; it survives a CANCEL's event removal).
    pub summary: String,
    /// The full iTIP message that was delivered.
    pub ics: String,
    pub received_at: i64,
}

/// One persisted audit record for an inbound iTIP `REPLY`
/// processed (or refused) by the reply endpoint. `outcome` is
/// `applied` or `refused`; a refusal always names its `reason`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItipReplyAudit {
    pub id: String,
    pub calendar_id: String,
    pub event_id: String,
    #[serde(default)]
    pub attendee: Option<String>,
    /// The reply's PARTSTAT, in the model's JSON form
    /// (`accepted` / `tentative` / `declined` / `needs_action`).
    #[serde(default)]
    pub partstat: Option<String>,
    /// The reply's `SEQUENCE`, when it carried one.
    #[serde(default)]
    pub sequence: Option<u64>,
    /// `"applied"` | `"refused"`.
    pub outcome: String,
    #[serde(default)]
    pub reason: Option<String>,
    pub received_at: i64,
}

fn itip_reply_audit_json(audit: &ItipReplyAudit) -> Value {
    serde_json::to_value(audit).unwrap()
}

// ---------------------------------------------------------------------------
// C-8 provider seam (lane L-149) — the live-import mirror of the
// C-3 mail seam above: trait + unconfigured default + a first real
// binding (CalDAV over plain HTTP, env-gated). Same honesty
// discipline: an unconfigured adapter makes NO network call and
// confirms NOTHING; a fetch is `Ok` only when the provider really
// answered with a usable calendar document. A native Google
// Calendar API (OAuth) binding is NOT built (credentials-gated),
// and HTTPS provider URLs await a TLS stack this tree does not
// have — both named remainders, refused typed, never downgraded.
// ---------------------------------------------------------------------------

/// A named provider-seam failure: the import stopped at the seam,
/// or the adapter reported a real failure. Never a silent success.
/// Mirrors [`CalendarSeamError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderSeamError {
    NotConfigured { operation: &'static str },
    Failed { operation: &'static str, reason: String },
}

impl std::fmt::Display for ProviderSeamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProviderSeamError::NotConfigured { operation } => {
                write!(f, "provider seam not configured (operation: {operation})")
            }
            ProviderSeamError::Failed { operation, reason } => {
                write!(f, "provider seam operation {operation} failed: {reason}")
            }
        }
    }
}

impl std::error::Error for ProviderSeamError {}

pub type CalendarProviderSeamResult<T> = Result<T, ProviderSeamError>;

/// C-8 provider seam: fetch one calendar's events from a live
/// provider account as a single iCalendar document (the same text
/// the file-import path consumes). `calendar_hint` names the
/// target calendar on the service side (its id); a binding whose
/// configured account holds exactly one collection may ignore it.
/// `Ok` carries the fetched document — the only way an import
/// proceeds past the seam.
pub trait CalendarProviderAdapter {
    /// Adapter name recorded on import reports it serves (test
    /// doubles are named as test doubles).
    fn name(&self) -> &str;
    fn fetch_calendar_ics(&self, calendar_hint: &str) -> CalendarProviderSeamResult<String>;
}

/// The default provider adapter when no binding is configured (no
/// `IL_CALENDAR_PROVIDER_URL` in the environment): every provider
/// import stops at the seam, no network call is made and nothing
/// is confirmed.
pub struct UnconfiguredCalendarProviderAdapter;

impl CalendarProviderAdapter for UnconfiguredCalendarProviderAdapter {
    fn name(&self) -> &str {
        "unconfigured-provider"
    }
    fn fetch_calendar_ics(&self, _calendar_hint: &str) -> CalendarProviderSeamResult<String> {
        Err(ProviderSeamError::NotConfigured { operation: "fetch_calendar_ics" })
    }
}

/// Standard base64 (with padding), hand-rolled: this service's
/// dependency set has no base64 crate and none may be added (the
/// il-docs-service / il-sheets-service pattern, same alphabet).
/// Used only for the HTTP Basic credential below.
fn provider_base64_encode(data: &[u8]) -> String {
    const B64_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { B64_ALPHABET[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_ALPHABET[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// The tree's first real provider binding (lane L-149): a CalDAV
/// client behind the C-8 seam, hand-rolled over a raw `TcpStream`
/// like every other protocol client in this workspace. One
/// `REPORT calendar-query` (RFC 4791 §9.7) per fetch, asking for
/// every VEVENT in the configured collection (no time-range), and
/// the 207 Multi-Status answer's `calendar-data` payloads are
/// reassembled into one VCALENDAR document for the shared import
/// path. HTTP Basic auth (RFC 7617) from the configured
/// user/password.
///
/// Scope, stated plainly: PLAIN HTTP only. There is no TLS stack
/// in this tree, so an `https://` collection URL is refused with
/// a typed error naming TLS as unbuilt — never a silent downgrade
/// to http. A native Google Calendar API (OAuth) binding is a
/// different adapter and is NOT built (credentials-gated).
pub struct CalDavProviderAdapter {
    url: String,
    user: String,
    password: String,
    timeout: std::time::Duration,
}

/// The CalDAV `calendar-query` REPORT body: all VEVENTs, no
/// time-range filter — the provider-side mirror of "import the
/// whole calendar".
const CALDAV_CALENDAR_QUERY_BODY: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\r\n",
    "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\r\n",
    "  <D:prop>\r\n",
    "    <D:getetag/>\r\n",
    "    <C:calendar-data/>\r\n",
    "  </D:prop>\r\n",
    "  <C:filter>\r\n",
    "    <C:comp-filter name=\"VCALENDAR\">\r\n",
    "      <C:comp-filter name=\"VEVENT\"/>\r\n",
    "    </C:comp-filter>\r\n",
    "  </C:filter>\r\n",
    "</C:calendar-query>\r\n",
);

impl CalDavProviderAdapter {
    pub fn new(url: &str, user: &str, password: &str) -> CalDavProviderAdapter {
        CalDavProviderAdapter {
            url: url.to_string(),
            user: user.to_string(),
            password: password.to_string(),
            timeout: std::time::Duration::from_secs(10),
        }
    }

    /// Env-gated construction: the adapter exists only when
    /// `IL_CALENDAR_PROVIDER_URL` is set non-empty. Credentials
    /// from `IL_CALENDAR_PROVIDER_USER` /
    /// `IL_CALENDAR_PROVIDER_PASSWORD` (both default empty — a
    /// provider that requires auth then fails typed at the wire,
    /// never silently).
    pub fn from_env() -> Option<CalDavProviderAdapter> {
        let url = std::env::var("IL_CALENDAR_PROVIDER_URL").ok()?;
        let url = url.trim();
        if url.is_empty() {
            return None;
        }
        let user = std::env::var("IL_CALENDAR_PROVIDER_USER").unwrap_or_default();
        let password = std::env::var("IL_CALENDAR_PROVIDER_PASSWORD").unwrap_or_default();
        Some(CalDavProviderAdapter::new(url, &user, &password))
    }

    fn failed(reason: String) -> ProviderSeamError {
        ProviderSeamError::Failed { operation: "fetch_calendar_ics", reason }
    }
}

impl CalendarProviderAdapter for CalDavProviderAdapter {
    fn name(&self) -> &str {
        "caldav"
    }

    fn fetch_calendar_ics(&self, _calendar_hint: &str) -> CalendarProviderSeamResult<String> {
        // The collection URL is parsed by hand (no URL crate in
        // this service's dependency set). https is refused typed
        // BEFORE anything else: no TLS stack exists in this tree.
        let rest = if let Some(rest) = self.url.strip_prefix("https://") {
            let _ = rest;
            return Err(Self::failed(
                "https provider URLs are not supported: TLS is not built in this tree \
                 (plain http only); refusing to downgrade to http"
                    .to_string(),
            ));
        } else if let Some(rest) = self.url.strip_prefix("http://") {
            rest
        } else {
            return Err(Self::failed(format!(
                "provider URL must start with http:// (https is refused: TLS is not built): {:?}",
                self.url
            )));
        };
        let (host_port, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        if host_port.is_empty() {
            return Err(Self::failed(format!("provider URL has no host: {:?}", self.url)));
        }
        // Header-injection hygiene (the L-148 rule): the values
        // interpolated into request headers must never carry CR/LF,
        // and the request target must not carry whitespace/CR/LF.
        for (field, value) in [("user", &self.user), ("password", &self.password)] {
            if value.chars().any(|c| c == '\r' || c == '\n') {
                return Err(Self::failed(format!(
                    "provider {field} contains CR/LF and is not safe for an HTTP header"
                )));
            }
        }
        if path.chars().any(|c| c == '\r' || c == '\n' || c == ' ') {
            return Err(Self::failed(format!(
                "provider URL path is not safe for a request line: {path:?}"
            )));
        }

        let addr = host_port
            .to_socket_addrs()
            .map_err(|e| Self::failed(format!("resolving {host_port}: {e}")))?
            .next()
            .ok_or_else(|| Self::failed(format!("resolving {host_port}: no address")))?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|e| Self::failed(format!("connecting to {addr}: {e}")))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let credentials =
            provider_base64_encode(format!("{}:{}", self.user, self.password).as_bytes());
        let body = CALDAV_CALENDAR_QUERY_BODY;
        let request = format!(
            "REPORT {path} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Authorization: Basic {credentials}\r\n\
             Depth: 1\r\n\
             Content-Type: application/xml; charset=\"utf-8\"\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| Self::failed(format!("writing REPORT request: {e}")))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| Self::failed(format!("reading REPORT response: {e}")))?;
        let raw = String::from_utf8(raw)
            .map_err(|_| Self::failed("provider response is not valid UTF-8".to_string()))?;

        // Split status line / headers / body. Header names are
        // matched case-insensitively; the body is everything after
        // the first blank line.
        let (head, response_body) = raw
            .split_once("\r\n\r\n")
            .or_else(|| raw.split_once("\n\n"))
            .ok_or_else(|| Self::failed("malformed HTTP response: no header terminator".to_string()))?;
        let mut head_lines = head.lines();
        let status_line = head_lines.next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Self::failed(format!("malformed HTTP status line: {status_line:?}")))?;
        if status != 207 {
            return Err(Self::failed(format!(
                "provider answered REPORT with HTTP {status} (expected 207 Multi-Status): {}",
                status_line.trim()
            )));
        }
        // Chunked transfer coding is not decoded by this minimal
        // client; refuse it typed rather than parse garbage.
        let chunked = head_lines.any(|line| {
            let Some((name, value)) = line.split_once(':') else { return false };
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        });
        if chunked {
            return Err(Self::failed(
                "provider answered with chunked transfer-encoding, which this client does not decode"
                    .to_string(),
            ));
        }
        assemble_calendar_document(response_body).map_err(Self::failed)
    }
}

/// XML entity unescaping for `calendar-data` element text: the
/// five predefined entities plus numeric character references.
/// (Named apart from the DAV layer's own `xml_unescape`, which
/// serves the request parsers.) An unknown or malformed reference
/// is left verbatim (the downstream ICS parse is the authority on
/// whether the result is a real calendar).
fn provider_xml_unescape(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        let replacement = match entity {
            "lt" => Some("<".to_string()),
            "gt" => Some(">".to_string()),
            "amp" => Some("&".to_string()),
            "quot" => Some("\"".to_string()),
            "apos" => Some("'".to_string()),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .and_then(char::from_u32)
                .map(|c| c.to_string())
                .or_else(|| {
                    entity
                        .strip_prefix('#')
                        .and_then(|dec| dec.parse::<u32>().ok())
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                }),
        };
        match replacement {
            Some(r) => {
                out.push_str(&r);
                rest = &after[semi + 1..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Extract every `calendar-data` element's text from a DAV
/// multistatus body, in document order. The match is on the
/// element's LOCAL name (any namespace prefix, or none), exactly
/// the tolerance the DAV layer's own parser uses. Malformed XML —
/// an unterminated `calendar-data` element — is a typed failure,
/// never a partial extraction.
fn extract_calendar_data(body: &str) -> Result<Vec<String>, String> {
    // A multistatus document must at least look like one.
    if !body.contains("multistatus") {
        return Err("response body is not a DAV multistatus document".to_string());
    }
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Read the tag name (up to whitespace, '/' or '>').
        let mut j = i + 1;
        if j < bytes.len() && bytes[j] == b'/' {
            i = j + 1;
            continue;
        }
        let name_start = j;
        while j < bytes.len()
            && !bytes[j].is_ascii_whitespace()
            && bytes[j] != b'>'
            && bytes[j] != b'/'
        {
            j += 1;
        }
        let tag = &body[name_start..j];
        let local = tag.rsplit(':').next().unwrap_or(tag);
        // Find the end of the open tag.
        let Some(gt_rel) = body[j..].find('>') else {
            return Err("malformed XML: unterminated tag".to_string());
        };
        let open_end = j + gt_rel; // index of '>'
        if local != "calendar-data" {
            i = open_end + 1;
            continue;
        }
        // Self-closing <calendar-data/> carries no payload.
        if body.as_bytes()[open_end - 1] == b'/' {
            i = open_end + 1;
            continue;
        }
        // Element text runs to the matching close tag (any prefix).
        let text_start = open_end + 1;
        let mut close_start = None;
        let mut k = text_start;
        while k < bytes.len() {
            if bytes[k] == b'<' && k + 1 < bytes.len() && bytes[k + 1] == b'/' {
                let mut m = k + 2;
                let close_name_start = m;
                while m < bytes.len()
                    && !bytes[m].is_ascii_whitespace()
                    && bytes[m] != b'>'
                    && bytes[m] != b'/'
                {
                    m += 1;
                }
                let close_tag = &body[close_name_start..m];
                if close_tag.rsplit(':').next().unwrap_or(close_tag) == "calendar-data" {
                    close_start = Some(k);
                    break;
                }
                k = m;
            } else {
                k += 1;
            }
        }
        let Some(close_start) = close_start else {
            return Err("malformed XML: calendar-data element is never closed".to_string());
        };
        out.push(provider_xml_unescape(body[text_start..close_start].trim()));
        // Continue after the close tag.
        i = body[close_start..]
            .find('>')
            .map(|rel| close_start + rel + 1)
            .unwrap_or(bytes.len());
    }
    Ok(out)
}

/// Reassemble the provider's `calendar-data` payloads into ONE
/// VCALENDAR document for the shared import path. The rule,
/// decided by what the elements contain:
///
/// - An element that IS a full VCALENDAR document is reused
///   verbatim: its VEVENT blocks (master + any detached
///   RECURRENCE-ID components, in order) are lifted out and the
///   remaining wrapper properties of the FIRST such document
///   (VERSION, PRODID, CALSCALE, ...) are kept as the result's
///   wrapper. Later documents contribute only their events.
/// - An element holding bare VEVENT block(s) contributes them
///   as-is.
/// - Anything else in an element is ignored (a response member
///   without calendar data carries none).
///
/// With no full document seen, the wrapper is the minimal
/// `VERSION:2.0` + this binding's PRODID. No payloads at all is a
/// typed failure — an empty import is never reported as success.
fn assemble_calendar_document(multistatus_body: &str) -> Result<String, String> {
    let payloads = extract_calendar_data(multistatus_body)?;
    let mut wrapper: Option<String> = None;
    let mut events: Vec<String> = Vec::new();
    for payload in &payloads {
        let normalized = payload.replace("\r\n", "\n");
        let upper = normalized.to_ascii_uppercase();
        if upper.contains("BEGIN:VCALENDAR") {
            if wrapper.is_none() {
                // Keep everything outside the VEVENT blocks of
                // the first full document as the wrapper.
                let mut kept = String::new();
                let mut depth = 0usize;
                for line in normalized.lines() {
                    let t = line.trim().to_ascii_uppercase();
                    if t == "BEGIN:VEVENT" {
                        depth += 1;
                    }
                    if depth == 0 {
                        kept.push_str(line);
                        kept.push('\n');
                    }
                    if t == "END:VEVENT" {
                        depth = depth.saturating_sub(1);
                    }
                }
                wrapper = Some(kept);
            }
            events.extend(extract_vevent_blocks(&normalized));
        } else if upper.contains("BEGIN:VEVENT") {
            events.extend(extract_vevent_blocks(&normalized));
        }
    }
    if events.is_empty() {
        return Err(
            "provider multistatus carried no VEVENT calendar-data; nothing to import".to_string(),
        );
    }
    let mut document = match wrapper {
        Some(w) if w.to_ascii_uppercase().contains("BEGIN:VCALENDAR") => {
            // The kept wrapper still contains END:VCALENDAR (it sat
            // outside every VEVENT block): drop that one line and
            // re-close after the merged events.
            let mut head = String::new();
            for line in w.lines() {
                if line.trim().eq_ignore_ascii_case("END:VCALENDAR") {
                    continue;
                }
                head.push_str(line);
                head.push_str("\r\n");
            }
            head
        }
        _ => "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Interstitium Labs//il-calendar-service caldav import//EN\r\n".to_string(),
    };
    for event in &events {
        for line in event.replace("\r\n", "\n").lines() {
            document.push_str(line);
            document.push_str("\r\n");
        }
    }
    document.push_str("END:VCALENDAR\r\n");
    Ok(document)
}

/// Lift the top-level `BEGIN:VEVENT`..`END:VEVENT` blocks out of
/// a document, in order, each block verbatim (nested VALARMs ride
/// inside their block — only depth-0 VEVENT boundaries split).
fn extract_vevent_blocks(document: &str) -> Vec<String> {
    let normalized = document.replace("\r\n", "\n");
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    let mut depth = 0usize;
    for line in normalized.lines() {
        let t = line.trim().to_ascii_uppercase();
        match &mut current {
            None => {
                if t == "BEGIN:VEVENT" {
                    let mut block = String::new();
                    block.push_str(line);
                    block.push('\n');
                    current = Some(block);
                    depth = 1;
                }
            }
            Some(block) => {
                block.push_str(line);
                block.push('\n');
                if t.starts_with("BEGIN:") {
                    depth += 1;
                } else if t.starts_with("END:") {
                    depth -= 1;
                    if depth == 0 {
                        blocks.push(std::mem::take(block));
                        current = None;
                    }
                }
            }
        }
    }
    blocks
}

// ---------------------------------------------------------------------------
// Service-level model: visibility (no core field) + persisted state
// ---------------------------------------------------------------------------

/// Per-calendar visibility label (C-1). Service-level: the core's
/// `Calendar` carries no visibility field. Access is governed by the
/// ACL, never by this label alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    #[default]
    Private,
    Shared,
    Public,
}

/// One persisted calendar: the core record plus its visibility label.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCalendar {
    calendar: Calendar,
    #[serde(default)]
    visibility: Visibility,
}

/// One persisted C-7 subscription link. Only the token's HASH is
/// stored (`session_hash`, as for this service's Bearer tokens and
/// the Drive share links): the raw token exists only in the create
/// response, exactly once, and is never stored or logged.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SubscriptionLink {
    id: String,
    calendar_id: String,
    token_hash: String,
    created_at: i64,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    label: Option<String>,
}

/// The public view of a subscription link: metadata only. The
/// token hash is never exposed (the alias/org public-view
/// precedent: their domain views omit verification-token hashes).
fn subscription_link_json(link: &SubscriptionLink) -> Value {
    json!({
        "id": link.id,
        "calendar_id": link.calendar_id,
        "created_at": link.created_at,
        "expires_at": link.expires_at,
        "revoked": link.revoked,
        "label": link.label,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    /// calendar id -> calendar record.
    calendars: BTreeMap<String, StoredCalendar>,
    /// event id -> core event.
    events: BTreeMap<String, Event>,
    /// Sharing grants, as core ACL entries.
    acl: Vec<CalendarAclEntry>,
    /// C-7 subscription links (hashed tokens only). Serde-default
    /// so stores written before this field existed load intact.
    #[serde(default)]
    subscription_links: Vec<SubscriptionLink>,
    /// CalDAV sync state (C-6): the persisted change log, in the
    /// core's own [`ChangeEntry`] form, plus the global sequence
    /// counter its entries are numbered from. This mirrors the
    /// core `CalendarStore` change log exactly (same entry shape,
    /// same token semantics — see [`store_changes_since`]) because
    /// the store itself is not persisted (see the crate docs):
    /// every mutation that changes a calendar's live resources
    /// appends an entry here, so sync tokens and deletion
    /// tombstones survive a restart exactly like the rest of the
    /// state. Stores written before CalDAV existed load with an
    /// empty log and sequence 0 (a client's first sync is a full
    /// sync).
    #[serde(default)]
    sync_seq: u64,
    #[serde(default)]
    change_log: Vec<ChangeEntry>,
    /// C-3 invitation delivery records (lane L-135). Serde-default
    /// so stores written before invitations existed load intact.
    #[serde(default)]
    invitations: Vec<InvitationDelivery>,
    /// C-3 per-event invitation SEQUENCE counters: event id ->
    /// the sequence of the most recent invitation generation for
    /// that event. This is the iTIP sequence story: the core
    /// event model has NO sequence field (its change log's `seq`
    /// is a global sync token and `updated_at` is a timestamp —
    /// neither is a per-event revision), so the counter lives in
    /// the service store alongside the deliveries it numbers.
    /// Create issues sequence 0; every later JSON-API update or
    /// delete of the event issues the previous sequence + 1 (a
    /// pre-lane event with no counter issues 0 on its first
    /// generation — no invitation preceded it). Serde-default.
    #[serde(default)]
    invitation_seq: BTreeMap<String, u64>,
    /// C-3 inbound REPLY audit records. Serde-default.
    #[serde(default)]
    reply_audit: Vec<ItipReplyAudit>,
    /// C-6 scheduling inbox deposits (lane L-137): iTIP messages
    /// a DAV scheduling POST delivered to LOCAL recipients.
    /// Serde-default so stores written before this field existed
    /// load with an empty inbox.
    #[serde(default)]
    schedule_inbox: Vec<ScheduleInboxItem>,
}

/// The sequence for an event CREATE generation: always 0 (the
/// RFC 5545 initial revision), recorded as the event's counter.
fn invitation_seq_create(data: &mut StoreData, event_id: &str) -> u64 {
    data.invitation_seq.insert(event_id.to_string(), 0);
    0
}

/// The sequence for an event UPDATE or DELETE generation: the
/// previous issued sequence + 1, or 0 for a pre-lane event that
/// has issued no invitation yet.
fn invitation_seq_next(data: &mut StoreData, event_id: &str) -> u64 {
    let seq = data.invitation_seq.get(event_id).map(|s| s + 1).unwrap_or(0);
    data.invitation_seq.insert(event_id.to_string(), seq);
    seq
}

/// Deliver ONE invitation payload for `event` to ONE recipient
/// and persist its delivery record — the single delivery path
/// behind both the JSON iTIP flow ([`generate_invitations`],
/// which delivers to every attendee through the mail seam) and
/// the DAV scheduling POST (lane L-137, which delivers to each
/// named Recipient: LOCAL recipients through the scheduling
/// inbox, everyone else through the same mail seam).
///
/// With `local_delivery` set, the mail seam is NOT consulted:
/// the rendered message is deposited in the recipient's
/// scheduling inbox and the record's outcome is
/// [`INVITATION_DELIVERED_LOCAL`]. Otherwise the payload goes to
/// the mail seam and the outcome is the seam's verdict, exactly
/// as the L-135 flow defined it.
#[allow(clippy::too_many_arguments)]
fn deliver_invitation(
    data: &mut StoreData,
    adapter: &(dyn CalendarMailAdapter + Send + Sync),
    calendar: &Calendar,
    event: &Event,
    recipient: &str,
    method: &str,
    sequence: u64,
    local_delivery: bool,
    originator: &str,
) -> InvitationDelivery {
    let ics = event_to_itip_ics(calendar, event, method, sequence, &calendar.owner);
    let payload = InvitationPayload {
        to: recipient.to_string(),
        organizer: calendar.owner.clone(),
        calendar_id: calendar.id.as_str().to_string(),
        event_id: event.id.as_str().to_string(),
        method: method.to_string(),
        sequence,
        subject: if method == "CANCEL" {
            format!("Cancelled: {}", event.title)
        } else {
            format!("Invitation: {}", event.title)
        },
        ics,
    };
    let mut record = InvitationDelivery {
        id: uuid::Uuid::new_v4().to_string(),
        calendar_id: payload.calendar_id.clone(),
        event_id: payload.event_id.clone(),
        attendee: payload.to.clone(),
        method: method.to_string(),
        sequence,
        outcome: INVITATION_NOT_WIRED.to_string(),
        organizer: payload.organizer.clone(),
        mail_adapter: None,
        last_error: None,
        ics: payload.ics.clone(),
        created_at: now_unix(),
    };
    if local_delivery {
        data.schedule_inbox.push(ScheduleInboxItem {
            id: uuid::Uuid::new_v4().to_string(),
            recipient: recipient.to_string(),
            originator: originator.to_string(),
            calendar_id: payload.calendar_id.clone(),
            event_id: payload.event_id.clone(),
            method: method.to_string(),
            sequence,
            summary: event.title.clone(),
            ics: payload.ics.clone(),
            received_at: now_unix(),
        });
        record.outcome = INVITATION_DELIVERED_LOCAL.to_string();
    } else {
        match adapter.send_invitation(&payload) {
            Ok(()) => {
                record.outcome = INVITATION_SENT.to_string();
                record.mail_adapter = Some(adapter.name().to_string());
            }
            Err(CalendarSeamError::NotConfigured { .. }) => {
                record.outcome = INVITATION_NOT_WIRED.to_string();
                record.last_error = Some(
                    "mail seam not configured; invitation not sent".to_string(),
                );
            }
            Err(e) => {
                record.outcome = INVITATION_ADAPTER_ERROR.to_string();
                record.last_error = Some(e.to_string());
            }
        }
    }
    data.invitations.push(record.clone());
    record
}

/// Generate one invitation payload per attendee of `event`,
/// attempt each against the mail seam, and persist one delivery
/// record per attendee. The records are returned in attendee
/// order. No attendees -> no payloads, no records.
fn generate_invitations(
    data: &mut StoreData,
    adapter: &(dyn CalendarMailAdapter + Send + Sync),
    calendar: &Calendar,
    event: &Event,
    method: &str,
    sequence: u64,
) -> Vec<InvitationDelivery> {
    let mut made = Vec::new();
    for attendee in &event.attendees {
        made.push(deliver_invitation(
            data,
            adapter,
            calendar,
            event,
            &attendee.email.clone(),
            method,
            sequence,
            false,
            &calendar.owner.clone(),
        ));
    }
    made
}

/// The final semantics of `email_sent` in EVERY response that
/// carries it (event create / replace / delete, RSVP, REPLY):
/// true iff THIS operation generated at least one invitation or
/// notification that the configured mail adapter accepted. The
/// RSVP and REPLY operations generate no organizer notification
/// in this design, so their `email_sent` is false — truthfully,
/// under the same definition, not a per-endpoint exception.
fn email_sent_of(deliveries: &[InvitationDelivery]) -> bool {
    deliveries.iter().any(|d| d.outcome == INVITATION_SENT)
}

/// Append one REPLY audit record and return it.
fn record_reply_audit(
    data: &mut StoreData,
    calendar_id: &str,
    event_id: &str,
    attendee: Option<String>,
    partstat: Option<String>,
    sequence: Option<u64>,
    outcome: &str,
    reason: Option<String>,
) -> ItipReplyAudit {
    let audit = ItipReplyAudit {
        id: uuid::Uuid::new_v4().to_string(),
        calendar_id: calendar_id.to_string(),
        event_id: event_id.to_string(),
        attendee,
        partstat,
        sequence,
        outcome: outcome.to_string(),
        reason,
        received_at: now_unix(),
    };
    data.reply_audit.push(audit.clone());
    audit
}

/// An attendee status in its model JSON form (the serde
/// snake_case name the attendee views carry).
fn partstat_json_name(status: AttendeeStatus) -> String {
    match status {
        AttendeeStatus::NeedsAction => "needs_action",
        AttendeeStatus::Accepted => "accepted",
        AttendeeStatus::Tentative => "tentative",
        AttendeeStatus::Declined => "declined",
    }
    .to_string()
}

/// Extract a `SEQUENCE` value from an iTIP document's unfolded
/// lines. This is envelope extraction ONLY: every event semantic
/// (UID, ATTENDEE, PARTSTAT, times) comes from the core's
/// [`parse_ics`], which deliberately reports SEQUENCE as a dropped
/// property without its value; the reply endpoint needs the value
/// itself for its staleness rule, so it reads that one line here.
fn extract_itip_sequence(text: &str) -> Option<u64> {
    let mut logical: Vec<String> = Vec::new();
    for physical in text.lines() {
        if (physical.starts_with(' ') || physical.starts_with('\t')) && !logical.is_empty() {
            let last = logical.last_mut().unwrap();
            last.push_str(&physical[1..]);
        } else {
            logical.push(physical.to_string());
        }
    }
    for line in &logical {
        let (name, value) = match line.split_once(':') {
            Some((left, v)) => (left.split(';').next().unwrap_or("").trim(), v.trim()),
            None => continue,
        };
        if name.eq_ignore_ascii_case("SEQUENCE") {
            return value.parse::<u64>().ok();
        }
    }
    None
}

/// Append one entry to the persisted change log (the core change
/// log's semantics: the sequence increments first, so entry
/// sequence numbers start at 1 and token 0 means "before
/// everything"). `etag` is the resource's ETag after the change,
/// or the one it had just before a deletion (the core's rule).
fn log_change(
    data: &mut StoreData,
    calendar_id: &str,
    event_id: Option<&str>,
    kind: ChangeKind,
    etag: Option<String>,
) {
    data.sync_seq += 1;
    let seq = data.sync_seq;
    data.change_log.push(ChangeEntry {
        seq,
        calendar_id: CalendarId(calendar_id.to_string()),
        event_id: event_id.map(|e| EventId(e.to_string())),
        kind,
        etag,
        at: now_unix(),
    });
}

/// The persisted log's answer to a sync query — the core's
/// `CalendarStore::changes_since` semantics replicated over the
/// persisted entries (the store cannot be rebuilt with stable
/// ids, so the core function itself cannot be called here; the
/// entry type, the token space and the error are the core's):
/// every entry for `calendar_id` with `seq > token`, in sequence
/// order, plus the token to present next time. A token ahead of
/// the log is the core's [`CalendarError::InvalidSyncToken`].
fn store_changes_since(
    data: &StoreData,
    calendar_id: &str,
    token: u64,
) -> Result<SyncChanges, CalendarError> {
    if token > data.sync_seq {
        return Err(CalendarError::InvalidSyncToken);
    }
    let changes = data
        .change_log
        .iter()
        .filter(|c| c.calendar_id.as_str() == calendar_id && c.seq > token)
        .cloned()
        .collect();
    Ok(SyncChanges { changes, new_token: data.sync_seq })
}

struct Shared {
    data: Mutex<StoreData>,
    store: JsonStore<StoreData>,
}

impl Shared {
    fn persist(&self, data: &StoreData) {
        let snapshot = data.clone();
        let _ = self.store.mutate(|d| {
            *d = snapshot;
            Ok(())
        });
    }
}

/// The caller's effective access to a calendar — the service mirror
/// of the core's `CalendarStore::effective_role`: the owner is
/// implicitly Owner; otherwise their stored grant, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Owner,
    Editor,
    Viewer,
}

impl Access {
    fn as_str(&self) -> &'static str {
        match self {
            Access::Owner => "owner",
            Access::Editor => "editor",
            Access::Viewer => "viewer",
        }
    }
    fn role(&self) -> CalRole {
        match self {
            Access::Owner => CalRole::Owner,
            Access::Editor => CalRole::Editor,
            Access::Viewer => CalRole::Viewer,
        }
    }
    fn can_write(&self) -> bool {
        matches!(self, Access::Owner | Access::Editor)
    }
}

fn effective_access(data: &StoreData, stored: &StoredCalendar, caller: &str) -> Option<Access> {
    if stored.calendar.owner == caller {
        return Some(Access::Owner);
    }
    data.acl
        .iter()
        .find(|e| e.calendar == stored.calendar.id && e.principal == caller)
        .map(|e| match e.role {
            CalRole::Editor => Access::Editor,
            CalRole::Viewer => Access::Viewer,
            CalRole::Owner => Access::Owner,
        })
}

// ---------------------------------------------------------------------------
// Typed errors
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn calendar_error_response(err: &CalendarError) -> Response {
    let (status, code) = match err {
        CalendarError::CalendarNotFound => (404, "calendar_not_found"),
        CalendarError::EventNotFound => (404, "event_not_found"),
        CalendarError::InvalidName => (400, "invalid_name"),
        CalendarError::InvalidTimeRange => (400, "invalid_time_range"),
        CalendarError::InvalidTimezone => (400, "invalid_timezone"),
        CalendarError::InvalidAttachment => (400, "invalid_attachment"),
        CalendarError::PermissionDenied => (403, "permission_denied"),
        CalendarError::InvalidGrantRole => (400, "invalid_grant_role"),
        CalendarError::PreconditionFailed => (412, "precondition_failed"),
        CalendarError::InvalidSyncToken => (400, "invalid_sync_token"),
        CalendarError::CalendarMismatch => (400, "calendar_mismatch"),
        CalendarError::NotRecurring => (400, "not_recurring"),
        CalendarError::InvalidSplitPoint => (400, "invalid_split_point"),
        CalendarError::SplitPointExcluded => (400, "split_point_excluded"),
        CalendarError::SplitAtFirstOccurrence => (400, "split_at_first_occurrence"),
        CalendarError::SplitStartMismatch => (400, "split_start_mismatch"),
        CalendarError::OverrideNotAnOccurrence => (400, "override_not_an_occurrence"),
        CalendarError::ExdateOverrideConflict => (400, "exdate_override_conflict"),
        CalendarError::DuplicateOverride => (400, "duplicate_override"),
        CalendarError::Rrule(e) => {
            return typed(400, "invalid_rrule", e.to_string());
        }
    };
    typed(status, code, err.to_string())
}

fn not_found(what: &str) -> Response {
    typed(404, "not_found", format!("{what} not found"))
}

fn forbidden(message: &str) -> Response {
    typed(403, "forbidden", message)
}

/// Resolve the caller's access to calendar `id`, or the response to
/// send: a calendar the caller holds no access to is a 404, exactly
/// as if it did not exist (per-account isolation by 404).
fn visible<'a>(
    data: &'a StoreData,
    caller: &str,
    id: &str,
) -> Result<(&'a StoredCalendar, Access), Response> {
    let Some(stored) = data.calendars.get(id) else {
        return Err(not_found("calendar"));
    };
    match effective_access(data, stored, caller) {
        Some(access) => Ok((stored, access)),
        None => Err(not_found("calendar")),
    }
}

/// Resolve an event inside a visible calendar; an event in another
/// calendar, or a missing one, is a 404.
fn visible_event<'a>(
    data: &'a StoreData,
    calendar_id: &str,
    event_id: &str,
) -> Result<&'a Event, Response> {
    match data.events.get(event_id) {
        Some(ev) if ev.calendar_id.as_str() == calendar_id => Ok(ev),
        _ => Err(not_found("event")),
    }
}

// ---------------------------------------------------------------------------
// JSON views + request helpers
// ---------------------------------------------------------------------------

fn calendar_json(stored: &StoredCalendar, access: Access) -> Value {
    let mut value = serde_json::to_value(&stored.calendar).unwrap();
    value["visibility"] = serde_json::to_value(stored.visibility).unwrap();
    value["access"] = json!(access.as_str());
    value["role"] = serde_json::to_value(access.role()).unwrap();
    value
}

fn event_json(event: &Event) -> Value {
    let mut value = serde_json::to_value(event).unwrap();
    value["etag"] = json!(event_etag(event));
    value["rrule"] = match &event.recurrence {
        Some(rec) => json!(rec.to_rrule_string()),
        None => Value::Null,
    };
    value
}

fn grant_json(entry: &CalendarAclEntry) -> Value {
    json!({
        "calendar_id": entry.calendar.as_str(),
        "calendar": entry.calendar.as_str(),
        "principal": entry.principal,
        "grantee_account_id": entry.principal,
        "role": serde_json::to_value(entry.role).unwrap(),
        // The C-2 vocabulary: a Viewer grant is a view grant, Editor is edit.
        "access": match entry.role {
            CalRole::Viewer => "view",
            CalRole::Editor => "edit",
            CalRole::Owner => "owner",
        },
    })
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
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
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(request: &Request, key: &str) -> Option<String> {
    request
        .query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| url_decode(v))
}

/// The `[start, end)` range from `?start=&end=` (aliases `from`/`to`).
fn range_params(request: &Request) -> Result<(i64, i64), Response> {
    let parse = |key: &str, alias: &str| -> Result<i64, Response> {
        let raw = query_param(request, key).or_else(|| query_param(request, alias));
        match raw {
            Some(v) => v
                .parse::<i64>()
                .map_err(|_| typed(400, "bad_request", format!("{key} must be unix seconds"))),
            None => Err(typed(400, "bad_request", format!("{key} query parameter is required"))),
        }
    };
    let start = parse("start", "from")?;
    let end = parse("end", "to")?;
    if end < start {
        return Err(typed(400, "bad_request", "end must not precede start"));
    }
    Ok((start, end))
}

fn auth(config: &CalendarConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request)
}

fn json_body<T: for<'de> Deserialize<'de>>(request: &Request) -> Result<T, Response> {
    request
        .json_body()
        .map_err(|e: PlatformError| typed(e.status, "bad_request", e.message.clone()))
}

/// Honor an `If-Match` header against the core ETag of `event`
/// (the core's conditional-write rule, C-6 shape): a stale ETag is a
/// typed 412 and nothing changes.
fn check_if_match(request: &Request, event: &Event) -> Result<(), Response> {
    if let Some(expected) = request.header("if-match") {
        if expected != event_etag(event) {
            return Err(calendar_error_response(&CalendarError::PreconditionFailed));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Core delegation: recurrence parsing + draft validation
// ---------------------------------------------------------------------------

/// Parse a recurrence supplied as an RRULE string or a structured
/// object. Strings go through the core's parser only; objects are
/// deserialized as the core type and checked by its `validate`.
fn parse_recurrence(
    recurrence: Option<&Value>,
    rrule: Option<&str>,
) -> Result<Option<Recurrence>, Response> {
    if let Some(text) = rrule {
        if !text.trim().is_empty() {
            return Recurrence::parse_rrule(text)
                .map(Some)
                .map_err(|e| calendar_error_response(&CalendarError::Rrule(e)));
        }
    }
    match recurrence {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            if text.trim().is_empty() {
                return Ok(None);
            }
            Recurrence::parse_rrule(text)
                .map(Some)
                .map_err(|e| calendar_error_response(&CalendarError::Rrule(e)))
        }
        Some(other) => {
            let rec: Recurrence = serde_json::from_value(other.clone()).map_err(|e| {
                typed(400, "invalid_rrule", format!("recurrence object is not a core Recurrence: {e}"))
            })?;
            rec.validate()
                .map_err(|e| calendar_error_response(&CalendarError::Rrule(e)))?;
            Ok(Some(rec))
        }
    }
}

/// Validate a draft *through the core*: a scratch `CalendarStore`
/// creates a throwaway calendar and attempts the create; the core's
/// typed error is the answer. The scratch store is discarded — ids
/// and state never come from it (see the crate docs on persistence).
fn validate_draft_via_core(draft: &EventDraft) -> Result<(), Response> {
    let mut scratch = CalendarStore::new();
    let cal = scratch
        .create_calendar("validator", "Validation", None, "UTC", 0)
        .expect("scratch calendar is valid by construction");
    let mut probe = draft.clone();
    probe.calendar_id = cal;
    match scratch.create_event(probe, 0) {
        Ok(_) => Ok(()),
        Err(e) => Err(calendar_error_response(&e)),
    }
}

/// Validate calendar fields *through the core* the same way.
fn validate_calendar_via_core(name: &str, timezone: &str) -> Result<(), Response> {
    let mut scratch = CalendarStore::new();
    match scratch.create_calendar("validator", name, None, timezone, 0) {
        Ok(_) => Ok(()),
        Err(e) => Err(calendar_error_response(&e)),
    }
}

// ---------------------------------------------------------------------------
// Handlers: calendars (C-1)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateCalendarRequest {
    name: String,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    visibility: Option<Visibility>,
}

fn create_calendar(shared: &Shared, config: &CalendarConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateCalendarRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let timezone = req.timezone.as_deref().unwrap_or("UTC");
    if let Err(resp) = validate_calendar_via_core(&req.name, timezone) {
        return resp;
    }
    let calendar = Calendar {
        id: CalendarId(uuid::Uuid::new_v4().to_string()),
        owner: caller.clone(),
        name: req.name,
        color: req.color,
        timezone: timezone.to_string(),
    };
    let stored = StoredCalendar { calendar, visibility: req.visibility.unwrap_or_default() };
    let view = calendar_json(&stored, Access::Owner);
    let id = stored.calendar.id.as_str().to_string();
    let mut data = shared.data.lock().unwrap();
    log_change(&mut data, &id, None, ChangeKind::CalendarCreated, None);
    data.calendars.insert(id, stored);
    shared.persist(&data);
    Response::json(201, view)
}

fn list_calendars(shared: &Shared, config: &CalendarConfig, request: &Request) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    // The caller's own calendars plus calendars shared with them;
    // anything else is invisible (never listed, never leaked).
    let mut calendars: Vec<Value> = data
        .calendars
        .values()
        .filter_map(|stored| {
            effective_access(&data, stored, &caller).map(|access| calendar_json(stored, access))
        })
        .collect();
    calendars.sort_by(|a, b| {
        a["name"].as_str().unwrap_or("").cmp(b["name"].as_str().unwrap_or(""))
    });
    Response::json(200, json!({ "calendars": calendars }))
}

fn get_calendar(shared: &Shared, config: &CalendarConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    match visible(&data, &caller, id) {
        Ok((stored, access)) => Response::json(200, calendar_json(stored, access)),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct UpdateCalendarRequest {
    name: String,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    visibility: Option<Visibility>,
}

fn update_calendar(shared: &Shared, config: &CalendarConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: UpdateCalendarRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // The core's update rule: owner only.
    if access != Access::Owner {
        return forbidden("only the calendar owner can update it");
    }
    let timezone = req
        .timezone
        .clone()
        .unwrap_or_else(|| data.calendars[id].calendar.timezone.clone());
    if let Err(resp) = validate_calendar_via_core(&req.name, &timezone) {
        return resp;
    }
    let stored = data.calendars.get_mut(id).expect("calendar visible above");
    stored.calendar.name = req.name;
    stored.calendar.color = req.color;
    stored.calendar.timezone = timezone;
    if let Some(v) = req.visibility {
        stored.visibility = v;
    }
    let view = calendar_json(stored, Access::Owner);
    log_change(&mut data, id, None, ChangeKind::CalendarUpdated, None);
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_calendar(shared: &Shared, config: &CalendarConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // The core's delete rule: owner only. Its events and grants go too.
    if access != Access::Owner {
        return forbidden("only the calendar owner can delete it");
    }
    // Its events leave the DAV view with the calendar: one
    // tombstone each, then the calendar's own tombstone — the
    // core delete_calendar order.
    let removed: Vec<(String, String)> = data
        .events
        .values()
        .filter(|e| e.calendar_id.as_str() == id)
        .map(|e| (e.id.as_str().to_string(), event_etag(e)))
        .collect();
    for (eid, etag) in &removed {
        log_change(&mut data, id, Some(eid), ChangeKind::EventDeleted, Some(etag.clone()));
    }
    log_change(&mut data, id, None, ChangeKind::CalendarDeleted, None);
    data.calendars.remove(id);
    data.events.retain(|_, ev| ev.calendar_id.as_str() != id);
    data.acl.retain(|e| e.calendar.as_str() != id);
    data.subscription_links.retain(|l| l.calendar_id != id);
    shared.persist(&data);
    Response::json(200, json!({ "id": id, "deleted": "removed" }))
}

// ---------------------------------------------------------------------------
// Handlers: sharing (C-2)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateShareRequest {
    #[serde(alias = "grantee_account_id", alias = "account_id", alias = "user_id")]
    principal: String,
    role: ShareRoleInput,
}

/// Grant role input: the core roles in both vocabularies
/// (`viewer`/`view`, `editor`/`edit`). Owner is not grantable — a
/// request for it fails deserialization as a typed 400, mirroring
/// the core's `InvalidGrantRole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ShareRoleInput {
    #[serde(alias = "view", alias = "Viewer", alias = "View")]
    Viewer,
    #[serde(alias = "edit", alias = "Editor", alias = "Edit")]
    Editor,
}

impl ShareRoleInput {
    fn cal_role(&self) -> CalRole {
        match self {
            ShareRoleInput::Viewer => CalRole::Viewer,
            ShareRoleInput::Editor => CalRole::Editor,
        }
    }
}

fn create_share(shared: &Shared, config: &CalendarConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateShareRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.principal.trim().is_empty() {
        return typed(400, "invalid_grant", "principal must not be empty");
    }
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // The core's grant rule: the actor needs Editor or better.
    if !access.can_write() {
        return forbidden("viewers cannot manage shares");
    }
    if req.principal == data.calendars[id].calendar.owner {
        return typed(400, "invalid_grant", "the owner already has full access");
    }
    let entry = CalendarAclEntry {
        calendar: CalendarId(id.to_string()),
        principal: req.principal.clone(),
        role: req.role.cal_role(),
    };
    // One grant row per principal (the core's rule): replace, not stack.
    let existed = data
        .acl
        .iter()
        .any(|e| e.calendar.as_str() == id && e.principal == req.principal);
    data.acl.retain(|e| !(e.calendar.as_str() == id && e.principal == req.principal));
    data.acl.push(entry.clone());
    shared.persist(&data);
    Response::json(if existed { 200 } else { 201 }, grant_json(&entry))
}

fn list_shares(shared: &Shared, config: &CalendarConfig, request: &Request, id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot manage shares");
    }
    let shares: Vec<Value> = data
        .acl
        .iter()
        .filter(|e| e.calendar.as_str() == id)
        .map(grant_json)
        .collect();
    Response::json(200, json!({ "shares": shares }))
}

fn delete_share(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    id: &str,
    principal: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let principal = url_decode(principal);
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot manage shares");
    }
    let before = data.acl.len();
    data.acl
        .retain(|e| !(e.calendar.as_str() == id && e.principal == principal));
    if data.acl.len() == before {
        return typed(404, "share_not_found", "no share grant for that principal");
    }
    shared.persist(&data);
    Response::json(
        200,
        json!({ "calendar_id": id, "principal": principal, "revoked": true }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: events (C-4 model, C-5 reminders, C-3 attendees)
// ---------------------------------------------------------------------------

/// A reminder as clients supply it: a bare offset in seconds, or an
/// object carrying the core field.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ReminderInput {
    Offset(i64),
    Object { offset_seconds: i64 },
}

impl ReminderInput {
    fn into_reminder(self) -> Reminder {
        match self {
            ReminderInput::Offset(offset_seconds) => Reminder { offset_seconds },
            ReminderInput::Object { offset_seconds } => Reminder { offset_seconds },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct AttendeeInput {
    email: String,
    #[serde(default)]
    status: Option<AttendeeStatus>,
}

#[derive(Deserialize)]
struct EventRequest {
    title: String,
    start: i64,
    end: i64,
    #[serde(default)]
    all_day: bool,
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    description: Option<String>,
    /// Recurrence: an RRULE string or a structured core `Recurrence`.
    #[serde(default)]
    recurrence: Option<Value>,
    /// Recurrence in RRULE string form (takes precedence).
    #[serde(default)]
    rrule: Option<String>,
    #[serde(default)]
    exdates: Vec<i64>,
    #[serde(default)]
    reminders: Vec<ReminderInput>,
    #[serde(default)]
    attendees: Vec<AttendeeInput>,
    /// Event attachments (C-9): core [`Attachment`] records in
    /// the core's own JSON shape (the shape event views return).
    /// Absent on a create/replace means no attachments — a PUT
    /// replaces the whole event, attachments included.
    #[serde(default)]
    attachments: Vec<Attachment>,
    /// Detached overrides (L-147) in the core's own JSON shape.
    /// An Option on purpose: on a PUT replace, ABSENT means the
    /// stored overrides are preserved (overrides are managed
    /// per-instance through the overrides endpoints, and a
    /// whole-event replace that never mentions them must not
    /// silently drop them); an explicit list — including `[]` —
    /// replaces the set, validated by the core exactly like a
    /// create. On a create, absent means no overrides.
    #[serde(default)]
    overrides: Option<Vec<EventOverride>>,
    #[serde(default)]
    status: Option<EventStatus>,
    /// Update scope (PUT only): absent/`"series"` replaces the whole
    /// event as before; `"this_and_following"` splits the series at
    /// `from` (see `replace_event`). Ignored on create.
    #[serde(default)]
    scope: Option<String>,
    /// The split point for a `this_and_following` update: a
    /// generated occurrence start (unix seconds). The request's
    /// `start` must equal it — it is the tail event's DTSTART.
    #[serde(default, alias = "split_at")]
    from: Option<i64>,
}

impl EventRequest {
    fn into_draft(
        self,
        calendar_id: &str,
        default_timezone: &str,
    ) -> Result<EventDraft, Response> {
        let recurrence = parse_recurrence(self.recurrence.as_ref(), self.rrule.as_deref())?;
        Ok(EventDraft {
            calendar_id: CalendarId(calendar_id.to_string()),
            title: self.title,
            start: self.start,
            end: self.end,
            all_day: self.all_day,
            timezone: self.timezone.unwrap_or_else(|| default_timezone.to_string()),
            location: self.location,
            description: self.description,
            recurrence,
            exdates: self.exdates,
            reminders: self.reminders.into_iter().map(|r| r.into_reminder()).collect(),
            attendees: self
                .attendees
                .into_iter()
                .map(|a| Attendee {
                    email: a.email,
                    status: a.status.unwrap_or(AttendeeStatus::NeedsAction),
                })
                .collect(),
            attachments: self.attachments,
            status: self.status.unwrap_or(EventStatus::Confirmed),
            overrides: self.overrides.unwrap_or_default(),
        })
    }
}

fn create_event(shared: &Shared, config: &CalendarConfig, request: &Request, cal_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: EventRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let (default_tz, access, calendar_record) = match visible(&data, &caller, cal_id) {
        Ok((stored, access)) => {
            (stored.calendar.timezone.clone(), access, stored.calendar.clone())
        }
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot create events");
    }
    let draft = match req.into_draft(cal_id, &default_tz) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    if let Err(resp) = validate_draft_via_core(&draft) {
        return resp;
    }
    let now = now_unix();
    let event = Event {
        id: EventId(uuid::Uuid::new_v4().to_string()),
        calendar_id: draft.calendar_id,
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
    let mut view = event_json(&event);
    let eid = event.id.as_str().to_string();
    let etag = event_etag(&event);
    data.events.insert(eid.clone(), event.clone());
    log_change(&mut data, cal_id, Some(&eid), ChangeKind::EventCreated, Some(etag));
    // C-3 outbound iTIP: a REQUEST per attendee at sequence 0.
    let seq = invitation_seq_create(&mut data, &eid);
    let deliveries =
        generate_invitations(&mut data, config.mail_adapter.as_ref(), &calendar_record, &event, "REQUEST", seq);
    view["invitations"] = json!(deliveries.iter().map(invitation_json).collect::<Vec<Value>>());
    view["email_sent"] = json!(email_sent_of(&deliveries));
    shared.persist(&data);
    Response::json(201, view)
}

fn list_events(shared: &Shared, config: &CalendarConfig, request: &Request, cal_id: &str) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    let mut events: Vec<&Event> =
        data.events.values().filter(|e| e.calendar_id.as_str() == cal_id).collect();
    events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let views: Vec<Value> = events.iter().map(|e| event_json(e)).collect();
    Response::json(200, json!({ "events": views }))
}

fn get_event(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    match visible_event(&data, cal_id, event_id) {
        Ok(ev) => Response::json(200, event_json(ev)),
        Err(resp) => resp,
    }
}

fn replace_event(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: EventRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // Scope is settled before anything else: an unknown scope is a
    // typed 400 and never falls through to a whole-series replace.
    let scope = req.scope.clone();
    let split_from = req.from;
    match scope.as_deref() {
        None | Some("series") => {}
        Some("this_and_following") => {
            if split_from.is_none() {
                return typed(
                    400,
                    "bad_request",
                    "a this_and_following update requires \"from\" (the split occurrence start)",
                );
            }
        }
        Some(other) => {
            return typed(
                400,
                "invalid_scope",
                format!("scope '{other}' is not supported (series, this_and_following)"),
            );
        }
    }
    let mut data = shared.data.lock().unwrap();
    let (default_tz, access, calendar_record) = match visible(&data, &caller, cal_id) {
        Ok((stored, access)) => {
            (stored.calendar.timezone.clone(), access, stored.calendar.clone())
        }
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot edit events");
    }
    let (created_at, current_etag_target) = match visible_event(&data, cal_id, event_id) {
        Ok(ev) => (ev.created_at, ev.clone()),
        Err(resp) => return resp,
    };
    if let Err(resp) = check_if_match(request, &current_etag_target) {
        return resp;
    }
    let overrides_supplied = req.overrides.is_some();
    let mut draft = match req.into_draft(cal_id, &default_tz) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    if !overrides_supplied {
        // L-147 preserve rule (see EventRequest::overrides): an
        // update that never mentions overrides keeps the stored
        // set. For a split the core partitions the STORED set and
        // ignores the draft's, so the preserved set is what a
        // split validates against — except the draft's start/rule
        // are the tail's, against which the stored head overrides
        // are not members; the split path therefore validates
        // with an empty set and lets split_series partition.
        draft.overrides = if scope.as_deref() == Some("this_and_following") {
            Vec::new()
        } else {
            current_etag_target.overrides.clone()
        };
    }
    if let Err(resp) = validate_draft_via_core(&draft) {
        return resp;
    }
    if scope.as_deref() == Some("this_and_following") {
        // C-4 this-and-following: the core's split validates the
        // split point and computes both halves; it runs on a clone
        // and returns both events fully built, so a typed error
        // leaves the store untouched (atomic), exactly as a failed
        // whole-series replace does. The request body is the tail
        // event's content in the usual update shape: its `start`
        // must equal `from`, its recurrence/exdates fields are not
        // taken (the core computes the tail's rule and partitions
        // the exdates — see the core's `split_series` docs).
        let split_at = split_from.expect("presence checked above");
        let now = now_unix();
        let (head, tail) = match split_series(&current_etag_target, split_at, &draft, now) {
            Ok(pair) => pair,
            Err(e) => return calendar_error_response(&e),
        };
        let head_view = event_json(&head);
        let tail_view = event_json(&tail);
        let head_etag = event_etag(&head);
        let tail_etag = event_etag(&tail);
        let tail_id = tail.id.as_str().to_string();
        data.events.insert(event_id.to_string(), head.clone());
        data.events.insert(tail_id.clone(), tail.clone());
        // The core split's log order: the truncated original's
        // update first, then the tail's creation.
        log_change(&mut data, cal_id, Some(event_id), ChangeKind::EventUpdated, Some(head_etag));
        log_change(&mut data, cal_id, Some(&tail_id), ChangeKind::EventCreated, Some(tail_etag));
        // C-3 outbound iTIP for a split: the head is an UPDATE
        // generation (next sequence), the tail a CREATE (0).
        let head_seq = invitation_seq_next(&mut data, event_id);
        let mut deliveries = generate_invitations(
            &mut data,
            config.mail_adapter.as_ref(),
            &calendar_record,
            &head,
            "REQUEST",
            head_seq,
        );
        let tail_seq = invitation_seq_create(&mut data, &tail_id);
        deliveries.extend(generate_invitations(
            &mut data,
            config.mail_adapter.as_ref(),
            &calendar_record,
            &tail,
            "REQUEST",
            tail_seq,
        ));
        let email_sent = email_sent_of(&deliveries);
        shared.persist(&data);
        return Response::json(
            200,
            json!({
                "scope": "this_and_following",
                "from": split_at,
                "event": head_view.clone(),
                "original": head_view,
                "new_event": tail_view,
                "invitations": deliveries.iter().map(invitation_json).collect::<Vec<Value>>(),
                "email_sent": email_sent,
            }),
        );
    }
    let event = Event {
        id: EventId(event_id.to_string()),
        calendar_id: draft.calendar_id,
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
        updated_at: now_unix(),
    };
    let mut view = event_json(&event);
    let etag = event_etag(&event);
    data.events.insert(event_id.to_string(), event.clone());
    log_change(&mut data, cal_id, Some(event_id), ChangeKind::EventUpdated, Some(etag));
    // C-3 outbound iTIP: a REQUEST per attendee at the next sequence.
    let seq = invitation_seq_next(&mut data, event_id);
    let deliveries =
        generate_invitations(&mut data, config.mail_adapter.as_ref(), &calendar_record, &event, "REQUEST", seq);
    view["invitations"] = json!(deliveries.iter().map(invitation_json).collect::<Vec<Value>>());
    view["email_sent"] = json!(email_sent_of(&deliveries));
    shared.persist(&data);
    Response::json(200, view)
}

fn delete_event(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let (access, calendar_record) = match visible(&data, &caller, cal_id) {
        Ok((stored, access)) => (access, stored.calendar.clone()),
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot delete events");
    }
    let target = match visible_event(&data, cal_id, event_id) {
        Ok(ev) => ev.clone(),
        Err(resp) => return resp,
    };
    if let Err(resp) = check_if_match(request, &target) {
        return resp;
    }
    let last_etag = event_etag(&target);
    data.events.remove(event_id);
    log_change(&mut data, cal_id, Some(event_id), ChangeKind::EventDeleted, Some(last_etag));
    // C-3 outbound iTIP: a CANCEL per attendee at the next
    // sequence, generated from the event's last state; the
    // delivery records (and their listing) outlive the event.
    let seq = invitation_seq_next(&mut data, event_id);
    let deliveries =
        generate_invitations(&mut data, config.mail_adapter.as_ref(), &calendar_record, &target, "CANCEL", seq);
    data.invitation_seq.remove(event_id);
    let email_sent = email_sent_of(&deliveries);
    shared.persist(&data);
    Response::json(
        200,
        json!({
            "id": event_id,
            "deleted": "removed",
            "invitations": deliveries.iter().map(invitation_json).collect::<Vec<Value>>(),
            "email_sent": email_sent,
        }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: recurrence range query (C-4, core `expand` only)
// ---------------------------------------------------------------------------

fn occurrence_json(calendar_id: &str, event: &Event, occ: &il_calendar_core::Occurrence) -> Value {
    // L-147: an overridden occurrence reports the OVERRIDE's
    // title (the payload that describes the instance), its
    // original generated start as `recurrence_id`, and
    // `overridden: true`; an unmodified occurrence reports the
    // master's title with `recurrence_id` = its generated start
    // (null for a non-recurring event) and `overridden: false`.
    json!({
        "event_id": occ.event_id.as_str(),
        "calendar_id": calendar_id,
        "title": occ.detached.as_ref().map_or(&event.title, |ov| &ov.title),
        "start": occ.start,
        "end": occ.end,
        "recurrence_id": occ.recurrence_id,
        "overridden": occ.detached.is_some(),
    })
}

fn event_occurrences(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (start, end) = match range_params(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    let event = match visible_event(&data, cal_id, event_id) {
        Ok(ev) => ev.clone(),
        Err(resp) => return resp,
    };
    let occurrences: Vec<Value> =
        expand(&event, start, end).iter().map(|o| occurrence_json(cal_id, &event, o)).collect();
    Response::json(
        200,
        json!({ "event_id": event_id, "start": start, "end": end, "occurrences": occurrences }),
    )
}

fn calendar_occurrences(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (start, end) = match range_params(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    let mut events: Vec<&Event> =
        data.events.values().filter(|e| e.calendar_id.as_str() == cal_id).collect();
    events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let mut occurrences: Vec<Value> = Vec::new();
    for event in events {
        for occ in expand(event, start, end) {
            occurrences.push(occurrence_json(cal_id, event, &occ));
        }
    }
    occurrences.sort_by(|a, b| {
        a["start"].as_i64().unwrap_or(0).cmp(&b["start"].as_i64().unwrap_or(0))
    });
    Response::json(
        200,
        json!({ "calendar_id": cal_id, "start": start, "end": end, "occurrences": occurrences }),
    )
}

fn calendar_freebusy(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (start, end) = match range_params(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    let events: Vec<Event> = data
        .events
        .values()
        .filter(|e| e.calendar_id.as_str() == cal_id)
        .cloned()
        .collect();
    let busy: Vec<Value> = free_busy(&events, start, end)
        .iter()
        .map(|b| json!({ "start": b.start, "end": b.end }))
        .collect();
    Response::json(
        200,
        json!({ "calendar_id": cal_id, "start": start, "end": end, "busy": busy }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: reminders (C-5)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AddReminderRequest {
    offset_seconds: i64,
}

fn list_reminders(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    match visible_event(&data, cal_id, event_id) {
        Ok(ev) => Response::json(
            200,
            json!({
                "event_id": event_id,
                "reminders": serde_json::to_value(&ev.reminders).unwrap(),
            }),
        ),
        Err(resp) => resp,
    }
}

fn add_reminder(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: AddReminderRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, cal_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot change reminders");
    }
    if visible_event(&data, cal_id, event_id).is_err() {
        return not_found("event");
    }
    let event = data.events.get_mut(event_id).expect("event visible above");
    event.reminders.push(Reminder { offset_seconds: req.offset_seconds });
    event.updated_at = now_unix();
    let view = event_json(event);
    let etag = event_etag(event);
    log_change(&mut data, cal_id, Some(event_id), ChangeKind::EventUpdated, Some(etag));
    shared.persist(&data);
    Response::json(201, view)
}

fn delete_reminder(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
    offset: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let offset: i64 = match offset.parse() {
        Ok(n) => n,
        Err(_) => return typed(400, "bad_request", "offset must be seconds"),
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, cal_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot change reminders");
    }
    if visible_event(&data, cal_id, event_id).is_err() {
        return not_found("event");
    }
    let event = data.events.get_mut(event_id).expect("event visible above");
    let before = event.reminders.len();
    event.reminders.retain(|r| r.offset_seconds != offset);
    if event.reminders.len() == before {
        return typed(404, "reminder_not_found", "no reminder with that offset");
    }
    event.updated_at = now_unix();
    let view = event_json(event);
    let etag = event_etag(event);
    log_change(&mut data, cal_id, Some(event_id), ChangeKind::EventUpdated, Some(etag));
    shared.persist(&data);
    Response::json(200, view)
}

// ---------------------------------------------------------------------------
// Handlers: detached overrides (L-147 — RECURRENCE-ID single-occurrence edits)
// ---------------------------------------------------------------------------

/// An override payload as clients supply it: the core
/// [`EventOverride`] minus its `recurrence_id`, which the URL
/// names (the reminders endpoints' shape: the resource is
/// addressed in the path, the body carries the rest).
#[derive(Deserialize)]
struct OverrideRequest {
    title: String,
    start: i64,
    end: i64,
    #[serde(default)]
    all_day: bool,
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    attendees: Vec<AttendeeInput>,
    #[serde(default)]
    reminders: Vec<ReminderInput>,
    #[serde(default)]
    attachments: Vec<Attachment>,
    #[serde(default)]
    status: Option<EventStatus>,
}

fn list_overrides(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    match visible_event(&data, cal_id, event_id) {
        Ok(ev) => Response::json(
            200,
            json!({
                "event_id": event_id,
                "overrides": serde_json::to_value(&ev.overrides).unwrap(),
            }),
        ),
        Err(resp) => resp,
    }
}

/// Create or replace the override for one occurrence. The ACL
/// is the event-write ACL verbatim: any access at all is
/// required to see the calendar (a stranger gets the isolation
/// 404, never a detail leak), and a write requires Editor or
/// Owner exactly like an event replace. Validation is the
/// core's (`Event::set_override`): membership, the
/// EXDATE/override conflict, and the payload's own fields are
/// typed 400s. Every successful write updates the event, rotates
/// its ETag, and logs an `EventUpdated` change — sync clients
/// see override changes exactly like other event mutations.
fn upsert_override(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
    recurrence_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let recurrence_id: i64 = match recurrence_id.parse() {
        Ok(n) => n,
        Err(_) => return typed(400, "bad_request", "recurrence_id must be unix seconds"),
    };
    let req: OverrideRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let (default_tz, access) = match visible(&data, &caller, cal_id) {
        Ok((stored, access)) => (stored.calendar.timezone.clone(), access),
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot change overrides");
    }
    if visible_event(&data, cal_id, event_id).is_err() {
        return not_found("event");
    }
    let ov = EventOverride {
        recurrence_id,
        title: req.title,
        start: req.start,
        end: req.end,
        all_day: req.all_day,
        timezone: req.timezone.unwrap_or(default_tz),
        location: req.location,
        description: req.description,
        attendees: req
            .attendees
            .into_iter()
            .map(|a| Attendee {
                email: a.email,
                status: a.status.unwrap_or(AttendeeStatus::NeedsAction),
            })
            .collect(),
        reminders: req.reminders.into_iter().map(|r| r.into_reminder()).collect(),
        attachments: req.attachments,
        status: req.status.unwrap_or(EventStatus::Confirmed),
    };
    let event = data.events.get_mut(event_id).expect("event visible above");
    let existed = event.override_for(recurrence_id).is_some();
    if let Err(e) = event.set_override(ov) {
        return calendar_error_response(&e);
    }
    event.updated_at = now_unix();
    let view = event_json(event);
    let etag = event_etag(event);
    log_change(&mut data, cal_id, Some(event_id), ChangeKind::EventUpdated, Some(etag));
    shared.persist(&data);
    Response::json(if existed { 200 } else { 201 }, view)
}

fn delete_override(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
    recurrence_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let recurrence_id: i64 = match recurrence_id.parse() {
        Ok(n) => n,
        Err(_) => return typed(400, "bad_request", "recurrence_id must be unix seconds"),
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, cal_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot change overrides");
    }
    if visible_event(&data, cal_id, event_id).is_err() {
        return not_found("event");
    }
    let event = data.events.get_mut(event_id).expect("event visible above");
    if event.remove_override(recurrence_id).is_none() {
        return typed(404, "override_not_found", "no override for that recurrence_id");
    }
    event.updated_at = now_unix();
    let view = event_json(event);
    let etag = event_etag(event);
    log_change(&mut data, cal_id, Some(event_id), ChangeKind::EventUpdated, Some(etag));
    shared.persist(&data);
    Response::json(200, view)
}

fn due_reminders_handler(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let (start, end) = match range_params(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    let events: Vec<Event> = data
        .events
        .values()
        .filter(|e| e.calendar_id.as_str() == cal_id)
        .cloned()
        .collect();
    let due: Vec<Value> = due_reminders(&events, start, end)
        .iter()
        .map(|d| {
            json!({
                "event_id": d.event_id.as_str(),
                "occurrence_start": d.occurrence_start,
                "fire_at": d.fire_at,
                "offset_seconds": d.offset_seconds,
            })
        })
        .collect();
    Response::json(
        200,
        json!({ "calendar_id": cal_id, "start": start, "end": end, "due": due }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: RSVP (C-3 tracking — status only; this operation
// generates no organizer notification, so under the service-wide
// `email_sent` semantics — see `email_sent_of` — it is false)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RsvpRequest {
    #[serde(alias = "attendee_email")]
    email: String,
    status: AttendeeStatus,
}

fn rsvp(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: RsvpRequest = match json_body(request) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    // RSVP tracking is open to every caller who can see the event
    // (owner, editors, viewers and the attendees they represent);
    // callers with no access get the usual 404 isolation.
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    if visible_event(&data, cal_id, event_id).is_err() {
        return not_found("event");
    }
    let event = data.events.get_mut(event_id).expect("event visible above");
    let Some(attendee) = event.attendees.iter_mut().find(|a| a.email == req.email) else {
        return typed(404, "attendee_not_found", "that email is not an attendee of this event");
    };
    attendee.status = req.status;
    let attendee_view = serde_json::to_value(&*attendee).unwrap();
    event.updated_at = now_unix();
    let view = event_json(event);
    let etag = event_etag(event);
    log_change(&mut data, cal_id, Some(event_id), ChangeKind::EventUpdated, Some(etag));
    shared.persist(&data);
    Response::json(
        200,
        json!({
            "event_id": event_id,
            "attendee": attendee_view,
            "event": view,
            // Truthful under the service-wide semantics: an RSVP
            // status change generates no organizer notification
            // email in this design, so no email was sent by this
            // operation — regardless of the mail seam's wiring.
            "email_sent": false,
            "invitation_sent": false,
        }),
    )
}

// ---------------------------------------------------------------------------
// Handlers: C-3 invitations + inbound iTIP REPLY (lane L-135)
// ---------------------------------------------------------------------------

fn list_invitations(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    // Deliberately NOT gated on the event still existing: after a
    // delete, the CANCEL delivery records are exactly what a
    // caller needs to audit, and they outlive the event.
    let deliveries: Vec<Value> = data
        .invitations
        .iter()
        .filter(|d| d.calendar_id == cal_id && d.event_id == event_id)
        .map(invitation_json)
        .collect();
    Response::json(200, json!({ "event_id": event_id, "invitations": deliveries }))
}

fn list_reply_audit(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    let replies: Vec<Value> = data
        .reply_audit
        .iter()
        .filter(|a| a.calendar_id == cal_id && a.event_id == event_id)
        .map(itip_reply_audit_json)
        .collect();
    Response::json(200, json!({ "event_id": event_id, "replies": replies }))
}

/// The outcome of applying one inbound iTIP `REPLY` message to a
/// stored event — the ONE application path for attendee replies,
/// shared by the JSON `itip-reply` endpoint and the DAV
/// scheduling POST (lane L-137): both surfaces produce the same
/// PARTSTAT write, the same audit record and the same refusals,
/// because both call this function. The caller owns auth, the
/// calendar-visibility check and persistence; this function owns
/// parsing, every refusal and the state change itself.
enum ItipReplyOutcome {
    /// The document did not parse at all: a typed refusal and NO
    /// audit record (nothing trustworthy was read).
    Unparsed { status: u16, code: &'static str, message: String },
    /// The document parsed but the reply was refused: exactly one
    /// audit record was appended, naming the reason.
    Refused {
        status: u16,
        code: &'static str,
        message: String,
        audit: ItipReplyAudit,
    },
    /// The reply was applied: the responder's stored PARTSTAT —
    /// the field the RSVP endpoint writes — now carries the
    /// reply's PARTSTAT, and one `applied` audit record was
    /// appended.
    Applied {
        audit: ItipReplyAudit,
        /// The responder's attendee record, after the write.
        attendee: Attendee,
        /// The stored event, after the write.
        event: Event,
        /// The reply's `SEQUENCE`, when it carried one.
        sequence: Option<u64>,
        /// The event's invitation sequence at application time.
        current_sequence: u64,
    },
}

/// Apply one inbound iTIP message to the event `event_id` in
/// calendar `cal_id`: the mail-hook shaped ingress for attendee
/// replies (the fax email-to-fax precedent — the replying
/// attendee is identified by the message's own `ATTENDEE`, not by
/// the caller). Only `METHOD:REPLY` is processed here: an inbound
/// `REQUEST` is organizer-side and out of scope.
///
/// Rules, pinned: the document parses through the core's
/// [`parse_ics`] (a document-level refusal is `400 invalid_ics`
/// and audits nothing — nothing trustworthy was read); the
/// message must carry exactly one VEVENT whose `UID` equals the
/// path event id (the exporter emits `UID` = event id verbatim);
/// the VEVENT must carry exactly one `ATTENDEE` (the responder,
/// the iTIP REPLY shape), who must be an attendee of the stored
/// event; that attendee's stored PARTSTAT — the same field the
/// RSVP endpoint writes — becomes the reply's PARTSTAT.
/// Staleness: a REPLY whose `SEQUENCE` is OLDER than the event's
/// current invitation sequence is REFUSED (`409
/// stale_itip_sequence`) — an old reply must not resurrect a
/// superseded RSVP state; a REPLY with no `SEQUENCE` cannot be
/// proven stale and is applied, with the absence on its audit
/// record. A REPLY for a deleted/unknown event is a typed `404`
/// and never resurrects it. Every parsed message appends exactly
/// one audit record, applied or refused with its reason.
fn apply_itip_reply(
    data: &mut StoreData,
    cal_id: &str,
    event_id: &str,
    text: &str,
) -> ItipReplyOutcome {
    let report = match parse_ics(text, &CalendarId(cal_id.to_string())) {
        Ok(r) => r,
        Err(e) => {
            return ItipReplyOutcome::Unparsed {
                status: 400,
                code: "invalid_ics",
                message: format!("{e}; the reply was not processed"),
            }
        }
    };
    let sequence = extract_itip_sequence(text);
    // What the parsed VEVENT offers the audit, before any refusal:
    let first = report.imported.first();
    let reply_attendee = first.and_then(|i| i.draft.attendees.first());
    let audit_attendee = reply_attendee.map(|a| a.email.clone());
    let audit_partstat = reply_attendee.map(|a| partstat_json_name(a.status));
    let refuse = |data: &mut StoreData,
                  status: u16,
                  code: &'static str,
                  message: String,
                  reason: &str|
     -> ItipReplyOutcome {
        let audit = record_reply_audit(
            data,
            cal_id,
            event_id,
            audit_attendee.clone(),
            audit_partstat.clone(),
            sequence,
            "refused",
            Some(reason.to_string()),
        );
        ItipReplyOutcome::Refused { status, code, message, audit }
    };
    if report.imported.len() != 1 || !report.rejected.is_empty() {
        return refuse(
            data,
            400,
            "invalid_itip_reply",
            "the reply must carry exactly one processable VEVENT".to_string(),
            "no_single_vevent",
        );
    }
    let imported = &report.imported[0];
    let method = report.warnings.iter().find_map(|w| match w {
        IcsImportWarning::MethodNotApplied { method } => Some(method.clone()),
        _ => None,
    });
    match method.as_deref() {
        None => {
            return refuse(
                data,
                400,
                "missing_itip_method",
                "the message carries no iTIP METHOD".to_string(),
                "missing_method",
            );
        }
        Some(m) if !m.eq_ignore_ascii_case("REPLY") => {
            return refuse(
                data,
                400,
                "unsupported_itip_method",
                format!("METHOD:{m} is not processed at this endpoint (REPLY only)"),
                "unsupported_method",
            );
        }
        Some(_) => {}
    }
    match imported.foreign_uid.as_deref() {
        None => {
            return refuse(
                data,
                400,
                "missing_uid",
                "the reply VEVENT carries no UID".to_string(),
                "missing_uid",
            );
        }
        Some(uid) if uid != event_id => {
            return refuse(
                data,
                400,
                "uid_mismatch",
                "the reply UID does not name this event".to_string(),
                "uid_mismatch",
            );
        }
        Some(_) => {}
    }
    if !matches!(data.events.get(event_id), Some(ev) if ev.calendar_id.as_str() == cal_id) {
        return refuse(
            data,
            404,
            "event_not_found",
            "that event does not exist; a REPLY never resurrects it".to_string(),
            "event_not_found",
        );
    }
    if imported.draft.attendees.len() != 1 {
        let (code, reason) = if imported.draft.attendees.is_empty() {
            ("missing_reply_attendee", "missing_reply_attendee")
        } else {
            ("ambiguous_reply_attendee", "ambiguous_reply_attendee")
        };
        return refuse(
            data,
            400,
            code,
            "a REPLY must carry exactly one ATTENDEE (the responder)".to_string(),
            reason,
        );
    }
    let responder = imported.draft.attendees[0].clone();
    let current_sequence = data.invitation_seq.get(event_id).copied().unwrap_or(0);
    {
        let event = data.events.get(event_id).expect("event existence checked above");
        if !event.attendees.iter().any(|a| a.email == responder.email) {
            return refuse(
                data,
                404,
                "attendee_not_found",
                "the replying attendee is not an attendee of this event".to_string(),
                "attendee_not_found",
            );
        }
    }
    if let Some(seq) = sequence {
        if seq < current_sequence {
            return refuse(
                data,
                409,
                "stale_itip_sequence",
                format!(
                    "the reply SEQUENCE {seq} is older than the event's current invitation sequence {current_sequence}"
                ),
                "stale_sequence",
            );
        }
    }
    let event = data.events.get_mut(event_id).expect("event existence checked above");
    let attendee = event
        .attendees
        .iter_mut()
        .find(|a| a.email == responder.email)
        .expect("attendee existence checked above");
    attendee.status = responder.status;
    let attendee_after = attendee.clone();
    event.updated_at = now_unix();
    let event_after = event.clone();
    let etag = event_etag(&event_after);
    log_change(data, cal_id, Some(event_id), ChangeKind::EventUpdated, Some(etag));
    let audit = record_reply_audit(
        data,
        cal_id,
        event_id,
        Some(responder.email.clone()),
        Some(partstat_json_name(responder.status)),
        sequence,
        "applied",
        None,
    );
    ItipReplyOutcome::Applied {
        audit,
        attendee: attendee_after,
        event: event_after,
        sequence,
        current_sequence,
    }
}

/// The JSON `itip-reply` endpoint: auth + the calendar
/// visibility rule (any caller who can see the calendar may
/// deliver a reply — the RSVP rule; no access is the usual 404
/// isolation), then the shared application path
/// ([`apply_itip_reply`]), rendered as this endpoint has always
/// rendered it.
fn itip_reply(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    event_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let text = match String::from_utf8(request.body.clone()) {
        Ok(t) => t,
        Err(_) => {
            return typed(400, "invalid_ics", "reply body is not valid UTF-8 iCalendar text");
        }
    };
    let mut data = shared.data.lock().unwrap();
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    match apply_itip_reply(&mut data, cal_id, event_id, &text) {
        ItipReplyOutcome::Unparsed { status, code, message } => typed(status, code, message),
        ItipReplyOutcome::Refused { status, code, message, audit } => {
            shared.persist(&data);
            let mut body = json!({ "error": message, "code": code });
            body["audit"] = itip_reply_audit_json(&audit);
            Response::json(status, body)
        }
        ItipReplyOutcome::Applied { audit, attendee, event, sequence, current_sequence } => {
            shared.persist(&data);
            Response::json(
                200,
                json!({
                    "event_id": event_id,
                    "attendee": serde_json::to_value(&attendee).unwrap(),
                    "event": event_json(&event),
                    "applied": true,
                    "sequence": sequence,
                    "current_sequence": current_sequence,
                    "audit": itip_reply_audit_json(&audit),
                    // No organizer notification is generated by a REPLY
                    // in this design (the `email_sent_of` semantics).
                    "email_sent": false,
                }),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers: subscription links (C-7 — tokenized read-only ICS feeds)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct CreateSubscriptionLinkRequest {
    /// Unix seconds; the link is valid strictly before this
    /// instant. Absent/null = no expiry.
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    label: Option<String>,
}

fn create_subscription_link(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    // An empty body is the common case (no expiry, no label).
    let req: CreateSubscriptionLinkRequest = if request.body.is_empty() {
        CreateSubscriptionLinkRequest::default()
    } else {
        match json_body(request) {
            Ok(r) => r,
            Err(resp) => return resp,
        }
    };
    let mut data = shared.data.lock().unwrap();
    // Creation requires only that the caller can READ the calendar
    // (Owner/Editor/Viewer): a caller with no access gets the same
    // 404 isolation as every other calendar operation.
    if let Err(resp) = visible(&data, &caller, cal_id) {
        return resp;
    }
    // The Drive core's share-token construction (two UUIDv4 simple
    // forms), from this service's existing `uuid` dependency: the
    // token is URL-safe as a single path segment. Only its hash —
    // `session_hash`, the helper this service's auth already uses —
    // is stored; the raw token leaves exactly once, below.
    let raw_token = format!(
        "{}-{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let link = SubscriptionLink {
        id: uuid::Uuid::new_v4().to_string(),
        calendar_id: cal_id.to_string(),
        token_hash: session_hash(&raw_token),
        created_at: now_unix(),
        expires_at: req.expires_at,
        revoked: false,
        label: req.label,
    };
    let view = subscription_link_json(&link);
    data.subscription_links.push(link);
    shared.persist(&data);
    Response::json(
        201,
        json!({
            "link": view,
            "token": raw_token,
            "feed_path": format!("/api/v1/subscription-links/{raw_token}"),
        }),
    )
}

fn list_subscription_links(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, cal_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // Listing is management, under the share-management rule.
    if !access.can_write() {
        return forbidden("viewers cannot manage subscription links");
    }
    let links: Vec<Value> = data
        .subscription_links
        .iter()
        .filter(|l| l.calendar_id == cal_id)
        .map(subscription_link_json)
        .collect();
    Response::json(200, json!({ "calendar_id": cal_id, "subscription_links": links }))
}

fn revoke_subscription_link(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    link_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, &caller, cal_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // Revocation is management, under the share-management rule.
    if !access.can_write() {
        return forbidden("viewers cannot manage subscription links");
    }
    let Some(link) = data
        .subscription_links
        .iter_mut()
        .find(|l| l.id == link_id && l.calendar_id == cal_id)
    else {
        return not_found("subscription link");
    };
    link.revoked = true;
    shared.persist(&data);
    Response::json(200, json!({ "id": link_id, "calendar_id": cal_id, "revoked": true }))
}

/// The unauthenticated subscription feed: the token in the path IS
/// the credential. Renders the calendar's CURRENT state through
/// the core serializer, exactly as the authenticated `.ics`
/// export does. Unknown, revoked and expired tokens — and a link
/// whose calendar is gone — all return the identical 404.
fn subscription_feed(shared: &Shared, request: &Request, token: &str) -> Response {
    let _ = request; // No Bearer auth on this route, by design.
    let token = url_decode(token);
    let hash = session_hash(&token);
    let data = shared.data.lock().unwrap();
    let now = now_unix();
    let live = data.subscription_links.iter().find(|l| {
        constant_time_eq(l.token_hash.as_bytes(), hash.as_bytes())
            && !l.revoked
            && l.expires_at.is_none_or(|exp| now < exp)
    });
    let Some(link) = live else {
        return not_found("subscription link");
    };
    let Some(stored) = data.calendars.get(&link.calendar_id) else {
        return not_found("subscription link");
    };
    let calendar = stored.calendar.clone();
    let events: Vec<Event> = data
        .events
        .values()
        .filter(|e| e.calendar_id.as_str() == link.calendar_id)
        .cloned()
        .collect();
    Response {
        status: 200,
        content_type: "text/calendar; charset=utf-8",
        body: calendar_to_ics(&calendar, &events),
    }
}

// ---------------------------------------------------------------------------
// Handlers: export + import (C-8 — JSON and .ics both ways)
// ---------------------------------------------------------------------------

fn export_calendar(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
    format_segment: Option<&str>,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let format = format_segment
        .map(|s| s.to_string())
        .or_else(|| query_param(request, "format"))
        .unwrap_or_else(|| "json".to_string());
    let data = shared.data.lock().unwrap();
    let (stored, access) = match visible(&data, &caller, cal_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    match format.as_str() {
        "json" => {
            let mut events: Vec<&Event> =
                data.events.values().filter(|e| e.calendar_id.as_str() == cal_id).collect();
            events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
            let views: Vec<Value> = events.iter().map(|e| event_json(e)).collect();
            Response::json(
                200,
                json!({
                    "format": "json",
                    "calendar": calendar_json(stored, access),
                    "events": views,
                    "ics_available": true,
                    "note": "iCalendar (.ics) export is available at \
                             /export/ics (or ?format=ics), rendered by \
                             il-calendar-core's calendar_to_ics serializer.",
                }),
            )
        }
        "ics" => {
            // The core serializer renders exactly this calendar's
            // events; the access check above (`visible`) is the same
            // one the JSON form uses, so export is not an ACL back
            // door.
            let events: Vec<Event> = data
                .events
                .values()
                .filter(|e| e.calendar_id.as_str() == cal_id)
                .cloned()
                .collect();
            Response {
                status: 200,
                content_type: "text/calendar; charset=utf-8",
                body: calendar_to_ics(&stored.calendar, &events),
            }
        }
        other => typed(
            400,
            "unsupported_format",
            format!("export format '{other}' is not supported (json, ics)"),
        ),
    }
}

// ---------------------------------------------------------------------------
// Handlers: import (C-8 — .ics in, per-event report out)
// ---------------------------------------------------------------------------

fn import_warning_json(warning: &IcsImportWarning) -> Value {
    json!({ "code": warning.code(), "message": warning.to_string() })
}

fn import_rejection_json(rejected: &RejectedImport) -> Value {
    json!({
        "index": rejected.index,
        "component": rejected.component,
        "foreign_uid": rejected.foreign_uid,
        "code": rejected.reason.code(),
        "reason": rejected.reason.to_string(),
    })
}

fn import_calendar(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    // The body is the raw .ics document (text/calendar), not JSON.
    let text = match String::from_utf8(request.body.clone()) {
        Ok(t) => t,
        Err(_) => {
            return typed(
                400,
                "invalid_ics",
                "import body is not valid UTF-8 iCalendar text; nothing was imported",
            )
        }
    };
    let mut extra = serde_json::Map::new();
    extra.insert("source".to_string(), json!("file"));
    store_imported_ics(shared, &caller, cal_id, &text, extra)
}

/// C-8 provider import (lane L-149): pull the calendar's events
/// from the live provider account through the provider seam, then
/// run the fetched document through the SAME parse + store path
/// as file import ([`store_imported_ics`]). The request body is
/// ignored (empty or JSON — the target is the path calendar).
/// Auth and the write-access rule run BEFORE the fetch: a caller
/// who may not import never triggers a provider call. A fetch
/// failure is a typed 502 naming the seam error, and nothing is
/// imported; imported events generate NO invitations (inbound
/// sync, the file-import rule).
fn import_calendar_from_provider(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    cal_id: &str,
) -> Response {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    {
        let data = shared.data.lock().unwrap();
        let access = match visible(&data, &caller, cal_id) {
            Ok((_, access)) => access,
            Err(resp) => return resp,
        };
        // Import is a write, under the same rule as event creation.
        if !access.can_write() {
            return forbidden("viewers cannot import events");
        }
    }
    let adapter = &config.provider_adapter;
    let text = match adapter.fetch_calendar_ics(cal_id) {
        Ok(text) => text,
        Err(ProviderSeamError::NotConfigured { .. }) => {
            return typed(
                502,
                "provider_not_configured",
                format!(
                    "no calendar provider adapter is configured (adapter: {}); nothing was imported",
                    adapter.name()
                ),
            )
        }
        Err(err @ ProviderSeamError::Failed { .. }) => {
            return typed(
                502,
                "provider_fetch_failed",
                format!("{err}; nothing was imported"),
            )
        }
    };
    let mut extra = serde_json::Map::new();
    extra.insert("source".to_string(), json!("provider"));
    extra.insert("provider".to_string(), json!(adapter.name()));
    store_imported_ics(shared, &caller, cal_id, &text, extra)
}

/// The shared C-8 import half: access check, whole-document core
/// parse, per-event atomic storage, and the named report. File
/// import and provider import differ ONLY in where `text` came
/// from and in the `extra` report fields (`source`, and
/// `provider` for the provider path) merged into the response —
/// every pre-existing response field is unchanged.
fn store_imported_ics(
    shared: &Shared,
    caller: &str,
    cal_id: &str,
    text: &str,
    extra: serde_json::Map<String, Value>,
) -> Response {
    let mut data = shared.data.lock().unwrap();
    let access = match visible(&data, caller, cal_id) {
        Ok((_, access)) => access,
        Err(resp) => return resp,
    };
    // Import is a write, under the same rule as event creation.
    if !access.can_write() {
        return forbidden("viewers cannot import events");
    }
    // The core parses the WHOLE document before anything is
    // stored: a document-level refusal is a 400 with nothing
    // imported. Per-event outcomes come back in the report.
    let report = match parse_ics(text, &CalendarId(cal_id.to_string())) {
        Ok(r) => r,
        Err(e) => {
            return typed(
                400,
                "invalid_ics",
                format!("{e}; nothing was imported"),
            )
        }
    };
    let now = now_unix();
    let mut imported_views: Vec<Value> = Vec::new();
    let mut rejected_views: Vec<Value> =
        report.rejected.iter().map(import_rejection_json).collect();
    for imported in &report.imported {
        // Defense in depth: the draft is re-validated through the
        // core store exactly like a created event's draft. A
        // failure here (the parser's own invariants should make it
        // unreachable) becomes one more named rejection, never a
        // stored bad event and never a lost batch.
        if let Err(resp) = validate_draft_via_core(&imported.draft) {
            rejected_views.push(json!({
                "index": imported.index,
                "component": "VEVENT",
                "foreign_uid": imported.foreign_uid,
                "code": "invalid_draft",
                "reason": resp.body,
            }));
            continue;
        }
        let draft = imported.draft.clone();
        let event = Event {
            id: EventId(uuid::Uuid::new_v4().to_string()),
            calendar_id: draft.calendar_id,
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
        let view = event_json(&event);
        let eid = event.id.as_str().to_string();
        let etag = event_etag(&event);
        data.events.insert(eid.clone(), event);
        log_change(&mut data, cal_id, Some(&eid), ChangeKind::EventCreated, Some(etag));
        imported_views.push(json!({
            "index": imported.index,
            "foreign_uid": imported.foreign_uid,
            "source_created_at": imported.source_created_at,
            "source_dtstamp": imported.source_dtstamp,
            "warnings": imported.warnings.iter().map(import_warning_json).collect::<Vec<Value>>(),
            "event": view,
        }));
    }
    if !imported_views.is_empty() {
        shared.persist(&data);
    }
    let mut body = json!({
        "calendar_id": cal_id,
        "calendar_name": report.calendar_name,
        "imported_count": imported_views.len(),
        "rejected_count": rejected_views.len(),
        "imported": imported_views,
        "rejected": rejected_views,
        "warnings": report.warnings.iter().map(import_warning_json).collect::<Vec<Value>>(),
    });
    if let Some(map) = body.as_object_mut() {
        for (key, value) in extra {
            map.insert(key, value);
        }
    }
    Response::json(200, body)
}

// ---------------------------------------------------------------------------
// CalDAV HTTP layer (C-6 two-way sync) — RFC 4791 + RFC 6578 subset
//
// The core's DAV shape, wrapped in HTTP. Href mapping is the
// core's own (CalendarStore::dav_collection / dav_resources):
// a calendar is the collection `/caldav/{calendar_id}/` and an
// event is the resource `/caldav/{calendar_id}/{event_id}.ics`
// inside it — the resource name is the event id, which is also
// the iCalendar UID the core serializer writes, so the three
// never disagree. Sync tokens are the change log's sequence
// numbers rendered as decimal text (the core's token space,
// verbatim).
//
// A CalDAV resource is ONE event: its body is the core
// serializer's VCALENDAR document restricted to that single
// event (`calendar_to_ics` over a one-event slice — the same
// serializer the calendar export and the C-7 feed use, no second
// renderer), and a PUT body is consumed by the core's file-level
// parser (`parse_ics` — no second parser) under the rule that
// the document must account for exactly one MASTER VEVENT plus
// its detached components (L-147: a series with
// single-occurrence edits is one resource whose body is the
// master + one RECURRENCE-ID component per override — the
// standard CalDAV representation).
//
// Recurring events: a resource is the MASTER event — the stored
// RRULE + EXDATEs, never an expansion. A GET returns the master
// plus its detached override components (L-147) as one document;
// a PUT accepts that shape back and replaces the master
// (overrides included) under the usual preconditions; the
// L-122 split halves are two ordinary resources.
//
// `il_platform::Response` cannot carry response headers, and a
// CalDAV surface without an ETag header is not a CalDAV
// surface, so this service serves through its own loop (below)
// whose response type adds headers; the request parser mirrors
// il-platform's exactly (one request per connection, body by
// Content-Length, any method token dispatched).
// ---------------------------------------------------------------------------

/// An HTTP response with headers — the DAV layer's ETag carrier.
struct HttpResponse {
    status: u16,
    content_type: &'static str,
    body: String,
    headers: Vec<(String, String)>,
}

impl From<Response> for HttpResponse {
    fn from(resp: Response) -> HttpResponse {
        HttpResponse {
            status: resp.status,
            content_type: resp.content_type,
            body: resp.body,
            headers: Vec::new(),
        }
    }
}

fn dav_typed(status: u16, code: &str, message: impl Into<String>) -> HttpResponse {
    typed(status, code, message).into()
}

/// Escape a text value for XML content / attribute use — the
/// `il-iso20022` core's hand-rolled `esc` pattern (the tree's one
/// existing XML writer), all five predefined entities.
fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Undo XML entity escaping (the `il-iso20022` `unesc` pattern:
/// `&amp;` is replaced LAST so `&amp;lt;` reads back as `&lt;`).
fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The text of the first element whose LOCAL name (namespace
/// prefix stripped) is `local`, or None. Hand-rolled scanning in
/// the same spirit as the writers above: this reads exactly the
/// two elements a sync-collection request carries (`sync-token`,
/// `sync-level`) and judges nothing else about the document. A
/// self-closing element yields None (no text) — for `sync-token`
/// that is the RFC's empty token, an initial sync.
fn xml_element_text(xml: &str, local: &str) -> Option<String> {
    let mut rest = xml;
    loop {
        let lt = rest.find('<')?;
        let gt = lt + rest[lt..].find('>')?;
        let tag = rest[lt + 1..gt].trim();
        if tag.starts_with('?') || tag.starts_with('!') || tag.starts_with('/') {
            rest = &rest[gt + 1..];
            continue;
        }
        let name = tag.split_whitespace().next().unwrap_or("");
        let local_name = name.rsplit(':').next().unwrap_or(name);
        if local_name == local && !tag.ends_with('/') {
            let after = &rest[gt + 1..];
            let close = after.find('<')?;
            return Some(xml_unescape(after[..close].trim()));
        }
        rest = &rest[gt + 1..];
    }
}

// ---------------------------------------------------------------------------
// Minimal XML tree parser + DAV filter machinery (lane L-127) —
// the REPORT bodies (calendar-query / calendar-multiget) are
// nested, so the flat `xml_element_text` scan above cannot read
// them. This is the same hand-rolled spirit extended to a tiny
// recursive tree: elements (local name + qualified name),
// attributes, text (entity-unescaped, CDATA taken raw), comments
// and processing instructions skipped. Anything not well-formed
// by these rules is an Err — the query handlers turn that into
// the RFC's `valid-filter` refusal, never a guessed reading.
// (il-contacts-service carries the same parser shape for its
// CardDAV REPORTs; the two copies are deliberate — a shared DAV
// crate is a coordinator-level refactor, out of lane scope.)
// ---------------------------------------------------------------------------

struct XmlNode {
    qname: String,
    name: String,
    /// (qualified name, local name, value) per attribute.
    attrs: Vec<(String, String, String)>,
    children: Vec<XmlNode>,
    text: String,
}

impl XmlNode {
    fn child(&self, local: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.name == local)
    }

    fn children_named<'a>(&'a self, local: &str) -> Vec<&'a XmlNode> {
        self.children.iter().filter(|c| c.name == local).collect()
    }

    fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(_, l, _)| l == local)
            .map(|(_, _, v)| v.as_str())
    }
}

fn xml_local_name(qname: &str) -> &str {
    qname.rsplit(':').next().unwrap_or(qname)
}

fn xml_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

/// Index of the `>` closing the tag that starts at `from`,
/// skipping over quoted attribute values.
fn xml_tag_end(xml: &str, from: usize) -> Result<usize, ()> {
    let b = xml.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = from + 1;
    while i < b.len() {
        match quote {
            Some(q) => {
                if b[i] == q {
                    quote = None;
                }
            }
            None => match b[i] {
                b'"' | b'\'' => quote = Some(b[i]),
                b'>' => return Ok(i),
                b'<' => return Err(()),
                _ => {}
            },
        }
        i += 1;
    }
    Err(())
}

fn xml_parse_open_tag(inner: &str) -> Result<XmlNode, ()> {
    let inner = inner.trim();
    if inner.is_empty() {
        return Err(());
    }
    let mut parts = inner.splitn(2, |c: char| c.is_whitespace());
    let qname = parts.next().unwrap_or("");
    if !xml_name_ok(qname) {
        return Err(());
    }
    let mut attrs = Vec::new();
    let mut rest = parts.next().unwrap_or("").trim();
    while !rest.is_empty() {
        let eq = rest.find('=').ok_or(())?;
        let aname = rest[..eq].trim();
        if !xml_name_ok(aname) {
            return Err(());
        }
        let after = rest[eq + 1..].trim_start();
        let quote = after.chars().next().ok_or(())?;
        if quote != '"' && quote != '\'' {
            return Err(());
        }
        let vend = after[1..].find(quote).ok_or(())? + 1;
        let value = xml_unescape(&after[1..vend]);
        attrs.push((
            aname.to_string(),
            xml_local_name(aname).to_string(),
            value,
        ));
        rest = after[vend + 1..].trim();
    }
    Ok(XmlNode {
        qname: qname.to_string(),
        name: xml_local_name(qname).to_string(),
        attrs,
        children: Vec::new(),
        text: String::new(),
    })
}

fn parse_xml(xml: &str) -> Result<XmlNode, ()> {
    let b = xml.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;
    while pos < b.len() {
        if b[pos] == b'<' {
            if xml[pos..].starts_with("<!--") {
                let end = xml[pos + 4..].find("-->").ok_or(())? + pos + 4;
                pos = end + 3;
            } else if xml[pos..].starts_with("<![CDATA[") {
                let end = xml[pos + 9..].find("]]>").ok_or(())? + pos + 9;
                match stack.last_mut() {
                    Some(top) => top.text.push_str(&xml[pos + 9..end]),
                    None => return Err(()),
                }
                pos = end + 3;
            } else if xml[pos..].starts_with("<?") {
                let end = xml[pos + 2..].find("?>").ok_or(())? + pos + 2;
                pos = end + 2;
            } else if xml[pos..].starts_with("<!") {
                pos = xml_tag_end(xml, pos)? + 1;
            } else if xml[pos..].starts_with("</") {
                let end = xml[pos..].find('>').ok_or(())? + pos;
                let qname = xml[pos + 2..end].trim();
                let node = stack.pop().ok_or(())?;
                if node.qname != qname {
                    return Err(());
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => {
                        if root.is_some() {
                            return Err(());
                        }
                        root = Some(node);
                    }
                }
                pos = end + 1;
            } else {
                let end = xml_tag_end(xml, pos)?;
                let inner = xml[pos + 1..end].trim_end();
                let (inner, self_closing) = match inner.strip_suffix('/') {
                    Some(stripped) => (stripped, true),
                    None => (inner, false),
                };
                let node = xml_parse_open_tag(inner)?;
                if self_closing {
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(node),
                        None => {
                            if root.is_some() {
                                return Err(());
                            }
                            root = Some(node);
                        }
                    }
                } else {
                    stack.push(node);
                }
                pos = end + 1;
            }
        } else {
            let end = xml[pos..].find('<').map(|i| i + pos).unwrap_or(b.len());
            let chunk = &xml[pos..end];
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&xml_unescape(chunk));
            } else if !chunk.trim().is_empty() {
                return Err(());
            }
            pos = end;
        }
    }
    if !stack.is_empty() {
        return Err(());
    }
    root.ok_or(())
}

/// Why a REPORT body was refused: `Valid` is a malformed or
/// misplaced filter (403 `valid-filter` — the client fixes its
/// XML), `Unsupported` is a well-formed construct this service
/// does not implement (403 `unsupported-filter` — the client
/// must not be handed a silently widened result instead).
#[derive(Debug)]
enum FilterError {
    Valid,
    Unsupported,
}

fn dav_filter_error(err: FilterError) -> HttpResponse {
    match err {
        FilterError::Valid => xml_response(
            403,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:valid-filter/></D:error>\n".to_string(),
        ),
        FilterError::Unsupported => xml_response(
            403,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:unsupported-filter/></D:error>\n".to_string(),
        ),
    }
}

/// The request's property selection, read the way the REPORT
/// RFCs define it: a `prop` element names the wanted properties,
/// `propname` asks for names only, and `allprop` — or no
/// selection element at all — asks for the full set. (PROPFIND
/// in this service predates body reading and always returns its
/// fixed set; the REPORTs are the surfaces that honor a
/// selection, and they say so here rather than pretending
/// PROPFIND does too.)
enum PropSelection {
    All,
    Names,
    Props(Vec<String>),
}

fn prop_selection(root: &XmlNode) -> PropSelection {
    if let Some(prop) = root.child("prop") {
        return PropSelection::Props(
            prop.children.iter().map(|c| c.qname.clone()).collect(),
        );
    }
    if root.child("propname").is_some() {
        return PropSelection::Names;
    }
    PropSelection::All
}

/// One member's `<D:response>` for the query / multiget REPORTs:
/// like `dav_member_response`, but the selection decides whether
/// the resource's data (`calendar-data`) rides along, and a
/// requested property outside the member vocabulary is answered
/// with a 404 propstat naming it (RFC 4918 §9.1's rule) instead
/// of being silently dropped.
fn dav_data_member_response(
    calendar: &Calendar,
    event: &Event,
    selection: &PropSelection,
) -> String {
    dav_data_member_response_with_data(
        calendar,
        event,
        selection,
        &single_event_ics(calendar, event),
    )
}

/// [`dav_data_member_response`] with the member's calendar-data
/// supplied by the caller — the lane L-136 recurrence shaping
/// (an expanded instance set, or an empty VCALENDAR for a
/// multiget member the shaping excluded) rides through exactly
/// this parameter; the member's href / ETag / displayname are
/// the resource's own in every form (an expanded response is
/// still a response FOR the master resource).
fn dav_data_member_response_with_data(
    calendar: &Calendar,
    event: &Event,
    selection: &PropSelection,
    data_ics: &str,
) -> String {
    let href = xml_escape(&resource_href(calendar.id.as_str(), event.id.as_str()));
    let etag = xml_escape(&event_etag(event));
    let display = xml_escape(&event.title);
    let data = xml_escape(data_ics);
    // The member vocabulary, in canonical order: (local name,
    // rendered element for a value response).
    let known: Vec<(&str, String)> = vec![
        ("displayname", format!("<D:displayname>{display}</D:displayname>")),
        ("getetag", format!("<D:getetag>{etag}</D:getetag>")),
        (
            "getcontenttype",
            "<D:getcontenttype>text/calendar; charset=utf-8</D:getcontenttype>".to_string(),
        ),
        ("resourcetype", "<D:resourcetype/>".to_string()),
        (
            "calendar-data",
            format!("<C:calendar-data>{data}</C:calendar-data>"),
        ),
    ];
    let names_only: Vec<String> = known
        .iter()
        .map(|(local, _)| {
            if *local == "calendar-data" {
                "<C:calendar-data/>".to_string()
            } else {
                format!("<D:{local}/>")
            }
        })
        .collect();
    match selection {
        PropSelection::All => {
            let props: Vec<&str> = known.iter().map(|(_, el)| el.as_str()).collect();
            format!(
                " <D:response>\n  <D:href>{href}</D:href>\n  <D:propstat>\n   <D:prop>\n    {}\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
                props.join("\n    ")
            )
        }
        PropSelection::Names => format!(
            " <D:response>\n  <D:href>{href}</D:href>\n  <D:propstat>\n   <D:prop>\n    {}\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
            names_only.join("\n    ")
        ),
        PropSelection::Props(wanted) => {
            let wanted_locals: Vec<&str> =
                wanted.iter().map(|q| xml_local_name(q)).collect();
            let mut ok_props: Vec<&str> = Vec::new();
            for (local, el) in &known {
                if wanted_locals.contains(local) {
                    ok_props.push(el.as_str());
                }
            }
            let mut unknown: Vec<&str> = Vec::new();
            for q in wanted {
                if !known.iter().any(|(local, _)| *local == xml_local_name(q)) {
                    unknown.push(q.as_str());
                }
            }
            let mut out = format!(
                " <D:response>\n  <D:href>{href}</D:href>\n  <D:propstat>\n   <D:prop>\n    {}\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n",
                ok_props.join("\n    ")
            );
            if !unknown.is_empty() {
                let named: Vec<String> =
                    unknown.iter().map(|q| format!("<{q}/>")).collect();
                out.push_str(&format!(
                    "  <D:propstat>\n   <D:prop>\n    {}\n   </D:prop>\n   <D:status>HTTP/1.1 404 Not Found</D:status>\n  </D:propstat>\n",
                    named.join("\n    ")
                ));
            }
            out.push_str(" </D:response>\n");
            out
        }
    }
}

/// A bare 404 `<D:response>` for an href a multiget named that
/// does not resolve to a live resource in the addressed
/// collection — the same isolation shape the rest of this DAV
/// surface uses (a resource in another calendar, or nowhere, is
/// a 404 entry, never a whole-request failure and never a 403
/// that would confirm it exists elsewhere).
fn dav_href_404_response(href: &str) -> String {
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:status>HTTP/1.1 404 Not Found</D:status>\n </D:response>\n",
        xml_escape(href)
    )
}

// -- text-match (RFC 4791 §9.7.5 / RFC 6352 §8.4.5 shape) --------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchType {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

struct TextMatch {
    needle: String,
    match_type: MatchType,
    negate: bool,
    /// `i;octet` collation: byte-exact, case-sensitive. The
    /// default (`i;ascii-casemap`, also what an absent collation
    /// attribute means) compares case-insensitively — the same
    /// rule the JSON search surfaces use.
    octet: bool,
}

fn parse_text_match(node: &XmlNode) -> Result<TextMatch, FilterError> {
    let octet = match node.attr("collation") {
        None | Some("i;ascii-casemap") => false,
        Some("i;octet") => true,
        Some(_) => return Err(FilterError::Unsupported),
    };
    let match_type = match node.attr("match-type") {
        None | Some("contains") => MatchType::Contains,
        Some("equals") => MatchType::Equals,
        Some("starts-with") => MatchType::StartsWith,
        Some("ends-with") => MatchType::EndsWith,
        Some(_) => return Err(FilterError::Unsupported),
    };
    let negate = match node.attr("negate-condition") {
        None | Some("no") => false,
        Some("yes") => true,
        Some(_) => return Err(FilterError::Valid),
    };
    Ok(TextMatch {
        needle: node.text.trim().to_string(),
        match_type,
        negate,
        octet,
    })
}

fn text_match_eval(tm: &TextMatch, value: &str) -> bool {
    let (v, n) = if tm.octet {
        (value.to_string(), tm.needle.clone())
    } else {
        (value.to_lowercase(), tm.needle.to_lowercase())
    };
    let hit = match tm.match_type {
        MatchType::Equals => v == n,
        MatchType::Contains => v.contains(&n),
        MatchType::StartsWith => v.starts_with(&n),
        MatchType::EndsWith => v.ends_with(&n),
    };
    hit != tm.negate
}

/// Parse an RFC 3339 / iCalendar UTC date-time
/// (`YYYYMMDDTHHMMSSZ`, the only form a CalDAV time-range
/// carries) to unix seconds. Strict: wrong shape, an impossible
/// date, or an out-of-range field is None — the caller turns
/// that into `valid-filter`, never a guessed instant.
fn parse_utc_datetime(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let digits = |from: usize, len: usize| -> Option<i64> {
        let mut v: i64 = 0;
        for i in from..from + len {
            if !b[i].is_ascii_digit() {
                return None;
            }
            v = v * 10 + (b[i] - b'0') as i64;
        }
        Some(v)
    };
    let year = digits(0, 4)?;
    let month = digits(4, 2)?;
    let day = digits(6, 2)?;
    let hour = digits(9, 2)?;
    let min = digits(11, 2)?;
    let sec = digits(13, 2)?;
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
    ][(month - 1) as usize];
    if day < 1 || day > days_in_month {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

/// Format a unix timestamp as the UTC date-time form
/// (`YYYYMMDDTHHMMSSZ`) — the exact inverse of
/// [`parse_utc_datetime`] (civil-from-days, Howard Hinnant's
/// algorithm), so a timestamp a client sent in a time-range
/// reads back byte-identically in a VFREEBUSY answer.
fn format_utc_datetime(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn collection_href(calendar_id: &str) -> String {
    format!("/caldav/{calendar_id}/")
}

fn resource_href(calendar_id: &str, event_id: &str) -> String {
    format!("/caldav/{calendar_id}/{event_id}.ics")
}

fn xml_response(status: u16, body: String) -> HttpResponse {
    HttpResponse {
        status,
        content_type: "application/xml; charset=utf-8",
        body,
        headers: Vec::new(),
    }
}

/// A DAV protocol error in XML form (RFC 4918 §16): the error
/// element a client keys its recovery on.
fn dav_xml_error(status: u16, error_element: &str) -> HttpResponse {
    xml_response(
        status,
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error xmlns:D=\"DAV:\"><D:{error_element}/></D:error>\n"
        ),
    )
}

/// The single-event iCalendar document for one resource: the
/// core's calendar serializer over exactly this event — the
/// VCALENDAR wrapper carrying the one VEVENT (see the section
/// docs). No second serializer exists.
fn single_event_ics(calendar: &Calendar, event: &Event) -> String {
    calendar_to_ics(calendar, std::slice::from_ref(event))
}

fn ics_http_response(status: u16, calendar: &Calendar, event: &Event) -> HttpResponse {
    HttpResponse {
        status,
        content_type: "text/calendar; charset=utf-8",
        body: single_event_ics(calendar, event),
        headers: vec![("ETag".to_string(), event_etag(event))],
    }
}

/// One member's `<D:response>` for a live resource (PROPFIND and
/// sync-collection share this shape).
fn dav_member_response(calendar_id: &str, event: &Event) -> String {
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:getetag>{}</D:getetag>\n    <D:getcontenttype>text/calendar; charset=utf-8</D:getcontenttype>\n    <D:resourcetype/>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(&resource_href(calendar_id, event.id.as_str())),
        xml_escape(&event.title),
        xml_escape(&event_etag(event)),
    )
}

/// A deleted member's `<D:response>` in a sync report: href plus
/// a bare 404 status, no propstat (RFC 6578 §3.5).
fn dav_tombstone_response(calendar_id: &str, event_id: &str) -> String {
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:status>HTTP/1.1 404 Not Found</D:status>\n </D:response>\n",
        xml_escape(&resource_href(calendar_id, event_id)),
    )
}

/// The collection's own `<D:response>` for PROPFIND: displayname,
/// collection + calendar resourcetype, the collection's current
/// sync token — as the RFC 6578 `sync-token` property and as the
/// widely implemented `getctag` equivalent, both carrying the
/// core's current token for this store — and the
/// supported-report-set advertising exactly the REPORTs this
/// service implements (sync-collection, calendar-query,
/// calendar-multiget, free-busy-query; the set is pinned against
/// the handlers by test — an advertised-but-unimplemented or
/// implemented-but-unadvertised report is a defect).
fn dav_collection_response(stored: &StoredCalendar, sync_token: u64) -> String {
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>\n    <D:sync-token>{}</D:sync-token>\n    <CS:getctag>{}</CS:getctag>\n    <D:supported-report-set><D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report><D:supported-report><D:report><C:calendar-query/></D:report></D:supported-report><D:supported-report><D:report><C:calendar-multiget/></D:report></D:supported-report><D:supported-report><D:report><C:free-busy-query/></D:report></D:supported-report></D:supported-report-set>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(&collection_href(stored.calendar.id.as_str())),
        xml_escape(&stored.calendar.name),
        sync_token,
        sync_token,
    )
}

fn multistatus(responses: &str, sync_token: Option<u64>) -> String {
    let token = match sync_token {
        Some(t) => format!(" <D:sync-token>{t}</D:sync-token>\n"),
        None => String::new(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:CS=\"http://calendarserver.org/ns/\">\n{responses}{token}</D:multistatus>\n"
    )
}

/// Authenticate and resolve the caller's access to a DAV
/// calendar — the JSON endpoints' rules verbatim (no token →
/// 401, no access → 404 isolation), shared by every DAV handler.
fn dav_visible(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
) -> Result<(String, Access), HttpResponse> {
    let caller = auth(config, request).map_err(HttpResponse::from)?;
    let data = shared.data.lock().unwrap();
    match visible(&data, &caller, calendar_id) {
        Ok((_, access)) => Ok((caller, access)),
        Err(resp) => Err(resp.into()),
    }
}

// -- DAV resources: GET / PUT / DELETE --------------------------------------

fn dav_get_resource(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
    event_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, calendar_id) {
        return resp;
    }
    let data = shared.data.lock().unwrap();
    let event = match visible_event(&data, calendar_id, event_id) {
        Ok(ev) => ev.clone(),
        Err(resp) => return resp.into(),
    };
    let calendar = data
        .calendars
        .get(calendar_id)
        .expect("calendar visible above")
        .calendar
        .clone();
    // If-None-Match: a client that already holds this ETag gets a
    // bodyless 304 instead of the document again.
    if let Some(inm) = request.header("if-none-match") {
        if inm.trim() == "*" || inm.trim() == event_etag(&event) {
            return HttpResponse {
                status: 304,
                content_type: "text/calendar; charset=utf-8",
                body: String::new(),
                headers: vec![("ETag".to_string(), event_etag(&event))],
            };
        }
    }
    ics_http_response(200, &calendar, &event)
}

/// Evaluate the conditional-write preconditions of a DAV PUT
/// against the resource's current state (`None` = no live
/// resource at this href). A failed precondition is a 412 and
/// the caller writes nothing (RFC 4918 §9.2 / RFC 4791 §5.3.2).
fn dav_put_preconditions(
    request: &Request,
    current: Option<&Event>,
) -> Result<(), HttpResponse> {
    let failed = || dav_typed(412, "precondition_failed", "If-Match ETag does not match the resource's current ETag");
    if let Some(if_match) = request.header("if-match") {
        let if_match = if_match.trim();
        match current {
            None => return Err(failed()),
            Some(event) => {
                if if_match != "*" && if_match != event_etag(event) {
                    return Err(failed());
                }
            }
        }
    }
    if let Some(inm) = request.header("if-none-match") {
        let inm = inm.trim();
        if let Some(event) = current {
            if inm == "*" || inm == event_etag(event) {
                return Err(failed());
            }
        }
    }
    Ok(())
}

fn dav_put_resource(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
    event_id: &str,
) -> HttpResponse {
    let (_caller, access) = match dav_visible(shared, config, request, calendar_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot write events").into();
    }
    // Parse FIRST, with the core's file-level parser: a document
    // the parser refuses whole is a 400 and nothing is stored.
    let body = match String::from_utf8(request.body.clone()) {
        Ok(text) => text,
        Err(_) => return dav_typed(400, "bad_request", "request body is not valid UTF-8"),
    };
    let report = match parse_ics(&body, &CalendarId(calendar_id.to_string())) {
        Ok(r) => r,
        Err(e) => {
            return dav_typed(
                400,
                "invalid_ics",
                format!("{e}; nothing was stored"),
            );
        }
    };
    // A CalDAV resource is ONE event: the document must account
    // for exactly one MASTER (L-147: the exactly-one-component
    // rule is now exactly-one-master + its detached components —
    // the standard CalDAV representation of a series with
    // single-occurrence edits, which the parser attaches to the
    // master before reporting, so attached detached components
    // never inflate this count). (A VTIMEZONE block is not a
    // component in the report's accounting — the parser names it
    // in the warnings — so it never inflates this count either.)
    // A detached component the parser REJECTED (no master in the
    // document is impossible here — the master is what makes it
    // one resource — but a non-occurrence RECURRENCE-ID, an
    // EXDATEd one, or a duplicate is) surfaces its own typed
    // reason: the DAV 400 family, with the importer's code.
    if report.imported.len() == 1 {
        if let Some(rejected) = report.rejected.iter().find(|r| {
            matches!(
                r.reason.code(),
                "detached_not_an_occurrence"
                    | "detached_on_excluded_occurrence"
                    | "duplicate_detached"
                    | "detached_without_master"
            )
        }) {
            return dav_typed(400, rejected.reason.code(), rejected.reason.to_string());
        }
    }
    let accounted = report.imported.len() + report.rejected.len();
    // Exactly one master, nothing else rejected — or exactly one
    // rejected component and no master (the pre-L-147 single
    // rejection path below). Anything else is not one resource.
    let single_rejection = report.imported.is_empty() && report.rejected.len() == 1;
    if report.imported.len() != 1 && !single_rejection {
        return dav_typed(
            400,
            "expected_single_event",
            format!(
                "a CalDAV resource PUT must carry exactly one master VEVENT (plus its detached components); this document carries {accounted} components; nothing was stored"
            ),
        );
    }
    if report.imported.len() == 1 && !report.rejected.is_empty() {
        return dav_typed(
            400,
            "expected_single_event",
            format!(
                "a CalDAV resource PUT must carry exactly one master VEVENT (plus its detached components); this document carries {accounted} components; nothing was stored"
            ),
        );
    }
    // The one component was rejected by the parser: surface its
    // typed reason verbatim, nothing stored.
    if let Some(rejected) = report.rejected.first() {
        return dav_typed(400, rejected.reason.code(), rejected.reason.to_string());
    }
    let imported = report.imported.into_iter().next().expect("one imported event");
    // The href is the resource's identity: a document whose UID
    // names a different resource is refused rather than filed
    // under two names (a serialize → parse round trip always
    // agrees, since the serializer writes the event id as the
    // UID). A document with NO UID takes the href's name — the
    // parser reports none for those, which is not a mismatch.
    if let Some(uid) = &imported.foreign_uid {
        if !uid.is_empty() && uid != event_id {
            return dav_typed(
                400,
                "uid_mismatch",
                "the iCalendar UID does not match the resource name in the request URL",
            );
        }
    }
    // The parsed draft still passes the core's draft validation,
    // like every other write path in this service.
    let draft = imported.draft;
    if let Err(resp) = validate_draft_via_core(&draft) {
        return resp.into();
    }
    let mut data = shared.data.lock().unwrap();
    let calendar = data
        .calendars
        .get(calendar_id)
        .expect("calendar visible above")
        .calendar
        .clone();
    let current: Option<Event> = match data.events.get(event_id) {
        Some(ev) if ev.calendar_id.as_str() == calendar_id => Some(ev.clone()),
        _ => None,
    };
    if let Err(resp) = dav_put_preconditions(request, current.as_ref()) {
        return resp;
    }
    let existed = current.is_some();
    let now = now_unix();
    let event = Event {
        id: EventId(event_id.to_string()),
        calendar_id: draft.calendar_id,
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
        created_at: current.as_ref().map(|e| e.created_at).unwrap_or(now),
        updated_at: now,
    };
    let etag = event_etag(&event);
    data.events.insert(event_id.to_string(), event);
    log_change(
        &mut data,
        calendar_id,
        Some(event_id),
        if existed { ChangeKind::EventUpdated } else { ChangeKind::EventCreated },
        Some(etag),
    );
    shared.persist(&data);
    let stored = data.events.get(event_id).expect("event written above");
    ics_http_response(if existed { 200 } else { 201 }, &calendar, stored)
}

fn dav_delete_resource(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
    event_id: &str,
) -> HttpResponse {
    let (_caller, access) = match dav_visible(shared, config, request, calendar_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if !access.can_write() {
        return forbidden("viewers cannot delete events").into();
    }
    let mut data = shared.data.lock().unwrap();
    let current = match visible_event(&data, calendar_id, event_id) {
        Ok(ev) => ev.clone(),
        Err(resp) => return resp.into(),
    };
    if let Some(if_match) = request.header("if-match") {
        let if_match = if_match.trim();
        if if_match != "*" && if_match != event_etag(&current) {
            return calendar_error_response(&CalendarError::PreconditionFailed).into();
        }
    }
    // A DAV DELETE is a real removal (unlike the JSON API there
    // is no trash state for events to hide in). The change log
    // keeps the tombstone, carrying the ETag the resource had
    // just before deletion — the core delete's rule.
    let last_etag = event_etag(&current);
    data.events.remove(event_id);
    log_change(
        &mut data,
        calendar_id,
        Some(event_id),
        ChangeKind::EventDeleted,
        Some(last_etag),
    );
    shared.persist(&data);
    HttpResponse { status: 204, content_type: "text/plain", body: String::new(), headers: Vec::new() }
}

// -- DAV PROPFIND -------------------------------------------------------------

/// Depth handling, stated: `0` names the target alone, `1` adds
/// the collection's members, an absent Depth header is treated
/// as `0` (a deliberate subset choice — the RFC's infinity
/// default is not implemented), and any other value, `infinity`
/// included, is refused 403 with the RFC's
/// `propfind-finite-depth` error, which a client recovers from
/// by re-asking at a finite depth.
fn dav_depth(request: &Request) -> Result<u32, HttpResponse> {
    match request.header("depth") {
        None => Ok(0),
        Some("0") => Ok(0),
        Some("1") => Ok(1),
        Some(_) => Err(dav_xml_error(403, "propfind-finite-depth")),
    }
}

fn dav_propfind(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
    event_id: Option<&str>,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, calendar_id) {
        return resp;
    }
    let depth = match dav_depth(request) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    if let Some(eid) = event_id {
        if depth != 0 {
            return dav_xml_error(403, "propfind-finite-depth");
        }
        return match visible_event(&data, calendar_id, eid) {
            Ok(event) => xml_response(207, multistatus(&dav_member_response(calendar_id, event), None)),
            Err(resp) => resp.into(),
        };
    }
    let stored = data.calendars.get(calendar_id).expect("calendar visible above").clone();
    let mut responses = dav_collection_response(&stored, data.sync_seq);
    if depth == 1 {
        // Members in the core dav_resources order: by href.
        let mut members: Vec<&Event> = data
            .events
            .values()
            .filter(|e| e.calendar_id.as_str() == calendar_id)
            .collect();
        members.sort_by(|a, b| {
            resource_href(calendar_id, a.id.as_str())
                .cmp(&resource_href(calendar_id, b.id.as_str()))
        });
        for member in members {
            responses.push_str(&dav_member_response(calendar_id, member));
        }
    }
    xml_response(207, multistatus(&responses, None))
}

// -- DAV REPORT: sync-collection (RFC 6578) -----------------------------------

fn dav_report_sync(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, calendar_id) {
        return resp;
    }
    let body = String::from_utf8_lossy(&request.body).into_owned();
    if !body.contains("sync-collection") {
        return dav_typed(
            400,
            "unsupported_report",
            "this REPORT is not supported on a calendar collection (supported: sync-collection, calendar-query, calendar-multiget, free-busy-query)",
        );
    }
    // sync-level: 1 is the member level; `infinite` is accepted
    // and means the same thing here (a calendar's members are
    // flat — there are no nested collections to recurse into).
    match xml_element_text(&body, "sync-level").as_deref() {
        None | Some("1") | Some("infinite") => {}
        Some(other) => {
            return dav_typed(400, "bad_request", format!("unsupported sync-level '{other}'"));
        }
    }
    // The request token: absent, empty or "0" is an initial sync.
    // Anything else must be a token this store issued; an
    // unparseable or ahead-of-the-log token is refused 403 with
    // the RFC 6578 `valid-sync-token` error — the recoverable
    // signal that tells the client to restart from an initial
    // sync, never a silently wrong delta.
    let token: u64 = match xml_element_text(&body, "sync-token") {
        None => 0,
        Some(text) if text.is_empty() => 0,
        Some(text) => match text.parse::<u64>() {
            Ok(t) => t,
            Err(_) => return dav_xml_error(403, "valid-sync-token"),
        },
    };
    let data = shared.data.lock().unwrap();
    let sync = match store_changes_since(&data, calendar_id, token) {
        Ok(sync) => sync,
        Err(CalendarError::InvalidSyncToken) => {
            return dav_xml_error(403, "valid-sync-token");
        }
        Err(e) => return calendar_error_response(&e).into(),
    };
    let mut responses = String::new();
    if token == 0 {
        // Initial sync: every live member once, in href order,
        // with its current ETag.
        let mut members: Vec<&Event> = data
            .events
            .values()
            .filter(|e| e.calendar_id.as_str() == calendar_id)
            .collect();
        members.sort_by(|a, b| {
            resource_href(calendar_id, a.id.as_str())
                .cmp(&resource_href(calendar_id, b.id.as_str()))
        });
        for member in members {
            responses.push_str(&dav_member_response(calendar_id, member));
        }
    } else {
        // Delta sync: coalesce the window's entries per event —
        // only each event's LAST disposition in the window is
        // reported (a create followed by an update is one member
        // at its current ETag; any event whose last entry is a
        // deletion, or which is no longer live, is the RFC's 404
        // tombstone response). Calendar-level entries advance
        // the token but name no member.
        let mut last: Vec<(String, ChangeKind, u64)> = Vec::new();
        for entry in &sync.changes {
            let Some(eid) = &entry.event_id else { continue };
            match entry.kind {
                ChangeKind::EventCreated
                | ChangeKind::EventUpdated
                | ChangeKind::EventDeleted => {
                    let eid = eid.as_str().to_string();
                    match last.iter_mut().find(|(id, _, _)| *id == eid) {
                        Some(slot) => {
                            slot.1 = entry.kind;
                            slot.2 = entry.seq;
                        }
                        None => last.push((eid, entry.kind, entry.seq)),
                    }
                }
                _ => {}
            }
        }
        last.sort_by_key(|(_, _, seq)| *seq);
        for (eid, kind, _) in &last {
            let live = data
                .events
                .get(eid)
                .filter(|e| e.calendar_id.as_str() == calendar_id);
            match (kind, live) {
                (ChangeKind::EventDeleted, _) | (_, None) => {
                    responses.push_str(&dav_tombstone_response(calendar_id, eid));
                }
                (_, Some(event)) => {
                    responses.push_str(&dav_member_response(calendar_id, event));
                }
            }
        }
    }
    xml_response(207, multistatus(&responses, Some(sync.new_token)))
}

// -- calendar-data recurrence shaping (RFC 4791 §9.6.5 / §9.6.6, L-136) -----
//
// The `expand` and `limit-recurrence-set` elements a REPORT
// request may carry inside its `calendar-data` selection — the
// expanded-recurrence form L-127 refused typed and named as a
// remainder, built here for calendar-query and calendar-multiget
// (the two REPORTs that return calendar-data; sync-collection,
// PROPFIND and free-busy carry no calendar-data and are
// untouched). The semantics, stated exactly:
//
// - `expand start end` (BOTH attributes required by the RFC —
//   a missing, unparseable or inverted range is 403
//   `valid-filter`, like every other malformed filter here):
//   a recurring event's member data is the core's expanded
//   instance set over the expand range INSTEAD of the master —
//   one VEVENT per occurrence overlapping the range, rendered
//   by the core's `calendar_to_expanded_ics` (shared UID,
//   RECURRENCE-ID = the generated occurrence start, the
//   occurrence's own DTSTART/DTEND, no RRULE/EXDATE, per-master
//   data carried). A non-recurring event has no recurrence set
//   to expand and returns in master form, exactly as without
//   expand. Instances are chronological — `expand`'s output
//   order, never re-sorted here.
// - The query's own filter still selects WHICH resources
//   answer; expand bounds only the INSTANCES of the selected
//   recurring resources. The two ranges are independent: an
//   instance outside the filter's time-range still renders
//   when the expand range covers it and the filter selected
//   the resource (by any occurrence, or by a prop-filter), and
//   a selected resource with no occurrence inside the expand
//   range contributes no member at all in a query (in a
//   multiget, where the client named the resource, its member
//   answers with an empty VCALENDAR — the resource exists; it
//   simply has no instances in the requested range).
// - `limit-recurrence-set start end` (same range discipline):
//   since L-147 the core DOES model detached components (the
//   RFC's primary subject for this element); they ride the
//   master form below verbatim (a master GET/PUT body is the
//   master + its detached components), and under `expand` an
//   overridden instance renders from its override payload —
//   but the limit element's own effect here remains on the
//   recurrence set itself. WITHOUT
//   expand, a recurring master whose recurrence set does not
//   intersect the limit range is excluded from the results;
//   an intersecting master returns in full master form (the
//   master is never truncated — its RRULE/EXDATE ride
//   verbatim, as always). WITH expand, the instance window is
//   the expand range INTERSECTED with the limit range. (The
//   RFC's DTD lists the two elements as alternatives; this
//   service accepts both together under the intersection rule
//   just stated, rather than refusing a combination it can
//   serve exactly.) A non-recurring event is unaffected by a
//   limit range: it has no recurrence set to bound.
// - Size honesty: the RFC makes the expand range mandatory,
//   which bounds an expansion by range × frequency — but a
//   daily series over a century is still ~36k instances, so
//   one further guard applies: a per-resource cap of
//   MAX_EXPANDED_INSTANCES instances. Exceeding it fails the
//   whole REPORT with a typed 400 `expansion_too_large` —
//   never a silently truncated instance set.

/// The per-resource expanded-instance cap (see the section
/// docs above): an expansion yielding more instances than this
/// is a typed error, never a truncation.
const MAX_EXPANDED_INSTANCES: usize = 1_000;

/// The recurrence shaping a REPORT's `calendar-data` selection
/// asks for: the parsed `expand` and `limit-recurrence-set`
/// ranges, either or both absent (plain master form).
#[derive(Clone, Copy, Default)]
struct RecurrenceShape {
    expand: Option<(i64, i64)>,
    limit: Option<(i64, i64)>,
}

impl RecurrenceShape {
    fn is_master(self) -> bool {
        self.expand.is_none() && self.limit.is_none()
    }
}

/// One `expand` / `limit-recurrence-set` element's range: both
/// attributes required, both strict UTC date-times, end after
/// start — the RFC's own discipline, with any violation a
/// `valid-filter` refusal (the client fixes its XML), never a
/// guessed window. The elements are EMPTY in the RFC, so a
/// child element is malformed too.
fn parse_recurrence_range(node: &XmlNode) -> Result<(i64, i64), FilterError> {
    if !node.children.is_empty() {
        return Err(FilterError::Valid);
    }
    let start = node
        .attr("start")
        .and_then(parse_utc_datetime)
        .ok_or(FilterError::Valid)?;
    let end = node
        .attr("end")
        .and_then(parse_utc_datetime)
        .ok_or(FilterError::Valid)?;
    if end <= start {
        return Err(FilterError::Valid);
    }
    Ok((start, end))
}

/// Read the request's recurrence shaping from its `prop`
/// selection's `calendar-data` element(s). A duplicated
/// `expand` or `limit-recurrence-set` is malformed
/// (`valid-filter`). Other `calendar-data` children (`comp`,
/// `limit-freebusy-set`) keep their pre-L-136 reading: `comp`
/// selection is not honored by this service's data responses
/// (the full component always rides), and `limit-freebusy-set`
/// bounds VFREEBUSY values, which these responses never carry.
fn parse_recurrence_shape(root: &XmlNode) -> Result<RecurrenceShape, FilterError> {
    let mut shape = RecurrenceShape::default();
    let Some(prop) = root.child("prop") else {
        return Ok(shape);
    };
    for el in &prop.children {
        if el.name != "calendar-data" {
            continue;
        }
        for child in &el.children {
            match child.name.as_str() {
                "expand" => {
                    if shape.expand.is_some() {
                        return Err(FilterError::Valid);
                    }
                    shape.expand = Some(parse_recurrence_range(child)?);
                }
                "limit-recurrence-set" => {
                    if shape.limit.is_some() {
                        return Err(FilterError::Valid);
                    }
                    shape.limit = Some(parse_recurrence_range(child)?);
                }
                _ => {}
            }
        }
    }
    Ok(shape)
}

/// What the shaping does to one member: its calendar-data, or
/// its exclusion from a query's results.
enum ShapeOutcome {
    Data(String),
    Excluded,
}

/// One event's calendar-data under a recurrence shape — the
/// section docs above are the contract. The only recurrence
/// test is the core's `expand`, as everywhere in this service.
fn shaped_event_ics(
    calendar: &Calendar,
    event: &Event,
    shape: &RecurrenceShape,
) -> Result<ShapeOutcome, HttpResponse> {
    let Some((es, ee)) = shape.expand else {
        // No expand: master form, with the limit-only exclusion
        // for a recurring master whose set misses the range.
        if let Some((ls, le)) = shape.limit {
            if event.recurrence.is_some() && expand(event, ls, le).is_empty() {
                return Ok(ShapeOutcome::Excluded);
            }
        }
        return Ok(ShapeOutcome::Data(single_event_ics(calendar, event)));
    };
    // The instance window: the expand range, intersected with
    // the limit range when both were asked for.
    let (ws, we) = match shape.limit {
        Some((ls, le)) => (es.max(ls), ee.min(le)),
        None => (es, ee),
    };
    if event.recurrence.is_none() {
        // Nothing to expand: master form when the event itself
        // overlaps the window, no member when it does not.
        return Ok(if expand(event, ws, we).is_empty() {
            ShapeOutcome::Excluded
        } else {
            ShapeOutcome::Data(single_event_ics(calendar, event))
        });
    }
    if ws >= we {
        return Ok(ShapeOutcome::Excluded);
    }
    let occs = expand(event, ws, we);
    if occs.is_empty() {
        return Ok(ShapeOutcome::Excluded);
    }
    if occs.len() > MAX_EXPANDED_INSTANCES {
        return Err(dav_typed(
            400,
            "expansion_too_large",
            format!(
                "expanding this resource over the requested range yields {} instances, over this service's per-resource cap of {MAX_EXPANDED_INSTANCES}; narrow the expand range",
                occs.len()
            ),
        ));
    }
    Ok(ShapeOutcome::Data(calendar_to_expanded_ics(
        calendar, event, &occs,
    )))
}

// -- DAV REPORT: calendar-query (RFC 4791 §9.7) ------------------------------
//
// The filter subset, stated exactly. A query is a VCALENDAR
// comp-filter holding one or more VEVENT comp-filters (a
// resource matches when ANY of them matches — the RFC's rule
// for sibling comp-filters; with several VEVENT filters this is
// an OR, never a widening of any single one). A VEVENT
// comp-filter is the AND of:
//
//   - at most one time-range: the resource matches when the
//     core's `expand` materializes at least one occurrence
//     overlapping the range — recurring masters match on any
//     overlapping occurrence (EXDATEs honored, because expand
//     honors them), and the response names the MASTER
//     resource (its calendar-data is the master form, unless
//     the request's calendar-data shaping asks for the
//     expanded form — lane L-136, see the shaping section).
//     This is the same overlap test the JSON occurrences
//     endpoint serves, so a DAV time-range query and the JSON
//     range query over the same data return the same event
//     set for the same range.
//   - any number of prop-filters over the text properties the
//     model carries: SUMMARY, DESCRIPTION, LOCATION, STATUS
//     (as its iCalendar value), UID, ATTENDEE (the attendee
//     addresses). A text-match over a property with no value
//     (an absent DESCRIPTION) never matches, negated or not —
//     the property is not there to match against.
//   - is-not-defined prop-filters, evaluated against the
//     model's real definedness: SUMMARY / UID / STATUS /
//     DTSTART / DTEND are always defined, DESCRIPTION /
//     LOCATION when present, ATTENDEE when non-empty, RRULE /
//     EXDATE when the event carries them, and every other name
//     is not defined on these resources (the serializer emits
//     nothing else), so is-not-defined on it truthfully matches.
//
// Refused with 403 `unsupported-filter`, never approximated:
// text-match on a non-text property (DTSTART, RRULE, …),
// param-filters (the one parameter the model carries, ATTENDEE
// PARTSTAT, is not filtered here), nested comp-filters (VALARM
// and friends), comp-filters for components other than VEVENT,
// and unknown collations and match-types. Malformed XML, a
// misplaced or duplicated time-range, a bad time-range
// date-time, a malformed `expand` / `limit-recurrence-set`
// range, or a filter whose shape is not the grammar above is
// 403 `valid-filter`. The `expand` / `limit-recurrence-set`
// elements themselves are SERVED (lane L-136 — see the
// recurrence-shaping section above): they shape the returned
// calendar-data of the resources this filter selects, never
// the selection itself.

enum PropFilterKind {
    IsNotDefined,
    Text(TextMatch),
}

struct CalPropFilter {
    name: String,
    kind: PropFilterKind,
}

struct CalVEventFilter {
    time_range: Option<(i64, i64)>,
    props: Vec<CalPropFilter>,
    /// A VEVENT comp-filter whose only child is is-not-defined:
    /// matches nothing (every resource here IS a VEVENT).
    never: bool,
}

fn parse_cal_prop_filter(node: &XmlNode) -> Result<CalPropFilter, FilterError> {
    let name = match node.attr("name") {
        Some(n) if !n.trim().is_empty() => n.trim().to_uppercase(),
        _ => return Err(FilterError::Valid),
    };
    let mut text: Option<TextMatch> = None;
    let mut not_defined = false;
    for child in &node.children {
        match child.name.as_str() {
            "is-not-defined" => not_defined = true,
            "text-match" => {
                if text.is_some() {
                    return Err(FilterError::Valid);
                }
                text = Some(parse_text_match(child)?);
            }
            "param-filter" => return Err(FilterError::Unsupported),
            _ => return Err(FilterError::Valid),
        }
    }
    if not_defined {
        if text.is_some() || node.children.len() != 1 {
            return Err(FilterError::Valid);
        }
        return Ok(CalPropFilter { name, kind: PropFilterKind::IsNotDefined });
    }
    let tm = match text {
        Some(tm) => tm,
        None => return Err(FilterError::Valid),
    };
    match name.as_str() {
        "SUMMARY" | "DESCRIPTION" | "LOCATION" | "STATUS" | "UID" | "ATTENDEE" => {
            Ok(CalPropFilter { name, kind: PropFilterKind::Text(tm) })
        }
        _ => Err(FilterError::Unsupported),
    }
}

fn parse_cal_vevent_filter(node: &XmlNode) -> Result<CalVEventFilter, FilterError> {
    let mut out = CalVEventFilter { time_range: None, props: Vec::new(), never: false };
    for child in &node.children {
        match child.name.as_str() {
            "is-not-defined" => {
                if node.children.len() != 1 {
                    return Err(FilterError::Valid);
                }
                out.never = true;
            }
            "time-range" => {
                if out.time_range.is_some() {
                    return Err(FilterError::Valid);
                }
                let start = match child.attr("start") {
                    Some(s) => Some(parse_utc_datetime(s).ok_or(FilterError::Valid)?),
                    None => None,
                };
                let end = match child.attr("end") {
                    Some(s) => Some(parse_utc_datetime(s).ok_or(FilterError::Valid)?),
                    None => None,
                };
                let range = match (start, end) {
                    (Some(s), Some(e)) => {
                        if e <= s {
                            return Err(FilterError::Valid);
                        }
                        (s, e)
                    }
                    (Some(s), None) => (s, i64::MAX),
                    (None, Some(e)) => (i64::MIN, e),
                    (None, None) => return Err(FilterError::Valid),
                };
                out.time_range = Some(range);
            }
            "prop-filter" => out.props.push(parse_cal_prop_filter(child)?),
            "comp-filter" => return Err(FilterError::Unsupported),
            _ => return Err(FilterError::Valid),
        }
    }
    Ok(out)
}

/// The parsed filter of a calendar-query: None when the request
/// carries no filter element at all (the RFC's unfiltered
/// query — every resource in the collection).
fn parse_calendar_filter(root: &XmlNode) -> Result<Option<Vec<CalVEventFilter>>, FilterError> {
    let Some(filter) = root.child("filter") else {
        return Ok(None);
    };
    let tops = filter.children_named("comp-filter");
    if tops.len() != 1 {
        return Err(FilterError::Valid);
    }
    let top = tops[0];
    match top.attr("name") {
        Some(n) if n.eq_ignore_ascii_case("VCALENDAR") => {}
        _ => return Err(FilterError::Valid),
    }
    let mut vevents = Vec::new();
    for child in &top.children {
        match child.name.as_str() {
            "comp-filter" => match child.attr("name") {
                Some(n) if n.eq_ignore_ascii_case("VEVENT") => {
                    vevents.push(parse_cal_vevent_filter(child)?);
                }
                _ => return Err(FilterError::Unsupported),
            },
            _ => return Err(FilterError::Valid),
        }
    }
    if vevents.is_empty() {
        return Err(FilterError::Valid);
    }
    Ok(Some(vevents))
}

fn cal_prop_defined(event: &Event, name: &str) -> bool {
    match name {
        "SUMMARY" | "UID" | "STATUS" | "DTSTART" | "DTEND" => true,
        "DESCRIPTION" => event.description.is_some(),
        "LOCATION" => event.location.is_some(),
        "ATTENDEE" => !event.attendees.is_empty(),
        "RRULE" => event.recurrence.is_some(),
        "EXDATE" => !event.exdates.is_empty(),
        _ => false,
    }
}

fn cal_prop_values<'a>(event: &'a Event, name: &str) -> Vec<&'a str> {
    match name {
        "SUMMARY" => vec![event.title.as_str()],
        "DESCRIPTION" => event.description.as_deref().into_iter().collect(),
        "LOCATION" => event.location.as_deref().into_iter().collect(),
        "STATUS" => vec![match event.status {
            EventStatus::Confirmed => "CONFIRMED",
            EventStatus::Tentative => "TENTATIVE",
            EventStatus::Cancelled => "CANCELLED",
        }],
        "UID" => vec![event.id.as_str()],
        "ATTENDEE" => event.attendees.iter().map(|a| a.email.as_str()).collect(),
        _ => Vec::new(),
    }
}

fn cal_vevent_matches(event: &Event, filter: &CalVEventFilter) -> bool {
    if filter.never {
        return false;
    }
    if let Some((start, end)) = filter.time_range {
        // The crux, and the only recurrence test there is: the
        // core's expand over the range. A master matches when
        // any materialized occurrence overlaps.
        if expand(event, start, end).is_empty() {
            return false;
        }
    }
    filter.props.iter().all(|pf| match &pf.kind {
        PropFilterKind::IsNotDefined => !cal_prop_defined(event, &pf.name),
        PropFilterKind::Text(tm) => {
            let values = cal_prop_values(event, &pf.name);
            !values.is_empty() && values.iter().any(|v| text_match_eval(tm, v))
        }
    })
}

fn dav_report_query(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, calendar_id) {
        return resp;
    }
    let body = String::from_utf8_lossy(&request.body).into_owned();
    let root = match parse_xml(&body) {
        Ok(root) if root.name == "calendar-query" => root,
        _ => return dav_filter_error(FilterError::Valid),
    };
    // The request's recurrence shaping (lane L-136): parsed
    // with the same typed discipline as the filter — a
    // malformed expand / limit range is a valid-filter refusal,
    // never a guessed window.
    let shape = match parse_recurrence_shape(&root) {
        Ok(s) => s,
        Err(e) => return dav_filter_error(e),
    };
    let filters = match parse_calendar_filter(&root) {
        Ok(f) => f,
        Err(e) => return dav_filter_error(e),
    };
    let selection = prop_selection(&root);
    let data = shared.data.lock().unwrap();
    let stored = data.calendars.get(calendar_id).expect("calendar visible above");
    let calendar = stored.calendar.clone();
    // Members in the core dav_resources order: by href — the
    // PROPFIND / initial-sync order, so a query reads like the
    // listing it filters.
    let mut members: Vec<&Event> = data
        .events
        .values()
        .filter(|e| e.calendar_id.as_str() == calendar_id)
        .collect();
    members.sort_by(|a, b| {
        resource_href(calendar_id, a.id.as_str())
            .cmp(&resource_href(calendar_id, b.id.as_str()))
    });
    let mut responses = String::new();
    for event in members {
        let matched = match &filters {
            None => true,
            Some(fs) => fs.iter().any(|f| cal_vevent_matches(event, f)),
        };
        if !matched {
            continue;
        }
        if shape.is_master() {
            // The pre-L-136 path, byte-identical: plain
            // calendar-data is the master form.
            responses.push_str(&dav_data_member_response(&calendar, event, &selection));
            continue;
        }
        match shaped_event_ics(&calendar, event, &shape) {
            Ok(ShapeOutcome::Data(ics)) => responses.push_str(
                &dav_data_member_response_with_data(&calendar, event, &selection, &ics),
            ),
            // Selected by the filter, but the shaping leaves it
            // nothing to return (no instance in the expand
            // window, or a limit range its set never touches):
            // no member — a query lists only what it returns.
            Ok(ShapeOutcome::Excluded) => {}
            Err(resp) => return resp,
        }
    }
    xml_response(207, multistatus(&responses, None))
}

// -- DAV REPORT: calendar-multiget (RFC 4791 §9.8) ---------------------------

fn dav_report_multiget(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, calendar_id) {
        return resp;
    }
    let body = String::from_utf8_lossy(&request.body).into_owned();
    let root = match parse_xml(&body) {
        Ok(root) if root.name == "calendar-multiget" => root,
        _ => {
            return dav_typed(
                400,
                "bad_request",
                "a calendar-multiget REPORT body must be a calendar-multiget document",
            )
        }
    };
    // The same recurrence shaping as calendar-query (lane
    // L-136), with the same typed range discipline.
    let shape = match parse_recurrence_shape(&root) {
        Ok(s) => s,
        Err(e) => return dav_filter_error(e),
    };
    let selection = prop_selection(&root);
    let data = shared.data.lock().unwrap();
    let stored = data.calendars.get(calendar_id).expect("calendar visible above");
    let calendar = stored.calendar.clone();
    let prefix = collection_href(calendar_id);
    let mut responses = String::new();
    // One response per requested href, in request order —
    // duplicates included, exactly as the RFC's multiget reads.
    for href_node in root.children_named("href") {
        let href = href_node.text.trim();
        let event = href
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".ics"))
            .filter(|id| !id.is_empty() && !id.contains('/'))
            .and_then(|id| data.events.get(id))
            .filter(|e| e.calendar_id.as_str() == calendar_id);
        match event {
            Some(event) => {
                if shape.is_master() {
                    responses.push_str(&dav_data_member_response(
                        &calendar, event, &selection,
                    ));
                    continue;
                }
                match shaped_event_ics(&calendar, event, &shape) {
                    Ok(ShapeOutcome::Data(ics)) => responses.push_str(
                        &dav_data_member_response_with_data(
                            &calendar, event, &selection, &ics,
                        ),
                    ),
                    // The client NAMED this resource and it
                    // exists — unlike a query, the member still
                    // answers, with an empty VCALENDAR: no
                    // instances fall in the shaped range.
                    Ok(ShapeOutcome::Excluded) => {
                        let empty = calendar_to_ics(&calendar, &[]);
                        responses.push_str(&dav_data_member_response_with_data(
                            &calendar, event, &selection, &empty,
                        ));
                    }
                    Err(resp) => return resp,
                }
            }
            None => responses.push_str(&dav_href_404_response(href)),
        }
    }
    xml_response(207, multistatus(&responses, None))
}

// -- DAV REPORT: free-busy-query (RFC 4791 §9.9, lane L-128) -----------------
//
// Target rule, stated: the REPORT addresses either a calendar
// collection (the busy answer covers THAT calendar only — the
// RFC's primary target, and the target whose answer must agree
// with the JSON free/busy endpoint for the same calendar) or
// the calendar home `/caldav/` (the answer covers every
// calendar the caller can access). Both targets run the core's
// `free_busy` exactly once over the target's event set — the
// home target pools the accessible calendars' events into that
// one call, so cross-calendar merging is the core's merging,
// never a second merge in this layer. The core's policy IS the
// DAV policy: CONFIRMED events only, tentative and cancelled
// excluded, overlapping or touching intervals merged, recurring
// occurrences from the core's `expand`. The core model has no
// transparency concept (its importer rejects
// `TRANSP:TRANSPARENT` rather than carrying it), so every
// interval is rendered `FBTYPE=BUSY` and no other busy type
// exists here. The VFREEBUSY document is rendered in this layer
// from the core's `BusyInterval` values only (the core has no
// VFREEBUSY serializer); its `UID` is minted fresh per response
// and its `DTSTAMP` is the response time.

/// Render one VFREEBUSY document (RFC 5545) over the core's
/// busy intervals for `[start, end)`: CRLF lines, one
/// `FREEBUSY;FBTYPE=BUSY` property per interval, in the core's
/// (sorted, merged) order.
fn vfreebusy_document(start: i64, end: i64, busy: &[il_calendar_core::BusyInterval], uid: &str, dtstamp: i64) -> String {
    let mut out = String::new();
    out.push_str("BEGIN:VCALENDAR\r\n");
    out.push_str("VERSION:2.0\r\n");
    out.push_str("PRODID:-//Interstitium Labs//il-calendar-service//EN\r\n");
    out.push_str("BEGIN:VFREEBUSY\r\n");
    out.push_str(&format!("UID:{uid}\r\n"));
    out.push_str(&format!("DTSTAMP:{}\r\n", format_utc_datetime(dtstamp)));
    out.push_str(&format!("DTSTART:{}\r\n", format_utc_datetime(start)));
    out.push_str(&format!("DTEND:{}\r\n", format_utc_datetime(end)));
    for interval in busy {
        out.push_str(&format!(
            "FREEBUSY;FBTYPE=BUSY:{}/{}\r\n",
            format_utc_datetime(interval.start),
            format_utc_datetime(interval.end)
        ));
    }
    out.push_str("END:VFREEBUSY\r\n");
    out.push_str("END:VCALENDAR\r\n");
    out
}

/// The `[start, end)` range of a free-busy-query body. Both
/// attributes are required (the RFC's free-busy time-range
/// always carries both); a missing element, an unparseable
/// date-time, or an inverted/empty range is a typed 400
/// `invalid_time_range`, and a body that is not a
/// free-busy-query document at all is a typed 400
/// `bad_request` — never a guessed window.
fn parse_freebusy_range(request: &Request) -> Result<(i64, i64), HttpResponse> {
    let body = String::from_utf8_lossy(&request.body).into_owned();
    let root = match parse_xml(&body) {
        Ok(root) if root.name == "free-busy-query" => root,
        _ => {
            return Err(dav_typed(
                400,
                "bad_request",
                "a free-busy REPORT body must be a free-busy-query document",
            ))
        }
    };
    let bad_range = |message: &str| dav_typed(400, "invalid_time_range", message.to_string());
    let Some(range) = root.child("time-range") else {
        return Err(bad_range("a free-busy-query requires a time-range element"));
    };
    let start = range
        .attr("start")
        .and_then(parse_utc_datetime)
        .ok_or_else(|| bad_range("the free-busy time-range requires a valid UTC start"))?;
    let end = range
        .attr("end")
        .and_then(parse_utc_datetime)
        .ok_or_else(|| bad_range("the free-busy time-range requires a valid UTC end"))?;
    if end <= start {
        return Err(bad_range("the free-busy time-range end must be after its start"));
    }
    Ok((start, end))
}

fn freebusy_http_response(events: &[Event], start: i64, end: i64) -> HttpResponse {
    let busy = free_busy(events, start, end);
    HttpResponse {
        status: 200,
        content_type: "text/calendar; charset=utf-8",
        body: vfreebusy_document(start, end, &busy, &uuid::Uuid::new_v4().to_string(), now_unix()),
        headers: Vec::new(),
    }
}

fn dav_report_freebusy(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
) -> HttpResponse {
    if let Err(resp) = dav_visible(shared, config, request, calendar_id) {
        return resp;
    }
    let (start, end) = match parse_freebusy_range(request) {
        Ok(range) => range,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let events: Vec<Event> = data
        .events
        .values()
        .filter(|e| e.calendar_id.as_str() == calendar_id)
        .cloned()
        .collect();
    freebusy_http_response(&events, start, end)
}

/// The calendar-home free-busy target: every calendar the
/// caller can access (the same `effective_access` filter the
/// JSON list and the home PROPFIND use), pooled into one core
/// call. No token → 401, exactly like every discovery surface.
fn dav_report_freebusy_home(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
) -> HttpResponse {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    let (start, end) = match parse_freebusy_range(request) {
        Ok(range) => range,
        Err(resp) => return resp,
    };
    let data = shared.data.lock().unwrap();
    let accessible: Vec<&str> = data
        .calendars
        .values()
        .filter(|stored| effective_access(&data, stored, &caller).is_some())
        .map(|stored| stored.calendar.id.as_str())
        .collect();
    let events: Vec<Event> = data
        .events
        .values()
        .filter(|e| accessible.contains(&e.calendar_id.as_str()))
        .cloned()
        .collect();
    freebusy_http_response(&events, start, end)
}

// -- DAV discovery: principals, home sets, .well-known (lane L-128) ----------
//
// RFC 5397 + RFC 6764 shape, honest subset. The principal URL
// is `/principals/{identity}/` where the identity segment is
// the AUTHENTICATED Bearer identity the service already holds
// — never a request-supplied value: a principal path naming
// anyone else is a 404 (the suite's isolation shape), and every
// href this layer emits is derived from the session identity.
// The calendar home set is the single href `/caldav/` — the
// collection root under which the caller's calendars live;
// enumerating it (PROPFIND Depth 1) runs the same
// `effective_access` filter as the JSON calendar list, so a
// caller sees exactly their own plus shared-with-them
// calendars and nothing else. Discovery is not a REPORT and is
// never advertised as one.

fn principal_href(caller: &str) -> String {
    format!("/principals/{caller}/")
}

/// The root response (service root or calendar home): the
/// caller's `current-user-principal` plus the calendar home
/// set, both derived from the session identity.
fn dav_root_response(root_href: &str, caller: &str, display: &str) -> String {
    let principal = xml_escape(&principal_href(caller));
    format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:resourcetype><D:collection/></D:resourcetype>\n    <D:current-user-principal><D:href>{principal}</D:href></D:current-user-principal>\n    <C:calendar-home-set><D:href>/caldav/</D:href></C:calendar-home-set>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(root_href),
        xml_escape(display),
    )
}

/// The principal resource's own response: a `principal`
/// resourcetype, its URL (as `principal-url` and as
/// `current-user-principal` — it IS the caller's principal),
/// the calendar home set, and (lane L-137) the scheduling
/// outbox and inbox URLs — RFC 6638 §2.1/§2.2's principal
/// properties, the DAV model's own place to advertise the
/// scheduling collections. Scheduling POST is not a REPORT, so
/// no supported-report-set appears or changes anywhere.
fn dav_principal_response(caller: &str) -> String {
    let href = xml_escape(&principal_href(caller));
    format!(
        " <D:response>\n  <D:href>{href}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:resourcetype><D:principal/></D:resourcetype>\n    <D:principal-url><D:href>{href}</D:href></D:principal-url>\n    <D:current-user-principal><D:href>{href}</D:href></D:current-user-principal>\n    <C:calendar-home-set><D:href>/caldav/</D:href></C:calendar-home-set>\n    <C:schedule-outbox-URL><D:href>{href}outbox/</D:href></C:schedule-outbox-URL>\n    <C:schedule-inbox-URL><D:href>{href}inbox/</D:href></C:schedule-inbox-URL>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(caller),
    )
}

/// PROPFIND on the service root (`/`) or the calendar home
/// (`/caldav/`). Depth 0 names the root alone; Depth 1 on the
/// home additionally lists the caller's accessible calendar
/// collections (the ACL-filtered home enumeration); Depth 1 on
/// `/` lists the same collections (the root's only members are
/// the home's). Unauthenticated → 401.
fn dav_propfind_root(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    root_href: &str,
) -> HttpResponse {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    let depth = match dav_depth(request) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let display = if root_href == "/" { "Interstitium Calendar" } else { "Calendar Home" };
    let mut responses = dav_root_response(root_href, &caller, display);
    if depth == 1 {
        let data = shared.data.lock().unwrap();
        let mut accessible: Vec<&StoredCalendar> = data
            .calendars
            .values()
            .filter(|stored| effective_access(&data, stored, &caller).is_some())
            .collect();
        accessible.sort_by(|a, b| {
            collection_href(a.calendar.id.as_str())
                .cmp(&collection_href(b.calendar.id.as_str()))
        });
        for stored in accessible {
            responses.push_str(&dav_collection_response(stored, data.sync_seq));
        }
    }
    xml_response(207, multistatus(&responses, None))
}

/// PROPFIND on a principal path. The path's segment is only an
/// address: the resource served is the AUTHENTICATED caller's
/// principal, so a segment naming anyone else is a 404 — this
/// layer never derives a principal from a request value.
fn dav_propfind_principal(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    named: Option<&str>,
) -> HttpResponse {
    let _ = shared;
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    if let Some(name) = named {
        if url_decode(name) != caller {
            return dav_typed(404, "not_found", "not found");
        }
    }
    if let Err(resp) = dav_depth(request) {
        return resp;
    }
    xml_response(207, multistatus(&dav_principal_response(&caller), None))
}

/// `GET /.well-known/caldav` (RFC 6764): a redirect to the
/// caller's principal URL. The status is 308 (chosen over 301:
/// it preserves the request method across the redirect, so a
/// PROPFIND sent to the well-known URI still arrives as a
/// PROPFIND). Unauthenticated → 401: the redirect target is
/// per-caller, so there is nothing honest to redirect an
/// anonymous request to, and no home set is ever leaked.
fn dav_well_known(config: &CalendarConfig, request: &Request) -> HttpResponse {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    HttpResponse {
        status: 308,
        content_type: "text/plain",
        body: String::new(),
        headers: vec![("Location".to_string(), principal_href(&caller))],
    }
}

// -- DAV scheduling: POST to the scheduling outbox (RFC 6638, lane L-137) ---
//
// The last named DAV remainder: scheduling via DAV POST. The
// outbox is the caller's PRINCIPAL collection —
// `POST /principals/{identity}/outbox/` — because RFC 6638
// §2.1 models the scheduling outbox as a principal-owned
// collection discovered through the principal's
// `schedule-outbox-URL` property, and this service's principal
// URLs (`/principals/{identity}/`, derived only from the
// session identity) are its principal surface, while the
// `/caldav/` home's children are calendar collections addressed
// by server-minted calendar ids (an outbox there would have to
// impersonate a calendar id). The identity segment follows the
// principal rule: naming anyone else is a 404. The principal's
// PROPFIND advertises the outbox and inbox URLs; scheduling
// POST is not a REPORT and is never added to any
// supported-report-set.
//
// The request is RFC 6638's POST form: `Originator` and
// `Recipient` headers (one Recipient value per recipient;
// comma-separated values and repeated headers both read,
// duplicates collapsed) plus a `text/calendar` body carrying
// exactly one iTIP scheduling message. The semantics, stated
// exactly:
//
// - The Originator, normalized the one way this service
//   normalizes a calendar user address (whitespace trimmed, a
//   `mailto:` prefix stripped — identities themselves are
//   compared verbatim everywhere in this service, no case
//   folding), MUST equal the authenticated session identity. A
//   mismatch is a typed 403 `originator_mismatch` and nothing
//   is processed — a client never schedules as someone else.
// - The message names a STORED event by UID (event ids are the
//   store's keys, so a UID resolves to at most one event).
//   Scheduling POST is the delivery trigger for an event the
//   organizer already created through the JSON API or a DAV
//   PUT — the L-135 rule stands that those writes generate no
//   invitations, so this POST is how a DAV organizer sends
//   them. An unknown UID is a typed 404 `event_not_found`; the
//   POST never creates an event.
// - METHOD REQUEST: one delivery per Recipient at the event's
//   CURRENT invitation sequence (the POST revises nothing, so
//   it bumps nothing). A body SEQUENCE older than the current
//   sequence is a whole-request 409 `stale_itip_sequence` —
//   the REPLY path's staleness rule, applied to the
//   organizer's own message. METHOD CANCEL: deliveries at the
//   NEXT sequence, then the event is removed with its
//   change-log tombstone and its sequence counter retired —
//   the JSON delete's exact end state, reached through the
//   same steps.
// - A delivery to a LOCAL recipient (a calendar user of this
//   service: an identity in the configured auth map, the owner
//   of a stored calendar, or an ACL principal) is deposited in
//   the recipient's scheduling inbox and recorded
//   `delivered_local` — no email is involved and none is
//   claimed. A delivery to any other recipient goes through
//   the C-3 mail seam ([`CalendarMailAdapter`]): `sent` only
//   when an adapter accepts it, `not_wired` under the default
//   unconfigured adapter, `adapter_error` on a wired failure.
//   Either way the record lands in the same
//   [`InvitationDelivery`] family the JSON flow writes, and
//   the payload is rendered from the STORED event by the
//   core's [`event_to_itip_ics`] — the posted body authorizes
//   and addresses the delivery; it never re-renders it.
// - METHOD REPLY: applied ONCE through [`apply_itip_reply`] —
//   the JSON itip-reply endpoint's own path, with its PARTSTAT
//   write, audit record and stale-sequence refusal — and only
//   when the organizer (the event calendar's owner) is among
//   the Recipients: a REPLY is delivered to the organizer, so
//   a message addressed anywhere else is not applied at all.
//   The DAV surface adds one check the hook-shaped JSON
//   endpoint cannot make: the Originator must be the reply's
//   own ATTENDEE (a direct client submits its own reply, never
//   someone else's).
// - Any other METHOD (PUBLISH, REFRESH, COUNTER, …) is a
//   whole-request typed 400 `unsupported_itip_method` — the
//   reply endpoint's refusal vocabulary, extended to the
//   outbox. A free-busy scheduling message (a VFREEBUSY body)
//   accounts for zero VEVENTs and is refused
//   `expected_single_event` like any other non-single-event
//   body: free-busy via scheduling POST is NOT built (the
//   free-busy REPORT is the free-busy surface).
//
// The response is RFC 6638's schedule-response document with
// one response per Recipient whose request-status tells the
// truth about THAT recipient (RFC 6638 §3.2.9's delivery
// codes): `2.0` only when the delivery or application actually
// happened; `5.2` when no delivery route exists (the
// unconfigured mail seam — "the server was not able to find a
// way to deliver the message"); `5.1` when a wired adapter
// failed ("could not complete delivery"); `5.3` when a REPLY
// was rejected or addressed to a non-organizer; `3.7` when a
// REPLY's responder is not an attendee of the event ("the
// server did not recognize the calendar user address"). The
// HTTP status is 200 whenever a schedule-response is returned
// — per-recipient failure is data in the document, never a
// blanket success and never a whole-request error.

fn outbox_href(caller: &str) -> String {
    format!("{}outbox/", principal_href(caller))
}

fn inbox_href(caller: &str) -> String {
    format!("{}inbox/", principal_href(caller))
}

/// Normalize a calendar user address from an `Originator` /
/// `Recipient` header: trim whitespace and strip one `mailto:`
/// prefix (any case). That is the whole normalization — this
/// service compares identities and attendee addresses verbatim
/// everywhere (the RSVP and REPLY paths included), so no case
/// folding or domain rewriting happens here either.
fn normalize_cua(value: &str) -> String {
    let v = value.trim();
    if v.len() >= 7 && v[..7].eq_ignore_ascii_case("mailto:") {
        v[7..].trim().to_string()
    } else {
        v.to_string()
    }
}

/// Whether `recipient` is a calendar user OF THIS SERVICE — an
/// identity in the configured auth map, the owner of a stored
/// calendar, or a principal holding an ACL grant. Anyone else
/// is reached, if at all, by mail (iMIP).
fn is_local_recipient(data: &StoreData, config: &CalendarConfig, recipient: &str) -> bool {
    config.auth.token_hashes.iter().any(|(_, id)| id == recipient)
        || data.calendars.values().any(|c| c.calendar.owner == recipient)
        || data.acl.iter().any(|e| e.principal == recipient)
}

/// The href a schedule-response names for a recipient: the
/// `mailto:` form for an email-shaped address (the core
/// organizer rendering's rule), the address verbatim otherwise.
fn recipient_href(recipient: &str) -> String {
    if recipient.contains('@') {
        format!("mailto:{recipient}")
    } else {
        recipient.to_string()
    }
}

/// One recipient's (request-status, description) for a
/// REQUEST/CANCEL delivery record — the record's outcome,
/// translated into RFC 6638 §3.2.9 delivery codes, truthfully:
/// a success code only for an outcome that is one.
fn schedule_status_for_delivery(record: &InvitationDelivery) -> (String, String) {
    match record.outcome.as_str() {
        INVITATION_DELIVERED_LOCAL => (
            "2.0;Success".to_string(),
            "delivered to the recipient's scheduling inbox in this service".to_string(),
        ),
        INVITATION_SENT => (
            "2.0;Success".to_string(),
            format!(
                "accepted by the {} mail adapter (iMIP)",
                record.mail_adapter.as_deref().unwrap_or("configured")
            ),
        ),
        INVITATION_NOT_WIRED => (
            "5.2;Not delivered".to_string(),
            "no mail adapter is wired in this service; the invitation was recorded as not_wired and no email was sent".to_string(),
        ),
        INVITATION_ADAPTER_ERROR => (
            "5.1;Not delivered".to_string(),
            format!(
                "the mail adapter could not complete delivery: {}",
                record.last_error.as_deref().unwrap_or("adapter error")
            ),
        ),
        other => (
            "5.1;Not delivered".to_string(),
            format!("delivery outcome {other}"),
        ),
    }
}

/// One recipient's request-status code for a REPLY refusal: the
/// refusal's typed code, translated — an unknown responder is
/// the RFC's invalid-calendar-user case; every other refusal
/// (stale sequence included) is a rejection the sender cannot
/// fix by retrying the same message.
fn schedule_status_for_reply_refusal(code: &str) -> &'static str {
    match code {
        "attendee_not_found" => "3.7;Invalid Calendar User",
        _ => "5.3;Not delivered",
    }
}

/// Render an RFC 6638 schedule-response document in the DAV
/// layer's XML style: one `C:response` per recipient, in
/// request order.
fn schedule_response_document(entries: &[(String, String, String)]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:schedule-response xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\n",
    );
    for (recipient, status, description) in entries {
        out.push_str(&format!(
            " <C:response>\n  <C:recipient><D:href>{}</D:href></C:recipient>\n  <C:request-status>{}</C:request-status>\n  <C:responsedescription>{}</C:responsedescription>\n </C:response>\n",
            xml_escape(&recipient_href(recipient)),
            xml_escape(status),
            xml_escape(description),
        ));
    }
    out.push_str("</C:schedule-response>\n");
    out
}

/// PROPFIND on the caller's scheduling outbox: a collection
/// whose resourcetype is the RFC 6638 `schedule-outbox`. It
/// advertises no supported-report-set — scheduling POST is not
/// a REPORT.
fn dav_propfind_outbox(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    named: &str,
) -> HttpResponse {
    let _ = shared;
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    if url_decode(named) != caller {
        return dav_typed(404, "not_found", "not found");
    }
    if let Err(resp) = dav_depth(request) {
        return resp;
    }
    let response = format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>Scheduling Outbox</D:displayname>\n    <D:resourcetype><D:collection/><C:schedule-outbox/></D:resourcetype>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(&outbox_href(&caller)),
    );
    xml_response(207, multistatus(&response, None))
}

/// PROPFIND on the caller's scheduling inbox: the collection
/// (resourcetype `schedule-inbox`); Depth 1 additionally lists
/// the messages deposited for the caller, in deposit order.
fn dav_propfind_inbox(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    named: &str,
) -> HttpResponse {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    if url_decode(named) != caller {
        return dav_typed(404, "not_found", "not found");
    }
    let depth = match dav_depth(request) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let mut responses = format!(
        " <D:response>\n  <D:href>{}</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>Scheduling Inbox</D:displayname>\n    <D:resourcetype><D:collection/><C:schedule-inbox/></D:resourcetype>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
        xml_escape(&inbox_href(&caller)),
    );
    if depth == 1 {
        let data = shared.data.lock().unwrap();
        for item in data.schedule_inbox.iter().filter(|i| i.recipient == caller) {
            responses.push_str(&format!(
                " <D:response>\n  <D:href>{}{}.ics</D:href>\n  <D:propstat>\n   <D:prop>\n    <D:displayname>{}</D:displayname>\n    <D:getcontenttype>text/calendar; charset=utf-8</D:getcontenttype>\n    <D:resourcetype/>\n   </D:prop>\n   <D:status>HTTP/1.1 200 OK</D:status>\n  </D:propstat>\n </D:response>\n",
                xml_escape(&inbox_href(&caller)),
                xml_escape(&item.id),
                xml_escape(&item.summary),
            ));
        }
    }
    xml_response(207, multistatus(&responses, None))
}

/// GET one deposited inbox message: the iTIP document exactly
/// as delivered. An item that is not the caller's, or does not
/// exist, is the usual 404.
fn dav_get_inbox_item(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    named: &str,
    file: &str,
) -> HttpResponse {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    if url_decode(named) != caller {
        return dav_typed(404, "not_found", "not found");
    }
    let Some(item_id) = file.strip_suffix(".ics") else {
        return dav_typed(404, "not_found", "not found");
    };
    let data = shared.data.lock().unwrap();
    match data
        .schedule_inbox
        .iter()
        .find(|i| i.id == item_id && i.recipient == caller)
    {
        Some(item) => HttpResponse {
            status: 200,
            content_type: "text/calendar; charset=utf-8",
            body: item.ics.clone(),
            headers: Vec::new(),
        },
        None => dav_typed(404, "not_found", "not found"),
    }
}

/// POST a scheduling message to the caller's outbox — the
/// section docs above are the contract.
fn dav_schedule_post(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    named: &str,
) -> HttpResponse {
    let caller = match auth(config, request) {
        Ok(id) => id,
        Err(resp) => return resp.into(),
    };
    if url_decode(named) != caller {
        return dav_typed(404, "not_found", "not found");
    }
    // RFC 6638 headers: Originator (the submitting calendar
    // user) and one Recipient value per addressed user.
    let Some(originator_raw) = request.header("originator") else {
        return dav_typed(
            400,
            "missing_originator",
            "a scheduling POST requires an Originator header naming the submitting calendar user",
        );
    };
    let originator = normalize_cua(originator_raw);
    if originator.is_empty() {
        return dav_typed(
            400,
            "missing_originator",
            "a scheduling POST requires an Originator header naming the submitting calendar user",
        );
    }
    if originator != caller {
        return dav_typed(
            403,
            "originator_mismatch",
            "the Originator header does not name the authenticated identity; a scheduling message is never processed for another originator",
        );
    }
    let mut recipients: Vec<String> = Vec::new();
    for (name, value) in &request.headers {
        if !name.eq_ignore_ascii_case("recipient") {
            continue;
        }
        for part in value.split(',') {
            let recipient = normalize_cua(part);
            if !recipient.is_empty() && !recipients.contains(&recipient) {
                recipients.push(recipient);
            }
        }
    }
    if recipients.is_empty() {
        return dav_typed(
            400,
            "missing_recipient",
            "a scheduling POST requires at least one Recipient header",
        );
    }
    let text = match String::from_utf8(request.body.clone()) {
        Ok(t) => t,
        Err(_) => {
            return dav_typed(400, "invalid_ics", "scheduling body is not valid UTF-8 iCalendar text");
        }
    };
    // The routing parse: METHOD and UID decide where this
    // message goes. (The calendar id the parser stamps drafts
    // with is immaterial here — REQUEST/CANCEL deliveries render
    // from the stored event and the REPLY path re-parses against
    // the real calendar; no draft from this parse is stored.)
    let report = match parse_ics(&text, &CalendarId("scheduling-outbox".to_string())) {
        Ok(r) => r,
        Err(e) => {
            return dav_typed(400, "invalid_ics", format!("{e}; the message was not processed"));
        }
    };
    if report.imported.len() != 1 || !report.rejected.is_empty() {
        return dav_typed(
            400,
            "expected_single_event",
            "a scheduling message must carry exactly one processable VEVENT (free-busy via scheduling POST is not supported; use the free-busy REPORT)",
        );
    }
    let imported = &report.imported[0];
    let method = report.warnings.iter().find_map(|w| match w {
        IcsImportWarning::MethodNotApplied { method } => Some(method.clone()),
        _ => None,
    });
    let Some(method) = method else {
        return dav_typed(400, "missing_itip_method", "the message carries no iTIP METHOD");
    };
    let method = method.to_ascii_uppercase();
    if method != "REQUEST" && method != "CANCEL" && method != "REPLY" {
        return dav_typed(
            400,
            "unsupported_itip_method",
            format!("METHOD:{method} is not processed by scheduling POST (REQUEST, CANCEL and REPLY are)"),
        );
    }
    let Some(uid) = imported.foreign_uid.as_deref().filter(|u| !u.is_empty()) else {
        return dav_typed(400, "missing_uid", "the scheduling VEVENT carries no UID");
    };
    let uid = uid.to_string();
    let mut data = shared.data.lock().unwrap();
    let Some(event) = data.events.get(&uid).cloned() else {
        return dav_typed(
            404,
            "event_not_found",
            "the scheduling UID names no stored event; scheduling POST delivers for an existing event and never creates one",
        );
    };
    let cal_id = event.calendar_id.as_str().to_string();
    let (stored, access) = match visible(&data, &caller, &cal_id) {
        Ok(pair) => (pair.0.clone(), pair.1),
        Err(resp) => return resp.into(),
    };
    let calendar = stored.calendar.clone();

    if method == "REPLY" {
        // The DAV surface's one added check: the originator is
        // the replying attendee (when the message names exactly
        // one — any other count is the application path's own
        // audited refusal).
        if imported.draft.attendees.len() == 1
            && imported.draft.attendees[0].email != originator
        {
            return dav_typed(
                403,
                "originator_mismatch",
                "the Originator header does not name the reply's ATTENDEE; a scheduling REPLY is submitted by its own responder",
            );
        }
        // A REPLY is delivered to the organizer: with no
        // organizer among the recipients it is not applied at
        // all, and every response says so.
        if !recipients.iter().any(|r| r == &calendar.owner) {
            let entries: Vec<(String, String, String)> = recipients
                .iter()
                .map(|r| {
                    (
                        r.clone(),
                        "5.3;Not delivered".to_string(),
                        "a scheduling REPLY is applied to the event's organizer only; this recipient is not the organizer, and the reply was not applied".to_string(),
                    )
                })
                .collect();
            return xml_response(200, schedule_response_document(&entries));
        }
        return match apply_itip_reply(&mut data, &cal_id, &uid, &text) {
            ItipReplyOutcome::Unparsed { status, code, message } => {
                dav_typed(status, code, message)
            }
            ItipReplyOutcome::Refused { code, message, .. } => {
                shared.persist(&data);
                let status = schedule_status_for_reply_refusal(code).to_string();
                let entries: Vec<(String, String, String)> = recipients
                    .iter()
                    .map(|r| {
                        if r == &calendar.owner {
                            (r.clone(), status.clone(), format!("{code}: {message}"))
                        } else {
                            (
                                r.clone(),
                                "5.3;Not delivered".to_string(),
                                "a scheduling REPLY is applied to the event's organizer only; this recipient is not the organizer".to_string(),
                            )
                        }
                    })
                    .collect();
                xml_response(200, schedule_response_document(&entries))
            }
            ItipReplyOutcome::Applied { .. } => {
                shared.persist(&data);
                let entries: Vec<(String, String, String)> = recipients
                    .iter()
                    .map(|r| {
                        if r == &calendar.owner {
                            (
                                r.clone(),
                                "2.0;Success".to_string(),
                                "the reply was applied to the organizer's event (PARTSTAT updated)".to_string(),
                            )
                        } else {
                            (
                                r.clone(),
                                "5.3;Not delivered".to_string(),
                                "a scheduling REPLY is applied to the event's organizer only; this recipient is not the organizer".to_string(),
                            )
                        }
                    })
                    .collect();
                xml_response(200, schedule_response_document(&entries))
            }
        };
    }

    // REQUEST / CANCEL are organizer-side: the JSON flow's
    // write rule (owner or editor; a viewer gets 403).
    if !access.can_write() {
        return forbidden("viewers cannot send scheduling messages for this calendar").into();
    }
    let current_sequence = data.invitation_seq.get(&uid).copied().unwrap_or(0);
    if let Some(seq) = extract_itip_sequence(&text) {
        if seq < current_sequence {
            return dav_typed(
                409,
                "stale_itip_sequence",
                format!(
                    "the message SEQUENCE {seq} is older than the event's current invitation sequence {current_sequence}"
                ),
            );
        }
    }
    let sequence = if method == "CANCEL" {
        invitation_seq_next(&mut data, &uid)
    } else {
        current_sequence
    };
    let mut entries: Vec<(String, String, String)> = Vec::new();
    for recipient in &recipients {
        let local = is_local_recipient(&data, config, recipient);
        let record = deliver_invitation(
            &mut data,
            config.mail_adapter.as_ref(),
            &calendar,
            &event,
            recipient,
            &method,
            sequence,
            local,
            &caller,
        );
        let (status, description) = schedule_status_for_delivery(&record);
        entries.push((recipient.clone(), status, description));
    }
    if method == "CANCEL" {
        // The JSON delete's end state, step for step: the event
        // is removed, the change log keeps its tombstone, and
        // the sequence counter is retired (the CANCEL delivery
        // records above outlive the event, as they do there).
        let last_etag = event_etag(&event);
        data.events.remove(&uid);
        log_change(
            &mut data,
            &cal_id,
            Some(&uid),
            ChangeKind::EventDeleted,
            Some(last_etag),
        );
        data.invitation_seq.remove(&uid);
    }
    shared.persist(&data);
    xml_response(200, schedule_response_document(&entries))
}

/// Dispatch a REPORT on a calendar collection to the REPORT
/// the body names. An unrecognized REPORT keeps the L-126
/// answer (a typed 400 from the sync handler's own check).
fn dav_report(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    calendar_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&request.body);
    if body.contains("calendar-query") {
        dav_report_query(shared, config, request, calendar_id)
    } else if body.contains("calendar-multiget") {
        dav_report_multiget(shared, config, request, calendar_id)
    } else if body.contains("free-busy-query") {
        dav_report_freebusy(shared, config, request, calendar_id)
    } else {
        dav_report_sync(shared, config, request, calendar_id)
    }
}

/// Route the `/caldav/...` subtree. Shapes: the calendar home
/// (`/caldav/` — PROPFIND discovery, REPORT free-busy-query),
/// the collection (`/caldav/{calendar}` — PROPFIND, REPORT) and
/// a resource (`/caldav/{calendar}/{event}.ics` — GET, PUT,
/// DELETE, PROPFIND). Any other method on these shapes is a
/// 405; any other shape under the prefix is a 404.
fn dav_route(
    shared: &Shared,
    config: &CalendarConfig,
    request: &Request,
    segments: &[&str],
) -> HttpResponse {
    match segments {
        ["caldav"] => match request.method.as_str() {
            "PROPFIND" => dav_propfind_root(shared, config, request, "/caldav/"),
            "REPORT" => {
                let body = String::from_utf8_lossy(&request.body);
                if body.contains("free-busy-query") {
                    dav_report_freebusy_home(shared, config, request)
                } else {
                    dav_typed(
                        400,
                        "unsupported_report",
                        "this REPORT is not supported on the calendar home (supported: free-busy-query)",
                    )
                }
            }
            _ => dav_typed(
                405,
                "method_not_allowed",
                "the calendar home supports PROPFIND and REPORT free-busy-query",
            ),
        },
        ["caldav", calendar] => match request.method.as_str() {
            "PROPFIND" => dav_propfind(shared, config, request, calendar, None),
            "REPORT" => dav_report(shared, config, request, calendar),
            _ => dav_typed(
                405,
                "method_not_allowed",
                "a calendar collection supports PROPFIND and REPORT",
            ),
        },
        ["caldav", calendar, file] => {
            let Some(event_id) = file.strip_suffix(".ics") else {
                return dav_typed(404, "not_found", "not found");
            };
            match request.method.as_str() {
                "GET" => dav_get_resource(shared, config, request, calendar, event_id),
                "PUT" => dav_put_resource(shared, config, request, calendar, event_id),
                "DELETE" => dav_delete_resource(shared, config, request, calendar, event_id),
                "PROPFIND" => dav_propfind(shared, config, request, calendar, Some(event_id)),
                _ => dav_typed(
                    405,
                    "method_not_allowed",
                    "an event resource supports GET, PUT, DELETE and PROPFIND",
                ),
            }
        }
        _ => dav_typed(404, "not_found", "not found"),
    }
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Calendar</title></head>
<body>
<h1>Interstitium Calendar</h1>
<p>Account-scoped calendar service over the Interstitium calendar
core: calendars, view/edit sharing, events with RRULE recurrence
expanded by the core, reminders, RSVP tracking, JSON export,
.ics export rendered by the core's iCalendar serializer, .ics
import parsed by the core's iCalendar parser with a per-event
report (atomic per event: rejected events are named with typed
reasons, good events land), and
tokenized read-only subscription feeds whose URL token is the
credential (revocable; only the token hash is stored).
An Interstitium Labs product.</p>
<p>CalDAV two-way sync is served under /caldav/ (PROPFIND,
REPORT sync-collection, calendar-query, calendar-multiget
and free-busy-query, and GET/PUT/DELETE on event resources).
Principal discovery is served at /principals/ (derived from
the authenticated identity), the calendar home at /caldav/,
and /.well-known/caldav redirects to the caller's principal.
Email invitations are generated behind a mail seam that is
not wired in this build (payloads and delivery records are
real; no email is sent until an adapter is bound), inbound
iTIP REPLY processing is served, calendar-query and
calendar-multiget serve the expanded-recurrence form of
calendar-data (the expand and limit-recurrence-set elements),
and CalDAV scheduling is served by POST to the caller's
scheduling outbox at /principals/{identity}/outbox/
(REQUEST and CANCEL deliver per recipient — local users
into their scheduling inbox, everyone else through the
mail seam — and REPLY is applied to the organizer's event;
free-busy via scheduling POST and inbox materialization
into attendee calendars are not in this service).</p>
<p>Privacy model, stated plainly: event details are visible
only to the calendar owner and the people the calendar is
shared with — every read surface enforces that access
control, and free/busy answers carry time intervals only,
never event details. Event content is stored readable by
the server operator; on a self-hosted server the operator
is the owner. This is invitee-only visibility by access
control, not zero-knowledge or end-to-end encryption.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &CalendarConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-calendar-service", "Interstitium Calendar", env!("CARGO_PKG_VERSION")),
        ),
        ("GET", ["api", "v1", "calendars"]) => list_calendars(shared, config, request),
        ("POST", ["api", "v1", "calendars"]) => create_calendar(shared, config, request),
        ("GET", ["api", "v1", "calendars", id]) => get_calendar(shared, config, request, id),
        ("PUT", ["api", "v1", "calendars", id]) => update_calendar(shared, config, request, id),
        ("DELETE", ["api", "v1", "calendars", id]) => delete_calendar(shared, config, request, id),
        ("GET", ["api", "v1", "calendars", id, "shares"]) => {
            list_shares(shared, config, request, id)
        }
        ("POST", ["api", "v1", "calendars", id, "shares"]) => {
            create_share(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "calendars", id, "shares", principal]) => {
            delete_share(shared, config, request, id, principal)
        }
        ("GET", ["api", "v1", "calendars", id, "events"]) => {
            list_events(shared, config, request, id)
        }
        ("POST", ["api", "v1", "calendars", id, "events"]) => {
            create_event(shared, config, request, id)
        }
        ("GET", ["api", "v1", "calendars", id, "events", eid]) => {
            get_event(shared, config, request, id, eid)
        }
        ("PUT", ["api", "v1", "calendars", id, "events", eid]) => {
            replace_event(shared, config, request, id, eid)
        }
        ("DELETE", ["api", "v1", "calendars", id, "events", eid]) => {
            delete_event(shared, config, request, id, eid)
        }
        ("GET", ["api", "v1", "calendars", id, "events", eid, "occurrences"]) => {
            event_occurrences(shared, config, request, id, eid)
        }
        ("GET", ["api", "v1", "calendars", id, "events", eid, "reminders"]) => {
            list_reminders(shared, config, request, id, eid)
        }
        ("POST", ["api", "v1", "calendars", id, "events", eid, "reminders"]) => {
            add_reminder(shared, config, request, id, eid)
        }
        ("DELETE", ["api", "v1", "calendars", id, "events", eid, "reminders", offset]) => {
            delete_reminder(shared, config, request, id, eid, offset)
        }
        ("GET", ["api", "v1", "calendars", id, "events", eid, "overrides"]) => {
            list_overrides(shared, config, request, id, eid)
        }
        ("PUT", ["api", "v1", "calendars", id, "events", eid, "overrides", rid]) => {
            upsert_override(shared, config, request, id, eid, rid)
        }
        ("DELETE", ["api", "v1", "calendars", id, "events", eid, "overrides", rid]) => {
            delete_override(shared, config, request, id, eid, rid)
        }
        ("POST", ["api", "v1", "calendars", id, "events", eid, "rsvp"]) => {
            rsvp(shared, config, request, id, eid)
        }
        ("GET", ["api", "v1", "calendars", id, "events", eid, "invitations"]) => {
            list_invitations(shared, config, request, id, eid)
        }
        ("GET", ["api", "v1", "calendars", id, "events", eid, "itip-replies"]) => {
            list_reply_audit(shared, config, request, id, eid)
        }
        ("POST", ["api", "v1", "calendars", id, "events", eid, "itip-reply"]) => {
            itip_reply(shared, config, request, id, eid)
        }
        ("GET", ["api", "v1", "calendars", id, "occurrences"]) => {
            calendar_occurrences(shared, config, request, id)
        }
        ("GET", ["api", "v1", "calendars", id, "freebusy"]) => {
            calendar_freebusy(shared, config, request, id)
        }
        ("GET", ["api", "v1", "calendars", id, "reminders", "due"]) => {
            due_reminders_handler(shared, config, request, id)
        }
        ("POST", ["api", "v1", "calendars", id, "subscription-links"]) => {
            create_subscription_link(shared, config, request, id)
        }
        ("GET", ["api", "v1", "calendars", id, "subscription-links"]) => {
            list_subscription_links(shared, config, request, id)
        }
        ("DELETE", ["api", "v1", "calendars", id, "subscription-links", link_id]) => {
            revoke_subscription_link(shared, config, request, id, link_id)
        }
        ("GET", ["api", "v1", "subscription-links", token]) => {
            subscription_feed(shared, request, token)
        }
        ("GET", ["api", "v1", "subscription-links", token, "ics"]) => {
            subscription_feed(shared, request, token)
        }
        ("GET", ["api", "v1", "calendars", id, "export"]) => {
            export_calendar(shared, config, request, id, None)
        }
        ("GET", ["api", "v1", "calendars", id, "export", format]) => {
            export_calendar(shared, config, request, id, Some(format))
        }
        ("POST", ["api", "v1", "calendars", id, "import"]) => {
            import_calendar(shared, config, request, id)
        }
        ("POST", ["api", "v1", "calendars", id, "import-from-provider"]) => {
            import_calendar_from_provider(shared, config, request, id)
        }
        _ => typed(404, "not_found", "not found"),
    }
}

/// The full dispatch: the well-known URI, the `/caldav/`
/// subtree, the principal paths and a PROPFIND on the service
/// root go to the DAV layer, everything else to the JSON API's
/// `route`.
fn dispatch(shared: &Shared, config: &CalendarConfig, request: &Request) -> HttpResponse {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.as_slice() == [".well-known", "caldav"] {
        return match request.method.as_str() {
            "GET" => dav_well_known(config, request),
            _ => dav_typed(405, "method_not_allowed", "the well-known URI supports GET"),
        };
    }
    if segments.first() == Some(&"caldav") {
        return dav_route(shared, config, request, &segments);
    }
    if segments.first() == Some(&"principals") {
        return match (request.method.as_str(), segments.as_slice()) {
            ("PROPFIND", ["principals"]) => {
                dav_propfind_principal(shared, config, request, None)
            }
            ("PROPFIND", ["principals", name]) => {
                dav_propfind_principal(shared, config, request, Some(name))
            }
            // The scheduling collections (lane L-137): the
            // outbox takes the scheduling POST, the inbox serves
            // what local delivery deposited.
            ("PROPFIND", ["principals", name, "outbox"]) => {
                dav_propfind_outbox(shared, config, request, name)
            }
            ("POST", ["principals", name, "outbox"]) => {
                dav_schedule_post(shared, config, request, name)
            }
            ("PROPFIND", ["principals", name, "inbox"]) => {
                dav_propfind_inbox(shared, config, request, name)
            }
            ("GET", ["principals", name, "inbox", file]) => {
                dav_get_inbox_item(shared, config, request, name, file)
            }
            (_, ["principals", _, "outbox"]) => dav_typed(
                405,
                "method_not_allowed",
                "the scheduling outbox supports PROPFIND and POST",
            ),
            (_, ["principals", _, "inbox"]) => dav_typed(
                405,
                "method_not_allowed",
                "the scheduling inbox supports PROPFIND (deposits are made by scheduling delivery, never by a client write)",
            ),
            (_, ["principals", _, "inbox", _]) => dav_typed(
                405,
                "method_not_allowed",
                "an inbox message supports GET",
            ),
            _ => dav_typed(404, "not_found", "not found"),
        };
    }
    if segments.is_empty() && request.method == "PROPFIND" {
        return dav_propfind_root(shared, config, request, "/");
    }
    route(shared, config, request).into()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        207 => "Multi-Status",
        304 => "Not Modified",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// Read one HTTP request from `stream` — il-platform's parser,
/// mirrored (its reader is private): headers up to the blank
/// line, then exactly Content-Length body bytes; the target
/// splits into path + query at the first `?`.
fn read_http_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > il_platform::MAX_BODY_BYTES + 65536 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Some(Request { method, path, query, headers, body })
}

fn write_http_response(stream: &mut TcpStream, response: &HttpResponse) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        response.status,
        reason_phrase(response.status),
        response.content_type,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(response.body.as_bytes());
    let _ = stream.flush();
}

/// Serve forever on `listener`, storing state at `store_path`.
/// The serve loop is this service's own (not `il_platform::serve`)
/// for one reason: platform responses cannot carry headers, and
/// the CalDAV layer's ETag header is load-bearing. Connection
/// semantics are il-platform's: thread per connection, one
/// request per connection, `Connection: close`.
pub fn serve(listener: TcpListener, store_path: &Path, config: CalendarConfig) {
    let store: JsonStore<StoreData> = JsonStore::load(store_path);
    let loaded: StoreData = store.read(|d| d.clone());
    let shared = Arc::new(Shared { data: Mutex::new(loaded), store });
    let config = Arc::new(config);
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let shared = Arc::clone(&shared);
                let config = Arc::clone(&config);
                std::thread::spawn(move || {
                    if let Some(request) = read_http_request(&mut stream) {
                        let response = dispatch(&shared, &config, &request);
                        write_http_response(&mut stream, &response);
                    }
                });
            }
            Err(_) => continue,
        }
    }
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Calendar", "il-calendar-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- L-148: the SMTP binding's env gate ---------------------

    fn smtp_vars(
        pairs: &[(&str, &str)],
    ) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> =
            pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn smtp_binding_is_unwired_without_a_host() {
        // No variables at all: not wired.
        assert!(SmtpCalendarMailAdapter::from_lookup(smtp_vars(&[])).is_none());
        // An empty / whitespace host is not a host.
        assert!(SmtpCalendarMailAdapter::from_lookup(smtp_vars(&[
            ("IL_CALENDAR_SMTP_HOST", "  "),
        ]))
        .is_none());
        // A port without the host gate wires nothing.
        assert!(SmtpCalendarMailAdapter::from_lookup(smtp_vars(&[
            ("IL_CALENDAR_SMTP_PORT", "587"),
        ]))
        .is_none());
    }

    #[test]
    fn smtp_binding_defaults_and_overrides() {
        let a = SmtpCalendarMailAdapter::from_lookup(smtp_vars(&[
            ("IL_CALENDAR_SMTP_HOST", "relay.example.internal"),
        ]))
        .unwrap();
        assert_eq!(a.host(), "relay.example.internal");
        assert_eq!(a.port(), SMTP_DEFAULT_PORT);
        assert_eq!(a.helo_name(), "localhost");
        assert_eq!(a.timeout, std::time::Duration::from_secs(SMTP_DEFAULT_TIMEOUT_SECS));
        assert_eq!(a.name(), "smtp-submission");

        let b = SmtpCalendarMailAdapter::from_lookup(smtp_vars(&[
            ("IL_CALENDAR_SMTP_HOST", " 10.0.0.8 "),
            ("IL_CALENDAR_SMTP_PORT", "2525"),
            ("IL_CALENDAR_SMTP_HELO", "prism.example"),
            ("IL_CALENDAR_SMTP_TIMEOUT_SECS", "3"),
        ]))
        .unwrap();
        assert_eq!(b.host(), "10.0.0.8");
        assert_eq!(b.port(), 2525);
        assert_eq!(b.helo_name(), "prism.example");
        assert_eq!(b.timeout, std::time::Duration::from_secs(3));
    }

    #[test]
    fn smtp_binding_refuses_a_bad_port_and_tolerates_a_bad_timeout() {
        // An unparsable or zero port leaves the binding unwired
        // rather than guessing a destination.
        for bad in ["not-a-port", "0", "99999", "-1"] {
            assert!(
                SmtpCalendarMailAdapter::from_lookup(smtp_vars(&[
                    ("IL_CALENDAR_SMTP_HOST", "relay.example.internal"),
                    ("IL_CALENDAR_SMTP_PORT", bad),
                ]))
                .is_none(),
                "port {bad:?} must not wire the binding"
            );
        }
        // A bad timeout falls back to the default (a performance
        // knob, not a destination).
        let a = SmtpCalendarMailAdapter::from_lookup(smtp_vars(&[
            ("IL_CALENDAR_SMTP_HOST", "relay.example.internal"),
            ("IL_CALENDAR_SMTP_TIMEOUT_SECS", "soon"),
        ]))
        .unwrap();
        assert_eq!(a.timeout, std::time::Duration::from_secs(SMTP_DEFAULT_TIMEOUT_SECS));
    }

    #[test]
    fn smtp_message_rendering_stuffs_dots_and_normalizes_crlf() {
        let payload = InvitationPayload {
            to: "guest@example.net".to_string(),
            organizer: "organizer@example.com".to_string(),
            calendar_id: "cal".to_string(),
            event_id: "evt".to_string(),
            method: "REQUEST".to_string(),
            sequence: 0,
            subject: "Invitation: Planning".to_string(),
            ics: "BEGIN:VCALENDAR\nMETHOD:REQUEST\n.dot-starts-this-line\nEND:VCALENDAR\n"
                .to_string(),
        };
        let msg = SmtpCalendarMailAdapter::render_message(&payload).unwrap();
        assert!(msg.starts_with("From: organizer@example.com\r\nTo: guest@example.net\r\n"));
        assert!(msg.contains("Subject: Invitation: Planning\r\n"));
        assert!(msg.contains("Content-Type: text/calendar; method=REQUEST;"));
        assert!(msg.contains("BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\n"));
        // The leading dot is stuffed; the line itself survives.
        assert!(msg.contains("\r\n..dot-starts-this-line\r\n"), "{msg}");
        assert!(msg.ends_with("END:VCALENDAR\r\n"));
    }

    #[test]
    fn smtp_message_rendering_refuses_header_breakout() {
        let base = InvitationPayload {
            to: "guest@example.net".to_string(),
            organizer: "organizer@example.com".to_string(),
            calendar_id: "cal".to_string(),
            event_id: "evt".to_string(),
            method: "REQUEST".to_string(),
            sequence: 0,
            subject: "Invitation".to_string(),
            ics: "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".to_string(),
        };
        let mut p = base.clone();
        p.subject = "Hi\r\nBcc: victim@example.org".to_string();
        assert!(matches!(
            SmtpCalendarMailAdapter::render_message(&p),
            Err(CalendarSeamError::Failed { .. })
        ));
        let mut p = base.clone();
        p.to = "guest@example.net>\r\nRCPT TO:<victim@example.org".to_string();
        assert!(matches!(
            SmtpCalendarMailAdapter::render_message(&p),
            Err(CalendarSeamError::Failed { .. })
        ));
        let mut p = base;
        p.organizer = "organizer@example.com\n".to_string();
        assert!(matches!(
            SmtpCalendarMailAdapter::render_message(&p),
            Err(CalendarSeamError::Failed { .. })
        ));
    }

    fn ok<T>(r: Result<T, Response>) -> T {
        match r {
            Ok(v) => v,
            Err(resp) => panic!("expected Ok, got {} {}", resp.status, resp.body),
        }
    }

    fn err<T>(r: Result<T, Response>) -> Response {
        match r {
            Ok(_) => panic!("expected Err"),
            Err(resp) => resp,
        }
    }

    #[test]
    fn recurrence_input_string_and_object_both_go_through_the_core() {
        // RRULE string form, parsed by the core.
        let rec = ok(parse_recurrence(None, Some("FREQ=WEEKLY;BYDAY=WE,MO;COUNT=6"))).unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=WEEKLY;COUNT=6;BYDAY=MO,WE");
        // Structured object form, validated by the core.
        let obj = json!({ "freq": "daily", "interval": 2, "count": 3, "until": null, "byday": [] });
        let rec2 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec2.to_rrule_string(), "FREQ=DAILY;INTERVAL=2;COUNT=3");
        // Outside the core subset is a typed 400, never an approximation.
        // L-143 conversion: this case previously used "FREQ=HOURLY"
        // as the outside-the-subset example; HOURLY is inside the
        // subset since L-143, so the still-refused example in its
        // place is BYSETPOS.
        // L-145 conversion: BYSETPOS is inside the subset since
        // L-145, so the still-refused example in its place is WKST.
        // L-146 conversion: WKST=SU is inside the subset since
        // L-146, so the still-refused example in its place is an
        // INVALID WKST token (the core's InvalidValue family).
        let e = err(parse_recurrence(None, Some("FREQ=DAILY;WKST=XX")));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_rrule"));
        // No input is no recurrence.
        assert_eq!(ok(parse_recurrence(None, None)), None);
    }

    #[test]
    fn recurrence_monthly_yearly_byday_flows_through_the_core() {
        // L-140: the service needs no change for the widened BYDAY
        // subset — both input forms ride the core. RRULE string
        // form with an ordinal entry:
        let rec = ok(parse_recurrence(None, Some("FREQ=MONTHLY;BYDAY=2TU;COUNT=3"))).unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;COUNT=3;BYDAY=2TU");
        // Structured object form with an ordinal entry:
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                           "byday": [{ "weekday": "tue", "ordinal": 2 }] });
        let rec2 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec2, rec);
        // The pre-L-140 structured plain form (bare weekday
        // strings) still deserializes, now for MONTHLY too:
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 4, "until": null,
                          "byday": ["mon"] });
        let rec3 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec3.to_rrule_string(), "FREQ=MONTHLY;COUNT=4;BYDAY=MO");
        // A plain rule serializes byte-identically to the
        // pre-L-140 JSON shape (bare weekday strings), so persisted
        // snapshots and API payloads are unchanged for plain BYDAY:
        let plain = Recurrence::parse_rrule("FREQ=WEEKLY;COUNT=2;BYDAY=MO").unwrap();
        assert!(serde_json::to_string(&plain).unwrap().contains("\"byday\":[\"mon\"]"));
        // An ordinal entry with WEEKLY is refused by the core's
        // validate through the object path too — a typed 400.
        let obj = json!({ "freq": "weekly", "interval": 1, "count": 3, "until": null,
                          "byday": [{ "weekday": "tue", "ordinal": 2 }] });
        let e = err(parse_recurrence(Some(&obj), None));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_rrule"));
    }

    #[test]
    fn recurrence_bymonthday_flows_through_the_core_and_serde_shape() {
        // L-141: the service needs no change for BYMONTHDAY — both
        // input forms ride the core. RRULE string form:
        let rec = ok(parse_recurrence(None, Some("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3"))).unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=MONTHLY;COUNT=3;BYMONTHDAY=-1");
        // Structured object form with a bymonthday list:
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "bymonthday": [-1] });
        let rec2 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec2, rec);
        // Pre-L-141 persisted JSON (no bymonthday key at all) loads
        // identically: the field defaults to empty.
        let obj = json!({ "freq": "weekly", "interval": 1, "count": 2, "until": null,
                          "byday": ["mon"] });
        let rec3 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec3.to_rrule_string(), "FREQ=WEEKLY;COUNT=2;BYDAY=MO");
        assert!(rec3.bymonthday.is_empty());
        // A rule with an empty bymonthday serializes byte-identically
        // to the pre-L-141 JSON shape (no bymonthday key emitted):
        assert_eq!(
            serde_json::to_string(&rec3).unwrap(),
            "{\"freq\":\"weekly\",\"interval\":1,\"count\":2,\"until\":null,\"byday\":[\"mon\"]}"
        );
        // A non-empty bymonthday does emit the key:
        assert!(serde_json::to_string(&rec).unwrap().contains("\"bymonthday\":[-1]"));
        // An out-of-range value through the object path is refused
        // by the core's validate — a typed 400.
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "bymonthday": [0] });
        let e = err(parse_recurrence(Some(&obj), None));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_rrule"));
    }

    #[test]
    fn recurrence_bymonth_flows_through_the_core_and_serde_shape() {
        // L-142: the service needs no change for BYMONTH — both
        // input forms ride the core. RRULE string form:
        let rec = ok(parse_recurrence(None, Some("FREQ=YEARLY;BYDAY=2TU;BYMONTH=3;COUNT=2"))).unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=YEARLY;COUNT=2;BYDAY=2TU;BYMONTH=3");
        // Structured object form with a bymonth list:
        let obj = json!({ "freq": "yearly", "interval": 1, "count": 2, "until": null,
                          "byday": [{ "weekday": "tue", "ordinal": 2 }], "bymonth": [3] });
        let rec2 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec2, rec);
        // Pre-L-142 persisted JSON (no bymonth key at all — the
        // L-141 shape, bymonthday present) loads identically: the
        // field defaults to empty.
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "bymonthday": [-1] });
        let rec3 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec3.to_rrule_string(), "FREQ=MONTHLY;COUNT=3;BYMONTHDAY=-1");
        assert!(rec3.bymonth.is_empty());
        // A rule with an empty bymonth serializes byte-identically
        // to the pre-L-142 JSON shape (no bymonth key emitted):
        let plain = ok(parse_recurrence(None, Some("FREQ=WEEKLY;BYDAY=MO;COUNT=2"))).unwrap();
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            "{\"freq\":\"weekly\",\"interval\":1,\"count\":2,\"until\":null,\"byday\":[\"mon\"]}"
        );
        // A non-empty bymonth does emit the key, after bymonthday
        // in field order:
        assert!(serde_json::to_string(&rec).unwrap().contains("\"bymonth\":[3]"));
        assert_eq!(
            serde_json::to_string(&rec3).unwrap(),
            "{\"freq\":\"monthly\",\"interval\":1,\"count\":3,\"until\":null,\"byday\":[],\"bymonthday\":[-1]}"
        );
        // An out-of-range value through the object path is refused
        // by the core's validate — a typed 400.
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "bymonth": [13] });
        let e = err(parse_recurrence(Some(&obj), None));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_rrule"));
    }

    #[test]
    fn recurrence_subdaily_bytime_flows_through_the_core_and_serde_shape() {
        // L-143: the service needs no change for sub-daily
        // frequencies or the BY-time parts — both input forms
        // ride the core. RRULE string form:
        let rec = ok(parse_recurrence(None, Some("FREQ=DAILY;BYHOUR=9,17;COUNT=4"))).unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=DAILY;COUNT=4;BYHOUR=9,17");
        // Structured object form with a sub-daily frequency and
        // BY-time lists:
        let obj = json!({ "freq": "hourly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "byminute": [0, 30] });
        let rec2 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec2.to_rrule_string(), "FREQ=HOURLY;COUNT=3;BYMINUTE=0,30");
        // Pre-L-143 persisted JSON (no byhour/byminute/bysecond
        // keys at all — the L-142 shape) loads identically: the
        // fields default to empty.
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "bymonthday": [-1] });
        let rec3 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec3.to_rrule_string(), "FREQ=MONTHLY;COUNT=3;BYMONTHDAY=-1");
        assert!(rec3.byhour.is_empty() && rec3.byminute.is_empty() && rec3.bysecond.is_empty());
        // A rule with empty BY-time lists serializes
        // byte-identically to the pre-L-143 JSON shape (no
        // by-time keys emitted):
        assert_eq!(
            serde_json::to_string(&rec3).unwrap(),
            "{\"freq\":\"monthly\",\"interval\":1,\"count\":3,\"until\":null,\"byday\":[],\"bymonthday\":[-1]}"
        );
        // A non-empty byhour does emit the key, and the sub-daily
        // frequency serializes under its snake_case name:
        assert!(serde_json::to_string(&rec).unwrap().contains("\"byhour\":[9,17]"));
        assert!(serde_json::to_string(&rec2).unwrap().contains("\"freq\":\"hourly\""));
        assert_eq!(
            serde_json::to_string(&rec2).unwrap(),
            "{\"freq\":\"hourly\",\"interval\":1,\"count\":3,\"until\":null,\"byday\":[],\"byminute\":[0,30]}"
        );
        // An out-of-range BY-time value through the object path
        // is refused by the core's validate — a typed 400 (60 is
        // refused for BYSECOND: no leap second in the model).
        let obj = json!({ "freq": "daily", "interval": 1, "count": 3, "until": null,
                          "byday": [], "bysecond": [60] });
        let e = err(parse_recurrence(Some(&obj), None));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_rrule"));
    }

    #[test]
    fn recurrence_byyearday_byweekno_flows_through_the_core_and_serde_shape() {
        // L-144: the service needs no change for BYYEARDAY /
        // BYWEEKNO — both input forms ride the core. RRULE string
        // form:
        let rec = ok(parse_recurrence(None, Some("FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO;COUNT=2"))).unwrap();
        assert_eq!(rec.to_rrule_string(), "FREQ=YEARLY;COUNT=2;BYDAY=MO;BYWEEKNO=20");
        // Structured object form with both new lists:
        let obj = json!({ "freq": "yearly", "interval": 1, "count": 2, "until": null,
                          "byday": ["mon"], "byweekno": [20] });
        let rec2 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec2, rec);
        let rec_yd = ok(parse_recurrence(None, Some("FREQ=YEARLY;BYYEARDAY=-1;COUNT=2"))).unwrap();
        assert_eq!(rec_yd.to_rrule_string(), "FREQ=YEARLY;COUNT=2;BYYEARDAY=-1");
        // Pre-L-144 persisted JSON (no byyearday/byweekno keys at
        // all — the L-143 shape) loads identically: the fields
        // default to empty.
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "bymonthday": [-1] });
        let rec3 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec3.to_rrule_string(), "FREQ=MONTHLY;COUNT=3;BYMONTHDAY=-1");
        assert!(rec3.byyearday.is_empty() && rec3.byweekno.is_empty());
        // A rule with empty new lists serializes byte-identically
        // to the pre-L-144 JSON shape (no new keys emitted):
        assert_eq!(
            serde_json::to_string(&rec3).unwrap(),
            "{\"freq\":\"monthly\",\"interval\":1,\"count\":3,\"until\":null,\"byday\":[],\"bymonthday\":[-1]}"
        );
        // Non-empty lists do emit the keys, in field order
        // (byyearday and byweekno after bymonthday, before
        // bymonth):
        assert_eq!(
            serde_json::to_string(&rec).unwrap(),
            "{\"freq\":\"yearly\",\"interval\":1,\"count\":2,\"until\":null,\"byday\":[\"mon\"],\"byweekno\":[20]}"
        );
        assert!(serde_json::to_string(&rec_yd).unwrap().contains("\"byyearday\":[-1]"));
        // Out-of-range values and the BYWEEKNO frequency refusal
        // through the object path are refused by the core's
        // validate — typed 400s.
        for obj in [
            json!({ "freq": "yearly", "interval": 1, "count": 3, "until": null,
                    "byday": [], "byyearday": [0] }),
            json!({ "freq": "yearly", "interval": 1, "count": 3, "until": null,
                    "byday": [], "byweekno": [54] }),
            json!({ "freq": "weekly", "interval": 1, "count": 3, "until": null,
                    "byday": [], "byweekno": [20] }),
        ] {
            let e = err(parse_recurrence(Some(&obj), None));
            assert_eq!(e.status, 400);
            assert!(e.body.contains("invalid_rrule"));
        }
    }

    #[test]
    fn recurrence_bysetpos_flows_through_the_core_and_serde_shape() {
        // L-145: the service needs no change for BYSETPOS — both
        // input forms ride the core. RRULE string form (the
        // last-weekday-of-month rule):
        let rec = ok(parse_recurrence(
            None,
            Some("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3"),
        ))
        .unwrap();
        assert_eq!(
            rec.to_rrule_string(),
            "FREQ=MONTHLY;COUNT=3;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1"
        );
        // Structured object form with a bysetpos list:
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                          "byday": ["mon", "tue", "wed", "thu", "fri"], "bysetpos": [-1] });
        let rec2 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec2, rec);
        // Pre-L-145 persisted JSON (no bysetpos key at all — the
        // L-144 shape) loads identically: the field defaults to
        // empty.
        let obj = json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "bymonthday": [-1] });
        let rec3 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec3.to_rrule_string(), "FREQ=MONTHLY;COUNT=3;BYMONTHDAY=-1");
        assert!(rec3.bysetpos.is_empty());
        // A rule with an empty bysetpos serializes byte-identically
        // to the pre-L-145 JSON shape (no bysetpos key emitted):
        assert_eq!(
            serde_json::to_string(&rec3).unwrap(),
            "{\"freq\":\"monthly\",\"interval\":1,\"count\":3,\"until\":null,\"byday\":[],\"bymonthday\":[-1]}"
        );
        // A non-empty bysetpos does emit the key, last in field
        // order (the field is declared last):
        assert_eq!(
            serde_json::to_string(&rec).unwrap(),
            "{\"freq\":\"monthly\",\"interval\":1,\"count\":3,\"until\":null,\"byday\":[\"mon\",\"tue\",\"wed\",\"thu\",\"fri\"],\"bysetpos\":[-1]}"
        );
        // Out-of-range values through the object path are refused
        // by the core's validate — typed 400s.
        for obj in [
            json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                    "byday": [], "bysetpos": [0] }),
            json!({ "freq": "monthly", "interval": 1, "count": 3, "until": null,
                    "byday": [], "bysetpos": [367] }),
        ] {
            let e = err(parse_recurrence(Some(&obj), None));
            assert_eq!(e.status, 400);
            assert!(e.body.contains("invalid_rrule"));
        }
    }

    #[test]
    fn recurrence_wkst_flows_through_the_core_and_serde_shape() {
        // L-146: the service needs no change for WKST — both
        // input forms ride the core. RRULE string form (the
        // Sunday-phased INTERVAL=2 weekly rule):
        let rec = ok(parse_recurrence(
            None,
            Some("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO;WKST=SU;COUNT=3"),
        ))
        .unwrap();
        assert_eq!(
            rec.to_rrule_string(),
            "FREQ=WEEKLY;INTERVAL=2;COUNT=3;BYDAY=MO;WKST=SU"
        );
        // Structured object form with a wkst field:
        let obj = json!({ "freq": "weekly", "interval": 2, "count": 3, "until": null,
                          "byday": ["mon"], "wkst": "sun" });
        let rec2 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec2, rec);
        // Pre-L-146 persisted JSON (no wkst key at all — the
        // L-145 shape) loads identically: the field defaults
        // to MO.
        let obj = json!({ "freq": "weekly", "interval": 2, "count": 3, "until": null,
                          "byday": ["mon"], "bysetpos": [-1] });
        let rec3 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec3.to_rrule_string(), "FREQ=WEEKLY;INTERVAL=2;COUNT=3;BYDAY=MO;BYSETPOS=-1");
        assert_eq!(rec3.wkst, il_calendar_core::Weekday::Mon);
        // A rule at the default WKST serializes byte-identically
        // to the pre-L-146 JSON shape (no wkst key emitted):
        assert_eq!(
            serde_json::to_string(&rec3).unwrap(),
            "{\"freq\":\"weekly\",\"interval\":2,\"count\":3,\"until\":null,\"byday\":[\"mon\"],\"bysetpos\":[-1]}"
        );
        // An explicit "wkst": "mon" object canonicalizes the
        // same way: it loads as MO and serializes WITHOUT the
        // key.
        let obj = json!({ "freq": "weekly", "interval": 2, "count": 3, "until": null,
                          "byday": ["mon"], "bysetpos": [-1], "wkst": "mon" });
        let rec4 = ok(parse_recurrence(Some(&obj), None)).unwrap();
        assert_eq!(rec4, rec3);
        assert_eq!(serde_json::to_string(&rec4).unwrap(), serde_json::to_string(&rec3).unwrap());
        // A non-default wkst does emit the key, last in field
        // order (the field is declared last):
        assert_eq!(
            serde_json::to_string(&rec).unwrap(),
            "{\"freq\":\"weekly\",\"interval\":2,\"count\":3,\"until\":null,\"byday\":[\"mon\"],\"wkst\":\"sun\"}"
        );
        // An invalid wkst through the object path is refused —
        // a typed 400 (the value is not a Weekday, so the object
        // does not deserialize as a core Recurrence).
        let obj = json!({ "freq": "weekly", "interval": 1, "count": 3, "until": null,
                          "byday": [], "wkst": "xx" });
        let e = err(parse_recurrence(Some(&obj), None));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_rrule"));
    }

    #[test]
    fn subscription_link_view_is_metadata_only_and_record_holds_only_the_hash() {
        let raw = format!(
            "{}-{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let link = SubscriptionLink {
            id: "link-1".to_string(),
            calendar_id: "cal-1".to_string(),
            token_hash: session_hash(&raw),
            created_at: 42,
            expires_at: Some(100),
            revoked: false,
            label: Some("Phone".to_string()),
        };
        // The stored record holds the hash, never the raw token.
        let stored = serde_json::to_string(&link).unwrap();
        assert!(stored.contains(&link.token_hash));
        assert!(!stored.contains(&raw));
        // The public view carries metadata only: no hash, no token.
        let view = subscription_link_json(&link);
        assert_eq!(view["id"], "link-1");
        assert_eq!(view["calendar_id"], "cal-1");
        assert_eq!(view["created_at"], 42);
        assert_eq!(view["expires_at"], 100);
        assert_eq!(view["revoked"], false);
        assert_eq!(view["label"], "Phone");
        assert!(view.get("token_hash").is_none());
        assert!(view.get("token").is_none());
        assert!(!view.to_string().contains(&link.token_hash));
    }

    #[test]
    fn reminder_input_accepts_bare_offset_and_object() {
        assert_eq!(
            ReminderInput::Offset(600).into_reminder(),
            Reminder { offset_seconds: 600 }
        );
        let obj: ReminderInput = serde_json::from_value(json!({ "offset_seconds": -60 })).unwrap();
        assert_eq!(obj.into_reminder(), Reminder { offset_seconds: -60 });
    }

    #[test]
    fn draft_validation_is_the_cores() {
        let mut draft = EventDraft::new(CalendarId("any".to_string()), "Ok", 100, 200);
        assert!(validate_draft_via_core(&draft).is_ok());
        draft.end = 50;
        let e = err(validate_draft_via_core(&draft));
        assert_eq!(e.status, 400);
        assert!(e.body.contains("invalid_time_range"));
    }

    #[test]
    fn xml_escape_and_element_text() {
        // The five predefined entities (the il-iso20022 pattern).
        assert_eq!(
            xml_escape("A & B <Co> \"Q\" 'x'"),
            "A &amp; B &lt;Co&gt; &quot;Q&quot; &apos;x&apos;"
        );
        assert_eq!(xml_unescape("A &amp; B &lt;Co&gt;"), "A & B <Co>");
        // &amp; unescapes last: &amp;lt; is the literal text &lt;.
        assert_eq!(xml_unescape("&amp;lt;"), "&lt;");
        // Element text is found by LOCAL name across prefixes, and
        // a prefixed and an unprefixed document read identically.
        let doc = "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>42</D:sync-token><D:sync-level>1</D:sync-level></D:sync-collection>";
        assert_eq!(xml_element_text(doc, "sync-token").as_deref(), Some("42"));
        assert_eq!(xml_element_text(doc, "sync-level").as_deref(), Some("1"));
        let plain = "<sync-collection><sync-token></sync-token></sync-collection>";
        assert_eq!(xml_element_text(plain, "sync-token").as_deref(), Some(""));
        // A self-closing token element carries no text (an initial
        // sync), and a missing element is None.
        let self_closed = "<sync-collection><sync-token/></sync-collection>";
        assert_eq!(xml_element_text(self_closed, "sync-token"), None);
        assert_eq!(xml_element_text(doc, "prop"), None);
    }

    #[test]
    fn xml_tree_parser_reads_structure_attrs_and_text() {
        // The L-127 parser: nesting, attributes (either quote
        // style), self-closing elements, entity-unescaped text,
        // and a prolog + comment skipped.
        let doc = "<?xml version=\"1.0\"?><!-- c --><C:calendar-query xmlns:C='urn:x'><D:prop><D:getetag/><C:calendar-data/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name='VEVENT'><C:time-range start=\"20270301T000000Z\" end=\"20270401T000000Z\"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>";
        let root = parse_xml(doc).expect("well-formed document parses");
        assert_eq!(root.name, "calendar-query");
        let filter = root.child("filter").expect("filter child");
        let top = filter.child("comp-filter").expect("VCALENDAR comp-filter");
        assert_eq!(top.attr("name"), Some("VCALENDAR"));
        let vevent = top.child("comp-filter").expect("VEVENT comp-filter");
        let range = vevent.child("time-range").expect("time-range");
        assert_eq!(range.attr("start"), Some("20270301T000000Z"));
        // Text is unescaped exactly once (&amp; last, as always).
        let text_doc = "<A>x &amp; y &lt;z&gt;</A>";
        assert_eq!(parse_xml(text_doc).unwrap().text, "x & y <z>");
        // Malformed documents are errors, never partial reads:
        // mismatched close, unclosed element, stray text, two
        // roots, a bad attribute.
        assert!(parse_xml("<A><B></A></B>").is_err());
        assert!(parse_xml("<A><B></B>").is_err());
        assert!(parse_xml("stray<A/>").is_err());
        assert!(parse_xml("<A/><B/>").is_err());
        assert!(parse_xml("<A x=1/>").is_err());
        assert!(parse_xml("").is_err());
    }

    #[test]
    fn utc_datetime_parser_is_strict() {
        // 2027-03-01T10:00:00Z — the caldav_flow START constant.
        assert_eq!(parse_utc_datetime("20270301T100000Z"), Some(1_803_895_200));
        assert_eq!(parse_utc_datetime("20240229T000000Z"), Some(1_709_164_800));
        // Not a leap year, not a real month, not the shape.
        assert_eq!(parse_utc_datetime("20270229T000000Z"), None);
        assert_eq!(parse_utc_datetime("20271301T000000Z"), None);
        assert_eq!(parse_utc_datetime("20270301T240000Z"), None);
        assert_eq!(parse_utc_datetime("2027-03-01T10:00:00Z"), None);
        assert_eq!(parse_utc_datetime("20270301T100000"), None);
    }

    #[test]
    fn calendar_filter_time_range_uses_core_expand() {
        // A weekly master: occurrences Mar 1 / 8 / 15 / 22 2027,
        // with Mar 8 removed by EXDATE. A time-range query is
        // the core expand overlap test and nothing else.
        let rec = Recurrence::parse_rrule("FREQ=WEEKLY;COUNT=4").unwrap();
        let event = Event {
            id: EventId("e-q".to_string()),
            calendar_id: CalendarId("cal-1".to_string()),
            title: "Weekly Sync".to_string(),
            start: 1_803_895_200,
            end: 1_803_898_800,
            all_day: false,
            timezone: "UTC".to_string(),
            location: None,
            description: None,
            recurrence: Some(rec),
            exdates: vec![1_804_500_000],
            reminders: Vec::new(),
            attendees: Vec::new(),
            attachments: Vec::new(),
            status: EventStatus::Confirmed,
            overrides: Vec::new(),
            created_at: 0,
            updated_at: 0,
        };
        let query = |range: &str| -> CalVEventFilter {
            let doc = format!(
                "<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">{range}</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"
            );
            let root = parse_xml(&doc).unwrap();
            parse_calendar_filter(&root).unwrap().unwrap().remove(0)
        };
        // The Mar 15 occurrence overlaps this window.
        let f = query("<C:time-range start=\"20270314T000000Z\" end=\"20270316T000000Z\"/>");
        assert!(cal_vevent_matches(&event, &f));
        // The only occurrence in this window is the EXDATEd one.
        let f = query("<C:time-range start=\"20270307T000000Z\" end=\"20270309T000000Z\"/>");
        assert!(!cal_vevent_matches(&event, &f));
        // After the series ends (COUNT=4), nothing overlaps.
        let f = query("<C:time-range start=\"20270501T000000Z\" end=\"20270601T000000Z\"/>");
        assert!(!cal_vevent_matches(&event, &f));
        // A bad date-time and an inverted range are valid-filter
        // refusals at parse time.
        let bad = "<C:calendar-query xmlns:C=\"urn:x\"><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:time-range start=\"soon\" end=\"20270316T000000Z\"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>";
        assert!(matches!(
            parse_calendar_filter(&parse_xml(bad).unwrap()),
            Err(FilterError::Valid)
        ));
        // A text-match on DTSTART is well-formed but outside the
        // subset: unsupported-filter, never an approximation.
        let dt = "<C:calendar-query xmlns:C=\"urn:x\"><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:prop-filter name=\"DTSTART\"><C:text-match>2027</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>";
        assert!(matches!(
            parse_calendar_filter(&parse_xml(dt).unwrap()),
            Err(FilterError::Unsupported)
        ));
    }

    #[test]
    fn utc_datetime_format_round_trips_the_parser() {
        // The VFREEBUSY renderer and the time-range parser are
        // exact inverses, including across a leap day and the
        // epoch boundary.
        for ts in [0i64, 1_803_895_200, 1_709_164_800, 1_893_456_000] {
            assert_eq!(parse_utc_datetime(&format_utc_datetime(ts)), Some(ts), "{ts}");
        }
        assert_eq!(format_utc_datetime(1_803_895_200), "20270301T100000Z");
    }

    #[test]
    fn vfreebusy_document_renders_the_core_intervals_verbatim() {
        // Two merged core intervals in, two FREEBUSY properties
        // out — the DAV layer adds the wrapper (UID minted by
        // the caller, DTSTAMP, the queried window) and nothing
        // else: no re-merge, no extra interval, BUSY only (the
        // core model has no transparency concept to render).
        let busy = vec![
            il_calendar_core::BusyInterval { start: 1_803_895_200, end: 1_803_902_400 },
            il_calendar_core::BusyInterval { start: 1_803_913_200, end: 1_803_916_800 },
        ];
        let doc = vfreebusy_document(1_803_859_200, 1_805_500_800, &busy, "uid-1", 1_800_000_000);
        assert!(doc.starts_with("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"), "{doc}");
        assert!(doc.contains("BEGIN:VFREEBUSY\r\nUID:uid-1\r\n"), "{doc}");
        assert!(doc.contains("DTSTAMP:20270115T080000Z\r\n"), "{doc}");
        assert!(doc.contains("DTSTART:20270301T000000Z\r\nDTEND:20270320T000000Z\r\n"), "{doc}");
        assert!(
            doc.contains("FREEBUSY;FBTYPE=BUSY:20270301T100000Z/20270301T120000Z\r\n"),
            "{doc}"
        );
        assert!(
            doc.contains("FREEBUSY;FBTYPE=BUSY:20270301T150000Z/20270301T160000Z\r\n"),
            "{doc}"
        );
        assert_eq!(doc.matches("FREEBUSY;FBTYPE=BUSY:").count(), 2, "{doc}");
        assert!(!doc.contains("BUSY-TENTATIVE") && !doc.contains("BUSY-UNAVAILABLE"), "{doc}");
        assert!(doc.ends_with("END:VFREEBUSY\r\nEND:VCALENDAR\r\n"), "{doc}");
        // An empty busy set is a VFREEBUSY with no FREEBUSY lines.
        let empty = vfreebusy_document(0, 3_600, &[], "uid-2", 0);
        assert!(!empty.contains("FREEBUSY;"), "{empty}");
        assert!(empty.contains("BEGIN:VFREEBUSY\r\n"), "{empty}");
    }

    #[test]
    fn discovery_responses_derive_the_principal_from_the_identity() {
        // The principal href is a pure function of the
        // authenticated identity — there is no other input.
        assert_eq!(principal_href("owner-1"), "/principals/owner-1/");
        let principal = dav_principal_response("alice & co");
        assert!(principal.contains("<D:href>/principals/alice &amp; co/</D:href>"), "{principal}");
        assert!(principal.contains("<D:resourcetype><D:principal/></D:resourcetype>"), "{principal}");
        assert!(principal.contains("<C:calendar-home-set><D:href>/caldav/</D:href></C:calendar-home-set>"), "{principal}");
        assert!(principal.contains("<D:current-user-principal>"), "{principal}");
        let root = dav_root_response("/", "owner-1", "Interstitium Calendar");
        assert!(root.contains("<D:href>/</D:href>"), "{root}");
        assert!(
            root.contains("<D:current-user-principal><D:href>/principals/owner-1/</D:href></D:current-user-principal>"),
            "{root}"
        );
        // Discovery is not a REPORT: neither response advertises
        // a supported-report-set.
        assert!(!principal.contains("supported-report"), "{principal}");
        assert!(!root.contains("supported-report"), "{root}");
    }

    #[test]
    fn persisted_changes_since_mirrors_the_core() {
        // The core contract, run on a real core store: the kind
        // sequence and token space the service log must replicate.
        let mut core = CalendarStore::new();
        let cal = core.create_calendar("owner-1", "Core", None, "UTC", 10).unwrap();
        let mut draft = EventDraft::new(cal.clone(), "Core Event", 100, 200);
        let ev = core.create_event(draft.clone(), 11).unwrap();
        draft.title = "Core Event v2".to_string();
        core.replace_event(&ev, None, draft, 12).unwrap();
        core.delete_event(&ev, None, 13).unwrap();
        let core_page = core.changes_since(&cal, 0).unwrap();
        let core_kinds: Vec<ChangeKind> = core_page.changes.iter().map(|c| c.kind).collect();
        assert_eq!(
            core_kinds,
            vec![
                ChangeKind::CalendarCreated,
                ChangeKind::EventCreated,
                ChangeKind::EventUpdated,
                ChangeKind::EventDeleted,
            ]
        );

        // The same operations through the service's persisted log.
        let mut data = StoreData::default();
        log_change(&mut data, "c-1", None, ChangeKind::CalendarCreated, None);
        log_change(&mut data, "c-1", Some("e-1"), ChangeKind::EventCreated, Some("\"e1\"".into()));
        log_change(&mut data, "c-2", Some("e-9"), ChangeKind::EventCreated, Some("\"e9\"".into()));
        log_change(&mut data, "c-1", Some("e-1"), ChangeKind::EventUpdated, Some("\"e2\"".into()));
        log_change(&mut data, "c-1", Some("e-1"), ChangeKind::EventDeleted, Some("\"e2\"".into()));
        // Token 0 = the calendar's whole retained log, filtered —
        // the same kinds, in the same order, as the core's.
        let full = store_changes_since(&data, "c-1", 0).unwrap();
        let kinds: Vec<ChangeKind> = full.changes.iter().map(|c| c.kind).collect();
        assert_eq!(kinds, core_kinds);
        assert_eq!(full.new_token, 5);
        assert_eq!(full.changes[3].etag.as_deref(), Some("\"e2\""));
        // A mid-log token returns only what follows it.
        let delta = store_changes_since(&data, "c-1", 3).unwrap();
        assert_eq!(delta.changes.len(), 2);
        assert_eq!(delta.changes[1].kind, ChangeKind::EventDeleted);
        // The current token returns an empty delta at the same token.
        let none = store_changes_since(&data, "c-1", 5).unwrap();
        assert!(none.changes.is_empty());
        assert_eq!(none.new_token, 5);
        // A token ahead of the log is the core's typed error.
        assert_eq!(
            store_changes_since(&data, "c-1", 6),
            Err(CalendarError::InvalidSyncToken)
        );
        // The log round-trips through the persisted JSON form —
        // sync state survives the store file exactly.
        let text = serde_json::to_string(&data).unwrap();
        let back: StoreData = serde_json::from_str(&text).unwrap();
        assert_eq!(back.sync_seq, 5);
        assert_eq!(back.change_log.len(), 5);
        // And a pre-CalDAV store file (no sync fields at all)
        // loads as an empty log at token 0.
        let legacy: StoreData = serde_json::from_str(
            "{\"calendars\":{},\"events\":{},\"acl\":[],\"subscription_links\":[]}",
        )
        .unwrap();
        assert_eq!(legacy.sync_seq, 0);
        assert!(legacy.change_log.is_empty());
    }

    #[test]
    fn pre_lane_event_json_loads_with_no_attachments() {
        // C-9 serde-default (the contacts L-119 anniversary
        // precedent): an event record persisted before the
        // attachments field existed — the exact JSON shape the
        // pre-lane service wrote — loads with no attachments,
        // in the core record and in this service's store file.
        let legacy_event = "{\"id\":\"e-old\",\"calendar_id\":\"c-1\",\"title\":\"Old\",\"start\":100,\"end\":200,\"all_day\":false,\"timezone\":\"UTC\",\"location\":null,\"description\":null,\"recurrence\":null,\"exdates\":[],\"reminders\":[],\"attendees\":[],\"status\":\"confirmed\",\"created_at\":1,\"updated_at\":2}";
        let event: Event = serde_json::from_str(legacy_event).unwrap();
        assert!(event.attachments.is_empty());
        // A current record round-trips its attachments verbatim.
        let mut current = event.clone();
        current.attachments = vec![Attachment {
            filename: "agenda.pdf".to_string(),
            content_type: Some("application/pdf".to_string()),
            reference: "drive:node-1".to_string(),
            size_bytes: Some(42),
        }];
        let text = serde_json::to_string(&current).unwrap();
        let back: Event = serde_json::from_str(&text).unwrap();
        assert_eq!(back.attachments, current.attachments);
        // The whole persisted store, legacy-shaped, loads too.
        let legacy_store = format!(
            "{{\"calendars\":{{}},\"events\":{{\"e-old\":{legacy_event}}},\"acl\":[]}}"
        );
        let data: StoreData = serde_json::from_str(&legacy_store).unwrap();
        assert!(data.events["e-old"].attachments.is_empty());
    }

    #[test]
    fn pre_lane_store_loads_with_no_scheduling_state() {
        // L-135 serde-defaults: a store written before invitations
        // existed (no invitations / invitation_seq / reply_audit
        // fields at all) loads with empty scheduling state.
        let legacy_store = "{\"calendars\":{},\"events\":{},\"acl\":[],\"subscription_links\":[]}";
        let data: StoreData = serde_json::from_str(legacy_store).unwrap();
        assert!(data.invitations.is_empty());
        assert!(data.invitation_seq.is_empty());
        assert!(data.reply_audit.is_empty());
        // And a current store round-trips its scheduling state.
        let mut current = StoreData::default();
        let seq = invitation_seq_create(&mut current, "e-1");
        assert_eq!(seq, 0);
        assert_eq!(invitation_seq_next(&mut current, "e-1"), 1);
        // A pre-lane event (no counter) issues 0 on first use.
        assert_eq!(invitation_seq_next(&mut current, "e-old"), 0);
        let text = serde_json::to_string(&current).unwrap();
        let back: StoreData = serde_json::from_str(&text).unwrap();
        assert_eq!(back.invitation_seq["e-1"], 1);
    }

    #[test]
    fn pre_lane_store_loads_with_no_inbox_state() {
        // L-137 serde-default: a store written before the
        // scheduling inbox existed (no schedule_inbox field at
        // all) loads with an empty inbox, and a current store
        // round-trips its deposits.
        let legacy_store = "{\"calendars\":{},\"events\":{},\"acl\":[],\"subscription_links\":[]}";
        let data: StoreData = serde_json::from_str(legacy_store).unwrap();
        assert!(data.schedule_inbox.is_empty());
        let mut current = StoreData::default();
        current.schedule_inbox.push(ScheduleInboxItem {
            id: "in-1".to_string(),
            recipient: "carol@example.com".to_string(),
            originator: "organizer@example.com".to_string(),
            calendar_id: "c-1".to_string(),
            event_id: "e-1".to_string(),
            method: "REQUEST".to_string(),
            sequence: 0,
            summary: "Planning".to_string(),
            ics: "BEGIN:VCALENDAR\r\n".to_string(),
            received_at: 7,
        });
        let text = serde_json::to_string(&current).unwrap();
        let back: StoreData = serde_json::from_str(&text).unwrap();
        assert_eq!(back.schedule_inbox.len(), 1);
        assert_eq!(back.schedule_inbox[0].recipient, "carol@example.com");
        assert_eq!(back.schedule_inbox[0].method, "REQUEST");
    }

    #[test]
    fn scheduling_address_normalization_and_local_recognition() {
        // Lane L-137: the one normalization — trim + strip a
        // mailto: prefix (any case); identities otherwise
        // compare verbatim, so case differences stay different.
        assert_eq!(normalize_cua("mailto:carol@example.com"), "carol@example.com");
        assert_eq!(normalize_cua("  MAILTO:carol@example.com "), "carol@example.com");
        assert_eq!(normalize_cua("carol@example.com"), "carol@example.com");
        assert_eq!(normalize_cua("mailto:"), "");
        assert_ne!(normalize_cua("Carol@Example.com"), "carol@example.com");
        // A recipient href re-adds mailto: only for an
        // email-shaped address.
        assert_eq!(recipient_href("carol@example.com"), "mailto:carol@example.com");
        assert_eq!(recipient_href("alice"), "alice");
        // Local recognition: auth-map identities, calendar
        // owners and ACL principals are this service's users;
        // anyone else is not.
        let config = CalendarConfig::with_auth(ServiceAuth::new(
            &[("tok-x", "auth-user")],
            None,
        ));
        let mut data = StoreData::default();
        data.calendars.insert(
            "c-1".to_string(),
            StoredCalendar {
                calendar: Calendar {
                    id: CalendarId("c-1".to_string()),
                    owner: "owner-1".to_string(),
                    name: "Cal".to_string(),
                    color: None,
                    timezone: "UTC".to_string(),
                },
                visibility: Visibility::Private,
            },
        );
        data.acl.push(CalendarAclEntry {
            calendar: CalendarId("c-1".to_string()),
            principal: "grantee-1".to_string(),
            role: CalRole::Viewer,
        });
        assert!(is_local_recipient(&data, &config, "auth-user"));
        assert!(is_local_recipient(&data, &config, "owner-1"));
        assert!(is_local_recipient(&data, &config, "grantee-1"));
        assert!(!is_local_recipient(&data, &config, "bob@external.example"));
    }

    #[test]
    fn schedule_response_document_reports_each_recipient_truthfully() {
        // Lane L-137: one response element per recipient, in
        // order, each carrying ITS OWN status — the mixed case
        // (local success beside non-local not_wired) differs
        // per recipient, and the XML escaping is the DAV
        // layer's.
        let local = InvitationDelivery {
            id: "d-1".to_string(),
            calendar_id: "c-1".to_string(),
            event_id: "e-1".to_string(),
            attendee: "carol@example.com".to_string(),
            method: "REQUEST".to_string(),
            sequence: 0,
            outcome: INVITATION_DELIVERED_LOCAL.to_string(),
            organizer: "organizer@example.com".to_string(),
            mail_adapter: None,
            last_error: None,
            ics: String::new(),
            created_at: 0,
        };
        let (status, desc) = schedule_status_for_delivery(&local);
        assert_eq!(status, "2.0;Success");
        assert!(desc.contains("scheduling inbox"), "{desc}");
        let mut unwired = local.clone();
        unwired.outcome = INVITATION_NOT_WIRED.to_string();
        let (status, desc) = schedule_status_for_delivery(&unwired);
        assert_eq!(status, "5.2;Not delivered");
        assert!(desc.contains("not_wired"), "{desc}");
        let mut failed = local.clone();
        failed.outcome = INVITATION_ADAPTER_ERROR.to_string();
        failed.last_error = Some("boom & bust".to_string());
        let (status, desc) = schedule_status_for_delivery(&failed);
        assert_eq!(status, "5.1;Not delivered");
        assert!(desc.contains("boom & bust"), "{desc}");
        let doc = schedule_response_document(&[
            ("carol@example.com".to_string(), "2.0;Success".to_string(), "delivered".to_string()),
            ("bob@external.example".to_string(), "5.2;Not delivered".to_string(), "no route".to_string()),
        ]);
        assert!(doc.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:schedule-response"), "{doc}");
        assert_eq!(doc.matches("<C:response>").count(), 2, "{doc}");
        assert!(doc.contains("<C:recipient><D:href>mailto:carol@example.com</D:href></C:recipient>"), "{doc}");
        assert!(doc.contains("<C:request-status>5.2;Not delivered</C:request-status>"), "{doc}");
        // A REPLY refusal maps by its typed code.
        assert_eq!(schedule_status_for_reply_refusal("attendee_not_found"), "3.7;Invalid Calendar User");
        assert_eq!(schedule_status_for_reply_refusal("stale_sequence"), "5.3;Not delivered");
    }

    #[test]
    fn itip_sequence_extraction_reads_only_the_envelope_line() {
        let doc = "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:e-1\r\nSEQUENCE:7\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert_eq!(extract_itip_sequence(doc), Some(7));
        // A folded SEQUENCE line unfolds before reading.
        let folded = "BEGIN:VEVENT\r\nSEQUENCE:1\r\n 2\r\nEND:VEVENT\r\n";
        assert_eq!(extract_itip_sequence(folded), Some(12));
        // No SEQUENCE (or an unparseable one) is None, never a guess.
        assert_eq!(extract_itip_sequence("BEGIN:VEVENT\r\nUID:e-1\r\n"), None);
        assert_eq!(extract_itip_sequence("SEQUENCE:soon\r\n"), None);
    }

    #[test]
    fn recurrence_shape_parsing_and_shaped_rendering() {
        // Lane L-136: the expand / limit-recurrence-set parsing
        // discipline and the shaped rendering contract, at unit
        // level (the HTTP pins live in dav_expand_flow.rs).
        let shape_of = |inner: &str| {
            let doc = format!(
                "<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:D=\"DAV:\"><D:prop><C:calendar-data>{inner}</C:calendar-data></D:prop></C:calendar-query>"
            );
            parse_recurrence_shape(&parse_xml(&doc).unwrap())
        };
        // No calendar-data shaping at all: the master shape.
        let plain = shape_of("").unwrap();
        assert!(plain.is_master());
        // A well-formed expand range parses to unix seconds
        // (2027-03-01 / 2027-04-01 UTC).
        let exp = shape_of(
            "<C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/>",
        )
        .unwrap();
        assert_eq!(exp.expand, Some((1_803_859_200, 1_806_537_600)));
        assert_eq!(exp.limit, None);
        // Both elements together parse (the intersection rule).
        let both = shape_of(
            "<C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/><C:limit-recurrence-set start=\"20270310T000000Z\" end=\"20270320T000000Z\"/>",
        )
        .unwrap();
        assert!(both.expand.is_some() && both.limit.is_some());
        // The RFC's range discipline: a missing attribute, a bad
        // date-time, an inverted range, and a duplicated element
        // are all valid-filter, never a guessed window.
        for bad in [
            "<C:expand end=\"20270401T000000Z\"/>",
            "<C:expand start=\"20270301T000000Z\"/>",
            "<C:expand start=\"soon\" end=\"20270401T000000Z\"/>",
            "<C:expand start=\"20270401T000000Z\" end=\"20270301T000000Z\"/>",
            "<C:limit-recurrence-set start=\"20270301T000000Z\" end=\"20270301T000000Z\"/>",
            "<C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/><C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/>",
        ] {
            assert!(
                matches!(shape_of(bad), Err(FilterError::Valid)),
                "{bad}"
            );
        }

        // Shaped rendering over the L-127 unit fixture's shape:
        // a weekly master, Mar 1 2027 10:00 UTC, COUNT=4, with
        // Mar 8 EXDATEd.
        let calendar = Calendar {
            id: CalendarId("cal-1".to_string()),
            owner: "owner-1".to_string(),
            name: "Shape Cal".to_string(),
            color: None,
            timezone: "UTC".to_string(),
        };
        let event = Event {
            id: EventId("e-sh".to_string()),
            calendar_id: CalendarId("cal-1".to_string()),
            title: "Weekly Sync".to_string(),
            start: 1_803_895_200,
            end: 1_803_898_800,
            all_day: false,
            timezone: "UTC".to_string(),
            location: None,
            description: None,
            recurrence: Some(Recurrence::parse_rrule("FREQ=WEEKLY;COUNT=4").unwrap()),
            exdates: vec![1_804_500_000],
            reminders: Vec::new(),
            attendees: Vec::new(),
            attachments: Vec::new(),
            status: EventStatus::Confirmed,
            overrides: Vec::new(),
            created_at: 0,
            updated_at: 0,
        };
        let data = |shape: &RecurrenceShape| match shaped_event_ics(&calendar, &event, shape) {
            Ok(ShapeOutcome::Data(ics)) => Some(ics),
            Ok(ShapeOutcome::Excluded) => None,
            Err(resp) => panic!("typed error: {}", resp.body),
        };
        // Expand over March: three instances (Mar 8 EXDATEd),
        // no master properties of recurrence.
        let ics = data(&exp).expect("instances render");
        assert_eq!(ics.matches("BEGIN:VEVENT").count(), 3, "{ics}");
        assert!(ics.contains("RECURRENCE-ID:20270315T100000Z"), "{ics}");
        assert!(!ics.contains("RRULE") && !ics.contains("EXDATE"), "{ics}");
        // Limit-only, intersecting: the whole master, verbatim.
        let limit_hit = RecurrenceShape {
            expand: None,
            limit: Some((1_804_204_800, 1_805_500_800)),
        };
        let ics = data(&limit_hit).expect("master renders");
        assert_eq!(ics.matches("BEGIN:VEVENT").count(), 1, "{ics}");
        assert!(ics.contains("RRULE:FREQ=WEEKLY;COUNT=4"), "{ics}");
        // Limit-only over the EXDATEd week only: excluded.
        let limit_miss = RecurrenceShape {
            expand: None,
            limit: Some((1_804_377_600, 1_804_550_400)),
        };
        assert!(data(&limit_miss).is_none());
        // Expand ∩ limit: only the Mar 15 instance survives.
        let ics = data(&both).expect("clipped instances render");
        assert_eq!(ics.matches("BEGIN:VEVENT").count(), 1, "{ics}");
        assert!(ics.contains("RECURRENCE-ID:20270315T100000Z"), "{ics}");
    }

    #[test]
    fn single_event_ics_round_trips_the_master_byte_stable() {
        // A recurring master: RRULE + EXDATEs + a reminder + an
        // attendee, with special characters in the text fields.
        let calendar = Calendar {
            id: CalendarId("cal-1".to_string()),
            owner: "owner-1".to_string(),
            name: "Round & Trip <Cal>".to_string(),
            color: None,
            timezone: "UTC".to_string(),
        };
        let rec = Recurrence::parse_rrule("FREQ=WEEKLY;COUNT=4;BYDAY=MO").unwrap();
        let event = Event {
            id: EventId("e-rec".to_string()),
            calendar_id: calendar.id.clone(),
            title: "Weekly, Sync; Review".to_string(),
            start: 1_803_895_200,
            end: 1_803_898_800,
            all_day: false,
            timezone: "UTC".to_string(),
            location: Some("Room 1".to_string()),
            description: Some("Line one\nLine two".to_string()),
            recurrence: Some(rec),
            exdates: vec![1_804_500_000],
            reminders: vec![Reminder { offset_seconds: 900 }],
            attendees: vec![Attendee {
                email: "alice@example.com".to_string(),
                status: AttendeeStatus::Accepted,
            }],
            attachments: Vec::new(),
            status: EventStatus::Confirmed,
            overrides: Vec::new(),
            created_at: 1_798_761_600,
            updated_at: 1_798_761_600,
        };
        let ics = single_event_ics(&calendar, &event);
        // Exactly one VEVENT, carrying the master rule verbatim —
        // never an expansion.
        assert_eq!(ics.matches("BEGIN:VEVENT").count(), 1);
        assert!(ics.contains("RRULE:FREQ=WEEKLY;COUNT=4;BYDAY=MO\r\n"), "{ics}");
        assert!(ics.contains("EXDATE:20270308T100000Z\r\n"), "{ics}");
        assert!(ics.contains("UID:e-rec\r\n"), "{ics}");
        // The PUT path: the core parser reads the document back
        // as exactly one imported event whose draft carries the
        // master's fields.
        let report = parse_ics(&ics, &calendar.id).unwrap();
        assert_eq!(report.imported.len(), 1);
        assert!(report.rejected.is_empty());
        let imported = &report.imported[0];
        assert_eq!(imported.foreign_uid.as_deref(), Some("e-rec"));
        let draft = &imported.draft;
        assert_eq!(draft.title, event.title);
        assert_eq!(draft.start, event.start);
        assert_eq!(draft.end, event.end);
        assert_eq!(draft.recurrence, event.recurrence);
        assert_eq!(draft.exdates, event.exdates);
        assert_eq!(draft.reminders, event.reminders);
        assert_eq!(draft.attendees, event.attendees);
        assert_eq!(draft.location, event.location);
        assert_eq!(draft.description, event.description);
        // Rebuilding the event from that draft (same id, same
        // stamps) serializes to the IDENTICAL bytes: the round
        // trip is byte-stable on every field the serializer
        // carries.
        let rebuilt = Event {
            id: event.id.clone(),
            calendar_id: draft.calendar_id.clone(),
            title: draft.title.clone(),
            start: draft.start,
            end: draft.end,
            all_day: draft.all_day,
            timezone: draft.timezone.clone(),
            location: draft.location.clone(),
            description: draft.description.clone(),
            recurrence: draft.recurrence.clone(),
            exdates: draft.exdates.clone(),
            reminders: draft.reminders.clone(),
            attendees: draft.attendees.clone(),
            attachments: draft.attachments.clone(),
            status: draft.status,
            // L-147: the rebuilt event carries the draft's
            // overrides too — the round trip is byte-stable on
            // detached components as on every other field.
            overrides: draft.overrides.clone(),
            created_at: event.created_at,
            updated_at: event.updated_at,
        };
        assert_eq!(single_event_ics(&calendar, &rebuilt), ics);
        assert_eq!(event_etag(&rebuilt), event_etag(&event));
    }
}
