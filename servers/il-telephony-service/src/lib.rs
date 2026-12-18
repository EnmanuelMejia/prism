//! `il-telephony-service` — Interstitium Phone telephony service layer
//! over `il-carrier-core` (spec §2.12 G-CM1 + §2.13). This slice exposes
//! the carrier-facing telephony behavior the core already governs:
//!
//! - **Call routing (CM-1 exposure)** — `POST /api/v1/calls/route`
//!   {tenant, from, to} runs the carrier-core routing engine (configured
//!   priority + least cost among healthy trunks, health-probe failover)
//!   and returns the [`RouteDecision`] — trunk carrier, priority, route
//!   cost, and the STIR/SHAKEN attestation granted by
//!   [`il_carrier_core::attest`] — as JSON. A call no healthy trunk can
//!   A-attest is refused with a typed 403, never silently downgraded
//!   (spec §2.13 attestation guard).
//! - **Number inventory (CM-22 exposure)** — `POST /api/v1/numbers`
//!   assigns a DID through the canonical [`NumberRegistry`] (a DID is
//!   assigned exactly once, globally: double-assign -> 409, including
//!   across tenants); `GET /api/v1/numbers?tenant=` lists ONLY that
//!   tenant's numbers — inventories never leak across tenants.
//! - **Verified caller IDs (§2.13 guard input (b))** — `POST
//!   /api/v1/verified-caller-ids` registers a carrier-verified caller ID
//!   for a tenant, the second way `attest()` grants A.
//! - **Trunk health (routing-engine probe input)** — `POST
//!   /api/v1/trunks/health` records a carrier trunk healthy/unhealthy;
//!   the next route decision fails over automatically.
//! - **CM-2 honesty note** — the endpoints above do not
//!   themselves implement IVR menus (CM-2). That row is NOT claimed
//!   for this service: what exists here is only its substrate — a
//!   route decision carrying tenant + caller identity +
//!   attestation, which is what an attendant would key on. (Call
//!   recording, CM-8, is claimed below only as a control plane —
//!   lane L-46 — never as a media fork.) CM-7 transcription IS
//!   claimed below (lane L-73), but only as a record + adapter-
//!   ingest path: no ASR pipeline exists in this service.
//!
//! - **Answering rules + call forwarding (CM-3, lane L-40)** —
//!   per-user rules keyed by tenant + user, matched by caller (any /
//!   exact / prefix / list) and by time (weekly windows in a fixed UTC
//!   offset, holiday dates closed all day — the same schedule
//!   semantics as `il-receptionist-service`'s CM-2 schedules, restated
//!   here because services do not depend on each other; IANA zones /
//!   DST remain a named remainder in both). The pure
//!   [`evaluate_rules`] function returns an [`AnsweringPlan`]: the
//!   first matching enabled rule by priority, expanded into ring legs
//!   — simultaneous (all legs at offset 0) or sequential
//!   (find-me/follow-me: leg *i* at offset *i × ring timeout*) — or a
//!   forward / voicemail / reject disposition. CRUD at
//!   `/api/v1/answering-rules`, evaluation at
//!   `POST /api/v1/calls/answer-plan`. A plan is a *decision*: no leg
//!   is rung by this service, and a voicemail disposition is only a
//!   reference to a box owned by `il-receptionist-service` (CM-6) —
//!   no message is deposited here. No matching rule yields the typed
//!   `no_rule_matched` disposition with zero legs, never an invented
//!   default ring.
//! - **Call flip, park, pickup (CM-4, lane L-40)** — anchored-call
//!   control records at `/api/v1/anchored-calls`: a call is anchored
//!   in this service's store, its endpoints are legs, and flip is a
//!   leg swap on the record (old leg ended, new leg active, call
//!   stays active, `flip_count` increments). Park moves an active
//!   call to a per-tenant park slot (`park-1`, `park-2`, … — the
//!   lowest free slot) with its leg held; retrieve takes it back from
//!   any endpoint. Pickup groups (`/api/v1/pickup-groups`) name the
//!   endpoints that may pick up each other's *ringing* calls; pickup
//!   by a non-member is a typed 403. Illegal transitions (flip a
//!   parked call, park a ringing call, pick up an active call, …)
//!   are typed 409s. HONESTY: these are control-plane state
//!   transitions over call records *reported* to this service — the
//!   media seam is NOT wired (every record carries
//!   `"media_seam": "not_wired"`), so no real call is moved, held,
//!   or bridged by this service today, and no record is ever
//!   reported connected on media the seam did not confirm.
//!
//! - **Call queues (CM-5, lane L-56)** — tenant-scoped queue
//!   records at `/api/v1/call-queues` {member user/extension list,
//!   ring strategy Simultaneous / Rotating / LongestIdle, greeting
//!   ref + hold music/message refs (Garage-held media prompt refs
//!   only), position/wait announcement settings, max wait, average
//!   handle time, overflow disposition — voicemail / forward /
//!   reject / AI receptionist (CM-18)}. Per-member availability +
//!   last-call-completed state is fed through an authenticated
//!   adapter endpoint (`.../member-state`); no live presence is
//!   claimed (CM-14 presence lives in the messaging service and is
//!   NOT duplicated here). The pure [`evaluate_queue_ring_plan`]
//!   evaluator returns an ordered ring plan (simultaneous = all
//!   available at offset 0; rotating = start at the persisted
//!   cursor, which advances per plan; longest-idle = idle duration
//!   descending, member order as deterministic tiebreak) or the
//!   queue's overflow disposition when no member is available or
//!   the oldest waiting caller's max wait is exceeded. Queue
//!   entries at `.../entries` are control-plane records tied to
//!   anchored calls where an id is supplied; position is 1-based
//!   by enqueue order among waiting callers, estimated wait is a
//!   pure function of the queue's stated average handle time and
//!   is labelled an estimate computed from queue data, never
//!   measured. **Callback-from-queue** (row CM-5 as written) is a
//!   control-plane request record on an entry: the caller leaves
//!   the waiting list, a callback number is recorded, and no
//!   callback call is placed. HONESTY: the media seam is NOT
//!   wired — every queue / entry / plan record carries
//!   `"media_seam": "not_wired"`; nothing rings, no greeting or
//!   hold music plays, no position/wait announcement is spoken,
//!   and no overflow leg is executed. Plans are DECISIONS only.
//! - **Call recording — control plane (CM-8, lane L-46)** —
//!   ROW-vs-BRIEF MISMATCH, flagged plainly: the L-46 brief labelled
//!   this work "CM-13", but spec row CM-13 as written is *team
//!   messaging* (built in `il-messaging-service`). Call recording is
//!   spec row **CM-8** as written, and CM-8 is what is built here:
//!   per-tenant recording policies (scope tenant / DID / user /
//!   queue; mode `always` / `on_demand` / `never`;
//!   consent-announcement flag per Q-43; retention days; storage
//!   class/ref) at `/api/v1/recording-policies`, recording sessions
//!   tied to anchored calls at `/api/v1/recording-sessions`, a pure
//!   retention evaluation ([`retention_plan`] + `POST
//!   /api/v1/recording-retention/plan`) that returns a sweep *plan*
//!   only, and access-controlled listing/playback (tenant scope +
//!   role in {owner, admin, supervisor}). HONESTY: the media seam is
//!   NOT wired — every session carries `"media_seam": "not_wired"`
//!   and `capture_state: "not_captured"`, `duration_secs` and
//!   `storage_ref` stay null, no audio artifact exists or is ever
//!   claimed, playback is a seam response (no bytes), and retention
//!   deletion is a plan, never an execution (the object-store seam
//!   is typed not-wired in the plan response).
//! - **E911 location registry (CM-30, lane L-46)** — ROW-vs-BRIEF
//!   MISMATCH, flagged plainly: the L-46 brief labelled this work
//!   "CM-16", but spec row CM-16 as written is a *video-meetings
//!   pointer* that explicitly duplicates no build. E911 is spec row
//!   **CM-30** as written, and CM-30 is what is built here: a
//!   registered service location per DID (tenant-scoped; civic
//!   address fields; per-user/device fields per CM-30) at
//!   `/api/v1/e911-locations`, exactly-one-current-location per DID
//!   (a new registration supersedes the old, history is retained),
//!   a change audit trail at `/api/v1/e911-audit`, and a
//!   dispatchable-location read at `/api/v1/e911-dispatchable` for
//!   the emergency seam, including the location-update prompt flag
//!   (Q-41: a stale registration is nagged, never treated as
//!   set-and-forget). HONESTY: CM-30's carrier emergency *route* is
//!   PARTNER-GATED and not wired — no emergency call is placed or
//!   simulated by this service; the registry and its read path are
//!   the deliverable, exactly as the row scopes it ("the suite owns
//!   the data and the nagging; the carrier owns the route").
//!
//! - **E911 per-user/per-device registry + prompts + emergency
//!   read model (CM-30, lane L-97)** — extends the L-46 per-DID
//!   registry above (untouched): tenant-scoped registered service
//!   locations keyed by USER or DEVICE at
//!   `/api/v1/e911-service-locations` (civic address as DATA
//!   fields; verification state as a recorded state only —
//!   `ali_verification_performed: false` on every payload; site /
//!   extension / user linkage by reference, existence-checked
//!   against the CM-24 / CM-10 / CM-3+CM-5 stores when supplied).
//!   A subject with no registered location surfaces as an
//!   explicit `unregistered` state at
//!   `/api/v1/e911-registration-status`, never silently absent.
//!   Location-update prompt RECORDS (the nagging) at
//!   `/api/v1/e911-location-prompts` are derived PURELY by
//!   [`prompt_candidates`] over stored records + reported
//!   observations (no registered location / reported context
//!   changed / site assignment changed), with a pending ->
//!   acknowledged -> resolved lifecycle; delivery is a named
//!   not-wired seam, nothing is pushed. The emergency surface
//!   is a READ MODEL at `/api/v1/e911-emergency-location`
//!   ([`emergency_location_view`]): what registered location
//!   WOULD accompany an emergency call from a user/device, as
//!   data for the carrier leg. SAFETY: no emergency call is
//!   placed, routed, or simulated as placed by this service;
//!   every payload stamps `emergency_routing_seam: "not_wired"`
//!   and `routed: false`, and no carrier/ALI/PSAP integration
//!   exists or is implied.
//!
//! - **E911 store unification (CM-30, lane L-129)** — the two
//!   registries above are ONE store: [`E911RegistryRecord`]
//!   records in the single `e911_registry` vector, discriminated
//!   by `subject_kind` (`did` for the L-46 layer, `user` /
//!   `device` for the L-97 layer), sharing the civic-address
//!   fields, the version / history machinery, the change audit
//!   trail and the Q-41 staleness derivation. Both legacy API
//!   surfaces keep their paths and response shapes over the
//!   unified store. RESOLUTION RULE for the dispatchable read:
//!   an explicit current per-DID record wins for that DID; when
//!   no current per-DID record exists, the read falls back to
//!   the registered location of the DID's assigned user — the
//!   assignment being the CM-22 number registry's
//!   `assignee_user_id`, the only DID-to-subject assignment in
//!   this service's model (there is no DID-to-device assignment
//!   in the model, and none is invented). The per-subject
//!   emergency read model stays subject-exact, so the explicit
//!   unregistered state is never masked by a DID record.
//!   MIGRATION: persisted stores carrying the legacy
//!   `e911_locations` / `e911_service_locations` sections load
//!   into the unified vector at startup (see
//!   `Store::migrate_e911`); the legacy sections are
//!   load-time inputs only, never re-serialized, so a migrated
//!   store re-persists in unified shape and migration runs
//!   once. No emergency-side stamp changes: the routing seam
//!   stays not wired, and no call is placed, routed, or
//!   simulated as placed.
//!
//! - **Audio conferencing — control plane (CM-9, lane L-59)** —
//!   tenant-scoped conference bridges at `/api/v1/conferences`
//!   {bridge DID ref, host + participant PINs stored ONLY as salted
//!   SHA-256 digests (per-PIN random salt, `il_platform::session_hash`),
//!   max participants, scheduled window or ad-hoc, host-required flag,
//!   optional CM-8 recording-policy link by id}. PIN verification is
//!   a pure function with structural role separation; failed attempts
//!   are counted with a lockout threshold and a host PIN-unlock.
//!   Roster + host controls (mute / remove / lock / unlock / end) are
//!   STATE operations at `.../participants` and `.../lock` etc.:
//!   mute is a flag on the roster record (`mute_affects_audio:
//!   false`), a locked conference refuses new joins with a typed
//!   409, and the lifecycle is Scheduled -> Open -> Active -> Ended
//!   (ad-hoc starts Open; illegal transitions are typed 409s).
//!   HONESTY: the conference mixer is NOT wired — every record
//!   carries `"media_seam": "not_wired"` and `bridge_state:
//!   "not_wired_no_media"`, no audio is mixed, and no dial-in is
//!   actually reachable (the DID is a registry reference only).
//!
//! - **Analytics + reporting (CM-26, lane L-61)** — CDRs at
//!   `/api/v1/cdrs` created ONLY by finalizing an Ended anchored
//!   call (`POST /api/v1/anchored-calls/{id}/finalize-cdr`) or by
//!   adapter ingest (`POST /api/v1/cdrs`); tenant-scoped,
//!   self-describing dashboard payloads (API only, no UI) at
//!   `/api/v1/analytics/summary|queues|missed-calls|qos` built by
//!   pure aggregators over the persisted CDRs + queue entries;
//!   CM-21 AI flags join the CDR as reported data only. QoS is
//!   aggregated ONLY from adapter-reported qos blocks — unmeasured
//!   CDRs are counted and excluded, no MOS is synthesized.
//!   Scheduled report delivery (row CM-26) is built as schedule
//!   DEFINITIONS at `/api/v1/report-schedules`: delivery is NOT
//!   wired (`delivery_state: "not_delivered"`), no report is sent.
//!
//! - **Intercom / paging / busy-lamp field (CM-10, lane L-67)** —
//!   tenant-scoped endpoint-feature control plane over SIP-named
//!   features, with NO SIP stack and NO audio path: reported
//!   extension state at `/api/v1/extension-states` (adapter-fed,
//!   never live presence); one-way intercom session records at
//!   `/api/v1/intercom-sessions` (auto-answer as data only, typed
//!   dispositions from reported target state — target_busy /
//!   target_declined / not_delivered_no_endpoint — `audio_flowed:
//!   false` on every record); paging groups at
//!   `/api/v1/paging-groups` and page requests at
//!   `/api/v1/page-requests` fanning out to per-member
//!   delivery-state entries (a page is never reported heard); BLF
//!   subscription records at `/api/v1/blf-subscriptions` and a lamp
//!   read at `/api/v1/blf-lamps` whose state is a PURE derivation
//!   ([`derive_lamp_state`]: Idle | Ringing | InCall | Held) over
//!   the tenant's anchored calls + reported extension state, with
//!   inputs named (`derived_from`). HONESTY: no SIP
//!   SUBSCRIBE/NOTIFY exists (`"sip_subscribe_notify":
//!   "not_wired"` on every payload) and every record carries
//!   `"media_seam": "not_wired"` — the derivation and the records
//!   are the deliverable, exactly as the row's control plane
//!   scopes it.
//!
//! - **Voicemail (CM-6, lane L-70)** — tenant-scoped voicemail
//!   boxes at `/api/v1/voicemail-boxes` (personal = one owner
//!   extension; shared/department = a member-extension list),
//!   message records deposited at `.../messages` (state machine
//!   New / Heard / Saved / Trashed / Deleted via the pure
//!   [`vm_transition`]; deletion is two-step in the
//!   il-contacts-service K-7 style — Trashed is recoverable,
//!   Deleted is permanent and clears the audio pointer),
//!   per-state greeting records at `/api/v1/voicemail-greetings`
//!   (default / busy / no_answer / extended_absence; audio is a
//!   Garage pointer field only, never bytes), a
//!   voicemail-to-email delivery RECORD per deposit when the box
//!   enables it (`/api/v1/voicemail-deliveries`), message-waiting
//!   indication as a PURE derivation ([`derive_mwi`]: on iff the
//!   box holds >= 1 New message, inputs named) at
//!   `.../voicemail-boxes/{id}/mwi`, and visual voicemail as the
//!   list/get API itself (`/api/v1/visual-voicemail`) — metadata
//!   + state at service level, no audio, no app claimed.
//!   HONESTY: no media path exists — every record carries
//!   `"media_seam": "not_wired"` and `audio_available: false`;
//!   the row's Garage store and Stalwart Mail delivery are named
//!   seams (`garage_not_wired` / `mail_not_wired`), no mail is
//!   sent, and `duration_secs` exists only when an adapter
//!   reported it. Transcription (CM-7) is a SEPARATE row, built
//!   by lane L-73 below: `transcript_ref` starts null and resolves
//!   only when a CM-7 transcript for the message is ingested.
//!
//! - **Transcription (CM-7, lane L-73)** — tenant-scoped
//!   transcript records at `/api/v1/transcripts`, keyed to a
//!   subject: a CM-6 voicemail message or an anchored call.
//!   Segments carry a speaker label as data, start/end offsets
//!   ONLY when source-reported, and text stored VERBATIM as
//!   reported; language is reported data. Lifecycle is
//!   requested -> ingested / failed (typed failure reasons) via
//!   the pure [`transcript_transition`]. HONESTY CORE: no ASR
//!   engine exists in this service — every record carries
//!   `"asr_seam": "not_wired"` and `"engine": "none"`. A request
//!   creates a pending record that NEVER self-completes; text
//!   arrives ONLY through the explicit adapter-ingest endpoint
//!   (`.../ingest`), and nothing in this code generates, guesses
//!   or synthesizes transcript text. When a voicemail transcript
//!   is ingested, the CM-6 message's `transcript_ref` resolves to
//!   the transcript record in the same write, and the visual-
//!   voicemail payload (the row's "voicemail-to-text in the
//!   inbox", at service level) carries the ingested text. Call
//!   transcripts are the same store with subject = anchored call;
//!   CM-21 (a SEPARATE row, NOT built here — no summaries,
//!   sentiment or action items) and CM-26 consume these records
//!   as reported data elsewhere. Coverage is a PURE derivation
//!   ([`transcript_coverage`]) from segment offsets vs a
//!   source-reported duration only — never invented, and null
//!   when the reported data does not support it.
//!
//! - **AI call intelligence (CM-21, lane L-83)** — tenant-scoped
//!   call-intelligence records at `/api/v1/call-intelligence`,
//!   keyed to an anchored call (exactly one record per tenant +
//!   call; the subject must exist in the tenant, else a typed
//!   404). Each record holds analysis outputs AS REPORTED DATA:
//!   a summary stored verbatim with its reported source, action
//!   items (text + optional reported assignee / due fields as
//!   data), and topic / sentiment flags from CLOSED typed
//!   vocabularies ([`parse_topic_flag`] /
//!   [`parse_sentiment_flag`]). Analysis arrives ONLY through
//!   the explicit adapter-ingest endpoint
//!   (`.../ingest`); a record starts in `awaiting_analysis`
//!   and NEVER self-completes. HONESTY CORE: no LLM or analysis
//!   engine exists in this service — every payload carries
//!   `"analysis_seam": "not_wired"` and
//!   `"analysis_engine": "none"`; nothing is summarized,
//!   extracted or inferred by this code, a flag exists only if
//!   an adapter reported it, and sentiment is never computed
//!   from text here. Transcription itself is CM-7 and is NOT
//!   rebuilt here (a revision may carry a `transcript_ref` as
//!   reported data only). `analysis_mode` is reported data
//!   (`realtime` | `post_call`): realtime ingests APPEND as
//!   reported revisions (each revision stored, the latest
//!   marked current, history retained); post-call ingests are
//!   SINGLE-SHOT — a second post-call ingest for the same call
//!   is a typed 409 (`post_call_already_ingested`); there is
//!   no supersede rule. The anchored call's read payload gains
//!   an `intelligence` summary view ([`call_intelligence_view`]:
//!   `has_intelligence`, current revision ref, and flag counts
//!   derived PURELY by counting stored reported flags —
//!   derivation by counting stored data is allowed, deriving
//!   CONTENT is not). CM-26 is NOT modified: it already joins
//!   CM-21 flags as reported data by reference, and this
//!   build's join surface for CM-26 consumers is the stable
//!   record id plus the flags readable via the list/get API
//!   above; there is no cross-record mutation.
//!
//! - **Number porting (CM-23, lane L-86)** — tenant-scoped port
//!   orders at `/api/v1/port-orders` {direction `port_in` /
//!   `port_out`, the DID strings covered (the same DID strings as
//!   the CM-22 [`NumberRecord`] registry; `registry_ref` is a ref
//!   field linking an order to that registry — no parallel number
//!   store is created, and completing a port-in does NOT mint a
//!   registry entry, which remains CM-22's partner-gated
//!   provisioning), losing-carrier CSR data capture as
//!   tenant-supplied DATA fields, LOA state, a pure lifecycle
//!   ([`port_transition`]: draft -> submitted -> accepted ->
//!   scheduled -> completed, with rejection -> resubmission
//!   loops, cancellation from non-terminal states, and port_out
//!   mirrored on the same states), a scheduled cutover recorded
//!   as requested date/window data, and full status history}.
//!   The LOA gate is a pure transition rule: an order cannot
//!   advance from draft to submitted without a signed LOA.
//!   Rejection carries a carrier-reported reason VERBATIM as
//!   data; resubmission increments `attempt` and returns the
//!   order to submitted. HONESTY (Q-42): number porting is a
//!   carrier process, not a feature — no carrier API is called,
//!   carrier interactions arrive ONLY via the explicit
//!   status-ingest endpoint (`.../status-ingest`, adapter-reported
//!   events appended verbatim with their reported source), every
//!   payload carries `"carrier_seam": "not_wired"` and
//!   `"date_guarantee": "none_carrier_timeline"`, and a cutover
//!   date is `carrier_confirmed` ONLY when a carrier confirmation
//!   record has been ingested — otherwise it is merely
//!   `requested`. Nothing in this service promises or guarantees
//!   a port date.
//!
//! - **Multi-site (CM-24, lane L-89)** — tenant-scoped sites at
//!   `/api/v1/sites` {name, optional code, civic location as DATA
//!   fields only (no E911 fields — CM-30 owns the per-DID E911
//!   registry), per-site hours (weekly windows + holiday dates in
//!   a fixed UTC offset, the CM-3 schedule semantics over the
//!   shared `DayWindow` type), and a per-site attendant ref}.
//!   Resources join a site by REFERENCE through assignment
//!   records (`/api/v1/sites/{id}/assignments`): queues (CM-5),
//!   numbers (CM-22 registry DIDs), and port orders (CM-23) from
//!   this service's existing stores, users/extensions known to
//!   this service (CM-3 rule user ids / CM-5 queue members;
//!   CM-10 reported extensions / CM-6 served extensions), and
//!   CM-2 attendants BY REFERENCE ONLY (the attendant registry
//!   lives in `il-receptionist-service`; existence there is
//!   `not_verified_external_registry`, never claimed verified).
//!   Local kinds are existence-checked: a nonexistent resource
//!   is a typed 404 `resource_not_found`; a duplicate assignment
//!   is a typed 409. Site-scoped views (`.../view`), a reverse
//!   resource->sites query (`/api/v1/site-assignments`), and a
//!   location-based routing DECISION (`/api/v1/sites/
//!   route-lookup`: the site a DID is scoped to + its attendant
//!   ref + [`site_is_open`] at an instant) are reads over the
//!   assignment data. BRIEF-vs-ROW NOTE: the row as written
//!   scopes sites over CM-2/CM-5 configuration; the L-89 brief
//!   widened assignment to CM-22 numbers and CM-23 port orders
//!   as well — built as briefed over the existing stores (no
//!   parallel registry) and flagged here, not silently chosen.
//!   HONESTY: no PBX is provisioned and no carrier is contacted
//!   — every payload carries `"pbx_provisioning_seam":
//!   "not_wired"` and `"carrier_seam": "not_wired"`, the routing
//!   lookup is stamped `"routing_seam": "not_wired"` and
//!   executes no routing, and deleting a site deletes only the
//!   site + its assignment links, never the resources.
//!
//! - **Live monitoring (CM-27, lane L-94)** — the live-state
//!   FEED to the CM-25 console (CM-25 itself is a separate row,
//!   built by lane L-100 below): queue wallboards + a snapshot feed
//!   at `/api/v1/live-wallboards` and `/api/v1/live-feed`,
//!   derived PURELY from stored records (CM-3 anchored calls,
//!   CM-5 queues / entries / reported member states, CM-10
//!   reported extension states) — no real-time transport is
//!   invented (`freshness: "snapshot_from_stored_records"`,
//!   `transport_seam: "not_wired"`). Supervisor monitor /
//!   whisper / barge are POLICY-GATED control records: a
//!   per-tenant monitoring policy at
//!   `/api/v1/monitoring-policies` (modes enabled + allowed
//!   supervisors as data; no policy = all modes disabled) and
//!   monitor-session records over Active anchored calls at
//!   `/api/v1/monitor-sessions`; a tenant-disabled mode or an
//!   unlisted supervisor is a typed 403. HONESTY: no media
//!   plane exists — every session carries
//!   `"media_seam": "not_wired"` and `audio_heard: false`,
//!   `whisper_delivered: false`, `call_joined: false`; no
//!   record ever claims audio was heard, whispered, or joined.
//!   Device-status alerts are DERIVED records: a pure
//!   derivation ([`device_alert_candidates`]) over the CM-10
//!   reported-state history yields a candidate exactly when
//!   a device transitions into Unavailable
//!   (offline/unregistered), the derive endpoint materializes
//!   alert records idempotently (identity includes the
//!   per-device offline-episode index, so a same-second
//!   offline-recover-offline flap yields one alert per
//!   transition), alerts carry acknowledgement state, and
//!   delivery is a named seam (`delivery_seam: "not_wired"`,
//!   `delivery_state: "not_delivered"`) — nothing is pushed.
//!
//! - **Integrations model (CM-28, lane L-95)** — tenant-scoped
//!   app-directory entries at `/api/v1/integration-apps` +
//!   the directory read at `/api/v1/app-directory` {kind
//!   connector / widget / api_client, closed gallery category,
//!   capabilities as data, and a Q-37 verification state
//!   machine (draft -> built -> verified) enforced by the pure
//!   [`integration_transition`] rule: `verified` is reachable
//!   ONLY from `built` AND with recorded verification
//!   evidence — never auto-granted on creation, and
//!   `listed_as_integrated` is true only for verified
//!   entries}. Developer platform: API credential records as
//!   DATA under an app (`.../credentials`) — label, closed
//!   scope vocabulary, rate-limit posture as data; the
//!   credential reference is stored ONLY as its SHA-256 hash,
//!   and secret material is never generated, stored in
//!   plaintext, or returned. Webhooks: subscriptions at
//!   `/api/v1/webhook-subscriptions` (target URL as data,
//!   event kinds from a closed vocabulary drawn from this
//!   service's real stored events) and event records generated
//!   from stored state (`/api/v1/webhook-events/generate`);
//!   delivery is a named seam — every event carries
//!   `delivery_seam: "not_wired"` / `delivery_state:
//!   "not_delivered"` and NO outbound HTTP is performed.
//!   Embeddable widgets are directory entries of kind
//!   `widget` + configuration records at
//!   `/api/v1/widget-configs` only — no UI, no JS emitted.
//!
//! - **Security + compliance posture (CM-29, lane L-96)** —
//!   an append-only audit log in this service: the service's
//!   own mutating operations on the comms configuration it
//!   owns (queues, recording policies, port orders, sites,
//!   monitoring policies, integration apps, answering rules,
//!   conferences, voicemail boxes, and the CM-29 records
//!   themselves) append audit records (actor, action,
//!   resource, before/after, changed fields, timestamp) read
//!   at `/api/v1/audit-log`; audit records are immutable
//!   through the API (no create/update/delete endpoints —
//!   pinned by test), and the org activity log (E-9) is a
//!   named export seam (`org_activity_log_seam: "not_wired"`),
//!   not built here. Retention policies (per E-14) at
//!   `/api/v1/retention-policies`: per-tenant windows as data
//!   over recordings (CM-8) / messages (CM-6 voicemail) /
//!   transcripts (CM-7) with a pure past-retention evaluation
//!   and a DRY-RUN eligibility report at
//!   `POST /api/v1/retention/evaluate` — enforcement (actual
//!   deletion) is a named seam, never executed here.
//!   Transport posture records at `/api/v1/transport-postures`
//!   hold TLS/SRTP modes as DATA only: no TLS is terminated
//!   and no SRTP is negotiated by this service, and every
//!   payload is stamped `encryption_claim:
//!   "none_posture_data_only"` / `call_encrypted: false` — a
//!   posture never claims a call was encrypted. Identity
//!   posture at `/api/v1/identity-postures` holds
//!   sso_required / mfa_required as data naming the suite
//!   identity seam (G-O1 / E-6) — NOT an SSO implementation.
//!
//! - **Comms admin console surface (CM-25, lane L-100)** —
//!   the comms-specific API / model surface behind the org
//!   plane's admin console (G-O1, E-1): NO UI is built here
//!   (every payload stamps `console_plane:
//!   "org_plane_admin_console"` / `ui_seam:
//!   "not_wired_in_this_service"`). Aggregated admin read
//!   models at `/api/v1/console/overview|users|devices|
//!   call-flows|sites`, PURELY over this service's existing
//!   stores (users from CM-3 rules / CM-5 membership / CM-22
//!   assignments / CM-8 user-scoped policies / CM-25
//!   overrides; devices from CM-10 reported states plus
//!   membership/box/group extensions — unreported is never
//!   read as present; per-site settings from CM-24). Call
//!   flows surface CM-3 rules + CM-5 queues from this
//!   service and CM-2 attendants BY POINTER ONLY (the
//!   attendant registry lives in `il-receptionist-service`;
//!   existence `not_verified_external_registry`, never
//!   rebuilt here). Per-user feature toggles: tenant
//!   defaults + per-user overrides over a CLOSED vocabulary
//!   of features this service owns ([`COMMS_FEATURES`],
//!   each mapped to its owning row), combined by the pure
//!   [`effective_features`] derivation (override > tenant
//!   default > suite default enabled); a toggle is
//!   configuration data and changes no call behavior.
//!   Single-admin mode is a per-tenant console-mode RECORD
//!   (`multi_admin` | `single_admin`) at
//!   `/api/v1/console/mode` — the personal tenant's posture
//!   as data, stamped `posture_only: true` /
//!   `auth_model_changed: false`; no auth model is invented
//!   and this service's Bearer auth is unchanged.
//!
//! NOT claimed here: SIP registrar/call control media, IVR (CM-2),
//! team messaging (CM-13 — that row belongs to
//! `il-messaging-service`), video meetings (CM-16 — pointer row,
//! no build duplicated here).
//! D7 (telephony-core choice) stays open; this layer sits at the trunk
//! boundary exactly as §2.13 specifies.
//!
//! Auth + persistence follow the suite pattern (`il-platform` JSON
//! store; Bearer suite tokens via introspection and/or configured
//! service tokens — see `il-fax-service` for the shared rationale).

use il_carrier_core::{
    attest, AttestationProfile, Carrier, CarrierError, E911Registration, E911Status, Number,
    NumberKind, NumberRegistry, RouteDecision, RoutingEngine, Trunk, VerifiedCallerId,
};
use il_platform::{health_json, new_session_token, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern — same implementation shape as il-fax-service)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    token_hashes: Vec<String>,
    introspect_url: Option<String>,
}

impl ServiceAuth {
    pub fn new(tokens: &[&str], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth { token_hashes: tokens.iter().map(|t| session_hash(t)).collect(), introspect_url }
    }

    pub fn from_env() -> ServiceAuth {
        let tokens: Vec<String> = std::env::var("IL_TELEPHONY_SERVICE_TOKENS")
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

#[derive(Debug, Clone)]
pub struct TelephonyConfig {
    pub auth: ServiceAuth,
}

impl TelephonyConfig {
    pub fn from_env() -> TelephonyConfig {
        TelephonyConfig { auth: ServiceAuth::from_env() }
    }
}

// ---------------------------------------------------------------------------
// Persisted records (serde mirrors of the carrier-core model)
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

    fn json(&self) -> Value {
        json!({
            "did": self.did,
            "tenant_id": self.tenant_id,
            "assignee_user_id": self.assignee_user_id,
            "carrier": self.carrier,
            "kind": self.kind,
            "fax_capable": self.fax_capable,
            "cnam": self.cnam,
            "rate_center": self.rate_center,
            "e911_status": self.e911_status,
            "attestation_profile": self.attestation_profile,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrunkRecord {
    pub carrier: String,
    pub healthy: bool,
    pub priority: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedRecord {
    pub number: String,
    pub tenant_id: String,
    pub carrier: String,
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

#[derive(Serialize, Deserialize, Default)]
struct Store {
    numbers: Vec<NumberRecord>,
    #[serde(default)]
    trunks: Vec<TrunkRecord>,
    #[serde(default)]
    verified: Vec<VerifiedRecord>,
    /// CM-3 answering rules (lane L-40).
    #[serde(default)]
    answering_rules: Vec<AnsweringRuleRecord>,
    /// CM-4 anchored-call control records (lane L-40).
    #[serde(default)]
    anchored_calls: Vec<AnchoredCallRecord>,
    /// CM-4 pickup groups (lane L-40).
    #[serde(default)]
    pickup_groups: Vec<PickupGroupRecord>,
    /// CM-5 call queues (lane L-56).
    #[serde(default)]
    call_queues: Vec<CallQueueRecord>,
    /// CM-5 per-member availability / idle state (lane L-56).
    #[serde(default)]
    queue_member_states: Vec<QueueMemberStateRecord>,
    /// CM-5 queue entries (waiting callers) (lane L-56).
    #[serde(default)]
    queue_entries: Vec<QueueEntryRecord>,
    /// CM-8 recording policies (lane L-46; brief mislabelled CM-13).
    #[serde(default)]
    recording_policies: Vec<RecordingPolicyRecord>,
    /// CM-8 recording sessions (lane L-46).
    #[serde(default)]
    recording_sessions: Vec<RecordingSessionRecord>,
    /// CM-30 unified E911 registry (lane L-129): ONE location
    /// store for both legacy layers — per-DID records
    /// (`subject_kind: "did"`, current + superseded history) and
    /// per-user/per-device records (`subject_kind: "user"` /
    /// `"device"`), discriminated by subject kind on
    /// [`E911RegistryRecord`].
    #[serde(default)]
    e911_registry: Vec<E911RegistryRecord>,
    /// CM-30 E911 change audit trail (lane L-46), shared by the
    /// unified registry's per-DID supersession machinery.
    #[serde(default)]
    e911_audit: Vec<E911AuditEntry>,
    /// LEGACY load-time migration input only (lane L-129): the
    /// pre-unification per-DID section. Deserialized when an old
    /// store file is loaded, folded into `e911_registry` by
    /// `Store::migrate_e911`, and never re-serialized.
    #[serde(default, skip_serializing)]
    e911_locations: Vec<E911LocationRecord>,
    /// LEGACY load-time migration input only (lane L-129): the
    /// pre-unification per-user/per-device section. Same
    /// discipline as `e911_locations` above.
    #[serde(default, skip_serializing)]
    e911_service_locations: Vec<ServiceLocationRecord>,
    /// CM-30 location-update prompt records (lane L-97).
    #[serde(default)]
    e911_location_prompts: Vec<LocationPromptRecord>,
    /// CM-9 conference bridges (lane L-59).
    #[serde(default)]
    conferences: Vec<ConferenceRecord>,
    /// CM-9 conference roster entries (lane L-59).
    #[serde(default)]
    conference_participants: Vec<ConferenceParticipantRecord>,
    /// CM-26 call detail records (lane L-61).
    #[serde(default)]
    cdrs: Vec<CallDetailRecord>,
    /// CM-26 scheduled-report definitions (lane L-61).
    #[serde(default)]
    report_schedules: Vec<ReportScheduleRecord>,
    /// CM-10 reported extension state (lane L-67).
    #[serde(default)]
    extension_states: Vec<ExtensionStateRecord>,
    /// CM-10 reported-state HISTORY (lane L-113): every report
    /// accepted by the adapter endpoint, appended in arrival
    /// order. The current-state vector above keeps only the
    /// latest report per device; this history is what CM-27
    /// alert derivation walks, so distinct offline transitions
    /// stay distinct even when they share one second. Stores
    /// written before this field existed load it empty and
    /// derivation falls back to the current-state records for
    /// devices with no history (see `alert_report_history`).
    #[serde(default)]
    extension_state_reports: Vec<ExtensionStateRecord>,
    /// CM-10 intercom session records (lane L-67).
    #[serde(default)]
    intercom_sessions: Vec<IntercomSessionRecord>,
    /// CM-10 paging groups (lane L-67).
    #[serde(default)]
    paging_groups: Vec<PagingGroupRecord>,
    /// CM-10 page request records (lane L-67).
    #[serde(default)]
    page_requests: Vec<PageRequestRecord>,
    /// CM-10 BLF subscription records (lane L-67).
    #[serde(default)]
    blf_subscriptions: Vec<BlfSubscriptionRecord>,
    /// CM-6 voicemail boxes (lane L-70).
    #[serde(default)]
    voicemail_boxes: Vec<VoicemailBoxRecord>,
    /// CM-6 voicemail message records (lane L-70).
    #[serde(default)]
    voicemail_messages: Vec<VoicemailMessageRecord>,
    /// CM-6 per-state greeting records (lane L-70).
    #[serde(default)]
    voicemail_greetings: Vec<VoicemailGreetingRecord>,
    /// CM-6 voicemail-to-email delivery records (lane L-70).
    #[serde(default)]
    voicemail_deliveries: Vec<VoicemailEmailDeliveryRecord>,
    /// CM-7 transcript records (lane L-73).
    #[serde(default)]
    transcripts: Vec<TranscriptRecord>,
    /// CM-21 call-intelligence records (lane L-83).
    #[serde(default)]
    call_intelligence: Vec<CallIntelligenceRecord>,
    /// CM-23 port orders (lane L-86).
    #[serde(default)]
    port_orders: Vec<PortOrderRecord>,
    /// CM-24 sites (lane L-89).
    #[serde(default)]
    sites: Vec<SiteRecord>,
    /// CM-24 site assignments (lane L-89).
    #[serde(default)]
    site_assignments: Vec<SiteAssignmentRecord>,
    /// CM-27 per-tenant monitoring policies (lane L-94).
    #[serde(default)]
    monitoring_policies: Vec<MonitoringPolicyRecord>,
    /// CM-27 supervisor monitor sessions (lane L-94).
    #[serde(default)]
    monitor_sessions: Vec<MonitorSessionRecord>,
    /// CM-27 device-status alert records (lane L-94).
    #[serde(default)]
    device_alerts: Vec<DeviceAlertRecord>,
    /// CM-28 app-directory entries (lane L-95).
    #[serde(default)]
    integration_apps: Vec<IntegrationAppRecord>,
    /// CM-28 API credential records (lane L-95).
    #[serde(default)]
    integration_credentials: Vec<IntegrationCredentialRecord>,
    /// CM-28 webhook subscriptions (lane L-95).
    #[serde(default)]
    webhook_subscriptions: Vec<WebhookSubscriptionRecord>,
    /// CM-28 webhook event records (lane L-95).
    #[serde(default)]
    webhook_events: Vec<WebhookEventRecord>,
    /// CM-28 widget configuration records (lane L-95).
    #[serde(default)]
    widget_configs: Vec<WidgetConfigRecord>,
    /// CM-29 append-only audit log (lane L-96).
    #[serde(default)]
    audit_log: Vec<AuditRecord>,
    /// CM-29 retention policies (lane L-96).
    #[serde(default)]
    retention_policies: Vec<RetentionPolicyRecord>,
    /// CM-29 transport posture records (lane L-96).
    #[serde(default)]
    transport_postures: Vec<TransportPostureRecord>,
    /// CM-29 identity posture records (lane L-96).
    #[serde(default)]
    identity_postures: Vec<IdentityPostureRecord>,
    /// CM-25 per-tenant console-mode posture records (lane L-100).
    #[serde(default)]
    console_modes: Vec<ConsoleModeRecord>,
    /// CM-25 tenant feature defaults (lane L-100).
    #[serde(default)]
    feature_defaults: Vec<FeatureDefaultsRecord>,
    /// CM-25 per-user feature overrides (lane L-100).
    #[serde(default)]
    feature_overrides: Vec<FeatureOverrideRecord>,
    /// Monotonic id sequence for CM-3/CM-4 records (`rule-7`,
    /// `call-3`, …). Deterministic, no new dependency.
    #[serde(default)]
    seq: u64,
}

impl Store {
    fn next_id(&mut self, prefix: &str) -> String {
        self.seq += 1;
        format!("{prefix}-{}", self.seq)
    }

    /// CM-30 unification migration (lane L-129): fold any legacy
    /// per-DID (`e911_locations`) and per-subject
    /// (`e911_service_locations`) records still present in a
    /// persisted store into the single `e911_registry`, then
    /// clear the legacy vectors. Idempotent and loss-free for
    /// the shapes the legacy code could write (ids are unique
    /// per layer by construction): a legacy record whose id +
    /// subject kind is already in the registry is the same
    /// record already migrated, not a second record. Audit and
    /// prompt records live outside the two legacy location
    /// sections and are untouched. Called once from `serve`
    /// before the first request; the mutate that runs it
    /// re-persists the store in unified shape.
    fn migrate_e911(&mut self) {
        if self.e911_locations.is_empty() && self.e911_service_locations.is_empty() {
            return;
        }
        let legacy_did = std::mem::take(&mut self.e911_locations);
        for rec in &legacy_did {
            let uni = E911RegistryRecord::from_did_record(rec);
            if !self.e911_registry.iter().any(|r| r.id == uni.id && r.subject_kind == "did") {
                self.e911_registry.push(uni);
            }
        }
        let legacy_svc = std::mem::take(&mut self.e911_service_locations);
        for rec in &legacy_svc {
            let uni = E911RegistryRecord::from_service_record(rec);
            if !self
                .e911_registry
                .iter()
                .any(|r| r.id == uni.id && r.subject_kind == uni.subject_kind)
            {
                self.e911_registry.push(uni);
            }
        }
    }
}

impl Store {
    fn registry(&self) -> NumberRegistry {
        let mut reg = NumberRegistry::new();
        for rec in &self.numbers {
            if let Some(n) = rec.to_number() {
                let _ = reg.assign(n);
            }
        }
        for v in &self.verified {
            if let Some(carrier) = parse_carrier(&v.carrier) {
                reg.add_verified_caller_id(VerifiedCallerId {
                    number: v.number.clone(),
                    tenant_id: v.tenant_id.clone(),
                    carrier,
                });
            }
        }
        reg
    }

    fn engine(&self) -> RoutingEngine {
        if self.trunks.is_empty() {
            // Spec launch configuration until a probe reports otherwise.
            return RoutingEngine::launch_default();
        }
        let trunks: Vec<Trunk> = self
            .trunks
            .iter()
            .filter_map(|t| {
                parse_carrier(&t.carrier).map(|carrier| Trunk {
                    carrier,
                    healthy: t.healthy,
                    priority: t.priority,
                })
            })
            .collect();
        RoutingEngine::new(trunks)
    }
}

type Shared = Arc<JsonStore<Store>>;

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn carrier_error_response(err: &CarrierError) -> Response {
    match err {
        CarrierError::DuplicateDid { .. } => typed_response(409, "duplicate_did", &err.to_string()),
        CarrierError::NumberNotFound { .. } => {
            typed_response(404, "number_not_found", &err.to_string())
        }
        CarrierError::TenantMismatch { .. } => {
            typed_response(403, "tenant_mismatch", &err.to_string())
        }
        CarrierError::AttestationRefused { .. } => {
            typed_response(403, "attestation_refused", &err.to_string())
        }
        CarrierError::NoHealthyTrunk => typed_response(503, "no_healthy_trunk", &err.to_string()),
        CarrierError::IllegalFaxTransition { .. } | CarrierError::IllegalMessageTransition { .. } => {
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
// Handlers
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Phone</title></head>
<body>
<h1>Interstitium Phone</h1>
<p>Cloud PBX call routing, the canonical number registry and the
STIR/SHAKEN attestation guard. An Interstitium Labs product.</p>
</body>
</html>"#;

#[derive(Deserialize)]
struct RouteRequest {
    tenant: String,
    from: String,
    to: String,
}

fn route_call(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: RouteRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.to.trim().is_empty() || req.from.trim().is_empty() {
        return typed_response(400, "bad_request", "from and to are required");
    }
    let (registry, engine) = store.read(|s| (s.registry(), s.engine()));
    // Tenant binding: a DID in inventory belongs to exactly one tenant;
    // routing another tenant's DID is a mismatch, not a route.
    if let Some(n) = registry.resolve(&req.from) {
        if n.tenant_id != req.tenant {
            return carrier_error_response(&CarrierError::TenantMismatch { did: req.from.clone() });
        }
    }
    match engine.select(&registry, &req.from, &req.to) {
        Ok(decision) => Response::json(200, decision_json(&decision, &req)),
        Err(e) => carrier_error_response(&e),
    }
}

fn decision_json(d: &RouteDecision, req: &RouteRequest) -> Value {
    json!({
        "tenant": req.tenant,
        "from": req.from,
        "to": req.to,
        "carrier": carrier_str(d.carrier),
        "trunk_priority": d.trunk_priority,
        "destination_prefix": d.route.destination_prefix,
        "outbound_per_min_micro_usd": d.route.outbound_per_min_micro_usd,
        "attestation": match d.attestation { il_carrier_core::Attestation::A => "A" },
    })
}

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

fn assign_number(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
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
    // The registry is the arbiter: assign against a rebuilt registry so
    // the global double-assign rule (any tenant, any carrier) is the
    // carrier-core rule itself, not a re-implementation.
    let did = req.did.clone();
    let result = store.mutate(|s| {
        let mut reg = s.registry();
        match reg.assign(number) {
            Ok(()) => {
                s.numbers.push(record.clone());
                Ok(())
            }
            Err(e) => Err(PlatformError::new(409, e.to_string())),
        }
    });
    match result {
        Ok(()) => Response::json(201, record.json()),
        Err(_) => carrier_error_response(&CarrierError::DuplicateDid { did }),
    }
}

fn list_numbers(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = query_param(&request.query, "tenant");
    let tenant = match tenant {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let reg = s.registry();
        let numbers: Vec<Value> = reg
            .list_for_tenant(&tenant)
            .iter()
            .map(|n| NumberRecord::from_number(n).json())
            .collect();
        Response::json(200, json!(numbers))
    })
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| {
        // Decode the escapes the suite's own clients emit: %2B is a
        // literal '+' (every DID carries one — decoding it as a
        // space, form-style, would corrupt the DID), %20 / '+' are
        // spaces in free-text values.
        v.replace("%2B", "\u{1}").replace("%2b", "\u{1}")
            .replace("%20", " ")
            .replace('+', " ")
            .replace('\u{1}', "+")
    })
}

#[derive(Deserialize)]
struct VerifiedRequest {
    number: String,
    tenant: String,
    carrier: String,
}

fn add_verified(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: VerifiedRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if parse_carrier(&req.carrier).is_none() {
        return typed_response(400, "bad_carrier", "unknown carrier");
    }
    let record = VerifiedRecord { number: req.number.clone(), tenant_id: req.tenant.clone(), carrier: req.carrier.clone() };
    let body = json!({ "number": record.number, "tenant_id": record.tenant_id, "carrier": record.carrier });
    let result = store.mutate(|s| {
        if !s.verified.contains(&record) {
            s.verified.push(record.clone());
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct TrunkHealthRequest {
    carrier: String,
    healthy: bool,
}

fn trunk_health(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TrunkHealthRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let carrier = match parse_carrier(&req.carrier) {
        Some(c) => c,
        None => return typed_response(400, "bad_carrier", "unknown carrier"),
    };
    let result = store.mutate(|s| {
        if s.trunks.is_empty() {
            // Materialize the launch defaults before applying the probe.
            for t in RoutingEngine::launch_default().trunks {
                s.trunks.push(TrunkRecord {
                    carrier: carrier_str(t.carrier).to_string(),
                    healthy: t.healthy,
                    priority: t.priority,
                });
            }
        }
        match s.trunks.iter_mut().find(|t| parse_carrier(&t.carrier) == Some(carrier)) {
            Some(t) => {
                t.healthy = req.healthy;
                Ok(())
            }
            None => Err(PlatformError::not_found("no trunk for that carrier")),
        }
    });
    match result {
        Ok(()) => Response::json(
            200,
            json!({ "carrier": carrier_str(carrier), "healthy": req.healthy }),
        ),
        Err(e) => Response::from_error(&e),
    }
}

// Keep `attest` referenced at this layer: route decisions are attestation
// decisions; the direct guard is also part of this crate's public API for
// embedders that pre-check a caller ID before asking for a route.
pub fn precheck_attestation(
    registry: &NumberRegistry,
    caller_id: &str,
    carrier: Carrier,
) -> Result<il_carrier_core::Attestation, CarrierError> {
    attest(caller_id, carrier, registry)
}

// ---------------------------------------------------------------------------
// CM-3 — answering rules + call forwarding (lane L-40)
// ---------------------------------------------------------------------------

/// One weekly window: weekday 0=Monday .. 6=Sunday, minutes of day
/// [start_min, end_min) in the rule's fixed-offset local time. Same
/// semantics as `il-receptionist-service`'s CM-2 schedule windows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DayWindow {
    pub weekday: u8,
    pub start_min: u16,
    pub end_min: u16,
}

/// Civil date (proleptic Gregorian) for a day count since 1970-01-01,
/// as "YYYY-MM-DD" (Howard Hinnant's civil-from-days algorithm; the
/// same helper the receptionist service uses for its schedules).
pub fn civil_date(days_since_epoch: i64) -> String {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}")
}

/// Which callers a rule applies to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum CallerMatch {
    Any,
    Exact { number: String },
    Prefix { prefix: String },
    List { numbers: Vec<String> },
}

impl CallerMatch {
    pub fn matches(&self, caller: &str) -> bool {
        match self {
            CallerMatch::Any => true,
            CallerMatch::Exact { number } => number == caller,
            CallerMatch::Prefix { prefix } => !prefix.is_empty() && caller.starts_with(prefix.as_str()),
            CallerMatch::List { numbers } => numbers.iter().any(|n| n == caller),
        }
    }

    fn json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// One device/extension a rule can ring: `endpoint` is the device
/// identity ("desk", "desktop", "mobile", an extension label, …),
/// `address` is the number/extension rung on it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RingTarget {
    pub endpoint: String,
    pub address: String,
}

/// What a matching rule does with the call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ForwardAction {
    /// Ring the targets — `mode` is "Simultaneous" or "Sequential"
    /// (find-me/follow-me). `ring_timeout_secs` is the per-leg ring
    /// duration and, for sequential ringing, the offset step.
    Ring {
        mode: String,
        targets: Vec<RingTarget>,
        #[serde(default = "default_ring_timeout")]
        ring_timeout_secs: u32,
    },
    /// Forward unconditionally to one address (a DID or extension).
    ForwardTo { address: String },
    /// Send the caller to voicemail. `box_ref` references a box owned
    /// by `il-receptionist-service` (CM-6); this service deposits
    /// nothing — the disposition is the whole behavior here.
    ToVoicemail { box_ref: String },
    /// Decline the call.
    Reject,
}

fn default_ring_timeout() -> u32 {
    20
}

impl ForwardAction {
    fn json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// One per-user answering rule (CM-3). Rules are evaluated in
/// ascending `priority` order (stable: earlier-created wins ties);
/// the first enabled rule whose caller match and time windows both
/// match decides the call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnsweringRuleRecord {
    pub id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub name: String,
    pub priority: i32,
    pub enabled: bool,
    pub caller_match: CallerMatch,
    /// Fixed UTC offset in minutes for this rule's local time.
    /// IANA zones / DST are a named remainder — not faked here.
    pub utc_offset_minutes: i32,
    /// Weekly windows; empty = matches at any time (subject to the
    /// holiday override).
    #[serde(default)]
    pub windows: Vec<DayWindow>,
    /// Holiday override dates, local "YYYY-MM-DD": closed all day.
    #[serde(default)]
    pub holidays: Vec<String>,
    pub action: ForwardAction,
    pub created_at: i64,
}

impl AnsweringRuleRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "user_id": self.user_id,
            "name": self.name,
            "priority": self.priority,
            "enabled": self.enabled,
            "caller_match": self.caller_match.json(),
            "utc_offset_minutes": self.utc_offset_minutes,
            "windows": self.windows.iter().map(|w| json!({ "weekday": w.weekday, "start_min": w.start_min, "end_min": w.end_min })).collect::<Vec<_>>(),
            "holidays": self.holidays,
            "action": self.action.json(),
            "created_at": self.created_at,
        })
    }

    /// Time match at `at_unix`: a holiday date never matches; with no
    /// windows the rule matches at any time; otherwise the local
    /// minute of day must fall inside a window for the local weekday.
    pub fn time_matches(&self, at_unix: i64) -> bool {
        let local = at_unix + (self.utc_offset_minutes as i64) * 60;
        let days = local.div_euclid(86_400);
        if self.holidays.iter().any(|h| h == &civil_date(days)) {
            return false;
        }
        if self.windows.is_empty() {
            return true;
        }
        let secs = local.rem_euclid(86_400);
        let minute_of_day = (secs / 60) as u16;
        // 1970-01-01 was a Thursday; weekday 0=Monday .. 6=Sunday.
        let weekday = (days + 3).rem_euclid(7) as u8;
        self.windows
            .iter()
            .any(|w| w.weekday == weekday && w.start_min <= minute_of_day && minute_of_day < w.end_min)
    }

    pub fn matches(&self, caller: &str, at_unix: i64) -> bool {
        self.enabled && self.caller_match.matches(caller) && self.time_matches(at_unix)
    }
}

/// Validate a rule on save. Returns problem codes (empty = valid).
pub fn validate_rule(rule: &AnsweringRuleRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if !(-720..=840).contains(&rule.utc_offset_minutes) {
        problems.push("bad_utc_offset".to_string());
    }
    for w in &rule.windows {
        if w.weekday > 6 {
            problems.push("bad_weekday".to_string());
        }
        if w.start_min >= w.end_min || w.end_min > 1440 {
            problems.push("bad_window".to_string());
        }
    }
    match &rule.caller_match {
        CallerMatch::Any => {}
        CallerMatch::Exact { number } if number.trim().is_empty() => {
            problems.push("empty_caller_number".to_string())
        }
        CallerMatch::Prefix { prefix } if prefix.trim().is_empty() => {
            problems.push("empty_caller_prefix".to_string())
        }
        CallerMatch::List { numbers } if numbers.is_empty() => {
            problems.push("empty_caller_list".to_string())
        }
        _ => {}
    }
    match &rule.action {
        ForwardAction::Ring { mode, targets, ring_timeout_secs } => {
            if mode != "Simultaneous" && mode != "Sequential" {
                problems.push("bad_ring_mode".to_string());
            }
            if targets.is_empty() {
                problems.push("empty_targets".to_string());
            }
            if targets.iter().any(|t| t.endpoint.trim().is_empty() || t.address.trim().is_empty()) {
                problems.push("empty_target_field".to_string());
            }
            let mut seen: Vec<&str> = Vec::new();
            for t in targets {
                if seen.contains(&t.endpoint.as_str()) {
                    problems.push("duplicate_target_endpoint".to_string());
                    break;
                }
                seen.push(t.endpoint.as_str());
            }
            if *ring_timeout_secs == 0 || *ring_timeout_secs > 300 {
                problems.push("bad_ring_timeout".to_string());
            }
        }
        ForwardAction::ForwardTo { address } if address.trim().is_empty() => {
            problems.push("empty_forward_address".to_string())
        }
        ForwardAction::ToVoicemail { box_ref } if box_ref.trim().is_empty() => {
            problems.push("empty_box_ref".to_string())
        }
        _ => {}
    }
    problems
}

fn invalid_rule_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("answering rule invalid: {}", problems.join(", ")),
            "code": "invalid_rule",
            "details": problems,
        }),
    )
}

/// One leg of an [`AnsweringPlan`]: ring `address` on `endpoint`,
/// starting `start_offset_secs` after the call arrives, for
/// `ring_duration_secs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanLeg {
    pub order: u32,
    pub endpoint: String,
    pub address: String,
    pub start_offset_secs: u32,
    pub ring_duration_secs: u32,
}

/// The CM-3 decision for one incoming call: the rule that matched
/// (none = the typed `no_rule_matched` disposition, zero legs) and
/// the legs/disposition it prescribes. A decision only — no leg is
/// rung by this service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnsweringPlan {
    pub matched_rule_id: Option<String>,
    /// "ring" | "forward" | "voicemail" | "reject" | "no_rule_matched"
    pub disposition: String,
    pub simultaneous: bool,
    pub legs: Vec<PlanLeg>,
}

impl AnsweringPlan {
    fn json(&self) -> Value {
        json!({
            "matched_rule_id": self.matched_rule_id,
            "disposition": self.disposition,
            "simultaneous": self.simultaneous,
            "legs": self.legs.iter().map(|l| json!({
                "order": l.order,
                "endpoint": l.endpoint,
                "address": l.address,
                "start_offset_secs": l.start_offset_secs,
                "ring_duration_secs": l.ring_duration_secs,
            })).collect::<Vec<_>>(),
        })
    }
}

/// Pure CM-3 evaluation: among `rules` (already scoped to one tenant
/// + user by the caller), the first enabled rule by ascending
/// priority whose caller match and time windows match `caller` at
/// `at_unix` decides. Simultaneous ring = every leg at offset 0;
/// sequential (find-me/follow-me) = leg *i* at offset
/// *i × ring_timeout_secs*, each ringing for the timeout.
pub fn evaluate_rules(rules: &[AnsweringRuleRecord], caller: &str, at_unix: i64) -> AnsweringPlan {
    let mut ordered: Vec<&AnsweringRuleRecord> = rules.iter().collect();
    ordered.sort_by_key(|r| r.priority);
    let rule = match ordered.into_iter().find(|r| r.matches(caller, at_unix)) {
        Some(r) => r,
        None => {
            return AnsweringPlan {
                matched_rule_id: None,
                disposition: "no_rule_matched".to_string(),
                simultaneous: false,
                legs: Vec::new(),
            }
        }
    };
    let (disposition, simultaneous, legs) = match &rule.action {
        ForwardAction::Ring { mode, targets, ring_timeout_secs } => {
            let simultaneous = mode == "Simultaneous";
            let legs = targets
                .iter()
                .enumerate()
                .map(|(i, t)| PlanLeg {
                    order: i as u32,
                    endpoint: t.endpoint.clone(),
                    address: t.address.clone(),
                    start_offset_secs: if simultaneous { 0 } else { (i as u32) * ring_timeout_secs },
                    ring_duration_secs: *ring_timeout_secs,
                })
                .collect();
            ("ring", simultaneous, legs)
        }
        ForwardAction::ForwardTo { address } => (
            "forward",
            false,
            vec![PlanLeg {
                order: 0,
                endpoint: "external".to_string(),
                address: address.clone(),
                start_offset_secs: 0,
                ring_duration_secs: 0,
            }],
        ),
        ForwardAction::ToVoicemail { .. } => ("voicemail", false, Vec::new()),
        ForwardAction::Reject => ("reject", false, Vec::new()),
    };
    AnsweringPlan {
        matched_rule_id: Some(rule.id.clone()),
        disposition: disposition.to_string(),
        simultaneous,
        legs,
    }
}

#[derive(Deserialize)]
struct RuleRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    user_id: String,
    name: String,
    #[serde(default)]
    priority: i32,
    #[serde(default = "default_true")]
    enabled: bool,
    caller_match: CallerMatch,
    #[serde(default)]
    utc_offset_minutes: i32,
    #[serde(default)]
    windows: Vec<DayWindow>,
    #[serde(default)]
    holidays: Vec<String>,
    action: ForwardAction,
}

fn default_true() -> bool {
    true
}

fn rule_from_req(req: &RuleRequest, existing: Option<&AnsweringRuleRecord>, new_id: String) -> AnsweringRuleRecord {
    AnsweringRuleRecord {
        id: existing.map(|e| e.id.clone()).unwrap_or(new_id),
        tenant_id: existing.map(|e| e.tenant_id.clone()).unwrap_or_else(|| req.tenant.clone()),
        user_id: req.user_id.clone(),
        name: req.name.clone(),
        priority: req.priority,
        enabled: req.enabled,
        caller_match: req.caller_match.clone(),
        utc_offset_minutes: req.utc_offset_minutes,
        windows: req.windows.clone(),
        holidays: req.holidays.clone(),
        action: req.action.clone(),
        created_at: existing.map(|e| e.created_at).unwrap_or_else(now_unix),
    }
}

fn create_rule(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: RuleRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.user_id.trim().is_empty() || req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant, user_id and name are required");
    }
    // Validate before allocating an id so a rejected rule burns none.
    let probe = rule_from_req(&req, None, "probe".to_string());
    let problems = validate_rule(&probe);
    if !problems.is_empty() {
        return invalid_rule_response(&problems);
    }
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.answering_rules.iter().any(|r| r.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("rule"),
        };
        let rec = rule_from_req(&req, None, id);
        body = rec.json();
        s.answering_rules.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => typed_response(409, "duplicate_rule_id", "answering rule id already exists"),
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "created", "answering_rule", body["id"].as_str().unwrap_or(""), None, Some(body.clone()));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_rules(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let user = query_param(&request.query, "user");
    store.read(|s| {
        let items: Vec<Value> = s
            .answering_rules
            .iter()
            .filter(|r| r.tenant_id == tenant && user.as_deref().map(|u| r.user_id == u).unwrap_or(true))
            .map(|r| r.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn tenant_scoped_rule(s: &Store, id: &str, tenant: &str) -> Option<AnsweringRuleRecord> {
    s.answering_rules.iter().find(|r| r.id == id && r.tenant_id == tenant).cloned()
}

fn get_rule(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_rule(s, id, &tenant) {
        Some(r) => Response::json(200, r.json()),
        None => typed_response(404, "rule_not_found", "answering rule not found"),
    })
}

fn update_rule(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: RuleRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_rule(s, id, &req.tenant));
    let existing = match existing {
        Some(r) => r,
        None => return typed_response(404, "rule_not_found", "answering rule not found"),
    };
    if req.user_id.trim().is_empty() || req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "user_id and name are required");
    }
    let rec = rule_from_req(&req, Some(&existing), existing.id.clone());
    let problems = validate_rule(&rec);
    if !problems.is_empty() {
        return invalid_rule_response(&problems);
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.answering_rules.iter_mut().find(|r| r.id == id) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "updated", "answering_rule", id, Some(existing.json()), Some(body.clone()));
            Response::json(200, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn delete_rule(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let existing = store.read(|s| tenant_scoped_rule(s, id, &tenant));
    let result = store.mutate(|s| {
        let before = s.answering_rules.len();
        s.answering_rules.retain(|r| !(r.id == id && r.tenant_id == tenant));
        if s.answering_rules.len() == before {
            return Err(PlatformError::not_found("answering rule not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &tenant, &actor, "deleted", "answering_rule", id, existing.map(|r| r.json()), None);
            Response::json(200, json!({ "deleted": id }))
        }
        Err(e) if e.status == 404 => typed_response(404, "rule_not_found", "answering rule not found"),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct AnswerPlanRequest {
    tenant: String,
    user_id: String,
    caller: String,
    #[serde(default)]
    at_unix: Option<i64>,
}

fn answer_plan(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AnswerPlanRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.caller.trim().is_empty() {
        return typed_response(400, "bad_request", "caller is required");
    }
    let at = req.at_unix.unwrap_or_else(now_unix);
    store.read(|s| {
        let rules: Vec<AnsweringRuleRecord> = s
            .answering_rules
            .iter()
            .filter(|r| r.tenant_id == req.tenant && r.user_id == req.user_id)
            .cloned()
            .collect();
        let plan = evaluate_rules(&rules, &req.caller, at);
        let mut body = plan.json();
        body["tenant"] = json!(req.tenant);
        body["user_id"] = json!(req.user_id);
        body["caller"] = json!(req.caller);
        body["at_unix"] = json!(at);
        Response::json(200, body)
    })
}

// ---------------------------------------------------------------------------
// CM-4 — call flip, park, pickup (lane L-40)
// ---------------------------------------------------------------------------

/// One leg of an anchored call: an endpoint the call is (or was)
/// attached to. Leg states: "Ringing" | "Active" | "Held" | "Ended".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallLegRecord {
    pub endpoint: String,
    pub address: String,
    pub state: String,
}

/// An anchored call (CM-4): the call lives in this record, endpoints
/// are legs — flip is a leg swap, park is a held leg at a slot,
/// pickup is a ringing leg taken by another endpoint. Control-plane
/// state only: `media_seam` is "not_wired" on every record, because
/// no media seam is connected to this service (see module docs).
/// Call states: "Ringing" | "Active" | "Parked" | "Ended".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchoredCallRecord {
    pub id: String,
    pub tenant_id: String,
    pub caller: String,
    pub callee: String,
    pub state: String,
    pub legs: Vec<CallLegRecord>,
    pub active_endpoint: Option<String>,
    pub parked_slot: Option<String>,
    pub parked_by: Option<String>,
    pub picked_up_by: Option<String>,
    pub flip_count: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl AnchoredCallRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "caller": self.caller,
            "callee": self.callee,
            "state": self.state,
            "legs": self.legs.iter().map(|l| json!({ "endpoint": l.endpoint, "address": l.address, "state": l.state })).collect::<Vec<_>>(),
            "active_endpoint": self.active_endpoint,
            "parked_slot": self.parked_slot,
            "parked_by": self.parked_by,
            "picked_up_by": self.picked_up_by,
            "flip_count": self.flip_count,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }

    fn live_leg_mut(&mut self) -> Option<&mut CallLegRecord> {
        let ep = self.active_endpoint.clone()?;
        self.legs.iter_mut().find(|l| l.endpoint == ep && l.state != "Ended")
    }

    /// Flip: end the live leg, attach a new active leg at
    /// `to_endpoint`. The call itself stays Active — it is anchored
    /// here, only the endpoint leg moves.
    pub fn apply_flip(&mut self, to_endpoint: &str, to_address: &str, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("call_ended");
        }
        if self.state != "Active" {
            return Err("call_not_active");
        }
        if self.active_endpoint.as_deref() == Some(to_endpoint) {
            return Err("same_endpoint");
        }
        if self.legs.iter().any(|l| l.endpoint == to_endpoint && l.state != "Ended") {
            return Err("endpoint_already_on_call");
        }
        if let Some(leg) = self.live_leg_mut() {
            leg.state = "Ended".to_string();
        }
        self.legs.push(CallLegRecord {
            endpoint: to_endpoint.to_string(),
            address: to_address.to_string(),
            state: "Active".to_string(),
        });
        self.active_endpoint = Some(to_endpoint.to_string());
        self.flip_count += 1;
        self.updated_at = at;
        Ok(())
    }

    /// Park: hold the live leg and place the call at `slot`
    /// (allocated by the caller — see [`next_park_slot`]).
    pub fn apply_park(&mut self, slot: String, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("call_ended");
        }
        if self.state != "Active" {
            return Err("call_not_active");
        }
        let by = self.active_endpoint.clone();
        if let Some(leg) = self.live_leg_mut() {
            leg.state = "Held".to_string();
        }
        self.parked_by = by;
        self.parked_slot = Some(slot);
        self.state = "Parked".to_string();
        self.updated_at = at;
        Ok(())
    }

    /// Retrieve a parked call at a (possibly different) endpoint:
    /// the held leg ends, a new active leg attaches there.
    pub fn apply_retrieve(&mut self, endpoint: &str, address: &str, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("call_ended");
        }
        if self.state != "Parked" {
            return Err("call_not_parked");
        }
        if let Some(leg) = self.live_leg_mut() {
            leg.state = "Ended".to_string();
        }
        self.legs.push(CallLegRecord {
            endpoint: endpoint.to_string(),
            address: address.to_string(),
            state: "Active".to_string(),
        });
        self.active_endpoint = Some(endpoint.to_string());
        self.parked_slot = None;
        self.parked_by = None;
        self.state = "Active".to_string();
        self.updated_at = at;
        Ok(())
    }

    /// Pickup: a ringing call's leg is taken over by `endpoint`
    /// (group eligibility is checked by the caller —
    /// [`pickup_permitted`]).
    pub fn apply_pickup(&mut self, endpoint: &str, address: &str, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("call_ended");
        }
        if self.state != "Ringing" {
            return Err("call_not_ringing");
        }
        if self.active_endpoint.as_deref() == Some(endpoint) {
            return Err("same_endpoint");
        }
        if let Some(leg) = self.live_leg_mut() {
            leg.state = "Ended".to_string();
        }
        self.legs.push(CallLegRecord {
            endpoint: endpoint.to_string(),
            address: address.to_string(),
            state: "Active".to_string(),
        });
        self.active_endpoint = Some(endpoint.to_string());
        self.picked_up_by = Some(endpoint.to_string());
        self.state = "Active".to_string();
        self.updated_at = at;
        Ok(())
    }

    /// End: every live leg ends; the call is terminal.
    pub fn apply_end(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("call_ended");
        }
        for leg in &mut self.legs {
            if leg.state != "Ended" {
                leg.state = "Ended".to_string();
            }
        }
        self.active_endpoint = None;
        self.parked_slot = None;
        self.parked_by = None;
        self.state = "Ended".to_string();
        self.updated_at = at;
        Ok(())
    }
}

/// The lowest free park slot for a tenant: "park-1", "park-2", …
/// Slots are per-tenant orbits; a slot frees when its call is
/// retrieved or ended.
pub fn next_park_slot(calls: &[AnchoredCallRecord], tenant_id: &str) -> String {
    let mut n = 1u32;
    loop {
        let slot = format!("park-{n}");
        let taken = calls
            .iter()
            .any(|c| c.tenant_id == tenant_id && c.state == "Parked" && c.parked_slot.as_deref() == Some(slot.as_str()));
        if !taken {
            return slot;
        }
        n += 1;
    }
}

/// A pickup group: endpoints that may pick up each other's ringing
/// calls (CM-4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PickupGroupRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    #[serde(default)]
    pub member_endpoints: Vec<String>,
    pub created_at: i64,
}

impl PickupGroupRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "member_endpoints": self.member_endpoints,
            "created_at": self.created_at,
        })
    }
}

/// Pure pickup eligibility: `picker` may pick up a call ringing at
/// `ringing_endpoint` iff some group of the tenant contains both,
/// and the picker is not the ringing endpoint itself.
pub fn pickup_permitted(
    groups: &[PickupGroupRecord],
    tenant_id: &str,
    ringing_endpoint: &str,
    picker: &str,
) -> bool {
    if picker == ringing_endpoint {
        return false;
    }
    groups.iter().any(|g| {
        g.tenant_id == tenant_id
            && g.member_endpoints.iter().any(|m| m == ringing_endpoint)
            && g.member_endpoints.iter().any(|m| m == picker)
    })
}

#[derive(Deserialize)]
struct CreateCallRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    caller: String,
    callee: String,
    endpoint: String,
    address: String,
    /// Reported leg state: "ringing" (default) or "active".
    #[serde(default)]
    state: Option<String>,
}

fn create_call(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateCallRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty()
        || req.caller.trim().is_empty()
        || req.callee.trim().is_empty()
        || req.endpoint.trim().is_empty()
        || req.address.trim().is_empty()
    {
        return typed_response(400, "bad_request", "tenant, caller, callee, endpoint and address are required");
    }
    let (call_state, leg_state) = match req.state.as_deref() {
        None | Some("ringing") | Some("Ringing") => ("Ringing", "Ringing"),
        Some("active") | Some("Active") => ("Active", "Active"),
        _ => return typed_response(400, "bad_state", "state must be ringing or active"),
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.anchored_calls.iter().any(|c| c.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("call"),
        };
        let rec = AnchoredCallRecord {
            id,
            tenant_id: req.tenant.clone(),
            caller: req.caller.clone(),
            callee: req.callee.clone(),
            state: call_state.to_string(),
            legs: vec![CallLegRecord {
                endpoint: req.endpoint.clone(),
                address: req.address.clone(),
                state: leg_state.to_string(),
            }],
            active_endpoint: Some(req.endpoint.clone()),
            parked_slot: None,
            parked_by: None,
            picked_up_by: None,
            flip_count: 0,
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        s.anchored_calls.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => typed_response(409, "duplicate_call_id", "anchored call id already exists"),
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn tenant_scoped_call(s: &Store, id: &str, tenant: &str) -> Option<AnchoredCallRecord> {
    s.anchored_calls.iter().find(|c| c.id == id && c.tenant_id == tenant).cloned()
}

fn list_calls(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .anchored_calls
            .iter()
            .filter(|c| c.tenant_id == tenant)
            .map(|c| {
                let mut v = c.json();
                // CM-21 (lane L-83): the call record's read
                // payload carries the intelligence summary view.
                v["intelligence"] = call_intelligence_view(&s.call_intelligence, &tenant, &c.id).json();
                v
            })
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_call(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_call(s, id, &tenant) {
        Some(c) => {
            let mut v = c.json();
            // CM-21 (lane L-83): outputs land on the call record
            // as a summary view over the stored reported data.
            v["intelligence"] = call_intelligence_view(&s.call_intelligence, &tenant, &c.id).json();
            Response::json(200, v)
        }
        None => typed_response(404, "call_not_found", "anchored call not found"),
    })
}

fn list_parked(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .anchored_calls
            .iter()
            .filter(|c| c.tenant_id == tenant && c.state == "Parked")
            .map(|c| c.json())
            .collect();
        Response::json(200, json!(items))
    })
}

/// Shared tail for the transition handlers: map a mutate outcome to
/// the typed responses CM-4 promises (404 unknown call, 403 pickup
/// not permitted, 409 illegal transition).
fn transition_result(result: Result<Value, PlatformError>) -> Response {
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => typed_response(404, "call_not_found", "anchored call not found"),
        Err(e) if e.status == 403 => typed_response(403, "pickup_not_permitted", &e.message),
        Err(e) if e.status == 409 => typed_response(409, "illegal_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct EndpointRequest {
    tenant: String,
    endpoint: String,
    address: String,
}

fn flip_call(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: EndpointRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.endpoint.trim().is_empty() || req.address.trim().is_empty() {
        return typed_response(400, "bad_request", "endpoint and address are required");
    }
    let at = now_unix();
    let result = store.mutate(|s| {
        let call = s
            .anchored_calls
            .iter_mut()
            .find(|c| c.id == id && c.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("anchored call not found"))?;
        call.apply_flip(&req.endpoint, &req.address, at)
            .map_err(|code| PlatformError::new(409, code))?;
        Ok(call.json())
    });
    transition_result(result)
}

#[derive(Deserialize)]
struct TenantOnlyRequest {
    tenant: String,
}

fn park_call(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TenantOnlyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let at = now_unix();
    let result = store.mutate(|s| {
        let slot = next_park_slot(&s.anchored_calls, &req.tenant);
        let call = s
            .anchored_calls
            .iter_mut()
            .find(|c| c.id == id && c.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("anchored call not found"))?;
        call.apply_park(slot, at).map_err(|code| PlatformError::new(409, code))?;
        Ok(call.json())
    });
    transition_result(result)
}

fn retrieve_call(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: EndpointRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.endpoint.trim().is_empty() || req.address.trim().is_empty() {
        return typed_response(400, "bad_request", "endpoint and address are required");
    }
    let at = now_unix();
    let result = store.mutate(|s| {
        let call = s
            .anchored_calls
            .iter_mut()
            .find(|c| c.id == id && c.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("anchored call not found"))?;
        call.apply_retrieve(&req.endpoint, &req.address, at)
            .map_err(|code| PlatformError::new(409, code))?;
        Ok(call.json())
    });
    transition_result(result)
}

fn pickup_call(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: EndpointRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.endpoint.trim().is_empty() || req.address.trim().is_empty() {
        return typed_response(400, "bad_request", "endpoint and address are required");
    }
    let at = now_unix();
    let result = store.mutate(|s| {
        // State first (409 class), then group eligibility (403 class).
        let ringing_endpoint = {
            let call = s
                .anchored_calls
                .iter()
                .find(|c| c.id == id && c.tenant_id == req.tenant)
                .ok_or_else(|| PlatformError::not_found("anchored call not found"))?;
            if call.state == "Ended" {
                return Err(PlatformError::new(409, "call_ended"));
            }
            if call.state != "Ringing" {
                return Err(PlatformError::new(409, "call_not_ringing"));
            }
            call.active_endpoint.clone().unwrap_or_default()
        };
        if !pickup_permitted(&s.pickup_groups, &req.tenant, &ringing_endpoint, &req.endpoint) {
            return Err(PlatformError::new(
                403,
                "endpoint is not in a pickup group with the ringing endpoint",
            ));
        }
        let call = s
            .anchored_calls
            .iter_mut()
            .find(|c| c.id == id && c.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("anchored call not found"))?;
        call.apply_pickup(&req.endpoint, &req.address, at)
            .map_err(|code| PlatformError::new(409, code))?;
        Ok(call.json())
    });
    transition_result(result)
}

fn end_call(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TenantOnlyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let at = now_unix();
    let result = store.mutate(|s| {
        let call = s
            .anchored_calls
            .iter_mut()
            .find(|c| c.id == id && c.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("anchored call not found"))?;
        call.apply_end(at).map_err(|code| PlatformError::new(409, code))?;
        Ok(call.json())
    });
    transition_result(result)
}

#[derive(Deserialize)]
struct PickupGroupRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    name: String,
    #[serde(default)]
    member_endpoints: Vec<String>,
}

fn create_pickup_group(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PickupGroupRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant and name are required");
    }
    if req.member_endpoints.len() < 2 || req.member_endpoints.iter().any(|m| m.trim().is_empty()) {
        return typed_response(
            400,
            "invalid_pickup_group",
            "a pickup group needs at least two non-empty member endpoints",
        );
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.pickup_groups.iter().any(|g| g.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("pickup-group"),
        };
        let rec = PickupGroupRecord {
            id,
            tenant_id: req.tenant.clone(),
            name: req.name.clone(),
            member_endpoints: req.member_endpoints.clone(),
            created_at: now,
        };
        body = rec.json();
        s.pickup_groups.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_pickup_group_id", "pickup group id already exists")
        }
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_pickup_groups(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> =
            s.pickup_groups.iter().filter(|g| g.tenant_id == tenant).map(|g| g.json()).collect();
        Response::json(200, json!(items))
    })
}

fn delete_pickup_group(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let result = store.mutate(|s| {
        let before = s.pickup_groups.len();
        s.pickup_groups.retain(|g| !(g.id == id && g.tenant_id == tenant));
        if s.pickup_groups.len() == before {
            return Err(PlatformError::not_found("pickup group not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) if e.status == 404 => {
            typed_response(404, "pickup_group_not_found", "pickup group not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

// ---------------------------------------------------------------------------
// CM-5 — call queues (lane L-56)
// Spec row CM-5 as written: "Call queues: ring strategies
// (simultaneous, rotating, longest-idle), queue greetings + hold
// music/messages, position + wait announcements, callback-from-queue,
// overflow destinations (incl. the AI receptionist, CM-18)" — mapping
// "Comms core queue engine + Garage-held media prompts".
// This service implements the queue engine as control plane + pure
// evaluation. Greeting / hold refs are Garage-held media prompt
// REFERENCES only. The media seam is NOT wired: nothing rings, plays,
// or announces here; ring plans, position/wait announcements, overflow
// and callback requests are DECISION / state records only, and every
// record carries "media_seam": "not_wired".
// ---------------------------------------------------------------------------

/// Ring strategy for a call queue (CM-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueueRingStrategy {
    Simultaneous,
    Rotating,
    LongestIdle,
}

impl QueueRingStrategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            QueueRingStrategy::Simultaneous => "Simultaneous",
            QueueRingStrategy::Rotating => "Rotating",
            QueueRingStrategy::LongestIdle => "LongestIdle",
        }
    }
}

/// One queue member: a user/extension pair. `member_id` is the user
/// (or extension label) identity; `address` is the number/extension
/// that WOULD be rung for that member by the media seam.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueMember {
    pub member_id: String,
    pub address: String,
}

/// Where a caller goes when the queue cannot serve them (CM-5
/// overflow). Reuses the CM-3 disposition vocabulary (voicemail box
/// ref owned by CM-6, forward address, reject) and adds the row's
/// AI-receptionist destination (CM-18).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum QueueOverflow {
    ToVoicemail { box_ref: String },
    ForwardTo { address: String },
    AiReceptionist { receptionist_ref: String },
    Reject,
}

impl QueueOverflow {
    fn json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
    /// (disposition name, target ref) for plan / overflow responses.
    pub fn parts(&self) -> (&'static str, Option<String>) {
        match self {
            QueueOverflow::ToVoicemail { box_ref } => ("voicemail", Some(box_ref.clone())),
            QueueOverflow::ForwardTo { address } => ("forward", Some(address.clone())),
            QueueOverflow::AiReceptionist { receptionist_ref } => {
                ("ai_receptionist", Some(receptionist_ref.clone()))
            }
            QueueOverflow::Reject => ("reject", None),
        }
    }
}

/// One call queue (CM-5). `greeting_ref`, `hold_music_ref` and
/// `hold_message_ref` are references to Garage-held media prompts —
/// no audio is stored or played by this service.
/// `average_handle_time_secs` is STATED queue data used only by the
/// estimated-wait pure function; it is never presented as measured.
/// `rotation_cursor` is persisted plan state for the Rotating
/// strategy: it advances by one per ring plan that rings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallQueueRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    #[serde(default)]
    pub members: Vec<QueueMember>,
    pub ring_strategy: QueueRingStrategy,
    #[serde(default)]
    pub greeting_ref: Option<String>,
    #[serde(default)]
    pub hold_music_ref: Option<String>,
    #[serde(default)]
    pub hold_message_ref: Option<String>,
    #[serde(default)]
    pub announce_position: bool,
    #[serde(default)]
    pub announce_wait: bool,
    #[serde(default = "default_announcement_interval")]
    pub announcement_interval_secs: u32,
    /// Max wait in seconds for a waiting caller; 0 = no limit stated.
    #[serde(default)]
    pub max_wait_secs: u32,
    #[serde(default)]
    pub average_handle_time_secs: u32,
    #[serde(default = "default_ring_timeout")]
    pub ring_timeout_secs: u32,
    pub overflow: QueueOverflow,
    #[serde(default)]
    pub rotation_cursor: u64,
    pub created_at: i64,
    pub updated_at: i64,
}

fn default_announcement_interval() -> u32 {
    30
}

impl CallQueueRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "members": self.members.iter().map(|m| json!({ "member_id": m.member_id, "address": m.address })).collect::<Vec<_>>(),
            "ring_strategy": self.ring_strategy.as_str(),
            "greeting_ref": self.greeting_ref,
            "hold_music_ref": self.hold_music_ref,
            "hold_message_ref": self.hold_message_ref,
            "announce_position": self.announce_position,
            "announce_wait": self.announce_wait,
            "announcement_interval_secs": self.announcement_interval_secs,
            "max_wait_secs": self.max_wait_secs,
            "average_handle_time_secs": self.average_handle_time_secs,
            "ring_timeout_secs": self.ring_timeout_secs,
            "overflow": self.overflow.json(),
            "rotation_cursor": self.rotation_cursor,
            "media_seam": "not_wired",
            "prompt_playback_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// Validate a queue on save. Returns problem codes (empty = valid).
pub fn validate_queue(q: &CallQueueRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if q.name.trim().is_empty() {
        problems.push("empty_queue_name".to_string());
    }
    if q.members.is_empty() {
        problems.push("empty_members".to_string());
    }
    if q.members.iter().any(|m| m.member_id.trim().is_empty() || m.address.trim().is_empty()) {
        problems.push("empty_member_field".to_string());
    }
    let mut seen: Vec<&str> = Vec::new();
    for m in &q.members {
        if seen.contains(&m.member_id.as_str()) {
            problems.push("duplicate_member_id".to_string());
            break;
        }
        seen.push(m.member_id.as_str());
    }
    if (q.announce_position || q.announce_wait)
        && (q.announcement_interval_secs == 0 || q.announcement_interval_secs > 3600)
    {
        problems.push("bad_announcement_interval".to_string());
    }
    if q.ring_timeout_secs == 0 || q.ring_timeout_secs > 300 {
        problems.push("bad_ring_timeout".to_string());
    }
    if q.average_handle_time_secs > 86_400 {
        problems.push("bad_average_handle_time".to_string());
    }
    match &q.overflow {
        QueueOverflow::ToVoicemail { box_ref } if box_ref.trim().is_empty() => {
            problems.push("empty_box_ref".to_string())
        }
        QueueOverflow::ForwardTo { address } if address.trim().is_empty() => {
            problems.push("empty_forward_address".to_string())
        }
        QueueOverflow::AiReceptionist { receptionist_ref } if receptionist_ref.trim().is_empty() => {
            problems.push("empty_receptionist_ref".to_string())
        }
        _ => {}
    }
    problems
}

fn invalid_queue_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("call queue invalid: {}", problems.join(", ")),
            "code": "invalid_queue",
            "details": problems,
        }),
    )
}

/// Per-member queue state (CM-5): availability + the instant the
/// member last completed a call, fed through the authenticated
/// member-state endpoint (adapter-style). This is REPORTED state —
/// no live presence is claimed or derived here; CM-14 presence
/// lives in `il-messaging-service` and is not duplicated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueMemberStateRecord {
    pub tenant_id: String,
    pub queue_id: String,
    pub member_id: String,
    pub available: bool,
    #[serde(default)]
    pub last_call_completed_at: Option<i64>,
    pub updated_at: i64,
}

impl QueueMemberStateRecord {
    fn json(&self) -> Value {
        json!({
            "tenant_id": self.tenant_id,
            "queue_id": self.queue_id,
            "member_id": self.member_id,
            "available": self.available,
            "last_call_completed_at": self.last_call_completed_at,
            "presence_source": "reported_state_not_live_presence",
            "media_seam": "not_wired",
            "updated_at": self.updated_at,
        })
    }
    /// Idle seconds at `at_unix`: a member who has never completed
    /// a call is idle since forever (i64::MAX); otherwise
    /// at - last_call_completed_at, floored at 0.
    pub fn idle_secs(&self, at_unix: i64) -> i64 {
        match self.last_call_completed_at {
            None => i64::MAX,
            Some(t) => (at_unix - t).max(0),
        }
    }
}

/// One waiting caller in a queue (CM-5): a control-plane entry,
/// tied to an anchored call when `call_id` is supplied. States:
/// "Waiting" | "Dequeued" | "CallbackRequested". A callback
/// request (row CM-5: callback-from-queue) records the number to
/// call back and removes the caller from the waiting list; no
/// callback call is placed — `callback_state` stays
/// "requested_not_placed" while the media seam is not wired.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueEntryRecord {
    pub id: String,
    pub tenant_id: String,
    pub queue_id: String,
    pub caller: String,
    #[serde(default)]
    pub call_id: Option<String>,
    pub state: String,
    pub enqueued_at: i64,
    #[serde(default)]
    pub dequeued_at: Option<i64>,
    #[serde(default)]
    pub callback_number: Option<String>,
    #[serde(default)]
    pub callback_requested_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl QueueEntryRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "queue_id": self.queue_id,
            "caller": self.caller,
            "call_id": self.call_id,
            "state": self.state,
            "enqueued_at": self.enqueued_at,
            "dequeued_at": self.dequeued_at,
            "callback_number": self.callback_number,
            "callback_state": if self.state == "CallbackRequested" { Some("requested_not_placed") } else { None },
            "callback_requested_at": self.callback_requested_at,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }

    pub fn apply_dequeue(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state != "Waiting" {
            return Err("entry_not_waiting");
        }
        self.state = "Dequeued".to_string();
        self.dequeued_at = Some(at);
        self.updated_at = at;
        Ok(())
    }

    pub fn apply_callback(&mut self, callback_number: &str, at: i64) -> Result<(), &'static str> {
        if self.state != "Waiting" {
            return Err("entry_not_waiting");
        }
        if callback_number.trim().is_empty() {
            return Err("empty_callback_number");
        }
        self.state = "CallbackRequested".to_string();
        self.callback_number = Some(callback_number.to_string());
        self.callback_requested_at = Some(at);
        self.updated_at = at;
        Ok(())
    }
}

/// One leg of a [`QueueRingPlan`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueRingLeg {
    pub order: u32,
    pub member_id: String,
    pub address: String,
    pub start_offset_secs: u32,
    /// Idle seconds at evaluation time (LongestIdle ordering input;
    /// i64::MAX for a member who never completed a call).
    pub idle_secs: i64,
}

/// The CM-5 DECISION for the next caller of a queue: either a ring
/// plan (ordered legs per the queue's strategy) or the queue's
/// overflow disposition. Executing either is the media seam's job
/// (not wired) — this service rings nothing and overflows nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueRingPlan {
    pub queue_id: String,
    pub strategy: QueueRingStrategy,
    /// "ring" | "overflow"
    pub disposition: String,
    pub simultaneous: bool,
    pub legs: Vec<QueueRingLeg>,
    /// "voicemail" | "forward" | "ai_receptionist" | "reject" on overflow.
    pub overflow_disposition: Option<String>,
    pub overflow_target: Option<String>,
    /// The waiting entry whose max wait was exceeded, when that is
    /// the overflow reason.
    pub overflow_entry_id: Option<String>,
    pub available_count: usize,
    /// Cursor to persist for the next Rotating plan.
    pub next_cursor: u64,
}

impl QueueRingPlan {
    fn json(&self) -> Value {
        json!({
            "queue_id": self.queue_id,
            "ring_strategy": self.strategy.as_str(),
            "disposition": self.disposition,
            "simultaneous": self.simultaneous,
            "legs": self.legs.iter().map(|l| json!({
                "order": l.order,
                "member_id": l.member_id,
                "address": l.address,
                "start_offset_secs": l.start_offset_secs,
                "idle_secs": l.idle_secs,
            })).collect::<Vec<_>>(),
            "overflow_disposition": self.overflow_disposition,
            "overflow_target": self.overflow_target,
            "overflow_entry_id": self.overflow_entry_id,
            "available_count": self.available_count,
            "next_cursor": self.next_cursor,
            "execution": "decision_only_not_executed",
            "media_seam": "not_wired",
        })
    }
}

/// Waiting entries of one queue in enqueue order (stable: equal
/// enqueue instants keep insertion order). Position is computed
/// over exactly this ordering.
pub fn waiting_entries_sorted<'a>(
    entries: &'a [QueueEntryRecord],
    queue_id: &str,
) -> Vec<&'a QueueEntryRecord> {
    let mut waiting: Vec<&QueueEntryRecord> = entries
        .iter()
        .filter(|e| e.queue_id == queue_id && e.state == "Waiting")
        .collect();
    waiting.sort_by_key(|e| e.enqueued_at);
    waiting
}

/// 1-based position of `entry_id` among the queue's waiting
/// callers, by enqueue order. None when the entry is not waiting.
pub fn queue_position(entries: &[QueueEntryRecord], queue_id: &str, entry_id: &str) -> Option<usize> {
    waiting_entries_sorted(entries, queue_id)
        .iter()
        .position(|e| e.id == entry_id)
        .map(|i| i + 1)
}

/// Estimated wait for the caller at 1-based `position`, as a pure
/// function of STATED queue data: (position - 1) x the queue's
/// stated average handle time, divided across the available
/// members (at least 1). None when the queue states no average
/// handle time — no estimate is invented. This is an ESTIMATE
/// computed from queue data, never a measured wait.
pub fn estimated_wait_secs(
    queue: &CallQueueRecord,
    position: usize,
    available_count: usize,
) -> Option<u64> {
    if position == 0 || queue.average_handle_time_secs == 0 {
        return None;
    }
    let servers = available_count.max(1) as u64;
    Some(((position - 1) as u64 * queue.average_handle_time_secs as u64) / servers)
}

/// Pure CM-5 ring-plan evaluation, in the CM-3 evaluator's style.
/// Given the queue, the reported member states, the queue's
/// entries and the evaluation instant:
/// - if a stated `max_wait_secs` (>0) is exceeded by the oldest
///   such waiting caller, the plan is that caller's overflow;
/// - else if no member is available, the plan is overflow;
/// - else legs per strategy: Simultaneous = every available
///   member at offset 0, in member order; Rotating = member order
///   rotated to start at `rotation_cursor`, leg i at offset
///   i x ring_timeout, and `next_cursor` advances by one;
///   LongestIdle = available members ordered by idle duration
///   descending (member order breaks ties deterministically),
///   leg i at offset i x ring_timeout.
/// Members with no reported state are NOT available — absence of a
/// report is never read as presence.
pub fn evaluate_queue_ring_plan(
    queue: &CallQueueRecord,
    states: &[QueueMemberStateRecord],
    entries: &[QueueEntryRecord],
    at_unix: i64,
) -> QueueRingPlan {
    let state_for = |member_id: &str| {
        states.iter().find(|st| {
            st.queue_id == queue.id && st.tenant_id == queue.tenant_id && st.member_id == member_id
        })
    };
    // Available members in queue member order, with idle input.
    let mut available: Vec<(usize, &QueueMember, i64)> = Vec::new();
    for (idx, m) in queue.members.iter().enumerate() {
        if let Some(st) = state_for(&m.member_id) {
            if st.available {
                available.push((idx, m, st.idle_secs(at_unix)));
            }
        }
    }
    let overflow_plan = |entry_id: Option<String>| {
        let (name, target) = queue.overflow.parts();
        QueueRingPlan {
            queue_id: queue.id.clone(),
            strategy: queue.ring_strategy,
            disposition: "overflow".to_string(),
            simultaneous: false,
            legs: Vec::new(),
            overflow_disposition: Some(name.to_string()),
            overflow_target: target,
            overflow_entry_id: entry_id,
            available_count: available.len(),
            next_cursor: queue.rotation_cursor,
        }
    };
    if queue.max_wait_secs > 0 {
        let exceeded = waiting_entries_sorted(entries, &queue.id).into_iter().find(|e| {
            at_unix - e.enqueued_at >= queue.max_wait_secs as i64
        });
        if let Some(e) = exceeded {
            return overflow_plan(Some(e.id.clone()));
        }
    }
    if available.is_empty() {
        return overflow_plan(None);
    }
    let (simultaneous, ordered, next_cursor) = match queue.ring_strategy {
        QueueRingStrategy::Simultaneous => (true, available.clone(), queue.rotation_cursor),
        QueueRingStrategy::Rotating => {
            let start = (queue.rotation_cursor % available.len() as u64) as usize;
            let mut rotated = available.clone();
            rotated.rotate_left(start);
            (false, rotated, queue.rotation_cursor + 1)
        }
        QueueRingStrategy::LongestIdle => {
            let mut ordered = available.clone();
            ordered.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
            (false, ordered, queue.rotation_cursor)
        }
    };
    let legs = ordered
        .iter()
        .enumerate()
        .map(|(i, (_, m, idle))| QueueRingLeg {
            order: i as u32,
            member_id: m.member_id.clone(),
            address: m.address.clone(),
            start_offset_secs: if simultaneous { 0 } else { (i as u32) * queue.ring_timeout_secs },
            idle_secs: *idle,
        })
        .collect();
    QueueRingPlan {
        queue_id: queue.id.clone(),
        strategy: queue.ring_strategy,
        disposition: "ring".to_string(),
        simultaneous,
        legs,
        overflow_disposition: None,
        overflow_target: None,
        overflow_entry_id: None,
        available_count: available.len(),
        next_cursor,
    }
}

#[derive(Deserialize)]
struct QueueRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    name: String,
    #[serde(default)]
    members: Vec<QueueMember>,
    ring_strategy: QueueRingStrategy,
    #[serde(default)]
    greeting_ref: Option<String>,
    #[serde(default)]
    hold_music_ref: Option<String>,
    #[serde(default)]
    hold_message_ref: Option<String>,
    #[serde(default)]
    announce_position: bool,
    #[serde(default)]
    announce_wait: bool,
    #[serde(default = "default_announcement_interval")]
    announcement_interval_secs: u32,
    #[serde(default)]
    max_wait_secs: u32,
    #[serde(default)]
    average_handle_time_secs: u32,
    #[serde(default = "default_ring_timeout")]
    ring_timeout_secs: u32,
    overflow: QueueOverflow,
}

fn queue_from_req(
    req: &QueueRequest,
    existing: Option<&CallQueueRecord>,
    new_id: String,
    at: i64,
) -> CallQueueRecord {
    CallQueueRecord {
        id: existing.map(|e| e.id.clone()).unwrap_or(new_id),
        tenant_id: existing.map(|e| e.tenant_id.clone()).unwrap_or_else(|| req.tenant.clone()),
        name: req.name.clone(),
        members: req.members.clone(),
        ring_strategy: req.ring_strategy,
        greeting_ref: req.greeting_ref.clone(),
        hold_music_ref: req.hold_music_ref.clone(),
        hold_message_ref: req.hold_message_ref.clone(),
        announce_position: req.announce_position,
        announce_wait: req.announce_wait,
        announcement_interval_secs: req.announcement_interval_secs,
        max_wait_secs: req.max_wait_secs,
        average_handle_time_secs: req.average_handle_time_secs,
        ring_timeout_secs: req.ring_timeout_secs,
        overflow: req.overflow.clone(),
        rotation_cursor: existing.map(|e| e.rotation_cursor).unwrap_or(0),
        created_at: existing.map(|e| e.created_at).unwrap_or(at),
        updated_at: at,
    }
}

fn create_queue(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: QueueRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let probe = queue_from_req(&req, None, "probe".to_string(), 0);
    let problems = validate_queue(&probe);
    if !problems.is_empty() {
        return invalid_queue_response(&problems);
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.call_queues.iter().any(|q| q.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("queue"),
        };
        let rec = queue_from_req(&req, None, id, now);
        body = rec.json();
        s.call_queues.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_queue_id", "call queue id already exists")
        }
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "created", "call_queue", body["id"].as_str().unwrap_or(""), None, Some(body.clone()));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn tenant_scoped_queue(s: &Store, id: &str, tenant: &str) -> Option<CallQueueRecord> {
    s.call_queues.iter().find(|q| q.id == id && q.tenant_id == tenant).cloned()
}

fn list_queues(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> =
            s.call_queues.iter().filter(|q| q.tenant_id == tenant).map(|q| q.json()).collect();
        Response::json(200, json!(items))
    })
}

fn get_queue(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_queue(s, id, &tenant) {
        Some(q) => Response::json(200, q.json()),
        None => typed_response(404, "queue_not_found", "call queue not found"),
    })
}

fn update_queue(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: QueueRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_queue(s, id, &req.tenant));
    let existing = match existing {
        Some(q) => q,
        None => return typed_response(404, "queue_not_found", "call queue not found"),
    };
    let rec = queue_from_req(&req, Some(&existing), existing.id.clone(), now_unix());
    let problems = validate_queue(&rec);
    if !problems.is_empty() {
        return invalid_queue_response(&problems);
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.call_queues.iter_mut().find(|q| q.id == id) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "updated", "call_queue", id, Some(existing.json()), Some(body.clone()));
            Response::json(200, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn delete_queue(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let existing = store.read(|s| tenant_scoped_queue(s, id, &tenant));
    let result = store.mutate(|s| {
        let before = s.call_queues.len();
        s.call_queues.retain(|q| !(q.id == id && q.tenant_id == tenant));
        if s.call_queues.len() == before {
            return Err(PlatformError::not_found("call queue not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &tenant, &actor, "deleted", "call_queue", id, existing.map(|q| q.json()), None);
            Response::json(200, json!({ "deleted": id }))
        }
        Err(e) if e.status == 404 => typed_response(404, "queue_not_found", "call queue not found"),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct MemberStateRequest {
    tenant: String,
    member_id: String,
    available: bool,
    #[serde(default)]
    last_call_completed_at: Option<i64>,
}

/// Report one member's queue state (adapter-style feed). The member
/// must belong to the queue; the report upserts the state record.
fn set_queue_member_state(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    queue_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: MemberStateRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let queue = store.read(|s| tenant_scoped_queue(s, queue_id, &req.tenant));
    let queue = match queue {
        Some(q) => q,
        None => return typed_response(404, "queue_not_found", "call queue not found"),
    };
    if !queue.members.iter().any(|m| m.member_id == req.member_id) {
        return typed_response(404, "queue_member_not_found", "member is not in this queue");
    }
    let now = now_unix();
    let rec = QueueMemberStateRecord {
        tenant_id: req.tenant.clone(),
        queue_id: queue_id.to_string(),
        member_id: req.member_id.clone(),
        available: req.available,
        last_call_completed_at: req.last_call_completed_at,
        updated_at: now,
    };
    let body = rec.json();
    let result = store.mutate(|s| {
        match s.queue_member_states.iter_mut().find(|st| {
            st.tenant_id == rec.tenant_id && st.queue_id == rec.queue_id && st.member_id == rec.member_id
        }) {
            Some(slot) => *slot = rec.clone(),
            None => s.queue_member_states.push(rec.clone()),
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_queue_member_states(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    queue_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    if store.read(|s| tenant_scoped_queue(s, queue_id, &tenant)).is_none() {
        return typed_response(404, "queue_not_found", "call queue not found");
    }
    store.read(|s| {
        let items: Vec<Value> = s
            .queue_member_states
            .iter()
            .filter(|st| st.tenant_id == tenant && st.queue_id == queue_id)
            .map(|st| st.json())
            .collect();
        Response::json(200, json!(items))
    })
}

#[derive(Deserialize)]
struct RingPlanRequest {
    tenant: String,
    #[serde(default)]
    at_unix: Option<i64>,
}

/// Ring-plan DECISION for the queue's next caller. For Rotating
/// queues the persisted cursor advances to the plan's next_cursor
/// when the plan rings — the plan is the decision; ringing itself
/// is the media seam's job (not wired).
fn queue_ring_plan(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    queue_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: RingPlanRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let at = req.at_unix.unwrap_or_else(now_unix);
    let snapshot = store.read(|s| {
        tenant_scoped_queue(s, queue_id, &req.tenant).map(|q| {
            (
                q,
                s.queue_member_states.iter().filter(|st| st.tenant_id == req.tenant).cloned().collect::<Vec<_>>(),
                s.queue_entries.iter().filter(|e| e.tenant_id == req.tenant).cloned().collect::<Vec<_>>(),
            )
        })
    });
    let (queue, states, entries) = match snapshot {
        Some(v) => v,
        None => return typed_response(404, "queue_not_found", "call queue not found"),
    };
    let plan = evaluate_queue_ring_plan(&queue, &states, &entries, at);
    let mut body = plan.json();
    body["tenant"] = json!(req.tenant);
    body["at_unix"] = json!(at);
    if plan.disposition == "ring" && plan.next_cursor != queue.rotation_cursor {
        let next = plan.next_cursor;
        let _ = store.mutate(|s| {
            if let Some(slot) =
                s.call_queues.iter_mut().find(|q| q.id == queue_id && q.tenant_id == req.tenant)
            {
                slot.rotation_cursor = next;
                slot.updated_at = now_unix();
            }
            Ok(())
        });
    }
    Response::json(200, body)
}

#[derive(Deserialize)]
struct EnqueueRequest {
    tenant: String,
    caller: String,
    #[serde(default)]
    call_id: Option<String>,
    #[serde(default)]
    enqueued_at: Option<i64>,
}

fn enqueue_caller(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    queue_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: EnqueueRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.caller.trim().is_empty() {
        return typed_response(400, "bad_request", "caller is required");
    }
    if store.read(|s| tenant_scoped_queue(s, queue_id, &req.tenant)).is_none() {
        return typed_response(404, "queue_not_found", "call queue not found");
    }
    // A supplied call_id must name an anchored call of this tenant.
    if let Some(call_id) = &req.call_id {
        let ok = store.read(|s| {
            s.anchored_calls.iter().any(|c| c.id == *call_id && c.tenant_id == req.tenant)
        });
        if !ok {
            return typed_response(404, "call_not_found", "anchored call not found");
        }
    }
    let now = now_unix();
    let enqueued_at = req.enqueued_at.unwrap_or(now);
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("queue-entry");
        let rec = QueueEntryRecord {
            id: id.clone(),
            tenant_id: req.tenant.clone(),
            queue_id: queue_id.to_string(),
            caller: req.caller.clone(),
            call_id: req.call_id.clone(),
            state: "Waiting".to_string(),
            enqueued_at,
            dequeued_at: None,
            callback_number: None,
            callback_requested_at: None,
            created_at: now,
            updated_at: now,
        };
        let position = {
            let mut all: Vec<QueueEntryRecord> = s
                .queue_entries
                .iter()
                .filter(|e| e.tenant_id == req.tenant && e.queue_id == queue_id)
                .cloned()
                .collect();
            all.push(rec.clone());
            queue_position(&all, queue_id, &id)
        };
        body = rec.json();
        body["position"] = json!(position);
        s.queue_entries.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_queue_entries(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    queue_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    if store.read(|s| tenant_scoped_queue(s, queue_id, &tenant)).is_none() {
        return typed_response(404, "queue_not_found", "call queue not found");
    }
    store.read(|s| {
        let entries: Vec<QueueEntryRecord> = s
            .queue_entries
            .iter()
            .filter(|e| e.tenant_id == tenant && e.queue_id == queue_id)
            .cloned()
            .collect();
        let items: Vec<Value> = entries
            .iter()
            .map(|e| {
                let mut j = e.json();
                j["position"] = json!(queue_position(&entries, queue_id, &e.id));
                j
            })
            .collect();
        Response::json(200, json!(items))
    })
}

fn tenant_scoped_entry(s: &Store, queue_id: &str, entry_id: &str, tenant: &str) -> Option<QueueEntryRecord> {
    s.queue_entries
        .iter()
        .find(|e| e.id == entry_id && e.queue_id == queue_id && e.tenant_id == tenant)
        .cloned()
}

/// Position + wait announcement DECISION for one waiting entry:
/// its 1-based position, the estimated wait (labelled an estimate
/// computed from stated queue data), and the announcement settings
/// that govern what WOULD be announced. Nothing is announced —
/// announcement playback is the media seam's job (not wired).
fn queue_entry_position(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    queue_id: &str,
    entry_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let at = query_param(&request.query, "at_unix")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(now_unix);
    store.read(|s| {
        let queue = match tenant_scoped_queue(s, queue_id, &tenant) {
            Some(q) => q,
            None => return typed_response(404, "queue_not_found", "call queue not found"),
        };
        let entry = match tenant_scoped_entry(s, queue_id, entry_id, &tenant) {
            Some(e) => e,
            None => return typed_response(404, "queue_entry_not_found", "queue entry not found"),
        };
        let entries: Vec<QueueEntryRecord> = s
            .queue_entries
            .iter()
            .filter(|e| e.tenant_id == tenant && e.queue_id == queue_id)
            .cloned()
            .collect();
        let position = queue_position(&entries, queue_id, entry_id);
        let available_count = queue
            .members
            .iter()
            .filter(|m| {
                s.queue_member_states.iter().any(|st| {
                    st.tenant_id == tenant
                        && st.queue_id == queue_id
                        && st.member_id == m.member_id
                        && st.available
                })
            })
            .count();
        let estimate = position.and_then(|pos| estimated_wait_secs(&queue, pos, available_count));
        let waited_secs = (at - entry.enqueued_at).max(0);
        let max_wait_exceeded = entry.state == "Waiting"
            && queue.max_wait_secs > 0
            && waited_secs >= queue.max_wait_secs as i64;
        Response::json(
            200,
            json!({
                "queue_id": queue_id,
                "entry_id": entry_id,
                "tenant_id": tenant,
                "state": entry.state,
                "position": position,
                "estimated_wait_secs": estimate,
                "estimate_basis": "estimate_computed_from_queue_average_handle_time_not_measured",
                "waited_secs": waited_secs,
                "max_wait_secs": queue.max_wait_secs,
                "max_wait_exceeded": max_wait_exceeded,
                "announcement": {
                    "position_announcement_enabled": queue.announce_position,
                    "wait_announcement_enabled": queue.announce_wait,
                    "announcement_interval_secs": queue.announcement_interval_secs,
                    "announcement_playback_seam": "not_wired",
                },
                "media_seam": "not_wired",
                "at_unix": at,
            }),
        )
    })
}

fn dequeue_entry(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    queue_id: &str,
    entry_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TenantOnlyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let at = now_unix();
    let result = store.mutate(|s| {
        let entry = s
            .queue_entries
            .iter_mut()
            .find(|e| e.id == entry_id && e.queue_id == queue_id && e.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("queue entry not found"))?;
        entry.apply_dequeue(at).map_err(|code| PlatformError::new(409, code))?;
        Ok(entry.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "queue_entry_not_found", "queue entry not found")
        }
        Err(e) if e.status == 409 => typed_response(409, "illegal_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct CallbackRequest {
    tenant: String,
    callback_number: String,
}

/// Callback-from-queue (CM-5): the waiting caller asks to be
/// called back instead of holding. This records the request and
/// removes the caller from the waiting list; placing the callback
/// call is the media seam's job (not wired), so the record's
/// callback_state is "requested_not_placed", never "placed".
fn request_queue_callback(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    queue_id: &str,
    entry_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CallbackRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.callback_number.trim().is_empty() {
        return typed_response(400, "bad_request", "callback_number is required");
    }
    let at = now_unix();
    let result = store.mutate(|s| {
        let entry = s
            .queue_entries
            .iter_mut()
            .find(|e| e.id == entry_id && e.queue_id == queue_id && e.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("queue entry not found"))?;
        entry
            .apply_callback(&req.callback_number, at)
            .map_err(|code| PlatformError::new(409, code))?;
        Ok(entry.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "queue_entry_not_found", "queue entry not found")
        }
        Err(e) if e.status == 409 => typed_response(409, "illegal_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}


// ---------------------------------------------------------------------------
// CM-8 — call recording control plane (lane L-46)
// Spec row CM-8 as written (the L-46 brief's "CM-13" label is the
// mismatch flagged in the module docs): "Call recording: on-demand
// (all tiers) + automatic per user/queue …, retention policies,
// access-controlled playback, recording announcements" — mapping
// "Comms core media fork → Garage; policy + consent-announcement
// engine (Q-43); retention rides the org retention engine (E-14)".
// This service implements the policy + consent + retention + access
// control plane. The media fork is NOT wired: no audio is captured,
// stored, or played back here, and no record ever claims otherwise.
// ---------------------------------------------------------------------------

/// Roles permitted to list / read / "play back" recording sessions.
/// Playback is access-controlled per CM-8; a plain member role (or
/// no role) is refused typed, even inside the owning tenant.
pub fn recording_access_permitted(role: Option<&str>) -> bool {
    matches!(role, Some("owner") | Some("admin") | Some("supervisor"))
}

/// One recording policy (CM-8). Scope is exactly one of
/// tenant / DID / user / queue; `mode` is "always" (automatic),
/// "on_demand", or "never". Tier gates are plan data, not capability
/// differences (Q-43), so the mode itself carries the gate.
/// `consent_announcement` is the Q-43 announcement flag snapshotted
/// onto every session the policy governs. `storage_class` /
/// `storage_ref` name the *intended* Garage class/ref — a policy
/// pointer only; nothing is written there by this service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingPolicyRecord {
    pub id: String,
    pub tenant_id: String,
    /// "tenant" | "did" | "user" | "queue"
    pub scope_kind: String,
    /// Tenant label, DID, user id, or queue id, per `scope_kind`.
    pub scope_id: String,
    /// Convenience mirror of `scope_id` when `scope_kind == "did"`.
    #[serde(default)]
    pub did: Option<String>,
    /// "always" | "on_demand" | "never"
    pub mode: String,
    pub consent_announcement: bool,
    pub retention_days: u32,
    pub storage_class: String,
    #[serde(default)]
    pub storage_ref: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl RecordingPolicyRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "scope_kind": self.scope_kind,
            "scope_id": self.scope_id,
            "did": self.did,
            "mode": self.mode,
            "consent_announcement": self.consent_announcement,
            "retention_days": self.retention_days,
            "storage_class": self.storage_class,
            "storage_ref": self.storage_ref,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// Validate a recording policy on save. Returns problem codes
/// (empty = valid), in the `validate_rule` style.
pub fn validate_recording_policy(p: &RecordingPolicyRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if !matches!(p.scope_kind.as_str(), "tenant" | "did" | "user" | "queue") {
        problems.push("bad_scope_kind".to_string());
    }
    if p.scope_id.trim().is_empty() {
        problems.push("empty_scope_id".to_string());
    }
    if p.scope_kind == "did" && p.did.as_deref().map(|d| d.trim().is_empty()).unwrap_or(true) {
        problems.push("missing_did".to_string());
    }
    if !matches!(p.mode.as_str(), "always" | "on_demand" | "never") {
        problems.push("bad_mode".to_string());
    }
    if p.retention_days > 3650 {
        problems.push("bad_retention_days".to_string());
    }
    if p.storage_class.trim().is_empty() {
        problems.push("empty_storage_class".to_string());
    }
    problems
}

fn invalid_policy_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("recording policy invalid: {}", problems.join(", ")),
            "code": "invalid_recording_policy",
            "details": problems,
        }),
    )
}

/// Resolve the policy governing a recording start for
/// (tenant, DID): an exact DID-scoped policy wins, then a
/// tenant-scoped policy. User/queue-scoped policies are stored and
/// managed here but are not auto-resolved by DID alone — a start
/// may name one explicitly by `policy_id`.
pub fn resolve_recording_policy<'a>(
    policies: &'a [RecordingPolicyRecord],
    tenant_id: &str,
    did: &str,
) -> Option<&'a RecordingPolicyRecord> {
    let scoped: Vec<&RecordingPolicyRecord> =
        policies.iter().filter(|p| p.tenant_id == tenant_id).collect();
    scoped
        .iter()
        .find(|p| p.scope_kind == "did" && p.scope_id == did)
        .or_else(|| scoped.iter().find(|p| p.scope_kind == "tenant"))
        .copied()
}

/// One recording session (CM-8): a control-plane record tied to an
/// anchored call. `capture_state` is "not_captured" for the life of
/// the record while the media seam is not wired — start/stop move
/// only `session_state` ("open" / "closed"). `duration_secs`,
/// `storage_ref`, and `audio_artifact` are present in JSON as null
/// forever in this state: no duration is fabricated from wall time
/// and no artifact is invented.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingSessionRecord {
    pub id: String,
    pub tenant_id: String,
    pub call_id: String,
    pub did: String,
    pub policy_id: String,
    /// Policy mode snapshot at start: "always" | "on_demand".
    pub mode: String,
    /// Q-43 consent-announcement flag snapshot from the policy.
    pub consent_announcement: bool,
    /// "open" | "closed" — control-plane state only.
    pub session_state: String,
    /// Always "not_captured" while the media seam is not wired.
    pub capture_state: String,
    pub started_at: i64,
    #[serde(default)]
    pub stopped_at: Option<i64>,
    pub created_at: i64,
}

impl RecordingSessionRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "call_id": self.call_id,
            "did": self.did,
            "policy_id": self.policy_id,
            "mode": self.mode,
            "consent_announcement": self.consent_announcement,
            "session_state": self.session_state,
            "capture_state": self.capture_state,
            "media_seam": "not_wired",
            "duration_secs": Value::Null,
            "storage_ref": Value::Null,
            "audio_artifact": Value::Null,
            "started_at": self.started_at,
            "stopped_at": self.stopped_at,
            "created_at": self.created_at,
        })
    }

    /// The timestamp retention is measured from: stop time when
    /// closed, start time while still open.
    pub fn retention_clock(&self) -> i64 {
        self.stopped_at.unwrap_or(self.started_at)
    }
}

/// One line of a retention sweep plan: a session, its policy's
/// retention, when it expires, and whether it is expired at the
/// evaluation instant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetentionPlanEntry {
    pub session_id: String,
    pub policy_id: String,
    pub retention_days: u32,
    pub expires_at: i64,
    pub expired: bool,
}

/// Pure CM-8 retention evaluation: given sessions + policies and an
/// evaluation instant, mark exactly the sessions whose
/// retention clock + retention_days has passed. Sessions whose
/// policy is unknown are never marked expired (no policy, no
/// deletion basis). This returns a PLAN — deleting anything is
/// behind the object-store seam and is not executed here.
pub fn retention_plan(
    sessions: &[RecordingSessionRecord],
    policies: &[RecordingPolicyRecord],
    at_unix: i64,
) -> Vec<RetentionPlanEntry> {
    sessions
        .iter()
        .filter_map(|s| {
            let policy = policies
                .iter()
                .find(|p| p.id == s.policy_id && p.tenant_id == s.tenant_id)?;
            let expires_at = s.retention_clock() + (policy.retention_days as i64) * 86_400;
            Some(RetentionPlanEntry {
                session_id: s.id.clone(),
                policy_id: policy.id.clone(),
                retention_days: policy.retention_days,
                expires_at,
                expired: at_unix >= expires_at,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct RecordingPolicyRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    #[serde(default = "default_scope_kind")]
    scope_kind: String,
    scope_id: String,
    #[serde(default)]
    did: Option<String>,
    mode: String,
    #[serde(default)]
    consent_announcement: bool,
    #[serde(default = "default_retention_days")]
    retention_days: u32,
    #[serde(default = "default_storage_class")]
    storage_class: String,
    #[serde(default)]
    storage_ref: Option<String>,
}

fn default_scope_kind() -> String {
    "tenant".to_string()
}
fn default_retention_days() -> u32 {
    90
}
fn default_storage_class() -> String {
    "garage-standard".to_string()
}

fn policy_from_req(
    req: &RecordingPolicyRequest,
    existing: Option<&RecordingPolicyRecord>,
    new_id: String,
    at: i64,
) -> RecordingPolicyRecord {
    let did = req.did.clone().or_else(|| {
        if req.scope_kind == "did" {
            Some(req.scope_id.clone())
        } else {
            None
        }
    });
    RecordingPolicyRecord {
        id: existing.map(|e| e.id.clone()).unwrap_or(new_id),
        tenant_id: existing.map(|e| e.tenant_id.clone()).unwrap_or_else(|| req.tenant.clone()),
        scope_kind: req.scope_kind.clone(),
        scope_id: req.scope_id.clone(),
        did,
        mode: req.mode.clone(),
        consent_announcement: req.consent_announcement,
        retention_days: req.retention_days,
        storage_class: req.storage_class.clone(),
        storage_ref: req.storage_ref.clone(),
        created_at: existing.map(|e| e.created_at).unwrap_or(at),
        updated_at: at,
    }
}

fn create_recording_policy(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: RecordingPolicyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let probe = policy_from_req(&req, None, "probe".to_string(), 0);
    let problems = validate_recording_policy(&probe);
    if !problems.is_empty() {
        return invalid_policy_response(&problems);
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.recording_policies.iter().any(|p| p.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("rec-policy"),
        };
        let rec = policy_from_req(&req, None, id, now);
        body = rec.json();
        s.recording_policies.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_policy_id", "recording policy id already exists")
        }
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "created", "recording_policy", body["id"].as_str().unwrap_or(""), None, Some(body.clone()));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_recording_policies(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .recording_policies
            .iter()
            .filter(|p| p.tenant_id == tenant)
            .map(|p| p.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn tenant_scoped_policy(s: &Store, id: &str, tenant: &str) -> Option<RecordingPolicyRecord> {
    s.recording_policies.iter().find(|p| p.id == id && p.tenant_id == tenant).cloned()
}

fn get_recording_policy(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_policy(s, id, &tenant) {
        Some(p) => Response::json(200, p.json()),
        None => typed_response(404, "policy_not_found", "recording policy not found"),
    })
}

fn update_recording_policy(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: RecordingPolicyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_policy(s, id, &req.tenant));
    let existing = match existing {
        Some(p) => p,
        None => return typed_response(404, "policy_not_found", "recording policy not found"),
    };
    let rec = policy_from_req(&req, Some(&existing), existing.id.clone(), now_unix());
    let problems = validate_recording_policy(&rec);
    if !problems.is_empty() {
        return invalid_policy_response(&problems);
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.recording_policies.iter_mut().find(|p| p.id == id) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "updated", "recording_policy", id, Some(existing.json()), Some(body.clone()));
            Response::json(200, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn delete_recording_policy(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let existing = store.read(|s| tenant_scoped_policy(s, id, &tenant));
    let result = store.mutate(|s| {
        let before = s.recording_policies.len();
        s.recording_policies.retain(|p| !(p.id == id && p.tenant_id == tenant));
        if s.recording_policies.len() == before {
            return Err(PlatformError::not_found("recording policy not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &tenant, &actor, "deleted", "recording_policy", id, existing.map(|p| p.json()), None);
            Response::json(200, json!({ "deleted": id }))
        }
        Err(e) if e.status == 404 => {
            typed_response(404, "policy_not_found", "recording policy not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct RecordingStartRequest {
    tenant: String,
    call_id: String,
    did: String,
    #[serde(default)]
    policy_id: Option<String>,
}

fn start_recording_session(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: RecordingStartRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.call_id.trim().is_empty() || req.did.trim().is_empty() {
        return typed_response(400, "bad_request", "call_id and did are required");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        // The session is tied to a real anchored call of this tenant.
        let call = match s
            .anchored_calls
            .iter()
            .find(|c| c.id == req.call_id && c.tenant_id == req.tenant)
        {
            Some(c) => c.clone(),
            None => {
                status = 404;
                return Ok(());
            }
        };
        if call.state == "Ended" {
            status = 409;
            body = json!({ "error": "call_ended" });
            return Ok(());
        }
        if call.state != "Active" {
            status = 409;
            body = json!({ "error": "call_not_active" });
            return Ok(());
        }
        if s.recording_sessions
            .iter()
            .any(|x| x.tenant_id == req.tenant && x.call_id == req.call_id && x.session_state == "open")
        {
            status = 409;
            body = json!({ "error": "recording_session_already_open" });
            return Ok(());
        }
        let policy = match &req.policy_id {
            Some(pid) => s
                .recording_policies
                .iter()
                .find(|p| p.id == *pid && p.tenant_id == req.tenant)
                .cloned(),
            None => resolve_recording_policy(&s.recording_policies, &req.tenant, &req.did).cloned(),
        };
        let policy = match policy {
            Some(p) => p,
            None => {
                status = 404;
                body = json!({ "error": "policy_not_found" });
                return Ok(());
            }
        };
        if policy.mode == "never" {
            status = 403;
            body = json!({ "error": "recording_not_permitted" });
            return Ok(());
        }
        let id = s.next_id("rec");
        let rec = RecordingSessionRecord {
            id,
            tenant_id: req.tenant.clone(),
            call_id: req.call_id.clone(),
            did: req.did.clone(),
            policy_id: policy.id.clone(),
            mode: policy.mode.clone(),
            consent_announcement: policy.consent_announcement,
            session_state: "open".to_string(),
            capture_state: "not_captured".to_string(),
            started_at: now,
            stopped_at: None,
            created_at: now,
        };
        body = rec.json();
        s.recording_sessions.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 201 => Response::json(201, body),
        Ok(()) if status == 404 && body["error"] == "policy_not_found" => {
            typed_response(404, "policy_not_found", "no recording policy governs this DID")
        }
        Ok(()) if status == 404 => typed_response(404, "call_not_found", "anchored call not found"),
        Ok(()) if status == 403 => {
            typed_response(403, "recording_not_permitted", "recording policy mode is never")
        }
        Ok(()) => typed_response(409, "illegal_transition", body["error"].as_str().unwrap_or("illegal transition")),
        Err(e) => Response::from_error(&e),
    }
}

fn tenant_scoped_session(s: &Store, id: &str, tenant: &str) -> Option<RecordingSessionRecord> {
    s.recording_sessions.iter().find(|x| x.id == id && x.tenant_id == tenant).cloned()
}

fn check_recording_access(request: &Request) -> Result<String, Response> {
    let role = query_param(&request.query, "role");
    if recording_access_permitted(role.as_deref()) {
        Ok(role.unwrap())
    } else {
        Err(typed_response(
            403,
            "recording_access_denied",
            "recording access requires an owner, admin or supervisor role",
        ))
    }
}

fn list_recording_sessions(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    if let Err(resp) = check_recording_access(request) {
        return resp;
    }
    store.read(|s| {
        let items: Vec<Value> = s
            .recording_sessions
            .iter()
            .filter(|x| x.tenant_id == tenant)
            .map(|x| x.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_recording_session(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    if let Err(resp) = check_recording_access(request) {
        return resp;
    }
    store.read(|s| match tenant_scoped_session(s, id, &tenant) {
        Some(x) => Response::json(200, x.json()),
        None => typed_response(404, "recording_not_found", "recording session not found"),
    })
}

fn stop_recording_session(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TenantOnlyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let at = now_unix();
    let result = store.mutate(|s| {
        let sess = s
            .recording_sessions
            .iter_mut()
            .find(|x| x.id == id && x.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("recording session not found"))?;
        if sess.session_state == "closed" {
            return Err(PlatformError::new(409, "recording_session_closed"));
        }
        sess.session_state = "closed".to_string();
        sess.stopped_at = Some(at);
        // capture_state deliberately unchanged: stopping the control
        // plane captures nothing — the media seam never confirmed
        // any audio, so the record stays "not_captured".
        Ok(sess.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "recording_not_found", "recording session not found")
        }
        Err(e) if e.status == 409 => typed_response(409, "illegal_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct PlaybackRequest {
    tenant: String,
    #[serde(default)]
    role: Option<String>,
}

/// Access-controlled playback (CM-8): tenant scope + permitted role
/// are both required. Playback itself is a seam — this returns the
/// typed not-wired response, never audio bytes, because no audio
/// was ever captured through the unwired media seam.
fn playback_recording_session(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PlaybackRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if !recording_access_permitted(req.role.as_deref()) {
        return typed_response(
            403,
            "recording_access_denied",
            "recording access requires an owner, admin or supervisor role",
        );
    }
    store.read(|s| match tenant_scoped_session(s, id, &req.tenant) {
        Some(x) => Response::json(
            200,
            json!({
                "session_id": x.id,
                "tenant_id": x.tenant_id,
                "capture_state": x.capture_state,
                "playback_seam": "not_wired",
                "media_seam": "not_wired",
                "audio_available": false,
                "audio_artifact": Value::Null,
                "duration_secs": Value::Null,
            }),
        ),
        None => typed_response(404, "recording_not_found", "recording session not found"),
    })
}

#[derive(Deserialize)]
struct RetentionPlanRequest {
    tenant: String,
    #[serde(default)]
    at_unix: Option<i64>,
}

/// Retention sweep PLAN (CM-8 / E-14 ride): which of this tenant's
/// sessions are expired at the evaluation instant. Deletion is NOT
/// executed — it sits behind the object-store seam, reported here
/// as typed not-wired.
fn recording_retention_plan(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: RetentionPlanRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let at = req.at_unix.unwrap_or_else(now_unix);
    store.read(|s| {
        let sessions: Vec<RecordingSessionRecord> = s
            .recording_sessions
            .iter()
            .filter(|x| x.tenant_id == req.tenant)
            .cloned()
            .collect();
        let policies: Vec<RecordingPolicyRecord> = s
            .recording_policies
            .iter()
            .filter(|p| p.tenant_id == req.tenant)
            .cloned()
            .collect();
        let plan = retention_plan(&sessions, &policies, at);
        let expired: Vec<Value> = plan
            .iter()
            .filter(|e| e.expired)
            .map(|e| json!({
                "session_id": e.session_id,
                "policy_id": e.policy_id,
                "retention_days": e.retention_days,
                "expires_at": e.expires_at,
                "expired": true,
            }))
            .collect();
        Response::json(
            200,
            json!({
                "tenant": req.tenant,
                "at_unix": at,
                "expired": expired,
                "expired_count": plan.iter().filter(|e| e.expired).count(),
                "kept_count": plan.iter().filter(|e| !e.expired).count(),
                "deletion": "not_executed",
                "object_store_seam": "not_wired",
                "media_seam": "not_wired",
            }),
        )
    })
}

// ---------------------------------------------------------------------------
// CM-30 — E911 location registry (lane L-46)
// Spec row CM-30 as written (the L-46 brief's "CM-16" label is the
// mismatch flagged in the module docs): "E911: a registered service
// location per user/device, location-update prompts when a device
// moves, emergency calls routed with the registered location" —
// mapping "Location registry in the comms core + the carrier leg's
// emergency routing. Access class: PARTNER-GATED leg, our registry
// — the suite owns the data and the nagging; the carrier owns the
// route (Q-41)". This service is the registry: records, the
// one-current-per-DID invariant, history, audit, the
// dispatchable-location read, and the staleness prompt. No
// emergency call is placed or simulated here.
// ---------------------------------------------------------------------------

/// How long a registered location may go unconfirmed before the
/// dispatchable read raises the Q-41 update prompt (90 days).
pub const E911_REVIEW_AFTER_SECS: i64 = 90 * 86_400;

/// One registered E911 service location (CM-30) for a DID, scoped
/// to a tenant, optionally bound to a user and/or a device.
/// `status` is "Current" for exactly one record per (tenant, DID)
/// at any time; superseded records stay in the store as history
/// with `status: "Superseded"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E911LocationRecord {
    pub id: String,
    pub tenant_id: String,
    pub did: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    // Civic address fields.
    pub street_address: String,
    #[serde(default)]
    pub unit: Option<String>,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
    /// Extra dispatchable detail (floor, suite, building, …).
    #[serde(default)]
    pub location_detail: Option<String>,
    /// "Current" | "Superseded"
    pub status: String,
    pub version: u32,
    pub created_at: i64,
    #[serde(default)]
    pub superseded_at: Option<i64>,
}

impl E911LocationRecord {
    /// The single-line dispatchable location the carrier emergency
    /// leg would route with — composed from the civic fields, in
    /// registration order, nothing added that was not registered.
    pub fn dispatchable_address(&self) -> String {
        let mut street = self.street_address.clone();
        if let Some(unit) = &self.unit {
            if !unit.trim().is_empty() {
                street = format!("{street} {unit}");
            }
        }
        let mut out = format!(
            "{street}, {}, {} {}, {}",
            self.city, self.state, self.postal_code, self.country
        );
        if let Some(detail) = &self.location_detail {
            if !detail.trim().is_empty() {
                out = format!("{out} ({detail})");
            }
        }
        out
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "did": self.did,
            "user_id": self.user_id,
            "device_id": self.device_id,
            "street_address": self.street_address,
            "unit": self.unit,
            "city": self.city,
            "state": self.state,
            "postal_code": self.postal_code,
            "country": self.country,
            "location_detail": self.location_detail,
            "dispatchable_address": self.dispatchable_address(),
            "status": self.status,
            "version": self.version,
            "created_at": self.created_at,
            "superseded_at": self.superseded_at,
        })
    }
}

/// One CM-30 audit-trail entry: a registration or a supersession,
/// in order, per tenant + DID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E911AuditEntry {
    pub id: String,
    pub tenant_id: String,
    pub did: String,
    pub location_id: String,
    /// "registered" | "superseded"
    pub action: String,
    #[serde(default)]
    pub actor: Option<String>,
    pub at_unix: i64,
}

impl E911AuditEntry {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "did": self.did,
            "location_id": self.location_id,
            "action": self.action,
            "actor": self.actor,
            "at_unix": self.at_unix,
        })
    }
}

fn is_us_country(country: &str) -> bool {
    matches!(country.trim().to_ascii_uppercase().as_str(), "US" | "USA" | "UNITED STATES")
}

/// Postal shape: US ZIP = 5 digits, optionally +4; elsewhere a
/// 3–10 char alphanumeric code allowing spaces/hyphens.
pub fn postal_code_valid(country: &str, postal: &str) -> bool {
    let p = postal.trim();
    if is_us_country(country) {
        let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
        match p.split_once('-') {
            None => p.len() == 5 && digits(p),
            Some((a, b)) => a.len() == 5 && digits(a) && b.len() == 4 && digits(b),
        }
    } else {
        (3..=10).contains(&p.len())
            && p.chars().all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-')
    }
}

/// Validate a civic address on registration. Returns problem codes
/// (empty = valid): every required field present and non-empty,
/// state shape for US addresses, postal shape per country.
pub fn validate_e911_address(
    street_address: &str,
    city: &str,
    state: &str,
    postal_code: &str,
    country: &str,
) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if street_address.trim().is_empty() {
        problems.push("missing_street_address".to_string());
    }
    if city.trim().is_empty() {
        problems.push("missing_city".to_string());
    }
    if state.trim().is_empty() {
        problems.push("missing_state".to_string());
    } else if is_us_country(country)
        && !(state.trim().len() == 2 && state.trim().chars().all(|c| c.is_ascii_alphabetic()))
    {
        problems.push("bad_state".to_string());
    }
    if postal_code.trim().is_empty() {
        problems.push("missing_postal_code".to_string());
    } else if !postal_code_valid(country, postal_code) {
        problems.push("bad_postal_code".to_string());
    }
    if country.trim().is_empty() {
        problems.push("missing_country".to_string());
    }
    problems
}

fn invalid_e911_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("e911 address invalid: {}", problems.join(", ")),
            "code": "invalid_e911_address",
            "details": problems,
        }),
    )
}

/// Q-41 staleness: a current registration older than
/// [`E911_REVIEW_AFTER_SECS`] without supersession raises the
/// location-update prompt on read. Never a silent set-and-forget.
pub fn e911_update_prompt_due(location: &E911LocationRecord, at_unix: i64) -> bool {
    registry_update_prompt_due(&E911RegistryRecord::from_did_record(location), at_unix)
}

/// Register `new_rec` as the current location for its
/// (tenant, DID): every previously-current record for that DID is
/// superseded (history retained), the new record's version is the
/// next per-DID version, and both events land on the audit trail.
/// Pure over the two vecs so the invariant is unit-testable
/// without HTTP. Audit ids are supplied by the caller (the store
/// sequence owns id allocation).
pub fn apply_e911_registration(
    locations: &mut Vec<E911LocationRecord>,
    audit: &mut Vec<E911AuditEntry>,
    new_rec: E911LocationRecord,
    superseded_audit_id: Option<String>,
    registered_audit_id: String,
    at: i64,
) {
    // Lane L-129: this per-DID projection is a compatibility
    // shim over the unified implementation
    // (`apply_e911_registration_unified`) — one supersession
    // algorithm, over the one registry.
    let mut unified: Vec<E911RegistryRecord> =
        locations.iter().map(E911RegistryRecord::from_did_record).collect();
    apply_e911_registration_unified(
        &mut unified,
        audit,
        E911RegistryRecord::from_did_record(&new_rec),
        superseded_audit_id,
        registered_audit_id,
        at,
    );
    *locations = unified.iter().filter_map(|r| r.to_did_record()).collect();
}

#[derive(Deserialize)]
struct E911LocationRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    did: String,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    street_address: String,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    city: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    postal_code: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    location_detail: Option<String>,
    #[serde(default)]
    actor: Option<String>,
}

fn e911_record_from_req(req: &E911LocationRequest, id: String) -> E911LocationRecord {
    E911LocationRecord {
        id,
        tenant_id: req.tenant.clone(),
        did: req.did.clone(),
        user_id: req.user_id.clone(),
        device_id: req.device_id.clone(),
        street_address: req.street_address.clone(),
        unit: req.unit.clone(),
        city: req.city.clone(),
        state: req.state.clone(),
        postal_code: req.postal_code.clone(),
        country: req.country.clone(),
        location_detail: req.location_detail.clone(),
        status: "Current".to_string(),
        version: 0,
        created_at: 0,
        superseded_at: None,
    }
}

fn register_e911_location(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: E911LocationRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.did.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant and did are required");
    }
    let problems = validate_e911_address(
        &req.street_address,
        &req.city,
        &req.state,
        &req.postal_code,
        &req.country,
    );
    if !problems.is_empty() {
        return invalid_e911_response(&problems);
    }
    let now = now_unix();
    let actor = req.actor.clone();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(id) = &req.id {
            if s.e911_registry.iter().any(|l| l.id == *id && l.subject_kind == "did") {
                status = 409;
                return Ok(());
            }
        }
        let id = match &req.id {
            Some(id) => id.clone(),
            None => s.next_id("e911"),
        };
        let rec = e911_record_from_req(&req, id);
        // Audit ids come from the store sequence; a supersession
        // entry is only allocated when a current record exists.
        let has_current = s.e911_registry.iter().any(|l| {
            l.tenant_id == req.tenant && l.subject_kind == "did" && l.subject_id == req.did && l.status == "Current"
        });
        let superseded_audit_id = if has_current { Some(s.next_id("e911-audit")) } else { None };
        let registered_audit_id = s.next_id("e911-audit");
        let mut registry = std::mem::take(&mut s.e911_registry);
        let mut audit = std::mem::take(&mut s.e911_audit);
        apply_e911_registration_unified(
            &mut registry,
            &mut audit,
            E911RegistryRecord::from_did_record(&rec),
            superseded_audit_id,
            registered_audit_id,
            now,
        );
        if let Some(entry) = audit.iter_mut().rev().find(|a| a.location_id == rec.id) {
            entry.actor = actor.clone();
        }
        s.e911_registry = registry;
        s.e911_audit = audit;
        body = s
            .e911_registry
            .iter()
            .find(|l| l.id == rec.id && l.subject_kind == "did")
            .map(|l| l.json_did())
            .unwrap_or(Value::Null);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_location_id", "e911 location id already exists")
        }
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_e911_locations(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let did = query_param(&request.query, "did");
    store.read(|s| {
        let items: Vec<Value> = s
            .e911_registry
            .iter()
            .filter(|l| {
                l.subject_kind == "did"
                    && l.tenant_id == tenant
                    && did.as_deref().map(|d| l.subject_id == d).unwrap_or(true)
            })
            .map(|l| l.json_did())
            .collect();
        Response::json(200, json!(items))
    })
}

fn tenant_scoped_location(s: &Store, id: &str, tenant: &str) -> Option<E911LocationRecord> {
    s.e911_registry
        .iter()
        .find(|l| l.id == id && l.tenant_id == tenant && l.subject_kind == "did")
        .and_then(|r| r.to_did_record())
}

fn current_e911_location(s: &Store, tenant: &str, did: &str) -> Option<E911LocationRecord> {
    s.e911_registry
        .iter()
        .find(|l| {
            l.tenant_id == tenant && l.subject_kind == "did" && l.subject_id == did && l.status == "Current"
        })
        .and_then(|r| r.to_did_record())
}

fn get_e911_location(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_location(s, id, &tenant) {
        Some(l) => Response::json(200, l.json()),
        None => typed_response(404, "e911_location_not_found", "e911 location not found"),
    })
}

fn get_current_e911_location(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let did = match query_param(&request.query, "did") {
        Some(d) if !d.is_empty() => d,
        _ => return typed_response(400, "bad_request", "a did query parameter is required"),
    };
    store.read(|s| match current_e911_location(s, &tenant, &did) {
        Some(l) => Response::json(200, l.json()),
        None => typed_response(404, "e911_location_not_found", "no current e911 location for this DID"),
    })
}

/// Update = supersede (CM-30): a PUT against the current location
/// registers a new version with the supplied civic address and the
/// old record becomes history. Updating a superseded record is a
/// typed 409 — history is immutable.
fn update_e911_location(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: E911LocationRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_location(s, id, &req.tenant));
    let existing = match existing {
        Some(l) => l,
        None => return typed_response(404, "e911_location_not_found", "e911 location not found"),
    };
    if existing.status != "Current" {
        return typed_response(409, "location_superseded", "a superseded location is history and cannot be updated");
    }
    if !req.did.trim().is_empty() && req.did != existing.did {
        return typed_response(400, "bad_request", "did cannot change on update; register the new DID instead");
    }
    let problems = validate_e911_address(
        &req.street_address,
        &req.city,
        &req.state,
        &req.postal_code,
        &req.country,
    );
    if !problems.is_empty() {
        return invalid_e911_response(&problems);
    }
    let now = now_unix();
    let actor = req.actor.clone();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let new_id = s.next_id("e911");
        let mut rec_req = E911LocationRequest {
            id: None,
            tenant: existing.tenant_id.clone(),
            did: existing.did.clone(),
            user_id: req.user_id.clone().or_else(|| existing.user_id.clone()),
            device_id: req.device_id.clone().or_else(|| existing.device_id.clone()),
            street_address: req.street_address.clone(),
            unit: req.unit.clone(),
            city: req.city.clone(),
            state: req.state.clone(),
            postal_code: req.postal_code.clone(),
            country: req.country.clone(),
            location_detail: req.location_detail.clone(),
            actor: None,
        };
        let _ = &mut rec_req;
        let rec = e911_record_from_req(&rec_req, new_id);
        let superseded_audit_id = Some(s.next_id("e911-audit"));
        let registered_audit_id = s.next_id("e911-audit");
        let mut registry = std::mem::take(&mut s.e911_registry);
        let mut audit = std::mem::take(&mut s.e911_audit);
        apply_e911_registration_unified(
            &mut registry,
            &mut audit,
            E911RegistryRecord::from_did_record(&rec),
            superseded_audit_id,
            registered_audit_id,
            now,
        );
        if let Some(entry) = audit.iter_mut().rev().find(|a| a.location_id == rec.id) {
            entry.actor = actor.clone();
        }
        s.e911_registry = registry;
        s.e911_audit = audit;
        body = s
            .e911_registry
            .iter()
            .find(|l| l.id == rec.id && l.subject_kind == "did")
            .map(|l| l.json_did())
            .unwrap_or(Value::Null);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

/// The outcome of resolving the dispatchable location for one
/// (tenant, DID) over the unified registry (lane L-129).
struct DispatchableResolution {
    record: E911RegistryRecord,
    /// "per_did_record" | "assigned_subject_record"
    source: &'static str,
    assigned_user_id: Option<String>,
}

/// RESOLUTION RULE (CM-30 unification, lane L-129), stated once
/// and pinned by test: for a DID's dispatchable read, an
/// explicit CURRENT per-DID record wins — it is the most
/// specific registration for that DID. When no current per-DID
/// record exists, the read falls back to the registered
/// location of the DID's assigned user, where the assignment is
/// the CM-22 number registry's `assignee_user_id` on the DID's
/// [`NumberRecord`] — the only DID-to-subject assignment that
/// exists in this service's data model. There is no
/// DID-to-device assignment in the model, so no device fallback
/// is derived. With neither record, the read is the typed 404
/// it has always been. The per-subject emergency read model is
/// NOT resolved this way: it stays subject-exact, so a subject
/// with no registered location of its own still surfaces the
/// explicit unregistered state.
fn resolve_dispatchable_location(s: &Store, tenant_id: &str, did: &str) -> Option<DispatchableResolution> {
    let assigned_user_id = s
        .numbers
        .iter()
        .find(|n| n.tenant_id == tenant_id && n.did == did)
        .and_then(|n| n.assignee_user_id.clone());
    if let Some(rec) = s.e911_registry.iter().find(|r| {
        r.tenant_id == tenant_id && r.subject_kind == "did" && r.subject_id == did && r.status == "Current"
    }) {
        return Some(DispatchableResolution {
            record: rec.clone(),
            source: "per_did_record",
            assigned_user_id,
        });
    }
    let uid = assigned_user_id?;
    let rec = s.e911_registry.iter().find(|r| {
        r.tenant_id == tenant_id && r.subject_kind == "user" && r.subject_id == uid
    })?;
    Some(DispatchableResolution {
        record: rec.clone(),
        source: "assigned_subject_record",
        assigned_user_id: Some(uid),
    })
}

/// Dispatchable-location read for the emergency seam (CM-30): the
/// registered location resolved for (tenant, DID) by
/// [`resolve_dispatchable_location`] — an explicit per-DID record
/// wins, the DID's assigned user's registered location is the
/// fallback — composed as the dispatchable address, plus the
/// Q-41 update prompt. The response names its resolution source.
/// The carrier emergency route itself is PARTNER-GATED and not
/// wired — this read places no call and reports
/// `emergency_call_placed: false`.
fn get_e911_dispatchable(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let did = match query_param(&request.query, "did") {
        Some(d) if !d.is_empty() => d,
        _ => return typed_response(400, "bad_request", "a did query parameter is required"),
    };
    let at = query_param(&request.query, "at_unix")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(now_unix);
    store.read(|s| match resolve_dispatchable_location(s, &tenant, &did) {
        Some(res) => {
            let l = &res.record;
            let user_id = if l.subject_kind == "did" {
                l.user_id.clone()
            } else {
                res.assigned_user_id.clone().or_else(|| l.user_id.clone())
            };
            Response::json(
                200,
                json!({
                    "tenant_id": l.tenant_id,
                    "did": did,
                    "location_id": l.id,
                    "user_id": user_id,
                    "device_id": l.device_id,
                    "dispatchable_address": l.dispatchable_address(),
                    "street_address": l.street_address,
                    "unit": l.unit,
                    "city": l.city,
                    "state": l.state,
                    "postal_code": l.postal_code,
                    "country": l.country,
                    "location_detail": l.location_detail,
                    "version": l.version,
                    "location_update_prompt": registry_update_prompt_due(l, at),
                    "emergency_routing_seam": "partner_gated_not_wired",
                    "emergency_call_placed": false,
                    "resolution_source": res.source,
                    "assigned_user_id": res.assigned_user_id,
                }),
            )
        }
        None => typed_response(404, "e911_location_not_found", "no current e911 location for this DID"),
    })
}

fn list_e911_audit(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let did = query_param(&request.query, "did");
    store.read(|s| {
        let items: Vec<Value> = s
            .e911_audit
            .iter()
            .filter(|a| a.tenant_id == tenant && did.as_deref().map(|d| a.did == d).unwrap_or(true))
            .map(|a| a.json())
            .collect();
        Response::json(200, json!(items))
    })
}


// ---------------------------------------------------------------------------
// CM-30 — per-user / per-device service-location registry, location-
// update prompt records, and the emergency-location READ model
// (lane L-97). Spec row CM-30 as written: "E911: a registered
// service location per user/device, location-update prompts when
// a device moves, emergency calls routed with the registered
// location" — mapping "Location registry in the comms core + the
// carrier leg's emergency routing. Access class: PARTNER-GATED
// leg, our registry — the suite owns the data and the nagging;
// the carrier owns the route (Q-41)".
//
// This section was built (lane L-97) as an extension of the
// L-46 per-DID registry; since lane L-129 both layers are
// records of the ONE unified registry (`E911RegistryRecord`,
// `Store::e911_registry`), discriminated by subject kind. The
// registry key here is the USER or the DEVICE, not the DID. SAFETY POSTURE, binding: this build is
// the registry and the nagging only — data and prompt records.
// NO emergency call is placed, routed, or simulated as placed;
// NO carrier / ALI / PSAP integration exists or is implied;
// every payload stamps the emergency-routing seam `not_wired`
// and `routed: false`. The emergency surface is a READ MODEL:
// what registered location WOULD accompany an emergency call
// from a user/device, as data for the (not-wired) carrier leg.
// A verification state is a RECORDED state only (self-reported
// vs verified as recorded by a tenant) — no ALI verification is
// ever performed by this service.
// ---------------------------------------------------------------------------

/// One registered service location (CM-30, lane L-97) for a USER
/// or a DEVICE, tenant-scoped. The civic address is DATA fields.
/// Linkage is by reference: `site_id` joins a CM-24 site and
/// `extension` joins a CM-10 reported extension / CM-6 served
/// extension (both existence-checked against this service's own
/// stores when supplied); `user_id` joins the service's known
/// user ids (CM-3 rule users / CM-5 queue members, existence-
/// checked when supplied); `device_id` is a reference only —
/// this service holds no device registry to verify it against,
/// and the payload says so.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceLocationRecord {
    pub id: String,
    pub tenant_id: String,
    /// "user" | "device"
    pub subject_kind: String,
    pub subject_id: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub extension: Option<String>,
    #[serde(default)]
    pub site_id: Option<String>,
    pub street_address: String,
    #[serde(default)]
    pub unit: Option<String>,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
    #[serde(default)]
    pub location_detail: Option<String>,
    /// Recorded state only: "self_reported" | "verified".
    pub verification_state: String,
    /// The device/user's last reported location context as DATA
    /// (e.g. a site code or network label reported by an
    /// adapter). Prompt derivation compares new reports against
    /// this stored value.
    #[serde(default)]
    pub reported_location_context: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ServiceLocationRecord {
    pub fn dispatchable_address(&self) -> String {
        let mut street = self.street_address.clone();
        if let Some(unit) = &self.unit {
            if !unit.trim().is_empty() {
                street = format!("{street} {unit}");
            }
        }
        let mut out = format!(
            "{street}, {}, {} {}, {}",
            self.city, self.state, self.postal_code, self.country
        );
        if let Some(detail) = &self.location_detail {
            if !detail.trim().is_empty() {
                out = format!("{out} ({detail})");
            }
        }
        out
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "subject_kind": self.subject_kind,
            "subject_id": self.subject_id,
            "user_id": self.user_id,
            "device_id": self.device_id,
            "device_linkage": "by_reference_no_device_registry_in_this_service",
            "extension": self.extension,
            "site_id": self.site_id,
            "street_address": self.street_address,
            "unit": self.unit,
            "city": self.city,
            "state": self.state,
            "postal_code": self.postal_code,
            "country": self.country,
            "location_detail": self.location_detail,
            "dispatchable_address": self.dispatchable_address(),
            "verification_state": self.verification_state,
            "verification_is_recorded_state_only": true,
            "ali_verification_performed": false,
            "reported_location_context": self.reported_location_context,
            "emergency_routing_seam": "not_wired",
            "routing_seam": "not_wired",
            "routed": false,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

// ---------------------------------------------------------------------------
// CM-30 — the unified E911 registry record (lane L-129)
// ---------------------------------------------------------------------------

/// ONE registered E911 location record (CM-30, unified by lane
/// L-129) in the service's single location store
/// (`Store::e911_registry`). `subject_kind` discriminates the
/// two legacy layers: `"did"` records are the L-46 per-DID
/// layer (`subject_id` is the DID string; `status` is
/// `"Current"` for exactly one record per (tenant, DID) with
/// superseded history retained, `version` is the per-DID
/// version); `"user"` / `"device"` records are the L-97
/// per-subject layer (`subject_id` is the user/device id;
/// exactly one record per (tenant, kind, subject) exists at a
/// time — a second create is a typed 409 — and `status` stays
/// `"Current"` for the record's life). Fields a layer does not
/// use stay `None`: per-DID records carry no
/// `verification_state` / `extension` / `site_id` /
/// `reported_location_context`; per-subject records carry no
/// supersession (`superseded_at` stays `None`) and their
/// `version` starts at 1 and increments on in-place update
/// (the L-97 API never exposed a version; this is the shared
/// version machinery, not a new API field). The civic address
/// fields, the audit trail, and the Q-41 staleness derivation
/// are shared by both kinds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E911RegistryRecord {
    pub id: String,
    pub tenant_id: String,
    /// "did" | "user" | "device"
    pub subject_kind: String,
    /// The DID string for "did" records; the subject id otherwise.
    pub subject_id: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub extension: Option<String>,
    #[serde(default)]
    pub site_id: Option<String>,
    pub street_address: String,
    #[serde(default)]
    pub unit: Option<String>,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
    #[serde(default)]
    pub location_detail: Option<String>,
    /// Recorded state only (per-subject records): "self_reported"
    /// | "verified". `None` on per-DID records, which never had
    /// a verification field.
    #[serde(default)]
    pub verification_state: Option<String>,
    #[serde(default)]
    pub reported_location_context: Option<String>,
    /// "Current" | "Superseded" (supersession is per-DID only).
    pub status: String,
    #[serde(default)]
    pub version: u32,
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub superseded_at: Option<i64>,
}

impl E911RegistryRecord {
    /// The single-line dispatchable location, composed from the
    /// civic fields exactly as both legacy layers composed it.
    pub fn dispatchable_address(&self) -> String {
        let mut street = self.street_address.clone();
        if let Some(unit) = &self.unit {
            if !unit.trim().is_empty() {
                street = format!("{street} {unit}");
            }
        }
        let mut out = format!(
            "{street}, {}, {} {}, {}",
            self.city, self.state, self.postal_code, self.country
        );
        if let Some(detail) = &self.location_detail {
            if !detail.trim().is_empty() {
                out = format!("{out} ({detail})");
            }
        }
        out
    }

    /// Loss-free projection of a legacy per-DID record (lane
    /// L-46 shape) into the unified model: every field maps;
    /// `updated_at`, which the legacy shape did not carry, is
    /// derived as the supersession instant for history records
    /// and the creation instant for the current one.
    pub fn from_did_record(r: &E911LocationRecord) -> E911RegistryRecord {
        E911RegistryRecord {
            id: r.id.clone(),
            tenant_id: r.tenant_id.clone(),
            subject_kind: "did".to_string(),
            subject_id: r.did.clone(),
            user_id: r.user_id.clone(),
            device_id: r.device_id.clone(),
            extension: None,
            site_id: None,
            street_address: r.street_address.clone(),
            unit: r.unit.clone(),
            city: r.city.clone(),
            state: r.state.clone(),
            postal_code: r.postal_code.clone(),
            country: r.country.clone(),
            location_detail: r.location_detail.clone(),
            verification_state: None,
            reported_location_context: None,
            status: r.status.clone(),
            version: r.version,
            created_at: r.created_at,
            updated_at: r.superseded_at.unwrap_or(r.created_at),
            superseded_at: r.superseded_at,
        }
    }

    /// Loss-free projection of a legacy per-subject record (lane
    /// L-97 shape) into the unified model: every field maps;
    /// the fields the legacy shape did not carry default as
    /// documented on the struct (`status: "Current"`,
    /// `version: 1`, `superseded_at: None`).
    pub fn from_service_record(r: &ServiceLocationRecord) -> E911RegistryRecord {
        E911RegistryRecord {
            id: r.id.clone(),
            tenant_id: r.tenant_id.clone(),
            subject_kind: r.subject_kind.clone(),
            subject_id: r.subject_id.clone(),
            user_id: r.user_id.clone(),
            device_id: r.device_id.clone(),
            extension: r.extension.clone(),
            site_id: r.site_id.clone(),
            street_address: r.street_address.clone(),
            unit: r.unit.clone(),
            city: r.city.clone(),
            state: r.state.clone(),
            postal_code: r.postal_code.clone(),
            country: r.country.clone(),
            location_detail: r.location_detail.clone(),
            verification_state: Some(r.verification_state.clone()),
            reported_location_context: r.reported_location_context.clone(),
            status: "Current".to_string(),
            version: 1,
            created_at: r.created_at,
            updated_at: r.updated_at,
            superseded_at: None,
        }
    }

    /// The legacy per-DID projection of this record, or `None`
    /// when this is not a per-DID record. Exact inverse of
    /// [`E911RegistryRecord::from_did_record`] over the fields
    /// the per-DID shape carries.
    pub fn to_did_record(&self) -> Option<E911LocationRecord> {
        if self.subject_kind != "did" {
            return None;
        }
        Some(E911LocationRecord {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            did: self.subject_id.clone(),
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            street_address: self.street_address.clone(),
            unit: self.unit.clone(),
            city: self.city.clone(),
            state: self.state.clone(),
            postal_code: self.postal_code.clone(),
            country: self.country.clone(),
            location_detail: self.location_detail.clone(),
            status: self.status.clone(),
            version: self.version,
            created_at: self.created_at,
            superseded_at: self.superseded_at,
        })
    }

    /// The legacy per-subject projection of this record, or
    /// `None` when this is a per-DID record. Exact inverse of
    /// [`E911RegistryRecord::from_service_record`] over the
    /// fields the per-subject shape carries.
    pub fn to_service_record(&self) -> Option<ServiceLocationRecord> {
        if self.subject_kind == "did" {
            return None;
        }
        Some(ServiceLocationRecord {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            subject_kind: self.subject_kind.clone(),
            subject_id: self.subject_id.clone(),
            user_id: self.user_id.clone(),
            device_id: self.device_id.clone(),
            extension: self.extension.clone(),
            site_id: self.site_id.clone(),
            street_address: self.street_address.clone(),
            unit: self.unit.clone(),
            city: self.city.clone(),
            state: self.state.clone(),
            postal_code: self.postal_code.clone(),
            country: self.country.clone(),
            location_detail: self.location_detail.clone(),
            verification_state: self
                .verification_state
                .clone()
                .unwrap_or_else(|| "self_reported".to_string()),
            reported_location_context: self.reported_location_context.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }

    /// The per-DID API payload for this record (the L-46 shape,
    /// byte-for-byte the legacy record's payload).
    fn json_did(&self) -> Value {
        self.to_did_record().map(|r| r.json()).unwrap_or(Value::Null)
    }

    /// The per-subject API payload for this record (the L-97
    /// shape, byte-for-byte the legacy record's payload,
    /// including `ali_verification_performed: false`).
    fn json_service(&self) -> Value {
        self.to_service_record().map(|r| r.json()).unwrap_or(Value::Null)
    }
}

/// Q-41 staleness over the unified registry (lane L-129): a
/// current record older than [`E911_REVIEW_AFTER_SECS`] without
/// supersession raises the location-update prompt on read.
/// Shared by both subject kinds through the one derivation;
/// history (superseded) records never prompt.
pub fn registry_update_prompt_due(record: &E911RegistryRecord, at_unix: i64) -> bool {
    record.status == "Current" && at_unix - record.created_at >= E911_REVIEW_AFTER_SECS
}

/// Register `new_rec` (a per-DID record) as the current
/// location for its (tenant, DID) in the unified registry:
/// every previously-current per-DID record for that DID is
/// superseded (history retained), the new record's version is
/// the next per-DID version, and both events land on the
/// shared audit trail. Per-subject records in the same store
/// are never touched by a per-DID registration. Pure over the
/// vecs so the invariant is unit-testable without HTTP. Audit
/// ids are supplied by the caller (the store sequence owns id
/// allocation).
pub fn apply_e911_registration_unified(
    registry: &mut Vec<E911RegistryRecord>,
    audit: &mut Vec<E911AuditEntry>,
    mut new_rec: E911RegistryRecord,
    superseded_audit_id: Option<String>,
    registered_audit_id: String,
    at: i64,
) {
    new_rec.subject_kind = "did".to_string();
    let mut version = 0u32;
    for loc in registry.iter_mut() {
        if loc.tenant_id == new_rec.tenant_id
            && loc.subject_kind == "did"
            && loc.subject_id == new_rec.subject_id
        {
            version = version.max(loc.version);
            if loc.status == "Current" {
                loc.status = "Superseded".to_string();
                loc.superseded_at = Some(at);
                loc.updated_at = at;
                if let Some(aid) = &superseded_audit_id {
                    audit.push(E911AuditEntry {
                        id: aid.clone(),
                        tenant_id: loc.tenant_id.clone(),
                        did: loc.subject_id.clone(),
                        location_id: loc.id.clone(),
                        action: "superseded".to_string(),
                        actor: None,
                        at_unix: at,
                    });
                }
            }
        }
    }
    new_rec.version = version + 1;
    new_rec.status = "Current".to_string();
    new_rec.created_at = at;
    new_rec.updated_at = at;
    new_rec.superseded_at = None;
    audit.push(E911AuditEntry {
        id: registered_audit_id,
        tenant_id: new_rec.tenant_id.clone(),
        did: new_rec.subject_id.clone(),
        location_id: new_rec.id.clone(),
        action: "registered".to_string(),
        actor: None,
        at_unix: at,
    });
    registry.push(new_rec);
}

/// One location-update prompt record (CM-30 "the nagging",
/// lane L-97). Prompts are RECORDS derived purely from stored
/// data plus adapter-reported observations; nothing is pushed
/// or delivered. Lifecycle: "pending" -> "acknowledged" ->
/// "resolved" (resolve may happen from pending too), enforced
/// by [`prompt_transition`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocationPromptRecord {
    pub id: String,
    pub tenant_id: String,
    pub subject_kind: String,
    pub subject_id: String,
    /// "no_registered_location" | "reported_context_changed" |
    /// "site_assignment_changed"
    pub reason: String,
    #[serde(default)]
    pub reported_context: Option<String>,
    #[serde(default)]
    pub registered_location_id: Option<String>,
    /// "pending" | "acknowledged" | "resolved"
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub acknowledged_at: Option<i64>,
    #[serde(default)]
    pub resolved_location_id: Option<String>,
}

impl LocationPromptRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "subject_kind": self.subject_kind,
            "subject_id": self.subject_id,
            "reason": self.reason,
            "reported_context": self.reported_context,
            "registered_location_id": self.registered_location_id,
            "state": self.state,
            "delivery_seam": "not_wired",
            "delivery_state": "not_delivered_record_only",
            "emergency_routing_seam": "not_wired",
            "routed": false,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "acknowledged_at": self.acknowledged_at,
            "resolved_location_id": self.resolved_location_id,
        })
    }
}

/// One adapter-reported location observation for a subject
/// (CM-30, lane L-97): the reported location context and/or the
/// site the subject is now reported under, as DATA. Prompt
/// derivation is a pure function over these observations plus
/// the stored registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocationObservation {
    pub subject_kind: String,
    pub subject_id: String,
    #[serde(default)]
    pub reported_location_context: Option<String>,
    #[serde(default)]
    pub site_id: Option<String>,
}

pub fn parse_location_subject_kind(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "user" => Some("user"),
        "device" => Some("device"),
        _ => None,
    }
}

/// Verification state is a recorded state, never an action this
/// service performs: `None` in a request defaults to
/// "self_reported"; anything outside the closed vocabulary is
/// refused, never guessed.
pub fn parse_verification_state(s: Option<&str>) -> Option<String> {
    match s {
        None => Some("self_reported".to_string()),
        Some(v) => match v.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "self_reported" => Some("self_reported".to_string()),
            "verified" => Some("verified".to_string()),
            _ => None,
        },
    }
}

/// Pure prompt derivation (CM-30, lane L-97): for each tenant-
/// scoped observation, a candidate prompt exists exactly when
/// - the subject has NO registered service location
///   (`no_registered_location`), or
/// - the observation reports a site different from the
///   registered location's site (`site_assignment_changed`), or
/// - the observation reports a location context different from
///   the registered location's stored reported context
///   (`reported_context_changed`).
/// A candidate is suppressed when an unresolved (pending or
/// acknowledged) prompt for the same subject + reason already
/// exists, or was already derived in this call — derivation is
/// idempotent. Returned candidates carry empty ids and zero
/// timestamps; the store assigns both at materialization.
pub fn prompt_candidates(
    locations: &[ServiceLocationRecord],
    prompts: &[LocationPromptRecord],
    tenant_id: &str,
    observations: &[LocationObservation],
) -> Vec<LocationPromptRecord> {
    // Lane L-129: compatibility shim over the unified
    // implementation — one derivation, over the one registry.
    let unified: Vec<E911RegistryRecord> =
        locations.iter().map(E911RegistryRecord::from_service_record).collect();
    prompt_candidates_unified(&unified, prompts, tenant_id, observations)
}

/// The unified prompt derivation (lane L-129): the same pure
/// rule as [`prompt_candidates`], over the unified registry.
/// Per-DID records never match a user/device observation (the
/// subject kinds are disjoint), so derivation for one layer
/// is unaffected by the other's records sharing the store.
pub fn prompt_candidates_unified(
    locations: &[E911RegistryRecord],
    prompts: &[LocationPromptRecord],
    tenant_id: &str,
    observations: &[LocationObservation],
) -> Vec<LocationPromptRecord> {
    let mut out: Vec<LocationPromptRecord> = Vec::new();
    for obs in observations {
        let Some(kind) = parse_location_subject_kind(&obs.subject_kind) else { continue };
        if obs.subject_id.trim().is_empty() {
            continue;
        }
        let registered = locations.iter().find(|l| {
            l.tenant_id == tenant_id && l.subject_kind == kind && l.subject_id == obs.subject_id
        });
        let (reason, reg_id) = match registered {
            None => ("no_registered_location", None),
            Some(l) if obs.site_id.is_some() && obs.site_id != l.site_id => {
                ("site_assignment_changed", Some(l.id.clone()))
            }
            Some(l) if obs.reported_location_context.is_some()
                && obs.reported_location_context != l.reported_location_context =>
            {
                ("reported_context_changed", Some(l.id.clone()))
            }
            Some(_) => continue,
        };
        let already = prompts.iter().chain(out.iter()).any(|p| {
            p.tenant_id == tenant_id
                && p.subject_kind == kind
                && p.subject_id == obs.subject_id
                && p.reason == reason
                && p.state != "resolved"
        });
        if already {
            continue;
        }
        out.push(LocationPromptRecord {
            id: String::new(),
            tenant_id: tenant_id.to_string(),
            subject_kind: kind.to_string(),
            subject_id: obs.subject_id.clone(),
            reason: reason.to_string(),
            reported_context: obs.reported_location_context.clone(),
            registered_location_id: reg_id,
            state: "pending".to_string(),
            created_at: 0,
            updated_at: 0,
            acknowledged_at: None,
            resolved_location_id: None,
        });
    }
    out
}

/// Pure prompt lifecycle (CM-30, lane L-97): pending ->
/// acknowledged -> resolved; pending -> resolved is allowed
/// (a location update can answer a prompt directly). Resolved
/// is terminal; acknowledging twice is a typed refusal.
pub fn prompt_transition(state: &str, action: &str) -> Result<&'static str, &'static str> {
    match (state, action) {
        ("pending", "acknowledge") => Ok("acknowledged"),
        ("acknowledged", "acknowledge") => Err("prompt_already_acknowledged"),
        ("pending", "resolve") | ("acknowledged", "resolve") => Ok("resolved"),
        ("resolved", _) => Err("prompt_already_resolved"),
        _ => Err("bad_prompt_action"),
    }
}

/// The emergency-location READ MODEL (CM-30, lane L-97): what
/// registered location WOULD accompany an emergency call from
/// this user/device, as data for the carrier leg. This service
/// performs NO emergency routing: the view always stamps
/// `routing_seam: "not_wired"`, `routed: false`,
/// `emergency_call_placed: false` and `ali_submitted: false`.
/// A subject with no registered location is an EXPLICIT
/// `unregistered` state in the view — never silently absent.
pub fn emergency_location_view(
    locations: &[ServiceLocationRecord],
    tenant_id: &str,
    subject_kind: &str,
    subject_id: &str,
) -> Value {
    // Lane L-129: compatibility shim over the unified
    // implementation — one read model, over the one registry,
    // with the same honesty stamps.
    let unified: Vec<E911RegistryRecord> =
        locations.iter().map(E911RegistryRecord::from_service_record).collect();
    emergency_location_view_unified(&unified, tenant_id, subject_kind, subject_id)
}

/// The unified emergency-location READ MODEL (lane L-129): the
/// same view as [`emergency_location_view`], over the unified
/// registry. Subject-exact by design (see
/// `resolve_dispatchable_location` for why the per-DID layer
/// does not leak into this view): a per-DID record is not a
/// per-subject registration, and a subject with no per-subject
/// record still surfaces the explicit `unregistered` state.
pub fn emergency_location_view_unified(
    locations: &[E911RegistryRecord],
    tenant_id: &str,
    subject_kind: &str,
    subject_id: &str,
) -> Value {
    let loc = locations.iter().find(|l| {
        l.tenant_id == tenant_id && l.subject_kind == subject_kind && l.subject_id == subject_id
    });
    json!({
        "tenant_id": tenant_id,
        "subject_kind": subject_kind,
        "subject_id": subject_id,
        "registration_state": if loc.is_some() { "registered" } else { "unregistered" },
        "registered": loc.is_some(),
        "location": loc.map(|l| l.json_service()),
        "dispatchable_address": loc.map(|l| l.dispatchable_address()),
        "routing_seam": "not_wired",
        "emergency_routing_seam": "not_wired",
        "carrier_leg": "partner_gated_not_wired",
        "routed": false,
        "emergency_call_placed": false,
        "ali_submitted": false,
        "note": "read model only: no emergency routing is performed by this service; the carrier leg owns the route (Q-41)",
    })
}

#[derive(Deserialize)]
struct ServiceLocationRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    #[serde(default)]
    subject_kind: String,
    #[serde(default)]
    subject_id: String,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    extension: Option<String>,
    #[serde(default)]
    site_id: Option<String>,
    #[serde(default)]
    street_address: String,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    city: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    postal_code: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    location_detail: Option<String>,
    #[serde(default)]
    verification_state: Option<String>,
    #[serde(default)]
    reported_location_context: Option<String>,
}

/// Linkage checks for a service location against this service's
/// own stores (CM-30, lane L-97). Returns a typed error response
/// for a dangling local reference; `device_id` is by-reference
/// only and is not checked (no device registry exists here).
fn service_location_linkage_error(s: &Store, req: &ServiceLocationRequest) -> Option<Response> {
    if let Some(site_id) = &req.site_id {
        if tenant_scoped_site(s, site_id, &req.tenant).is_none() {
            return Some(typed_response(404, "site_not_found", "no such site in this tenant"));
        }
    }
    if let Some(ext) = &req.extension {
        if site_resource_exists(s, &req.tenant, "extension", ext) != Some(true) {
            return Some(typed_response(404, "extension_not_found", "no such extension in this tenant"));
        }
    }
    if let Some(uid) = &req.user_id {
        if site_resource_exists(s, &req.tenant, "user", uid) != Some(true) {
            return Some(typed_response(404, "user_not_found", "no such user in this tenant"));
        }
    }
    None
}

fn create_service_location(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ServiceLocationRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.subject_id.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant and subject_id are required");
    }
    let kind = match parse_location_subject_kind(&req.subject_kind) {
        Some(k) => k,
        None => return typed_response(400, "bad_subject_kind", "subject_kind must be user or device"),
    };
    let verification = match parse_verification_state(req.verification_state.as_deref()) {
        Some(v) => v,
        None => {
            return typed_response(400, "bad_verification_state", "verification_state must be self_reported or verified")
        }
    };
    let problems = validate_e911_address(&req.street_address, &req.city, &req.state, &req.postal_code, &req.country);
    if !problems.is_empty() {
        return invalid_e911_response(&problems);
    }
    if let Some(err) = store.read(|s| service_location_linkage_error(s, &req)) {
        return err;
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut code = "";
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(id) = &req.id {
            if s.e911_registry.iter().any(|l| l.id == *id && l.subject_kind != "did") {
                status = 409;
                code = "duplicate_service_location_id";
                return Ok(());
            }
        }
        if s.e911_registry
            .iter()
            .any(|l| l.tenant_id == req.tenant && l.subject_kind == kind && l.subject_id == req.subject_id)
        {
            status = 409;
            code = "subject_already_registered";
            return Ok(());
        }
        let id = match &req.id {
            Some(id) => id.clone(),
            None => s.next_id("e911-svc-loc"),
        };
        let rec = ServiceLocationRecord {
            id,
            tenant_id: req.tenant.clone(),
            subject_kind: kind.to_string(),
            subject_id: req.subject_id.clone(),
            user_id: req.user_id.clone(),
            device_id: req.device_id.clone(),
            extension: req.extension.clone(),
            site_id: req.site_id.clone(),
            street_address: req.street_address.clone(),
            unit: req.unit.clone(),
            city: req.city.clone(),
            state: req.state.clone(),
            postal_code: req.postal_code.clone(),
            country: req.country.clone(),
            location_detail: req.location_detail.clone(),
            verification_state: verification.clone(),
            reported_location_context: req.reported_location_context.clone(),
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        s.e911_registry.push(E911RegistryRecord::from_service_record(&rec));
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => typed_response(409, code, "service location conflict"),
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_service_locations(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let kind = query_param(&request.query, "subject_kind");
    let subject = query_param(&request.query, "subject_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .e911_registry
            .iter()
            .filter(|l| l.tenant_id == tenant && l.subject_kind != "did")
            .filter(|l| kind.as_deref().map(|k| l.subject_kind == k).unwrap_or(true))
            .filter(|l| subject.as_deref().map(|v| l.subject_id == v).unwrap_or(true))
            .map(|l| l.json_service())
            .collect();
        Response::json(200, json!(items))
    })
}

fn tenant_scoped_service_location(s: &Store, id: &str, tenant: &str) -> Option<ServiceLocationRecord> {
    s.e911_registry
        .iter()
        .find(|l| l.id == id && l.tenant_id == tenant && l.subject_kind != "did")
        .and_then(|r| r.to_service_record())
}

fn get_service_location(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_service_location(s, id, &tenant) {
        Some(l) => Response::json(200, l.json()),
        None => typed_response(404, "service_location_not_found", "service location not found"),
    })
}

fn update_service_location(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ServiceLocationRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_service_location(s, id, &req.tenant));
    let existing = match existing {
        Some(l) => l,
        None => return typed_response(404, "service_location_not_found", "service location not found"),
    };
    if (!req.subject_kind.trim().is_empty() && parse_location_subject_kind(&req.subject_kind) != Some(existing.subject_kind.as_str()))
        || (!req.subject_id.trim().is_empty() && req.subject_id != existing.subject_id)
    {
        return typed_response(400, "bad_request", "subject cannot change on update; register a new location instead");
    }
    let verification = match parse_verification_state(req.verification_state.as_deref()) {
        Some(v) => v,
        None => {
            return typed_response(400, "bad_verification_state", "verification_state must be self_reported or verified")
        }
    };
    let problems = validate_e911_address(&req.street_address, &req.city, &req.state, &req.postal_code, &req.country);
    if !problems.is_empty() {
        return invalid_e911_response(&problems);
    }
    if let Some(err) = store.read(|s| service_location_linkage_error(s, &req)) {
        return err;
    }
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(rec) = s
            .e911_registry
            .iter_mut()
            .find(|l| l.id == id && l.tenant_id == req.tenant && l.subject_kind != "did")
        {
            rec.user_id = req.user_id.clone();
            rec.device_id = req.device_id.clone();
            rec.extension = req.extension.clone();
            rec.site_id = req.site_id.clone();
            rec.street_address = req.street_address.clone();
            rec.unit = req.unit.clone();
            rec.city = req.city.clone();
            rec.state = req.state.clone();
            rec.postal_code = req.postal_code.clone();
            rec.country = req.country.clone();
            rec.location_detail = req.location_detail.clone();
            rec.verification_state = Some(verification.clone());
            rec.reported_location_context = req.reported_location_context.clone();
            rec.version += 1;
            rec.updated_at = now;
            body = rec.json_service();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn delete_service_location(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(pos) = s
            .e911_registry
            .iter()
            .position(|l| l.id == id && l.tenant_id == tenant && l.subject_kind != "did")
        {
            body = s.e911_registry[pos].json_service();
            s.e911_registry.remove(pos);
        }
        Ok(())
    });
    match result {
        Ok(()) if body.is_null() => {
            typed_response(404, "service_location_not_found", "service location not found")
        }
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Registration-status read (CM-30, lane L-97): a subject with
/// NO registered location surfaces as an explicit
/// `unregistered` state — HTTP 200 with the state named, never
/// a silent absence and never dressed up as registered.
fn get_e911_registration_status(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let kind_raw = match query_param(&request.query, "subject_kind") {
        Some(k) if !k.is_empty() => k,
        _ => return typed_response(400, "bad_request", "a subject_kind query parameter is required"),
    };
    let kind = match parse_location_subject_kind(&kind_raw) {
        Some(k) => k,
        None => return typed_response(400, "bad_subject_kind", "subject_kind must be user or device"),
    };
    let subject = match query_param(&request.query, "subject_id") {
        Some(v) if !v.is_empty() => v,
        _ => return typed_response(400, "bad_request", "a subject_id query parameter is required"),
    };
    store.read(|s| {
        let loc = s.e911_registry.iter().find(|l| {
            l.tenant_id == tenant && l.subject_kind == kind && l.subject_id == subject
        });
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "subject_kind": kind,
                "subject_id": subject,
                "registration_state": if loc.is_some() { "registered" } else { "unregistered" },
                "registered": loc.is_some(),
                "location": loc.map(|l| l.json_service()),
                "emergency_routing_seam": "not_wired",
                "routed": false,
            }),
        )
    })
}

/// Emergency-location read model endpoint (CM-30, lane L-97):
/// see [`emergency_location_view`]. A read only — nothing is
/// dispatched, placed, or routed.
fn get_e911_emergency_location(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let kind_raw = match query_param(&request.query, "subject_kind") {
        Some(k) if !k.is_empty() => k,
        _ => return typed_response(400, "bad_request", "a subject_kind query parameter is required"),
    };
    let kind = match parse_location_subject_kind(&kind_raw) {
        Some(k) => k,
        None => return typed_response(400, "bad_subject_kind", "subject_kind must be user or device"),
    };
    let subject = match query_param(&request.query, "subject_id") {
        Some(v) if !v.is_empty() => v,
        _ => return typed_response(400, "bad_request", "a subject_id query parameter is required"),
    };
    store.read(|s| Response::json(200, emergency_location_view_unified(&s.e911_registry, &tenant, kind, &subject)))
}

#[derive(Deserialize)]
struct DerivePromptsRequest {
    tenant: String,
    #[serde(default)]
    observations: Vec<LocationObservation>,
}

/// Materialize prompt records from reported observations
/// (CM-30, lane L-97): derivation is the pure
/// [`prompt_candidates`] over stored records; this endpoint
/// only assigns ids/timestamps and persists the candidates.
/// Re-deriving the same observations creates nothing new.
fn derive_location_prompts(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: DerivePromptsRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let now = now_unix();
    let mut created: Vec<Value> = Vec::new();
    let result = store.mutate(|s| {
        let mut candidates =
            prompt_candidates_unified(&s.e911_registry, &s.e911_location_prompts, &req.tenant, &req.observations);
        for cand in candidates.iter_mut() {
            cand.id = s.next_id("e911-prompt");
            cand.created_at = now;
            cand.updated_at = now;
            created.push(cand.json());
            s.e911_location_prompts.push(cand.clone());
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(
            200,
            json!({
                "tenant_id": req.tenant,
                "created": created,
                "created_count": created.len(),
                "delivery_seam": "not_wired",
                "emergency_routing_seam": "not_wired",
                "routed": false,
            }),
        ),
        Err(e) => Response::from_error(&e),
    }
}

fn list_location_prompts(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let state = query_param(&request.query, "state");
    let subject = query_param(&request.query, "subject_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .e911_location_prompts
            .iter()
            .filter(|p| p.tenant_id == tenant)
            .filter(|p| state.as_deref().map(|v| p.state == v).unwrap_or(true))
            .filter(|p| subject.as_deref().map(|v| p.subject_id == v).unwrap_or(true))
            .map(|p| p.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn tenant_scoped_prompt(s: &Store, id: &str, tenant: &str) -> Option<LocationPromptRecord> {
    s.e911_location_prompts.iter().find(|p| p.id == id && p.tenant_id == tenant).cloned()
}

fn get_location_prompt(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_prompt(s, id, &tenant) {
        Some(p) => Response::json(200, p.json()),
        None => typed_response(404, "location_prompt_not_found", "location prompt not found"),
    })
}

#[derive(Deserialize)]
struct PromptActionRequest {
    tenant: String,
    #[serde(default)]
    location_id: Option<String>,
}

fn location_prompt_action(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
    action: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PromptActionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_prompt(s, id, &req.tenant));
    let existing = match existing {
        Some(p) => p,
        None => return typed_response(404, "location_prompt_not_found", "location prompt not found"),
    };
    if action == "resolve" {
        if let Some(loc_id) = &req.location_id {
            let loc = store.read(|s| tenant_scoped_service_location(s, loc_id, &req.tenant));
            match loc {
                None => {
                    return typed_response(404, "service_location_not_found", "service location not found")
                }
                Some(l)
                    if l.subject_kind != existing.subject_kind
                        || l.subject_id != existing.subject_id =>
                {
                    return typed_response(
                        400,
                        "location_subject_mismatch",
                        "the resolving location belongs to a different subject",
                    )
                }
                Some(_) => {}
            }
        }
    }
    let next = match prompt_transition(&existing.state, action) {
        Ok(n) => n,
        Err(code) => return typed_response(409, code, "illegal prompt transition"),
    };
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(p) = s
            .e911_location_prompts
            .iter_mut()
            .find(|p| p.id == id && p.tenant_id == req.tenant)
        {
            p.state = next.to_string();
            p.updated_at = now;
            if action == "acknowledge" {
                p.acknowledged_at = Some(now);
            }
            if action == "resolve" {
                p.resolved_location_id = req.location_id.clone();
            }
            body = p.json();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}


// ---------------------------------------------------------------------------
// CM-9 — audio conferencing control plane (lane L-59)
// Spec row CM-9 as written: "**Audio conferencing**: dial-in bridges
// with PINs, host controls (mute, remove, lock), scheduled + ad-hoc
// conferences" — mapping "Comms core conference mixer (the same media
// core G-T1's audio path builds on)".
// This service implements the conference CONTROL PLANE only: bridge
// records, PIN verification, participant roster, host controls and
// lifecycle as state. The conference mixer / media core is NOT wired:
// no audio is mixed, no dial-in is reachable, the bridge DID is a
// registry reference only, and every record carries
// "media_seam": "not_wired" plus bridge_state "not_wired_no_media".
// PIN STORAGE, stated plainly: PINs are never stored in plaintext and
// never returned by the API. Each PIN is stored as a salted SHA-256
// digest — il_platform::session_hash (base64 SHA-256, the same
// primitive this suite uses for Bearer tokens) computed over
// "<per-bridge random salt>\u{1f}<PIN>", with a separate random salt
// per PIN drawn from il_platform::new_session_token (OS CSPRNG) at
// creation / rotation time.
// ---------------------------------------------------------------------------

pub const CONFERENCE_PIN_LOCKOUT_DEFAULT: u32 = 5;

/// Salted PIN digest: SHA-256 (via `session_hash`) of salt + PIN.
pub fn hash_pin(salt: &str, pin: &str) -> String {
    session_hash(&format!("{salt}\u{1f}{pin}"))
}

/// Pure PIN verification against the stored salted hash for ONE role.
/// Role separation is structural: the host hash and the participant
/// hash are different fields with different salts, so a host PIN can
/// never validate as a participant PIN and vice versa (creation also
/// refuses identical host/participant PINs).
pub fn verify_pin(conf: &ConferenceRecord, candidate: &str, role: &str) -> bool {
    let (salt, stored) = match role {
        "host" => (&conf.host_pin_salt, &conf.host_pin_hash),
        "participant" => (&conf.participant_pin_salt, &conf.participant_pin_hash),
        _ => return false,
    };
    il_platform::constant_time_eq(hash_pin(salt, candidate).as_bytes(), stored.as_bytes())
}

/// Which role a candidate PIN authenticates as, if any.
pub fn pin_role(conf: &ConferenceRecord, candidate: &str) -> Option<&'static str> {
    if verify_pin(conf, candidate, "host") {
        Some("host")
    } else if verify_pin(conf, candidate, "participant") {
        Some("participant")
    } else {
        None
    }
}

/// One audio-conference bridge record (CM-9).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConferenceRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    /// Bridge number / DID — a registry reference only; no dial-in
    /// route is wired by this service.
    pub bridge_did: String,
    /// Salted SHA-256 digest of the host PIN (see module note). Never plaintext.
    pub host_pin_hash: String,
    pub host_pin_salt: String,
    /// Salted SHA-256 digest of the participant PIN. Never plaintext.
    pub participant_pin_hash: String,
    pub participant_pin_salt: String,
    pub max_participants: u32,
    /// "scheduled" | "ad_hoc"
    pub kind: String,
    #[serde(default)]
    pub scheduled_start: Option<i64>,
    #[serde(default)]
    pub scheduled_end: Option<i64>,
    /// When true, participant-PIN joins are refused until a host has joined.
    #[serde(default)]
    pub host_required: bool,
    /// Optional CM-8 recording policy id (link by id; the recording
    /// engine itself lives in the CM-8 section and is not duplicated).
    #[serde(default)]
    pub recording_policy_id: Option<String>,
    /// "Scheduled" | "Open" | "Active" | "Ended"
    pub state: String,
    /// Host lock: when true, new joins are refused 409 conference_locked.
    #[serde(default)]
    pub locked: bool,
    /// Consecutive failed PIN verification attempts (control-plane count).
    #[serde(default)]
    pub failed_pin_attempts: u32,
    #[serde(default = "default_pin_lockout_threshold")]
    pub pin_lockout_threshold: u32,
    /// True once failed attempts reach the threshold, until a host unlock.
    #[serde(default)]
    pub pin_locked: bool,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub ended_at: Option<i64>,
}

fn default_pin_lockout_threshold() -> u32 {
    CONFERENCE_PIN_LOCKOUT_DEFAULT
}
fn default_max_participants() -> u32 {
    25
}

impl ConferenceRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "bridge_did": self.bridge_did,
            "bridge_state": "not_wired_no_media",
            "dial_in_reachable": false,
            "host_pin_set": true,
            "participant_pin_set": true,
            "pin_storage": "salted_sha256_session_hash_per_pin_random_salt",
            "max_participants": self.max_participants,
            "kind": self.kind,
            "scheduled_start": self.scheduled_start,
            "scheduled_end": self.scheduled_end,
            "host_required": self.host_required,
            "recording_policy_id": self.recording_policy_id,
            "state": self.state,
            "locked": self.locked,
            "failed_pin_attempts": self.failed_pin_attempts,
            "pin_lockout_threshold": self.pin_lockout_threshold,
            "pin_locked": self.pin_locked,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "ended_at": self.ended_at,
        })
    }

    /// Record one failed PIN attempt; returns true when this attempt
    /// trips the lockout threshold.
    pub fn apply_failed_pin_attempt(&mut self, at: i64) -> bool {
        self.failed_pin_attempts += 1;
        if self.pin_lockout_threshold > 0 && self.failed_pin_attempts >= self.pin_lockout_threshold {
            self.pin_locked = true;
        }
        self.updated_at = at;
        self.pin_locked
    }

    /// A successful verification clears the consecutive-failure count.
    pub fn apply_successful_pin_attempt(&mut self, at: i64) {
        self.failed_pin_attempts = 0;
        self.updated_at = at;
    }

    /// Host PIN-unlock: clears the lockout and the failure count.
    pub fn apply_pin_unlock(&mut self, at: i64) {
        self.pin_locked = false;
        self.failed_pin_attempts = 0;
        self.updated_at = at;
    }

    pub fn apply_lock(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("conference_ended");
        }
        self.locked = true;
        self.updated_at = at;
        Ok(())
    }

    pub fn apply_unlock(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("conference_ended");
        }
        self.locked = false;
        self.updated_at = at;
        Ok(())
    }

    pub fn apply_end(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("conference_ended");
        }
        self.state = "Ended".to_string();
        self.ended_at = Some(at);
        self.updated_at = at;
        Ok(())
    }
}

/// Pure lifecycle evaluator (CM-9): the phase a conference is in at
/// `at_unix`, given its stored state and its active roster size.
/// Scheduled -> Open when the window is reached; Open -> Active once
/// someone has joined (modelled by the caller persisting "Active" on
/// first join — the evaluator reports Active for Open+roster>0);
/// window end + empty roster -> Ended. Ended is terminal.
pub fn evaluate_conference_state(conf: &ConferenceRecord, active_participants: usize, at_unix: i64) -> String {
    if conf.state == "Ended" {
        return "Ended".to_string();
    }
    if let Some(end) = conf.scheduled_end {
        if at_unix >= end && active_participants == 0 {
            return "Ended".to_string();
        }
    }
    if conf.state == "Scheduled" {
        match conf.scheduled_start {
            Some(start) if at_unix >= start => {
                if active_participants > 0 {
                    "Active".to_string()
                } else {
                    "Open".to_string()
                }
            }
            _ => "Scheduled".to_string(),
        }
    } else if active_participants > 0 {
        "Active".to_string()
    } else if conf.state == "Active" {
        // Everyone left before the window ended: back to Open.
        match conf.scheduled_end {
            Some(end) if at_unix >= end => "Ended".to_string(),
            _ => "Open".to_string(),
        }
    } else {
        conf.state.clone()
    }
}

/// One roster entry (CM-9 control-plane state only). `muted` is a
/// state flag on this record — no audio is affected, and the record
/// says so (`mute_affects_audio: false`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConferenceParticipantRecord {
    pub id: String,
    pub tenant_id: String,
    pub conference_id: String,
    pub participant_id: String,
    /// "host" | "participant"
    pub role: String,
    /// "host_pin" | "participant_pin" — the PIN class that admitted them.
    pub joined_via: String,
    /// "Joined" | "Left" | "Removed"
    pub state: String,
    #[serde(default)]
    pub muted: bool,
    pub joined_at: i64,
    #[serde(default)]
    pub left_at: Option<i64>,
    pub created_at: i64,
}

impl ConferenceParticipantRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "conference_id": self.conference_id,
            "participant_id": self.participant_id,
            "role": self.role,
            "joined_via": self.joined_via,
            "state": self.state,
            "muted": self.muted,
            "mute_is_state_only": true,
            "mute_affects_audio": false,
            "media_seam": "not_wired",
            "joined_at": self.joined_at,
            "left_at": self.left_at,
            "created_at": self.created_at,
        })
    }

    pub fn apply_mute(&mut self, muted: bool) -> Result<(), &'static str> {
        if self.state != "Joined" {
            return Err("participant_not_joined");
        }
        self.muted = muted;
        Ok(())
    }

    pub fn apply_remove(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state != "Joined" {
            return Err("participant_not_joined");
        }
        self.state = "Removed".to_string();
        self.left_at = Some(at);
        Ok(())
    }

    pub fn apply_leave(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state != "Joined" {
            return Err("participant_not_joined");
        }
        self.state = "Left".to_string();
        self.left_at = Some(at);
        Ok(())
    }
}

pub fn validate_conference(c: &ConferenceRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if c.name.trim().is_empty() {
        problems.push("empty_name".to_string());
    }
    if c.bridge_did.trim().is_empty() {
        problems.push("empty_bridge_did".to_string());
    }
    if c.max_participants == 0 || c.max_participants > 1000 {
        problems.push("bad_max_participants".to_string());
    }
    if !matches!(c.kind.as_str(), "scheduled" | "ad_hoc") {
        problems.push("bad_kind".to_string());
    }
    if c.kind == "scheduled" {
        match (c.scheduled_start, c.scheduled_end) {
            (Some(s), Some(e)) if e > s => {}
            (Some(_), Some(_)) => problems.push("bad_scheduled_window".to_string()),
            _ => problems.push("missing_scheduled_window".to_string()),
        }
    }
    if c.pin_lockout_threshold == 0 {
        problems.push("bad_pin_lockout_threshold".to_string());
    }
    if c.host_pin_hash.is_empty() || c.participant_pin_hash.is_empty() {
        problems.push("missing_pin_hash".to_string());
    }
    if c.host_pin_hash == c.participant_pin_hash && c.host_pin_salt == c.participant_pin_salt {
        problems.push("pin_hash_collision".to_string());
    }
    problems
}

fn invalid_conference_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("conference invalid: {}", problems.join(", ")),
            "code": "invalid_conference",
            "details": problems,
        }),
    )
}

#[derive(Deserialize)]
struct ConferenceRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    name: String,
    bridge_did: String,
    #[serde(default)]
    host_pin: Option<String>,
    #[serde(default)]
    participant_pin: Option<String>,
    #[serde(default = "default_max_participants")]
    max_participants: u32,
    #[serde(default = "default_conference_kind")]
    kind: String,
    #[serde(default)]
    scheduled_start: Option<i64>,
    #[serde(default)]
    scheduled_end: Option<i64>,
    #[serde(default)]
    host_required: bool,
    #[serde(default)]
    recording_policy_id: Option<String>,
    #[serde(default)]
    pin_lockout_threshold: Option<u32>,
}

fn default_conference_kind() -> String {
    "ad_hoc".to_string()
}

fn conference_from_req(
    req: &ConferenceRequest,
    existing: Option<&ConferenceRecord>,
    new_id: String,
    at: i64,
) -> ConferenceRecord {
    let (host_hash, host_salt) = match (&req.host_pin, existing) {
        (Some(pin), _) => {
            let salt = new_session_token();
            (hash_pin(&salt, pin), salt)
        }
        (None, Some(e)) => (e.host_pin_hash.clone(), e.host_pin_salt.clone()),
        (None, None) => (String::new(), String::new()),
    };
    let (part_hash, part_salt) = match (&req.participant_pin, existing) {
        (Some(pin), _) => {
            let salt = new_session_token();
            (hash_pin(&salt, pin), salt)
        }
        (None, Some(e)) => (e.participant_pin_hash.clone(), e.participant_pin_salt.clone()),
        (None, None) => (String::new(), String::new()),
    };
    let state = existing.map(|e| e.state.clone()).unwrap_or_else(|| {
        if req.kind == "scheduled" {
            "Scheduled".to_string()
        } else {
            "Open".to_string()
        }
    });
    ConferenceRecord {
        id: existing.map(|e| e.id.clone()).unwrap_or(new_id),
        tenant_id: existing.map(|e| e.tenant_id.clone()).unwrap_or_else(|| req.tenant.clone()),
        name: req.name.clone(),
        bridge_did: req.bridge_did.clone(),
        host_pin_hash: host_hash,
        host_pin_salt: host_salt,
        participant_pin_hash: part_hash,
        participant_pin_salt: part_salt,
        max_participants: req.max_participants,
        kind: req.kind.clone(),
        scheduled_start: req.scheduled_start,
        scheduled_end: req.scheduled_end,
        host_required: req.host_required,
        recording_policy_id: req.recording_policy_id.clone(),
        state,
        locked: existing.map(|e| e.locked).unwrap_or(false),
        failed_pin_attempts: existing.map(|e| e.failed_pin_attempts).unwrap_or(0),
        pin_lockout_threshold: req
            .pin_lockout_threshold
            .unwrap_or_else(|| existing.map(|e| e.pin_lockout_threshold).unwrap_or(CONFERENCE_PIN_LOCKOUT_DEFAULT)),
        pin_locked: existing.map(|e| e.pin_locked).unwrap_or(false),
        created_at: existing.map(|e| e.created_at).unwrap_or(at),
        updated_at: at,
        ended_at: existing.and_then(|e| e.ended_at),
    }
}

fn tenant_scoped_conference(s: &Store, id: &str, tenant: &str) -> Option<ConferenceRecord> {
    s.conferences.iter().find(|c| c.id == id && c.tenant_id == tenant).cloned()
}

fn active_roster(s: &Store, conference_id: &str, tenant: &str) -> Vec<ConferenceParticipantRecord> {
    s.conference_participants
        .iter()
        .filter(|p| p.conference_id == conference_id && p.tenant_id == tenant && p.state == "Joined")
        .cloned()
        .collect()
}

/// Host authorisation for control operations: the actor is a Joined
/// host on the roster, or the request carries the host PIN.
fn host_authorized(s: &Store, conf: &ConferenceRecord, actor: Option<&str>, host_pin: Option<&str>) -> bool {
    if let Some(pin) = host_pin {
        if verify_pin(conf, pin, "host") {
            return true;
        }
    }
    match actor {
        Some(a) => s.conference_participants.iter().any(|p| {
            p.conference_id == conf.id
                && p.tenant_id == conf.tenant_id
                && p.participant_id == a
                && p.role == "host"
                && p.state == "Joined"
        }),
        None => false,
    }
}

fn create_conference(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: ConferenceRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    if req.host_pin.as_deref().map(|p| p.len() < 4).unwrap_or(true) {
        return typed_response(400, "bad_request", "host_pin of at least 4 characters is required");
    }
    if req.participant_pin.as_deref().map(|p| p.len() < 4).unwrap_or(true) {
        return typed_response(400, "bad_request", "participant_pin of at least 4 characters is required");
    }
    if req.host_pin == req.participant_pin {
        return typed_response(
            400,
            "pins_must_differ",
            "host and participant PINs must differ so the roles stay separated",
        );
    }
    if let Some(pid) = &req.recording_policy_id {
        let found = store.read(|s| {
            s.recording_policies.iter().any(|p| p.id == *pid && p.tenant_id == req.tenant)
        });
        if !found {
            return typed_response(404, "recording_policy_not_found", "recording policy not found for this tenant");
        }
    }
    let probe = conference_from_req(&req, None, "probe".to_string(), 0);
    let problems = validate_conference(&probe);
    if !problems.is_empty() {
        return invalid_conference_response(&problems);
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.conferences.iter().any(|c| c.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("conf"),
        };
        let rec = conference_from_req(&req, None, id, now);
        // A scheduled conference whose window has already opened starts Open.
        let mut rec = rec;
        if rec.kind == "scheduled" {
            rec.state = evaluate_conference_state(&rec, 0, now);
        }
        body = rec.json();
        s.conferences.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => typed_response(409, "duplicate_conference_id", "conference id already exists"),
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "created", "conference", body["id"].as_str().unwrap_or(""), None, Some(body.clone()));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_conferences(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .conferences
            .iter()
            .filter(|c| c.tenant_id == tenant)
            .map(|c| c.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_conference(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_conference(s, id, &tenant) {
        Some(c) => Response::json(200, c.json()),
        None => typed_response(404, "conference_not_found", "conference not found"),
    })
}

fn update_conference(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: ConferenceRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_conference(s, id, &req.tenant));
    let existing = match existing {
        Some(c) => c,
        None => return typed_response(404, "conference_not_found", "conference not found"),
    };
    if existing.state == "Ended" {
        return typed_response(409, "conference_ended", "an ended conference cannot be updated");
    }
    if req.host_pin.is_some() && req.host_pin == req.participant_pin {
        return typed_response(400, "pins_must_differ", "host and participant PINs must differ");
    }
    if let Some(pid) = &req.recording_policy_id {
        let found = store.read(|s| {
            s.recording_policies.iter().any(|p| p.id == *pid && p.tenant_id == req.tenant)
        });
        if !found {
            return typed_response(404, "recording_policy_not_found", "recording policy not found for this tenant");
        }
    }
    let rec = conference_from_req(&req, Some(&existing), existing.id.clone(), now_unix());
    let problems = validate_conference(&rec);
    if !problems.is_empty() {
        return invalid_conference_response(&problems);
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.conferences.iter_mut().find(|c| c.id == id && c.tenant_id == req.tenant) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "updated", "conference", id, Some(existing.json()), Some(body.clone()));
            Response::json(200, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn delete_conference(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let existing = store.read(|s| tenant_scoped_conference(s, id, &tenant));
    let result = store.mutate(|s| {
        let before = s.conferences.len();
        s.conferences.retain(|c| !(c.id == id && c.tenant_id == tenant));
        if s.conferences.len() == before {
            return Err(PlatformError::not_found("conference not found"));
        }
        s.conference_participants.retain(|p| !(p.conference_id == id && p.tenant_id == tenant));
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &tenant, &actor, "deleted", "conference", id, existing.map(|c| c.json()), None);
            Response::json(200, json!({ "deleted": id }))
        }
        Err(e) if e.status == 404 => typed_response(404, "conference_not_found", "conference not found"),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct ConferenceJoinRequest {
    tenant: String,
    participant_id: String,
    pin: String,
}

fn join_conference(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ConferenceJoinRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.participant_id.trim().is_empty() || req.pin.trim().is_empty() {
        return typed_response(400, "bad_request", "participant_id and pin are required");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let mut err_code = "";
    let result = store.mutate(|s| {
        // Persist a pure lifecycle evaluation first (Scheduled -> Open etc.).
        let idx = match s.conferences.iter().position(|c| c.id == id && c.tenant_id == req.tenant) {
            Some(i) => i,
            None => {
                status = 404;
                err_code = "conference_not_found";
                return Ok(());
            }
        };
        let active = active_roster(s, id, &req.tenant).len();
        let phase = evaluate_conference_state(&s.conferences[idx], active, now);
        if phase == "Ended" && s.conferences[idx].state != "Ended" {
            s.conferences[idx].state = "Ended".to_string();
            s.conferences[idx].ended_at = Some(now);
        } else if phase == "Open" || phase == "Active" {
            s.conferences[idx].state = phase.clone();
        }
        let conf = s.conferences[idx].clone();
        if conf.state == "Ended" {
            status = 409;
            err_code = "conference_ended";
            return Ok(());
        }
        if conf.state == "Scheduled" {
            status = 409;
            err_code = "conference_not_open";
            return Ok(());
        }
        if conf.pin_locked {
            status = 409;
            err_code = "pin_locked";
            return Ok(());
        }
        if conf.locked {
            status = 409;
            err_code = "conference_locked";
            return Ok(());
        }
        let role = match pin_role(&conf, &req.pin) {
            Some(r) => r,
            None => {
                let locked_now = s.conferences[idx].apply_failed_pin_attempt(now);
                status = 401;
                err_code = if locked_now { "pin_locked" } else { "invalid_pin" };
                body = json!({ "failed_pin_attempts": s.conferences[idx].failed_pin_attempts, "pin_locked": s.conferences[idx].pin_locked });
                return Ok(());
            }
        };
        let roster = active_roster(s, id, &req.tenant);
        if roster.iter().any(|p| p.participant_id == req.participant_id) {
            status = 409;
            err_code = "already_joined";
            return Ok(());
        }
        if conf.host_required && role == "participant" && !roster.iter().any(|p| p.role == "host") {
            status = 409;
            err_code = "host_required";
            return Ok(());
        }
        if (roster.len() as u32) >= conf.max_participants {
            status = 409;
            err_code = "conference_full";
            return Ok(());
        }
        // A participant removed from a locked conference cannot rejoin it;
        // removal from any conference requires a fresh PIN join only when
        // the conference is not locked — the locked check above already
        // refused joins, and a Removed entry never blocks a new join.
        s.conferences[idx].apply_successful_pin_attempt(now);
        s.conferences[idx].state = "Active".to_string();
        let pid = s.next_id("conf-part");
        let rec = ConferenceParticipantRecord {
            id: pid,
            tenant_id: req.tenant.clone(),
            conference_id: id.to_string(),
            participant_id: req.participant_id.clone(),
            role: role.to_string(),
            joined_via: format!("{role}_pin"),
            state: "Joined".to_string(),
            muted: false,
            joined_at: now,
            left_at: None,
            created_at: now,
        };
        body = rec.json();
        body["conference_state"] = json!("Active");
        s.conference_participants.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 201 => Response::json(201, body),
        Ok(()) if status == 404 => typed_response(404, "conference_not_found", "conference not found"),
        Ok(()) if status == 401 => Response::json(
            401,
            json!({ "error": "PIN verification failed", "code": err_code, "failed_pin_attempts": body["failed_pin_attempts"], "pin_locked": body["pin_locked"] }),
        ),
        Ok(()) => typed_response(409, err_code, err_code),
        Err(e) => Response::from_error(&e),
    }
}

fn list_conference_participants(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    if store.read(|s| tenant_scoped_conference(s, id, &tenant)).is_none() {
        return typed_response(404, "conference_not_found", "conference not found");
    }
    store.read(|s| {
        let items: Vec<Value> = s
            .conference_participants
            .iter()
            .filter(|p| p.conference_id == id && p.tenant_id == tenant)
            .map(|p| p.json())
            .collect();
        Response::json(200, json!(items))
    })
}

#[derive(Deserialize)]
struct ConferenceControlRequest {
    tenant: String,
    #[serde(default)]
    actor_participant_id: Option<String>,
    #[serde(default)]
    host_pin: Option<String>,
    #[serde(default)]
    muted: Option<bool>,
    #[serde(default)]
    at_unix: Option<i64>,
}

fn conference_control(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
    action: &str,
    target_participant: Option<&str>,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ConferenceControlRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let now = req.at_unix.unwrap_or_else(now_unix);
    let mut status = 200u16;
    let mut body = Value::Null;
    let mut err_code = "";
    let result = store.mutate(|s| {
        let idx = match s.conferences.iter().position(|c| c.id == id && c.tenant_id == req.tenant) {
            Some(i) => i,
            None => {
                status = 404;
                err_code = "conference_not_found";
                return Ok(());
            }
        };
        let conf = s.conferences[idx].clone();
        // pin-unlock is authorised by the host PIN alone (the host may
        // not be on the roster yet — that is the lockout case).
        let authorised = if action == "evaluate" {
            true
        } else if action == "pin-unlock" {
            req.host_pin.as_deref().map(|p| verify_pin(&conf, p, "host")).unwrap_or(false)
                || host_authorized(s, &conf, req.actor_participant_id.as_deref(), None)
        } else if action == "leave" {
            true
        } else {
            host_authorized(s, &conf, req.actor_participant_id.as_deref(), req.host_pin.as_deref())
        };
        if !authorised {
            status = 403;
            err_code = "host_control_forbidden";
            return Ok(());
        }
        match action {
            "lock" | "unlock" | "end" | "pin-unlock" => {
                let r = match action {
                    "lock" => s.conferences[idx].apply_lock(now),
                    "unlock" => s.conferences[idx].apply_unlock(now),
                    "end" => s.conferences[idx].apply_end(now),
                    _ => {
                        s.conferences[idx].apply_pin_unlock(now);
                        Ok(())
                    }
                };
                if let Err(code) = r {
                    status = 409;
                    err_code = code;
                    return Ok(());
                }
                body = s.conferences[idx].json();
            }
            "evaluate" => {
                let active = active_roster(s, id, &req.tenant).len();
                let phase = evaluate_conference_state(&s.conferences[idx], active, now);
                s.conferences[idx].state = phase.clone();
                if phase == "Ended" && s.conferences[idx].ended_at.is_none() {
                    s.conferences[idx].ended_at = Some(now);
                }
                s.conferences[idx].updated_at = now;
                body = s.conferences[idx].json();
                body["evaluated_state"] = json!(phase);
                body["active_participants"] = json!(active);
            }
            "mute" | "remove" | "leave" => {
                let target = target_participant.unwrap_or_default().to_string();
                // For leave, the target in the path is the roster entry id;
                // mute/remove also address the roster entry id.
                let pidx = s
                    .conference_participants
                    .iter()
                    .position(|p| p.id == target && p.conference_id == id && p.tenant_id == req.tenant);
                let pidx = match pidx {
                    Some(i) => i,
                    None => {
                        status = 404;
                        err_code = "participant_not_found";
                        return Ok(());
                    }
                };
                if action == "leave"
                    && req.actor_participant_id.as_deref() != Some(s.conference_participants[pidx].participant_id.as_str())
                    && !host_authorized(s, &conf, req.actor_participant_id.as_deref(), req.host_pin.as_deref())
                {
                    status = 403;
                    err_code = "host_control_forbidden";
                    return Ok(());
                }
                let r = match action {
                    "mute" => s.conference_participants[pidx].apply_mute(req.muted.unwrap_or(true)),
                    "remove" => s.conference_participants[pidx].apply_remove(now),
                    _ => s.conference_participants[pidx].apply_leave(now),
                };
                if let Err(code) = r {
                    status = 409;
                    err_code = code;
                    return Ok(());
                }
                body = s.conference_participants[pidx].json();
                // If the roster emptied on an Active conference, it reopens.
                if action != "mute" {
                    let active = active_roster(s, id, &req.tenant).len();
                    if active == 0 && s.conferences[idx].state == "Active" {
                        s.conferences[idx].state =
                            evaluate_conference_state(&s.conferences[idx], 0, now);
                    }
                }
            }
            _ => {
                status = 400;
                err_code = "bad_action";
            }
        }
        Ok(())
    });
    match result {
        Ok(()) if status == 200 => Response::json(200, body),
        Ok(()) if status == 404 && err_code == "participant_not_found" => {
            typed_response(404, "participant_not_found", "conference participant not found")
        }
        Ok(()) if status == 404 => typed_response(404, "conference_not_found", "conference not found"),
        Ok(()) if status == 403 => {
            typed_response(403, "host_control_forbidden", "host controls require a joined host or the host PIN")
        }
        Ok(()) => typed_response(409, err_code, err_code),
        Err(e) => Response::from_error(&e),
    }
}


// ---------------------------------------------------------------------------
// CM-26 — analytics + reporting (lane L-61)
// Spec row CM-26 as written: "Analytics + reporting: call detail
// records, dashboards (volume, answer rate, queue performance,
// missed-call analysis), QoS reports (MOS/jitter/loss class),
// scheduled report delivery" — mapping "Comms core CDR store +
// reporting service; AI flags (CM-21) join the same record".
// ROW-vs-BRIEF MISMATCHES, flagged plainly: (1) the L-61 brief
// sketch omitted "scheduled report delivery" — the row includes
// it, so schedule DEFINITIONS are built here (delivery itself is
// not wired: no mail/message is sent, `delivery_state` stays
// "not_delivered"); (2) the sketch named QoS "MOS/..." — the row
// as written classes QoS as MOS/jitter/loss, so packet loss is a
// first-class reported metric (latency is carried only as an
// additional adapter-reported field, never as a row claim);
// (3) the sketch said disposition comes from "the answering-rule
// outcome already recorded" — no such outcome is persisted on an
// anchored call (CM-3 plans are transient decisions), so a CDR's
// disposition is supplied explicitly at finalization/ingest and
// validated, never inferred or invented by this service.
// HONESTY: a CDR exists only for a call this service saw — an
// anchored call that reached Ended (finalize path) or a call an
// adapter reported through the ingest endpoint. Dashboards are
// API payloads only — there is no UI. QoS aggregates include
// ONLY adapter-reported samples; a CDR without a qos block is
// counted as unmeasured and excluded, and no MOS (or jitter /
// loss / latency) value is ever synthesized.
// ---------------------------------------------------------------------------

/// Adapter-reported QoS sample on a CDR (CM-26). Every field is
/// optional and reported: a missing field is unmeasured for that
/// metric, never estimated. Row CM-26 classes QoS as
/// MOS/jitter/loss; `latency_ms` is an additional reported field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CdrQos {
    #[serde(default)]
    pub mos: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub packet_loss_pct: Option<f64>,
    #[serde(default)]
    pub latency_ms: Option<f64>,
}

impl CdrQos {
    fn json(&self) -> Value {
        json!({
            "mos": self.mos,
            "jitter_ms": self.jitter_ms,
            "packet_loss_pct": self.packet_loss_pct,
            "latency_ms": self.latency_ms,
            "source": "adapter_reported_only",
        })
    }
}

/// CM-21 AI call-intelligence flags joined onto the CDR (row
/// CM-26: "AI flags (CM-21) join the same record"). These are
/// data an intelligence pipeline REPORTED for the call — this
/// service generates no transcription, summary, topic, or
/// sentiment of its own.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CdrAiFlags {
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub sentiment: Option<String>,
    #[serde(default)]
    pub flags: Vec<String>,
}

impl CdrAiFlags {
    fn json(&self) -> Value {
        json!({
            "topics": self.topics,
            "sentiment": self.sentiment,
            "flags": self.flags,
            "source": "cm21_reported_only_not_generated_here",
        })
    }
}

/// One call detail record (CM-26). `duration_secs` is derived
/// from the record's own timestamps (`ended_at - started_at`,
/// floored at 0). `disposition` is exactly one of
/// "answered" | "missed" | "rejected" | "voicemail", supplied at
/// finalization/ingest (see the mismatch note above).
/// `queue_wait_secs` is set only when a linked queue entry was
/// dequeued (dequeued_at - enqueued_at); otherwise null — a wait
/// is never invented for a caller who never dequeued.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallDetailRecord {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub call_id: Option<String>,
    pub caller: String,
    /// The callee / DID the call was placed to.
    pub callee: String,
    #[serde(default)]
    pub queue_id: Option<String>,
    #[serde(default)]
    pub queue_entry_id: Option<String>,
    pub started_at: i64,
    pub ended_at: i64,
    pub disposition: String,
    #[serde(default)]
    pub queue_overflowed: bool,
    #[serde(default)]
    pub overflow_disposition: Option<String>,
    #[serde(default)]
    pub queue_wait_secs: Option<i64>,
    /// "anchored_call_finalize" | "adapter_ingest"
    pub source: String,
    #[serde(default)]
    pub qos: Option<CdrQos>,
    #[serde(default)]
    pub ai_flags: CdrAiFlags,
    pub created_at: i64,
}

impl CallDetailRecord {
    /// Duration from the record's own timestamps, floored at 0.
    pub fn duration_secs(&self) -> i64 {
        (self.ended_at - self.started_at).max(0)
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "call_id": self.call_id,
            "caller": self.caller,
            "callee": self.callee,
            "queue_id": self.queue_id,
            "queue_entry_id": self.queue_entry_id,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_secs": self.duration_secs(),
            "disposition": self.disposition,
            "queue_overflowed": self.queue_overflowed,
            "overflow_disposition": self.overflow_disposition,
            "queue_wait_secs": self.queue_wait_secs,
            "source": self.source,
            "qos": self.qos.as_ref().map(|q| q.json()),
            "qos_measured": self.qos.is_some(),
            "ai_flags": self.ai_flags.json(),
            "created_at": self.created_at,
        })
    }
}

pub fn valid_cdr_disposition(s: &str) -> bool {
    matches!(s, "answered" | "missed" | "rejected" | "voicemail")
}

/// Build the CDR for an anchored call. Returns None unless the
/// call is Ended — a CDR is created ONLY for a finalized call.
/// Timestamps come from the call record itself (created_at =
/// start, updated_at = the end transition). The queue link and
/// wait come from the linked queue entry when one exists.
pub fn cdr_from_anchored_call(
    call: &AnchoredCallRecord,
    disposition: &str,
    queue_id: Option<String>,
    queue_overflowed: bool,
    overflow_disposition: Option<String>,
    qos: Option<CdrQos>,
    ai_flags: CdrAiFlags,
    linked_entry: Option<&QueueEntryRecord>,
    cdr_id: String,
    created_at: i64,
) -> Option<CallDetailRecord> {
    if call.state != "Ended" {
        return None;
    }
    let (entry_id, entry_queue, wait) = match linked_entry {
        Some(e) if e.tenant_id == call.tenant_id => (
            Some(e.id.clone()),
            Some(e.queue_id.clone()),
            e.dequeued_at.map(|d| (d - e.enqueued_at).max(0)),
        ),
        _ => (None, None, None),
    };
    Some(CallDetailRecord {
        id: cdr_id,
        tenant_id: call.tenant_id.clone(),
        call_id: Some(call.id.clone()),
        caller: call.caller.clone(),
        callee: call.callee.clone(),
        queue_id: entry_queue.or(queue_id),
        queue_entry_id: entry_id,
        started_at: call.created_at,
        ended_at: call.updated_at,
        disposition: disposition.to_string(),
        queue_overflowed,
        overflow_disposition,
        queue_wait_secs: wait,
        source: "anchored_call_finalize".to_string(),
        qos,
        ai_flags,
        created_at,
    })
}

/// CDRs whose start falls in [from, to) — either bound optional.
pub fn cdrs_in_period(cdrs: &[CallDetailRecord], from: Option<i64>, to: Option<i64>) -> Vec<CallDetailRecord> {
    cdrs.iter()
        .filter(|c| from.map(|f| c.started_at >= f).unwrap_or(true))
        .filter(|c| to.map(|t| c.started_at < t).unwrap_or(true))
        .cloned()
        .collect()
}

/// Answer rate, DEFINED as answered / (answered + missed).
/// Rejected and voicemail CDRs are excluded from both sides.
/// An empty denominator yields None (JSON null) — 0/0 is never
/// presented as a rate.
pub fn answer_rate(cdrs: &[CallDetailRecord]) -> Option<f64> {
    let answered = cdrs.iter().filter(|c| c.disposition == "answered").count() as f64;
    let missed = cdrs.iter().filter(|c| c.disposition == "missed").count() as f64;
    let denom = answered + missed;
    if denom == 0.0 {
        None
    } else {
        Some(answered / denom)
    }
}

pub fn bucket_start(at_unix: i64, granularity: &str) -> i64 {
    let width: i64 = if granularity == "day" { 86_400 } else { 3_600 };
    at_unix.div_euclid(width) * width
}

/// One volume bucket (UTC hour or day, by CDR start time).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VolumeBucket {
    pub bucket_start: i64,
    pub total: u64,
    pub answered: u64,
    pub missed: u64,
    pub rejected: u64,
    pub voicemail: u64,
}

impl VolumeBucket {
    fn json(&self) -> Value {
        json!({
            "bucket_start": self.bucket_start,
            "total": self.total,
            "answered": self.answered,
            "missed": self.missed,
            "rejected": self.rejected,
            "voicemail": self.voicemail,
        })
    }
}

/// Volume by period: CDRs bucketed by start time (hour or day,
/// UTC), buckets sorted ascending, empty buckets omitted.
pub fn volume_buckets(cdrs: &[CallDetailRecord], granularity: &str) -> Vec<VolumeBucket> {
    let mut buckets: Vec<VolumeBucket> = Vec::new();
    for c in cdrs {
        let start = bucket_start(c.started_at, granularity);
        let b = match buckets.iter_mut().find(|b| b.bucket_start == start) {
            Some(b) => b,
            None => {
                buckets.push(VolumeBucket { bucket_start: start, total: 0, answered: 0, missed: 0, rejected: 0, voicemail: 0 });
                buckets.last_mut().unwrap()
            }
        };
        b.total += 1;
        match c.disposition.as_str() {
            "answered" => b.answered += 1,
            "missed" => b.missed += 1,
            "rejected" => b.rejected += 1,
            "voicemail" => b.voicemail += 1,
            _ => {}
        }
    }
    buckets.sort_by_key(|b| b.bucket_start);
    buckets
}

/// Per-queue performance (CM-26). `offered` counts queue ENTRY
/// records for the queue; `answered` / `overflowed` count CDRs
/// carrying that queue id; average wait is computed from queue
/// entry records only — entries that dequeued
/// (dequeued_at - enqueued_at) — with its sample size stated.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueuePerformance {
    pub queue_id: String,
    pub offered: u64,
    pub answered: u64,
    pub overflowed: u64,
    pub cdr_total: u64,
    pub average_wait_secs: Option<f64>,
    pub wait_sample_size: u64,
}

impl QueuePerformance {
    fn json(&self) -> Value {
        json!({
            "queue_id": self.queue_id,
            "offered": self.offered,
            "answered": self.answered,
            "overflowed": self.overflowed,
            "cdr_total": self.cdr_total,
            "average_wait_secs": self.average_wait_secs,
            "wait_sample_size": self.wait_sample_size,
        })
    }
}

pub fn queue_performance(cdrs: &[CallDetailRecord], entries: &[QueueEntryRecord]) -> Vec<QueuePerformance> {
    let mut queue_ids: Vec<String> = Vec::new();
    for e in entries {
        if !queue_ids.contains(&e.queue_id) {
            queue_ids.push(e.queue_id.clone());
        }
    }
    for c in cdrs {
        if let Some(q) = &c.queue_id {
            if !queue_ids.contains(q) {
                queue_ids.push(q.clone());
            }
        }
    }
    queue_ids.sort();
    queue_ids
        .iter()
        .map(|qid| {
            let q_cdrs: Vec<&CallDetailRecord> =
                cdrs.iter().filter(|c| c.queue_id.as_deref() == Some(qid.as_str())).collect();
            let waits: Vec<i64> = entries
                .iter()
                .filter(|e| e.queue_id == *qid)
                .filter_map(|e| e.dequeued_at.map(|d| (d - e.enqueued_at).max(0)))
                .collect();
            QueuePerformance {
                queue_id: qid.clone(),
                offered: entries.iter().filter(|e| e.queue_id == *qid).count() as u64,
                answered: q_cdrs.iter().filter(|c| c.disposition == "answered").count() as u64,
                overflowed: q_cdrs.iter().filter(|c| c.queue_overflowed).count() as u64,
                cdr_total: q_cdrs.len() as u64,
                average_wait_secs: if waits.is_empty() {
                    None
                } else {
                    Some(waits.iter().sum::<i64>() as f64 / waits.len() as f64)
                },
                wait_sample_size: waits.len() as u64,
            }
        })
        .collect()
}

/// One (key, count) group in the missed-call analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CountGroup {
    pub key: String,
    pub count: u64,
}

fn count_groups(pairs: Vec<(String, ())>) -> Vec<CountGroup> {
    let mut groups: Vec<CountGroup> = Vec::new();
    for (key, _) in pairs {
        match groups.iter_mut().find(|g| g.key == key) {
            Some(g) => g.count += 1,
            None => groups.push(CountGroup { key, count: 1 }),
        }
    }
    groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    groups
}

/// Missed-call analysis (CM-26): missed CDRs grouped by DID
/// (callee), by queue, and by hour, plus the callback list —
/// missed callers RETAINED with the DID/queue/time they missed
/// on, so a callback workflow has the numbers. Callers are the
/// numbers already on the CDRs; nothing is looked up or added.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MissedCallAnalysis {
    pub total_missed: u64,
    pub by_did: Vec<CountGroup>,
    pub by_queue: Vec<CountGroup>,
    pub by_hour: Vec<CountGroup>,
    pub callback_list: Vec<Value>,
}

pub fn missed_call_analysis(cdrs: &[CallDetailRecord]) -> MissedCallAnalysis {
    let missed: Vec<&CallDetailRecord> = cdrs.iter().filter(|c| c.disposition == "missed").collect();
    MissedCallAnalysis {
        total_missed: missed.len() as u64,
        by_did: count_groups(missed.iter().map(|c| (c.callee.clone(), ())).collect()),
        by_queue: count_groups(
            missed.iter().map(|c| (c.queue_id.clone().unwrap_or_else(|| "no_queue".to_string()), ())).collect(),
        ),
        by_hour: count_groups(
            missed.iter().map(|c| (bucket_start(c.started_at, "hour").to_string(), ())).collect(),
        ),
        callback_list: missed
            .iter()
            .map(|c| json!({
                "cdr_id": c.id,
                "caller": c.caller,
                "callee": c.callee,
                "queue_id": c.queue_id,
                "started_at": c.started_at,
            }))
            .collect(),
    }
}

/// Aggregate over the REPORTED samples of one QoS metric.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricAggregate {
    pub sample_size: u64,
    pub average: Option<f64>,
}

fn metric_aggregate(values: Vec<f64>) -> MetricAggregate {
    if values.is_empty() {
        MetricAggregate { sample_size: 0, average: None }
    } else {
        let avg = values.iter().sum::<f64>() / values.len() as f64;
        MetricAggregate { sample_size: values.len() as u64, average: Some(avg) }
    }
}

/// QoS report (CM-26): aggregates ONLY CDRs carrying a reported
/// qos block. `unmeasured_count` counts CDRs with no qos block —
/// they are excluded from every metric, and no value is ever
/// synthesized for them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QosReport {
    pub sample_size: u64,
    pub unmeasured_count: u64,
    pub mos: MetricAggregate,
    pub jitter_ms: MetricAggregate,
    pub packet_loss_pct: MetricAggregate,
    pub latency_ms: MetricAggregate,
}

pub fn qos_report(cdrs: &[CallDetailRecord]) -> QosReport {
    let measured: Vec<&CdrQos> = cdrs.iter().filter_map(|c| c.qos.as_ref()).collect();
    QosReport {
        sample_size: measured.len() as u64,
        unmeasured_count: (cdrs.len() - measured.len()) as u64,
        mos: metric_aggregate(measured.iter().filter_map(|q| q.mos).collect()),
        jitter_ms: metric_aggregate(measured.iter().filter_map(|q| q.jitter_ms).collect()),
        packet_loss_pct: metric_aggregate(measured.iter().filter_map(|q| q.packet_loss_pct).collect()),
        latency_ms: metric_aggregate(measured.iter().filter_map(|q| q.latency_ms).collect()),
    }
}

impl QosReport {
    fn json(&self) -> Value {
        let m = |a: &MetricAggregate| json!({ "sample_size": a.sample_size, "average": a.average });
        json!({
            "sample_size": self.sample_size,
            "unmeasured_count": self.unmeasured_count,
            "mos": m(&self.mos),
            "jitter_ms": m(&self.jitter_ms),
            "packet_loss_pct": m(&self.packet_loss_pct),
            "latency_ms": m(&self.latency_ms),
        })
    }
}

/// A scheduled-report DEFINITION (CM-26: "scheduled report
/// delivery"). The schedule is a record only: delivery is NOT
/// wired — no report is sent by this service, `delivery_state`
/// stays "not_delivered" and `last_delivery_at` stays null.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportScheduleRecord {
    pub id: String,
    pub tenant_id: String,
    /// "summary" | "queues" | "missed_calls" | "qos"
    pub report_kind: String,
    /// "daily" | "weekly"
    pub cadence: String,
    pub recipient: String,
    /// "hour" | "day" — bucket granularity of the delivered report.
    pub granularity: String,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ReportScheduleRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "report_kind": self.report_kind,
            "cadence": self.cadence,
            "recipient": self.recipient,
            "granularity": self.granularity,
            "enabled": self.enabled,
            "delivery_seam": "not_wired",
            "delivery_state": "not_delivered",
            "last_delivery_at": Value::Null,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

pub fn validate_report_schedule(s: &ReportScheduleRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if !matches!(s.report_kind.as_str(), "summary" | "queues" | "missed_calls" | "qos") {
        problems.push("bad_report_kind".to_string());
    }
    if !matches!(s.cadence.as_str(), "daily" | "weekly") {
        problems.push("bad_cadence".to_string());
    }
    if s.recipient.trim().is_empty() {
        problems.push("empty_recipient".to_string());
    }
    if !matches!(s.granularity.as_str(), "hour" | "day") {
        problems.push("bad_granularity".to_string());
    }
    problems
}

fn tenant_scoped_cdr(s: &Store, id: &str, tenant: &str) -> Option<CallDetailRecord> {
    s.cdrs.iter().find(|c| c.id == id && c.tenant_id == tenant).cloned()
}

fn period_params(request: &Request) -> Result<(String, Option<i64>, Option<i64>, String), Response> {
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return Err(typed_response(400, "bad_request", "a tenant query parameter is required")),
    };
    let from = query_param(&request.query, "from").and_then(|v| v.parse::<i64>().ok());
    let to = query_param(&request.query, "to").and_then(|v| v.parse::<i64>().ok());
    let granularity = query_param(&request.query, "granularity").unwrap_or_else(|| "hour".to_string());
    if granularity != "hour" && granularity != "day" {
        return Err(typed_response(400, "bad_granularity", "granularity must be hour or day"));
    }
    Ok((tenant, from, to, granularity))
}

fn analytics_definitions() -> Value {
    json!({
        "answer_rate": "answered / (answered + missed); rejected and voicemail excluded; null when the denominator is 0",
        "volume": "CDRs bucketed by started_at in UTC at the stated granularity; empty buckets omitted",
        "queue_offered": "queue entry records for the queue",
        "queue_average_wait": "mean of (dequeued_at - enqueued_at) over dequeued queue entries only; null with sample size 0",
        "qos": "aggregates over adapter-reported qos samples only; CDRs without a qos block are unmeasured and excluded; no QoS value is synthesized",
        "basis": "persisted_cdrs_and_queue_entries_only",
        "dashboard_delivery": "api_payload_only_no_ui",
    })
}

#[derive(Deserialize)]
struct CdrIngestRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    #[serde(default)]
    call_id: Option<String>,
    caller: String,
    callee: String,
    #[serde(default)]
    queue_id: Option<String>,
    #[serde(default)]
    queue_entry_id: Option<String>,
    started_at: i64,
    ended_at: i64,
    disposition: String,
    #[serde(default)]
    queue_overflowed: bool,
    #[serde(default)]
    overflow_disposition: Option<String>,
    #[serde(default)]
    qos: Option<CdrQos>,
    #[serde(default)]
    ai_flags: Option<CdrAiFlags>,
}

/// Adapter-fed CDR ingest: an adapter that handled a call this
/// service did not anchor reports its detail record here. The
/// CDR is the adapter's report — this service fabricates no CDR
/// for a call nobody reported.
fn ingest_cdr(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CdrIngestRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.caller.trim().is_empty() || req.callee.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant, caller and callee are required");
    }
    if !valid_cdr_disposition(&req.disposition) {
        return typed_response(400, "bad_disposition", "disposition must be answered, missed, rejected or voicemail");
    }
    if req.ended_at < req.started_at {
        return typed_response(400, "bad_cdr_window", "ended_at must not precede started_at");
    }
    // A supplied queue_entry_id must name a real entry of this tenant.
    let linked_entry = match &req.queue_entry_id {
        Some(eid) => match store.read(|s| {
            s.queue_entries.iter().find(|e| e.id == *eid && e.tenant_id == req.tenant).cloned()
        }) {
            Some(e) => Some(e),
            None => return typed_response(404, "queue_entry_not_found", "queue entry not found"),
        },
        None => None,
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(cid) = &req.call_id {
            if s.cdrs.iter().any(|c| c.tenant_id == req.tenant && c.call_id.as_deref() == Some(cid.as_str())) {
                status = 409;
                return Ok(());
            }
        }
        let id = match &req.id {
            Some(id) => {
                if s.cdrs.iter().any(|c| c.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("cdr"),
        };
        let (queue_id, wait) = match &linked_entry {
            Some(e) => (
                Some(e.queue_id.clone()),
                e.dequeued_at.map(|d| (d - e.enqueued_at).max(0)),
            ),
            None => (req.queue_id.clone(), None),
        };
        let rec = CallDetailRecord {
            id,
            tenant_id: req.tenant.clone(),
            call_id: req.call_id.clone(),
            caller: req.caller.clone(),
            callee: req.callee.clone(),
            queue_id,
            queue_entry_id: req.queue_entry_id.clone(),
            started_at: req.started_at,
            ended_at: req.ended_at,
            disposition: req.disposition.clone(),
            queue_overflowed: req.queue_overflowed,
            overflow_disposition: req.overflow_disposition.clone(),
            queue_wait_secs: wait,
            source: "adapter_ingest".to_string(),
            qos: req.qos.clone(),
            ai_flags: req.ai_flags.clone().unwrap_or_default(),
            created_at: now,
        };
        body = rec.json();
        s.cdrs.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => typed_response(409, "duplicate_cdr", "a CDR already exists for this call or id"),
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct FinalizeCdrRequest {
    tenant: String,
    disposition: String,
    #[serde(default)]
    queue_id: Option<String>,
    #[serde(default)]
    queue_overflowed: bool,
    #[serde(default)]
    overflow_disposition: Option<String>,
    #[serde(default)]
    qos: Option<CdrQos>,
    #[serde(default)]
    ai_flags: Option<CdrAiFlags>,
}

/// Finalize an anchored call into a CDR. The call must be Ended
/// (409 otherwise) and must not already have a CDR (409) — one
/// call, one detail record.
fn finalize_cdr(store: &Shared, config: &TelephonyConfig, request: &Request, call_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: FinalizeCdrRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if !valid_cdr_disposition(&req.disposition) {
        return typed_response(400, "bad_disposition", "disposition must be answered, missed, rejected or voicemail");
    }
    let now = now_unix();
    let result = store.mutate(|s| {
        let call = match tenant_scoped_call(s, call_id, &req.tenant) {
            Some(c) => c,
            None => return Err(PlatformError::not_found("anchored call not found")),
        };
        if s.cdrs.iter().any(|c| c.tenant_id == req.tenant && c.call_id.as_deref() == Some(call_id)) {
            return Err(PlatformError::new(409, "duplicate_cdr"));
        }
        let entry = s
            .queue_entries
            .iter()
            .find(|e| e.tenant_id == req.tenant && e.call_id.as_deref() == Some(call_id))
            .cloned();
        let cdr = cdr_from_anchored_call(
            &call,
            &req.disposition,
            req.queue_id.clone(),
            req.queue_overflowed,
            req.overflow_disposition.clone(),
            req.qos.clone(),
            req.ai_flags.clone().unwrap_or_default(),
            entry.as_ref(),
            String::new(),
            now,
        );
        match cdr {
            None => Err(PlatformError::new(409, "cdr_call_not_finalized")),
            Some(mut cdr) => {
                cdr.id = s.next_id("cdr");
                let body = cdr.json();
                s.cdrs.push(cdr);
                Ok(body)
            }
        }
    });
    match result {
        Ok(body) => Response::json(201, body),
        Err(e) if e.status == 404 => typed_response(404, "call_not_found", "anchored call not found"),
        Err(e) if e.status == 409 && e.message == "duplicate_cdr" => {
            typed_response(409, "duplicate_cdr", "a CDR already exists for this call")
        }
        Err(e) if e.status == 409 => {
            typed_response(409, "cdr_call_not_finalized", "a CDR is created only when the anchored call has Ended")
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_cdrs(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let (tenant, from, to, _) = match period_params(request) {
        Ok(v) => v,
        Err(r) => return r,
    };
    store.read(|s| {
        let scoped: Vec<CallDetailRecord> =
            s.cdrs.iter().filter(|c| c.tenant_id == tenant).cloned().collect();
        let items: Vec<Value> =
            cdrs_in_period(&scoped, from, to).iter().map(|c| c.json()).collect();
        Response::json(200, json!(items))
    })
}

fn get_cdr(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_cdr(s, id, &tenant) {
        Some(c) => Response::json(200, c.json()),
        None => typed_response(404, "cdr_not_found", "call detail record not found"),
    })
}

fn scoped_cdrs(s: &Store, tenant: &str, from: Option<i64>, to: Option<i64>) -> Vec<CallDetailRecord> {
    let scoped: Vec<CallDetailRecord> =
        s.cdrs.iter().filter(|c| c.tenant_id == tenant).cloned().collect();
    cdrs_in_period(&scoped, from, to)
}

fn analytics_summary(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let (tenant, from, to, granularity) = match period_params(request) {
        Ok(v) => v,
        Err(r) => return r,
    };
    store.read(|s| {
        let cdrs = scoped_cdrs(s, &tenant, from, to);
        let count = |d: &str| cdrs.iter().filter(|c| c.disposition == d).count();
        let answered = count("answered");
        let missed = count("missed");
        Response::json(200, json!({
            "tenant_id": tenant,
            "period": { "from": from, "to": to },
            "granularity": granularity,
            "definitions": analytics_definitions(),
            "total_cdrs": cdrs.len(),
            "answered": answered,
            "missed": missed,
            "rejected": count("rejected"),
            "voicemail": count("voicemail"),
            "answer_rate": answer_rate(&cdrs),
            "answer_rate_denominator": answered + missed,
            "total_duration_secs": cdrs.iter().map(|c| c.duration_secs()).sum::<i64>(),
            "volume_buckets": volume_buckets(&cdrs, &granularity).iter().map(|b| b.json()).collect::<Vec<_>>(),
            "dashboard_delivery": "api_payload_only_no_ui",
        }))
    })
}

fn analytics_queues(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let (tenant, from, to, _) = match period_params(request) {
        Ok(v) => v,
        Err(r) => return r,
    };
    store.read(|s| {
        let cdrs = scoped_cdrs(s, &tenant, from, to);
        let entries: Vec<QueueEntryRecord> = s
            .queue_entries
            .iter()
            .filter(|e| e.tenant_id == tenant)
            .filter(|e| from.map(|f| e.enqueued_at >= f).unwrap_or(true))
            .filter(|e| to.map(|t| e.enqueued_at < t).unwrap_or(true))
            .cloned()
            .collect();
        Response::json(200, json!({
            "tenant_id": tenant,
            "period": { "from": from, "to": to },
            "definitions": analytics_definitions(),
            "queues": queue_performance(&cdrs, &entries).iter().map(|q| q.json()).collect::<Vec<_>>(),
            "dashboard_delivery": "api_payload_only_no_ui",
        }))
    })
}

fn analytics_missed(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let (tenant, from, to, _) = match period_params(request) {
        Ok(v) => v,
        Err(r) => return r,
    };
    store.read(|s| {
        let cdrs = scoped_cdrs(s, &tenant, from, to);
        let a = missed_call_analysis(&cdrs);
        let groups = |gs: &[CountGroup]| {
            gs.iter().map(|g| json!({ "key": g.key, "count": g.count })).collect::<Vec<_>>()
        };
        Response::json(200, json!({
            "tenant_id": tenant,
            "period": { "from": from, "to": to },
            "definitions": analytics_definitions(),
            "total_missed": a.total_missed,
            "by_did": groups(&a.by_did),
            "by_queue": groups(&a.by_queue),
            "by_hour": groups(&a.by_hour),
            "callback_list": a.callback_list,
            "dashboard_delivery": "api_payload_only_no_ui",
        }))
    })
}

fn analytics_qos(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let (tenant, from, to, _) = match period_params(request) {
        Ok(v) => v,
        Err(r) => return r,
    };
    store.read(|s| {
        let cdrs = scoped_cdrs(s, &tenant, from, to);
        let report = qos_report(&cdrs);
        Response::json(200, json!({
            "tenant_id": tenant,
            "period": { "from": from, "to": to },
            "definitions": analytics_definitions(),
            "total_cdrs": cdrs.len(),
            "qos": report.json(),
            "dashboard_delivery": "api_payload_only_no_ui",
        }))
    })
}

#[derive(Deserialize)]
struct ReportScheduleRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    report_kind: String,
    cadence: String,
    recipient: String,
    #[serde(default)]
    granularity: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

fn create_report_schedule(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ReportScheduleRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.report_schedules.iter().any(|r| r.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("report-schedule"),
        };
        let rec = ReportScheduleRecord {
            id,
            tenant_id: req.tenant.clone(),
            report_kind: req.report_kind.clone(),
            cadence: req.cadence.clone(),
            recipient: req.recipient.clone(),
            granularity: req.granularity.clone().unwrap_or_else(|| "day".to_string()),
            enabled: req.enabled.unwrap_or(true),
            created_at: now,
            updated_at: now,
        };
        let problems = validate_report_schedule(&rec);
        if !problems.is_empty() {
            status = 400;
            body = json!({
                "error": format!("report schedule invalid: {}", problems.join(", ")),
                "code": "invalid_report_schedule",
                "details": problems,
            });
            return Ok(());
        }
        body = rec.json();
        s.report_schedules.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_report_schedule_id", "report schedule id already exists")
        }
        Ok(()) if status == 400 => Response::json(400, body),
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_report_schedules(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .report_schedules
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .map(|r| r.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn delete_report_schedule(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let result = store.mutate(|s| {
        let before = s.report_schedules.len();
        s.report_schedules.retain(|r| !(r.id == id && r.tenant_id == tenant));
        if s.report_schedules.len() == before {
            return Err(PlatformError::not_found("report schedule not found"));
        }
        Ok(json!({ "deleted": id }))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "report_schedule_not_found", "report schedule not found")
        }
        Err(e) => Response::from_error(&e),
    }
}


// ---------------------------------------------------------------------------
// CM-10 — intercom / paging / busy-lamp field (lane L-67)
// ---------------------------------------------------------------------------
//
// Spec row CM-10 as written: "**Intercom / paging / busy-lamp field**:
// one-way intercom to an extension, paging groups, desk-phone BLF
// presence lamps | Comms core endpoint features over SIP | CUSTOM
// (extension)".
//
// CONTROL PLANE ONLY. There is no SIP stack and no audio path in
// this service: no SIP INVITE is sent for an intercom, no page is
// played, and no SIP SUBSCRIBE/NOTIFY exists for BLF. What is built
// here is exactly the endpoint-feature state the row names, over
// data this service actually holds:
// - extension state is REPORTED state, fed through the
//   authenticated adapter endpoint `/api/v1/extension-states`
//   (the CM-5 member-state pattern) — never live presence;
// - intercom sessions are standalone control-plane records whose
//   disposition is a typed outcome computed from that reported
//   state (target busy / target declined / no endpoint reported);
//   every record carries `"media_seam": "not_wired"` and
//   `audio_flowed: false` — no audio ever flowed;
// - a page request fans out to a paging group's members as
//   per-member delivery-state entries, each recorded from the
//   member's reported state or `"not_delivered_no_endpoint"` — a
//   page is NEVER reported heard or delivered on media;
// - BLF lamp state is a PURE derivation ([`derive_lamp_state`])
//   over the tenant's anchored calls (CM-4) plus reported
//   extension state, returned by the lamp read endpoint with its
//   inputs named (`derived_from`). The subscription records are
//   the deliverable in place of SIP SUBSCRIBE; payloads say so
//   (`"sip_subscribe_notify": "not_wired"`).

/// Reported state for one extension (CM-10 adapter input). States:
/// "Idle" | "Ringing" | "InCall" | "Held" | "Busy" | "Declined" |
/// "Unavailable". This is REPORTED state — no live presence is
/// claimed or derived here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionStateRecord {
    pub tenant_id: String,
    pub extension: String,
    pub reported_state: String,
    pub updated_at: i64,
}

impl ExtensionStateRecord {
    fn json(&self) -> Value {
        json!({
            "tenant_id": self.tenant_id,
            "extension": self.extension,
            "reported_state": self.reported_state,
            "presence_source": "reported_state_not_live_presence",
            "media_seam": "not_wired",
            "updated_at": self.updated_at,
        })
    }
}

/// Normalize a reported extension state. Accepts the suite's
/// case / separator variants ("in_call", "InCall", "incall").
/// None for anything unrecognized — never guessed.
pub fn parse_reported_state(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace(['_', '-', ' '], "").as_str() {
        "idle" => Some("Idle"),
        "ringing" => Some("Ringing"),
        "incall" | "active" => Some("InCall"),
        "held" | "parked" => Some("Held"),
        "busy" => Some("Busy"),
        "declined" => Some("Declined"),
        "unavailable" | "offline" => Some("Unavailable"),
        _ => None,
    }
}

/// One one-way intercom session record (CM-10). Control-plane
/// state only: `state` is "Recorded" until ended via the end
/// endpoint, then "Ended". `disposition` is the typed outcome at
/// creation, computed from the target's reported state:
/// "target_busy" | "target_declined" | "recorded_only" |
/// "not_delivered_no_endpoint". No audio flowed, ever.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntercomSessionRecord {
    pub id: String,
    pub tenant_id: String,
    pub initiator_extension: String,
    pub target_extension: String,
    /// Auto-answer as DATA on the record only: no endpoint is
    /// instructed to auto-answer by this service.
    pub auto_answer: bool,
    pub state: String,
    pub disposition: String,
    #[serde(default)]
    pub reported_target_state: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub ended_at: Option<i64>,
}

impl IntercomSessionRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "initiator_extension": self.initiator_extension,
            "target_extension": self.target_extension,
            "auto_answer": self.auto_answer,
            "auto_answer_is_data_only": true,
            "one_way": true,
            "state": self.state,
            "disposition": self.disposition,
            "reported_target_state": self.reported_target_state,
            "audio_flowed": false,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "ended_at": self.ended_at,
        })
    }

    pub fn apply_end(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("intercom_ended");
        }
        self.state = "Ended".to_string();
        self.ended_at = Some(at);
        self.updated_at = at;
        Ok(())
    }
}

/// Typed intercom disposition from the target's reported state.
/// No report at all is its own outcome — never "delivered".
pub fn intercom_disposition(reported_target_state: Option<&str>) -> &'static str {
    match reported_target_state {
        None => "not_delivered_no_endpoint",
        Some("Busy") | Some("InCall") | Some("Held") => "target_busy",
        Some("Declined") => "target_declined",
        Some(_) => "recorded_only",
    }
}

/// A paging group (CM-10): a named set of member extensions a
/// page request fans out to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PagingGroupRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    #[serde(default)]
    pub member_extensions: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl PagingGroupRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "member_extensions": self.member_extensions,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// Validate a paging group on save. Returns problem codes
/// (empty = valid), in the `validate_queue` style.
pub fn validate_paging_group(g: &PagingGroupRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if g.name.trim().is_empty() {
        problems.push("empty_group_name".to_string());
    }
    if g.member_extensions.is_empty() {
        problems.push("empty_members".to_string());
    }
    if g.member_extensions.iter().any(|m| m.trim().is_empty()) {
        problems.push("empty_member_extension".to_string());
    }
    let mut seen: Vec<&str> = Vec::new();
    for m in &g.member_extensions {
        if seen.contains(&m.as_str()) {
            problems.push("duplicate_member_extension".to_string());
            break;
        }
        seen.push(m.as_str());
    }
    problems
}

fn invalid_paging_group_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("paging group invalid: {}", problems.join(", ")),
            "code": "invalid_paging_group",
            "details": problems,
        }),
    )
}

/// Per-member delivery state for one page request (CM-10).
/// `delivery_state` is recorded from the member's reported state
/// or is "not_delivered_no_endpoint" when nothing was reported.
/// No value ever claims a page was heard or played.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageDeliveryRecord {
    pub extension: String,
    pub delivery_state: String,
    #[serde(default)]
    pub reported_state: Option<String>,
}

/// One page request (CM-10): a control-plane record fanning out
/// to every member of its paging group as delivery entries.
/// `message_ref` is a reference to Garage-held prompt media
/// only — nothing is stored or played here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageRequestRecord {
    pub id: String,
    pub tenant_id: String,
    pub paging_group_id: String,
    pub initiator_extension: String,
    #[serde(default)]
    pub message_ref: Option<String>,
    #[serde(default)]
    pub deliveries: Vec<PageDeliveryRecord>,
    pub created_at: i64,
}

impl PageRequestRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "paging_group_id": self.paging_group_id,
            "initiator_extension": self.initiator_extension,
            "message_ref": self.message_ref,
            "deliveries": self.deliveries.iter().map(|d| json!({
                "extension": d.extension,
                "delivery_state": d.delivery_state,
                "reported_state": d.reported_state,
            })).collect::<Vec<_>>(),
            "page_heard": false,
            "audio_flowed": false,
            "media_seam": "not_wired",
            "created_at": self.created_at,
        })
    }
}

/// Pure page fan-out: one delivery entry per group member, in
/// member order, each recorded from that member's reported state
/// (tenant-scoped) or "not_delivered_no_endpoint".
pub fn page_deliveries(
    group: &PagingGroupRecord,
    states: &[ExtensionStateRecord],
) -> Vec<PageDeliveryRecord> {
    group
        .member_extensions
        .iter()
        .map(|ext| {
            let reported = states
                .iter()
                .find(|st| st.tenant_id == group.tenant_id && &st.extension == ext)
                .map(|st| st.reported_state.clone());
            let delivery_state = match reported.as_deref() {
                None => "not_delivered_no_endpoint",
                Some("Busy") | Some("InCall") | Some("Held") => "not_delivered_target_busy",
                Some("Declined") => "not_delivered_target_declined",
                Some("Unavailable") => "not_delivered_target_unavailable",
                Some(_) => "not_delivered_media_not_wired",
            };
            PageDeliveryRecord {
                extension: ext.clone(),
                delivery_state: delivery_state.to_string(),
                reported_state: reported,
            }
        })
        .collect()
}

/// A BLF subscription record (CM-10): `watcher_extension` watches
/// `watched_extension`. This record replaces SIP SUBSCRIBE —
/// none exists; the lamp read endpoint derives state from data
/// this service holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlfSubscriptionRecord {
    pub id: String,
    pub tenant_id: String,
    pub watcher_extension: String,
    pub watched_extension: String,
    pub created_at: i64,
}

impl BlfSubscriptionRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "watcher_extension": self.watcher_extension,
            "watched_extension": self.watched_extension,
            "sip_subscribe_notify": "not_wired",
            "media_seam": "not_wired",
            "created_at": self.created_at,
        })
    }
}

/// The derived BLF lamp state for one watched extension (CM-10):
/// "Idle" | "Ringing" | "InCall" | "Held", with the inputs that
/// produced it named in `derived_from` ("anchored_calls" |
/// "reported_state" | "none") and echoed in the payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlfLampState {
    pub extension: String,
    pub lamp_state: String,
    pub derived_from: String,
    #[serde(default)]
    pub anchored_call_ids: Vec<String>,
    #[serde(default)]
    pub reported_state: Option<String>,
}

impl BlfLampState {
    fn json(&self) -> Value {
        json!({
            "extension": self.extension,
            "lamp_state": self.lamp_state,
            "derived_from": self.derived_from,
            "anchored_call_ids": self.anchored_call_ids,
            "reported_state": self.reported_state,
            "sip_subscribe_notify": "not_wired",
            "media_seam": "not_wired",
        })
    }
}

/// Pure BLF lamp derivation (CM-10). Inputs are ONLY data this
/// service holds, tenant-scoped:
/// 1. Anchored calls (CM-4) involving the extension — as the
///    active endpoint, on any non-ended leg, or as caller/callee.
///    Parked (held leg) wins as "Held", then "Ringing", then an
///    Active call as "InCall". Ended calls never light a lamp.
/// 2. Otherwise the extension's reported state, mapped onto the
///    lamp vocabulary ("Busy" reads as "InCall"; "Declined" /
///    "Unavailable" light no lamp and read "Idle" — the reported
///    value itself is still echoed in the result).
/// 3. Otherwise "Idle" with `derived_from: "none"` — the absence
///    of data, named as such, never dressed up as presence.
pub fn derive_lamp_state(
    tenant_id: &str,
    extension: &str,
    calls: &[AnchoredCallRecord],
    states: &[ExtensionStateRecord],
) -> BlfLampState {
    let reported = states
        .iter()
        .find(|st| st.tenant_id == tenant_id && st.extension == extension)
        .map(|st| st.reported_state.clone());
    let involving: Vec<&AnchoredCallRecord> = calls
        .iter()
        .filter(|c| {
            c.tenant_id == tenant_id
                && c.state != "Ended"
                && (c.active_endpoint.as_deref() == Some(extension)
                    || c.caller == extension
                    || c.callee == extension
                    || c.legs.iter().any(|l| l.endpoint == extension && l.state != "Ended"))
        })
        .collect();
    if !involving.is_empty() {
        let lamp = if involving.iter().any(|c| c.state == "Parked") {
            "Held"
        } else if involving.iter().any(|c| c.state == "Ringing") {
            "Ringing"
        } else {
            "InCall"
        };
        return BlfLampState {
            extension: extension.to_string(),
            lamp_state: lamp.to_string(),
            derived_from: "anchored_calls".to_string(),
            anchored_call_ids: involving.iter().map(|c| c.id.clone()).collect(),
            reported_state: reported,
        };
    }
    match reported.as_deref() {
        Some(r) => {
            let lamp = match r {
                "Ringing" => "Ringing",
                "InCall" | "Busy" => "InCall",
                "Held" => "Held",
                _ => "Idle",
            };
            BlfLampState {
                extension: extension.to_string(),
                lamp_state: lamp.to_string(),
                derived_from: "reported_state".to_string(),
                anchored_call_ids: Vec::new(),
                reported_state: reported,
            }
        }
        None => BlfLampState {
            extension: extension.to_string(),
            lamp_state: "Idle".to_string(),
            derived_from: "none".to_string(),
            anchored_call_ids: Vec::new(),
            reported_state: None,
        },
    }
}

#[derive(Deserialize)]
struct ExtensionStateRequest {
    tenant: String,
    extension: String,
    state: String,
}

fn set_extension_state(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: ExtensionStateRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.extension.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant and extension are required");
    }
    let state = match parse_reported_state(&req.state) {
        Some(s) => s,
        None => {
            return typed_response(
                400,
                "bad_reported_state",
                "state must be idle, ringing, in_call, held, busy, declined or unavailable",
            )
        }
    };
    let now = now_unix();
    let rec = ExtensionStateRecord {
        tenant_id: req.tenant.clone(),
        extension: req.extension.clone(),
        reported_state: state.to_string(),
        updated_at: now,
    };
    let body = rec.json();
    let result = store.mutate(|s| {
        // Every accepted report joins the ordered history
        // (lane L-113) before the current-state upsert, so
        // CM-27 derivation can tell successive reports of the
        // same device apart without sub-second timestamps.
        s.extension_state_reports.push(rec.clone());
        match s
            .extension_states
            .iter_mut()
            .find(|st| st.tenant_id == rec.tenant_id && st.extension == rec.extension)
        {
            Some(slot) => *slot = rec.clone(),
            None => s.extension_states.push(rec.clone()),
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_extension_states(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .extension_states
            .iter()
            .filter(|st| st.tenant_id == tenant)
            .map(|st| st.json())
            .collect();
        Response::json(200, json!(items))
    })
}

#[derive(Deserialize)]
struct CreateIntercomRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    initiator_extension: String,
    target_extension: String,
    #[serde(default)]
    auto_answer: bool,
}

fn create_intercom_session(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateIntercomRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty()
        || req.initiator_extension.trim().is_empty()
        || req.target_extension.trim().is_empty()
    {
        return typed_response(
            400,
            "bad_request",
            "tenant, initiator_extension and target_extension are required",
        );
    }
    if req.initiator_extension == req.target_extension {
        return typed_response(400, "same_extension", "an intercom target must differ from its initiator");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.intercom_sessions.iter().any(|r| r.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("intercom"),
        };
        let reported_target_state = s
            .extension_states
            .iter()
            .find(|st| st.tenant_id == req.tenant && st.extension == req.target_extension)
            .map(|st| st.reported_state.clone());
        let rec = IntercomSessionRecord {
            id,
            tenant_id: req.tenant.clone(),
            initiator_extension: req.initiator_extension.clone(),
            target_extension: req.target_extension.clone(),
            auto_answer: req.auto_answer,
            state: "Recorded".to_string(),
            disposition: intercom_disposition(reported_target_state.as_deref()).to_string(),
            reported_target_state,
            created_at: now,
            updated_at: now,
            ended_at: None,
        };
        body = rec.json();
        s.intercom_sessions.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_intercom_id", "intercom session id already exists")
        }
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_intercom_sessions(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .intercom_sessions
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .map(|r| r.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_intercom_session(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        match s.intercom_sessions.iter().find(|r| r.id == id && r.tenant_id == tenant) {
            Some(r) => Response::json(200, r.json()),
            None => typed_response(404, "intercom_not_found", "intercom session not found"),
        }
    })
}

fn end_intercom_session(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TenantOnlyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let at = now_unix();
    let result = store.mutate(|s| {
        let rec = s
            .intercom_sessions
            .iter_mut()
            .find(|r| r.id == id && r.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("intercom session not found"))?;
        rec.apply_end(at).map_err(|code| PlatformError::new(409, code))?;
        Ok(rec.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "intercom_not_found", "intercom session not found")
        }
        Err(e) if e.status == 409 => typed_response(409, "illegal_transition", &e.message),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct PagingGroupRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    name: String,
    #[serde(default)]
    member_extensions: Vec<String>,
}

fn tenant_scoped_paging_group(s: &Store, id: &str, tenant: &str) -> Option<PagingGroupRecord> {
    s.paging_groups.iter().find(|g| g.id == id && g.tenant_id == tenant).cloned()
}

fn create_paging_group(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PagingGroupRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.paging_groups.iter().any(|g| g.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("paging-group"),
        };
        let rec = PagingGroupRecord {
            id,
            tenant_id: req.tenant.clone(),
            name: req.name.clone(),
            member_extensions: req.member_extensions.clone(),
            created_at: now,
            updated_at: now,
        };
        let problems = validate_paging_group(&rec);
        if !problems.is_empty() {
            status = 400;
            body = json!({
                "error": format!("paging group invalid: {}", problems.join(", ")),
                "code": "invalid_paging_group",
                "details": problems,
            });
            return Ok(());
        }
        body = rec.json();
        s.paging_groups.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_paging_group_id", "paging group id already exists")
        }
        Ok(()) if status == 400 => Response::json(400, body),
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_paging_groups(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .paging_groups
            .iter()
            .filter(|g| g.tenant_id == tenant)
            .map(|g| g.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_paging_group(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_paging_group(s, id, &tenant) {
        Some(g) => Response::json(200, g.json()),
        None => typed_response(404, "paging_group_not_found", "paging group not found"),
    })
}

fn update_paging_group(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PagingGroupRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let existing = match tenant_scoped_paging_group(s, id, &req.tenant) {
            Some(g) => g,
            None => {
                status = 404;
                return Ok(());
            }
        };
        let rec = PagingGroupRecord {
            id: id.to_string(),
            tenant_id: req.tenant.clone(),
            name: req.name.clone(),
            member_extensions: req.member_extensions.clone(),
            created_at: existing.created_at,
            updated_at: now,
        };
        let problems = validate_paging_group(&rec);
        if !problems.is_empty() {
            status = 400;
            body = json!({
                "error": format!("paging group invalid: {}", problems.join(", ")),
                "code": "invalid_paging_group",
                "details": problems,
            });
            return Ok(());
        }
        body = rec.json();
        if let Some(slot) = s.paging_groups.iter_mut().find(|g| g.id == id && g.tenant_id == req.tenant) {
            *slot = rec;
        }
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "paging_group_not_found", "paging group not found")
        }
        Ok(()) if status == 400 => Response::json(400, body),
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn delete_paging_group(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let result = store.mutate(|s| {
        let before = s.paging_groups.len();
        s.paging_groups.retain(|g| !(g.id == id && g.tenant_id == tenant));
        if s.paging_groups.len() == before {
            return Err(PlatformError::not_found("paging group not found"));
        }
        Ok(json!({ "deleted": id }))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "paging_group_not_found", "paging group not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct PageRequestBody {
    tenant: String,
    initiator_extension: String,
    #[serde(default)]
    message_ref: Option<String>,
}

fn create_page_request(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    group_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: PageRequestBody = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.initiator_extension.trim().is_empty() {
        return typed_response(400, "bad_request", "initiator_extension is required");
    }
    let group = store.read(|s| tenant_scoped_paging_group(s, group_id, &req.tenant));
    let group = match group {
        Some(g) => g,
        None => return typed_response(404, "paging_group_not_found", "paging group not found"),
    };
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let deliveries = page_deliveries(&group, &s.extension_states);
        let rec = PageRequestRecord {
            id: s.next_id("page"),
            tenant_id: req.tenant.clone(),
            paging_group_id: group.id.clone(),
            initiator_extension: req.initiator_extension.clone(),
            message_ref: req.message_ref.clone(),
            deliveries,
            created_at: now,
        };
        body = rec.json();
        s.page_requests.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_page_requests(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let group_filter = query_param(&request.query, "paging_group_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .page_requests
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .filter(|r| group_filter.as_deref().map_or(true, |g| r.paging_group_id == g))
            .map(|r| r.json())
            .collect();
        Response::json(200, json!(items))
    })
}

#[derive(Deserialize)]
struct BlfSubscriptionRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    watcher_extension: String,
    watched_extension: String,
}

fn create_blf_subscription(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: BlfSubscriptionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty()
        || req.watcher_extension.trim().is_empty()
        || req.watched_extension.trim().is_empty()
    {
        return typed_response(
            400,
            "bad_request",
            "tenant, watcher_extension and watched_extension are required",
        );
    }
    if req.watcher_extension == req.watched_extension {
        return typed_response(400, "same_extension", "a BLF watcher must differ from the watched extension");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if s.blf_subscriptions.iter().any(|sub| {
            sub.tenant_id == req.tenant
                && sub.watcher_extension == req.watcher_extension
                && sub.watched_extension == req.watched_extension
        }) {
            status = 409;
            return Ok(());
        }
        let id = match &req.id {
            Some(id) => {
                if s.blf_subscriptions.iter().any(|sub| sub.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("blf"),
        };
        let rec = BlfSubscriptionRecord {
            id,
            tenant_id: req.tenant.clone(),
            watcher_extension: req.watcher_extension.clone(),
            watched_extension: req.watched_extension.clone(),
            created_at: now,
        };
        body = rec.json();
        s.blf_subscriptions.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_blf_subscription", "BLF subscription already exists")
        }
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_blf_subscriptions(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let watcher_filter = query_param(&request.query, "watcher");
    store.read(|s| {
        let items: Vec<Value> = s
            .blf_subscriptions
            .iter()
            .filter(|sub| sub.tenant_id == tenant)
            .filter(|sub| watcher_filter.as_deref().map_or(true, |w| sub.watcher_extension == w))
            .map(|sub| sub.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn delete_blf_subscription(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let result = store.mutate(|s| {
        let before = s.blf_subscriptions.len();
        s.blf_subscriptions.retain(|sub| !(sub.id == id && sub.tenant_id == tenant));
        if s.blf_subscriptions.len() == before {
            return Err(PlatformError::not_found("BLF subscription not found"));
        }
        Ok(json!({ "deleted": id }))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "blf_subscription_not_found", "BLF subscription not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

/// Lamp read endpoint (CM-10): derived states for the tenant's
/// BLF subscriptions (optionally one watcher's), each computed by
/// the pure [`derive_lamp_state`] over the anchored calls and
/// reported states this service holds, inputs named per lamp.
fn list_blf_lamps(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let watcher_filter = query_param(&request.query, "watcher");
    store.read(|s| {
        let items: Vec<Value> = s
            .blf_subscriptions
            .iter()
            .filter(|sub| sub.tenant_id == tenant)
            .filter(|sub| watcher_filter.as_deref().map_or(true, |w| sub.watcher_extension == w))
            .map(|sub| {
                let lamp = derive_lamp_state(&tenant, &sub.watched_extension, &s.anchored_calls, &s.extension_states);
                let mut v = lamp.json();
                v["subscription_id"] = json!(sub.id);
                v["watcher_extension"] = json!(sub.watcher_extension);
                v["tenant_id"] = json!(tenant);
                v
            })
            .collect();
        Response::json(200, json!(items))
    })
}


// ---------------------------------------------------------------------------
// CM-6 voicemail (lane L-70)
// ---------------------------------------------------------------------------

/// A voicemail box (CM-6): `kind` is "personal" (exactly one
/// `owner_extension`) or "shared" (a department box with a
/// `member_extensions` list). Voicemail-to-email is a per-box
/// setting; when enabled an `email_recipient` is required and
/// every deposit creates a delivery RECORD (see
/// [`VoicemailEmailDeliveryRecord`]) — no mail is sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoicemailBoxRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub owner_extension: Option<String>,
    #[serde(default)]
    pub member_extensions: Vec<String>,
    #[serde(default)]
    pub voicemail_to_email_enabled: bool,
    #[serde(default)]
    pub email_recipient: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl VoicemailBoxRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "kind": self.kind,
            "owner_extension": self.owner_extension,
            "member_extensions": self.member_extensions,
            "voicemail_to_email_enabled": self.voicemail_to_email_enabled,
            "email_recipient": self.email_recipient,
            // The row's store is Garage; no object store is wired
            // in this service, so the box is metadata only.
            "storage_seam": "garage_not_wired",
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }

    /// Extensions this box serves: the owner for a personal box,
    /// the member list for a shared box.
    pub fn served_extensions(&self) -> Vec<String> {
        if self.kind == "shared" {
            self.member_extensions.clone()
        } else {
            self.owner_extension.iter().cloned().collect()
        }
    }
}

/// Validate a voicemail box on save. Problem codes, empty = valid.
pub fn validate_voicemail_box(b: &VoicemailBoxRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if b.name.trim().is_empty() {
        problems.push("empty_box_name".to_string());
    }
    match b.kind.as_str() {
        "personal" => {
            if b.owner_extension.as_deref().map_or(true, |e| e.trim().is_empty()) {
                problems.push("personal_box_requires_owner_extension".to_string());
            }
        }
        "shared" => {
            if b.member_extensions.is_empty() {
                problems.push("shared_box_requires_members".to_string());
            }
            if b.member_extensions.iter().any(|m| m.trim().is_empty()) {
                problems.push("empty_member_extension".to_string());
            }
            let mut seen: Vec<&str> = Vec::new();
            for m in &b.member_extensions {
                if seen.contains(&m.as_str()) {
                    problems.push("duplicate_member_extension".to_string());
                    break;
                }
                seen.push(m.as_str());
            }
        }
        _ => problems.push("bad_box_kind".to_string()),
    }
    if b.voicemail_to_email_enabled
        && b.email_recipient.as_deref().map_or(true, |e| e.trim().is_empty())
    {
        problems.push("voicemail_to_email_requires_recipient".to_string());
    }
    problems
}

pub fn parse_box_kind(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "personal" => Some("personal"),
        "shared" | "department" => Some("shared"),
        _ => None,
    }
}

/// One voicemail message record (CM-6), deposited against a box.
/// HONESTY: no media path exists in this service — the audio
/// itself is NOT captured. `audio_ref` is a Garage pointer field
/// only (never bytes), `audio_available` is always false, and
/// `duration_secs` is present only when an adapter reported it
/// at deposit; it is never invented or estimated.
///
/// Deleted-class decision (estate precedent: il-contacts-service
/// K-7 service-level trash): deletion is TWO-STEP. `Trashed` is
/// the recoverable deleted state (restore returns the message to
/// `Heard`); `Deleted` is the permanent, terminal state, reached
/// only from `Trashed`, and permanent deletion clears the audio
/// pointer. The record itself is retained as a tombstone so the
/// state history stays auditable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoicemailMessageRecord {
    pub id: String,
    pub tenant_id: String,
    pub box_id: String,
    pub caller: String,
    #[serde(default)]
    pub callee_extension: Option<String>,
    /// "New" | "Heard" | "Saved" | "Trashed" | "Deleted".
    pub state: String,
    #[serde(default)]
    pub duration_secs: Option<u32>,
    #[serde(default)]
    pub audio_ref: Option<String>,
    /// CM-7 transcription is a SEPARATE row (lane L-73): this
    /// pointer starts null and resolves to a transcript record
    /// id only when a transcript for this message is ingested
    /// through the CM-7 adapter-ingest path. The ASR engine seam
    /// stays not wired — see the payload's `transcript_seam`.
    #[serde(default)]
    pub transcript_ref: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub trashed_at: Option<i64>,
}

impl VoicemailMessageRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "box_id": self.box_id,
            "caller": self.caller,
            "callee_extension": self.callee_extension,
            "state": self.state,
            "duration_secs": self.duration_secs,
            "audio_ref": self.audio_ref,
            "audio_available": false,
            "media_seam": "not_wired",
            "transcript_ref": self.transcript_ref,
            // CM-7 (lane L-73): the record + adapter-ingest path
            // is real; the ASR ENGINE is the seam and is still
            // not wired — no transcript text is ever generated
            // by this service, only ingested as reported.
            "transcript_seam": "asr_engine_not_wired_adapter_ingest_only_cm7",
            "asr_seam": "not_wired",
            "asr_engine": "none",
            // The list/get API IS the visual-voicemail surface at
            // service level: metadata + state only, no audio, and
            // no app is claimed.
            "visual_voicemail": "service_level_api_metadata_only_no_audio_no_app",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "trashed_at": self.trashed_at,
        })
    }

    pub fn apply_transition(&mut self, to: &str, at: i64) -> Result<(), &'static str> {
        vm_transition(&self.state, to)?;
        if to == "Trashed" {
            self.trashed_at = Some(at);
        }
        if self.state == "Trashed" && to == "Heard" {
            self.trashed_at = None; // restore
        }
        if to == "Deleted" {
            self.audio_ref = None; // permanent: pointer cleared
        }
        self.state = to.to_string();
        self.updated_at = at;
        Ok(())
    }
}

/// Pure voicemail message state machine (CM-6). Legal:
/// New -> Heard | Saved | Trashed; Heard -> Saved | Trashed;
/// Saved -> Heard | Trashed; Trashed -> Heard (restore) |
/// Deleted (permanent). `Deleted` is terminal and every other
/// pair — including a no-op same-state move — is illegal.
pub fn vm_transition(from: &str, to: &str) -> Result<(), &'static str> {
    let legal = matches!(
        (from, to),
        ("New", "Heard")
            | ("New", "Saved")
            | ("New", "Trashed")
            | ("Heard", "Saved")
            | ("Heard", "Trashed")
            | ("Saved", "Heard")
            | ("Saved", "Trashed")
            | ("Trashed", "Heard")
            | ("Trashed", "Deleted")
    );
    if legal {
        Ok(())
    } else {
        Err("illegal_voicemail_transition")
    }
}

pub fn parse_message_state(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "new" => Some("New"),
        "heard" | "listened" => Some("Heard"),
        "saved" => Some("Saved"),
        "trashed" | "trash" => Some("Trashed"),
        "deleted" | "permanent" => Some("Deleted"),
        _ => None,
    }
}

/// A per-state greeting record (CM-6): one per (box, state).
/// `audio_ref` is a Garage pointer field only — greeting audio
/// bytes are never stored in this service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoicemailGreetingRecord {
    pub id: String,
    pub tenant_id: String,
    pub box_id: String,
    /// "default" | "busy" | "no_answer" | "extended_absence".
    pub greeting_state: String,
    #[serde(default)]
    pub audio_ref: Option<String>,
    #[serde(default)]
    pub text_note: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl VoicemailGreetingRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "box_id": self.box_id,
            "greeting_state": self.greeting_state,
            "audio_ref": self.audio_ref,
            "audio_is_pointer_only": true,
            "text_note": self.text_note,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

pub fn parse_greeting_state(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
        "default" => Some("default"),
        "busy" => Some("busy"),
        "no_answer" | "noanswer" => Some("no_answer"),
        "extended_absence" | "extendedabsence" => Some("extended_absence"),
        _ => None,
    }
}

/// A voicemail-to-email delivery RECORD (CM-6), created at
/// deposit time when the box has voicemail-to-email enabled.
/// HONESTY: no mail is sent — the Mail (Stalwart) delivery seam
/// is not wired, so `delivery_state` is always "not_delivered"
/// and the record carries only the would-be recipient and the
/// would-be attachment pointer (the message's Garage audio ref).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoicemailEmailDeliveryRecord {
    pub id: String,
    pub tenant_id: String,
    pub box_id: String,
    pub message_id: String,
    pub recipient: Option<String>,
    #[serde(default)]
    pub attachment_ref: Option<String>,
    pub delivery_state: String,
    pub created_at: i64,
}

impl VoicemailEmailDeliveryRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "box_id": self.box_id,
            "message_id": self.message_id,
            "recipient": self.recipient,
            "attachment_ref": self.attachment_ref,
            "delivery_state": self.delivery_state,
            "delivery_seam": "mail_not_wired",
            "media_seam": "not_wired",
            "created_at": self.created_at,
        })
    }
}

/// The derived message-waiting indication for one box (CM-6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MwiState {
    pub box_id: String,
    #[serde(default)]
    pub extensions: Vec<String>,
    pub mwi_on: bool,
    pub new_count: usize,
    pub derived_from: String,
}

impl MwiState {
    fn json(&self) -> Value {
        json!({
            "box_id": self.box_id,
            "extensions": self.extensions,
            "mwi_on": self.mwi_on,
            "new_count": self.new_count,
            "derived_from": self.derived_from,
            // Inputs named, in the CM-10 lamp-derivation style:
            // the box's voicemail message records, state == New.
            "inputs": ["voicemail_messages.state==New"],
            "media_seam": "not_wired",
            "sip_mwi_notify": "not_wired",
        })
    }
}

/// Pure MWI derivation (CM-6): the indication is ON iff the box
/// holds at least one message in state "New". Inputs are ONLY
/// the tenant-scoped message records for that box; Trashed and
/// Deleted messages never light the lamp.
pub fn derive_mwi(b: &VoicemailBoxRecord, messages: &[VoicemailMessageRecord]) -> MwiState {
    let new_count = messages
        .iter()
        .filter(|m| m.tenant_id == b.tenant_id && m.box_id == b.id && m.state == "New")
        .count();
    MwiState {
        box_id: b.id.clone(),
        extensions: b.served_extensions(),
        mwi_on: new_count >= 1,
        new_count,
        derived_from: "voicemail_messages".to_string(),
    }
}

fn tenant_scoped_vm_box(s: &Store, id: &str, tenant: &str) -> Option<VoicemailBoxRecord> {
    s.voicemail_boxes.iter().find(|b| b.id == id && b.tenant_id == tenant).cloned()
}

#[derive(Deserialize)]
struct VoicemailBoxRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    name: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    owner_extension: Option<String>,
    #[serde(default)]
    member_extensions: Vec<String>,
    #[serde(default)]
    voicemail_to_email_enabled: bool,
    #[serde(default)]
    email_recipient: Option<String>,
}

fn invalid_vm_box_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("voicemail box invalid: {}", problems.join(", ")),
            "code": "invalid_voicemail_box",
            "details": problems,
        }),
    )
}

fn create_voicemail_box(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: VoicemailBoxRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let kind_raw = if req.kind.trim().is_empty() { "personal" } else { req.kind.as_str() };
    let kind = match parse_box_kind(kind_raw) {
        Some(k) => k,
        None => return typed_response(400, "bad_box_kind", "kind must be personal or shared"),
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = match &req.id {
            Some(id) => {
                if s.voicemail_boxes.iter().any(|b| b.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("vmbox"),
        };
        let rec = VoicemailBoxRecord {
            id,
            tenant_id: req.tenant.clone(),
            name: req.name.clone(),
            kind: kind.to_string(),
            owner_extension: req.owner_extension.clone(),
            member_extensions: req.member_extensions.clone(),
            voicemail_to_email_enabled: req.voicemail_to_email_enabled,
            email_recipient: req.email_recipient.clone(),
            created_at: now,
            updated_at: now,
        };
        let problems = validate_voicemail_box(&rec);
        if !problems.is_empty() {
            status = 400;
            body = json!({
                "error": format!("voicemail box invalid: {}", problems.join(", ")),
                "code": "invalid_voicemail_box",
                "details": problems,
            });
            return Ok(());
        }
        body = rec.json();
        s.voicemail_boxes.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 409 => {
            typed_response(409, "duplicate_voicemail_box_id", "voicemail box id already exists")
        }
        Ok(()) if status == 400 => Response::json(400, body),
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "created", "voicemail_box", body["id"].as_str().unwrap_or(""), None, Some(body.clone()));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_voicemail_boxes(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .voicemail_boxes
            .iter()
            .filter(|b| b.tenant_id == tenant)
            .map(|b| b.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_voicemail_box(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_vm_box(s, id, &tenant) {
        Some(b) => Response::json(200, b.json()),
        None => typed_response(404, "voicemail_box_not_found", "voicemail box not found"),
    })
}

fn update_voicemail_box(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: VoicemailBoxRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let kind_raw = if req.kind.trim().is_empty() { "personal" } else { req.kind.as_str() };
    let kind = match parse_box_kind(kind_raw) {
        Some(k) => k,
        None => return typed_response(400, "bad_box_kind", "kind must be personal or shared"),
    };
    let existing = store.read(|s| tenant_scoped_vm_box(s, id, &req.tenant));
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let existing = match tenant_scoped_vm_box(s, id, &req.tenant) {
            Some(b) => b,
            None => {
                status = 404;
                return Ok(());
            }
        };
        let rec = VoicemailBoxRecord {
            id: id.to_string(),
            tenant_id: req.tenant.clone(),
            name: req.name.clone(),
            kind: kind.to_string(),
            owner_extension: req.owner_extension.clone(),
            member_extensions: req.member_extensions.clone(),
            voicemail_to_email_enabled: req.voicemail_to_email_enabled,
            email_recipient: req.email_recipient.clone(),
            created_at: existing.created_at,
            updated_at: now,
        };
        let problems = validate_voicemail_box(&rec);
        if !problems.is_empty() {
            status = 400;
            body = json!({
                "error": format!("voicemail box invalid: {}", problems.join(", ")),
                "code": "invalid_voicemail_box",
                "details": problems,
            });
            return Ok(());
        }
        body = rec.json();
        if let Some(slot) = s.voicemail_boxes.iter_mut().find(|b| b.id == id && b.tenant_id == req.tenant) {
            *slot = rec;
        }
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "voicemail_box_not_found", "voicemail box not found")
        }
        Ok(()) if status == 400 => Response::json(400, body),
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "updated", "voicemail_box", id, existing.map(|b| b.json()), Some(body.clone()));
            Response::json(200, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn delete_voicemail_box(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let existing = store.read(|s| tenant_scoped_vm_box(s, id, &tenant));
    let result = store.mutate(|s| {
        let before = s.voicemail_boxes.len();
        s.voicemail_boxes.retain(|b| !(b.id == id && b.tenant_id == tenant));
        if s.voicemail_boxes.len() == before {
            return Err(PlatformError::not_found("voicemail box not found"));
        }
        Ok(json!({ "deleted": id }))
    });
    match result {
        Ok(body) => {
            append_audit(store, &tenant, &actor, "deleted", "voicemail_box", id, existing.map(|b| b.json()), None);
            Response::json(200, body)
        }
        Err(e) if e.status == 404 => {
            typed_response(404, "voicemail_box_not_found", "voicemail box not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct DepositMessageRequest {
    tenant: String,
    caller: String,
    #[serde(default)]
    callee_extension: Option<String>,
    /// Adapter-reported duration only; absent stays null.
    #[serde(default)]
    duration_secs: Option<u32>,
    /// Garage pointer only; never audio bytes.
    #[serde(default)]
    audio_ref: Option<String>,
}

/// Deposit a voicemail message record against a box. When the
/// box has voicemail-to-email enabled, a delivery RECORD is
/// created in the same write (state "not_delivered", seam
/// "mail_not_wired") — no mail is sent.
fn deposit_voicemail_message(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    box_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: DepositMessageRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.caller.trim().is_empty() {
        return typed_response(400, "bad_request", "caller is required");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let b = match tenant_scoped_vm_box(s, box_id, &req.tenant) {
            Some(b) => b,
            None => {
                status = 404;
                return Ok(());
            }
        };
        let rec = VoicemailMessageRecord {
            id: s.next_id("vmsg"),
            tenant_id: req.tenant.clone(),
            box_id: box_id.to_string(),
            caller: req.caller.clone(),
            callee_extension: req.callee_extension.clone(),
            state: "New".to_string(),
            duration_secs: req.duration_secs,
            audio_ref: req.audio_ref.clone(),
            transcript_ref: None,
            created_at: now,
            updated_at: now,
            trashed_at: None,
        };
        body = rec.json();
        if b.voicemail_to_email_enabled {
            let delivery = VoicemailEmailDeliveryRecord {
                id: s.next_id("vmdelivery"),
                tenant_id: req.tenant.clone(),
                box_id: box_id.to_string(),
                message_id: rec.id.clone(),
                recipient: b.email_recipient.clone(),
                attachment_ref: rec.audio_ref.clone(),
                delivery_state: "not_delivered".to_string(),
                created_at: now,
            };
            body["email_delivery"] = delivery.json();
            s.voicemail_deliveries.push(delivery);
        }
        s.voicemail_messages.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "voicemail_box_not_found", "voicemail box not found")
        }
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_voicemail_messages(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    box_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let state_filter = query_param(&request.query, "state");
    store.read(|s| {
        if tenant_scoped_vm_box(s, box_id, &tenant).is_none() {
            return typed_response(404, "voicemail_box_not_found", "voicemail box not found");
        }
        let items: Vec<Value> = s
            .voicemail_messages
            .iter()
            .filter(|m| m.tenant_id == tenant && m.box_id == box_id)
            // Default visual-voicemail list hides both deleted
            // classes; ?state=trashed / ?state=deleted names them.
            .filter(|m| match state_filter.as_deref() {
                Some(f) => m.state.eq_ignore_ascii_case(f),
                None => m.state != "Trashed" && m.state != "Deleted",
            })
            .map(|m| m.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_voicemail_message(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        match s.voicemail_messages.iter().find(|m| m.id == id && m.tenant_id == tenant) {
            Some(m) => Response::json(200, m.json()),
            None => typed_response(404, "voicemail_message_not_found", "voicemail message not found"),
        }
    })
}

#[derive(Deserialize)]
struct VmTransitionRequest {
    tenant: String,
    to_state: String,
}

fn transition_voicemail_message(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: VmTransitionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let to = match parse_message_state(&req.to_state) {
        Some(t) => t,
        None => {
            return typed_response(
                400,
                "bad_message_state",
                "to_state must be new, heard, saved, trashed or deleted",
            )
        }
    };
    let at = now_unix();
    let result = store.mutate(|s| {
        let rec = s
            .voicemail_messages
            .iter_mut()
            .find(|m| m.id == id && m.tenant_id == req.tenant)
            .ok_or_else(|| PlatformError::not_found("voicemail message not found"))?;
        rec.apply_transition(to, at)
            .map_err(|code| PlatformError::new(409, code))?;
        Ok(rec.json())
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "voicemail_message_not_found", "voicemail message not found")
        }
        Err(e) if e.status == 409 => {
            typed_response(409, "illegal_voicemail_transition", &e.message)
        }
        Err(e) => Response::from_error(&e),
    }
}

/// Visual voicemail (CM-6) at service level: this payload IS the
/// visual-voicemail surface — a metadata + state list over the
/// box's messages. No audio is served and no app is claimed.
fn visual_voicemail(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let box_id = match query_param(&request.query, "box_id") {
        Some(b) if !b.is_empty() => b,
        _ => return typed_response(400, "bad_request", "a box_id query parameter is required"),
    };
    store.read(|s| {
        if tenant_scoped_vm_box(s, &box_id, &tenant).is_none() {
            return typed_response(404, "voicemail_box_not_found", "voicemail box not found");
        }
        let messages: Vec<Value> = s
            .voicemail_messages
            .iter()
            .filter(|m| m.tenant_id == tenant && m.box_id == box_id && m.state != "Deleted")
            .map(|m| {
                let mut v = m.json();
                // CM-7 (lane L-73): voicemail-to-text in the inbox,
                // at service level — when an ingested transcript
                // exists for this message, its text (verbatim, as
                // reported) rides in this payload; otherwise the
                // fields are null and no text is claimed.
                match ingested_transcript_for(s, &tenant, "voicemail_message", &m.id) {
                    Some(t) => {
                        v["transcript_text"] = json!(transcript_full_text(&t));
                        v["transcript"] = t.json();
                    }
                    None => {
                        v["transcript_text"] = Value::Null;
                        v["transcript"] = Value::Null;
                    }
                }
                v
            })
            .collect();
        Response::json(
            200,
            json!({
                "surface": "visual_voicemail",
                "delivery_level": "service_level_api_only_no_app",
                "tenant_id": tenant,
                "box_id": box_id,
                "messages": messages,
                "audio_available": false,
                "media_seam": "not_wired",
                // CM-7: transcript text above is ingested data
                // only; the ASR engine itself is not wired.
                "asr_seam": "not_wired",
                "asr_engine": "none",
            }),
        )
    })
}

/// MWI read (CM-6): the pure [`derive_mwi`] over the box's
/// messages, per box — extensions served are echoed in the payload.
fn get_voicemail_mwi(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    box_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        match tenant_scoped_vm_box(s, box_id, &tenant) {
            Some(b) => {
                let mwi = derive_mwi(&b, &s.voicemail_messages);
                let mut v = mwi.json();
                v["tenant_id"] = json!(tenant);
                Response::json(200, v)
            }
            None => typed_response(404, "voicemail_box_not_found", "voicemail box not found"),
        }
    })
}

#[derive(Deserialize)]
struct VoicemailGreetingRequest {
    #[serde(default)]
    id: Option<String>,
    tenant: String,
    box_id: String,
    greeting_state: String,
    #[serde(default)]
    audio_ref: Option<String>,
    #[serde(default)]
    text_note: Option<String>,
}

fn create_voicemail_greeting(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: VoicemailGreetingRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let state = match parse_greeting_state(&req.greeting_state) {
        Some(s) => s,
        None => {
            return typed_response(
                400,
                "bad_greeting_state",
                "greeting_state must be default, busy, no_answer or extended_absence",
            )
        }
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if tenant_scoped_vm_box(s, &req.box_id, &req.tenant).is_none() {
            status = 404;
            return Ok(());
        }
        if s.voicemail_greetings.iter().any(|g| {
            g.tenant_id == req.tenant && g.box_id == req.box_id && g.greeting_state == state
        }) {
            status = 409;
            return Ok(());
        }
        let id = match &req.id {
            Some(id) => {
                if s.voicemail_greetings.iter().any(|g| g.id == *id) {
                    status = 409;
                    return Ok(());
                }
                id.clone()
            }
            None => s.next_id("vmgreeting"),
        };
        let rec = VoicemailGreetingRecord {
            id,
            tenant_id: req.tenant.clone(),
            box_id: req.box_id.clone(),
            greeting_state: state.to_string(),
            audio_ref: req.audio_ref.clone(),
            text_note: req.text_note.clone(),
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        s.voicemail_greetings.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "voicemail_box_not_found", "voicemail box not found")
        }
        Ok(()) if status == 409 => typed_response(
            409,
            "duplicate_greeting_state",
            "a greeting for that box and state already exists (or the id is taken)",
        ),
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_voicemail_greetings(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let box_filter = query_param(&request.query, "box_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .voicemail_greetings
            .iter()
            .filter(|g| g.tenant_id == tenant)
            .filter(|g| box_filter.as_deref().map_or(true, |b| g.box_id == b))
            .map(|g| g.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn update_voicemail_greeting(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: VoicemailGreetingRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let state = match parse_greeting_state(&req.greeting_state) {
        Some(s) => s,
        None => {
            return typed_response(
                400,
                "bad_greeting_state",
                "greeting_state must be default, busy, no_answer or extended_absence",
            )
        }
    };
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        // Moving a greeting onto a (box, state) another greeting
        // already holds is a conflict, never a silent overwrite.
        if s.voicemail_greetings.iter().any(|g| {
            g.id != id && g.tenant_id == req.tenant && g.box_id == req.box_id
                && g.greeting_state == state
        }) {
            status = 409;
            return Ok(());
        }
        let slot = match s
            .voicemail_greetings
            .iter_mut()
            .find(|g| g.id == id && g.tenant_id == req.tenant)
        {
            Some(g) => g,
            None => {
                status = 404;
                return Ok(());
            }
        };
        slot.box_id = req.box_id.clone();
        slot.greeting_state = state.to_string();
        slot.audio_ref = req.audio_ref.clone();
        slot.text_note = req.text_note.clone();
        slot.updated_at = now;
        body = slot.json();
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "voicemail_greeting_not_found", "voicemail greeting not found")
        }
        Ok(()) if status == 409 => typed_response(
            409,
            "duplicate_greeting_state",
            "a greeting for that box and state already exists",
        ),
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn delete_voicemail_greeting(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let result = store.mutate(|s| {
        let before = s.voicemail_greetings.len();
        s.voicemail_greetings.retain(|g| !(g.id == id && g.tenant_id == tenant));
        if s.voicemail_greetings.len() == before {
            return Err(PlatformError::not_found("voicemail greeting not found"));
        }
        Ok(json!({ "deleted": id }))
    });
    match result {
        Ok(body) => Response::json(200, body),
        Err(e) if e.status == 404 => {
            typed_response(404, "voicemail_greeting_not_found", "voicemail greeting not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_voicemail_deliveries(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let box_filter = query_param(&request.query, "box_id");
    let msg_filter = query_param(&request.query, "message_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .voicemail_deliveries
            .iter()
            .filter(|d| d.tenant_id == tenant)
            .filter(|d| box_filter.as_deref().map_or(true, |b| d.box_id == b))
            .filter(|d| msg_filter.as_deref().map_or(true, |m| d.message_id == m))
            .map(|d| d.json())
            .collect();
        Response::json(200, json!(items))
    })
}


// ---------------------------------------------------------------------------
// CM-7 transcription (lane L-73)
// ---------------------------------------------------------------------------

/// One transcript segment (CM-7), as REPORTED by an ASR adapter at
/// ingest. `speaker` is a label as data ("caller", "agent",
/// "speaker_1", ...) — never interpreted by this service.
/// `start_offset_secs` / `end_offset_secs` exist ONLY when the
/// source reported them; they are never estimated. `text` is
/// stored verbatim as reported.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscriptSegment {
    pub speaker: String,
    #[serde(default)]
    pub start_offset_secs: Option<f64>,
    #[serde(default)]
    pub end_offset_secs: Option<f64>,
    pub text: String,
}

impl TranscriptSegment {
    fn json(&self) -> Value {
        json!({
            "speaker": self.speaker,
            "start_offset_secs": self.start_offset_secs,
            "end_offset_secs": self.end_offset_secs,
            "text": self.text,
        })
    }
}

/// One transcript record (CM-7), keyed to a subject: a CM-6
/// voicemail message (`subject_kind == "voicemail_message"`) or
/// an anchored call (`subject_kind == "call"`).
///
/// HONESTY CORE: no ASR engine exists in this service. `status`
/// starts "requested" and a requested record NEVER self-completes:
/// it moves only through the explicit adapter-ingest endpoint
/// (to "ingested", text stored verbatim as reported) or the
/// explicit fail endpoint (to "failed", with a typed reason).
/// Nothing in this code generates, guesses or synthesizes
/// transcript text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TranscriptRecord {
    pub id: String,
    pub tenant_id: String,
    /// "voicemail_message" | "call".
    pub subject_kind: String,
    pub subject_id: String,
    /// The voicemail box, when the subject is a voicemail message.
    #[serde(default)]
    pub box_id: Option<String>,
    /// "requested" | "ingested" | "failed".
    pub status: String,
    /// Typed failure reason, present only when status == "failed".
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default)]
    pub failure_detail: Option<String>,
    /// Language as REPORTED at ingest; null until then.
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub segments: Vec<TranscriptSegment>,
    /// Source-reported subject duration, at ingest only.
    #[serde(default)]
    pub reported_duration_secs: Option<u32>,
    /// Adapter/source name as reported at ingest.
    #[serde(default)]
    pub ingest_source: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub ingested_at: Option<i64>,
}

impl TranscriptRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "subject_kind": self.subject_kind,
            "subject_id": self.subject_id,
            "box_id": self.box_id,
            "status": self.status,
            "failure_reason": self.failure_reason,
            "failure_detail": self.failure_detail,
            "language": self.language,
            "segments": self.segments.iter().map(|s| s.json()).collect::<Vec<_>>(),
            // Presentation of the ingested segments, in order,
            // verbatim — a join of reported text, not generated text.
            "full_text": transcript_full_text(self),
            "reported_duration_secs": self.reported_duration_secs,
            "ingest_source": self.ingest_source,
            "coverage": match transcript_coverage(self) {
                Some(c) => c.json(),
                None => Value::Null,
            },
            "coverage_derivation": "segments.start/end_offsets vs reported_duration_secs; null when either is unreported",
            // The shared ASR pipeline (the row's G-CM3 speech
            // stack) is a named seam: it is NOT wired, and no
            // engine runs in this service.
            "asr_seam": "not_wired",
            "engine": "none",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "ingested_at": self.ingested_at,
        })
    }
}

/// Pure transcript lifecycle (CM-7). Legal: requested -> ingested,
/// requested -> failed. `ingested` and `failed` are terminal, and
/// there is NO transition out of "requested" except through the
/// explicit ingest / fail endpoints that call this — a requested
/// transcript can never self-complete.
pub fn transcript_transition(from: &str, to: &str) -> Result<(), &'static str> {
    let legal = matches!(
        (from, to),
        ("requested", "ingested") | ("requested", "failed")
    );
    if legal {
        Ok(())
    } else {
        Err("illegal_transcript_transition")
    }
}

pub fn parse_subject_kind(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "voicemail_message" | "voicemail" => Some("voicemail_message"),
        "call" | "anchored_call" => Some("call"),
        _ => None,
    }
}

/// Typed failure reasons for a CM-7 transcript (closed set; an
/// adapter reports one of these, never free text as the reason —
/// free text, if any, belongs in `failure_detail`).
pub fn parse_failure_reason(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "asr_engine_error" => Some("asr_engine_error"),
        "audio_unavailable" => Some("audio_unavailable"),
        "unsupported_language" => Some("unsupported_language"),
        "adapter_timeout" => Some("adapter_timeout"),
        "adapter_reported_failure" => Some("adapter_reported_failure"),
        _ => None,
    }
}

/// Validate ingest segments. Problem codes, empty = valid. Text
/// is checked for emptiness only — it is otherwise stored
/// verbatim, never trimmed, corrected or completed.
pub fn validate_transcript_segments(segments: &[TranscriptSegment]) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if segments.is_empty() {
        problems.push("empty_segments".to_string());
        return problems;
    }
    for seg in segments {
        if seg.speaker.trim().is_empty() {
            problems.push("empty_speaker_label".to_string());
        }
        if seg.text.trim().is_empty() {
            problems.push("empty_segment_text".to_string());
        }
        match (seg.start_offset_secs, seg.end_offset_secs) {
            (Some(a), Some(b)) => {
                if a < 0.0 || b < a {
                    problems.push("bad_segment_offsets".to_string());
                }
            }
            (Some(a), None) | (None, Some(a)) => {
                if a < 0.0 {
                    problems.push("bad_segment_offsets".to_string());
                }
            }
            (None, None) => {}
        }
    }
    problems
}

/// The ingested transcript text: the segments' reported text, in
/// order, joined by newlines. Present ONLY for an ingested
/// transcript; a requested or failed transcript has no text, and
/// none is ever synthesized for it.
pub fn transcript_full_text(t: &TranscriptRecord) -> Option<String> {
    if t.status != "ingested" {
        return None;
    }
    Some(
        t.segments
            .iter()
            .map(|s| s.text.clone())
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Transcript coverage (CM-7), derived PURELY from reported
/// numbers: the sum of segment spans (only segments reporting
/// BOTH offsets count) against the source-reported duration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranscriptCoverage {
    pub covered_secs: f64,
    pub reported_duration_secs: u32,
    pub coverage_ratio: f64,
    pub derived_from: String,
}

impl TranscriptCoverage {
    fn json(&self) -> Value {
        json!({
            "covered_secs": self.covered_secs,
            "reported_duration_secs": self.reported_duration_secs,
            "coverage_ratio": self.coverage_ratio,
            "derived_from": self.derived_from,
            "inputs": ["segments.start_offset_secs", "segments.end_offset_secs", "reported_duration_secs"],
        })
    }
}

/// Pure coverage derivation (CM-7): returns None when the data
/// does not support it — no reported duration, a zero duration,
/// or no segment reporting both offsets. Nothing is estimated.
pub fn transcript_coverage(t: &TranscriptRecord) -> Option<TranscriptCoverage> {
    let duration = t.reported_duration_secs?;
    if duration == 0 {
        return None;
    }
    let mut covered = 0.0f64;
    let mut any = false;
    for seg in &t.segments {
        if let (Some(a), Some(b)) = (seg.start_offset_secs, seg.end_offset_secs) {
            covered += b - a;
            any = true;
        }
    }
    if !any {
        return None;
    }
    Some(TranscriptCoverage {
        covered_secs: covered,
        reported_duration_secs: duration,
        coverage_ratio: covered / duration as f64,
        derived_from: "transcript_segments+reported_duration_secs".to_string(),
    })
}

fn tenant_scoped_transcript(s: &Store, id: &str, tenant: &str) -> Option<TranscriptRecord> {
    s.transcripts.iter().find(|t| t.id == id && t.tenant_id == tenant).cloned()
}

/// The latest ingested transcript for a subject, if any.
fn ingested_transcript_for(
    s: &Store,
    tenant: &str,
    subject_kind: &str,
    subject_id: &str,
) -> Option<TranscriptRecord> {
    s.transcripts
        .iter()
        .filter(|t| {
            t.tenant_id == tenant
                && t.subject_kind == subject_kind
                && t.subject_id == subject_id
                && t.status == "ingested"
        })
        .last()
        .cloned()
}

#[derive(Deserialize)]
struct TranscriptRequest {
    tenant: String,
    subject_kind: String,
    subject_id: String,
}

/// Request a transcript (CM-7): creates a record in "requested"
/// state against an EXISTING tenant-scoped subject (a CM-6
/// voicemail message or an anchored call). The record never
/// self-completes — see [`TranscriptRecord`].
fn request_transcript(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TranscriptRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.subject_id.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant and subject_id are required");
    }
    let kind = match parse_subject_kind(&req.subject_kind) {
        Some(k) => k,
        None => {
            return typed_response(
                400,
                "bad_subject_kind",
                "subject_kind must be voicemail_message or call",
            )
        }
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        // The subject must exist in this tenant: a transcript is
        // stored WITH its call/voicemail record (the row's words),
        // never against an invented subject.
        let box_id = if kind == "voicemail_message" {
            match s
                .voicemail_messages
                .iter()
                .find(|m| m.id == req.subject_id && m.tenant_id == req.tenant)
            {
                Some(m) => Some(m.box_id.clone()),
                None => {
                    status = 404;
                    return Ok(());
                }
            }
        } else {
            if tenant_scoped_call(s, &req.subject_id, &req.tenant).is_none() {
                status = 404;
                return Ok(());
            }
            None
        };
        let rec = TranscriptRecord {
            id: s.next_id("transcript"),
            tenant_id: req.tenant.clone(),
            subject_kind: kind.to_string(),
            subject_id: req.subject_id.clone(),
            box_id,
            status: "requested".to_string(),
            failure_reason: None,
            failure_detail: None,
            language: None,
            segments: Vec::new(),
            reported_duration_secs: None,
            ingest_source: None,
            created_at: now,
            updated_at: now,
            ingested_at: None,
        };
        body = rec.json();
        s.transcripts.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "transcript_subject_not_found", "transcript subject not found")
        }
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct TranscriptIngestRequest {
    tenant: String,
    #[serde(default)]
    language: Option<String>,
    segments: Vec<TranscriptSegment>,
    /// Source-reported duration only; absent stays unreported.
    #[serde(default)]
    reported_duration_secs: Option<u32>,
    #[serde(default)]
    ingest_source: Option<String>,
}

/// Adapter ingest (CM-7): the ONLY path by which transcript text
/// enters this service. The segments, language and duration are
/// stored exactly as reported. When the subject is a voicemail
/// message, the CM-6 message's `transcript_ref` resolves to this
/// transcript record in the same write.
fn ingest_transcript(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TranscriptIngestRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let problems = validate_transcript_segments(&req.segments);
    if !problems.is_empty() {
        return Response::json(
            400,
            json!({
                "error": format!("transcript ingest invalid: {}", problems.join(", ")),
                "code": "invalid_transcript_ingest",
                "details": problems,
            }),
        );
    }
    if let Some(lang) = &req.language {
        if lang.trim().is_empty() {
            return typed_response(400, "bad_language", "language, when reported, must not be empty");
        }
    }
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let rec = match s
            .transcripts
            .iter_mut()
            .find(|t| t.id == id && t.tenant_id == req.tenant)
        {
            Some(t) => t,
            None => {
                status = 404;
                return Ok(());
            }
        };
        if let Err(code) = transcript_transition(&rec.status, "ingested") {
            status = 409;
            body = json!({ "error": code, "code": code });
            return Ok(());
        }
        rec.segments = req.segments.clone();
        rec.language = req.language.clone();
        rec.reported_duration_secs = req.reported_duration_secs;
        rec.ingest_source = req.ingest_source.clone();
        rec.status = "ingested".to_string();
        rec.updated_at = now;
        rec.ingested_at = Some(now);
        body = rec.json();
        // CM-6 wiring: resolve the voicemail message's pointer
        // through this service's own store, in the same write.
        if rec.subject_kind == "voicemail_message" {
            let subject_id = rec.subject_id.clone();
            if let Some(m) = s
                .voicemail_messages
                .iter_mut()
                .find(|m| m.id == subject_id && m.tenant_id == req.tenant)
            {
                m.transcript_ref = Some(id.to_string());
                m.updated_at = now;
            }
        }
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "transcript_not_found", "transcript not found")
        }
        Ok(()) if status == 409 => {
            typed_response(409, "illegal_transcript_transition", "transcript is not in requested state")
        }
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct TranscriptFailRequest {
    tenant: String,
    reason: String,
    #[serde(default)]
    detail: Option<String>,
}

/// Mark a requested transcript failed (CM-7), with a TYPED
/// reason from the closed set in [`parse_failure_reason`].
fn fail_transcript(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TranscriptFailRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let reason = match parse_failure_reason(&req.reason) {
        Some(r) => r,
        None => {
            return typed_response(
                400,
                "bad_failure_reason",
                "reason must be asr_engine_error, audio_unavailable, unsupported_language, adapter_timeout or adapter_reported_failure",
            )
        }
    };
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let rec = match s
            .transcripts
            .iter_mut()
            .find(|t| t.id == id && t.tenant_id == req.tenant)
        {
            Some(t) => t,
            None => {
                status = 404;
                return Ok(());
            }
        };
        if transcript_transition(&rec.status, "failed").is_err() {
            status = 409;
            return Ok(());
        }
        rec.status = "failed".to_string();
        rec.failure_reason = Some(reason.to_string());
        rec.failure_detail = req.detail.clone();
        rec.updated_at = now;
        body = rec.json();
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "transcript_not_found", "transcript not found")
        }
        Ok(()) if status == 409 => {
            typed_response(409, "illegal_transcript_transition", "transcript is not in requested state")
        }
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_transcript(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_transcript(s, id, &tenant) {
        Some(t) => Response::json(200, t.json()),
        None => typed_response(404, "transcript_not_found", "transcript not found"),
    })
}

/// List transcripts (CM-7): by tenant, optionally by subject —
/// `?subject_kind=voicemail_message|call&subject_id=<id>` is the
/// "stored with the call/voicemail record" read.
fn list_transcripts(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let kind_filter = query_param(&request.query, "subject_kind");
    let subject_filter = query_param(&request.query, "subject_id");
    let status_filter = query_param(&request.query, "status");
    store.read(|s| {
        let items: Vec<Value> = s
            .transcripts
            .iter()
            .filter(|t| t.tenant_id == tenant)
            .filter(|t| kind_filter.as_deref().map_or(true, |k| t.subject_kind == k))
            .filter(|t| subject_filter.as_deref().map_or(true, |id| t.subject_id == id))
            .filter(|t| status_filter.as_deref().map_or(true, |st| t.status == st))
            .map(|t| t.json())
            .collect();
        Response::json(200, json!(items))
    })
}



// ---------------------------------------------------------------------------
// CM-21 AI call intelligence (lane L-83)
// ---------------------------------------------------------------------------
//
// Spec row CM-21 as written: "AI call intelligence (RingSense
// class): real-time + post-call transcription, summaries, action
// items, topic/sentiment flags on recorded calls" — mapped as
// G-CM3 over the CM-7 transcript pipeline, outputs landing on
// the call record (CM-26 analytics consume them).
//
// HONESTY CORE: no LLM or analysis engine exists in this
// service. Every payload carries `analysis_seam: "not_wired"`
// and `analysis_engine: "none"`. Nothing is summarized,
// extracted, or inferred by this code — a flag exists only if
// an adapter reported it; sentiment is never computed from
// text here. Analysis arrives ONLY through the explicit
// adapter-ingest endpoint; a record starts in
// `awaiting_analysis` and never self-completes.
//
// Ingest rule (chosen, documented, pinned by tests):
// `analysis_mode` is reported data ("realtime" | "post_call").
// For realtime, partial ingests APPEND as reported revisions —
// each revision is stored, the latest is marked current, and
// history is retained. Post-call ingests are SINGLE-SHOT: a
// second post-call ingest for the same call is a typed 409
// (`post_call_already_ingested`). There is NO supersede rule.
// An ingest whose mode differs from the record's established
// mode is a typed 409 (`analysis_mode_mismatch`).

/// One action item (CM-21), as REPORTED by an analysis adapter.
/// `text` is stored verbatim; `assignee` / `due` are optional
/// reported fields carried as data only — never assigned,
/// parsed, or acted on by this service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntelligenceActionItem {
    pub text: String,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub due: Option<String>,
}

impl IntelligenceActionItem {
    fn json(&self) -> Value {
        json!({
            "text": self.text,
            "assignee": self.assignee,
            "due": self.due,
        })
    }
}

/// One reported analysis revision (CM-21). Everything here is
/// data an adapter reported at ingest: the summary verbatim
/// with its reported source, action items, and flags from the
/// closed vocabularies. `revision` is 1-based in ingest order;
/// the latest revision is the current one (see
/// [`CallIntelligenceRecord::json`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntelligenceRevision {
    pub revision: u32,
    /// "realtime" | "post_call", as reported at this ingest.
    pub analysis_mode: String,
    #[serde(default)]
    pub summary: Option<String>,
    /// Reported source of the summary (adapter / pipeline name
    /// as reported); required whenever a summary is reported.
    #[serde(default)]
    pub summary_source: Option<String>,
    #[serde(default)]
    pub action_items: Vec<IntelligenceActionItem>,
    #[serde(default)]
    pub topic_flags: Vec<String>,
    #[serde(default)]
    pub sentiment_flags: Vec<String>,
    /// Adapter/source name as reported at ingest.
    #[serde(default)]
    pub ingest_source: Option<String>,
    /// CM-7 transcript this analysis was reported against, as
    /// reported data only — transcription itself is CM-7.
    #[serde(default)]
    pub transcript_ref: Option<String>,
    pub ingested_at: i64,
}

impl IntelligenceRevision {
    fn json(&self, is_current: bool) -> Value {
        json!({
            "revision": self.revision,
            "is_current": is_current,
            "analysis_mode": self.analysis_mode,
            "summary": self.summary,
            "summary_source": self.summary_source,
            "action_items": self.action_items.iter().map(|a| a.json()).collect::<Vec<_>>(),
            "topic_flags": self.topic_flags,
            "sentiment_flags": self.sentiment_flags,
            "ingest_source": self.ingest_source,
            "transcript_ref": self.transcript_ref,
            "ingested_at": self.ingested_at,
            "analysis_seam": "not_wired",
            "analysis_engine": "none",
        })
    }
}

/// One call-intelligence record (CM-21), keyed to an anchored
/// call. Exactly one record exists per (tenant, call).
/// `status` starts "awaiting_analysis" and moves to "analyzed"
/// only when an adapter ingest stores a first revision —
/// "analyzed" means only that reported revisions are stored;
/// no analysis was performed by this service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallIntelligenceRecord {
    pub id: String,
    pub tenant_id: String,
    pub call_id: String,
    /// "awaiting_analysis" | "analyzed".
    pub status: String,
    /// Established analysis mode, as reported: set at creation
    /// when reported there, else at the first ingest.
    #[serde(default)]
    pub analysis_mode: Option<String>,
    #[serde(default)]
    pub revisions: Vec<IntelligenceRevision>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl CallIntelligenceRecord {
    /// The current (latest) revision, if any has been ingested.
    pub fn current_revision(&self) -> Option<&IntelligenceRevision> {
        self.revisions.last()
    }

    fn json(&self) -> Value {
        let current = self.revisions.len();
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "call_id": self.call_id,
            "status": self.status,
            "analysis_mode": self.analysis_mode,
            "revisions": self.revisions.iter().map(|r| r.json(r.revision as usize == current)).collect::<Vec<_>>(),
            "revision_count": self.revisions.len(),
            "current_revision": if current == 0 { Value::Null } else { json!(current) },
            // The honesty seam, on every payload: no LLM or
            // analysis engine exists in this service.
            "analysis_seam": "not_wired",
            "analysis_engine": "none",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// Analysis modes (CM-21), as reported data. Closed set.
pub fn parse_analysis_mode(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "realtime" | "real_time" | "real-time" => Some("realtime"),
        "post_call" | "post-call" | "postcall" => Some("post_call"),
        _ => None,
    }
}

/// Topic flags (CM-21): the CLOSED typed vocabulary. A topic
/// flag exists only if an adapter reported one of these values;
/// anything else is a typed validation problem, never stored.
pub fn parse_topic_flag(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "billing" => Some("billing"),
        "technical_support" => Some("technical_support"),
        "sales" => Some("sales"),
        "scheduling" => Some("scheduling"),
        "account_management" => Some("account_management"),
        "product_inquiry" => Some("product_inquiry"),
        "complaint" => Some("complaint"),
        "escalation" => Some("escalation"),
        "cancellation" => Some("cancellation"),
        "retention" => Some("retention"),
        "onboarding" => Some("onboarding"),
        "payment" => Some("payment"),
        "service_quality" => Some("service_quality"),
        "other" => Some("other"),
        _ => None,
    }
}

/// Sentiment flags (CM-21): the CLOSED typed vocabulary. These
/// are values an adapter REPORTED; sentiment is never computed
/// from text (or anything else) in this service.
pub fn parse_sentiment_flag(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "positive" => Some("positive"),
        "negative" => Some("negative"),
        "neutral" => Some("neutral"),
        "mixed" => Some("mixed"),
        "frustrated" => Some("frustrated"),
        "satisfied" => Some("satisfied"),
        "urgent" => Some("urgent"),
        "confused" => Some("confused"),
        _ => None,
    }
}

/// The ingest payload as reported (shared by validation and the
/// stored revision shape).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct IntelligenceIngestData {
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub summary_source: Option<String>,
    #[serde(default)]
    pub action_items: Vec<IntelligenceActionItem>,
    #[serde(default)]
    pub topic_flags: Vec<String>,
    #[serde(default)]
    pub sentiment_flags: Vec<String>,
    #[serde(default)]
    pub ingest_source: Option<String>,
    #[serde(default)]
    pub transcript_ref: Option<String>,
}

/// Validate an intelligence ingest payload. Problem codes, empty
/// = valid. Content is checked only for emptiness and for
/// membership in the closed flag vocabularies — it is otherwise
/// stored verbatim, never trimmed, corrected, or completed.
pub fn validate_intelligence_ingest(data: &IntelligenceIngestData) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    let has_summary = data.summary.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
    if data.summary.is_some() && !has_summary {
        problems.push("empty_summary_text".to_string());
    }
    if has_summary
        && data
            .summary_source
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
    {
        problems.push("missing_summary_source".to_string());
    }
    for item in &data.action_items {
        if item.text.trim().is_empty() {
            problems.push("empty_action_item_text".to_string());
        }
        if item.assignee.as_deref().map(|s| s.trim().is_empty()).unwrap_or(false) {
            problems.push("empty_action_item_assignee".to_string());
        }
        if item.due.as_deref().map(|s| s.trim().is_empty()).unwrap_or(false) {
            problems.push("empty_action_item_due".to_string());
        }
    }
    for flag in &data.topic_flags {
        if parse_topic_flag(flag).is_none() {
            problems.push("bad_topic_flag".to_string());
        }
    }
    for flag in &data.sentiment_flags {
        if parse_sentiment_flag(flag).is_none() {
            problems.push("bad_sentiment_flag".to_string());
        }
    }
    if !has_summary
        && data.action_items.is_empty()
        && data.topic_flags.is_empty()
        && data.sentiment_flags.is_empty()
    {
        problems.push("empty_intelligence_ingest".to_string());
    }
    problems
}

/// Pure ingest decision (CM-21): may a revision with
/// `incoming_mode` be appended to a record whose established
/// mode is `existing_mode` and which already holds
/// `existing_revisions` revisions? The documented rule:
/// realtime appends; post-call is single-shot (typed
/// `post_call_already_ingested`, no supersede); a mode that
/// differs from the established mode is a typed
/// `analysis_mode_mismatch`.
pub fn intelligence_ingest_decision(
    existing_mode: Option<&str>,
    existing_revisions: usize,
    incoming_mode: &str,
) -> Result<(), &'static str> {
    if existing_revisions > 0 {
        match existing_mode {
            Some("post_call") => return Err("post_call_already_ingested"),
            Some("realtime") => {
                if incoming_mode != "realtime" {
                    return Err("analysis_mode_mismatch");
                }
            }
            Some(_) => return Err("analysis_mode_mismatch"),
            None => return Err("analysis_mode_mismatch"),
        }
        return Ok(());
    }
    if let Some(mode) = existing_mode {
        if mode != incoming_mode {
            return Err("analysis_mode_mismatch");
        }
    }
    Ok(())
}

/// The intelligence summary view that lands on the anchored
/// call's read payload (CM-21). Counts are derived PURELY by
/// counting the stored reported flags / items of the current
/// revision — derivation by counting stored data; no content
/// is derived, summarized, or inferred here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallIntelligenceView {
    pub has_intelligence: bool,
    pub intelligence_record_id: Option<String>,
    pub status: Option<String>,
    pub analysis_mode: Option<String>,
    pub current_revision: Option<u32>,
    pub revision_count: usize,
    pub topic_flag_count: usize,
    pub sentiment_flag_count: usize,
    pub action_item_count: usize,
}

impl CallIntelligenceView {
    fn json(&self) -> Value {
        json!({
            "has_intelligence": self.has_intelligence,
            "intelligence_record_id": self.intelligence_record_id,
            "status": self.status,
            "analysis_mode": self.analysis_mode,
            "current_revision": self.current_revision,
            "revision_count": self.revision_count,
            "topic_flag_count": self.topic_flag_count,
            "sentiment_flag_count": self.sentiment_flag_count,
            "action_item_count": self.action_item_count,
            "counts_derived_from": "stored_reported_revisions_current_only",
            "analysis_seam": "not_wired",
            "analysis_engine": "none",
        })
    }
}

/// Pure view derivation (CM-21) over the tenant's intelligence
/// records for one call.
pub fn call_intelligence_view(
    records: &[CallIntelligenceRecord],
    tenant_id: &str,
    call_id: &str,
) -> CallIntelligenceView {
    let rec = records
        .iter()
        .find(|r| r.tenant_id == tenant_id && r.call_id == call_id);
    match rec {
        None => CallIntelligenceView {
            has_intelligence: false,
            intelligence_record_id: None,
            status: None,
            analysis_mode: None,
            current_revision: None,
            revision_count: 0,
            topic_flag_count: 0,
            sentiment_flag_count: 0,
            action_item_count: 0,
        },
        Some(rec) => {
            let current = rec.current_revision();
            CallIntelligenceView {
                has_intelligence: current.is_some(),
                intelligence_record_id: Some(rec.id.clone()),
                status: Some(rec.status.clone()),
                analysis_mode: rec.analysis_mode.clone(),
                current_revision: current.map(|r| r.revision),
                revision_count: rec.revisions.len(),
                topic_flag_count: current.map(|r| r.topic_flags.len()).unwrap_or(0),
                sentiment_flag_count: current.map(|r| r.sentiment_flags.len()).unwrap_or(0),
                action_item_count: current.map(|r| r.action_items.len()).unwrap_or(0),
            }
        }
    }
}

fn tenant_scoped_intelligence(
    s: &Store,
    id: &str,
    tenant: &str,
) -> Option<CallIntelligenceRecord> {
    s.call_intelligence
        .iter()
        .find(|r| r.id == id && r.tenant_id == tenant)
        .cloned()
}

#[derive(Deserialize)]
struct CreateIntelligenceRequest {
    tenant: String,
    call_id: String,
    #[serde(default)]
    analysis_mode: Option<String>,
}

/// Create a call-intelligence record (CM-21) in
/// `awaiting_analysis` against an EXISTING anchored call of the
/// tenant (else a typed 404 — the CM-7 pattern). Exactly one
/// record per (tenant, call): a second create is a typed 409.
/// The record never self-completes.
fn create_call_intelligence(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateIntelligenceRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.call_id.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant and call_id are required");
    }
    let mode = match &req.analysis_mode {
        Some(m) => match parse_analysis_mode(m) {
            Some(parsed) => Some(parsed.to_string()),
            None => {
                return typed_response(
                    400,
                    "bad_analysis_mode",
                    "analysis_mode must be realtime or post_call",
                )
            }
        },
        None => None,
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if tenant_scoped_call(s, &req.call_id, &req.tenant).is_none() {
            status = 404;
            return Ok(());
        }
        if s.call_intelligence
            .iter()
            .any(|r| r.tenant_id == req.tenant && r.call_id == req.call_id)
        {
            status = 409;
            return Ok(());
        }
        let rec = CallIntelligenceRecord {
            id: s.next_id("call-intel"),
            tenant_id: req.tenant.clone(),
            call_id: req.call_id.clone(),
            status: "awaiting_analysis".to_string(),
            analysis_mode: mode.clone(),
            revisions: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        s.call_intelligence.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => typed_response(
            404,
            "call_intelligence_subject_not_found",
            "call-intelligence subject (anchored call) not found",
        ),
        Ok(()) if status == 409 => typed_response(
            409,
            "duplicate_call_intelligence",
            "a call-intelligence record already exists for this call",
        ),
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Adapter ingest (CM-21): the ONLY path by which analysis
/// outputs enter this service. The reported fields sit at the
/// top level of the request body alongside `tenant` and
/// `analysis_mode`.
fn ingest_call_intelligence(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    // Parse the raw body so ingest fields are top-level reported
    // data, exactly as an adapter sends them.
    let raw: Value = match request.json_body() {
        Ok(v) => v,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = raw["tenant"].as_str().unwrap_or("").to_string();
    if tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let mode_raw = raw["analysis_mode"].as_str().unwrap_or("");
    let mode = match parse_analysis_mode(mode_raw) {
        Some(m) => m,
        None => {
            return typed_response(
                400,
                "bad_analysis_mode",
                "analysis_mode must be realtime or post_call",
            )
        }
    };
    let data: IntelligenceIngestData = match serde_json::from_value(raw.clone()) {
        Ok(d) => d,
        Err(_) => {
            return typed_response(
                400,
                "invalid_call_intelligence_ingest",
                "call-intelligence ingest payload is malformed",
            )
        }
    };
    // IntelligenceIngestData ignores the tenant / analysis_mode
    // fields of the same raw value (serde default).
    let problems = validate_intelligence_ingest(&data);
    if !problems.is_empty() {
        return Response::json(
            400,
            json!({
                "error": format!("call-intelligence ingest invalid: {}", problems.join(", ")),
                "code": "invalid_call_intelligence_ingest",
                "details": problems,
            }),
        );
    }
    // Normalize flags to their canonical typed values.
    let topic_flags: Vec<String> = data
        .topic_flags
        .iter()
        .filter_map(|f| parse_topic_flag(f).map(|s| s.to_string()))
        .collect();
    let sentiment_flags: Vec<String> = data
        .sentiment_flags
        .iter()
        .filter_map(|f| parse_sentiment_flag(f).map(|s| s.to_string()))
        .collect();
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let mut conflict_code = "";
    let result = store.mutate(|s| {
        let rec = match s
            .call_intelligence
            .iter_mut()
            .find(|r| r.id == id && r.tenant_id == tenant)
        {
            Some(r) => r,
            None => {
                status = 404;
                return Ok(());
            }
        };
        if let Err(code) = intelligence_ingest_decision(
            rec.analysis_mode.as_deref(),
            rec.revisions.len(),
            mode,
        ) {
            status = 409;
            conflict_code = code;
            return Ok(());
        }
        if rec.analysis_mode.is_none() {
            rec.analysis_mode = Some(mode.to_string());
        }
        let revision_no = rec.revisions.len() as u32 + 1;
        rec.revisions.push(IntelligenceRevision {
            revision: revision_no,
            analysis_mode: mode.to_string(),
            summary: data.summary.clone(),
            summary_source: data.summary_source.clone(),
            action_items: data.action_items.clone(),
            topic_flags: topic_flags.clone(),
            sentiment_flags: sentiment_flags.clone(),
            ingest_source: data.ingest_source.clone(),
            transcript_ref: data.transcript_ref.clone(),
            ingested_at: now,
        });
        rec.status = "analyzed".to_string();
        rec.updated_at = now;
        body = rec.json();
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => typed_response(
            404,
            "call_intelligence_not_found",
            "call-intelligence record not found",
        ),
        Ok(()) if status == 409 => typed_response(
            409,
            conflict_code,
            "call-intelligence ingest conflicts with the record's established analysis mode / single-shot rule",
        ),
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_call_intelligence(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_intelligence(s, id, &tenant) {
        Some(r) => Response::json(200, r.json()),
        None => typed_response(
            404,
            "call_intelligence_not_found",
            "call-intelligence record not found",
        ),
    })
}

/// List call-intelligence records (CM-21): by tenant, optionally
/// by call / status. This list/get API — stable record ids plus
/// the reported flags readable here — is the join surface CM-26
/// consumers use; CM-26 itself is not modified and no
/// cross-record mutation happens.
fn list_call_intelligence(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let call_filter = query_param(&request.query, "call_id");
    let status_filter = query_param(&request.query, "status");
    store.read(|s| {
        let items: Vec<Value> = s
            .call_intelligence
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .filter(|r| call_filter.as_deref().map_or(true, |c| r.call_id == c))
            .filter(|r| status_filter.as_deref().map_or(true, |st| r.status == st))
            .map(|r| r.json())
            .collect();
        Response::json(200, json!(items))
    })
}

// ---------------------------------------------------------------------------
// CM-23 Number porting (lane L-86)
// ---------------------------------------------------------------------------
//
// Spec row CM-23 as written: "Number porting: port existing
// numbers in (and out) with status tracking" — "Number registry
// workflow over the carrier process — LOA/CSR data capture,
// rejection/resubmission states, scheduled cutover. The
// timeline is the carriers' (Q-42)".
//
// Quirk Q-42 as written: "Number porting is a carrier process,
// not a feature: port-in requires the losing carrier's exact
// account data (CSR match — name, address, account number, PIN
// as the losing carrier has them), a signed LOA, and
// days-to-weeks of carrier timeline with rejection/resubmission
// cycles; FOC dates slip. The suite implements the workflow,
// the states, and the honesty — it cannot promise a port date,
// and its UI must not".
//
// HONESTY CORE: no carrier API is called by this service.
// Carrier interactions arrive ONLY through the explicit
// status-ingest endpoint, as adapter-reported status events
// appended verbatim (with their reported source) to the order's
// history. Every payload carries `carrier_seam: "not_wired"`
// and `date_guarantee: "none_carrier_timeline"`. A cutover date
// is `carrier_confirmed` ONLY when a carrier confirmation has
// been ingested; otherwise it is merely `requested`.
//
// Registry link: the numbers covered are DID strings — the
// same DID strings the CM-22 NumberRecord registry holds.
// `registry_ref` is a ref field linking an order to that
// registry. No parallel number store is created, and a
// completed port-in does NOT mint a registry entry (provisioning
// remains CM-22's partner-gated act).

/// Losing-carrier CSR data capture (CM-23 / Q-42), as
/// tenant-supplied DATA fields: account name, service address,
/// account ref (account number), and PIN — exactly as the
/// losing carrier has them. These are data only; nothing here
/// verifies them against any carrier. In tests, obviously
/// synthetic values only.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortCsrData {
    #[serde(default)]
    pub account_name: Option<String>,
    #[serde(default)]
    pub account_address: Option<String>,
    #[serde(default)]
    pub account_ref: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
}

impl PortCsrData {
    fn json(&self) -> Value {
        json!({
            "account_name": self.account_name,
            "account_address": self.account_address,
            "account_ref": self.account_ref,
            "pin": self.pin,
        })
    }
}

/// LOA (letter of authorization) state (CM-23 / Q-42). The LOA
/// gate is a pure transition rule (see [`port_transition`]): an
/// order cannot advance from draft to submitted without
/// `signed == true`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortLoaData {
    #[serde(default)]
    pub signed: bool,
    #[serde(default)]
    pub signer_name: Option<String>,
    #[serde(default)]
    pub document_ref: Option<String>,
}

impl PortLoaData {
    fn json(&self) -> Value {
        json!({
            "signed": self.signed,
            "signer_name": self.signer_name,
            "document_ref": self.document_ref,
        })
    }
}

/// Scheduled cutover (CM-23), recorded as DATA: a requested
/// date/window, plus a carrier-confirmed date/window ONLY when
/// a carrier confirmation record has been ingested through the
/// status-ingest endpoint. Dates are carrier-confirmed only in
/// that case; nothing here promises or guarantees a date
/// (`date_guarantee: "none_carrier_timeline"` on every payload).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortCutoverData {
    #[serde(default)]
    pub requested_date: Option<String>,
    #[serde(default)]
    pub requested_window: Option<String>,
    #[serde(default)]
    pub carrier_confirmed_date: Option<String>,
    #[serde(default)]
    pub carrier_confirmed_window: Option<String>,
    #[serde(default)]
    pub confirmation_source: Option<String>,
}

impl PortCutoverData {
    fn json(&self) -> Value {
        json!({
            "requested_date": self.requested_date,
            "requested_window": self.requested_window,
            "carrier_confirmed_date": self.carrier_confirmed_date,
            "carrier_confirmed_window": self.carrier_confirmed_window,
            "confirmation_source": self.confirmation_source,
            "status": port_cutover_status(self),
            "date_guarantee": "none_carrier_timeline",
        })
    }
}

/// Pure cutover status (CM-23 / Q-42): `carrier_confirmed` only
/// when a carrier confirmation has been ingested, else
/// `requested` when a date/window was requested, else
/// `none_requested`. A requested date is never presented as
/// confirmed.
pub fn port_cutover_status(c: &PortCutoverData) -> &'static str {
    if c.carrier_confirmed_date.is_some() || c.carrier_confirmed_window.is_some() {
        "carrier_confirmed"
    } else if c.requested_date.is_some() || c.requested_window.is_some() {
        "requested"
    } else {
        "none_requested"
    }
}

/// One entry in a port order's full status history (CM-23's
/// "status tracking"). Ingested carrier events store the
/// reported status, detail, reason, and source VERBATIM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortStatusEvent {
    /// "created" | "submitted" | "status_ingested" |
    /// "resubmitted" | "cancelled" | "cutover_requested".
    pub event: String,
    #[serde(default)]
    pub from_status: Option<String>,
    pub to_status: String,
    /// Status exactly as reported by the carrier adapter
    /// (status-ingest events only), stored verbatim.
    #[serde(default)]
    pub reported_status: Option<String>,
    /// Carrier-reported reason, verbatim (rejections).
    #[serde(default)]
    pub reason: Option<String>,
    /// Free detail exactly as reported, verbatim.
    #[serde(default)]
    pub detail: Option<String>,
    /// Reported source of the event (adapter name as reported).
    #[serde(default)]
    pub source: Option<String>,
    pub attempt: u32,
    pub at: i64,
}

impl PortStatusEvent {
    fn json(&self) -> Value {
        json!({
            "event": self.event,
            "from_status": self.from_status,
            "to_status": self.to_status,
            "reported_status": self.reported_status,
            "reason": self.reason,
            "detail": self.detail,
            "source": self.source,
            "attempt": self.attempt,
            "at": self.at,
            "carrier_seam": "not_wired",
        })
    }
}

/// One port order (CM-23). Direction is `port_in` or `port_out`;
/// port_out is mirrored on the same lifecycle states. Numbers
/// are DID strings (the CM-22 registry's DID strings);
/// `registry_ref` links the order to that registry as a ref
/// field — no parallel number store exists here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortOrderRecord {
    pub id: String,
    pub tenant_id: String,
    /// "port_in" | "port_out".
    pub direction: String,
    #[serde(default)]
    pub numbers: Vec<String>,
    /// Ref link to the CM-22 number registry (a registry DID /
    /// registry reference as data), if supplied.
    #[serde(default)]
    pub registry_ref: Option<String>,
    #[serde(default)]
    pub losing_carrier: Option<String>,
    #[serde(default)]
    pub gaining_carrier: Option<String>,
    #[serde(default)]
    pub csr: PortCsrData,
    #[serde(default)]
    pub loa: PortLoaData,
    /// "draft" | "submitted" | "accepted" | "scheduled" |
    /// "completed" | "rejected" | "cancelled".
    pub status: String,
    /// Submission attempt counter: starts at 1; each
    /// resubmission increments it.
    #[serde(default = "default_port_attempt")]
    pub attempt: u32,
    /// Latest carrier-reported rejection reason, verbatim.
    #[serde(default)]
    pub rejection_reason: Option<String>,
    #[serde(default)]
    pub cutover: PortCutoverData,
    #[serde(default)]
    pub history: Vec<PortStatusEvent>,
    pub created_at: i64,
    pub updated_at: i64,
}

fn default_port_attempt() -> u32 {
    1
}

impl PortOrderRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "direction": self.direction,
            "numbers": self.numbers,
            "registry_ref": self.registry_ref,
            "losing_carrier": self.losing_carrier,
            "gaining_carrier": self.gaining_carrier,
            "csr": self.csr.json(),
            "loa": self.loa.json(),
            "status": self.status,
            "attempt": self.attempt,
            "rejection_reason": self.rejection_reason,
            "cutover": self.cutover.json(),
            "cutover_status": port_cutover_status(&self.cutover),
            "status_history": self.history.iter().map(|e| e.json()).collect::<Vec<_>>(),
            "history": self.history.iter().map(|e| e.json()).collect::<Vec<_>>(),
            // Q-42 honesty stamps, on every payload.
            "carrier_seam": "not_wired",
            "date_guarantee": "none_carrier_timeline",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// Port directions (CM-23). Closed set.
pub fn parse_port_direction(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "port_in" | "port-in" | "portin" | "in" => Some("port_in"),
        "port_out" | "port-out" | "portout" | "out" => Some("port_out"),
        _ => None,
    }
}

/// Port lifecycle states (CM-23). Closed set.
pub fn parse_port_status(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "draft" => Some("draft"),
        "submitted" => Some("submitted"),
        "accepted" => Some("accepted"),
        "scheduled" => Some("scheduled"),
        "completed" | "complete" => Some("completed"),
        "rejected" => Some("rejected"),
        "cancelled" | "canceled" => Some("cancelled"),
        _ => None,
    }
}

/// Pure port lifecycle (CM-23), including the LOA gate.
///
/// Legal: draft -> submitted (ONLY with a signed LOA — without
/// one the gate returns `loa_required`), draft -> cancelled,
/// submitted -> accepted / rejected / cancelled,
/// accepted -> scheduled / rejected / cancelled,
/// scheduled -> completed / rejected / cancelled,
/// rejected -> submitted (resubmission),
/// rejected -> cancelled.
/// `completed` and `cancelled` are terminal. Port_out is
/// mirrored on these same states. Anything else is a typed
/// `illegal_port_transition`.
pub fn port_transition(from: &str, to: &str, loa_signed: bool) -> Result<(), &'static str> {
    if from == "draft" && to == "submitted" && !loa_signed {
        return Err("loa_required");
    }
    let legal = matches!(
        (from, to),
        ("draft", "submitted")
            | ("draft", "cancelled")
            | ("submitted", "accepted")
            | ("submitted", "rejected")
            | ("submitted", "cancelled")
            | ("accepted", "scheduled")
            | ("accepted", "rejected")
            | ("accepted", "cancelled")
            | ("scheduled", "completed")
            | ("scheduled", "rejected")
            | ("scheduled", "cancelled")
            | ("rejected", "submitted")
            | ("rejected", "cancelled")
    );
    if legal {
        Ok(())
    } else {
        Err("illegal_port_transition")
    }
}

/// Validate a port-order creation payload. Problem codes,
/// empty = valid. CSR / LOA contents are tenant-supplied data
/// capture and are not completeness-gated at draft creation —
/// the LOA gate fires at submission (see [`port_transition`]).
pub fn validate_port_order(direction: &str, numbers: &[String]) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if parse_port_direction(direction).is_none() {
        problems.push("bad_direction".to_string());
    }
    if numbers.is_empty() {
        problems.push("empty_numbers".to_string());
    }
    if numbers.iter().any(|n| n.trim().is_empty()) {
        problems.push("empty_number".to_string());
    }
    problems
}

fn tenant_scoped_port_order(s: &Store, id: &str, tenant: &str) -> Option<PortOrderRecord> {
    s.port_orders
        .iter()
        .find(|r| r.id == id && r.tenant_id == tenant)
        .cloned()
}

#[derive(Deserialize)]
struct CreatePortOrderRequest {
    tenant: String,
    direction: String,
    #[serde(default)]
    numbers: Vec<String>,
    #[serde(default)]
    registry_ref: Option<String>,
    #[serde(default)]
    losing_carrier: Option<String>,
    #[serde(default)]
    gaining_carrier: Option<String>,
    #[serde(default)]
    csr: PortCsrData,
    #[serde(default)]
    loa: PortLoaData,
    #[serde(default)]
    cutover: PortCutoverData,
}

/// Create a port order (CM-23) in `draft`, attempt 1, with the
/// creation event as the first status-history entry.
fn create_port_order(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: CreatePortOrderRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let problems = validate_port_order(&req.direction, &req.numbers);
    if !problems.is_empty() {
        return Response::json(
            400,
            json!({
                "error": format!("port order invalid: {}", problems.join(", ")),
                "code": "invalid_port_order",
                "details": problems,
            }),
        );
    }
    let direction = parse_port_direction(&req.direction).unwrap().to_string();
    // A carrier confirmation may only arrive via status-ingest;
    // a confirmation smuggled into creation is dropped, never
    // stored — the cutover starts merely requested.
    let mut cutover = req.cutover.clone();
    cutover.carrier_confirmed_date = None;
    cutover.carrier_confirmed_window = None;
    cutover.confirmation_source = None;
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("port");
        let rec = PortOrderRecord {
            id,
            tenant_id: req.tenant.clone(),
            direction: direction.clone(),
            numbers: req.numbers.clone(),
            registry_ref: req.registry_ref.clone(),
            losing_carrier: req.losing_carrier.clone(),
            gaining_carrier: req.gaining_carrier.clone(),
            csr: req.csr.clone(),
            loa: req.loa.clone(),
            status: "draft".to_string(),
            attempt: 1,
            rejection_reason: None,
            cutover: cutover.clone(),
            history: vec![PortStatusEvent {
                event: "created".to_string(),
                from_status: None,
                to_status: "draft".to_string(),
                reported_status: None,
                reason: None,
                detail: None,
                source: None,
                attempt: 1,
                at: now,
            }],
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        s.port_orders.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "created", "port_order", body["id"].as_str().unwrap_or(""), None, Some(body.clone()));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn get_port_order(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_port_order(s, id, &tenant) {
        Some(r) => Response::json(200, r.json()),
        None => typed_response(404, "port_order_not_found", "port order not found"),
    })
}

/// List port orders (CM-23 status tracking read surface): by
/// tenant, optionally by direction / status. Each item carries
/// its full status history.
fn list_port_orders(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let direction_filter = query_param(&request.query, "direction");
    let status_filter = query_param(&request.query, "status");
    store.read(|s| {
        let items: Vec<Value> = s
            .port_orders
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .filter(|r| direction_filter.as_deref().map_or(true, |d| parse_port_direction(d).map_or(false, |pd| r.direction == pd)))
            .filter(|r| status_filter.as_deref().map_or(true, |st| r.status == st))
            .map(|r| r.json())
            .collect();
        Response::json(200, json!(items))
    })
}

/// Shared tenant-action driver (CM-23): submit / resubmit /
/// cancel. All legality — including the LOA gate and the
/// resubmission attempt increment — is decided by the pure
/// [`port_transition`] plus the action rule here, never ad hoc.
fn port_order_action(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    id: &str,
    action: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let raw: Value = match request.json_body() {
        Ok(v) => v,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = raw["tenant"].as_str().unwrap_or("").to_string();
    if tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let (to_status, event_name): (&str, &str) = match action {
        "submit" => ("submitted", "submitted"),
        "resubmit" => ("submitted", "resubmitted"),
        "cancel" => ("cancelled", "cancelled"),
        _ => ("", ""),
    };
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let mut err_code = "illegal_port_transition";
    let result = store.mutate(|s| {
        let rec = match s
            .port_orders
            .iter_mut()
            .find(|r| r.id == id && r.tenant_id == tenant)
        {
            Some(r) => r,
            None => {
                status = 404;
                return Ok(());
            }
        };
        // Resubmission is only the rejected -> submitted loop;
        // a plain submit from rejected must use resubmit so the
        // attempt counter increments.
        if action == "submit" && rec.status == "rejected" {
            status = 409;
            err_code = "illegal_port_transition";
            return Ok(());
        }
        if action == "resubmit" && rec.status != "rejected" {
            status = 409;
            err_code = "illegal_port_transition";
            return Ok(());
        }
        if let Err(code) = port_transition(&rec.status, to_status, rec.loa.signed) {
            status = 409;
            err_code = code;
            return Ok(());
        }
        let from = rec.status.clone();
        if action == "resubmit" {
            rec.attempt += 1;
        }
        rec.status = to_status.to_string();
        rec.updated_at = now;
        let attempt = rec.attempt;
        rec.history.push(PortStatusEvent {
            event: event_name.to_string(),
            from_status: Some(from),
            to_status: to_status.to_string(),
            reported_status: None,
            reason: None,
            detail: None,
            source: None,
            attempt,
            at: now,
        });
        body = rec.json();
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "port_order_not_found", "port order not found")
        }
        Ok(()) if status == 409 => typed_response(
            409,
            err_code,
            "port order transition is not legal from its current status (or the LOA gate is unmet)",
        ),
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Record / update a requested cutover (CM-23): requested
/// date/window as DATA only. This never confirms a date — the
/// status stays `requested` until a carrier confirmation is
/// ingested. Terminal orders refuse with a typed 409.
fn set_port_cutover(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let raw: Value = match request.json_body() {
        Ok(v) => v,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = raw["tenant"].as_str().unwrap_or("").to_string();
    if tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let requested_date = raw["requested_date"].as_str().map(|s| s.to_string());
    let requested_window = raw["requested_window"].as_str().map(|s| s.to_string());
    if requested_date.is_none() && requested_window.is_none() {
        return typed_response(400, "bad_request", "requested_date or requested_window is required");
    }
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let rec = match s
            .port_orders
            .iter_mut()
            .find(|r| r.id == id && r.tenant_id == tenant)
        {
            Some(r) => r,
            None => {
                status = 404;
                return Ok(());
            }
        };
        if rec.status == "completed" || rec.status == "cancelled" {
            status = 409;
            return Ok(());
        }
        if requested_date.is_some() {
            rec.cutover.requested_date = requested_date.clone();
        }
        if requested_window.is_some() {
            rec.cutover.requested_window = requested_window.clone();
        }
        rec.updated_at = now;
        let attempt = rec.attempt;
        let cur = rec.status.clone();
        rec.history.push(PortStatusEvent {
            event: "cutover_requested".to_string(),
            from_status: Some(cur.clone()),
            to_status: cur,
            reported_status: None,
            reason: None,
            detail: None,
            source: None,
            attempt,
            at: now,
        });
        body = rec.json();
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "port_order_not_found", "port order not found")
        }
        Ok(()) if status == 409 => typed_response(
            409,
            "illegal_port_transition",
            "a terminal port order cannot record a cutover request",
        ),
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Carrier status-ingest (CM-23): the ONLY path by which
/// carrier-reported statuses enter this service. The reported
/// status, reason, detail, and source are appended VERBATIM to
/// the order's history. A `scheduled` ingest may carry a
/// carrier-confirmed cutover date/window — that confirmation
/// record is the only thing that makes a cutover
/// `carrier_confirmed`. Illegal moves are typed 409s.
fn ingest_port_status(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let raw: Value = match request.json_body() {
        Ok(v) => v,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = raw["tenant"].as_str().unwrap_or("").to_string();
    if tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let reported_raw = raw["status"].as_str().unwrap_or("").to_string();
    let to_status = match parse_port_status(&reported_raw) {
        Some(st) => st,
        None => {
            return typed_response(
                400,
                "bad_port_status",
                "status must be accepted, scheduled, completed, rejected, or another lifecycle state",
            )
        }
    };
    // Carrier statuses arrive via ingest; draft/submitted are
    // tenant-side states and cannot be ingested.
    if to_status == "draft" || to_status == "submitted" {
        return typed_response(
            400,
            "bad_port_status",
            "draft and submitted are tenant-side states, not carrier-reported statuses",
        );
    }
    let reason = raw["reason"].as_str().map(|s| s.to_string());
    let detail = raw["detail"].as_str().map(|s| s.to_string());
    let source = raw["source"].as_str().map(|s| s.to_string());
    let confirmed_date = raw["carrier_confirmed_date"].as_str().map(|s| s.to_string());
    let confirmed_window = raw["carrier_confirmed_window"].as_str().map(|s| s.to_string());
    let now = now_unix();
    let mut status = 200u16;
    let mut body = Value::Null;
    let mut err_code = "illegal_port_transition";
    let result = store.mutate(|s| {
        let rec = match s
            .port_orders
            .iter_mut()
            .find(|r| r.id == id && r.tenant_id == tenant)
        {
            Some(r) => r,
            None => {
                status = 404;
                return Ok(());
            }
        };
        if let Err(code) = port_transition(&rec.status, to_status, rec.loa.signed) {
            status = 409;
            err_code = code;
            return Ok(());
        }
        let from = rec.status.clone();
        rec.status = to_status.to_string();
        if to_status == "rejected" {
            // The carrier-reported reason, verbatim as data.
            rec.rejection_reason = reason.clone();
        }
        if to_status == "scheduled" || confirmed_date.is_some() || confirmed_window.is_some() {
            if confirmed_date.is_some() {
                rec.cutover.carrier_confirmed_date = confirmed_date.clone();
            }
            if confirmed_window.is_some() {
                rec.cutover.carrier_confirmed_window = confirmed_window.clone();
            }
            if (confirmed_date.is_some() || confirmed_window.is_some()) && source.is_some() {
                rec.cutover.confirmation_source = source.clone();
            }
        }
        rec.updated_at = now;
        let attempt = rec.attempt;
        rec.history.push(PortStatusEvent {
            event: "status_ingested".to_string(),
            from_status: Some(from),
            to_status: to_status.to_string(),
            reported_status: Some(reported_raw.clone()),
            reason: reason.clone(),
            detail: detail.clone(),
            source: source.clone(),
            attempt,
            at: now,
        });
        body = rec.json();
        Ok(())
    });
    match result {
        Ok(()) if status == 404 => {
            typed_response(404, "port_order_not_found", "port order not found")
        }
        Ok(()) if status == 409 => typed_response(
            409,
            err_code,
            "carrier-reported status is not a legal transition from the order's current status",
        ),
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}


// ---------------------------------------------------------------------------
// CM-24 Multi-site (lane L-89)
// ---------------------------------------------------------------------------
//
// Spec row CM-24 as written: "Multi-site: multiple locations
// with per-site attendants, queues, hours, and location-based
// routing" — "Tenant model in the comms core: sites as a
// scoping layer over CM-2/CM-5 configuration".
//
// BRIEF-vs-ROW NOTE, flagged plainly: the L-89 brief widens the
// assignment surface beyond the row's literal CM-2/CM-5 scope to
// also cover numbers (CM-22 registry) and port orders (CM-23).
// That widening is built here as stated in the brief — assignment
// is by reference over the EXISTING stores of this service, no
// parallel registry is created — and it is flagged here rather
// than silently chosen. The row references no Q-rows; Q-41
// (E911 registered locations) belongs to CM-30, whose per-DID
// registry already lives in this service — a site therefore
// carries civic location DATA fields only and NO E911 fields:
// emergency registration is never duplicated here.
//
// Model: a site is a tenant-scoped scoping record {name, optional
// code, civic location as DATA fields, per-site hours (weekly
// windows + holiday dates in a fixed UTC offset — the same
// schedule semantics as CM-3's answering rules / CM-2's
// schedules, restated over the shared [`DayWindow`] type; IANA
// zones / DST remain a named remainder), and a per-site
// attendant reference}. Resources join a site through assignment
// records that reference EXISTING resources by kind + ref:
//   - `queue`      — a CM-5 [`CallQueueRecord`] id (this store)
//   - `number`     — a CM-22 [`NumberRecord`] DID (this store)
//   - `port_order` — a CM-23 [`PortOrderRecord`] id (this store)
//   - `user`       — a user identity known to this service: a
//                    CM-3 answering-rule `user_id` or a CM-5
//                    queue `member_id`
//   - `extension`  — an extension known to this service: a CM-10
//                    reported extension state or a CM-6 voicemail
//                    box's served extension
//   - `attendant`  — a CM-2 attendant, BY REFERENCE ONLY: the
//                    attendant registry lives in
//                    `il-receptionist-service`, services do not
//                    depend on each other, so existence cannot be
//                    verified in this store; the assignment is
//                    stamped `existence: "not_verified_external_
//                    registry"` and never presented as verified.
// Local kinds are existence-checked against the tenant's own
// records: assigning a nonexistent (or another tenant's)
// resource is a typed 404 `resource_not_found`. A duplicate
// assignment (same site + kind + ref) is a typed 409.
//
// HONESTY: sites are a scoping layer over configuration DATA.
// No PBX is provisioned, no carrier is contacted, and no call
// is routed by this service: every payload carries
// `"pbx_provisioning_seam": "not_wired"` and
// `"carrier_seam": "not_wired"`, and the location-based routing
// surface (`GET /api/v1/sites/route-lookup`) returns a DECISION
// (the site a number is scoped to, its attendant ref, and
// whether the site's stated hours are open at a given instant,
// derived purely by [`site_is_open`]) stamped
// `"routing_seam": "not_wired"` — no routing is executed.
// Deleting a site deletes ONLY the site record and its
// assignment links; the referenced resources are untouched
// (pinned by integration test).

/// One site (CM-24): a tenant-scoped location scoping layer.
/// Civic address fields are DATA only — they are not an E911
/// registration (CM-30 owns that registry, per DID) and no
/// carrier or ALI database ever sees them from here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    /// Short site code as tenant-supplied data (e.g. "ORL").
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub address_line: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    /// Per-site attendant (row CM-24: "per-site attendants"):
    /// a CM-2 attendant id BY REFERENCE. The attendant registry
    /// lives in `il-receptionist-service`; this field is a ref,
    /// never a copy, and its existence is not verified here.
    #[serde(default)]
    pub attendant_ref: Option<String>,
    /// Fixed UTC offset in minutes for this site's local time
    /// (per-site hours). IANA zones / DST are a named remainder.
    #[serde(default)]
    pub utc_offset_minutes: i32,
    /// Weekly open windows; empty = open at any time (subject
    /// to the holiday override) — the CM-3 schedule semantics.
    #[serde(default)]
    pub windows: Vec<DayWindow>,
    /// Holiday override dates, local "YYYY-MM-DD": closed all
    /// day.
    #[serde(default)]
    pub holidays: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl SiteRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "code": self.code,
            "address_line": self.address_line,
            "city": self.city,
            "region": self.region,
            "postal_code": self.postal_code,
            "country": self.country,
            "attendant_ref": self.attendant_ref,
            "attendant_registry": "external_il_receptionist_service_ref_only",
            "utc_offset_minutes": self.utc_offset_minutes,
            "windows": self.windows.iter().map(|w| json!({ "weekday": w.weekday, "start_min": w.start_min, "end_min": w.end_min })).collect::<Vec<_>>(),
            "holidays": self.holidays,
            // Honesty stamps, on every payload: a site scopes
            // configuration data; nothing is provisioned,
            // routed, or sent to a carrier from here.
            "pbx_provisioning_seam": "not_wired",
            "carrier_seam": "not_wired",
            "routing_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// One site assignment (CM-24): a link from a site to an
/// EXISTING resource, by kind + reference. The resource itself
/// is never copied into the assignment; deleting the assignment
/// (or the site) never touches the resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteAssignmentRecord {
    pub id: String,
    pub tenant_id: String,
    pub site_id: String,
    /// Closed vocabulary — see [`parse_site_resource_kind`].
    pub resource_kind: String,
    /// The resource's own identity in its home store: queue id,
    /// DID, port-order id, user id, extension, or attendant ref.
    pub resource_ref: String,
    pub created_at: i64,
}

impl SiteAssignmentRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "site_id": self.site_id,
            "resource_kind": self.resource_kind,
            "resource_ref": self.resource_ref,
            "pbx_provisioning_seam": "not_wired",
            "carrier_seam": "not_wired",
            "created_at": self.created_at,
        })
    }
}

/// Site-assignable resource kinds (CM-24). Closed set.
pub fn parse_site_resource_kind(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "queue" | "call_queue" => Some("queue"),
        "number" | "did" => Some("number"),
        "port_order" | "portorder" => Some("port_order"),
        "user" => Some("user"),
        "extension" => Some("extension"),
        "attendant" => Some("attendant"),
        _ => None,
    }
}

/// Validate a site on save. Returns problem codes (empty =
/// valid). Location fields are data and are not
/// completeness-gated; name and the hours shape are.
pub fn validate_site(site: &SiteRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if site.name.trim().is_empty() {
        problems.push("empty_name".to_string());
    }
    if !(-720..=840).contains(&site.utc_offset_minutes) {
        problems.push("bad_utc_offset".to_string());
    }
    for w in &site.windows {
        if w.weekday > 6 {
            problems.push("bad_weekday".to_string());
        }
        if w.start_min >= w.end_min || w.end_min > 1440 {
            problems.push("bad_window".to_string());
        }
    }
    problems
}

/// Pure per-site hours evaluation (CM-24 "hours"): a holiday
/// date is closed all day; with no windows the site is open at
/// any time; otherwise the local minute of day must fall inside
/// a window for the local weekday. Same semantics as CM-3's
/// [`AnsweringRuleRecord::time_matches`], over the site's own
/// fixed UTC offset.
pub fn site_is_open(site: &SiteRecord, at_unix: i64) -> bool {
    let local = at_unix + (site.utc_offset_minutes as i64) * 60;
    let days = local.div_euclid(86_400);
    if site.holidays.iter().any(|h| h == &civil_date(days)) {
        return false;
    }
    if site.windows.is_empty() {
        return true;
    }
    let secs = local.rem_euclid(86_400);
    let minute_of_day = (secs / 60) as u16;
    // 1970-01-01 was a Thursday; weekday 0=Monday .. 6=Sunday.
    let weekday = (days + 3).rem_euclid(7) as u8;
    site.windows
        .iter()
        .any(|w| w.weekday == weekday && w.start_min <= minute_of_day && minute_of_day < w.end_min)
}

/// Pure view (CM-24): a site's assignments, in creation order.
pub fn assignments_for_site(
    assignments: &[SiteAssignmentRecord],
    tenant_id: &str,
    site_id: &str,
) -> Vec<SiteAssignmentRecord> {
    assignments
        .iter()
        .filter(|a| a.tenant_id == tenant_id && a.site_id == site_id)
        .cloned()
        .collect()
}

/// Pure reverse view (CM-24): the site ids a resource is
/// scoped to, in assignment creation order. A resource may be
/// scoped to more than one site — assignment is a scoping link,
/// not ownership.
pub fn sites_for_resource(
    assignments: &[SiteAssignmentRecord],
    tenant_id: &str,
    resource_kind: &str,
    resource_ref: &str,
) -> Vec<String> {
    assignments
        .iter()
        .filter(|a| {
            a.tenant_id == tenant_id && a.resource_kind == resource_kind && a.resource_ref == resource_ref
        })
        .map(|a| a.site_id.clone())
        .collect()
}

/// Existence of an assignable resource in the tenant's own
/// records (CM-24). Returns `None` for `attendant`: the CM-2
/// attendant registry lives in `il-receptionist-service`, so
/// existence is unverifiable in this store and the assignment
/// is recorded by reference only — never claimed verified.
/// `Some(false)` for a local kind with no such resource is the
/// typed-404 case at the handler.
fn site_resource_exists(s: &Store, tenant_id: &str, kind: &str, resource_ref: &str) -> Option<bool> {
    let exists = match kind {
        "queue" => s.call_queues.iter().any(|q| q.tenant_id == tenant_id && q.id == resource_ref),
        "number" => s.numbers.iter().any(|n| n.tenant_id == tenant_id && n.did == resource_ref),
        "port_order" => {
            s.port_orders.iter().any(|r| r.tenant_id == tenant_id && r.id == resource_ref)
        }
        "user" => {
            s.answering_rules.iter().any(|r| r.tenant_id == tenant_id && r.user_id == resource_ref)
                || s.call_queues.iter().any(|q| {
                    q.tenant_id == tenant_id && q.members.iter().any(|m| m.member_id == resource_ref)
                })
        }
        "extension" => {
            s.extension_states
                .iter()
                .any(|st| st.tenant_id == tenant_id && st.extension == resource_ref)
                || s.voicemail_boxes.iter().any(|b| {
                    b.tenant_id == tenant_id && b.served_extensions().iter().any(|e| e == resource_ref)
                })
        }
        _ => return None,
    };
    Some(exists)
}

fn tenant_scoped_site(s: &Store, id: &str, tenant: &str) -> Option<SiteRecord> {
    s.sites.iter().find(|r| r.id == id && r.tenant_id == tenant).cloned()
}

#[derive(Deserialize)]
struct SiteRequest {
    tenant: String,
    name: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    address_line: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    postal_code: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    attendant_ref: Option<String>,
    #[serde(default)]
    utc_offset_minutes: i32,
    #[serde(default)]
    windows: Vec<DayWindow>,
    #[serde(default)]
    holidays: Vec<String>,
}

fn site_from_req(req: &SiteRequest, existing: Option<&SiteRecord>, new_id: String, at: i64) -> SiteRecord {
    SiteRecord {
        id: existing.map(|e| e.id.clone()).unwrap_or(new_id),
        tenant_id: existing.map(|e| e.tenant_id.clone()).unwrap_or_else(|| req.tenant.clone()),
        name: req.name.clone(),
        code: req.code.clone(),
        address_line: req.address_line.clone(),
        city: req.city.clone(),
        region: req.region.clone(),
        postal_code: req.postal_code.clone(),
        country: req.country.clone(),
        attendant_ref: req.attendant_ref.clone(),
        utc_offset_minutes: req.utc_offset_minutes,
        windows: req.windows.clone(),
        holidays: req.holidays.clone(),
        created_at: existing.map(|e| e.created_at).unwrap_or(at),
        updated_at: at,
    }
}

fn invalid_site_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("site invalid: {}", problems.join(", ")),
            "code": "invalid_site",
            "details": problems,
        }),
    )
}

/// Create a site (CM-24) for a tenant.
fn create_site(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: SiteRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let probe = site_from_req(&req, None, "probe".to_string(), 0);
    let problems = validate_site(&probe);
    if !problems.is_empty() {
        return invalid_site_response(&problems);
    }
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("site");
        let rec = site_from_req(&req, None, id, now);
        body = rec.json();
        s.sites.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "created", "site", body["id"].as_str().unwrap_or(""), None, Some(body.clone()));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn get_site(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| match tenant_scoped_site(s, id, &tenant) {
        Some(r) => Response::json(200, r.json()),
        None => typed_response(404, "site_not_found", "site not found"),
    })
}

/// List sites (CM-24): by tenant only — sites never leak
/// across tenants.
fn list_sites(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let items: Vec<Value> =
            s.sites.iter().filter(|r| r.tenant_id == tenant).map(|r| r.json()).collect();
        Response::json(200, json!(items))
    })
}

fn update_site(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: SiteRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_site(s, id, &req.tenant));
    let existing = match existing {
        Some(r) => r,
        None => return typed_response(404, "site_not_found", "site not found"),
    };
    let rec = site_from_req(&req, Some(&existing), existing.id.clone(), now_unix());
    let problems = validate_site(&rec);
    if !problems.is_empty() {
        return invalid_site_response(&problems);
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.sites.iter_mut().find(|r| r.id == id && r.tenant_id == req.tenant) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "updated", "site", id, Some(existing.json()), Some(body.clone()));
            Response::json(200, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

/// Delete a site (CM-24): removes ONLY the site record and its
/// assignment links. The referenced resources (queues, numbers,
/// port orders, users, extensions) are NOT deleted — a site is
/// a scoping layer, not an owner.
fn delete_site(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let existing = store.read(|s| tenant_scoped_site(s, id, &tenant));
    let mut removed_assignments = 0usize;
    let result = store.mutate(|s| {
        let before = s.sites.len();
        s.sites.retain(|r| !(r.id == id && r.tenant_id == tenant));
        if s.sites.len() == before {
            return Err(PlatformError::not_found("site not found"));
        }
        let ab = s.site_assignments.len();
        s.site_assignments.retain(|a| !(a.site_id == id && a.tenant_id == tenant));
        removed_assignments = ab - s.site_assignments.len();
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &tenant, &actor, "deleted", "site", id, existing.map(|r| r.json()), None);
            Response::json(
                200,
                json!({ "deleted": id, "removed_assignments": removed_assignments, "resources_deleted": 0 }),
            )
        }
        Err(e) if e.status == 404 => typed_response(404, "site_not_found", "site not found"),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct AssignResourceRequest {
    tenant: String,
    resource_kind: String,
    resource_ref: String,
}

/// Assign an existing resource to a site, by reference (CM-24).
/// Local kinds are existence-checked against the tenant's own
/// stores; `attendant` is recorded by reference only (its
/// registry is external — see the section header).
fn assign_site_resource(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    site_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AssignResourceRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let kind = match parse_site_resource_kind(&req.resource_kind) {
        Some(k) => k,
        None => {
            return typed_response(
                400,
                "bad_resource_kind",
                "resource_kind must be queue, number, port_order, user, extension, or attendant",
            )
        }
    };
    if req.resource_ref.trim().is_empty() {
        return typed_response(400, "bad_request", "resource_ref is required");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if tenant_scoped_site(s, site_id, &req.tenant).is_none() {
            status = 404;
            return Ok(());
        }
        match site_resource_exists(s, &req.tenant, kind, &req.resource_ref) {
            Some(false) => {
                status = 404;
                return Ok(());
            }
            _ => {}
        }
        if s.site_assignments.iter().any(|a| {
            a.tenant_id == req.tenant && a.site_id == site_id && a.resource_kind == kind && a.resource_ref == req.resource_ref
        }) {
            status = 409;
            return Ok(());
        }
        let id = s.next_id("siteassign");
        let rec = SiteAssignmentRecord {
            id,
            tenant_id: req.tenant.clone(),
            site_id: site_id.to_string(),
            resource_kind: kind.to_string(),
            resource_ref: req.resource_ref.clone(),
            created_at: now,
        };
        let mut v = rec.json();
        v["existence"] = if kind == "attendant" {
            json!("not_verified_external_registry")
        } else {
            json!("verified_in_tenant_store")
        };
        body = v;
        s.site_assignments.push(rec);
        Ok(())
    });
    match result {
        Ok(()) if status == 404 && body.is_null() => {
            // Distinguish site-missing from resource-missing by
            // re-reading: the site check ran first in the closure.
            let site_exists = store.read(|s| tenant_scoped_site(s, site_id, &req.tenant).is_some());
            if site_exists {
                typed_response(404, "resource_not_found", "resource not found in this tenant's stores")
            } else {
                typed_response(404, "site_not_found", "site not found")
            }
        }
        Ok(()) if status == 409 => typed_response(
            409,
            "already_assigned",
            "resource is already assigned to this site",
        ),
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

/// List a site's assignments (CM-24), optionally filtered by
/// resource kind.
fn list_site_assignments(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    site_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let kind_filter = query_param(&request.query, "resource_kind");
    store.read(|s| {
        if tenant_scoped_site(s, site_id, &tenant).is_none() {
            return typed_response(404, "site_not_found", "site not found");
        }
        let items: Vec<Value> = assignments_for_site(&s.site_assignments, &tenant, site_id)
            .iter()
            .filter(|a| {
                kind_filter.as_deref().map_or(true, |k| {
                    parse_site_resource_kind(k).map_or(false, |pk| a.resource_kind == pk)
                })
            })
            .map(|a| a.json())
            .collect();
        Response::json(200, json!(items))
    })
}

/// Unassign (CM-24): removes ONLY the assignment link; the
/// resource itself is untouched.
fn unassign_site_resource(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
    site_id: &str,
    assignment_id: &str,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let result = store.mutate(|s| {
        if tenant_scoped_site(s, site_id, &tenant).is_none() {
            return Err(PlatformError::not_found("site not found"));
        }
        let before = s.site_assignments.len();
        s.site_assignments.retain(|a| {
            !(a.id == assignment_id && a.site_id == site_id && a.tenant_id == tenant)
        });
        if s.site_assignments.len() == before {
            return Err(PlatformError::not_found("assignment not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": assignment_id, "resources_deleted": 0 })),
        Err(e) if e.status == 404 => {
            let site_exists = store.read(|s| tenant_scoped_site(s, site_id, &tenant).is_some());
            if site_exists {
                typed_response(404, "assignment_not_found", "assignment not found")
            } else {
                typed_response(404, "site_not_found", "site not found")
            }
        }
        Err(e) => Response::from_error(&e),
    }
}

/// Site-scoped view (CM-24): the site plus its assigned
/// resources, resolved against their home stores where the
/// store is local (queues / numbers / port orders are returned
/// as their own records); user / extension / attendant
/// assignments are returned as references, which is all a
/// scoping layer holds for them.
fn get_site_view(store: &Shared, config: &TelephonyConfig, request: &Request, site_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    store.read(|s| {
        let site = match tenant_scoped_site(s, site_id, &tenant) {
            Some(r) => r,
            None => return typed_response(404, "site_not_found", "site not found"),
        };
        let assignments = assignments_for_site(&s.site_assignments, &tenant, site_id);
        let mut queues: Vec<Value> = Vec::new();
        let mut numbers: Vec<Value> = Vec::new();
        let mut port_orders: Vec<Value> = Vec::new();
        let mut users: Vec<Value> = Vec::new();
        let mut extensions: Vec<Value> = Vec::new();
        let mut attendants: Vec<Value> = Vec::new();
        for a in &assignments {
            match a.resource_kind.as_str() {
                "queue" => {
                    if let Some(q) = tenant_scoped_queue(s, &a.resource_ref, &tenant) {
                        queues.push(q.json());
                    }
                }
                "number" => {
                    if let Some(n) = s.numbers.iter().find(|n| n.tenant_id == tenant && n.did == a.resource_ref) {
                        numbers.push(n.json());
                    }
                }
                "port_order" => {
                    if let Some(r) = tenant_scoped_port_order(s, &a.resource_ref, &tenant) {
                        port_orders.push(r.json());
                    }
                }
                "user" => users.push(json!(a.resource_ref)),
                "extension" => extensions.push(json!(a.resource_ref)),
                "attendant" => attendants.push(json!(a.resource_ref)),
                _ => {}
            }
        }
        Response::json(
            200,
            json!({
                "site": site.json(),
                "assignments": assignments.iter().map(|a| a.json()).collect::<Vec<_>>(),
                "resources": {
                    "queues": queues,
                    "numbers": numbers,
                    "port_orders": port_orders,
                    "users": users,
                    "extensions": extensions,
                    "attendants": attendants,
                },
                "assignment_count": assignments.len(),
                "pbx_provisioning_seam": "not_wired",
                "carrier_seam": "not_wired",
                "routing_seam": "not_wired",
            }),
        )
    })
}

/// Reverse query (CM-24): the assignments (and therefore the
/// sites) for one resource, by tenant + kind + ref.
fn list_site_assignments_for_resource(
    store: &Shared,
    config: &TelephonyConfig,
    request: &Request,
) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let kind_raw = query_param(&request.query, "resource_kind").unwrap_or_default();
    let kind = match parse_site_resource_kind(&kind_raw) {
        Some(k) => k,
        None => {
            return typed_response(
                400,
                "bad_resource_kind",
                "resource_kind must be queue, number, port_order, user, extension, or attendant",
            )
        }
    };
    let resource_ref = match query_param(&request.query, "resource_ref") {
        Some(r) if !r.is_empty() => r,
        _ => return typed_response(400, "bad_request", "a resource_ref query parameter is required"),
    };
    store.read(|s| {
        let site_ids = sites_for_resource(&s.site_assignments, &tenant, kind, &resource_ref);
        let items: Vec<Value> = s
            .site_assignments
            .iter()
            .filter(|a| a.tenant_id == tenant && a.resource_kind == kind && a.resource_ref == resource_ref)
            .map(|a| a.json())
            .collect();
        Response::json(200, json!({ "site_ids": site_ids, "assignments": items }))
    })
}

/// Location-based routing DECISION (CM-24): given a DID, the
/// site it is scoped to, that site's attendant ref, and whether
/// the site's stated hours are open at `at` (default: now) —
/// derived purely from assignment data + [`site_is_open`]. No
/// call is routed: `routing_seam` is `not_wired` and the
/// decision is data only.
fn site_route_lookup(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => t,
        _ => return typed_response(400, "bad_request", "a tenant query parameter is required"),
    };
    let number = match query_param(&request.query, "number") {
        Some(n) if !n.is_empty() => n,
        _ => return typed_response(400, "bad_request", "a number query parameter is required"),
    };
    let at: i64 = query_param(&request.query, "at")
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(now_unix);
    store.read(|s| {
        let site_ids = sites_for_resource(&s.site_assignments, &tenant, "number", &number);
        let site = site_ids.first().and_then(|id| tenant_scoped_site(s, id, &tenant));
        match site {
            Some(site) => Response::json(
                200,
                json!({
                    "found": true,
                    "number": number,
                    "tenant_id": tenant,
                    "site": site.json(),
                    "site_id": site.id,
                    "attendant_ref": site.attendant_ref,
                    "site_open": site_is_open(&site, at),
                    "evaluated_at": at,
                    "decision": "data_only_no_routing_executed",
                    "routing_seam": "not_wired",
                    "pbx_provisioning_seam": "not_wired",
                    "carrier_seam": "not_wired",
                }),
            ),
            None => typed_response(
                404,
                "site_not_found_for_number",
                "number is not assigned to any site for this tenant",
            ),
        }
    })
}



// ---------------------------------------------------------------------------
// CM-27 — live monitoring (lane L-94)
// ---------------------------------------------------------------------------
//
// Spec row CM-27 as written: "**Live monitoring**: queue
// wallboards, supervisor call monitor / whisper / barge,
// device-status alerts | Comms core live-state feed to the
// console (CM-25); monitor modes are policy-gated per tenant |
// CUSTOM (extension)".
//
// CM-25 (the comms admin console) is a SEPARATE row (built by
// lane L-100 as its own section below): what this row names
// from this service is the
// live-state FEED the console consumes. That feed is an API
// payload (`GET /api/v1/live-feed`, plus the wallboard reads),
// derived PURELY from records this service already holds —
// CM-3 anchored calls, CM-5 queues / queue entries / reported
// member states, and CM-10 reported extension states. There is
// no invented real-time transport: every feed payload is a
// snapshot stamped `freshness:
// "snapshot_from_stored_records"` and `transport_seam:
// "not_wired"` — a streaming transport is a named seam, never
// claimed.
//
// Supervisor monitor / whisper / barge are POLICY-GATED
// CONTROL RECORDS. A per-tenant monitoring policy
// (`/api/v1/monitoring-policies`) states, as DATA, which modes
// are enabled and which supervisor ids may use them (an empty
// allowed list = any supervisor actor, tenant-wide, for an
// enabled mode; no policy at all = every mode disabled, the
// default). A monitor session (`/api/v1/monitor-sessions`) is a
// record over an existing Active anchored call in the tenant.
// HONESTY CORE: no media plane exists in this service — every
// session carries `"media_seam": "not_wired"` and
// `audio_heard: false`, `whisper_delivered: false`,
// `call_joined: false`. A monitor record NEVER claims audio
// was heard, a whisper was delivered, or a call was joined.
// Attempts to use a tenant-disabled mode, or a mode by a
// supervisor the policy does not allow, are typed errors
// (403 `monitor_mode_disabled` / `supervisor_not_allowed`).
//
// Device-status alerts are DERIVED records: the pure
// [`device_alert_candidates`] derivation over the CM-10
// reported-state HISTORY (every accepted report, in arrival
// order) yields an alert candidate exactly when a device
// TRANSITIONS into `Unavailable` (the reported state the
// CM-10 vocabulary maps "offline" / "unregistered" onto) —
// a first `Unavailable` report, or one that follows any
// other reported state. `POST /api/v1/device-alerts/derive`
// materializes candidates as persisted alert records,
// idempotently per tenant + extension + alert kind +
// reported-state instant + offline-episode index
// (`source_occurrence`: the 1-based count of the device's
// transitions into `Unavailable` in its stored history).
// The episode index is the identity's distinctness source
// (lane L-113): an offline -> recover -> offline flap whose
// reports all fall in the SAME second still materializes
// one alert per transition, because the episodes differ in
// index even though their instants are equal — while
// re-deriving over the same stored history reproduces the
// same identities and creates no duplicates. No wall-clock
// sub-second time enters the identity; timestamps stay
// second-resolution by design and serve as provenance.
// Alerts carry acknowledgement state (Open -> Acknowledged)
// and are NEVER pushed anywhere: every alert payload
// carries `delivery_seam: "not_wired"` and
// `delivery_state: "not_delivered"`.

/// Closed monitor-mode vocabulary (CM-27).
pub fn parse_monitor_mode(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "monitor" | "listen" => Some("monitor"),
        "whisper" => Some("whisper"),
        "barge" | "barge_in" => Some("barge"),
        _ => None,
    }
}

/// Per-tenant monitoring policy (CM-27): which supervisor
/// monitor modes are enabled, and who may use them — as DATA.
/// No policy stored for a tenant means every mode is disabled
/// (see [`default_monitoring_policy`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitoringPolicyRecord {
    pub tenant_id: String,
    #[serde(default)]
    pub monitor_enabled: bool,
    #[serde(default)]
    pub whisper_enabled: bool,
    #[serde(default)]
    pub barge_enabled: bool,
    /// Supervisor ids allowed to use enabled modes. Empty =
    /// any supervisor actor in the tenant (tenant-wide enable).
    #[serde(default)]
    pub allowed_supervisors: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl MonitoringPolicyRecord {
    fn json(&self) -> Value {
        json!({
            "tenant_id": self.tenant_id,
            "monitor_enabled": self.monitor_enabled,
            "whisper_enabled": self.whisper_enabled,
            "barge_enabled": self.barge_enabled,
            "allowed_supervisors": self.allowed_supervisors,
            "is_default": false,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }

    pub fn mode_enabled(&self, mode: &str) -> bool {
        match mode {
            "monitor" => self.monitor_enabled,
            "whisper" => self.whisper_enabled,
            "barge" => self.barge_enabled,
            _ => false,
        }
    }
}

/// The default policy for a tenant with none stored: every
/// mode disabled, nobody listed. Monitor attempts under the
/// default are typed errors, never silently permitted.
pub fn default_monitoring_policy(tenant_id: &str) -> MonitoringPolicyRecord {
    MonitoringPolicyRecord {
        tenant_id: tenant_id.to_string(),
        monitor_enabled: false,
        whisper_enabled: false,
        barge_enabled: false,
        allowed_supervisors: Vec::new(),
        created_at: 0,
        updated_at: 0,
    }
}

/// Pure policy gate (CM-27): `Ok(())` iff the tenant's policy
/// enables `mode` AND (`allowed_supervisors` is empty OR names
/// `supervisor_id`). Typed error codes otherwise:
/// `monitor_mode_disabled` (no policy, or the mode is off) and
/// `supervisor_not_allowed`.
pub fn check_monitor_permission(
    policy: Option<&MonitoringPolicyRecord>,
    mode: &str,
    supervisor_id: &str,
) -> Result<(), &'static str> {
    let policy = match policy {
        Some(p) => p,
        None => return Err("monitor_mode_disabled"),
    };
    if !policy.mode_enabled(mode) {
        return Err("monitor_mode_disabled");
    }
    if !policy.allowed_supervisors.is_empty()
        && !policy.allowed_supervisors.iter().any(|s| s == supervisor_id)
    {
        return Err("supervisor_not_allowed");
    }
    Ok(())
}

/// One supervisor monitor session (CM-27): a control-plane
/// record over an anchored call. States: "Active" | "Ended".
/// The media seam is NOT wired — no audio is heard, whispered,
/// or joined through this record, ever (see section header).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorSessionRecord {
    pub id: String,
    pub tenant_id: String,
    pub call_id: String,
    pub supervisor_id: String,
    /// "monitor" | "whisper" | "barge" ([`parse_monitor_mode`]).
    pub mode: String,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub ended_at: Option<i64>,
}

impl MonitorSessionRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "call_id": self.call_id,
            "supervisor_id": self.supervisor_id,
            "mode": self.mode,
            "state": self.state,
            // Honesty stamps: no media plane exists, so no
            // audio was heard, no whisper was delivered, and
            // no call was joined by this record.
            "audio_heard": false,
            "whisper_delivered": false,
            "call_joined": false,
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "ended_at": self.ended_at,
        })
    }

    pub fn apply_end(&mut self, at: i64) -> Result<(), &'static str> {
        if self.state == "Ended" {
            return Err("monitor_session_ended");
        }
        self.state = "Ended".to_string();
        self.ended_at = Some(at);
        self.updated_at = at;
        Ok(())
    }
}

fn tenant_scoped_monitor_session(s: &Store, id: &str, tenant: &str) -> Option<MonitorSessionRecord> {
    s.monitor_sessions.iter().find(|r| r.id == id && r.tenant_id == tenant).cloned()
}

fn tenant_monitoring_policy(s: &Store, tenant: &str) -> Option<MonitoringPolicyRecord> {
    s.monitoring_policies.iter().find(|p| p.tenant_id == tenant).cloned()
}

/// One waiting caller on a queue wallboard (CM-27), derived
/// from a CM-5 queue entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WallboardWaitingEntry {
    pub entry_id: String,
    pub caller: String,
    #[serde(default)]
    pub call_id: Option<String>,
    pub position: usize,
    pub enqueued_at: i64,
    pub wait_secs: i64,
    pub estimated_wait_secs: Option<u64>,
}

/// One member row on a queue wallboard (CM-27), from the
/// queue's CM-5 member list plus its reported member state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WallboardMember {
    pub member_id: String,
    pub address: String,
    /// True only when a member state was REPORTED for this
    /// member — absence of a report is never read as available.
    pub reported: bool,
    pub available: bool,
    #[serde(default)]
    pub last_call_completed_at: Option<i64>,
}

/// A queue wallboard (CM-27): a PURE derivation over one CM-5
/// queue, its waiting entries, its reported member states, and
/// the tenant's anchored calls. Nothing here is measured live:
/// waits are `at - enqueued_at` over stored records and the
/// estimated wait reuses the CM-5 pure estimator over STATED
/// queue data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueWallboard {
    pub queue_id: String,
    pub queue_name: String,
    pub tenant_id: String,
    pub waiting_count: usize,
    pub longest_wait_secs: Option<i64>,
    pub available_member_count: usize,
    pub total_member_count: usize,
    /// Waiting entries whose `call_id` references a non-Ended
    /// anchored call in this tenant.
    pub linked_active_call_count: usize,
    pub members: Vec<WallboardMember>,
    pub waiting: Vec<WallboardWaitingEntry>,
}

impl QueueWallboard {
    fn json(&self) -> Value {
        json!({
            "queue_id": self.queue_id,
            "queue_name": self.queue_name,
            "tenant_id": self.tenant_id,
            "waiting_count": self.waiting_count,
            "longest_wait_secs": self.longest_wait_secs,
            "available_member_count": self.available_member_count,
            "total_member_count": self.total_member_count,
            "linked_active_call_count": self.linked_active_call_count,
            "members": self.members.iter().map(|m| json!({
                "member_id": m.member_id, "address": m.address,
                "reported": m.reported, "available": m.available,
                "last_call_completed_at": m.last_call_completed_at,
            })).collect::<Vec<_>>(),
            "waiting": self.waiting.iter().map(|w| json!({
                "entry_id": w.entry_id, "caller": w.caller, "call_id": w.call_id,
                "position": w.position, "enqueued_at": w.enqueued_at,
                "wait_secs": w.wait_secs, "estimated_wait_secs": w.estimated_wait_secs,
            })).collect::<Vec<_>>(),
            "derived_from": ["call_queues", "queue_entries", "queue_member_states", "anchored_calls"],
            "freshness": "snapshot_from_stored_records",
            "transport_seam": "not_wired",
            "media_seam": "not_wired",
        })
    }
}

/// Pure wallboard derivation (CM-27) for one queue at `at_unix`.
pub fn build_queue_wallboard(
    queue: &CallQueueRecord,
    entries: &[QueueEntryRecord],
    member_states: &[QueueMemberStateRecord],
    calls: &[AnchoredCallRecord],
    at_unix: i64,
) -> QueueWallboard {
    let members: Vec<WallboardMember> = queue
        .members
        .iter()
        .map(|m| {
            let st = member_states.iter().find(|s| {
                s.tenant_id == queue.tenant_id && s.queue_id == queue.id && s.member_id == m.member_id
            });
            WallboardMember {
                member_id: m.member_id.clone(),
                address: m.address.clone(),
                reported: st.is_some(),
                available: st.map(|s| s.available).unwrap_or(false),
                last_call_completed_at: st.and_then(|s| s.last_call_completed_at),
            }
        })
        .collect();
    let available_member_count = members.iter().filter(|m| m.available).count();
    let waiting_sorted: Vec<&QueueEntryRecord> = waiting_entries_sorted(entries, &queue.id)
        .into_iter()
        .filter(|e| e.tenant_id == queue.tenant_id)
        .collect();
    let waiting: Vec<WallboardWaitingEntry> = waiting_sorted
        .iter()
        .enumerate()
        .map(|(i, e)| WallboardWaitingEntry {
            entry_id: e.id.clone(),
            caller: e.caller.clone(),
            call_id: e.call_id.clone(),
            position: i + 1,
            enqueued_at: e.enqueued_at,
            wait_secs: (at_unix - e.enqueued_at).max(0),
            estimated_wait_secs: estimated_wait_secs(queue, i + 1, available_member_count),
        })
        .collect();
    let longest_wait_secs = waiting.iter().map(|w| w.wait_secs).max();
    let linked_active_call_count = waiting_sorted
        .iter()
        .filter(|e| match &e.call_id {
            Some(cid) => calls
                .iter()
                .any(|c| c.tenant_id == queue.tenant_id && &c.id == cid && c.state != "Ended"),
            None => false,
        })
        .count();
    QueueWallboard {
        queue_id: queue.id.clone(),
        queue_name: queue.name.clone(),
        tenant_id: queue.tenant_id.clone(),
        waiting_count: waiting.len(),
        longest_wait_secs,
        available_member_count,
        total_member_count: members.len(),
        linked_active_call_count,
        members,
        waiting,
    }
}

/// The alert kind a reported extension state derives, if any
/// (CM-27). Only `Unavailable` — the CM-10 reported state that
/// "offline" / "unregistered" map onto — derives an alert.
/// Every other reported state derives none: an idle or busy
/// device is not an alert, and absence of a report is not
/// either (no report, no candidate).
pub fn alert_kind_for_reported_state(reported_state: &str) -> Option<&'static str> {
    match reported_state {
        "Unavailable" => Some("device_unavailable"),
        _ => None,
    }
}

/// One device-alert candidate (CM-27): the pure output of
/// deriving over one transition into `Unavailable` in a
/// device's ordered reported-state history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceAlertCandidate {
    pub extension: String,
    pub alert_kind: String,
    pub reported_state: String,
    /// The transitioning report's own `updated_at` —
    /// provenance for the report this alert derives from.
    /// Second-resolution by design; NOT sufficient identity
    /// on its own (see `source_occurrence`).
    pub source_updated_at: i64,
    /// The 1-based index of this offline episode within the
    /// device's stored report history for the tenant: the
    /// count of transitions into `Unavailable` up to and
    /// including this one (lane L-113). Together with tenant
    /// + extension + alert kind + `source_updated_at` this is
    /// the alert's idempotency identity. The index — never
    /// sub-second wall-clock time — is what keeps two
    /// transitions in the same second distinct, and it is a
    /// pure function of the stored history, so re-deriving
    /// over the same history reproduces the same identities.
    pub source_occurrence: u64,
}

/// Pure device-alert derivation (CM-27) over a tenant's CM-10
/// reported extension states IN REPORTED ORDER — the ordered
/// history of accepted reports (`Store::extension_state_reports`
/// at the endpoint; a current-state slice is the degenerate
/// one-report-per-device case). A candidate is emitted
/// exactly on a TRANSITION into an alerting state: a report
/// whose state derives an alert kind while the device's
/// previous report in the history (same tenant) was absent
/// or carried a different state. Consecutive repeats of
/// `Unavailable` with no intervening recovery are one
/// episode and yield one candidate; an intervening report
/// of any other state closes the episode, so the next
/// `Unavailable` report opens a new one with the next
/// `source_occurrence` — even at the same `updated_at`.
pub fn device_alert_candidates(
    reports: &[ExtensionStateRecord],
    tenant_id: &str,
) -> Vec<DeviceAlertCandidate> {
    // Per-extension walk state, in first-seen order:
    // (extension, previous reported state, episodes so far).
    let mut walk: Vec<(String, Option<String>, u64)> = Vec::new();
    let mut out: Vec<DeviceAlertCandidate> = Vec::new();
    for st in reports.iter().filter(|st| st.tenant_id == tenant_id) {
        let pos = match walk.iter().position(|(ext, _, _)| ext == &st.extension) {
            Some(p) => p,
            None => {
                walk.push((st.extension.clone(), None, 0));
                walk.len() - 1
            }
        };
        let previous = walk[pos].1.clone();
        if let Some(kind) = alert_kind_for_reported_state(&st.reported_state) {
            if previous.as_deref() != Some(st.reported_state.as_str()) {
                walk[pos].2 += 1;
                out.push(DeviceAlertCandidate {
                    extension: st.extension.clone(),
                    alert_kind: kind.to_string(),
                    reported_state: st.reported_state.clone(),
                    source_updated_at: st.updated_at,
                    source_occurrence: walk[pos].2,
                });
            }
        }
        walk[pos].1 = Some(st.reported_state.clone());
    }
    out
}

/// The ordered report history CM-27 derivation walks for one
/// tenant (lane L-113): the stored per-report history, plus —
/// for any device that has a current-state record but no
/// history entries (a store written before the history
/// existed) — that current record as the device's sole
/// report, so a pre-history device that is currently
/// `Unavailable` still derives its (single) alert.
fn alert_report_history(s: &Store, tenant: &str) -> Vec<ExtensionStateRecord> {
    let mut reports: Vec<ExtensionStateRecord> = s
        .extension_state_reports
        .iter()
        .filter(|r| r.tenant_id == tenant)
        .cloned()
        .collect();
    for st in s.extension_states.iter().filter(|st| st.tenant_id == tenant) {
        if !reports.iter().any(|r| r.extension == st.extension) {
            reports.push(st.clone());
        }
    }
    reports
}

/// One persisted device-status alert (CM-27), materialized
/// from a [`DeviceAlertCandidate`] by the derive endpoint.
/// States: "Open" | "Acknowledged". Alerts are records only —
/// never pushed: `delivery_seam` / `delivery_state` say so on
/// every payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAlertRecord {
    pub id: String,
    pub tenant_id: String,
    pub extension: String,
    pub alert_kind: String,
    pub reported_state: String,
    pub source_updated_at: i64,
    /// Offline-episode index of the transitioning report
    /// (lane L-113; see [`DeviceAlertCandidate`]). Part of
    /// the materialization identity. Records persisted
    /// before this field existed load as 0 (the legacy
    /// second-resolution identity) and are matched as
    /// episode 1 by the derive endpoint.
    #[serde(default)]
    pub source_occurrence: u64,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub acknowledged_at: Option<i64>,
    #[serde(default)]
    pub acknowledged_by: Option<String>,
}

impl DeviceAlertRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "extension": self.extension,
            "alert_kind": self.alert_kind,
            "reported_state": self.reported_state,
            "source_updated_at": self.source_updated_at,
            "source_occurrence": self.source_occurrence,
            "state": self.state,
            "derived_from": "reported_extension_state",
            "delivery_seam": "not_wired",
            "delivery_state": "not_delivered",
            "media_seam": "not_wired",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "acknowledged_at": self.acknowledged_at,
            "acknowledged_by": self.acknowledged_by,
        })
    }

    pub fn apply_acknowledge(&mut self, by: Option<String>, at: i64) -> Result<(), &'static str> {
        if self.state == "Acknowledged" {
            return Err("alert_already_acknowledged");
        }
        self.state = "Acknowledged".to_string();
        self.acknowledged_at = Some(at);
        self.acknowledged_by = by;
        self.updated_at = at;
        Ok(())
    }
}

fn tenant_scoped_device_alert(s: &Store, id: &str, tenant: &str) -> Option<DeviceAlertRecord> {
    s.device_alerts.iter().find(|r| r.id == id && r.tenant_id == tenant).cloned()
}

fn tenant_from_query(request: &Request) -> Result<String, Response> {
    match query_param(&request.query, "tenant") {
        Some(t) if !t.is_empty() => Ok(t),
        _ => Err(typed_response(400, "bad_request", "a tenant query parameter is required")),
    }
}

fn at_from_query(request: &Request) -> i64 {
    query_param(&request.query, "at").and_then(|v| v.parse().ok()).unwrap_or_else(now_unix)
}

/// Wallboards for every queue of a tenant (CM-27 feed part).
fn wallboards_for_tenant(s: &Store, tenant: &str, at: i64) -> Vec<Value> {
    s.call_queues
        .iter()
        .filter(|q| q.tenant_id == tenant)
        .map(|q| {
            build_queue_wallboard(q, &s.queue_entries, &s.queue_member_states, &s.anchored_calls, at)
                .json()
        })
        .collect()
}

fn list_live_wallboards(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let at = at_from_query(request);
    store.read(|s| {
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "generated_at": at,
                "wallboards": wallboards_for_tenant(s, &tenant, at),
                "freshness": "snapshot_from_stored_records",
                "transport_seam": "not_wired",
                "media_seam": "not_wired",
            }),
        )
    })
}

fn get_live_wallboard(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let at = at_from_query(request);
    store.read(|s| match tenant_scoped_queue(s, id, &tenant) {
        Some(q) => {
            let mut v = build_queue_wallboard(
                &q,
                &s.queue_entries,
                &s.queue_member_states,
                &s.anchored_calls,
                at,
            )
            .json();
            v["generated_at"] = json!(at);
            Response::json(200, v)
        }
        None => typed_response(404, "queue_not_found", "call queue not found"),
    })
}

/// The CM-27 live-state feed to the CM-25 console: one snapshot
/// payload over the tenant's stored records — wallboards, call
/// counts by state plus the non-ended call records, reported
/// extension states, persisted device alerts, the monitoring
/// policy, and active monitor sessions. A snapshot, not a
/// stream: `transport_seam` is `not_wired`.
fn get_live_feed(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let at = at_from_query(request);
    store.read(|s| {
        let tenant_calls: Vec<&AnchoredCallRecord> =
            s.anchored_calls.iter().filter(|c| c.tenant_id == tenant).collect();
        let mut by_state = serde_json::Map::new();
        for st in ["Ringing", "Active", "Parked", "Ended"] {
            by_state.insert(
                st.to_string(),
                json!(tenant_calls.iter().filter(|c| c.state == st).count()),
            );
        }
        let policy = tenant_monitoring_policy(s, &tenant);
        let policy_json = match &policy {
            Some(p) => p.json(),
            None => {
                let mut v = default_monitoring_policy(&tenant).json();
                v["is_default"] = json!(true);
                v
            }
        };
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "generated_at": at,
                "feed_kind": "live_state_snapshot",
                "console_ref": "CM-25",
                "freshness": "snapshot_from_stored_records",
                "transport_seam": "not_wired",
                "media_seam": "not_wired",
                "derived_from": ["anchored_calls", "call_queues", "queue_entries", "queue_member_states", "extension_states", "device_alerts", "monitoring_policies", "monitor_sessions"],
                "wallboards": wallboards_for_tenant(s, &tenant, at),
                "calls_by_state": Value::Object(by_state),
                "active_calls": tenant_calls.iter().filter(|c| c.state != "Ended").map(|c| c.json()).collect::<Vec<_>>(),
                "extension_states": s.extension_states.iter().filter(|st| st.tenant_id == tenant).map(|st| st.json()).collect::<Vec<_>>(),
                "device_alerts": s.device_alerts.iter().filter(|a| a.tenant_id == tenant).map(|a| a.json()).collect::<Vec<_>>(),
                "monitoring_policy": policy_json,
                "active_monitor_sessions": s.monitor_sessions.iter().filter(|r| r.tenant_id == tenant && r.state == "Active").map(|r| r.json()).collect::<Vec<_>>(),
            }),
        )
    })
}

#[derive(Deserialize)]
struct MonitoringPolicyRequest {
    tenant: String,
    #[serde(default)]
    monitor_enabled: bool,
    #[serde(default)]
    whisper_enabled: bool,
    #[serde(default)]
    barge_enabled: bool,
    #[serde(default)]
    allowed_supervisors: Vec<String>,
}

/// Upsert the tenant's monitoring policy (CM-27): one policy
/// per tenant; creating returns 201, replacing returns 200.
fn upsert_monitoring_policy(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: MonitoringPolicyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    if req.allowed_supervisors.iter().any(|s| s.trim().is_empty()) {
        return typed_response(400, "bad_request", "allowed_supervisors must not contain empty ids");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(slot) = s.monitoring_policies.iter_mut().find(|p| p.tenant_id == req.tenant) {
            slot.monitor_enabled = req.monitor_enabled;
            slot.whisper_enabled = req.whisper_enabled;
            slot.barge_enabled = req.barge_enabled;
            slot.allowed_supervisors = req.allowed_supervisors.clone();
            slot.updated_at = now;
            body = slot.json();
            status = 200;
        } else {
            let rec = MonitoringPolicyRecord {
                tenant_id: req.tenant.clone(),
                monitor_enabled: req.monitor_enabled,
                whisper_enabled: req.whisper_enabled,
                barge_enabled: req.barge_enabled,
                allowed_supervisors: req.allowed_supervisors.clone(),
                created_at: now,
                updated_at: now,
            };
            body = rec.json();
            s.monitoring_policies.push(rec);
        }
        push_audit(s, &req.tenant, &actor, "upserted", "monitoring_policy", &req.tenant, None, Some(body.clone()));
        Ok(())
    });
    match result {
        Ok(()) => Response::json(status, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_monitoring_policy(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_monitoring_policy(s, &tenant) {
        Some(p) => Response::json(200, p.json()),
        None => {
            let mut v = default_monitoring_policy(&tenant).json();
            v["is_default"] = json!(true);
            Response::json(200, v)
        }
    })
}

#[derive(Deserialize)]
struct CreateMonitorSessionRequest {
    tenant: String,
    call_id: String,
    supervisor_id: String,
    mode: String,
}

/// Create a monitor session (CM-27): policy-gated, over an
/// existing Active anchored call in the tenant. The record
/// claims NO audio (see section header).
fn create_monitor_session(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateMonitorSessionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.supervisor_id.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant and supervisor_id are required");
    }
    let mode = match parse_monitor_mode(&req.mode) {
        Some(m) => m,
        None => {
            return typed_response(400, "bad_monitor_mode", "mode must be monitor, whisper, or barge")
        }
    };
    let policy = store.read(|s| tenant_monitoring_policy(s, &req.tenant));
    if let Err(code) = check_monitor_permission(policy.as_ref(), mode, &req.supervisor_id) {
        let msg = if code == "supervisor_not_allowed" {
            "supervisor is not allowed to use this monitor mode for this tenant"
        } else {
            "monitor mode is not enabled by this tenant's monitoring policy"
        };
        return typed_response(403, code, msg);
    }
    let call = store.read(|s| tenant_scoped_call(s, &req.call_id, &req.tenant));
    let call = match call {
        Some(c) => c,
        None => return typed_response(404, "call_not_found", "anchored call not found"),
    };
    if call.state != "Active" {
        return typed_response(409, "call_not_active", "only an active anchored call can be monitored");
    }
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("monitor");
        let rec = MonitorSessionRecord {
            id,
            tenant_id: req.tenant.clone(),
            call_id: req.call_id.clone(),
            supervisor_id: req.supervisor_id.clone(),
            mode: mode.to_string(),
            state: "Active".to_string(),
            created_at: now,
            updated_at: now,
            ended_at: None,
        };
        body = rec.json();
        s.monitor_sessions.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_monitor_sessions(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let call_filter = query_param(&request.query, "call_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .monitor_sessions
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .filter(|r| call_filter.as_deref().map_or(true, |c| r.call_id == c))
            .map(|r| r.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_monitor_session(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_monitor_session(s, id, &tenant) {
        Some(r) => Response::json(200, r.json()),
        None => typed_response(404, "monitor_session_not_found", "monitor session not found"),
    })
}

fn end_monitor_session(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TenantOnlyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_monitor_session(s, id, &req.tenant));
    let mut rec = match existing {
        Some(r) => r,
        None => return typed_response(404, "monitor_session_not_found", "monitor session not found"),
    };
    if let Err(code) = rec.apply_end(now_unix()) {
        return typed_response(409, code, "monitor session is already ended");
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.monitor_sessions.iter_mut().find(|r| r.id == id && r.tenant_id == req.tenant) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Materialize device-alert records (CM-27) from the tenant's
/// stored reported-state history. Idempotent per tenant +
/// extension + alert kind + reported-state instant +
/// offline-episode index (`source_occurrence`, lane L-113):
/// re-deriving over the same history creates no duplicates,
/// while each distinct transition into `Unavailable` —
/// including a same-second offline-recover-offline flap —
/// materializes its own alert.
fn derive_device_alerts(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TenantOnlyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let now = now_unix();
    let mut created: Vec<Value> = Vec::new();
    let mut existing_count = 0usize;
    let result = store.mutate(|s| {
        let candidates = device_alert_candidates(&alert_report_history(s, &req.tenant), &req.tenant);
        for cand in candidates {
            let exists = s.device_alerts.iter().any(|a| {
                a.tenant_id == req.tenant
                    && a.extension == cand.extension
                    && a.alert_kind == cand.alert_kind
                    && a.source_updated_at == cand.source_updated_at
                    && (a.source_occurrence == cand.source_occurrence
                        // Legacy records (persisted before the
                        // episode index existed) carry 0 and are
                        // the materialization of episode 1 at
                        // their instant — never of a later one.
                        || (a.source_occurrence == 0 && cand.source_occurrence == 1))
            });
            if exists {
                existing_count += 1;
                continue;
            }
            let id = s.next_id("devalert");
            let rec = DeviceAlertRecord {
                id,
                tenant_id: req.tenant.clone(),
                extension: cand.extension,
                alert_kind: cand.alert_kind,
                reported_state: cand.reported_state,
                source_updated_at: cand.source_updated_at,
                source_occurrence: cand.source_occurrence,
                state: "Open".to_string(),
                created_at: now,
                updated_at: now,
                acknowledged_at: None,
                acknowledged_by: None,
            };
            created.push(rec.json());
            s.device_alerts.push(rec);
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(
            200,
            json!({
                "tenant_id": req.tenant,
                "created": created,
                "created_count": created.len(),
                "existing_count": existing_count,
                "delivery_seam": "not_wired",
                "delivery_state": "not_delivered",
            }),
        ),
        Err(e) => Response::from_error(&e),
    }
}

fn list_device_alerts(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let state_filter = query_param(&request.query, "state");
    store.read(|s| {
        let items: Vec<Value> = s
            .device_alerts
            .iter()
            .filter(|a| a.tenant_id == tenant)
            .filter(|a| state_filter.as_deref().map_or(true, |st| a.state.eq_ignore_ascii_case(st)))
            .map(|a| a.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_device_alert(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_device_alert(s, id, &tenant) {
        Some(a) => Response::json(200, a.json()),
        None => typed_response(404, "device_alert_not_found", "device alert not found"),
    })
}

#[derive(Deserialize)]
struct AcknowledgeAlertRequest {
    tenant: String,
    #[serde(default)]
    acknowledged_by: Option<String>,
}

fn acknowledge_device_alert(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: AcknowledgeAlertRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_device_alert(s, id, &req.tenant));
    let mut rec = match existing {
        Some(a) => a,
        None => return typed_response(404, "device_alert_not_found", "device alert not found"),
    };
    if let Err(code) = rec.apply_acknowledge(req.acknowledged_by.clone(), now_unix()) {
        return typed_response(409, code, "device alert is already acknowledged");
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.device_alerts.iter_mut().find(|a| a.id == id && a.tenant_id == req.tenant) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}


// ---------------------------------------------------------------------------
// CM-28 — integrations model: developer platform + app directory (lane L-95)
// ---------------------------------------------------------------------------
//
// Spec row CM-28 as written: "**Integrations model**: public
// developer platform (REST APIs, webhooks, embeddable widgets)
// + an app-directory model over it — the gallery structure
// (500+ integrations in the reference) applied to the suite;
// CRM-class connectors (Salesforce/HubSpot class) built on it |
// Suite platform APIs from the comms services; connector claims
// follow Q-37 (built + verified, never listed-as-integrated).
// The wallet's connector waves (W-24, I-1) consume this same
// platform discipline — RingCentral itself is a *reference*
// here, not a connector target | CUSTOM (extension)".
//
// Q-37 as written: "**A gallery listing is not an
// integration**: RingCentral's own gallery distinguishes its
// 300+ built integrations from listed partner apps; a connector
// counts as integrated only when it is built and verified
// against the third party's sandbox/production API. Unbuilt
// wishlist entries live in the wave plan (W-24–W-30), never in
// feature copy — the interoperability version of Q-35's claims
// discipline".
//
// This slice is bounded to the comms services, as the row
// scopes it ("Suite platform APIs from the comms services"):
// tenant-scoped directory entries, API credential records,
// webhook subscriptions + event records, and widget
// configuration records. The Q-37 discipline is the HONESTY
// CORE and is enforced by a pure transition rule
// ([`integration_transition`]): an entry is created in `draft`,
// may advance to `built`, and may reach `verified` ONLY from
// `built` AND with recorded verification evidence (an evidence
// string stored on the record). There is no live third-party
// system to verify against in this service, so verification is
// an evidence-record act — never auto-granted on creation, and
// the directory read shows every entry's honest state with
// `listed_as_integrated` true only for `verified` entries.
// CRM-class connectors (Salesforce/HubSpot class) are directory
// entries of kind `connector` in category `crm` under exactly
// this discipline — no connector is claimed built here beyond
// its recorded state.
//
// Webhooks: subscriptions name a target URL as DATA and event
// kinds from a closed vocabulary drawn from this service's real
// stored events (anchored calls, queue entries, voicemail
// messages, port orders). Event records are generated from
// stored service state by the pure
// [`webhook_event_candidates`] derivation and materialized by
// the generate endpoint. Delivery is a named seam: every event
// carries `delivery_seam: "not_wired"` and `delivery_state:
// "not_delivered"` — NO outbound HTTP is performed by this
// code for webhooks.
//
// API credentials: an app holds credential records as DATA — a
// label, a closed scope vocabulary, and a rate-limit posture
// (per-minute limit as data; enforcement is a named seam, not
// wired). The client supplies a credential REFERENCE (e.g. a
// vault handle); the service stores ONLY its SHA-256 hash
// (`il_platform::session_hash`) and never stores or returns
// the reference value itself, and secret material is never
// generated, stored in plaintext, or returned by this code.
//
// Embeddable widgets: modeled as directory entries of kind
// `widget` plus widget CONFIGURATION records only — no UI is
// rendered and no JS is emitted (`js_emitted: false`,
// `ui_emitted: false`, `rendering_seam: "not_wired"` on every
// payload).

/// Closed integration-entry kind vocabulary (CM-28).
pub fn parse_integration_kind(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "connector" => Some("connector"),
        "widget" => Some("widget"),
        "api_client" => Some("api_client"),
        _ => None,
    }
}

/// Closed gallery category vocabulary (CM-28): the reference
/// gallery's category taxonomy, applied to the suite.
pub fn parse_integration_category(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace(['-', ' '], "_").as_str() {
        "crm" => Some("crm"),
        "communications" => Some("communications"),
        "collaboration" => Some("collaboration"),
        "productivity" => Some("productivity"),
        "accounting" | "erp" | "accounting_erp" => Some("accounting"),
        "ecommerce" | "e_commerce" | "retail" => Some("ecommerce"),
        "automation" | "bots" | "automation_bots" => Some("automation"),
        "analytics" | "compliance" | "analytics_compliance" => Some("analytics"),
        "support" => Some("support"),
        "other" => Some("other"),
        _ => None,
    }
}

/// Closed verification-state vocabulary (CM-28 / Q-37).
pub fn parse_integration_state(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "draft" => Some("draft"),
        "built" => Some("built"),
        "verified" => Some("verified"),
        _ => None,
    }
}

/// Pure Q-37 transition rule (CM-28): `Ok(target)` iff the
/// move is legal. The gate that matters: `verified` is
/// reachable ONLY from `built` (a draft is not built — Q-37's
/// "built AND verified") AND only with recorded verification
/// evidence (a non-empty evidence string). Downgrades
/// (verified -> built / draft, built -> draft) are always
/// legal: losing verified status must never be blocked.
/// Error codes: `integration_not_built`,
/// `verification_evidence_required`,
/// `illegal_integration_transition`.
pub fn integration_transition(
    current: &str,
    target: &str,
    verification_evidence: Option<&str>,
) -> Result<&'static str, &'static str> {
    let target_static = match parse_integration_state(target) {
        Some(t) => t,
        None => return Err("illegal_integration_transition"),
    };
    match (current, target_static) {
        ("draft", "built") | ("built", "draft") | ("verified", "built") | ("verified", "draft") => {
            Ok(target_static)
        }
        ("draft", "verified") => Err("integration_not_built"),
        ("built", "verified") => {
            match verification_evidence {
                Some(e) if !e.trim().is_empty() => Ok(target_static),
                _ => Err("verification_evidence_required"),
            }
        }
        _ => Err("illegal_integration_transition"),
    }
}

/// One app-directory entry (CM-28). `verification_state` is
/// "draft" | "built" | "verified"; `listed_as_integrated` is
/// derived — true only in `verified` (Q-37).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrationAppRecord {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    /// "connector" | "widget" | "api_client".
    pub kind: String,
    /// Closed gallery category ([`parse_integration_category`]).
    pub category: String,
    /// Capabilities as DATA (free-text labels, non-empty,
    /// no duplicates).
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub verification_state: String,
    /// Recorded verification evidence — the act that, from
    /// `built`, permits the `verified` state (Q-37). Retained
    /// as history on downgrade; the state governs listing.
    #[serde(default)]
    pub verification_evidence: Option<String>,
    #[serde(default)]
    pub verified_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl IntegrationAppRecord {
    pub fn listed_as_integrated(&self) -> bool {
        self.verification_state == "verified"
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "kind": self.kind,
            "category": self.category,
            "capabilities": self.capabilities,
            "description": self.description,
            "verification_state": self.verification_state,
            "verification_evidence": self.verification_evidence,
            "verified_at": self.verified_at,
            // Q-37: a listing is not an integration. This flag
            // is true ONLY for a verified entry.
            "listed_as_integrated": self.listed_as_integrated(),
            "claims_rule": "Q-37",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }

    pub fn apply_transition(
        &mut self,
        target: &str,
        verification_evidence: Option<&str>,
        at: i64,
    ) -> Result<(), &'static str> {
        let target = integration_transition(&self.verification_state, target, verification_evidence)?;
        if target == "verified" {
            self.verification_evidence =
                verification_evidence.map(|e| e.trim().to_string());
            self.verified_at = Some(at);
        } else {
            self.verified_at = None;
        }
        self.verification_state = target.to_string();
        self.updated_at = at;
        Ok(())
    }
}

pub fn validate_integration_app(rec: &IntegrationAppRecord) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if rec.name.trim().is_empty() {
        problems.push("empty_name".to_string());
    }
    if parse_integration_kind(&rec.kind).is_none() {
        problems.push("bad_kind".to_string());
    }
    if parse_integration_category(&rec.category).is_none() {
        problems.push("bad_category".to_string());
    }
    if rec.capabilities.is_empty() {
        problems.push("empty_capabilities".to_string());
    }
    if rec.capabilities.iter().any(|c| c.trim().is_empty()) {
        problems.push("bad_capability".to_string());
    }
    let mut seen: Vec<&String> = Vec::new();
    for c in &rec.capabilities {
        if seen.contains(&c) {
            problems.push("duplicate_capability".to_string());
            break;
        }
        seen.push(c);
    }
    problems
}

fn invalid_integration_app_response(problems: &[String]) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("integration app invalid: {}", problems.join(", ")),
            "code": "invalid_integration_app",
            "details": problems,
        }),
    )
}

fn tenant_scoped_integration_app(s: &Store, id: &str, tenant: &str) -> Option<IntegrationAppRecord> {
    s.integration_apps.iter().find(|a| a.id == id && a.tenant_id == tenant).cloned()
}

/// Closed API scope vocabulary (CM-28 developer platform).
pub fn parse_api_scope(s: &str) -> Option<&'static str> {
    match s.trim() {
        "calls.read" => Some("calls.read"),
        "calls.write" => Some("calls.write"),
        "queues.read" => Some("queues.read"),
        "queues.write" => Some("queues.write"),
        "voicemail.read" => Some("voicemail.read"),
        "voicemail.write" => Some("voicemail.write"),
        "numbers.read" => Some("numbers.read"),
        "ports.read" => Some("ports.read"),
        "directory.read" => Some("directory.read"),
        "webhooks.manage" => Some("webhooks.manage"),
        "widgets.manage" => Some("widgets.manage"),
        _ => None,
    }
}

/// One API credential record (CM-28), held by an integration
/// app. DATA only: a label, closed-vocabulary scopes, and a
/// rate-limit posture. The credential reference supplied at
/// creation is stored ONLY as its SHA-256 hash
/// (`credential_ref_hash`); the reference value itself is
/// never persisted or returned, and no secret material is
/// generated, stored, or returned by this service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrationCredentialRecord {
    pub id: String,
    pub tenant_id: String,
    pub app_id: String,
    pub label: String,
    /// SHA-256 (`session_hash`) of the supplied credential
    /// reference — the ONLY form in which the reference is
    /// retained.
    pub credential_ref_hash: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Rate-limit posture as DATA (requests per minute).
    /// Enforcement is a named seam, not wired.
    pub rate_limit_per_minute: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl IntegrationCredentialRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "app_id": self.app_id,
            "label": self.label,
            // The reference is represented by hash only; no
            // credential reference value and no secret
            // material appears in any payload.
            "credential_ref_hash": self.credential_ref_hash,
            "credential_storage": "sha256_hash_of_reference_only",
            "secret_material": "never_generated_never_stored_never_returned",
            "scopes": self.scopes,
            "rate_limit": {
                "per_minute": self.rate_limit_per_minute,
                "enforcement_seam": "not_wired",
            },
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

fn tenant_scoped_credential(s: &Store, id: &str, tenant: &str) -> Option<IntegrationCredentialRecord> {
    s.integration_credentials.iter().find(|c| c.id == id && c.tenant_id == tenant).cloned()
}

/// Closed webhook event-kind vocabulary (CM-28), drawn from
/// this service's real stored events: anchored calls (CM-3),
/// queue entries (CM-5), voicemail messages (CM-6), and port
/// orders (CM-23).
pub fn parse_webhook_event_kind(s: &str) -> Option<&'static str> {
    match s.trim() {
        "call.recorded" => Some("call.recorded"),
        "queue.entry_recorded" => Some("queue.entry_recorded"),
        "voicemail.deposited" => Some("voicemail.deposited"),
        "port.status_recorded" => Some("port.status_recorded"),
        _ => None,
    }
}

/// One webhook subscription (CM-28): a target URL as DATA and
/// a closed set of event kinds. No delivery is performed —
/// see [`WebhookEventRecord`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookSubscriptionRecord {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub app_id: Option<String>,
    pub target_url: String,
    #[serde(default)]
    pub event_kinds: Vec<String>,
    #[serde(default = "default_true")]
    pub active: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl WebhookSubscriptionRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "app_id": self.app_id,
            "target_url": self.target_url,
            "event_kinds": self.event_kinds,
            "active": self.active,
            "delivery_seam": "not_wired",
            "delivery_state": "not_delivered",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

fn tenant_scoped_subscription(s: &Store, id: &str, tenant: &str) -> Option<WebhookSubscriptionRecord> {
    s.webhook_subscriptions.iter().find(|r| r.id == id && r.tenant_id == tenant).cloned()
}

/// One webhook event candidate (CM-28): the pure output of
/// deriving over one stored source record for one matching
/// subscription. `source_updated_at` is the idempotency key
/// component — re-deriving the same stored state creates no
/// duplicate event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebhookEventCandidate {
    pub subscription_id: String,
    pub event_kind: String,
    pub source_kind: String,
    pub source_id: String,
    pub source_state: String,
    pub source_updated_at: i64,
}

/// Pure webhook-event derivation (CM-28) over a tenant's
/// stored service state and its ACTIVE subscriptions. A
/// candidate exists exactly when a stored record's event kind
/// is in a subscription's event-kind list. No parallel event
/// system: the sources are the existing CM-3 / CM-5 / CM-6 /
/// CM-23 stores.
pub fn webhook_event_candidates(
    subscriptions: &[WebhookSubscriptionRecord],
    calls: &[AnchoredCallRecord],
    entries: &[QueueEntryRecord],
    messages: &[VoicemailMessageRecord],
    ports: &[PortOrderRecord],
    tenant_id: &str,
) -> Vec<WebhookEventCandidate> {
    let mut out: Vec<WebhookEventCandidate> = Vec::new();
    let mut push = |sub: &WebhookSubscriptionRecord, kind: &str, sk: &str, sid: &str, st: &str, at: i64| {
        if sub.event_kinds.iter().any(|k| k == kind) {
            out.push(WebhookEventCandidate {
                subscription_id: sub.id.clone(),
                event_kind: kind.to_string(),
                source_kind: sk.to_string(),
                source_id: sid.to_string(),
                source_state: st.to_string(),
                source_updated_at: at,
            });
        }
    };
    for sub in subscriptions.iter().filter(|s| s.tenant_id == tenant_id && s.active) {
        for c in calls.iter().filter(|c| c.tenant_id == tenant_id) {
            push(sub, "call.recorded", "anchored_call", &c.id, &c.state, c.updated_at);
        }
        for e in entries.iter().filter(|e| e.tenant_id == tenant_id) {
            push(sub, "queue.entry_recorded", "queue_entry", &e.id, &e.state, e.updated_at);
        }
        for m in messages.iter().filter(|m| m.tenant_id == tenant_id) {
            push(sub, "voicemail.deposited", "voicemail_message", &m.id, &m.state, m.updated_at);
        }
        for p in ports.iter().filter(|p| p.tenant_id == tenant_id) {
            push(sub, "port.status_recorded", "port_order", &p.id, &p.status, p.updated_at);
        }
    }
    out
}

/// One persisted webhook event record (CM-28), materialized
/// from a [`WebhookEventCandidate`] by the generate endpoint.
/// Delivery is a named seam — every record carries
/// `delivery_seam: "not_wired"` / `delivery_state:
/// "not_delivered"` and no outbound HTTP is performed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookEventRecord {
    pub id: String,
    pub tenant_id: String,
    pub subscription_id: String,
    pub event_kind: String,
    pub source_kind: String,
    pub source_id: String,
    pub source_state: String,
    pub source_updated_at: i64,
    /// The subscription's target URL, snapshotted as data.
    pub target_url: String,
    pub created_at: i64,
}

impl WebhookEventRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "subscription_id": self.subscription_id,
            "event_kind": self.event_kind,
            "source_kind": self.source_kind,
            "source_id": self.source_id,
            "payload": {
                "event_kind": self.event_kind,
                "source_kind": self.source_kind,
                "source_id": self.source_id,
                "source_state": self.source_state,
                "source_updated_at": self.source_updated_at,
            },
            "target_url": self.target_url,
            "delivery_seam": "not_wired",
            "delivery_state": "not_delivered",
            "created_at": self.created_at,
        })
    }
}

fn tenant_scoped_webhook_event(s: &Store, id: &str, tenant: &str) -> Option<WebhookEventRecord> {
    s.webhook_events.iter().find(|r| r.id == id && r.tenant_id == tenant).cloned()
}

/// Closed widget placement vocabulary (CM-28).
pub fn parse_widget_placement(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "call_popover" => Some("call_popover"),
        "queue_wallboard" => Some("queue_wallboard"),
        "voicemail_inbox" => Some("voicemail_inbox"),
        "admin_console" => Some("admin_console"),
        _ => None,
    }
}

/// One embeddable-widget CONFIGURATION record (CM-28), held by
/// a directory entry of kind `widget`. Configuration as data
/// only: no UI is rendered and no JS is emitted by this
/// service (`rendering_seam: "not_wired"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WidgetConfigRecord {
    pub id: String,
    pub tenant_id: String,
    pub app_id: String,
    pub placement: String,
    #[serde(default)]
    pub config: Value,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl WidgetConfigRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "app_id": self.app_id,
            "placement": self.placement,
            "config": self.config,
            "enabled": self.enabled,
            "rendering_seam": "not_wired",
            "js_emitted": false,
            "ui_emitted": false,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

fn tenant_scoped_widget_config(s: &Store, id: &str, tenant: &str) -> Option<WidgetConfigRecord> {
    s.widget_configs.iter().find(|r| r.id == id && r.tenant_id == tenant).cloned()
}

// --- CM-28 handlers ---------------------------------------------------------

#[derive(Deserialize)]
struct IntegrationAppRequest {
    tenant: String,
    name: String,
    kind: String,
    category: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    description: Option<String>,
    /// Creation state guard: an entry is created in `draft`
    /// ONLY (Q-37 — verification is never granted on
    /// creation). Supplying any other initial state is a
    /// typed refusal.
    #[serde(default)]
    verification_state: Option<String>,
}

fn integration_app_from_req(
    req: &IntegrationAppRequest,
    existing: Option<&IntegrationAppRecord>,
    id: String,
    now: i64,
) -> IntegrationAppRecord {
    IntegrationAppRecord {
        id,
        tenant_id: req.tenant.clone(),
        name: req.name.clone(),
        kind: parse_integration_kind(&req.kind).unwrap_or("").to_string(),
        category: parse_integration_category(&req.category).unwrap_or("").to_string(),
        capabilities: req.capabilities.clone(),
        description: req.description.clone(),
        verification_state: existing
            .map(|e| e.verification_state.clone())
            .unwrap_or_else(|| "draft".to_string()),
        verification_evidence: existing.and_then(|e| e.verification_evidence.clone()),
        verified_at: existing.and_then(|e| e.verified_at),
        created_at: existing.map(|e| e.created_at).unwrap_or(now),
        updated_at: now,
    }
}

fn create_integration_app(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: IntegrationAppRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    if let Some(st) = &req.verification_state {
        if parse_integration_state(st) != Some("draft") {
            return typed_response(
                400,
                "bad_initial_state",
                "an app-directory entry is created in draft only; verified requires built + recorded verification evidence (Q-37)",
            );
        }
    }
    let now = now_unix();
    let probe = integration_app_from_req(&req, None, "probe".to_string(), 0);
    let problems = validate_integration_app(&probe);
    if !problems.is_empty() {
        return invalid_integration_app_response(&problems);
    }
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("app");
        let rec = integration_app_from_req(&req, None, id, now);
        body = rec.json();
        s.integration_apps.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "created", "integration_app", body["id"].as_str().unwrap_or(""), None, Some(body.clone()));
            Response::json(201, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn list_integration_apps(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let state_filter = query_param(&request.query, "state");
    let category_filter = query_param(&request.query, "category");
    store.read(|s| {
        let items: Vec<Value> = s
            .integration_apps
            .iter()
            .filter(|a| a.tenant_id == tenant)
            .filter(|a| state_filter.as_deref().map_or(true, |st| a.verification_state.eq_ignore_ascii_case(st)))
            .filter(|a| category_filter.as_deref().map_or(true, |c| a.category.eq_ignore_ascii_case(c)))
            .map(|a| a.json())
            .collect();
        Response::json(200, json!(items))
    })
}

/// The app-directory read (CM-28): every entry of the tenant
/// with its HONEST verification state — the listing never
/// upgrades an entry silently, and `listed_as_integrated` is
/// true only for verified entries (Q-37).
fn get_app_directory(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| {
        let entries: Vec<&IntegrationAppRecord> =
            s.integration_apps.iter().filter(|a| a.tenant_id == tenant).collect();
        let count = |st: &str| entries.iter().filter(|a| a.verification_state == st).count();
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "directory_kind": "app_directory",
                "claims_rule": "Q-37",
                "counts": {
                    "total": entries.len(),
                    "draft": count("draft"),
                    "built": count("built"),
                    "verified": count("verified"),
                    "listed_as_integrated": entries.iter().filter(|a| a.listed_as_integrated()).count(),
                },
                "entries": entries.iter().map(|a| a.json()).collect::<Vec<_>>(),
            }),
        )
    })
}

fn get_integration_app(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_integration_app(s, id, &tenant) {
        Some(a) => Response::json(200, a.json()),
        None => typed_response(404, "integration_app_not_found", "integration app not found"),
    })
}

fn update_integration_app(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: IntegrationAppRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_integration_app(s, id, &req.tenant));
    let existing = match existing {
        Some(a) => a,
        None => return typed_response(404, "integration_app_not_found", "integration app not found"),
    };
    // An update edits the listing data only; the verification
    // state + evidence are preserved from the stored record
    // and change ONLY through the transition endpoint.
    let rec = integration_app_from_req(&req, Some(&existing), existing.id.clone(), now_unix());
    let problems = validate_integration_app(&rec);
    if !problems.is_empty() {
        return invalid_integration_app_response(&problems);
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.integration_apps.iter_mut().find(|a| a.id == id && a.tenant_id == req.tenant) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "updated", "integration_app", id, Some(existing.json()), Some(body.clone()));
            Response::json(200, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn delete_integration_app(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let existing = store.read(|s| tenant_scoped_integration_app(s, id, &tenant));
    let result = store.mutate(|s| {
        let before = s.integration_apps.len();
        s.integration_apps.retain(|a| !(a.id == id && a.tenant_id == tenant));
        if s.integration_apps.len() == before {
            return Err(PlatformError::not_found("integration app not found"));
        }
        // Deleting an entry deletes only its dependent DATA
        // records in this slice (credentials + widget
        // configs) — never any other service state.
        s.integration_credentials.retain(|c| !(c.app_id == id && c.tenant_id == tenant));
        s.widget_configs.retain(|w| !(w.app_id == id && w.tenant_id == tenant));
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &tenant, &actor, "deleted", "integration_app", id, existing.map(|a| a.json()), None);
            Response::json(200, json!({ "deleted": id }))
        }
        Err(e) if e.status == 404 => {
            typed_response(404, "integration_app_not_found", "integration app not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct IntegrationTransitionRequest {
    tenant: String,
    target_state: String,
    #[serde(default)]
    verification_evidence: Option<String>,
}

/// Apply the pure Q-37 transition rule to an entry. Refusals
/// are typed 409s carrying the rule's error code.
fn transition_integration_app(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: IntegrationTransitionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if parse_integration_state(&req.target_state).is_none() {
        return typed_response(400, "bad_verification_state", "target_state must be draft, built, or verified");
    }
    let existing = store.read(|s| tenant_scoped_integration_app(s, id, &req.tenant));
    let mut rec = match existing {
        Some(a) => a,
        None => return typed_response(404, "integration_app_not_found", "integration app not found"),
    };
    if let Err(code) = rec.apply_transition(&req.target_state, req.verification_evidence.as_deref(), now_unix()) {
        let msg = match code {
            "integration_not_built" => "a draft entry cannot be verified: it must be built first (Q-37)",
            "verification_evidence_required" => {
                "verified requires recorded verification evidence (Q-37)"
            }
            _ => "illegal verification-state transition",
        };
        return typed_response(409, code, msg);
    }
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.integration_apps.iter_mut().find(|a| a.id == id && a.tenant_id == req.tenant) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct CreateCredentialRequest {
    tenant: String,
    label: String,
    /// A credential REFERENCE (e.g. a vault handle). Only its
    /// SHA-256 hash is retained; the value itself is never
    /// stored or returned. This is NOT a secret field — no
    /// endpoint in this service accepts secret material.
    credential_ref: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default = "default_rate_limit")]
    rate_limit_per_minute: u32,
}

fn default_rate_limit() -> u32 {
    60
}

fn create_integration_credential(store: &Shared, config: &TelephonyConfig, request: &Request, app_id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: CreateCredentialRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() || req.label.trim().is_empty() || req.credential_ref.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant, label and credential_ref are required");
    }
    let mut scopes: Vec<String> = Vec::new();
    for sc in &req.scopes {
        match parse_api_scope(sc) {
            Some(s) => {
                if !scopes.iter().any(|x| x == s) {
                    scopes.push(s.to_string());
                }
            }
            None => return typed_response(400, "bad_scope", "scope is not in the closed API scope vocabulary"),
        }
    }
    if req.rate_limit_per_minute == 0 || req.rate_limit_per_minute > 100_000 {
        return typed_response(400, "bad_rate_limit", "rate_limit_per_minute must be between 1 and 100000");
    }
    let app = store.read(|s| tenant_scoped_integration_app(s, app_id, &req.tenant));
    if app.is_none() {
        return typed_response(404, "integration_app_not_found", "integration app not found");
    }
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("cred");
        let rec = IntegrationCredentialRecord {
            id,
            tenant_id: req.tenant.clone(),
            app_id: app_id.to_string(),
            label: req.label.clone(),
            credential_ref_hash: session_hash(&req.credential_ref),
            scopes: scopes.clone(),
            rate_limit_per_minute: req.rate_limit_per_minute,
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        s.integration_credentials.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_integration_credentials(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let app_filter = query_param(&request.query, "app_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .integration_credentials
            .iter()
            .filter(|c| c.tenant_id == tenant)
            .filter(|c| app_filter.as_deref().map_or(true, |a| c.app_id == a))
            .map(|c| c.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_integration_credential(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_credential(s, id, &tenant) {
        Some(c) => Response::json(200, c.json()),
        None => typed_response(404, "credential_not_found", "integration credential not found"),
    })
}

fn delete_integration_credential(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let result = store.mutate(|s| {
        let before = s.integration_credentials.len();
        s.integration_credentials.retain(|c| !(c.id == id && c.tenant_id == tenant));
        if s.integration_credentials.len() == before {
            return Err(PlatformError::not_found("integration credential not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) if e.status == 404 => typed_response(404, "credential_not_found", "integration credential not found"),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct WebhookSubscriptionRequest {
    tenant: String,
    #[serde(default)]
    app_id: Option<String>,
    target_url: String,
    #[serde(default)]
    event_kinds: Vec<String>,
    #[serde(default = "default_true")]
    active: bool,
}

fn validate_webhook_subscription(
    store: &Shared,
    req: &WebhookSubscriptionRequest,
) -> Result<Vec<String>, Response> {
    if req.tenant.trim().is_empty() {
        return Err(typed_response(400, "bad_request", "tenant is required"));
    }
    if !(req.target_url.starts_with("https://") || req.target_url.starts_with("http://")) {
        return Err(typed_response(400, "bad_target_url", "target_url must be an http(s) URL recorded as data"));
    }
    if req.event_kinds.is_empty() {
        return Err(typed_response(400, "bad_event_kind", "at least one event kind is required"));
    }
    let mut kinds: Vec<String> = Vec::new();
    for k in &req.event_kinds {
        match parse_webhook_event_kind(k) {
            Some(v) => {
                if !kinds.iter().any(|x| x == v) {
                    kinds.push(v.to_string());
                }
            }
            None => {
                return Err(typed_response(
                    400,
                    "bad_event_kind",
                    "event kind is not in the closed webhook event vocabulary",
                ))
            }
        }
    }
    if let Some(app_id) = &req.app_id {
        let exists = store.read(|s| tenant_scoped_integration_app(s, app_id, &req.tenant).is_some());
        if !exists {
            return Err(typed_response(404, "integration_app_not_found", "integration app not found"));
        }
    }
    Ok(kinds)
}

fn create_webhook_subscription(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: WebhookSubscriptionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let kinds = match validate_webhook_subscription(store, &req) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("whsub");
        let rec = WebhookSubscriptionRecord {
            id,
            tenant_id: req.tenant.clone(),
            app_id: req.app_id.clone(),
            target_url: req.target_url.clone(),
            event_kinds: kinds.clone(),
            active: req.active,
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        s.webhook_subscriptions.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_webhook_subscriptions(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .webhook_subscriptions
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .map(|r| r.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_webhook_subscription(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_subscription(s, id, &tenant) {
        Some(r) => Response::json(200, r.json()),
        None => typed_response(404, "webhook_subscription_not_found", "webhook subscription not found"),
    })
}

fn update_webhook_subscription(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: WebhookSubscriptionRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_subscription(s, id, &req.tenant));
    let existing = match existing {
        Some(r) => r,
        None => return typed_response(404, "webhook_subscription_not_found", "webhook subscription not found"),
    };
    let kinds = match validate_webhook_subscription(store, &req) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let rec = WebhookSubscriptionRecord {
        id: existing.id.clone(),
        tenant_id: req.tenant.clone(),
        app_id: req.app_id.clone(),
        target_url: req.target_url.clone(),
        event_kinds: kinds,
        active: req.active,
        created_at: existing.created_at,
        updated_at: now_unix(),
    };
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.webhook_subscriptions.iter_mut().find(|r| r.id == id && r.tenant_id == req.tenant) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn delete_webhook_subscription(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let result = store.mutate(|s| {
        let before = s.webhook_subscriptions.len();
        s.webhook_subscriptions.retain(|r| !(r.id == id && r.tenant_id == tenant));
        if s.webhook_subscriptions.len() == before {
            return Err(PlatformError::not_found("webhook subscription not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) if e.status == 404 => {
            typed_response(404, "webhook_subscription_not_found", "webhook subscription not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

/// Materialize webhook event records (CM-28) from the tenant's
/// stored service state for its active subscriptions.
/// Idempotent per subscription + event kind + source id +
/// source instant. Delivery is NOT performed: every created
/// record is stamped not-delivered.
fn generate_webhook_events(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: TenantOnlyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let now = now_unix();
    let mut created: Vec<Value> = Vec::new();
    let mut existing_count = 0usize;
    let result = store.mutate(|s| {
        let candidates = webhook_event_candidates(
            &s.webhook_subscriptions.clone(),
            &s.anchored_calls.clone(),
            &s.queue_entries.clone(),
            &s.voicemail_messages.clone(),
            &s.port_orders.clone(),
            &req.tenant,
        );
        for cand in candidates {
            let exists = s.webhook_events.iter().any(|ev| {
                ev.tenant_id == req.tenant
                    && ev.subscription_id == cand.subscription_id
                    && ev.event_kind == cand.event_kind
                    && ev.source_id == cand.source_id
                    && ev.source_updated_at == cand.source_updated_at
            });
            if exists {
                existing_count += 1;
                continue;
            }
            let target_url = s
                .webhook_subscriptions
                .iter()
                .find(|sub| sub.id == cand.subscription_id)
                .map(|sub| sub.target_url.clone())
                .unwrap_or_default();
            let id = s.next_id("whev");
            let rec = WebhookEventRecord {
                id,
                tenant_id: req.tenant.clone(),
                subscription_id: cand.subscription_id,
                event_kind: cand.event_kind,
                source_kind: cand.source_kind,
                source_id: cand.source_id,
                source_state: cand.source_state,
                source_updated_at: cand.source_updated_at,
                target_url,
                created_at: now,
            };
            created.push(rec.json());
            s.webhook_events.push(rec);
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(
            200,
            json!({
                "tenant_id": req.tenant,
                "created": created,
                "created_count": created.len(),
                "existing_count": existing_count,
                "delivery_seam": "not_wired",
                "delivery_state": "not_delivered",
            }),
        ),
        Err(e) => Response::from_error(&e),
    }
}

fn list_webhook_events(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let sub_filter = query_param(&request.query, "subscription_id");
    let kind_filter = query_param(&request.query, "event_kind");
    store.read(|s| {
        let items: Vec<Value> = s
            .webhook_events
            .iter()
            .filter(|ev| ev.tenant_id == tenant)
            .filter(|ev| sub_filter.as_deref().map_or(true, |v| ev.subscription_id == v))
            .filter(|ev| kind_filter.as_deref().map_or(true, |v| ev.event_kind == v))
            .map(|ev| ev.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_webhook_event(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_webhook_event(s, id, &tenant) {
        Some(ev) => Response::json(200, ev.json()),
        None => typed_response(404, "webhook_event_not_found", "webhook event not found"),
    })
}

#[derive(Deserialize)]
struct WidgetConfigRequest {
    tenant: String,
    app_id: String,
    placement: String,
    #[serde(default)]
    config: Value,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn validate_widget_app(store: &Shared, tenant: &str, app_id: &str) -> Result<(), Response> {
    let app = store.read(|s| tenant_scoped_integration_app(s, app_id, tenant));
    match app {
        None => Err(typed_response(404, "integration_app_not_found", "integration app not found")),
        Some(a) if a.kind != "widget" => Err(typed_response(
            409,
            "widget_app_required",
            "widget configuration requires a directory entry of kind widget",
        )),
        Some(_) => Ok(()),
    }
}

fn create_widget_config(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: WidgetConfigRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let placement = match parse_widget_placement(&req.placement) {
        Some(p) => p,
        None => return typed_response(400, "bad_placement", "placement is not in the closed widget placement vocabulary"),
    };
    if let Err(r) = validate_widget_app(store, &req.tenant, &req.app_id) {
        return r;
    }
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("widget");
        let rec = WidgetConfigRecord {
            id,
            tenant_id: req.tenant.clone(),
            app_id: req.app_id.clone(),
            placement: placement.to_string(),
            config: req.config.clone(),
            enabled: req.enabled,
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        s.widget_configs.push(rec);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_widget_configs(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let app_filter = query_param(&request.query, "app_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .widget_configs
            .iter()
            .filter(|w| w.tenant_id == tenant)
            .filter(|w| app_filter.as_deref().map_or(true, |a| w.app_id == a))
            .map(|w| w.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_widget_config(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_widget_config(s, id, &tenant) {
        Some(w) => Response::json(200, w.json()),
        None => typed_response(404, "widget_config_not_found", "widget configuration not found"),
    })
}

fn update_widget_config(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: WidgetConfigRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let existing = store.read(|s| tenant_scoped_widget_config(s, id, &req.tenant));
    let existing = match existing {
        Some(w) => w,
        None => return typed_response(404, "widget_config_not_found", "widget configuration not found"),
    };
    let placement = match parse_widget_placement(&req.placement) {
        Some(p) => p,
        None => return typed_response(400, "bad_placement", "placement is not in the closed widget placement vocabulary"),
    };
    if let Err(r) = validate_widget_app(store, &req.tenant, &req.app_id) {
        return r;
    }
    let rec = WidgetConfigRecord {
        id: existing.id.clone(),
        tenant_id: req.tenant.clone(),
        app_id: req.app_id.clone(),
        placement: placement.to_string(),
        config: req.config.clone(),
        enabled: req.enabled,
        created_at: existing.created_at,
        updated_at: now_unix(),
    };
    let body = rec.json();
    let result = store.mutate(|s| {
        if let Some(slot) = s.widget_configs.iter_mut().find(|w| w.id == id && w.tenant_id == req.tenant) {
            *slot = rec.clone();
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, body),
        Err(e) => Response::from_error(&e),
    }
}

fn delete_widget_config(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let result = store.mutate(|s| {
        let before = s.widget_configs.len();
        s.widget_configs.retain(|w| !(w.id == id && w.tenant_id == tenant));
        if s.widget_configs.len() == before {
            return Err(PlatformError::not_found("widget configuration not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(200, json!({ "deleted": id })),
        Err(e) if e.status == 404 => {
            typed_response(404, "widget_config_not_found", "widget configuration not found")
        }
        Err(e) => Response::from_error(&e),
    }
}


// ---------------------------------------------------------------------------
// CM-29 — security + compliance posture: audit log, retention
// policies, transport posture, identity posture (lane L-96)
// ---------------------------------------------------------------------------
//
// Spec row CM-29 as written: "**Security + compliance posture**:
// SSO/MFA sign-in, TLS/SRTP encrypted call transport between
// endpoints and core, audit logs on admin + call-flow changes,
// retention policies over recordings/messages/transcripts |
// Suite identity (G-O1 E-6 SSO) + comms-core transport security;
// audit into the org activity log (E-9); retention per E-14 |
// CUSTOM (extension)".
//
// This slice is bounded honestly to what this service can hold:
//
// - AUDIT LOG: an append-only record store in THIS service.
//   The service's own mutating operations on the comms
//   configuration it owns — call queues (CM-5), recording
//   policies (CM-8), port orders (CM-23), sites (CM-24),
//   monitoring policies (CM-27), integration apps (CM-28),
//   answering rules (CM-3), conferences (CM-9), voicemail
//   boxes (CM-6), and the CM-29 records themselves — append
//   an audit record
//   (actor, action, resource, before/after, changed fields,
//   timestamp) in the same request, after the mutation
//   succeeds. Audit records are IMMUTABLE through the API:
//   the only routes are reads (list / get); there is no
//   create, update, or delete endpoint for audit records, and
//   that absence is pinned by integration test. The org
//   activity log (E-9) is another plane: every audit payload
//   names the export seam (`org_activity_log_seam:
//   "not_wired"`, `org_activity_log_ref: "E-9"`) — nothing is
//   exported by this code.
// - RETENTION POLICIES (per E-14): per-tenant policy records
//   over the comms data classes the row names — `recordings`
//   (CM-8 recording sessions), `messages` (CM-6 voicemail
//   messages), `transcripts` (CM-7 transcript records) — with
//   retention windows as DATA and a pure evaluation
//   ([`is_past_retention`]). Enforcement (actual deletion) is
//   a named seam NOT executed here: the evaluate endpoint is a
//   DRY-RUN eligibility report (`dry_run: true`,
//   `deletion_executed: false`,
//   `enforcement_seam: "not_wired"`) over the tenant's stored
//   records of each class. No record is deleted by this code.
// - TRANSPORT POSTURE: a per-tenant (optionally per-site)
//   posture RECORD — TLS mode and SRTP mode as data
//   (`required` | `preferred` | `disabled`). HONESTY CORE: no
//   TLS is terminated and no SRTP is negotiated by this
//   service today (the media/signalling seams are `not_wired`
//   everywhere in this service); every payload is stamped
//   `encryption_claim: "none_posture_data_only"` and
//   `call_encrypted: false` — a posture record NEVER claims a
//   call was encrypted.
// - IDENTITY POSTURE: suite identity is G-O1 / E-6, another
//   plane — NOT an SSO implementation here. The comms slice is
//   a per-tenant posture record (`sso_required`,
//   `mfa_required` as data) naming the seam
//   (`identity_seam: "suite_identity_not_wired_here"`,
//   `identity_ref: "G-O1_E-6"`, `sso_implemented_here: false`,
//   `mfa_implemented_here: false`).

/// One append-only audit record (CM-29). Written ONLY by
/// [`push_audit`] from inside this service's own mutation
/// handlers; never writable through the API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: String,
    pub tenant_id: String,
    /// The authenticated actor (suite identity id, or
    /// "service-token" for a configured service token).
    pub actor: String,
    /// "created" | "updated" | "deleted" | "upserted".
    pub action: String,
    /// The comms resource family, e.g. "call_queue".
    pub resource_kind: String,
    pub resource_id: String,
    /// Human-readable change summary derived from the
    /// before/after pair (see [`audit_summary`]).
    pub summary: String,
    /// Top-level fields whose values differ between before
    /// and after (pure derivation, [`changed_fields`]).
    #[serde(default)]
    pub changed_fields: Vec<String>,
    #[serde(default)]
    pub before: Option<Value>,
    #[serde(default)]
    pub after: Option<Value>,
    pub created_at: i64,
}

impl AuditRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "actor": self.actor,
            "action": self.action,
            "resource_kind": self.resource_kind,
            "resource_id": self.resource_id,
            "summary": self.summary,
            "changed_fields": self.changed_fields,
            "before": self.before,
            "after": self.after,
            // Append-only: no API route mutates or deletes an
            // audit record.
            "immutable": true,
            // The org activity log (E-9) is another plane;
            // the feed to it is a named seam, not built here.
            "org_activity_log_seam": "not_wired",
            "org_activity_log_ref": "E-9",
            "created_at": self.created_at,
        })
    }
}

/// Pure derivation (CM-29): the sorted top-level field names
/// whose values differ between `before` and `after`. A null
/// side (creation / deletion) reports every field of the
/// other side. Non-object values compare as a single
/// pseudo-field "value".
pub fn changed_fields(before: Option<&Value>, after: Option<&Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match (before, after) {
        (Some(Value::Object(b)), Some(Value::Object(a))) => {
            for (k, bv) in b {
                match a.get(k) {
                    Some(av) if av == bv => {}
                    _ => out.push(k.clone()),
                }
            }
            for k in a.keys() {
                if !b.contains_key(k) {
                    out.push(k.clone());
                }
            }
        }
        (Some(Value::Object(b)), None) => out.extend(b.keys().cloned()),
        (None, Some(Value::Object(a))) => out.extend(a.keys().cloned()),
        (Some(b), Some(a)) => {
            if b != a {
                out.push("value".to_string());
            }
        }
        (Some(_), None) | (None, Some(_)) => out.push("value".to_string()),
        (None, None) => {}
    }
    out.sort();
    out.dedup();
    out
}

/// Pure audit summary (CM-29) for one mutation.
pub fn audit_summary(action: &str, resource_kind: &str, resource_id: &str, changed: &[String]) -> String {
    if changed.is_empty() {
        format!("{action} {resource_kind} {resource_id}")
    } else {
        format!("{action} {resource_kind} {resource_id} (changed: {})", changed.join(", "))
    }
}

/// Append one audit record to the store (CM-29). Internal
/// only — called from mutation handlers after the mutation
/// has succeeded, never from an audit endpoint.
fn push_audit(
    s: &mut Store,
    tenant: &str,
    actor: &str,
    action: &str,
    resource_kind: &str,
    resource_id: &str,
    before: Option<Value>,
    after: Option<Value>,
) {
    let changed = changed_fields(before.as_ref(), after.as_ref());
    let summary = audit_summary(action, resource_kind, resource_id, &changed);
    let id = s.next_id("audit");
    s.audit_log.push(AuditRecord {
        id,
        tenant_id: tenant.to_string(),
        actor: actor.to_string(),
        action: action.to_string(),
        resource_kind: resource_kind.to_string(),
        resource_id: resource_id.to_string(),
        summary,
        changed_fields: changed,
        before,
        after,
        created_at: now_unix(),
    });
}

/// Append an audit record from a handler whose mutation has
/// already succeeded (CM-29 wiring helper).
fn append_audit(
    store: &Shared,
    tenant: &str,
    actor: &str,
    action: &str,
    resource_kind: &str,
    resource_id: &str,
    before: Option<Value>,
    after: Option<Value>,
) {
    let _ = store.mutate(|s| {
        push_audit(s, tenant, actor, action, resource_kind, resource_id, before.clone(), after.clone());
        Ok(())
    });
}

fn tenant_scoped_audit(s: &Store, id: &str, tenant: &str) -> Option<AuditRecord> {
    s.audit_log.iter().find(|r| r.id == id && r.tenant_id == tenant).cloned()
}

fn list_audit_log(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let kind_filter = query_param(&request.query, "resource_kind");
    let action_filter = query_param(&request.query, "action");
    let resource_filter = query_param(&request.query, "resource_id");
    store.read(|s| {
        let items: Vec<Value> = s
            .audit_log
            .iter()
            .filter(|r| r.tenant_id == tenant)
            .filter(|r| kind_filter.as_deref().map_or(true, |k| r.resource_kind == k))
            .filter(|r| action_filter.as_deref().map_or(true, |a| r.action == a))
            .filter(|r| resource_filter.as_deref().map_or(true, |x| r.resource_id == x))
            .map(|r| r.json())
            .collect();
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "immutable": true,
                "org_activity_log_seam": "not_wired",
                "org_activity_log_ref": "E-9",
                "entries": items,
            }),
        )
    })
}

fn get_audit_record(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_audit(s, id, &tenant) {
        Some(r) => Response::json(200, r.json()),
        None => typed_response(404, "audit_record_not_found", "audit record not found"),
    })
}

/// Closed comms data-class vocabulary (CM-29 retention):
/// the classes the row names, mapped to this service's
/// stores — recordings = CM-8 recording sessions, messages =
/// CM-6 voicemail messages, transcripts = CM-7 transcripts.
pub fn parse_retention_data_class(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "recordings" | "recording" | "call_recordings" => Some("recordings"),
        "messages" | "message" | "voicemail" | "voicemail_messages" => Some("messages"),
        "transcripts" | "transcript" => Some("transcripts"),
        _ => None,
    }
}

/// Pure retention evaluation (CM-29): is a record created at
/// `created_at` past its retention window at instant `at`?
/// A disabled policy or an indefinite window (`None` days)
/// is never past retention; the boundary instant itself
/// (exactly `retention_days` after creation) IS past.
pub fn is_past_retention(created_at: i64, retention_days: Option<u32>, enabled: bool, at: i64) -> bool {
    if !enabled {
        return false;
    }
    match retention_days {
        None => false,
        Some(days) => created_at.saturating_add((days as i64).saturating_mul(86_400)) <= at,
    }
}

/// One per-tenant retention policy (CM-29, per E-14): a
/// retention window as DATA over one comms data class.
/// Enforcement is a named seam — this record deletes nothing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionPolicyRecord {
    pub id: String,
    pub tenant_id: String,
    /// "recordings" | "messages" | "transcripts"
    /// ([`parse_retention_data_class`]).
    pub data_class: String,
    /// Retention window in days; null = retain indefinitely.
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl RetentionPolicyRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "data_class": self.data_class,
            "retention_days": self.retention_days,
            "enabled": self.enabled,
            // Enforcement (actual deletion) is NOT executed
            // by this service: evaluation is a dry-run report.
            "enforcement_seam": "not_wired",
            "deletion_executed": false,
            "retention_ref": "E-14",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

fn tenant_scoped_retention_policy(s: &Store, id: &str, tenant: &str) -> Option<RetentionPolicyRecord> {
    s.retention_policies.iter().find(|p| p.id == id && p.tenant_id == tenant).cloned()
}

#[derive(Deserialize)]
struct RetentionPolicyRequest {
    tenant: String,
    data_class: String,
    #[serde(default)]
    retention_days: Option<u32>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn validate_retention_request(req: &RetentionPolicyRequest) -> Result<&'static str, Response> {
    let class = match parse_retention_data_class(&req.data_class) {
        Some(c) => c,
        None => {
            return Err(typed_response(
                400,
                "bad_data_class",
                "data_class must be recordings, messages, or transcripts",
            ))
        }
    };
    if req.retention_days == Some(0) {
        return Err(typed_response(
            400,
            "bad_retention_days",
            "retention_days must be at least 1, or null for indefinite retention",
        ));
    }
    Ok(class)
}

fn create_retention_policy(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: RetentionPolicyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let class = match validate_retention_request(&req) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        let id = s.next_id("retention");
        let rec = RetentionPolicyRecord {
            id,
            tenant_id: req.tenant.clone(),
            data_class: class.to_string(),
            retention_days: req.retention_days,
            enabled: req.enabled,
            created_at: now,
            updated_at: now,
        };
        body = rec.json();
        let rid = rec.id.clone();
        s.retention_policies.push(rec);
        push_audit(s, &req.tenant, &actor, "created", "retention_policy", &rid, None, Some(body.clone()));
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_retention_policies(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let class_filter = query_param(&request.query, "data_class")
        .and_then(|c| parse_retention_data_class(&c).map(|s| s.to_string()));
    store.read(|s| {
        let items: Vec<Value> = s
            .retention_policies
            .iter()
            .filter(|p| p.tenant_id == tenant)
            .filter(|p| class_filter.as_deref().map_or(true, |c| p.data_class == c))
            .map(|p| p.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_retention_policy(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_retention_policy(s, id, &tenant) {
        Some(p) => Response::json(200, p.json()),
        None => typed_response(404, "retention_policy_not_found", "retention policy not found"),
    })
}

fn update_retention_policy(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: RetentionPolicyRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    let class = match validate_retention_request(&req) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let existing = store.read(|s| tenant_scoped_retention_policy(s, id, &req.tenant));
    let existing = match existing {
        Some(p) => p,
        None => return typed_response(404, "retention_policy_not_found", "retention policy not found"),
    };
    let now = now_unix();
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(slot) = s.retention_policies.iter_mut().find(|p| p.id == id && p.tenant_id == req.tenant) {
            slot.data_class = class.to_string();
            slot.retention_days = req.retention_days;
            slot.enabled = req.enabled;
            slot.updated_at = now;
            body = slot.json();
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(store, &req.tenant, &actor, "updated", "retention_policy", id, Some(existing.json()), Some(body.clone()));
            Response::json(200, body)
        }
        Err(e) => Response::from_error(&e),
    }
}

fn delete_retention_policy(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let existing = store.read(|s| tenant_scoped_retention_policy(s, id, &tenant));
    let result = store.mutate(|s| {
        let before_len = s.retention_policies.len();
        s.retention_policies.retain(|p| !(p.id == id && p.tenant_id == tenant));
        if s.retention_policies.len() == before_len {
            return Err(PlatformError::not_found("retention policy not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(
                store,
                &tenant,
                &actor,
                "deleted",
                "retention_policy",
                id,
                existing.map(|p| p.json()),
                None,
            );
            Response::json(200, json!({ "deleted": id }))
        }
        Err(e) if e.status == 404 => {
            typed_response(404, "retention_policy_not_found", "retention policy not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct RetentionEvaluateRequest {
    tenant: String,
    #[serde(default)]
    at: Option<i64>,
}

/// DRY-RUN retention eligibility report (CM-29): for each of
/// the tenant's retention policies, the stored records of
/// that data class with their pure past-retention verdict at
/// `at` (default: now). NOTHING is deleted — the report is
/// stamped as a dry run on every payload.
fn evaluate_retention(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let req: RetentionEvaluateRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let at = req.at.unwrap_or_else(now_unix);
    store.read(|s| {
        let mut classes: Vec<Value> = Vec::new();
        let mut total_eligible = 0usize;
        for policy in s.retention_policies.iter().filter(|p| p.tenant_id == req.tenant) {
            let records: Vec<(String, i64)> = match policy.data_class.as_str() {
                "recordings" => s
                    .recording_sessions
                    .iter()
                    .filter(|r| r.tenant_id == req.tenant)
                    .map(|r| (r.id.clone(), r.created_at))
                    .collect(),
                "messages" => s
                    .voicemail_messages
                    .iter()
                    .filter(|r| r.tenant_id == req.tenant)
                    .map(|r| (r.id.clone(), r.created_at))
                    .collect(),
                _ => s
                    .transcripts
                    .iter()
                    .filter(|r| r.tenant_id == req.tenant)
                    .map(|r| (r.id.clone(), r.created_at))
                    .collect(),
            };
            let items: Vec<Value> = records
                .iter()
                .map(|(rid, created)| {
                    json!({
                        "record_id": rid,
                        "created_at": created,
                        "past_retention": is_past_retention(*created, policy.retention_days, policy.enabled, at),
                    })
                })
                .collect();
            let eligible = items.iter().filter(|i| i["past_retention"] == json!(true)).count();
            total_eligible += eligible;
            classes.push(json!({
                "policy_id": policy.id,
                "data_class": policy.data_class,
                "retention_days": policy.retention_days,
                "enabled": policy.enabled,
                "record_count": items.len(),
                "eligible_count": eligible,
                "items": items,
            }));
        }
        Response::json(
            200,
            json!({
                "tenant_id": req.tenant,
                "evaluated_at": at,
                "dry_run": true,
                "deletion_executed": false,
                "enforcement_seam": "not_wired",
                "retention_ref": "E-14",
                "eligible_count": total_eligible,
                "classes": classes,
            }),
        )
    })
}

/// Closed transport-mode vocabulary (CM-29 posture data).
pub fn parse_transport_mode(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "required" => Some("required"),
        "preferred" => Some("preferred"),
        "disabled" => Some("disabled"),
        _ => None,
    }
}

/// One transport posture RECORD (CM-29): TLS/SRTP posture as
/// DATA for a tenant, optionally scoped to a site ref. This
/// service terminates no TLS and negotiates no SRTP — see
/// the section header's honesty stamps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportPostureRecord {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub site_ref: Option<String>,
    /// "required" | "preferred" | "disabled".
    pub tls_mode: String,
    /// "required" | "preferred" | "disabled".
    pub srtp_mode: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TransportPostureRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "site_ref": self.site_ref,
            "tls_mode": self.tls_mode,
            "srtp_mode": self.srtp_mode,
            // Honesty stamps: posture DATA only. No TLS is
            // terminated and no SRTP is negotiated by this
            // service, and no call is claimed encrypted.
            "transport_seam": "not_wired",
            "signalling_seam": "not_wired",
            "media_seam": "not_wired",
            "encryption_claim": "none_posture_data_only",
            "call_encrypted": false,
            "tls_terminated_here": false,
            "srtp_negotiated_here": false,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

fn tenant_scoped_transport_posture(s: &Store, id: &str, tenant: &str) -> Option<TransportPostureRecord> {
    s.transport_postures.iter().find(|p| p.id == id && p.tenant_id == tenant).cloned()
}

#[derive(Deserialize)]
struct TransportPostureRequest {
    tenant: String,
    #[serde(default)]
    site_ref: Option<String>,
    tls_mode: String,
    srtp_mode: String,
}

/// Upsert a transport posture (CM-29): one posture per
/// tenant + site_ref (null site = tenant-wide). Creating
/// returns 201, replacing returns 200.
fn upsert_transport_posture(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: TransportPostureRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let tls_mode = match parse_transport_mode(&req.tls_mode) {
        Some(m) => m,
        None => return typed_response(400, "bad_transport_mode", "tls_mode must be required, preferred, or disabled"),
    };
    let srtp_mode = match parse_transport_mode(&req.srtp_mode) {
        Some(m) => m,
        None => return typed_response(400, "bad_transport_mode", "srtp_mode must be required, preferred, or disabled"),
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let mut before: Option<Value> = None;
    let result = store.mutate(|s| {
        if let Some(slot) = s
            .transport_postures
            .iter_mut()
            .find(|p| p.tenant_id == req.tenant && p.site_ref == req.site_ref)
        {
            before = Some(slot.json());
            slot.tls_mode = tls_mode.to_string();
            slot.srtp_mode = srtp_mode.to_string();
            slot.updated_at = now;
            body = slot.json();
            status = 200;
            let rid = slot.id.clone();
            push_audit(s, &req.tenant, &actor, "upserted", "transport_posture", &rid, before.clone(), Some(body.clone()));
        } else {
            let id = s.next_id("transport");
            let rec = TransportPostureRecord {
                id,
                tenant_id: req.tenant.clone(),
                site_ref: req.site_ref.clone(),
                tls_mode: tls_mode.to_string(),
                srtp_mode: srtp_mode.to_string(),
                created_at: now,
                updated_at: now,
            };
            body = rec.json();
            let rid = rec.id.clone();
            s.transport_postures.push(rec);
            push_audit(s, &req.tenant, &actor, "created", "transport_posture", &rid, None, Some(body.clone()));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(status, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_transport_postures(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| {
        let items: Vec<Value> = s
            .transport_postures
            .iter()
            .filter(|p| p.tenant_id == tenant)
            .map(|p| p.json())
            .collect();
        Response::json(200, json!(items))
    })
}

fn get_transport_posture(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_transport_posture(s, id, &tenant) {
        Some(p) => Response::json(200, p.json()),
        None => typed_response(404, "transport_posture_not_found", "transport posture not found"),
    })
}

fn delete_transport_posture(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let existing = store.read(|s| tenant_scoped_transport_posture(s, id, &tenant));
    let result = store.mutate(|s| {
        let before_len = s.transport_postures.len();
        s.transport_postures.retain(|p| !(p.id == id && p.tenant_id == tenant));
        if s.transport_postures.len() == before_len {
            return Err(PlatformError::not_found("transport posture not found"));
        }
        Ok(())
    });
    match result {
        Ok(()) => {
            append_audit(
                store,
                &tenant,
                &actor,
                "deleted",
                "transport_posture",
                id,
                existing.map(|p| p.json()),
                None,
            );
            Response::json(200, json!({ "deleted": id }))
        }
        Err(e) if e.status == 404 => {
            typed_response(404, "transport_posture_not_found", "transport posture not found")
        }
        Err(e) => Response::from_error(&e),
    }
}

/// One per-tenant identity posture record (CM-29): SSO/MFA
/// requirements as DATA. Suite identity itself is G-O1 / E-6
/// (another plane) — no SSO or MFA is implemented here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityPostureRecord {
    pub tenant_id: String,
    #[serde(default)]
    pub sso_required: bool,
    #[serde(default)]
    pub mfa_required: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl IdentityPostureRecord {
    fn json(&self) -> Value {
        json!({
            "tenant_id": self.tenant_id,
            "sso_required": self.sso_required,
            "mfa_required": self.mfa_required,
            "is_default": false,
            // Suite identity is another plane (G-O1 / E-6):
            // this record is posture data naming the seam,
            // never an SSO/MFA implementation.
            "identity_seam": "suite_identity_not_wired_here",
            "identity_ref": "G-O1_E-6",
            "sso_implemented_here": false,
            "mfa_implemented_here": false,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// The default identity posture for a tenant with none
/// stored: neither SSO nor MFA required by this record.
pub fn default_identity_posture(tenant_id: &str) -> IdentityPostureRecord {
    IdentityPostureRecord {
        tenant_id: tenant_id.to_string(),
        sso_required: false,
        mfa_required: false,
        created_at: 0,
        updated_at: 0,
    }
}

fn tenant_identity_posture(s: &Store, tenant: &str) -> Option<IdentityPostureRecord> {
    s.identity_postures.iter().find(|p| p.tenant_id == tenant).cloned()
}

#[derive(Deserialize)]
struct IdentityPostureRequest {
    tenant: String,
    #[serde(default)]
    sso_required: bool,
    #[serde(default)]
    mfa_required: bool,
}

/// Upsert the tenant's identity posture (CM-29): one record
/// per tenant; creating returns 201, replacing returns 200.
fn upsert_identity_posture(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: IdentityPostureRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(slot) = s.identity_postures.iter_mut().find(|p| p.tenant_id == req.tenant) {
            let before = slot.json();
            slot.sso_required = req.sso_required;
            slot.mfa_required = req.mfa_required;
            slot.updated_at = now;
            body = slot.json();
            status = 200;
            push_audit(s, &req.tenant, &actor, "upserted", "identity_posture", &req.tenant, Some(before), Some(body.clone()));
        } else {
            let rec = IdentityPostureRecord {
                tenant_id: req.tenant.clone(),
                sso_required: req.sso_required,
                mfa_required: req.mfa_required,
                created_at: now,
                updated_at: now,
            };
            body = rec.json();
            s.identity_postures.push(rec);
            push_audit(s, &req.tenant, &actor, "created", "identity_posture", &req.tenant, None, Some(body.clone()));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(status, body),
        Err(e) => Response::from_error(&e),
    }
}

fn get_identity_posture(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_identity_posture(s, &tenant) {
        Some(p) => Response::json(200, p.json()),
        None => {
            let mut v = default_identity_posture(&tenant).json();
            v["is_default"] = json!(true);
            Response::json(200, v)
        }
    })
}

// ---------------------------------------------------------------------------
// CM-25 — comms admin console surface (lane L-100)
// ---------------------------------------------------------------------------
//
// Spec row CM-25 as written: "**Comms admin console**: users,
// devices, call flows, per-user feature toggles, per-site
// settings | Delivered inside the org plane's admin console
// (G-O1, E-1) with comms-specific surfaces; the personal tenant
// uses the same console in single-admin mode | CUSTOM
// (extension; console G-O1)".
//
// What this service builds is the comms-specific API / model
// surface behind those console surfaces — NO UI is built here:
// the console itself is the org plane's admin console (G-O1,
// E-1), another plane, and every payload names that seam
// (`console_plane: "org_plane_admin_console"`,
// `ui_seam: "not_wired_in_this_service"`).
//
// The read models are AGGREGATIONS over this service's EXISTING
// stores — no parallel user / device / flow store is created:
//   users       — ids known from CM-3 answering rules, CM-5
//                 queue membership, CM-22 number assignments,
//                 CM-8 user-scoped recording policies, and
//                 CM-25 feature overrides themselves;
//   devices     — CM-10 reported extension states, plus
//                 extensions known from CM-5 queue member
//                 addresses, CM-6 voicemail served extensions,
//                 and CM-10 paging-group members (an extension
//                 with no report is `reported_state: null`,
//                 never invented as present);
//   call flows  — CM-3 answering rules + CM-5 queues from this
//                 service, and CM-2 attendant flows BY POINTER
//                 ONLY: the attendant registry lives in
//                 `il-receptionist-service`, so a site's
//                 attendant ref is surfaced with its owning
//                 service named and existence stamped
//                 `not_verified_external_registry` — the flow
//                 is never rebuilt or copied here;
//   sites       — CM-24 site records (per-site settings: hours,
//                 attendant ref, assignment counts).
//
// Per-user feature toggles are tenant-scoped records over a
// CLOSED vocabulary of comms features this service actually
// owns ([`COMMS_FEATURES`], each mapped to its owning row):
// tenant defaults (`/api/v1/console/feature-defaults`) plus
// per-user overrides (`/api/v1/console/feature-overrides`),
// combined by the PURE [`effective_features`] derivation
// (user override > tenant default > suite default enabled).
// A toggle is configuration DATA: flipping one changes no call
// behavior in this service today, and no payload claims it
// does.
//
// Single-admin mode is a console-MODE record per tenant
// (`/api/v1/console/mode`: `multi_admin` | `single_admin`):
// the personal tenant's posture as data. It affects nothing
// but the reported posture — no auth model is invented; this
// service's Bearer auth stays exactly as-is, and every mode
// payload is stamped `posture_only: true` /
// `auth_model_changed: false`.

/// Closed comms-feature vocabulary for CM-25 toggles: the
/// features this service actually owns, each paired with the
/// spec row that owns the underlying capability. Anything
/// outside this list is a typed 400 `invalid_feature` — the
/// console never invents a toggle for a feature no row owns.
pub const COMMS_FEATURES: &[(&str, &str)] = &[
    ("voicemail", "CM-6"),
    ("voicemail_to_email", "CM-6"),
    ("call_recording", "CM-8"),
    ("call_forwarding", "CM-3"),
    ("queue_membership", "CM-5"),
    ("conferencing", "CM-9"),
    ("intercom", "CM-10"),
    ("paging", "CM-10"),
    ("transcription", "CM-7"),
    ("call_intelligence", "CM-21"),
];

/// The CM-25 feature vocabulary as a payload: canonical name +
/// owning spec row, in vocabulary order.
pub fn comms_feature_vocabulary() -> Vec<Value> {
    COMMS_FEATURES
        .iter()
        .map(|(name, row)| json!({ "feature": name, "owning_row": row }))
        .collect()
}

/// Normalize a comms-feature name (case / separator variants,
/// in the `parse_reported_state` style). `None` for anything
/// outside the closed vocabulary — never guessed.
pub fn parse_comms_feature(s: &str) -> Option<&'static str> {
    let norm = s.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    COMMS_FEATURES.iter().find(|(name, _)| *name == norm).map(|(name, _)| *name)
}

/// One feature setting inside a tenant-defaults record (CM-25).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureSetting {
    pub feature: String,
    pub enabled: bool,
}

/// Per-tenant feature defaults (CM-25): the tenant-wide layer
/// of the toggle model. Features absent from `features` fall
/// through to the suite default (enabled) in
/// [`effective_features`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureDefaultsRecord {
    pub tenant_id: String,
    #[serde(default)]
    pub features: Vec<FeatureSetting>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl FeatureDefaultsRecord {
    fn json(&self) -> Value {
        let mut map = serde_json::Map::new();
        for f in &self.features {
            map.insert(f.feature.clone(), json!(f.enabled));
        }
        json!({
            "tenant_id": self.tenant_id,
            "features": Value::Object(map),
            "vocabulary": comms_feature_vocabulary(),
            "console_ref": "CM-25",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }

    fn default_for(&self, feature: &str) -> Option<bool> {
        self.features.iter().find(|f| f.feature == feature).map(|f| f.enabled)
    }
}

/// One per-user feature override (CM-25): a single feature's
/// enabled state for a single user of a tenant. One record per
/// tenant + user + feature (POST upserts).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureOverrideRecord {
    pub id: String,
    pub tenant_id: String,
    pub user_id: String,
    /// Canonical feature name ([`parse_comms_feature`]).
    pub feature: String,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl FeatureOverrideRecord {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "user_id": self.user_id,
            "feature": self.feature,
            "enabled": self.enabled,
            "console_ref": "CM-25",
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// One feature's effective state for a user (CM-25): the pure
/// derivation's output — the winning value plus WHERE it came
/// from (`user_override` | `tenant_default` | `suite_default`),
/// so the console never presents a derived value as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveFeature {
    pub feature: String,
    pub enabled: bool,
    pub source: String,
}

impl EffectiveFeature {
    fn json(&self) -> Value {
        json!({ "feature": self.feature, "enabled": self.enabled, "source": self.source })
    }
}

/// Pure effective-features derivation (CM-25): for every
/// feature in the closed vocabulary, the user's override wins
/// over the tenant default, which wins over the suite default
/// (enabled). Overrides/defaults of other tenants and other
/// users are ignored; unknown stored feature names (which the
/// write path rejects) are ignored rather than surfaced.
pub fn effective_features(
    defaults: Option<&FeatureDefaultsRecord>,
    overrides: &[FeatureOverrideRecord],
    tenant_id: &str,
    user_id: &str,
) -> Vec<EffectiveFeature> {
    COMMS_FEATURES
        .iter()
        .map(|(name, _)| {
            let feature = name.to_string();
            if let Some(o) = overrides
                .iter()
                .find(|o| o.tenant_id == tenant_id && o.user_id == user_id && o.feature == feature)
            {
                return EffectiveFeature { feature, enabled: o.enabled, source: "user_override".to_string() };
            }
            if let Some(d) = defaults {
                if d.tenant_id == tenant_id {
                    if let Some(enabled) = d.default_for(&feature) {
                        return EffectiveFeature { feature, enabled, source: "tenant_default".to_string() };
                    }
                }
            }
            EffectiveFeature { feature, enabled: true, source: "suite_default".to_string() }
        })
        .collect()
}

/// Per-tenant console-mode record (CM-25): `multi_admin` (the
/// org console's normal posture) or `single_admin` (the
/// personal tenant's posture, per the row). Posture DATA only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleModeRecord {
    pub tenant_id: String,
    /// "multi_admin" | "single_admin" ([`parse_console_mode`]).
    pub mode: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ConsoleModeRecord {
    fn json(&self) -> Value {
        json!({
            "tenant_id": self.tenant_id,
            "mode": self.mode,
            "console_ref": "CM-25",
            "console_plane": "org_plane_admin_console",
            "console_plane_refs": ["G-O1", "E-1"],
            "ui_seam": "not_wired_in_this_service",
            // The mode is reported posture ONLY: it changes no
            // authorization behavior in this service.
            "posture_only": true,
            "auth_model_changed": false,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

/// Normalize a console mode. `None` for anything unrecognized.
pub fn parse_console_mode(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "multi_admin" | "multiadmin" => Some("multi_admin"),
        "single_admin" | "singleadmin" => Some("single_admin"),
        _ => None,
    }
}

/// The default console mode when a tenant has no record: the
/// org console's normal `multi_admin` posture. A tenant reads
/// as `single_admin` only when a record says so.
pub fn default_console_mode(tenant_id: &str) -> ConsoleModeRecord {
    ConsoleModeRecord {
        tenant_id: tenant_id.to_string(),
        mode: "multi_admin".to_string(),
        created_at: 0,
        updated_at: 0,
    }
}

fn tenant_feature_defaults(s: &Store, tenant: &str) -> Option<FeatureDefaultsRecord> {
    s.feature_defaults.iter().find(|d| d.tenant_id == tenant).cloned()
}

fn tenant_console_mode(s: &Store, tenant: &str) -> Option<ConsoleModeRecord> {
    s.console_modes.iter().find(|m| m.tenant_id == tenant).cloned()
}

fn tenant_scoped_override(s: &Store, id: &str, tenant: &str) -> Option<FeatureOverrideRecord> {
    s.feature_overrides.iter().find(|o| o.id == id && o.tenant_id == tenant).cloned()
}

/// Console-mode payload for a tenant: the stored record, or
/// the default posture stamped `is_default: true`.
fn console_mode_payload(s: &Store, tenant: &str) -> Value {
    match tenant_console_mode(s, tenant) {
        Some(m) => {
            let mut v = m.json();
            v["is_default"] = json!(false);
            v
        }
        None => {
            let mut v = default_console_mode(tenant).json();
            v["is_default"] = json!(true);
            v
        }
    }
}

/// Pure console user aggregation (CM-25): every user id known
/// to this service for the tenant, with the evidence for each —
/// which stores know the id, its extensions, DIDs, queues, and
/// rule count. Sorted by user id for a stable console payload.
/// No user record is stored anywhere: this is a read model
/// over the existing stores, recomputed per read.
pub fn console_users(s: &Store, tenant_id: &str) -> Vec<Value> {
    use std::collections::BTreeMap;
    #[derive(Default)]
    struct Agg {
        sources: Vec<String>,
        extensions: Vec<String>,
        dids: Vec<String>,
        queue_ids: Vec<String>,
        answering_rule_count: usize,
        recording_policy_scoped: bool,
    }
    fn note_source(a: &mut Agg, src: &str) {
        if !a.sources.iter().any(|x| x == src) {
            a.sources.push(src.to_string());
        }
    }
    fn note_unique(list: &mut Vec<String>, v: &str) {
        if !list.iter().any(|x| x == v) {
            list.push(v.to_string());
        }
    }
    let mut map: BTreeMap<String, Agg> = BTreeMap::new();
    for r in s.answering_rules.iter().filter(|r| r.tenant_id == tenant_id) {
        let a = map.entry(r.user_id.clone()).or_default();
        note_source(a, "answering_rules");
        a.answering_rule_count += 1;
    }
    for q in s.call_queues.iter().filter(|q| q.tenant_id == tenant_id) {
        for m in &q.members {
            let a = map.entry(m.member_id.clone()).or_default();
            note_source(a, "queue_membership");
            note_unique(&mut a.queue_ids, &q.id);
            note_unique(&mut a.extensions, &m.address);
        }
    }
    for n in s.numbers.iter().filter(|n| n.tenant_id == tenant_id) {
        if let Some(uid) = &n.assignee_user_id {
            let a = map.entry(uid.clone()).or_default();
            note_source(a, "number_assignment");
            note_unique(&mut a.dids, &n.did);
        }
    }
    for p in s.recording_policies.iter().filter(|p| p.tenant_id == tenant_id && p.scope_kind == "user") {
        let a = map.entry(p.scope_id.clone()).or_default();
        note_source(a, "recording_policy");
        a.recording_policy_scoped = true;
    }
    for o in s.feature_overrides.iter().filter(|o| o.tenant_id == tenant_id) {
        let a = map.entry(o.user_id.clone()).or_default();
        note_source(a, "feature_override");
    }
    map.into_iter()
        .map(|(user_id, a)| {
            json!({
                "user_id": user_id,
                "tenant_id": tenant_id,
                "known_from": a.sources,
                "extensions": a.extensions,
                "dids": a.dids,
                "queue_ids": a.queue_ids,
                "answering_rule_count": a.answering_rule_count,
                "recording_policy_scoped": a.recording_policy_scoped,
                "user_store": "none_read_model_over_existing_stores",
            })
        })
        .collect()
}

/// Pure console device aggregation (CM-25): every extension
/// known to the tenant, with its CM-10 reported state when one
/// exists. An extension known only from membership/box/group
/// data carries `reported_state: null` — unreported is never
/// read as present or available. Sorted by extension.
pub fn console_devices(s: &Store, tenant_id: &str) -> Vec<Value> {
    use std::collections::BTreeMap;
    #[derive(Default)]
    struct Agg {
        reported_state: Option<String>,
        sources: Vec<String>,
    }
    fn note_source(a: &mut Agg, src: &str) {
        if !a.sources.iter().any(|x| x == src) {
            a.sources.push(src.to_string());
        }
    }
    let mut map: BTreeMap<String, Agg> = BTreeMap::new();
    for st in s.extension_states.iter().filter(|st| st.tenant_id == tenant_id) {
        let a = map.entry(st.extension.clone()).or_default();
        a.reported_state = Some(st.reported_state.clone());
        note_source(a, "extension_state_report");
    }
    for q in s.call_queues.iter().filter(|q| q.tenant_id == tenant_id) {
        for m in &q.members {
            let a = map.entry(m.address.clone()).or_default();
            note_source(a, "queue_member_address");
        }
    }
    for b in s.voicemail_boxes.iter().filter(|b| b.tenant_id == tenant_id) {
        for ext in b.served_extensions() {
            let a = map.entry(ext).or_default();
            note_source(a, "voicemail_box");
        }
    }
    for g in s.paging_groups.iter().filter(|g| g.tenant_id == tenant_id) {
        for ext in &g.member_extensions {
            let a = map.entry(ext.clone()).or_default();
            note_source(a, "paging_group");
        }
    }
    map.into_iter()
        .map(|(extension, a)| {
            json!({
                "extension": extension,
                "tenant_id": tenant_id,
                "reported_state": a.reported_state,
                "presence_source": if a.reported_state.is_some() {
                    "reported_state_not_live_presence"
                } else {
                    "unreported"
                },
                "known_from": a.sources,
                "media_seam": "not_wired",
            })
        })
        .collect()
}

/// Pure console call-flow aggregation (CM-25): this service's
/// own flow surfaces (CM-3 rules, CM-5 queues) summarized, plus
/// CM-2 attendant flows BY POINTER ONLY — each site attendant
/// ref surfaced with its owning service named; the attendant
/// registry itself lives in `il-receptionist-service` and is
/// never copied or claimed verified here.
pub fn console_call_flows(s: &Store, tenant_id: &str) -> Value {
    let rules: Vec<Value> = s
        .answering_rules
        .iter()
        .filter(|r| r.tenant_id == tenant_id)
        .map(|r| {
            json!({
                "id": r.id,
                "user_id": r.user_id,
                "name": r.name,
                "enabled": r.enabled,
                "priority": r.priority,
                "owning_row": "CM-3",
                "owning_service": "il-telephony-service",
            })
        })
        .collect();
    let queues: Vec<Value> = s
        .call_queues
        .iter()
        .filter(|q| q.tenant_id == tenant_id)
        .map(|q| {
            json!({
                "id": q.id,
                "name": q.name,
                "member_count": q.members.len(),
                "ring_strategy": q.ring_strategy.as_str(),
                "overflow_type": q.overflow.json()["type"],
                "owning_row": "CM-5",
                "owning_service": "il-telephony-service",
            })
        })
        .collect();
    let mut attendants: Vec<Value> = Vec::new();
    for site in s.sites.iter().filter(|x| x.tenant_id == tenant_id) {
        if let Some(r) = &site.attendant_ref {
            attendants.push(json!({
                "attendant_ref": r,
                "site_id": site.id,
                "owning_row": "CM-2",
                "owning_service": "il-receptionist-service",
                "existence": "not_verified_external_registry",
                "pointer_only": true,
            }));
        }
    }
    json!({
        "tenant_id": tenant_id,
        "answering_rules": rules,
        "queues": queues,
        "attendant_flows": attendants,
        "attendant_seam": {
            "owning_service": "il-receptionist-service",
            "owning_row": "CM-2",
            "seam": "external_ref_only",
            "existence": "not_verified_external_registry",
            "note": "attendant flows are referenced by pointer; no attendant record is stored or rebuilt in this service",
        },
    })
}

/// Pure per-site settings aggregation (CM-25): the tenant's
/// CM-24 site records with their assignment counts — the
/// console's per-site settings surface, over the CM-24 store.
pub fn console_sites(s: &Store, tenant_id: &str) -> Vec<Value> {
    s.sites
        .iter()
        .filter(|x| x.tenant_id == tenant_id)
        .map(|site| {
            let mut v = site.json();
            let count = s
                .site_assignments
                .iter()
                .filter(|a| a.tenant_id == tenant_id && a.site_id == site.id)
                .count();
            v["assignment_count"] = json!(count);
            v["settings_source"] = json!("CM-24");
            v
        })
        .collect()
}

/// Pure console overview (CM-25): the aggregated admin read
/// model — counts, users, devices, call flows, per-site
/// settings, feature posture, and console mode — as ONE
/// snapshot payload over the tenant's stored records.
pub fn console_overview(s: &Store, tenant_id: &str, at: i64) -> Value {
    let users = console_users(s, tenant_id);
    let devices = console_devices(s, tenant_id);
    let flows = console_call_flows(s, tenant_id);
    let sites = console_sites(s, tenant_id);
    let defaults = tenant_feature_defaults(s, tenant_id);
    let override_count = s.feature_overrides.iter().filter(|o| o.tenant_id == tenant_id).count();
    json!({
        "tenant_id": tenant_id,
        "generated_at": at,
        "console_ref": "CM-25",
        "console_plane": "org_plane_admin_console",
        "console_plane_refs": ["G-O1", "E-1"],
        "ui_seam": "not_wired_in_this_service",
        "freshness": "snapshot_from_stored_records",
        "console_mode": console_mode_payload(s, tenant_id),
        "counts": {
            "users": users.len(),
            "devices": devices.len(),
            "answering_rules": flows["answering_rules"].as_array().map(|a| a.len()).unwrap_or(0),
            "queues": flows["queues"].as_array().map(|a| a.len()).unwrap_or(0),
            "attendant_refs": flows["attendant_flows"].as_array().map(|a| a.len()).unwrap_or(0),
            "sites": sites.len(),
            "numbers": s.numbers.iter().filter(|n| n.tenant_id == tenant_id).count(),
            "feature_overrides": override_count,
        },
        "users": users,
        "devices": devices,
        "call_flows": flows,
        "sites": sites,
        "features": {
            "vocabulary": comms_feature_vocabulary(),
            "tenant_defaults": defaults.as_ref().map(|d| d.json()),
            "tenant_defaults_is_default": defaults.is_none(),
            "override_count": override_count,
        },
    })
}

fn invalid_feature_response(feature: &str) -> Response {
    Response::json(
        400,
        json!({
            "error": format!("unknown comms feature: {feature}"),
            "code": "invalid_feature",
            "vocabulary": comms_feature_vocabulary(),
        }),
    )
}

/// Console overview read (CM-25): `GET /api/v1/console/overview?tenant=`.
fn get_console_overview(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let at = at_from_query(request);
    store.read(|s| Response::json(200, console_overview(s, &tenant, at)))
}

/// Console users read (CM-25): `GET /api/v1/console/users?tenant=`.
fn list_console_users(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| {
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "console_ref": "CM-25",
                "user_store": "none_read_model_over_existing_stores",
                "derived_from": ["answering_rules", "call_queues", "numbers", "recording_policies", "feature_overrides"],
                "users": console_users(s, &tenant),
            }),
        )
    })
}

/// Console devices read (CM-25): `GET /api/v1/console/devices?tenant=`.
fn list_console_devices(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| {
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "console_ref": "CM-25",
                "derived_from": ["extension_states", "call_queues", "voicemail_boxes", "paging_groups"],
                "devices": console_devices(s, &tenant),
            }),
        )
    })
}

/// Console call-flows read (CM-25): `GET /api/v1/console/call-flows?tenant=`.
fn get_console_call_flows(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| {
        let mut v = console_call_flows(s, &tenant);
        v["console_ref"] = json!("CM-25");
        Response::json(200, v)
    })
}

/// Console per-site settings read (CM-25):
/// `GET /api/v1/console/sites?tenant=`.
fn list_console_sites(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| {
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "console_ref": "CM-25",
                "settings_source": "CM-24",
                "sites": console_sites(s, &tenant),
            }),
        )
    })
}

#[derive(Deserialize)]
struct ConsoleModeRequest {
    tenant: String,
    mode: String,
}

/// Upsert the tenant's console mode (CM-25): one record per
/// tenant; creating returns 201, replacing returns 200.
fn upsert_console_mode(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: ConsoleModeRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let mode = match parse_console_mode(&req.mode) {
        Some(m) => m,
        None => {
            return Response::json(
                400,
                json!({
                    "error": format!("unknown console mode: {}", req.mode),
                    "code": "invalid_console_mode",
                    "modes": ["multi_admin", "single_admin"],
                }),
            )
        }
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(slot) = s.console_modes.iter_mut().find(|m| m.tenant_id == req.tenant) {
            let before = slot.json();
            slot.mode = mode.to_string();
            slot.updated_at = now;
            body = slot.json();
            status = 200;
            push_audit(s, &req.tenant, &actor, "upserted", "console_mode", &req.tenant, Some(before), Some(body.clone()));
        } else {
            let rec = ConsoleModeRecord {
                tenant_id: req.tenant.clone(),
                mode: mode.to_string(),
                created_at: now,
                updated_at: now,
            };
            body = rec.json();
            s.console_modes.push(rec);
            push_audit(s, &req.tenant, &actor, "created", "console_mode", &req.tenant, None, Some(body.clone()));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(status, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Console mode read (CM-25): `GET /api/v1/console/mode?tenant=`
/// — the stored posture, or the `multi_admin` default stamped
/// `is_default: true`.
fn get_console_mode(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| Response::json(200, console_mode_payload(s, &tenant)))
}

#[derive(Deserialize)]
struct FeatureDefaultsRequest {
    tenant: String,
    #[serde(default)]
    features: Vec<FeatureSetting>,
}

/// Upsert the tenant's feature defaults (CM-25): one record
/// per tenant; creating returns 201, replacing returns 200.
/// Every feature name must be in the closed vocabulary.
fn upsert_feature_defaults(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: FeatureDefaultsRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    let mut features: Vec<FeatureSetting> = Vec::new();
    for f in &req.features {
        let canonical = match parse_comms_feature(&f.feature) {
            Some(c) => c,
            None => return invalid_feature_response(&f.feature),
        };
        if features.iter().any(|x: &FeatureSetting| x.feature == canonical) {
            return typed_response(400, "bad_request", "duplicate feature in defaults");
        }
        features.push(FeatureSetting { feature: canonical.to_string(), enabled: f.enabled });
    }
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(slot) = s.feature_defaults.iter_mut().find(|d| d.tenant_id == req.tenant) {
            let before = slot.json();
            slot.features = features.clone();
            slot.updated_at = now;
            body = slot.json();
            status = 200;
            push_audit(s, &req.tenant, &actor, "upserted", "feature_defaults", &req.tenant, Some(before), Some(body.clone()));
        } else {
            let rec = FeatureDefaultsRecord {
                tenant_id: req.tenant.clone(),
                features: features.clone(),
                created_at: now,
                updated_at: now,
            };
            body = rec.json();
            s.feature_defaults.push(rec);
            push_audit(s, &req.tenant, &actor, "created", "feature_defaults", &req.tenant, None, Some(body.clone()));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(status, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Tenant feature-defaults read (CM-25):
/// `GET /api/v1/console/feature-defaults?tenant=` — the stored
/// record, or an empty-features record stamped
/// `is_default: true` (every feature at the suite default).
fn get_feature_defaults(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_feature_defaults(s, &tenant) {
        Some(d) => {
            let mut v = d.json();
            v["is_default"] = json!(false);
            Response::json(200, v)
        }
        None => {
            let mut v = FeatureDefaultsRecord {
                tenant_id: tenant.clone(),
                features: Vec::new(),
                created_at: 0,
                updated_at: 0,
            }
            .json();
            v["is_default"] = json!(true);
            Response::json(200, v)
        }
    })
}

#[derive(Deserialize)]
struct FeatureOverrideRequest {
    tenant: String,
    user_id: String,
    feature: String,
    enabled: bool,
}

/// Upsert one per-user feature override (CM-25): one record
/// per tenant + user + feature; creating returns 201,
/// replacing returns 200.
fn upsert_feature_override(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let req: FeatureOverrideRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return Response::from_error(&e),
    };
    if req.tenant.trim().is_empty() {
        return typed_response(400, "bad_request", "tenant is required");
    }
    if req.user_id.trim().is_empty() {
        return typed_response(400, "bad_request", "user_id is required");
    }
    let feature = match parse_comms_feature(&req.feature) {
        Some(f) => f,
        None => return invalid_feature_response(&req.feature),
    };
    let now = now_unix();
    let mut status = 201u16;
    let mut body = Value::Null;
    let result = store.mutate(|s| {
        if let Some(slot) = s
            .feature_overrides
            .iter_mut()
            .find(|o| o.tenant_id == req.tenant && o.user_id == req.user_id && o.feature == feature)
        {
            let before = slot.json();
            slot.enabled = req.enabled;
            slot.updated_at = now;
            body = slot.json();
            status = 200;
            let rid = slot.id.clone();
            push_audit(s, &req.tenant, &actor, "upserted", "feature_override", &rid, Some(before), Some(body.clone()));
        } else {
            let rec = FeatureOverrideRecord {
                id: s.next_id("feature-override"),
                tenant_id: req.tenant.clone(),
                user_id: req.user_id.clone(),
                feature: feature.to_string(),
                enabled: req.enabled,
                created_at: now,
                updated_at: now,
            };
            body = rec.json();
            let rid = rec.id.clone();
            s.feature_overrides.push(rec);
            push_audit(s, &req.tenant, &actor, "created", "feature_override", &rid, None, Some(body.clone()));
        }
        Ok(())
    });
    match result {
        Ok(()) => Response::json(status, body),
        Err(e) => Response::from_error(&e),
    }
}

/// Feature-override list (CM-25):
/// `GET /api/v1/console/feature-overrides?tenant=[&user=]` —
/// tenant-scoped, optionally narrowed to one user.
fn list_feature_overrides(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let user_filter = query_param(&request.query, "user");
    store.read(|s| {
        let items: Vec<Value> = s
            .feature_overrides
            .iter()
            .filter(|o| o.tenant_id == tenant)
            .filter(|o| user_filter.as_deref().map_or(true, |u| o.user_id == u))
            .map(|o| o.json())
            .collect();
        Response::json(
            200,
            json!({ "tenant_id": tenant, "console_ref": "CM-25", "overrides": items }),
        )
    })
}

/// One feature override (CM-25), tenant-scoped.
fn get_feature_override(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    store.read(|s| match tenant_scoped_override(s, id, &tenant) {
        Some(o) => Response::json(200, o.json()),
        None => typed_response(404, "feature_override_not_found", "feature override not found"),
    })
}

/// Delete one feature override (CM-25), tenant-scoped. The
/// user's effective value falls back to the tenant / suite
/// default — deletion restores derivation, never a stored copy.
fn delete_feature_override(store: &Shared, config: &TelephonyConfig, request: &Request, id: &str) -> Response {
    let actor = match config.auth.authenticate(request) {
        Ok(a) => a,
        Err(e) => return Response::from_error(&e),
    };
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let mut deleted: Option<FeatureOverrideRecord> = None;
    let result = store.mutate(|s| {
        if let Some(pos) = s.feature_overrides.iter().position(|o| o.id == id && o.tenant_id == tenant) {
            let rec = s.feature_overrides.remove(pos);
            push_audit(s, &tenant, &actor, "deleted", "feature_override", &rec.id, Some(rec.json()), None);
            deleted = Some(rec);
        }
        Ok(())
    });
    match result {
        Err(e) => Response::from_error(&e),
        Ok(()) => match deleted {
            Some(rec) => Response::json(200, json!({ "deleted": true, "override": rec.json() })),
            None => typed_response(404, "feature_override_not_found", "feature override not found"),
        },
    }
}

/// Effective-features read (CM-25):
/// `GET /api/v1/console/effective-features?tenant=&user=` —
/// the pure derivation over the tenant's stored defaults +
/// the user's stored overrides, each feature stamped with
/// the layer that decided it.
fn get_effective_features(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    if let Err(e) = config.auth.authenticate(request) {
        return Response::from_error(&e);
    }
    let tenant = match tenant_from_query(request) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let user = match query_param(&request.query, "user") {
        Some(u) if !u.is_empty() => u,
        _ => return typed_response(400, "bad_request", "a user query parameter is required"),
    };
    store.read(|s| {
        let defaults = tenant_feature_defaults(s, &tenant);
        let eff = effective_features(defaults.as_ref(), &s.feature_overrides, &tenant, &user);
        Response::json(
            200,
            json!({
                "tenant_id": tenant,
                "user_id": user,
                "console_ref": "CM-25",
                "features": eff.iter().map(|f| f.json()).collect::<Vec<_>>(),
            }),
        )
    })
}


// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

fn route(store: &Shared, config: &TelephonyConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-telephony-service", "Interstitium Phone", env!("CARGO_PKG_VERSION")),
        ),
        ("POST", ["api", "v1", "calls", "route"]) => route_call(store, config, request),
        ("POST", ["api", "v1", "calls", "answer-plan"]) => answer_plan(store, config, request),
        ("POST", ["api", "v1", "answering-rules"]) => create_rule(store, config, request),
        ("GET", ["api", "v1", "answering-rules"]) => list_rules(store, config, request),
        ("GET", ["api", "v1", "answering-rules", id]) => get_rule(store, config, request, id),
        ("PUT", ["api", "v1", "answering-rules", id]) => update_rule(store, config, request, id),
        ("DELETE", ["api", "v1", "answering-rules", id]) => delete_rule(store, config, request, id),
        ("POST", ["api", "v1", "anchored-calls"]) => create_call(store, config, request),
        ("GET", ["api", "v1", "anchored-calls"]) => list_calls(store, config, request),
        ("GET", ["api", "v1", "anchored-calls", id]) => get_call(store, config, request, id),
        ("POST", ["api", "v1", "anchored-calls", id, "flip"]) => flip_call(store, config, request, id),
        ("POST", ["api", "v1", "anchored-calls", id, "park"]) => park_call(store, config, request, id),
        ("POST", ["api", "v1", "anchored-calls", id, "retrieve"]) => {
            retrieve_call(store, config, request, id)
        }
        ("POST", ["api", "v1", "anchored-calls", id, "pickup"]) => {
            pickup_call(store, config, request, id)
        }
        ("POST", ["api", "v1", "anchored-calls", id, "end"]) => end_call(store, config, request, id),
        ("GET", ["api", "v1", "parked-calls"]) => list_parked(store, config, request),
        ("POST", ["api", "v1", "pickup-groups"]) => create_pickup_group(store, config, request),
        ("GET", ["api", "v1", "pickup-groups"]) => list_pickup_groups(store, config, request),
        ("DELETE", ["api", "v1", "pickup-groups", id]) => {
            delete_pickup_group(store, config, request, id)
        }
        ("POST", ["api", "v1", "call-queues"]) => create_queue(store, config, request),
        ("GET", ["api", "v1", "call-queues"]) => list_queues(store, config, request),
        ("GET", ["api", "v1", "call-queues", id]) => get_queue(store, config, request, id),
        ("PUT", ["api", "v1", "call-queues", id]) => update_queue(store, config, request, id),
        ("DELETE", ["api", "v1", "call-queues", id]) => delete_queue(store, config, request, id),
        ("POST", ["api", "v1", "call-queues", id, "member-state"]) => {
            set_queue_member_state(store, config, request, id)
        }
        ("GET", ["api", "v1", "call-queues", id, "member-states"]) => {
            list_queue_member_states(store, config, request, id)
        }
        ("POST", ["api", "v1", "call-queues", id, "ring-plan"]) => {
            queue_ring_plan(store, config, request, id)
        }
        ("POST", ["api", "v1", "call-queues", id, "entries"]) => {
            enqueue_caller(store, config, request, id)
        }
        ("GET", ["api", "v1", "call-queues", id, "entries"]) => {
            list_queue_entries(store, config, request, id)
        }
        ("GET", ["api", "v1", "call-queues", id, "entries", eid, "position"]) => {
            queue_entry_position(store, config, request, id, eid)
        }
        ("POST", ["api", "v1", "call-queues", id, "entries", eid, "dequeue"]) => {
            dequeue_entry(store, config, request, id, eid)
        }
        ("POST", ["api", "v1", "call-queues", id, "entries", eid, "callback"]) => {
            request_queue_callback(store, config, request, id, eid)
        }
        ("POST", ["api", "v1", "recording-policies"]) => {
            create_recording_policy(store, config, request)
        }
        ("GET", ["api", "v1", "recording-policies"]) => {
            list_recording_policies(store, config, request)
        }
        ("GET", ["api", "v1", "recording-policies", id]) => {
            get_recording_policy(store, config, request, id)
        }
        ("PUT", ["api", "v1", "recording-policies", id]) => {
            update_recording_policy(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "recording-policies", id]) => {
            delete_recording_policy(store, config, request, id)
        }
        ("POST", ["api", "v1", "recording-sessions"]) => {
            start_recording_session(store, config, request)
        }
        ("GET", ["api", "v1", "recording-sessions"]) => {
            list_recording_sessions(store, config, request)
        }
        ("GET", ["api", "v1", "recording-sessions", id]) => {
            get_recording_session(store, config, request, id)
        }
        ("POST", ["api", "v1", "recording-sessions", id, "stop"]) => {
            stop_recording_session(store, config, request, id)
        }
        ("POST", ["api", "v1", "recording-sessions", id, "playback"]) => {
            playback_recording_session(store, config, request, id)
        }
        ("POST", ["api", "v1", "recording-retention", "plan"]) => {
            recording_retention_plan(store, config, request)
        }
        ("POST", ["api", "v1", "e911-locations"]) => register_e911_location(store, config, request),
        ("GET", ["api", "v1", "e911-locations"]) => list_e911_locations(store, config, request),
        ("GET", ["api", "v1", "e911-locations", "current"]) => {
            get_current_e911_location(store, config, request)
        }
        ("GET", ["api", "v1", "e911-locations", id]) => get_e911_location(store, config, request, id),
        ("PUT", ["api", "v1", "e911-locations", id]) => {
            update_e911_location(store, config, request, id)
        }
        ("GET", ["api", "v1", "e911-dispatchable"]) => get_e911_dispatchable(store, config, request),
        ("GET", ["api", "v1", "e911-audit"]) => list_e911_audit(store, config, request),
        ("POST", ["api", "v1", "e911-service-locations"]) => {
            create_service_location(store, config, request)
        }
        ("GET", ["api", "v1", "e911-service-locations"]) => {
            list_service_locations(store, config, request)
        }
        ("GET", ["api", "v1", "e911-service-locations", id]) => {
            get_service_location(store, config, request, id)
        }
        ("PUT", ["api", "v1", "e911-service-locations", id]) => {
            update_service_location(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "e911-service-locations", id]) => {
            delete_service_location(store, config, request, id)
        }
        ("GET", ["api", "v1", "e911-registration-status"]) => {
            get_e911_registration_status(store, config, request)
        }
        ("GET", ["api", "v1", "e911-emergency-location"]) => {
            get_e911_emergency_location(store, config, request)
        }
        ("POST", ["api", "v1", "e911-location-prompts", "derive"]) => {
            derive_location_prompts(store, config, request)
        }
        ("GET", ["api", "v1", "e911-location-prompts"]) => {
            list_location_prompts(store, config, request)
        }
        ("GET", ["api", "v1", "e911-location-prompts", id]) => {
            get_location_prompt(store, config, request, id)
        }
        ("POST", ["api", "v1", "e911-location-prompts", id, "acknowledge"]) => {
            location_prompt_action(store, config, request, id, "acknowledge")
        }
        ("POST", ["api", "v1", "e911-location-prompts", id, "resolve"]) => {
            location_prompt_action(store, config, request, id, "resolve")
        }
        ("POST", ["api", "v1", "conferences"]) => create_conference(store, config, request),
        ("GET", ["api", "v1", "conferences"]) => list_conferences(store, config, request),
        ("GET", ["api", "v1", "conferences", id]) => get_conference(store, config, request, id),
        ("PUT", ["api", "v1", "conferences", id]) => update_conference(store, config, request, id),
        ("DELETE", ["api", "v1", "conferences", id]) => delete_conference(store, config, request, id),
        ("POST", ["api", "v1", "conferences", id, "join"]) => join_conference(store, config, request, id),
        ("GET", ["api", "v1", "conferences", id, "participants"]) => {
            list_conference_participants(store, config, request, id)
        }
        ("POST", ["api", "v1", "conferences", id, "lock"]) => {
            conference_control(store, config, request, id, "lock", None)
        }
        ("POST", ["api", "v1", "conferences", id, "unlock"]) => {
            conference_control(store, config, request, id, "unlock", None)
        }
        ("POST", ["api", "v1", "conferences", id, "pin-unlock"]) => {
            conference_control(store, config, request, id, "pin-unlock", None)
        }
        ("POST", ["api", "v1", "conferences", id, "end"]) => {
            conference_control(store, config, request, id, "end", None)
        }
        ("POST", ["api", "v1", "conferences", id, "evaluate"]) => {
            conference_control(store, config, request, id, "evaluate", None)
        }
        ("POST", ["api", "v1", "conferences", id, "participants", pid, "mute"]) => {
            conference_control(store, config, request, id, "mute", Some(pid))
        }
        ("POST", ["api", "v1", "conferences", id, "participants", pid, "remove"]) => {
            conference_control(store, config, request, id, "remove", Some(pid))
        }
        ("POST", ["api", "v1", "conferences", id, "participants", pid, "leave"]) => {
            conference_control(store, config, request, id, "leave", Some(pid))
        }
        ("POST", ["api", "v1", "cdrs"]) => ingest_cdr(store, config, request),
        ("GET", ["api", "v1", "cdrs"]) => list_cdrs(store, config, request),
        ("GET", ["api", "v1", "cdrs", id]) => get_cdr(store, config, request, id),
        ("POST", ["api", "v1", "anchored-calls", id, "finalize-cdr"]) => {
            finalize_cdr(store, config, request, id)
        }
        ("GET", ["api", "v1", "analytics", "summary"]) => analytics_summary(store, config, request),
        ("GET", ["api", "v1", "analytics", "queues"]) => analytics_queues(store, config, request),
        ("GET", ["api", "v1", "analytics", "missed-calls"]) => analytics_missed(store, config, request),
        ("GET", ["api", "v1", "analytics", "qos"]) => analytics_qos(store, config, request),
        ("POST", ["api", "v1", "report-schedules"]) => create_report_schedule(store, config, request),
        ("GET", ["api", "v1", "report-schedules"]) => list_report_schedules(store, config, request),
        ("DELETE", ["api", "v1", "report-schedules", id]) => {
            delete_report_schedule(store, config, request, id)
        }
        ("POST", ["api", "v1", "extension-states"]) => set_extension_state(store, config, request),
        ("GET", ["api", "v1", "extension-states"]) => list_extension_states(store, config, request),
        ("POST", ["api", "v1", "intercom-sessions"]) => create_intercom_session(store, config, request),
        ("GET", ["api", "v1", "intercom-sessions"]) => list_intercom_sessions(store, config, request),
        ("GET", ["api", "v1", "intercom-sessions", id]) => {
            get_intercom_session(store, config, request, id)
        }
        ("POST", ["api", "v1", "intercom-sessions", id, "end"]) => {
            end_intercom_session(store, config, request, id)
        }
        ("POST", ["api", "v1", "paging-groups"]) => create_paging_group(store, config, request),
        ("GET", ["api", "v1", "paging-groups"]) => list_paging_groups(store, config, request),
        ("GET", ["api", "v1", "paging-groups", id]) => get_paging_group(store, config, request, id),
        ("PUT", ["api", "v1", "paging-groups", id]) => update_paging_group(store, config, request, id),
        ("DELETE", ["api", "v1", "paging-groups", id]) => {
            delete_paging_group(store, config, request, id)
        }
        ("POST", ["api", "v1", "paging-groups", id, "pages"]) => {
            create_page_request(store, config, request, id)
        }
        ("GET", ["api", "v1", "page-requests"]) => list_page_requests(store, config, request),
        ("POST", ["api", "v1", "blf-subscriptions"]) => create_blf_subscription(store, config, request),
        ("GET", ["api", "v1", "blf-subscriptions"]) => list_blf_subscriptions(store, config, request),
        ("DELETE", ["api", "v1", "blf-subscriptions", id]) => {
            delete_blf_subscription(store, config, request, id)
        }
        ("GET", ["api", "v1", "blf-lamps"]) => list_blf_lamps(store, config, request),
        ("POST", ["api", "v1", "voicemail-boxes"]) => create_voicemail_box(store, config, request),
        ("GET", ["api", "v1", "voicemail-boxes"]) => list_voicemail_boxes(store, config, request),
        ("GET", ["api", "v1", "voicemail-boxes", id]) => get_voicemail_box(store, config, request, id),
        ("PUT", ["api", "v1", "voicemail-boxes", id]) => {
            update_voicemail_box(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "voicemail-boxes", id]) => {
            delete_voicemail_box(store, config, request, id)
        }
        ("POST", ["api", "v1", "voicemail-boxes", id, "messages"]) => {
            deposit_voicemail_message(store, config, request, id)
        }
        ("GET", ["api", "v1", "voicemail-boxes", id, "messages"]) => {
            list_voicemail_messages(store, config, request, id)
        }
        ("GET", ["api", "v1", "voicemail-boxes", id, "mwi"]) => {
            get_voicemail_mwi(store, config, request, id)
        }
        ("GET", ["api", "v1", "voicemail-messages", id]) => {
            get_voicemail_message(store, config, request, id)
        }
        ("POST", ["api", "v1", "voicemail-messages", id, "transition"]) => {
            transition_voicemail_message(store, config, request, id)
        }
        ("POST", ["api", "v1", "voicemail-greetings"]) => {
            create_voicemail_greeting(store, config, request)
        }
        ("GET", ["api", "v1", "voicemail-greetings"]) => {
            list_voicemail_greetings(store, config, request)
        }
        ("PUT", ["api", "v1", "voicemail-greetings", id]) => {
            update_voicemail_greeting(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "voicemail-greetings", id]) => {
            delete_voicemail_greeting(store, config, request, id)
        }
        ("GET", ["api", "v1", "voicemail-deliveries"]) => {
            list_voicemail_deliveries(store, config, request)
        }
        ("GET", ["api", "v1", "visual-voicemail"]) => visual_voicemail(store, config, request),
        ("POST", ["api", "v1", "transcripts"]) => request_transcript(store, config, request),
        ("GET", ["api", "v1", "transcripts"]) => list_transcripts(store, config, request),
        ("GET", ["api", "v1", "transcripts", id]) => get_transcript(store, config, request, id),
        ("POST", ["api", "v1", "transcripts", id, "ingest"]) => {
            ingest_transcript(store, config, request, id)
        }
        ("POST", ["api", "v1", "transcripts", id, "fail"]) => {
            fail_transcript(store, config, request, id)
        }
        ("POST", ["api", "v1", "call-intelligence"]) => {
            create_call_intelligence(store, config, request)
        }
        ("GET", ["api", "v1", "call-intelligence"]) => {
            list_call_intelligence(store, config, request)
        }
        ("GET", ["api", "v1", "call-intelligence", id]) => {
            get_call_intelligence(store, config, request, id)
        }
        ("POST", ["api", "v1", "call-intelligence", id, "ingest"]) => {
            ingest_call_intelligence(store, config, request, id)
        }
        ("POST", ["api", "v1", "port-orders"]) => create_port_order(store, config, request),
        ("GET", ["api", "v1", "port-orders"]) => list_port_orders(store, config, request),
        ("GET", ["api", "v1", "port-orders", id]) => get_port_order(store, config, request, id),
        ("POST", ["api", "v1", "port-orders", id, "submit"]) => {
            port_order_action(store, config, request, id, "submit")
        }
        ("POST", ["api", "v1", "port-orders", id, "resubmit"]) => {
            port_order_action(store, config, request, id, "resubmit")
        }
        ("POST", ["api", "v1", "port-orders", id, "cancel"]) => {
            port_order_action(store, config, request, id, "cancel")
        }
        ("POST", ["api", "v1", "port-orders", id, "cutover"]) => {
            set_port_cutover(store, config, request, id)
        }
        ("POST", ["api", "v1", "port-orders", id, "status-ingest"]) => {
            ingest_port_status(store, config, request, id)
        }
        ("POST", ["api", "v1", "sites"]) => create_site(store, config, request),
        ("GET", ["api", "v1", "sites"]) => list_sites(store, config, request),
        ("GET", ["api", "v1", "sites", "route-lookup"]) => {
            site_route_lookup(store, config, request)
        }
        ("GET", ["api", "v1", "sites", id]) => get_site(store, config, request, id),
        ("PUT", ["api", "v1", "sites", id]) => update_site(store, config, request, id),
        ("DELETE", ["api", "v1", "sites", id]) => delete_site(store, config, request, id),
        ("POST", ["api", "v1", "sites", id, "assignments"]) => {
            assign_site_resource(store, config, request, id)
        }
        ("GET", ["api", "v1", "sites", id, "assignments"]) => {
            list_site_assignments(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "sites", id, "assignments", aid]) => {
            unassign_site_resource(store, config, request, id, aid)
        }
        ("GET", ["api", "v1", "sites", id, "view"]) => get_site_view(store, config, request, id),
        ("GET", ["api", "v1", "site-assignments"]) => {
            list_site_assignments_for_resource(store, config, request)
        }
        ("GET", ["api", "v1", "live-feed"]) => get_live_feed(store, config, request),
        ("GET", ["api", "v1", "live-wallboards"]) => list_live_wallboards(store, config, request),
        ("GET", ["api", "v1", "live-wallboards", id]) => get_live_wallboard(store, config, request, id),
        ("POST", ["api", "v1", "monitoring-policies"]) => {
            upsert_monitoring_policy(store, config, request)
        }
        ("GET", ["api", "v1", "monitoring-policies"]) => {
            get_monitoring_policy(store, config, request)
        }
        ("POST", ["api", "v1", "monitor-sessions"]) => create_monitor_session(store, config, request),
        ("GET", ["api", "v1", "monitor-sessions"]) => list_monitor_sessions(store, config, request),
        ("GET", ["api", "v1", "monitor-sessions", id]) => {
            get_monitor_session(store, config, request, id)
        }
        ("POST", ["api", "v1", "monitor-sessions", id, "end"]) => {
            end_monitor_session(store, config, request, id)
        }
        ("POST", ["api", "v1", "device-alerts", "derive"]) => {
            derive_device_alerts(store, config, request)
        }
        ("GET", ["api", "v1", "device-alerts"]) => list_device_alerts(store, config, request),
        ("GET", ["api", "v1", "device-alerts", id]) => get_device_alert(store, config, request, id),
        ("POST", ["api", "v1", "device-alerts", id, "acknowledge"]) => {
            acknowledge_device_alert(store, config, request, id)
        }
        ("POST", ["api", "v1", "integration-apps"]) => create_integration_app(store, config, request),
        ("GET", ["api", "v1", "integration-apps"]) => list_integration_apps(store, config, request),
        ("GET", ["api", "v1", "integration-apps", id]) => get_integration_app(store, config, request, id),
        ("PUT", ["api", "v1", "integration-apps", id]) => update_integration_app(store, config, request, id),
        ("DELETE", ["api", "v1", "integration-apps", id]) => {
            delete_integration_app(store, config, request, id)
        }
        ("POST", ["api", "v1", "integration-apps", id, "transition"]) => {
            transition_integration_app(store, config, request, id)
        }
        ("POST", ["api", "v1", "integration-apps", id, "credentials"]) => {
            create_integration_credential(store, config, request, id)
        }
        ("GET", ["api", "v1", "app-directory"]) => get_app_directory(store, config, request),
        ("GET", ["api", "v1", "integration-credentials"]) => {
            list_integration_credentials(store, config, request)
        }
        ("GET", ["api", "v1", "integration-credentials", id]) => {
            get_integration_credential(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "integration-credentials", id]) => {
            delete_integration_credential(store, config, request, id)
        }
        ("POST", ["api", "v1", "webhook-subscriptions"]) => {
            create_webhook_subscription(store, config, request)
        }
        ("GET", ["api", "v1", "webhook-subscriptions"]) => {
            list_webhook_subscriptions(store, config, request)
        }
        ("GET", ["api", "v1", "webhook-subscriptions", id]) => {
            get_webhook_subscription(store, config, request, id)
        }
        ("PUT", ["api", "v1", "webhook-subscriptions", id]) => {
            update_webhook_subscription(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "webhook-subscriptions", id]) => {
            delete_webhook_subscription(store, config, request, id)
        }
        ("POST", ["api", "v1", "webhook-events", "generate"]) => {
            generate_webhook_events(store, config, request)
        }
        ("GET", ["api", "v1", "webhook-events"]) => list_webhook_events(store, config, request),
        ("GET", ["api", "v1", "webhook-events", id]) => get_webhook_event(store, config, request, id),
        ("POST", ["api", "v1", "widget-configs"]) => create_widget_config(store, config, request),
        ("GET", ["api", "v1", "widget-configs"]) => list_widget_configs(store, config, request),
        ("GET", ["api", "v1", "widget-configs", id]) => get_widget_config(store, config, request, id),
        ("PUT", ["api", "v1", "widget-configs", id]) => update_widget_config(store, config, request, id),
        ("DELETE", ["api", "v1", "widget-configs", id]) => {
            delete_widget_config(store, config, request, id)
        }
        ("GET", ["api", "v1", "audit-log"]) => list_audit_log(store, config, request),
        ("GET", ["api", "v1", "audit-log", id]) => get_audit_record(store, config, request, id),
        ("POST", ["api", "v1", "retention-policies"]) => {
            create_retention_policy(store, config, request)
        }
        ("GET", ["api", "v1", "retention-policies"]) => {
            list_retention_policies(store, config, request)
        }
        ("GET", ["api", "v1", "retention-policies", id]) => {
            get_retention_policy(store, config, request, id)
        }
        ("PUT", ["api", "v1", "retention-policies", id]) => {
            update_retention_policy(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "retention-policies", id]) => {
            delete_retention_policy(store, config, request, id)
        }
        ("POST", ["api", "v1", "retention", "evaluate"]) => {
            evaluate_retention(store, config, request)
        }
        ("POST", ["api", "v1", "transport-postures"]) => {
            upsert_transport_posture(store, config, request)
        }
        ("GET", ["api", "v1", "transport-postures"]) => {
            list_transport_postures(store, config, request)
        }
        ("GET", ["api", "v1", "transport-postures", id]) => {
            get_transport_posture(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "transport-postures", id]) => {
            delete_transport_posture(store, config, request, id)
        }
        ("POST", ["api", "v1", "identity-postures"]) => {
            upsert_identity_posture(store, config, request)
        }
        ("GET", ["api", "v1", "identity-postures"]) => {
            get_identity_posture(store, config, request)
        }
        ("GET", ["api", "v1", "console", "overview"]) => {
            get_console_overview(store, config, request)
        }
        ("GET", ["api", "v1", "console", "users"]) => list_console_users(store, config, request),
        ("GET", ["api", "v1", "console", "devices"]) => {
            list_console_devices(store, config, request)
        }
        ("GET", ["api", "v1", "console", "call-flows"]) => {
            get_console_call_flows(store, config, request)
        }
        ("GET", ["api", "v1", "console", "sites"]) => list_console_sites(store, config, request),
        ("POST", ["api", "v1", "console", "mode"]) => upsert_console_mode(store, config, request),
        ("GET", ["api", "v1", "console", "mode"]) => get_console_mode(store, config, request),
        ("POST", ["api", "v1", "console", "feature-defaults"]) => {
            upsert_feature_defaults(store, config, request)
        }
        ("GET", ["api", "v1", "console", "feature-defaults"]) => {
            get_feature_defaults(store, config, request)
        }
        ("POST", ["api", "v1", "console", "feature-overrides"]) => {
            upsert_feature_override(store, config, request)
        }
        ("GET", ["api", "v1", "console", "feature-overrides"]) => {
            list_feature_overrides(store, config, request)
        }
        ("GET", ["api", "v1", "console", "feature-overrides", id]) => {
            get_feature_override(store, config, request, id)
        }
        ("DELETE", ["api", "v1", "console", "feature-overrides", id]) => {
            delete_feature_override(store, config, request, id)
        }
        ("GET", ["api", "v1", "console", "effective-features"]) => {
            get_effective_features(store, config, request)
        }
        ("POST", ["api", "v1", "numbers"]) => assign_number(store, config, request),
        ("GET", ["api", "v1", "numbers"]) => list_numbers(store, config, request),
        ("POST", ["api", "v1", "verified-caller-ids"]) => add_verified(store, config, request),
        ("POST", ["api", "v1", "trunks", "health"]) => trunk_health(store, config, request),
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: TelephonyConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    // CM-30 unification (lane L-129): fold any legacy E911
    // sections in the persisted store into the one registry
    // before the first request. This mutate re-persists the
    // store, and the legacy sections are skip-serializing, so
    // the file comes back in unified shape — migration runs
    // once, and no other store section is affected (migration
    // touches only the E911 location vectors).
    let _ = store.mutate(|s| {
        s.migrate_e911();
        Ok(())
    });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Phone", "il-telephony-service", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_record_round_trips_through_carrier_core() {
        let n = Number::new("+14075550100", "interstitium-labs", Carrier::SignalWire, NumberKind::Voice);
        let rec = NumberRecord::from_number(&n);
        let back = rec.to_number().unwrap();
        assert_eq!(back.did, n.did);
        assert_eq!(back.carrier, Carrier::SignalWire);
        assert_eq!(back.e911.status, E911Status::Missing);
    }

    #[test]
    fn empty_store_engine_is_launch_default() {
        let store = Store::default();
        let engine = store.engine();
        assert_eq!(engine.healthy_trunks().len(), 2);
    }

    // --- CM-3 (lane L-40) -------------------------------------------------

    // 2026-11-16 is a Monday; 2026-11-15 a Sunday (as in the
    // receptionist service's schedule tests).
    const MON_NOON_UTC: i64 = 1_794_830_400;
    const MON_0800_UTC: i64 = 1_794_816_000;
    const SUN_NOON_UTC: i64 = 1_794_744_000;

    fn ring_rule(id: &str, priority: i32, mode: &str, endpoints: &[&str]) -> AnsweringRuleRecord {
        AnsweringRuleRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            user_id: "enmanuel".to_string(),
            name: id.to_string(),
            priority,
            enabled: true,
            caller_match: CallerMatch::Any,
            utc_offset_minutes: 0,
            windows: Vec::new(),
            holidays: Vec::new(),
            action: ForwardAction::Ring {
                mode: mode.to_string(),
                targets: endpoints
                    .iter()
                    .map(|e| RingTarget { endpoint: e.to_string(), address: format!("addr-{e}") })
                    .collect(),
                ring_timeout_secs: 20,
            },
            created_at: 0,
        }
    }

    fn business_hours_rule() -> AnsweringRuleRecord {
        let mut r = ring_rule("biz", 10, "Simultaneous", &["desk"]);
        r.windows = (0..5)
            .map(|weekday| DayWindow { weekday, start_min: 540, end_min: 1020 })
            .collect();
        r
    }

    #[test]
    fn cm3_time_windows_gate_the_rule_match() {
        let rules = vec![business_hours_rule()];
        let plan = evaluate_rules(&rules, "+16175550199", MON_NOON_UTC);
        assert_eq!(plan.matched_rule_id.as_deref(), Some("biz"), "Monday noon is inside 09:00-17:00");
        assert_eq!(plan.disposition, "ring");
        let plan = evaluate_rules(&rules, "+16175550199", MON_0800_UTC);
        assert_eq!(plan.disposition, "no_rule_matched", "Monday 08:00 is before the window");
        assert!(plan.legs.is_empty());
        let plan = evaluate_rules(&rules, "+16175550199", SUN_NOON_UTC);
        assert_eq!(plan.disposition, "no_rule_matched", "Sunday has no window");
    }

    #[test]
    fn cm3_holiday_override_closes_an_open_day() {
        let mut r = business_hours_rule();
        r.holidays = vec!["2026-11-16".to_string()];
        let plan = evaluate_rules(&[r], "+16175550199", MON_NOON_UTC);
        assert_eq!(plan.disposition, "no_rule_matched");
    }

    #[test]
    fn cm3_simultaneous_rings_all_legs_at_offset_zero() {
        let rules = vec![ring_rule("all", 1, "Simultaneous", &["desk", "desktop", "mobile"])];
        let plan = evaluate_rules(&rules, "+1x", MON_NOON_UTC);
        assert!(plan.simultaneous);
        assert_eq!(plan.legs.len(), 3);
        assert!(plan.legs.iter().all(|l| l.start_offset_secs == 0 && l.ring_duration_secs == 20));
    }

    #[test]
    fn cm3_sequential_follow_me_offsets_each_leg_by_the_timeout() {
        let rules = vec![ring_rule("seq", 1, "Sequential", &["desk", "mobile", "external"])];
        let plan = evaluate_rules(&rules, "+1x", MON_NOON_UTC);
        assert!(!plan.simultaneous);
        let offsets: Vec<u32> = plan.legs.iter().map(|l| l.start_offset_secs).collect();
        assert_eq!(offsets, vec![0, 20, 40], "find-me/follow-me walks the devices in order");
    }

    #[test]
    fn cm3_caller_match_exact_prefix_and_list() {
        let mut exact = ring_rule("exact", 1, "Simultaneous", &["desk"]);
        exact.caller_match = CallerMatch::Exact { number: "+16175550199".to_string() };
        assert_eq!(evaluate_rules(&[exact.clone()], "+16175550199", MON_NOON_UTC).matched_rule_id.as_deref(), Some("exact"));
        assert_eq!(evaluate_rules(&[exact], "+14075550100", MON_NOON_UTC).disposition, "no_rule_matched");

        let mut prefix = ring_rule("prefix", 1, "Simultaneous", &["desk"]);
        prefix.caller_match = CallerMatch::Prefix { prefix: "+1617".to_string() };
        assert_eq!(evaluate_rules(&[prefix.clone()], "+16175550199", MON_NOON_UTC).matched_rule_id.as_deref(), Some("prefix"));
        assert_eq!(evaluate_rules(&[prefix], "+14075550100", MON_NOON_UTC).disposition, "no_rule_matched");

        let mut list = ring_rule("list", 1, "Simultaneous", &["desk"]);
        list.caller_match = CallerMatch::List { numbers: vec!["+1a".to_string(), "+1b".to_string()] };
        assert_eq!(evaluate_rules(&[list.clone()], "+1b", MON_NOON_UTC).matched_rule_id.as_deref(), Some("list"));
        assert_eq!(evaluate_rules(&[list], "+1c", MON_NOON_UTC).disposition, "no_rule_matched");
    }

    #[test]
    fn cm3_priority_wins_and_disabled_rules_are_skipped() {
        let mut first = ring_rule("first", 5, "Simultaneous", &["desk"]);
        let second = ring_rule("second", 10, "Simultaneous", &["mobile"]);
        let rules = vec![second, first.clone()];
        let plan = evaluate_rules(&rules, "+1x", MON_NOON_UTC);
        assert_eq!(plan.matched_rule_id.as_deref(), Some("first"), "lower priority value decides first");
        first.enabled = false;
        let plan = evaluate_rules(&[first, ring_rule("second", 10, "Simultaneous", &["mobile"])], "+1x", MON_NOON_UTC);
        assert_eq!(plan.matched_rule_id.as_deref(), Some("second"), "a disabled rule never decides");
    }

    #[test]
    fn cm3_forward_voicemail_and_reject_dispositions() {
        let mut fwd = ring_rule("fwd", 1, "Simultaneous", &["desk"]);
        fwd.action = ForwardAction::ForwardTo { address: "+14075550100".to_string() };
        let plan = evaluate_rules(&[fwd], "+1x", MON_NOON_UTC);
        assert_eq!(plan.disposition, "forward");
        assert_eq!(plan.legs.len(), 1);
        assert_eq!(plan.legs[0].address, "+14075550100");

        let mut vm = ring_rule("vm", 1, "Simultaneous", &["desk"]);
        vm.action = ForwardAction::ToVoicemail { box_ref: "box-1".to_string() };
        let plan = evaluate_rules(&[vm], "+1x", MON_NOON_UTC);
        assert_eq!(plan.disposition, "voicemail");
        assert!(plan.legs.is_empty(), "a voicemail disposition rings nothing");

        let mut rej = ring_rule("rej", 1, "Simultaneous", &["desk"]);
        rej.action = ForwardAction::Reject;
        let plan = evaluate_rules(&[rej], "+1x", MON_NOON_UTC);
        assert_eq!(plan.disposition, "reject");
        assert!(plan.legs.is_empty());
    }

    #[test]
    fn cm3_validation_rejects_bad_rules() {
        let mut r = ring_rule("x", 1, "Simultaneous", &[]);
        assert!(validate_rule(&r).contains(&"empty_targets".to_string()));
        r = ring_rule("x", 1, "CarrierPigeon", &["desk"]);
        assert!(validate_rule(&r).contains(&"bad_ring_mode".to_string()));
        r = ring_rule("x", 1, "Simultaneous", &["desk", "desk"]);
        assert!(validate_rule(&r).contains(&"duplicate_target_endpoint".to_string()));
        r = ring_rule("x", 1, "Sequential", &["desk"]);
        if let ForwardAction::Ring { ring_timeout_secs, .. } = &mut r.action {
            *ring_timeout_secs = 0;
        }
        assert!(validate_rule(&r).contains(&"bad_ring_timeout".to_string()));
        r = business_hours_rule();
        r.windows.push(DayWindow { weekday: 9, start_min: 0, end_min: 60 });
        assert!(validate_rule(&r).contains(&"bad_weekday".to_string()));
        assert!(validate_rule(&business_hours_rule()).is_empty(), "the well-formed rule passes");
    }

    // --- CM-4 (lane L-40) -------------------------------------------------

    fn anchored(state: &str, endpoint: &str) -> AnchoredCallRecord {
        let leg_state = if state == "Parked" { "Held" } else { state };
        AnchoredCallRecord {
            id: "call-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            caller: "+16175550199".to_string(),
            callee: "+14075550300".to_string(),
            state: state.to_string(),
            legs: vec![CallLegRecord {
                endpoint: endpoint.to_string(),
                address: format!("addr-{endpoint}"),
                state: leg_state.to_string(),
            }],
            active_endpoint: Some(endpoint.to_string()),
            parked_slot: if state == "Parked" { Some("park-1".to_string()) } else { None },
            parked_by: if state == "Parked" { Some(endpoint.to_string()) } else { None },
            picked_up_by: None,
            flip_count: 0,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn cm4_flip_swaps_the_leg_and_the_call_stays_active() {
        let mut call = anchored("Active", "desk");
        call.apply_flip("mobile", "addr-mobile", 10).unwrap();
        assert_eq!(call.state, "Active");
        assert_eq!(call.active_endpoint.as_deref(), Some("mobile"));
        assert_eq!(call.flip_count, 1);
        assert_eq!(call.legs.len(), 2);
        assert_eq!(call.legs[0].state, "Ended", "the desk leg ended");
        assert_eq!(call.legs[1].state, "Active", "the mobile leg is live");
        assert_eq!(call.json()["media_seam"], "not_wired", "no media is ever claimed wired");
    }

    #[test]
    fn cm4_flip_rejects_same_endpoint_and_non_active_calls() {
        let mut call = anchored("Active", "desk");
        assert_eq!(call.apply_flip("desk", "addr-desk", 1), Err("same_endpoint"));
        let mut ringing = anchored("Ringing", "desk");
        assert_eq!(ringing.apply_flip("mobile", "addr-mobile", 1), Err("call_not_active"));
        let mut parked = anchored("Parked", "desk");
        assert_eq!(parked.apply_flip("mobile", "addr-mobile", 1), Err("call_not_active"));
    }

    #[test]
    fn cm4_park_holds_the_leg_and_retrieve_reattaches_elsewhere() {
        let mut call = anchored("Active", "desk");
        call.apply_park("park-1".to_string(), 5).unwrap();
        assert_eq!(call.state, "Parked");
        assert_eq!(call.parked_slot.as_deref(), Some("park-1"));
        assert_eq!(call.parked_by.as_deref(), Some("desk"));
        assert_eq!(call.legs[0].state, "Held");
        call.apply_retrieve("desktop", "addr-desktop", 9).unwrap();
        assert_eq!(call.state, "Active");
        assert_eq!(call.active_endpoint.as_deref(), Some("desktop"));
        assert!(call.parked_slot.is_none());
        assert_eq!(call.legs[0].state, "Ended");
        assert_eq!(call.legs[1].state, "Active");
    }

    #[test]
    fn cm4_park_and_retrieve_state_guards() {
        let mut ringing = anchored("Ringing", "desk");
        assert_eq!(ringing.apply_park("park-1".to_string(), 1), Err("call_not_active"));
        let mut active = anchored("Active", "desk");
        assert_eq!(active.apply_retrieve("mobile", "addr-mobile", 1), Err("call_not_parked"));
        let mut ended = anchored("Active", "desk");
        ended.apply_end(1).unwrap();
        assert_eq!(ended.apply_park("park-1".to_string(), 2), Err("call_ended"));
        assert_eq!(ended.apply_end(3), Err("call_ended"), "an ended call is terminal");
    }

    #[test]
    fn cm4_park_slots_are_lowest_free_per_tenant() {
        let mut a = anchored("Parked", "desk");
        a.id = "a".to_string();
        let mut b = anchored("Parked", "desk");
        b.id = "b".to_string();
        b.parked_slot = Some("park-3".to_string());
        let other_tenant = {
            let mut c = anchored("Parked", "desk");
            c.tenant_id = "personal-family".to_string();
            c.parked_slot = Some("park-2".to_string());
            c
        };
        let calls = vec![a, b, other_tenant];
        assert_eq!(next_park_slot(&calls, "interstitium-labs"), "park-2", "park-1 and park-3 taken; the other tenant's park-2 does not count");
        assert_eq!(next_park_slot(&calls, "personal-family"), "park-1");
        assert_eq!(next_park_slot(&[], "interstitium-labs"), "park-1");
    }

    #[test]
    fn cm4_pickup_requires_a_ringing_call_and_swaps_the_leg() {
        let mut call = anchored("Ringing", "desk");
        call.apply_pickup("desktop", "addr-desktop", 3).unwrap();
        assert_eq!(call.state, "Active");
        assert_eq!(call.picked_up_by.as_deref(), Some("desktop"));
        assert_eq!(call.legs[0].state, "Ended");
        assert_eq!(call.legs[1].state, "Active");
        let mut active = anchored("Active", "desk");
        assert_eq!(active.apply_pickup("desktop", "addr-desktop", 1), Err("call_not_ringing"));
    }

    #[test]
    fn cm4_pickup_group_membership_is_the_gate() {
        let groups = vec![PickupGroupRecord {
            id: "g1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: "front desk".to_string(),
            member_endpoints: vec!["desk".to_string(), "desktop".to_string()],
            created_at: 0,
        }];
        assert!(pickup_permitted(&groups, "interstitium-labs", "desk", "desktop"));
        assert!(!pickup_permitted(&groups, "interstitium-labs", "desk", "mobile"), "not a member");
        assert!(!pickup_permitted(&groups, "interstitium-labs", "desk", "desk"), "cannot pick up your own ringing call");
        assert!(!pickup_permitted(&groups, "personal-family", "desk", "desktop"), "groups are tenant-scoped");
    }
    // --- CM-8 (lane L-46; spec row CM-8, brief label CM-13) ------------

    fn rec_policy(id: &str, mode: &str, retention_days: u32) -> RecordingPolicyRecord {
        RecordingPolicyRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            scope_kind: "did".to_string(),
            scope_id: "+14075550300".to_string(),
            did: Some("+14075550300".to_string()),
            mode: mode.to_string(),
            consent_announcement: true,
            retention_days,
            storage_class: "garage-standard".to_string(),
            storage_ref: Some("recordings/interstitium-labs".to_string()),
            created_at: 0,
            updated_at: 0,
        }
    }

    fn rec_session(id: &str, policy_id: &str, started_at: i64, stopped_at: Option<i64>) -> RecordingSessionRecord {
        RecordingSessionRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            call_id: "call-1".to_string(),
            did: "+14075550300".to_string(),
            policy_id: policy_id.to_string(),
            mode: "always".to_string(),
            consent_announcement: true,
            session_state: if stopped_at.is_some() { "closed".to_string() } else { "open".to_string() },
            capture_state: "not_captured".to_string(),
            started_at,
            stopped_at,
            created_at: started_at,
        }
    }

    #[test]
    fn cm8_policy_validation_and_resolution() {
        assert!(validate_recording_policy(&rec_policy("p1", "always", 90)).is_empty());
        assert!(validate_recording_policy(&rec_policy("p1", "sometimes", 90)).contains(&"bad_mode".to_string()));
        assert!(validate_recording_policy(&rec_policy("p1", "always", 99999)).contains(&"bad_retention_days".to_string()));
        let mut tenant_policy = rec_policy("pt", "on_demand", 30);
        tenant_policy.scope_kind = "tenant".to_string();
        tenant_policy.scope_id = "interstitium-labs".to_string();
        tenant_policy.did = None;
        let policies = vec![tenant_policy, rec_policy("pd", "always", 90)];
        assert_eq!(resolve_recording_policy(&policies, "interstitium-labs", "+14075550300").unwrap().id, "pd", "DID policy wins over tenant policy");
        assert_eq!(resolve_recording_policy(&policies, "interstitium-labs", "+1999").unwrap().id, "pt", "tenant policy is the fallback");
        assert!(resolve_recording_policy(&policies, "personal-family", "+14075550300").is_none(), "policies never resolve across tenants");
    }

    #[test]
    fn cm8_retention_plan_marks_only_expired() {
        let policies = vec![rec_policy("p-short", "always", 7), rec_policy("p-long", "always", 365)];
        let sessions = vec![
            rec_session("old", "p-short", 0, Some(100)),
            rec_session("fresh", "p-long", 0, Some(100)),
            rec_session("orphan", "p-missing", 0, Some(100)),
        ];
        let plan = retention_plan(&sessions, &policies, 8 * 86_400);
        assert_eq!(plan.len(), 2, "a session with no policy is never planned for deletion");
        assert!(plan.iter().find(|e| e.session_id == "old").unwrap().expired);
        assert!(!plan.iter().find(|e| e.session_id == "fresh").unwrap().expired);
    }

    #[test]
    fn cm8_session_json_never_claims_captured_audio() {
        let s = rec_session("rec-1", "p1", 10, Some(20));
        let j = s.json();
        assert_eq!(j["capture_state"], "not_captured");
        assert_eq!(j["media_seam"], "not_wired");
        assert_eq!(j["duration_secs"], Value::Null, "no duration is fabricated from wall time");
        assert_eq!(j["storage_ref"], Value::Null);
        assert_eq!(j["audio_artifact"], Value::Null);
        assert!(!recording_access_permitted(None));
        assert!(!recording_access_permitted(Some("member")));
        assert!(recording_access_permitted(Some("admin")));
        assert!(recording_access_permitted(Some("owner")));
        assert!(recording_access_permitted(Some("supervisor")));
    }

    // --- CM-30 (lane L-46; spec row CM-30, brief label CM-16) -----------

    fn e911_loc(id: &str, street: &str) -> E911LocationRecord {
        E911LocationRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            did: "+14075550300".to_string(),
            user_id: Some("enmanuel".to_string()),
            device_id: Some("desk-1".to_string()),
            street_address: street.to_string(),
            unit: None,
            city: "Orlando".to_string(),
            state: "FL".to_string(),
            postal_code: "32801".to_string(),
            country: "US".to_string(),
            location_detail: None,
            status: "Current".to_string(),
            version: 0,
            created_at: 0,
            superseded_at: None,
        }
    }

    #[test]
    fn cm30_registration_keeps_exactly_one_current_per_did() {
        let mut locations: Vec<E911LocationRecord> = Vec::new();
        let mut audit: Vec<E911AuditEntry> = Vec::new();
        apply_e911_registration(&mut locations, &mut audit, e911_loc("loc-1", "100 Main Street"), None, "a1".to_string(), 100);
        apply_e911_registration(&mut locations, &mut audit, e911_loc("loc-2", "200 New Street"), Some("a2".to_string()), "a3".to_string(), 200);
        let current: Vec<&E911LocationRecord> = locations.iter().filter(|l| l.status == "Current").collect();
        assert_eq!(current.len(), 1, "exactly one current location per DID");
        assert_eq!(current[0].id, "loc-2");
        assert_eq!(current[0].version, 2);
        assert_eq!(locations.len(), 2, "history is retained");
        assert_eq!(locations[0].status, "Superseded");
        assert_eq!(locations[0].superseded_at, Some(200));
        let actions: Vec<&str> = audit.iter().map(|a| a.action.as_str()).collect();
        assert_eq!(actions, vec!["registered", "superseded", "registered"]);
    }

    #[test]
    fn cm30_address_validation_rejects_incomplete_and_bad_postal() {
        assert!(validate_e911_address("100 Main Street", "Orlando", "FL", "32801", "US").is_empty());
        assert!(validate_e911_address("100 Main Street", "Orlando", "FL", "32801-1234", "US").is_empty());
        let problems = validate_e911_address("", "", "Florida", "3280", "US");
        assert!(problems.contains(&"missing_street_address".to_string()));
        assert!(problems.contains(&"missing_city".to_string()));
        assert!(problems.contains(&"bad_state".to_string()));
        assert!(problems.contains(&"bad_postal_code".to_string()));
        let problems = validate_e911_address("100 Main Street", "Orlando", "FL", "32801", "");
        assert!(problems.contains(&"missing_country".to_string()));
        assert!(postal_code_valid("CA", "K1A 0B1"));
        assert!(!postal_code_valid("US", "ABCDE"));
    }

    #[test]
    fn cm30_dispatchable_address_and_staleness_prompt() {
        let mut loc = e911_loc("loc-1", "100 Main Street");
        loc.unit = Some("Suite 4".to_string());
        loc.location_detail = Some("2nd floor".to_string());
        assert_eq!(loc.dispatchable_address(), "100 Main Street Suite 4, Orlando, FL 32801, US (2nd floor)");
        assert!(!e911_update_prompt_due(&loc, 1000));
        assert!(e911_update_prompt_due(&loc, E911_REVIEW_AFTER_SECS + 1), "Q-41: stale registrations are nagged");
        loc.status = "Superseded".to_string();
        assert!(!e911_update_prompt_due(&loc, E911_REVIEW_AFTER_SECS + 1), "history never prompts");
    }


    // --- CM-30 (lane L-97): per-user/per-device registry, prompts,
    // emergency read model -------------------------------------------

    fn svc_loc(subject_kind: &str, subject_id: &str, context: &str) -> ServiceLocationRecord {
        ServiceLocationRecord {
            id: format!("loc-{subject_id}"),
            tenant_id: "tenant-x".to_string(),
            subject_kind: subject_kind.to_string(),
            subject_id: subject_id.to_string(),
            user_id: None,
            device_id: None,
            extension: None,
            site_id: Some("site-1".to_string()),
            street_address: "100 Example Plaza".to_string(),
            unit: None,
            city: "Springfield".to_string(),
            state: "IL".to_string(),
            postal_code: "62701".to_string(),
            country: "US".to_string(),
            location_detail: None,
            verification_state: "self_reported".to_string(),
            reported_location_context: Some(context.to_string()),
            created_at: 100,
            updated_at: 100,
        }
    }

    fn obs(subject_id: &str, context: Option<&str>, site: Option<&str>) -> LocationObservation {
        LocationObservation {
            subject_kind: "device".to_string(),
            subject_id: subject_id.to_string(),
            reported_location_context: context.map(|c| c.to_string()),
            site_id: site.map(|c| c.to_string()),
        }
    }

    #[test]
    fn cm30_l97_prompt_for_unregistered_subject_only() {
        let locations = vec![svc_loc("device", "dev-1", "site-alpha")];
        let cands = prompt_candidates(
            &locations,
            &[],
            "tenant-x",
            &[obs("dev-1", Some("site-alpha"), Some("site-1")), obs("dev-2", None, None)],
        );
        assert_eq!(cands.len(), 1, "registered + unchanged subject yields no prompt");
        assert_eq!(cands[0].subject_id, "dev-2");
        assert_eq!(cands[0].reason, "no_registered_location");
        assert_eq!(cands[0].state, "pending");
        assert!(cands[0].registered_location_id.is_none());
    }

    #[test]
    fn cm30_l97_prompt_on_context_and_site_change() {
        let locations = vec![svc_loc("device", "dev-1", "site-alpha")];
        let cands = prompt_candidates(&locations, &[], "tenant-x", &[obs("dev-1", Some("site-beta"), None)]);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].reason, "reported_context_changed");
        assert_eq!(cands[0].registered_location_id.as_deref(), Some("loc-dev-1"));
        let cands = prompt_candidates(&locations, &[], "tenant-x", &[obs("dev-1", None, Some("site-2"))]);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].reason, "site_assignment_changed");
        // Tenant isolation: another tenant's registry does not count.
        let cands = prompt_candidates(&locations, &[], "tenant-y", &[obs("dev-1", Some("site-alpha"), Some("site-1"))]);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].reason, "no_registered_location");
    }

    #[test]
    fn cm30_l97_prompt_derivation_dedupes_unresolved() {
        let existing = LocationPromptRecord {
            id: "p-1".to_string(),
            tenant_id: "tenant-x".to_string(),
            subject_kind: "device".to_string(),
            subject_id: "dev-9".to_string(),
            reason: "no_registered_location".to_string(),
            reported_context: None,
            registered_location_id: None,
            state: "pending".to_string(),
            created_at: 1,
            updated_at: 1,
            acknowledged_at: None,
            resolved_location_id: None,
        };
        let cands = prompt_candidates(&[], &[existing.clone()], "tenant-x", &[obs("dev-9", None, None)]);
        assert!(cands.is_empty(), "an unresolved prompt suppresses a duplicate");
        let mut resolved = existing;
        resolved.state = "resolved".to_string();
        let cands = prompt_candidates(&[], &[resolved], "tenant-x", &[obs("dev-9", None, None)]);
        assert_eq!(cands.len(), 1, "a resolved prompt does not suppress a fresh one");
    }

    #[test]
    fn cm30_l97_prompt_transition_lifecycle() {
        assert_eq!(prompt_transition("pending", "acknowledge"), Ok("acknowledged"));
        assert_eq!(prompt_transition("pending", "resolve"), Ok("resolved"));
        assert_eq!(prompt_transition("acknowledged", "resolve"), Ok("resolved"));
        assert_eq!(prompt_transition("acknowledged", "acknowledge"), Err("prompt_already_acknowledged"));
        assert_eq!(prompt_transition("resolved", "acknowledge"), Err("prompt_already_resolved"));
        assert_eq!(prompt_transition("resolved", "resolve"), Err("prompt_already_resolved"));
    }

    #[test]
    fn cm30_l97_emergency_view_registered_and_unregistered() {
        let locations = vec![svc_loc("user", "user-a", "site-alpha")];
        let view = emergency_location_view(&locations, "tenant-x", "user", "user-a");
        assert_eq!(view["registration_state"], "registered");
        assert_eq!(view["dispatchable_address"], "100 Example Plaza, Springfield, IL 62701, US");
        assert_eq!(view["routing_seam"], "not_wired");
        assert_eq!(view["routed"], false);
        assert_eq!(view["emergency_call_placed"], false);
        assert_eq!(view["ali_submitted"], false);
        let view = emergency_location_view(&locations, "tenant-x", "device", "dev-none");
        assert_eq!(view["registration_state"], "unregistered", "absence is explicit, never silent");
        assert_eq!(view["registered"], false);
        assert!(view["location"].is_null());
        assert_eq!(view["routed"], false);
    }

    #[test]
    fn cm30_l97_verification_state_is_closed_recorded_vocabulary() {
        assert_eq!(parse_verification_state(None).as_deref(), Some("self_reported"));
        assert_eq!(parse_verification_state(Some("verified")).as_deref(), Some("verified"));
        assert_eq!(parse_verification_state(Some("self-reported")).as_deref(), Some("self_reported"));
        assert!(parse_verification_state(Some("ali_checked")).is_none(), "no ALI state exists to claim");
        assert_eq!(parse_location_subject_kind("device"), Some("device"));
        assert!(parse_location_subject_kind("did").is_none(), "the L-97 registry is per user/device, not per DID");
    }

    // --- CM-30 (lane L-129): unified registry --------------------

    fn uni_did(id: &str, street: &str) -> E911RegistryRecord {
        E911RegistryRecord::from_did_record(&e911_loc(id, street))
    }

    fn uni_svc(subject_kind: &str, subject_id: &str, context: &str) -> E911RegistryRecord {
        let mut rec = E911RegistryRecord::from_service_record(&svc_loc(subject_kind, subject_id, context));
        rec.tenant_id = "interstitium-labs".to_string();
        rec
    }

    #[test]
    fn cm30_l129_unified_store_supersedes_did_records_only() {
        // One store, both kinds: a per-DID registration supersedes
        // only per-DID records for that DID — the per-subject
        // record sharing the store is untouched, and vice versa
        // the subject record keeps its own identity throughout.
        let mut registry = vec![uni_svc("user", "enmanuel", "site-alpha")];
        let mut audit: Vec<E911AuditEntry> = Vec::new();
        apply_e911_registration_unified(&mut registry, &mut audit, uni_did("loc-1", "100 Main Street"), None, "a1".to_string(), 100);
        apply_e911_registration_unified(&mut registry, &mut audit, uni_did("loc-2", "200 New Street"), Some("a2".to_string()), "a3".to_string(), 200);
        let dids: Vec<&E911RegistryRecord> = registry.iter().filter(|r| r.subject_kind == "did").collect();
        assert_eq!(dids.len(), 2, "per-DID history is retained in the unified store");
        let currents: Vec<&&E911RegistryRecord> = dids.iter().filter(|r| r.status == "Current").collect();
        assert_eq!(currents.len(), 1, "exactly one current per DID in the unified store");
        assert_eq!(currents[0].id, "loc-2");
        assert_eq!(currents[0].version, 2);
        let svc = registry.iter().find(|r| r.subject_kind == "user").unwrap();
        assert_eq!(svc.status, "Current");
        assert_eq!(svc.street_address, "100 Example Plaza", "the subject record is not superseded by a DID registration");
        let actions: Vec<&str> = audit.iter().map(|a| a.action.as_str()).collect();
        assert_eq!(actions, vec!["registered", "superseded", "registered"], "the shared audit trail is unchanged in shape and order");
        // Shared staleness derivation over the unified record.
        assert!(registry_update_prompt_due(currents[0], 200 + E911_REVIEW_AFTER_SECS));
        assert!(!registry_update_prompt_due(dids[0], 200 + E911_REVIEW_AFTER_SECS), "superseded history never prompts");
    }

    #[test]
    fn cm30_l129_migration_accounts_for_every_legacy_record() {
        // A store carrying BOTH legacy sections — superseded
        // per-DID history, a current per-DID record, a
        // per-subject record, audit entries and a prompt record
        // — folds into the one registry with nothing lost.
        let mut store = Store::default();
        let mut old = e911_loc("loc-1", "100 Main Street");
        old.status = "Superseded".to_string();
        old.version = 1;
        old.created_at = 100;
        old.superseded_at = Some(200);
        store.e911_locations.push(old);
        let mut cur = e911_loc("loc-2", "200 New Street");
        cur.version = 2;
        cur.created_at = 200;
        store.e911_locations.push(cur);
        store.e911_service_locations.push(svc_loc("device", "dev-1", "site-alpha"));
        store.e911_audit.push(E911AuditEntry {
            id: "a1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            did: "+14075550300".to_string(),
            location_id: "loc-1".to_string(),
            action: "registered".to_string(),
            actor: None,
            at_unix: 100,
        });
        store.e911_location_prompts.push(LocationPromptRecord {
            id: "p-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            subject_kind: "device".to_string(),
            subject_id: "dev-1".to_string(),
            reason: "reported_context_changed".to_string(),
            reported_context: Some("site-beta".to_string()),
            registered_location_id: Some("loc-dev-1".to_string()),
            state: "pending".to_string(),
            created_at: 300,
            updated_at: 300,
            acknowledged_at: None,
            resolved_location_id: None,
        });
        store.migrate_e911();
        assert!(store.e911_locations.is_empty(), "the legacy per-DID section is consumed, not kept");
        assert!(store.e911_service_locations.is_empty(), "the legacy per-subject section is consumed, not kept");
        assert_eq!(store.e911_registry.len(), 3, "2 per-DID + 1 per-subject, record for record");
        let migrated_old = store.e911_registry.iter().find(|r| r.id == "loc-1").unwrap();
        assert_eq!(migrated_old.subject_kind, "did");
        assert_eq!(migrated_old.subject_id, "+14075550300");
        assert_eq!(migrated_old.status, "Superseded", "superseded history migrates as history");
        assert_eq!(migrated_old.version, 1);
        assert_eq!(migrated_old.superseded_at, Some(200));
        assert_eq!(migrated_old.street_address, "100 Main Street");
        let migrated_cur = store.e911_registry.iter().find(|r| r.id == "loc-2").unwrap();
        assert_eq!(migrated_cur.status, "Current");
        assert_eq!(migrated_cur.version, 2);
        let migrated_svc = store.e911_registry.iter().find(|r| r.id == "loc-dev-1").unwrap();
        assert_eq!(migrated_svc.subject_kind, "device");
        assert_eq!(migrated_svc.subject_id, "dev-1");
        assert_eq!(migrated_svc.verification_state.as_deref(), Some("self_reported"));
        assert_eq!(migrated_svc.reported_location_context.as_deref(), Some("site-alpha"));
        assert_eq!(migrated_svc.site_id.as_deref(), Some("site-1"));
        // Audit and prompts are separate sections, untouched.
        assert_eq!(store.e911_audit.len(), 1);
        assert_eq!(store.e911_location_prompts.len(), 1);
        // Projections round-trip: the migrated records read back
        // in both legacy shapes with every carried field intact.
        let back = migrated_cur.to_did_record().unwrap();
        assert_eq!(back.did, "+14075550300");
        assert_eq!(back.dispatchable_address(), "200 New Street, Orlando, FL 32801, US");
        let back = migrated_svc.to_service_record().unwrap();
        assert_eq!(back.dispatchable_address(), "100 Example Plaza, Springfield, IL 62701, US");
        // Idempotent: migrating again changes nothing.
        store.migrate_e911();
        assert_eq!(store.e911_registry.len(), 3);
    }

    #[test]
    fn cm30_l129_dispatchable_resolution_did_wins_then_assigned_user_fallback() {
        // The DID-to-subject assignment in the model is the
        // CM-22 number registry's assignee. Conflict case: both
        // a current per-DID record and the assigned user's own
        // record exist, with different addresses — the per-DID
        // record wins for that DID's dispatchable read.
        let mut store = Store::default();
        let mut number = NumberRecord::from_number(&Number::new(
            "+14075550300",
            "interstitium-labs",
            Carrier::Telnyx,
            NumberKind::Voice,
        ));
        number.assignee_user_id = Some("enmanuel".to_string());
        store.numbers.push(number);
        store.e911_registry.push(uni_svc("user", "enmanuel", "site-alpha"));
        let res = resolve_dispatchable_location(&store, "interstitium-labs", "+14075550300").unwrap();
        assert_eq!(res.source, "assigned_subject_record", "no per-DID record yet: the assigned user's record is the fallback");
        assert_eq!(res.record.street_address, "100 Example Plaza");
        assert_eq!(res.assigned_user_id.as_deref(), Some("enmanuel"));
        store.e911_registry.push(uni_did("loc-1", "100 Main Street"));
        let res = resolve_dispatchable_location(&store, "interstitium-labs", "+14075550300").unwrap();
        assert_eq!(res.source, "per_did_record", "an explicit per-DID record wins over the assigned subject's record");
        assert_eq!(res.record.street_address, "100 Main Street");
        // A superseded per-DID record is history, not a current
        // registration: resolution falls back again.
        store.e911_registry.iter_mut().filter(|r| r.subject_kind == "did").for_each(|r| {
            r.status = "Superseded".to_string();
            r.superseded_at = Some(999);
        });
        let res = resolve_dispatchable_location(&store, "interstitium-labs", "+14075550300").unwrap();
        assert_eq!(res.source, "assigned_subject_record");
        // No assignment and no records at all: no resolution,
        // and no device fallback is invented (the model has no
        // DID-to-device assignment).
        assert!(resolve_dispatchable_location(&store, "interstitium-labs", "+19995550100").is_none());
        assert!(resolve_dispatchable_location(&store, "personal-family", "+14075550300").is_none(), "resolution is tenant-scoped");
        // The per-subject emergency view stays subject-exact
        // over the same unified store.
        let view = emergency_location_view_unified(&store.e911_registry, "interstitium-labs", "user", "enmanuel");
        assert_eq!(view["registration_state"], "registered");
        assert_eq!(view["ali_submitted"], false);
        assert_eq!(view["emergency_call_placed"], false);
    }

    // --- CM-5 (lane L-56) -------------------------------------------------

    fn cm5_queue(strategy: QueueRingStrategy) -> CallQueueRecord {
        CallQueueRecord {
            id: "queue-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: "support".to_string(),
            members: vec![
                QueueMember { member_id: "ana".to_string(), address: "201".to_string() },
                QueueMember { member_id: "ben".to_string(), address: "202".to_string() },
                QueueMember { member_id: "cy".to_string(), address: "203".to_string() },
            ],
            ring_strategy: strategy,
            greeting_ref: Some("garage://prompts/support-greeting.wav".to_string()),
            hold_music_ref: Some("garage://prompts/hold-music.wav".to_string()),
            hold_message_ref: Some("garage://prompts/hold-message.wav".to_string()),
            announce_position: true,
            announce_wait: true,
            announcement_interval_secs: 30,
            max_wait_secs: 0,
            average_handle_time_secs: 120,
            ring_timeout_secs: 20,
            overflow: QueueOverflow::ToVoicemail { box_ref: "box-support".to_string() },
            rotation_cursor: 0,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn cm5_state(member_id: &str, available: bool, last: Option<i64>) -> QueueMemberStateRecord {
        QueueMemberStateRecord {
            tenant_id: "interstitium-labs".to_string(),
            queue_id: "queue-1".to_string(),
            member_id: member_id.to_string(),
            available,
            last_call_completed_at: last,
            updated_at: 0,
        }
    }

    fn cm5_entry(id: &str, enqueued_at: i64) -> QueueEntryRecord {
        QueueEntryRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            queue_id: "queue-1".to_string(),
            caller: "+16175550199".to_string(),
            call_id: None,
            state: "Waiting".to_string(),
            enqueued_at,
            dequeued_at: None,
            callback_number: None,
            callback_requested_at: None,
            created_at: enqueued_at,
            updated_at: enqueued_at,
        }
    }

    #[test]
    fn cm5_simultaneous_plan_rings_all_available_at_offset_zero() {
        let q = cm5_queue(QueueRingStrategy::Simultaneous);
        let states = vec![cm5_state("ana", true, Some(0)), cm5_state("ben", false, Some(0)), cm5_state("cy", true, Some(0))];
        let plan = evaluate_queue_ring_plan(&q, &states, &[], 1000);
        assert_eq!(plan.disposition, "ring");
        assert!(plan.simultaneous);
        let ids: Vec<&str> = plan.legs.iter().map(|l| l.member_id.as_str()).collect();
        assert_eq!(ids, vec!["ana", "cy"], "only available members, in member order");
        assert!(plan.legs.iter().all(|l| l.start_offset_secs == 0));
    }

    #[test]
    fn cm5_member_without_reported_state_is_not_available() {
        let q = cm5_queue(QueueRingStrategy::Simultaneous);
        let plan = evaluate_queue_ring_plan(&q, &[], &[], 1000);
        assert_eq!(plan.disposition, "overflow", "absence of a report is never read as presence");
        assert_eq!(plan.overflow_disposition.as_deref(), Some("voicemail"));
        assert_eq!(plan.overflow_target.as_deref(), Some("box-support"));
        assert!(plan.legs.is_empty());
    }

    #[test]
    fn cm5_rotating_plan_starts_at_cursor_and_advances() {
        let mut q = cm5_queue(QueueRingStrategy::Rotating);
        let states = vec![cm5_state("ana", true, Some(0)), cm5_state("ben", true, Some(0)), cm5_state("cy", true, Some(0))];
        let plan = evaluate_queue_ring_plan(&q, &states, &[], 1000);
        assert_eq!(plan.legs[0].member_id, "ana");
        assert_eq!(plan.next_cursor, 1);
        q.rotation_cursor = plan.next_cursor;
        let plan = evaluate_queue_ring_plan(&q, &states, &[], 1000);
        let ids: Vec<&str> = plan.legs.iter().map(|l| l.member_id.as_str()).collect();
        assert_eq!(ids, vec!["ben", "cy", "ana"], "rotation wraps in member order");
        let offsets: Vec<u32> = plan.legs.iter().map(|l| l.start_offset_secs).collect();
        assert_eq!(offsets, vec![0, 20, 40]);
        assert_eq!(plan.next_cursor, 2);
    }

    #[test]
    fn cm5_longest_idle_orders_by_idle_desc_with_member_order_tiebreak() {
        let q = cm5_queue(QueueRingStrategy::LongestIdle);
        // At t=1000: ana idle 100, ben never completed (idle MAX), cy idle 100 (tie with ana -> member order).
        let states = vec![cm5_state("ana", true, Some(900)), cm5_state("ben", true, None), cm5_state("cy", true, Some(900))];
        let plan = evaluate_queue_ring_plan(&q, &states, &[], 1000);
        let ids: Vec<&str> = plan.legs.iter().map(|l| l.member_id.as_str()).collect();
        assert_eq!(ids, vec!["ben", "ana", "cy"]);
        assert_eq!(plan.legs[0].idle_secs, i64::MAX);
    }

    #[test]
    fn cm5_max_wait_exceeded_overflows_even_with_available_members() {
        let mut q = cm5_queue(QueueRingStrategy::Simultaneous);
        q.max_wait_secs = 60;
        let states = vec![cm5_state("ana", true, Some(0))];
        let entries = vec![cm5_entry("e-old", 0), cm5_entry("e-new", 990)];
        let plan = evaluate_queue_ring_plan(&q, &states, &entries, 1000);
        assert_eq!(plan.disposition, "overflow");
        assert_eq!(plan.overflow_entry_id.as_deref(), Some("e-old"));
    }

    #[test]
    fn cm5_position_is_one_based_by_enqueue_order_and_estimate_uses_stated_aht() {
        let q = cm5_queue(QueueRingStrategy::Simultaneous);
        let mut gone = cm5_entry("e-gone", 10);
        gone.state = "Dequeued".to_string();
        let entries = vec![cm5_entry("e2", 200), gone, cm5_entry("e1", 100), cm5_entry("e3", 300)];
        assert_eq!(queue_position(&entries, "queue-1", "e1"), Some(1));
        assert_eq!(queue_position(&entries, "queue-1", "e2"), Some(2), "dequeued callers hold no position");
        assert_eq!(queue_position(&entries, "queue-1", "e-gone"), None);
        // (3-1) x 120s stated AHT / 2 available = 120s estimated.
        assert_eq!(estimated_wait_secs(&q, 3, 2), Some(120));
        assert_eq!(estimated_wait_secs(&q, 1, 2), Some(0));
        let mut no_aht = cm5_queue(QueueRingStrategy::Simultaneous);
        no_aht.average_handle_time_secs = 0;
        assert_eq!(estimated_wait_secs(&no_aht, 3, 2), None, "no stated AHT, no invented estimate");
    }

    #[test]
    fn cm5_callback_removes_caller_from_waiting_and_records_number_not_placed() {
        let mut e = cm5_entry("e1", 100);
        e.apply_callback("+16175550199", 200).unwrap();
        assert_eq!(e.state, "CallbackRequested");
        assert_eq!(e.callback_number.as_deref(), Some("+16175550199"));
        let j = e.json();
        assert_eq!(j["callback_state"], "requested_not_placed", "no callback call is ever claimed placed");
        assert_eq!(j["media_seam"], "not_wired");
        assert_eq!(e.apply_callback("+1", 300), Err("entry_not_waiting"));
        assert_eq!(e.apply_dequeue(300), Err("entry_not_waiting"));
    }

    #[test]
    fn cm5_queue_validation_and_ai_receptionist_overflow() {
        assert!(validate_queue(&cm5_queue(QueueRingStrategy::Simultaneous)).is_empty());
        let mut q = cm5_queue(QueueRingStrategy::Simultaneous);
        q.members.push(QueueMember { member_id: "ana".to_string(), address: "299".to_string() });
        assert!(validate_queue(&q).contains(&"duplicate_member_id".to_string()));
        let mut q = cm5_queue(QueueRingStrategy::Simultaneous);
        q.overflow = QueueOverflow::AiReceptionist { receptionist_ref: "cm18-main".to_string() };
        let (name, target) = q.overflow.parts();
        assert_eq!(name, "ai_receptionist", "row CM-5 overflow includes the AI receptionist, CM-18");
        assert_eq!(target.as_deref(), Some("cm18-main"));
        let plan = evaluate_queue_ring_plan(&q, &[], &[], 0);
        assert_eq!(plan.overflow_disposition.as_deref(), Some("ai_receptionist"));
        let qj = cm5_queue(QueueRingStrategy::Simultaneous).json();
        assert_eq!(qj["media_seam"], "not_wired");
        assert_eq!(qj["greeting_ref"], "garage://prompts/support-greeting.wav", "greetings are Garage-held prompt refs only");
    }
    // --- CM-9 (lane L-59) -------------------------------------------------

    fn conf_record(kind: &str) -> ConferenceRecord {
        ConferenceRecord {
            id: "conf-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: "weekly".to_string(),
            bridge_did: "+14075550100".to_string(),
            host_pin_hash: hash_pin("salt-host", "2468"),
            host_pin_salt: "salt-host".to_string(),
            participant_pin_hash: hash_pin("salt-part", "1357"),
            participant_pin_salt: "salt-part".to_string(),
            max_participants: 10,
            kind: kind.to_string(),
            scheduled_start: if kind == "scheduled" { Some(1000) } else { None },
            scheduled_end: if kind == "scheduled" { Some(2000) } else { None },
            host_required: false,
            recording_policy_id: None,
            state: if kind == "scheduled" { "Scheduled".to_string() } else { "Open".to_string() },
            locked: false,
            failed_pin_attempts: 0,
            pin_lockout_threshold: 3,
            pin_locked: false,
            created_at: 0,
            updated_at: 0,
            ended_at: None,
        }
    }

    #[test]
    fn cm9_pin_hashing_is_salted_and_role_separated() {
        let c = conf_record("ad_hoc");
        assert!(verify_pin(&c, "2468", "host"));
        assert!(verify_pin(&c, "1357", "participant"));
        assert!(!verify_pin(&c, "2468", "participant"), "host PIN never validates as participant");
        assert!(!verify_pin(&c, "1357", "host"), "participant PIN never validates as host");
        assert!(!verify_pin(&c, "0000", "host"));
        assert_eq!(pin_role(&c, "2468"), Some("host"));
        assert_eq!(pin_role(&c, "1357"), Some("participant"));
        assert_eq!(pin_role(&c, "9999"), None);
        assert_ne!(hash_pin("salt-a", "2468"), hash_pin("salt-b", "2468"), "salt changes the digest");
        assert!(!c.json().to_string().contains("2468"), "no plaintext PIN in the record JSON");
        assert!(c.host_pin_hash.len() > 20 && !c.host_pin_hash.contains("2468"));
    }

    #[test]
    fn cm9_pin_lockout_trips_at_threshold_and_host_unlock_clears() {
        let mut c = conf_record("ad_hoc");
        assert!(!c.apply_failed_pin_attempt(1));
        assert!(!c.apply_failed_pin_attempt(2));
        assert!(c.apply_failed_pin_attempt(3), "third failure trips the threshold of 3");
        assert!(c.pin_locked);
        c.apply_pin_unlock(4);
        assert!(!c.pin_locked);
        assert_eq!(c.failed_pin_attempts, 0);
        c.apply_failed_pin_attempt(5);
        c.apply_successful_pin_attempt(6);
        assert_eq!(c.failed_pin_attempts, 0, "success clears the consecutive count");
    }

    #[test]
    fn cm9_lifecycle_evaluator_phases() {
        let c = conf_record("scheduled");
        assert_eq!(evaluate_conference_state(&c, 0, 500), "Scheduled");
        assert_eq!(evaluate_conference_state(&c, 0, 1000), "Open", "window reached");
        assert_eq!(evaluate_conference_state(&c, 2, 1500), "Active", "scheduled + window reached + roster = Active");
        let mut active = conf_record("scheduled");
        active.state = "Active".to_string();
        assert_eq!(evaluate_conference_state(&active, 2, 1500), "Active");
        assert_eq!(evaluate_conference_state(&active, 0, 1500), "Open", "empty roster reopens");
        assert_eq!(evaluate_conference_state(&active, 0, 2000), "Ended", "window end + empty roster");
        assert_eq!(evaluate_conference_state(&active, 2, 2500), "Active", "window end with roster stays active");
        let adhoc = conf_record("ad_hoc");
        assert_eq!(evaluate_conference_state(&adhoc, 0, 9999), "Open", "ad-hoc starts and stays Open");
        let mut ended = conf_record("ad_hoc");
        ended.apply_end(10).unwrap();
        assert_eq!(evaluate_conference_state(&ended, 0, 20), "Ended", "Ended is terminal");
        assert_eq!(ended.apply_end(11), Err("conference_ended"));
    }

    #[test]
    fn cm9_validation_and_participant_state_guards() {
        assert!(validate_conference(&conf_record("ad_hoc")).is_empty());
        let mut bad = conf_record("scheduled");
        bad.scheduled_end = Some(500);
        assert!(validate_conference(&bad).contains(&"bad_scheduled_window".to_string()));
        let mut p = ConferenceParticipantRecord {
            id: "cp-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            conference_id: "conf-1".to_string(),
            participant_id: "ana".to_string(),
            role: "participant".to_string(),
            joined_via: "participant_pin".to_string(),
            state: "Joined".to_string(),
            muted: false,
            joined_at: 0,
            left_at: None,
            created_at: 0,
        };
        p.apply_mute(true).unwrap();
        assert!(p.muted);
        assert_eq!(p.json()["mute_affects_audio"], false);
        assert_eq!(p.json()["media_seam"], "not_wired");
        p.apply_remove(5).unwrap();
        assert_eq!(p.state, "Removed");
        assert_eq!(p.apply_mute(false), Err("participant_not_joined"));
        assert_eq!(p.apply_leave(6), Err("participant_not_joined"));
    }
    // --- CM-26 (lane L-61) ------------------------------------------------

    fn cm26_cdr(id: &str, disposition: &str, started_at: i64, queue_id: Option<&str>) -> CallDetailRecord {
        CallDetailRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            call_id: Some(format!("call-{id}")),
            caller: "+16175550199".to_string(),
            callee: "+14075550300".to_string(),
            queue_id: queue_id.map(|q| q.to_string()),
            queue_entry_id: None,
            started_at,
            ended_at: started_at + 60,
            disposition: disposition.to_string(),
            queue_overflowed: false,
            overflow_disposition: None,
            queue_wait_secs: None,
            source: "adapter_ingest".to_string(),
            qos: None,
            ai_flags: CdrAiFlags::default(),
            created_at: started_at + 60,
        }
    }

    #[test]
    fn cm26_cdr_only_for_ended_calls_and_duration_from_own_timestamps() {
        let mut call = anchored("Active", "desk");
        call.created_at = 1000;
        call.updated_at = 1090;
        assert!(cdr_from_anchored_call(&call, "answered", None, false, None, None, CdrAiFlags::default(), None, "cdr-1".to_string(), 1090).is_none(),
            "a live call has no CDR");
        call.apply_end(1090).unwrap();
        let cdr = cdr_from_anchored_call(&call, "answered", None, false, None, None, CdrAiFlags::default(), None, "cdr-1".to_string(), 1090).unwrap();
        assert_eq!(cdr.duration_secs(), 90);
        assert_eq!(cdr.source, "anchored_call_finalize");
        assert_eq!(cdr.json()["qos"], Value::Null, "no qos block is invented at finalization");
    }

    #[test]
    fn cm26_answer_rate_definition_and_empty_set() {
        assert_eq!(answer_rate(&[]), None, "empty set is null, never 0/0 as a rate");
        let rejected_only = vec![cm26_cdr("r1", "rejected", 0, None), cm26_cdr("v1", "voicemail", 0, None)];
        assert_eq!(answer_rate(&rejected_only), None, "rejected/voicemail are outside the definition");
        let mixed = vec![
            cm26_cdr("a1", "answered", 0, None),
            cm26_cdr("a2", "answered", 0, None),
            cm26_cdr("a3", "answered", 0, None),
            cm26_cdr("m1", "missed", 0, None),
            cm26_cdr("r1", "rejected", 0, None),
        ];
        assert_eq!(answer_rate(&mixed), Some(0.75), "3 answered / (3 answered + 1 missed)");
    }

    #[test]
    fn cm26_volume_buckets_by_hour_and_day() {
        // 2026-11-16 00:00 UTC = 1794787200; hours at +0, +1800 (same hour), +3600, next day.
        let base: i64 = 1_794_787_200;
        let cdrs = vec![
            cm26_cdr("1", "answered", base, None),
            cm26_cdr("2", "missed", base + 1800, None),
            cm26_cdr("3", "answered", base + 3600, None),
            cm26_cdr("4", "voicemail", base + 86_400, None),
        ];
        let hours = volume_buckets(&cdrs, "hour");
        assert_eq!(hours.len(), 3);
        assert_eq!(hours[0].total, 2);
        assert_eq!(hours[0].answered, 1);
        assert_eq!(hours[0].missed, 1);
        assert_eq!(hours[1].bucket_start, base + 3600);
        let days = volume_buckets(&cdrs, "day");
        assert_eq!(days.len(), 2);
        assert_eq!(days[0].total, 3);
        assert_eq!(days[1].voicemail, 1);
    }

    #[test]
    fn cm26_queue_performance_waits_from_dequeued_entries_only() {
        let mut e1 = cm5_entry("qe1", 100);
        e1.apply_dequeue(160).unwrap();
        let mut e2 = cm5_entry("qe2", 100);
        e2.apply_dequeue(220).unwrap();
        let waiting = cm5_entry("qe3", 100);
        let mut cdr = cm26_cdr("c1", "answered", 100, Some("queue-1"));
        let mut over = cm26_cdr("c2", "missed", 100, Some("queue-1"));
        over.queue_overflowed = true;
        let perf = queue_performance(&[cdr.clone(), over], &[e1, e2, waiting]);
        assert_eq!(perf.len(), 1);
        assert_eq!(perf[0].offered, 3, "offered counts entry records");
        assert_eq!(perf[0].answered, 1);
        assert_eq!(perf[0].overflowed, 1);
        assert_eq!(perf[0].average_wait_secs, Some(90.0), "(60 + 120) / 2 dequeued entries; the waiting entry contributes no wait");
        assert_eq!(perf[0].wait_sample_size, 2);
        cdr.queue_id = None;
        let perf = queue_performance(&[cdr], &[]);
        assert!(perf.is_empty(), "no queue records, no queue performance rows");
    }

    #[test]
    fn cm26_missed_analysis_groups_and_retains_callers() {
        let mut m1 = cm26_cdr("m1", "missed", 1_794_787_200, Some("queue-1"));
        let mut m2 = cm26_cdr("m2", "missed", 1_794_787_200 + 600, Some("queue-1"));
        m2.caller = "+14075550111".to_string();
        let a = cm26_cdr("a1", "answered", 1_794_787_200, Some("queue-1"));
        let analysis = missed_call_analysis(&[m1.clone(), m2.clone(), a]);
        assert_eq!(analysis.total_missed, 2);
        assert_eq!(analysis.by_did[0].key, "+14075550300");
        assert_eq!(analysis.by_did[0].count, 2);
        assert_eq!(analysis.by_queue[0].key, "queue-1");
        assert_eq!(analysis.by_hour[0].count, 2, "both missed calls fall in the same UTC hour");
        let callers: Vec<&str> = analysis.callback_list.iter().map(|c| c["caller"].as_str().unwrap()).collect();
        assert!(callers.contains(&"+16175550199") && callers.contains(&"+14075550111"),
            "missed callers are retained for callbacks");
        let _ = (&mut m1, &mut m2);
    }

    #[test]
    fn cm26_qos_aggregates_only_reported_samples() {
        let mut with = cm26_cdr("q1", "answered", 0, None);
        with.qos = Some(CdrQos { mos: Some(4.0), jitter_ms: Some(10.0), packet_loss_pct: Some(1.0), latency_ms: None });
        let mut with2 = cm26_cdr("q2", "answered", 0, None);
        with2.qos = Some(CdrQos { mos: Some(5.0), jitter_ms: None, packet_loss_pct: Some(3.0), latency_ms: Some(80.0) });
        let without = cm26_cdr("q3", "answered", 0, None);
        let report = qos_report(&[with, with2, without]);
        assert_eq!(report.sample_size, 2);
        assert_eq!(report.unmeasured_count, 1, "the CDR without a qos block is unmeasured, never estimated");
        assert_eq!(report.mos.average, Some(4.5));
        assert_eq!(report.mos.sample_size, 2);
        assert_eq!(report.jitter_ms.average, Some(10.0));
        assert_eq!(report.jitter_ms.sample_size, 1, "per-metric samples: only one CDR reported jitter");
        assert_eq!(report.packet_loss_pct.average, Some(2.0));
        let empty = qos_report(&[cm26_cdr("q4", "missed", 0, None)]);
        assert_eq!(empty.sample_size, 0);
        assert_eq!(empty.mos.average, None, "no reported samples, no synthesized MOS");
    }

    #[test]
    fn cm26_report_schedule_validation() {
        let ok = ReportScheduleRecord {
            id: "rs-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            report_kind: "summary".to_string(),
            cadence: "daily".to_string(),
            recipient: "ops@example.com".to_string(),
            granularity: "day".to_string(),
            enabled: true,
            created_at: 0,
            updated_at: 0,
        };
        assert!(validate_report_schedule(&ok).is_empty());
        assert_eq!(ok.json()["delivery_state"], "not_delivered", "a schedule definition never claims delivery");
        assert_eq!(ok.json()["delivery_seam"], "not_wired");
        let mut bad = ok.clone();
        bad.report_kind = "everything".to_string();
        bad.cadence = "hourly".to_string();
        bad.recipient = " ".to_string();
        let problems = validate_report_schedule(&bad);
        assert!(problems.contains(&"bad_report_kind".to_string()));
        assert!(problems.contains(&"bad_cadence".to_string()));
        assert!(problems.contains(&"empty_recipient".to_string()));
    }
    // --- CM-10 (lane L-67) ------------------------------------------------

    fn cm10_state(extension: &str, reported: &str) -> ExtensionStateRecord {
        ExtensionStateRecord {
            tenant_id: "interstitium-labs".to_string(),
            extension: extension.to_string(),
            reported_state: reported.to_string(),
            updated_at: 0,
        }
    }

    #[test]
    fn cm10_lamp_derivation_from_call_states() {
        // Ringing anchored call at the extension -> Ringing, from calls.
        let ringing = vec![anchored("Ringing", "1002")];
        let lamp = derive_lamp_state("interstitium-labs", "1002", &ringing, &[]);
        assert_eq!(lamp.lamp_state, "Ringing");
        assert_eq!(lamp.derived_from, "anchored_calls");
        assert_eq!(lamp.anchored_call_ids, vec!["call-1".to_string()]);

        // Active anchored call -> InCall.
        let active = vec![anchored("Active", "1002")];
        let lamp = derive_lamp_state("interstitium-labs", "1002", &active, &[]);
        assert_eq!(lamp.lamp_state, "InCall");
        assert_eq!(lamp.derived_from, "anchored_calls");

        // Parked call (held leg) -> Held, and it wins over an active call.
        let mut parked = anchored("Parked", "1002");
        parked.id = "call-parked".to_string();
        let both = vec![anchored("Active", "1002"), parked];
        let lamp = derive_lamp_state("interstitium-labs", "1002", &both, &[]);
        assert_eq!(lamp.lamp_state, "Held");
        assert_eq!(lamp.anchored_call_ids.len(), 2);

        // An ended call never lights a lamp; other tenants' calls neither.
        let mut ended = anchored("Active", "1002");
        ended.apply_end(1).unwrap();
        let lamp = derive_lamp_state("interstitium-labs", "1002", &[ended], &[]);
        assert_eq!(lamp.lamp_state, "Idle");
        assert_eq!(lamp.derived_from, "none");
        let other = vec![anchored("Active", "1002")];
        let lamp = derive_lamp_state("personal-family", "1002", &other, &[]);
        assert_eq!(lamp.lamp_state, "Idle", "calls are tenant-scoped inputs");
        assert_eq!(lamp.derived_from, "none");

        // A call at a DIFFERENT extension does not light this lamp.
        let elsewhere = vec![anchored("Active", "1009")];
        let lamp = derive_lamp_state("interstitium-labs", "1002", &elsewhere, &[]);
        assert_eq!(lamp.derived_from, "none");
    }

    #[test]
    fn cm10_lamp_derivation_uses_reported_state_when_no_calls() {
        let states = vec![cm10_state("1002", "Busy")];
        let lamp = derive_lamp_state("interstitium-labs", "1002", &[], &states);
        assert_eq!(lamp.lamp_state, "InCall", "reported Busy reads as InCall on a lamp");
        assert_eq!(lamp.derived_from, "reported_state");
        assert_eq!(lamp.reported_state.as_deref(), Some("Busy"));
        assert!(lamp.anchored_call_ids.is_empty());

        let states = vec![cm10_state("1002", "Held")];
        assert_eq!(derive_lamp_state("interstitium-labs", "1002", &[], &states).lamp_state, "Held");
        let states = vec![cm10_state("1002", "Ringing")];
        assert_eq!(derive_lamp_state("interstitium-labs", "1002", &[], &states).lamp_state, "Ringing");
        let states = vec![cm10_state("1002", "Idle")];
        let lamp = derive_lamp_state("interstitium-labs", "1002", &[], &states);
        assert_eq!(lamp.lamp_state, "Idle");
        assert_eq!(lamp.derived_from, "reported_state", "a reported Idle is data, not absence of data");

        // Anchored calls outrank reported state when both exist.
        let active = vec![anchored("Active", "1002")];
        let states = vec![cm10_state("1002", "Idle")];
        let lamp = derive_lamp_state("interstitium-labs", "1002", &active, &states);
        assert_eq!(lamp.lamp_state, "InCall");
        assert_eq!(lamp.derived_from, "anchored_calls");
        assert_eq!(lamp.reported_state.as_deref(), Some("Idle"), "the reported input is still named");

        // Reported-state parsing is strict about vocabulary, lax about case.
        assert_eq!(parse_reported_state("in_call"), Some("InCall"));
        assert_eq!(parse_reported_state("BUSY"), Some("Busy"));
        assert_eq!(parse_reported_state("napping"), None);
    }

    #[test]
    fn cm10_intercom_dispositions_are_typed_from_reported_state() {
        assert_eq!(intercom_disposition(None), "not_delivered_no_endpoint");
        assert_eq!(intercom_disposition(Some("Busy")), "target_busy");
        assert_eq!(intercom_disposition(Some("InCall")), "target_busy");
        assert_eq!(intercom_disposition(Some("Held")), "target_busy");
        assert_eq!(intercom_disposition(Some("Declined")), "target_declined");
        assert_eq!(intercom_disposition(Some("Idle")), "recorded_only");
        let mut rec = IntercomSessionRecord {
            id: "intercom-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            initiator_extension: "1001".to_string(),
            target_extension: "1002".to_string(),
            auto_answer: true,
            state: "Recorded".to_string(),
            disposition: "recorded_only".to_string(),
            reported_target_state: Some("Idle".to_string()),
            created_at: 0,
            updated_at: 0,
            ended_at: None,
        };
        assert_eq!(rec.json()["media_seam"], "not_wired");
        assert_eq!(rec.json()["audio_flowed"], false, "an intercom record never claims audio");
        rec.apply_end(5).unwrap();
        assert_eq!(rec.state, "Ended");
        assert_eq!(rec.apply_end(6), Err("intercom_ended"));
    }

    #[test]
    fn cm10_page_fanout_records_per_member_states() {
        let group = PagingGroupRecord {
            id: "paging-group-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: "warehouse".to_string(),
            member_extensions: vec!["1002".to_string(), "1003".to_string(), "1004".to_string()],
            created_at: 0,
            updated_at: 0,
        };
        let states = vec![cm10_state("1002", "Idle"), cm10_state("1003", "Busy")];
        let deliveries = page_deliveries(&group, &states);
        assert_eq!(deliveries.len(), 3, "one entry per member, in member order");
        assert_eq!(deliveries[0].delivery_state, "not_delivered_media_not_wired");
        assert_eq!(deliveries[0].reported_state.as_deref(), Some("Idle"));
        assert_eq!(deliveries[1].delivery_state, "not_delivered_target_busy");
        assert_eq!(deliveries[2].delivery_state, "not_delivered_no_endpoint");
        assert!(deliveries[2].reported_state.is_none());
        // A reported state from another tenant never fans into this group.
        let mut foreign = cm10_state("1004", "Idle");
        foreign.tenant_id = "personal-family".to_string();
        let deliveries = page_deliveries(&group, &[foreign]);
        assert_eq!(deliveries[2].delivery_state, "not_delivered_no_endpoint");

        assert!(validate_paging_group(&group).is_empty());
        let mut bad = group.clone();
        bad.member_extensions = vec!["1002".to_string(), "1002".to_string()];
        assert!(validate_paging_group(&bad).contains(&"duplicate_member_extension".to_string()));
        let mut bad = group.clone();
        bad.member_extensions = Vec::new();
        assert!(validate_paging_group(&bad).contains(&"empty_members".to_string()));
    }

    // --- CM-6 (lane L-70) -------------------------------------------------

    fn cm6_box(kind: &str) -> VoicemailBoxRecord {
        VoicemailBoxRecord {
            id: "vmbox-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: "box".to_string(),
            kind: kind.to_string(),
            owner_extension: if kind == "personal" { Some("1002".to_string()) } else { None },
            member_extensions: if kind == "shared" {
                vec!["1002".to_string(), "1003".to_string()]
            } else {
                Vec::new()
            },
            voicemail_to_email_enabled: false,
            email_recipient: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn cm6_msg(id: &str, box_id: &str, state: &str) -> VoicemailMessageRecord {
        VoicemailMessageRecord {
            id: id.to_string(),
            tenant_id: "interstitium-labs".to_string(),
            box_id: box_id.to_string(),
            caller: "+16175550199".to_string(),
            callee_extension: None,
            state: state.to_string(),
            duration_secs: None,
            audio_ref: Some("garage://vm/1.wav".to_string()),
            transcript_ref: None,
            created_at: 0,
            updated_at: 0,
            trashed_at: None,
        }
    }

    #[test]
    fn cm6_mwi_derivation_on_iff_new_messages() {
        let b = cm6_box("personal");
        let msgs = vec![cm6_msg("m1", "vmbox-1", "Heard"), cm6_msg("m2", "vmbox-1", "Saved")];
        let mwi = derive_mwi(&b, &msgs);
        assert!(!mwi.mwi_on);
        assert_eq!(mwi.new_count, 0);
        assert_eq!(mwi.derived_from, "voicemail_messages");
        let mut msgs = msgs;
        msgs.push(cm6_msg("m3", "vmbox-1", "New"));
        let mwi = derive_mwi(&b, &msgs);
        assert!(mwi.mwi_on);
        assert_eq!(mwi.new_count, 1);
        assert_eq!(mwi.extensions, vec!["1002".to_string()]);
        // Another box's / another tenant's New messages never count.
        let mut foreign = cm6_msg("m4", "vmbox-9", "New");
        assert!(!derive_mwi(&b, &[foreign.clone()]).mwi_on);
        foreign.box_id = "vmbox-1".to_string();
        foreign.tenant_id = "personal-family".to_string();
        assert!(!derive_mwi(&b, &[foreign]).mwi_on);
        // Trashed / Deleted never light the lamp.
        let gone = vec![cm6_msg("m5", "vmbox-1", "Trashed"), cm6_msg("m6", "vmbox-1", "Deleted")];
        assert!(!derive_mwi(&b, &gone).mwi_on);
    }

    #[test]
    fn cm6_message_transitions_legal_and_illegal() {
        for (from, to) in [
            ("New", "Heard"),
            ("New", "Saved"),
            ("New", "Trashed"),
            ("Heard", "Saved"),
            ("Heard", "Trashed"),
            ("Saved", "Heard"),
            ("Saved", "Trashed"),
            ("Trashed", "Heard"),
            ("Trashed", "Deleted"),
        ] {
            assert!(vm_transition(from, to).is_ok(), "{from} -> {to} must be legal");
        }
        for (from, to) in [
            ("New", "Deleted"),
            ("New", "New"),
            ("Heard", "New"),
            ("Saved", "New"),
            ("Deleted", "Heard"),
            ("Deleted", "Deleted"),
            ("Trashed", "Saved"),
        ] {
            assert_eq!(
                vm_transition(from, to),
                Err("illegal_voicemail_transition"),
                "{from} -> {to} must be illegal"
            );
        }
        // Trash stamps, restore clears, permanent delete clears the pointer.
        let mut m = cm6_msg("m1", "vmbox-1", "New");
        m.apply_transition("Trashed", 10).unwrap();
        assert_eq!(m.trashed_at, Some(10));
        m.apply_transition("Heard", 11).unwrap();
        assert_eq!(m.trashed_at, None);
        m.apply_transition("Trashed", 12).unwrap();
        m.apply_transition("Deleted", 13).unwrap();
        assert!(m.audio_ref.is_none(), "permanent deletion clears the audio pointer");
        assert_eq!(m.apply_transition("Heard", 14), Err("illegal_voicemail_transition"));
    }

    #[test]
    fn cm6_box_and_greeting_validation() {
        assert!(validate_voicemail_box(&cm6_box("personal")).is_empty());
        assert!(validate_voicemail_box(&cm6_box("shared")).is_empty());
        let mut b = cm6_box("personal");
        b.owner_extension = None;
        assert!(validate_voicemail_box(&b).contains(&"personal_box_requires_owner_extension".to_string()));
        let mut b = cm6_box("shared");
        b.member_extensions = Vec::new();
        assert!(validate_voicemail_box(&b).contains(&"shared_box_requires_members".to_string()));
        let mut b = cm6_box("personal");
        b.voicemail_to_email_enabled = true;
        assert!(validate_voicemail_box(&b).contains(&"voicemail_to_email_requires_recipient".to_string()));
        b.email_recipient = Some("owner@example.com".to_string());
        assert!(validate_voicemail_box(&b).is_empty());
        assert_eq!(parse_box_kind("department"), Some("shared"));
        assert_eq!(parse_greeting_state("no-answer"), Some("no_answer"));
        assert_eq!(parse_greeting_state("extended absence"), Some("extended_absence"));
        assert_eq!(parse_greeting_state("busy"), Some("busy"));
        assert_eq!(parse_greeting_state("lunch"), None);
        assert_eq!(parse_message_state("permanent"), Some("Deleted"));
    }

    #[test]
    fn cm6_message_json_is_honest_about_the_seam() {
        let m = cm6_msg("m1", "vmbox-1", "New");
        let v = m.json();
        assert_eq!(v["media_seam"], "not_wired");
        assert_eq!(v["audio_available"], false);
        assert!(v["duration_secs"].is_null(), "no duration is invented");
        assert!(v["transcript_ref"].is_null());
        // CM-7 (lane L-73) superseded the L-70 seam wording: the
        // record/ingest path is now real, the ASR engine is not.
        assert_eq!(
            v["transcript_seam"],
            "asr_engine_not_wired_adapter_ingest_only_cm7"
        );
        assert_eq!(v["asr_seam"], "not_wired");
        assert_eq!(v["asr_engine"], "none");
        assert_eq!(
            v["visual_voicemail"],
            "service_level_api_metadata_only_no_audio_no_app"
        );
    }

    // --- CM-7 (lane L-73) -------------------------------------------------

    fn cm7_transcript(status: &str) -> TranscriptRecord {
        TranscriptRecord {
            id: "transcript-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            subject_kind: "voicemail_message".to_string(),
            subject_id: "vmsg-1".to_string(),
            box_id: Some("vmbox-1".to_string()),
            status: status.to_string(),
            failure_reason: None,
            failure_detail: None,
            language: None,
            segments: Vec::new(),
            reported_duration_secs: None,
            ingest_source: None,
            created_at: 0,
            updated_at: 0,
            ingested_at: None,
        }
    }

    #[test]
    fn cm7_transcript_never_self_completes_and_transitions_are_typed() {
        // Only requested -> ingested / failed are legal; every
        // other move — including any self-completion out of a
        // terminal state — is the typed illegal transition.
        assert!(transcript_transition("requested", "ingested").is_ok());
        assert!(transcript_transition("requested", "failed").is_ok());
        for (from, to) in [
            ("requested", "requested"),
            ("ingested", "ingested"),
            ("ingested", "failed"),
            ("failed", "ingested"),
            ("failed", "failed"),
        ] {
            assert_eq!(
                transcript_transition(from, to),
                Err("illegal_transcript_transition"),
                "{from} -> {to} must be illegal"
            );
        }
        // A requested transcript carries no text and claims none.
        let t = cm7_transcript("requested");
        assert_eq!(transcript_full_text(&t), None);
        let v = t.json();
        assert_eq!(v["status"], "requested");
        assert!(v["full_text"].is_null());
        assert_eq!(v["asr_seam"], "not_wired");
        assert_eq!(v["engine"], "none");
        assert_eq!(parse_subject_kind("voicemail"), Some("voicemail_message"));
        assert_eq!(parse_subject_kind("anchored_call"), Some("call"));
        assert_eq!(parse_subject_kind("sms"), None);
        assert_eq!(parse_failure_reason("audio_unavailable"), Some("audio_unavailable"));
        assert_eq!(parse_failure_reason("mystery"), None);
    }

    #[test]
    fn cm7_coverage_only_from_reported_numbers() {
        let mut t = cm7_transcript("ingested");
        t.segments = vec![
            TranscriptSegment {
                speaker: "caller".to_string(),
                start_offset_secs: Some(0.0),
                end_offset_secs: Some(10.0),
                text: "hello".to_string(),
            },
            TranscriptSegment {
                speaker: "agent".to_string(),
                start_offset_secs: Some(10.0),
                end_offset_secs: Some(25.0),
                text: "hi there".to_string(),
            },
            // No offsets reported: contributes nothing, is not estimated.
            TranscriptSegment {
                speaker: "caller".to_string(),
                start_offset_secs: None,
                end_offset_secs: None,
                text: "bye".to_string(),
            },
        ];
        // No reported duration: no derivation is supported.
        assert_eq!(transcript_coverage(&t), None);
        t.reported_duration_secs = Some(50);
        let cov = transcript_coverage(&t).unwrap();
        assert_eq!(cov.covered_secs, 25.0);
        assert_eq!(cov.reported_duration_secs, 50);
        assert_eq!(cov.coverage_ratio, 0.5);
        // Full text is exactly the reported segments, in order.
        assert_eq!(transcript_full_text(&t).as_deref(), Some("hello\nhi there\nbye"));
        // Segment validation: empty list / text / speaker and bad
        // offsets are problems; verbatim text with offsets is fine.
        assert!(validate_transcript_segments(&t.segments).is_empty());
        assert!(validate_transcript_segments(&[]).contains(&"empty_segments".to_string()));
        let mut bad = t.segments.clone();
        bad[0].end_offset_secs = Some(-1.0);
        assert!(validate_transcript_segments(&bad).contains(&"bad_segment_offsets".to_string()));
        let mut bad = t.segments.clone();
        bad[0].text = "  ".to_string();
        assert!(validate_transcript_segments(&bad).contains(&"empty_segment_text".to_string()));
    }

    #[test]
    fn cm7_failed_transcript_has_no_text() {
        let mut t = cm7_transcript("failed");
        t.failure_reason = Some("audio_unavailable".to_string());
        assert_eq!(transcript_full_text(&t), None);
        let v = t.json();
        assert_eq!(v["failure_reason"], "audio_unavailable");
        assert!(v["full_text"].is_null());
        assert!(v["coverage"].is_null());
    }

    // --- CM-21 (lane L-83) ------------------------------------------------

    fn cm21_record(status: &str, mode: Option<&str>) -> CallIntelligenceRecord {
        CallIntelligenceRecord {
            id: "call-intel-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            call_id: "call-1".to_string(),
            status: status.to_string(),
            analysis_mode: mode.map(|s| s.to_string()),
            revisions: Vec::new(),
            created_at: 0,
            updated_at: 0,
        }
    }

    fn cm21_revision(mode: &str, n: u32) -> IntelligenceRevision {
        IntelligenceRevision {
            revision: n,
            analysis_mode: mode.to_string(),
            summary: Some("Caller asked about the estimate.".to_string()),
            summary_source: Some("test-analysis-adapter".to_string()),
            action_items: vec![IntelligenceActionItem {
                text: "Send the estimate".to_string(),
                assignee: Some("agent".to_string()),
                due: Some("2026-11-20".to_string()),
            }],
            topic_flags: vec!["billing".to_string(), "scheduling".to_string()],
            sentiment_flags: vec!["neutral".to_string()],
            ingest_source: Some("test-analysis-adapter".to_string()),
            transcript_ref: Some("transcript-1".to_string()),
            ingested_at: 100,
        }
    }

    #[test]
    fn cm21_awaiting_record_never_self_completes_and_seam_is_honest() {
        let rec = cm21_record("awaiting_analysis", None);
        assert!(rec.current_revision().is_none());
        let v = rec.json();
        assert_eq!(v["status"], "awaiting_analysis");
        assert_eq!(v["analysis_seam"], "not_wired");
        assert_eq!(v["analysis_engine"], "none");
        assert_eq!(v["revision_count"], 0);
        assert!(v["current_revision"].is_null());
        assert!(v["analysis_mode"].is_null());
        // The view over an awaiting record claims no intelligence.
        let view = call_intelligence_view(&[rec], "interstitium-labs", "call-1");
        assert!(!view.has_intelligence);
        assert_eq!(view.topic_flag_count, 0);
        assert_eq!(view.sentiment_flag_count, 0);
        assert_eq!(view.action_item_count, 0);
        // No record at all: same zero view, no record id.
        let view = call_intelligence_view(&[], "interstitium-labs", "call-1");
        assert!(!view.has_intelligence);
        assert_eq!(view.intelligence_record_id, None);
    }

    #[test]
    fn cm21_ingest_decision_realtime_appends_postcall_single_shot() {
        // First ingest: either mode, or the creation-reported mode.
        assert!(intelligence_ingest_decision(None, 0, "realtime").is_ok());
        assert!(intelligence_ingest_decision(None, 0, "post_call").is_ok());
        assert!(intelligence_ingest_decision(Some("realtime"), 0, "realtime").is_ok());
        assert_eq!(
            intelligence_ingest_decision(Some("realtime"), 0, "post_call"),
            Err("analysis_mode_mismatch")
        );
        // Realtime appends indefinitely, in mode only.
        assert!(intelligence_ingest_decision(Some("realtime"), 3, "realtime").is_ok());
        assert_eq!(
            intelligence_ingest_decision(Some("realtime"), 3, "post_call"),
            Err("analysis_mode_mismatch")
        );
        // Post-call is single-shot: no supersede rule.
        assert_eq!(
            intelligence_ingest_decision(Some("post_call"), 1, "post_call"),
            Err("post_call_already_ingested")
        );
        assert_eq!(
            intelligence_ingest_decision(Some("post_call"), 1, "realtime"),
            Err("post_call_already_ingested")
        );
    }

    #[test]
    fn cm21_vocabularies_are_closed_and_validation_is_typed() {
        assert_eq!(parse_analysis_mode("real-time"), Some("realtime"));
        assert_eq!(parse_analysis_mode("post_call"), Some("post_call"));
        assert_eq!(parse_analysis_mode("batch"), None);
        assert_eq!(parse_topic_flag("Billing"), Some("billing"));
        assert_eq!(parse_topic_flag("vibes"), None);
        assert_eq!(parse_sentiment_flag("frustrated"), Some("frustrated"));
        assert_eq!(parse_sentiment_flag("ecstatic"), None);

        let good = IntelligenceIngestData {
            summary: Some("Verbatim summary.".to_string()),
            summary_source: Some("adapter-x".to_string()),
            action_items: vec![IntelligenceActionItem {
                text: "Call back".to_string(),
                assignee: None,
                due: None,
            }],
            topic_flags: vec!["billing".to_string()],
            sentiment_flags: vec!["neutral".to_string()],
            ingest_source: Some("adapter-x".to_string()),
            transcript_ref: None,
        };
        assert!(validate_intelligence_ingest(&good).is_empty());

        // A summary without its reported source is refused.
        let mut bad = good.clone();
        bad.summary_source = None;
        assert!(validate_intelligence_ingest(&bad).contains(&"missing_summary_source".to_string()));
        // Unknown flags are refused, never stored.
        let mut bad = good.clone();
        bad.topic_flags = vec!["vibes".to_string()];
        assert!(validate_intelligence_ingest(&bad).contains(&"bad_topic_flag".to_string()));
        let mut bad = good.clone();
        bad.sentiment_flags = vec!["ecstatic".to_string()];
        assert!(validate_intelligence_ingest(&bad).contains(&"bad_sentiment_flag".to_string()));
        // An ingest carrying nothing at all is refused.
        assert!(validate_intelligence_ingest(&IntelligenceIngestData::default())
            .contains(&"empty_intelligence_ingest".to_string()));
    }

    #[test]
    fn cm21_view_counts_only_stored_reported_flags_of_current_revision() {
        let mut rec = cm21_record("analyzed", Some("realtime"));
        rec.revisions.push(cm21_revision("realtime", 1));
        let mut second = cm21_revision("realtime", 2);
        second.topic_flags = vec!["billing".to_string()];
        second.sentiment_flags = vec!["positive".to_string(), "satisfied".to_string()];
        second.action_items = Vec::new();
        rec.revisions.push(second);
        let view = call_intelligence_view(&[rec.clone()], "interstitium-labs", "call-1");
        assert!(view.has_intelligence);
        assert_eq!(view.current_revision, Some(2));
        assert_eq!(view.revision_count, 2);
        // Counts are the CURRENT revision's stored flags only:
        // counting stored data, never deriving content.
        assert_eq!(view.topic_flag_count, 1);
        assert_eq!(view.sentiment_flag_count, 2);
        assert_eq!(view.action_item_count, 0);
        // Tenant isolation at the pure-function level.
        let view = call_intelligence_view(&[rec], "personal-family", "call-1");
        assert!(!view.has_intelligence);
        assert_eq!(view.intelligence_record_id, None);
    }

    // --- CM-23 (lane L-86) ------------------------------------------------

    fn cm23_order(status: &str, loa_signed: bool) -> PortOrderRecord {
        PortOrderRecord {
            id: "port-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            direction: "port_in".to_string(),
            numbers: vec!["+14075550100".to_string()],
            registry_ref: Some("+14075550100".to_string()),
            losing_carrier: Some("Synthetic Losing Carrier".to_string()),
            gaining_carrier: None,
            csr: PortCsrData {
                account_name: Some("Synthetic Test Account".to_string()),
                account_address: Some("1 Synthetic Way, Testville".to_string()),
                account_ref: Some("SYNTH-ACCT-0001".to_string()),
                pin: Some("0000-synthetic".to_string()),
            },
            loa: PortLoaData { signed: loa_signed, signer_name: None, document_ref: None },
            status: status.to_string(),
            attempt: 1,
            rejection_reason: None,
            cutover: PortCutoverData::default(),
            history: Vec::new(),
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn cm23_transition_machine_and_loa_gate_are_pure() {
        // LOA gate: draft -> submitted is barred without a signed LOA.
        assert_eq!(port_transition("draft", "submitted", false), Err("loa_required"));
        assert!(port_transition("draft", "submitted", true).is_ok());
        // Happy path.
        assert!(port_transition("submitted", "accepted", true).is_ok());
        assert!(port_transition("accepted", "scheduled", true).is_ok());
        assert!(port_transition("scheduled", "completed", true).is_ok());
        // Rejection / resubmission loop.
        assert!(port_transition("submitted", "rejected", true).is_ok());
        assert!(port_transition("accepted", "rejected", true).is_ok());
        assert!(port_transition("rejected", "submitted", true).is_ok());
        // Cancellation from non-terminal states.
        for from in ["draft", "submitted", "accepted", "scheduled", "rejected"] {
            assert!(port_transition(from, "cancelled", true).is_ok(), "{from}");
        }
        // Illegal: skipping states, leaving terminal states.
        assert_eq!(port_transition("draft", "completed", true), Err("illegal_port_transition"));
        assert_eq!(port_transition("draft", "accepted", true), Err("illegal_port_transition"));
        assert_eq!(port_transition("submitted", "completed", true), Err("illegal_port_transition"));
        assert_eq!(port_transition("completed", "cancelled", true), Err("illegal_port_transition"));
        assert_eq!(port_transition("cancelled", "submitted", true), Err("illegal_port_transition"));
        assert_eq!(port_transition("completed", "submitted", true), Err("illegal_port_transition"));
    }

    #[test]
    fn cm23_cutover_status_is_requested_until_carrier_confirms() {
        let mut c = PortCutoverData::default();
        assert_eq!(port_cutover_status(&c), "none_requested");
        c.requested_date = Some("2026-12-01".to_string());
        assert_eq!(port_cutover_status(&c), "requested");
        // A requested date is never a guarantee, on the payload.
        let rec = cm23_order("scheduled", true);
        let mut rec = rec;
        rec.cutover = c.clone();
        let v = rec.json();
        assert_eq!(v["cutover_status"], "requested");
        assert_eq!(v["cutover"]["date_guarantee"], "none_carrier_timeline");
        assert_eq!(v["date_guarantee"], "none_carrier_timeline");
        assert_eq!(v["carrier_seam"], "not_wired");
        c.carrier_confirmed_date = Some("2026-12-03".to_string());
        assert_eq!(port_cutover_status(&c), "carrier_confirmed");
    }

    #[test]
    fn cm23_validation_and_closed_vocabularies() {
        assert_eq!(parse_port_direction("port_in"), Some("port_in"));
        assert_eq!(parse_port_direction("Port-Out"), Some("port_out"));
        assert_eq!(parse_port_direction("sideways"), None);
        assert_eq!(parse_port_status("scheduled"), Some("scheduled"));
        assert_eq!(parse_port_status("bogus"), None);
        assert!(validate_port_order("port_in", &["+14075550100".to_string()]).is_empty());
        assert!(validate_port_order("sideways", &["+14075550100".to_string()])
            .contains(&"bad_direction".to_string()));
        assert!(validate_port_order("port_in", &[]).contains(&"empty_numbers".to_string()));
        // CSR data is carried verbatim as data fields.
        let v = cm23_order("draft", true).json();
        assert_eq!(v["csr"]["account_ref"], "SYNTH-ACCT-0001");
        assert_eq!(v["csr"]["pin"], "0000-synthetic");
        assert_eq!(v["attempt"], 1);
    }

    // --- CM-24 (lane L-89) ------------------------------------------------

    fn cm24_site(windows: Vec<DayWindow>, holidays: Vec<String>) -> SiteRecord {
        SiteRecord {
            id: "site-1".to_string(),
            tenant_id: "interstitium-labs".to_string(),
            name: "Orlando HQ".to_string(),
            code: Some("ORL".to_string()),
            address_line: Some("1 Synthetic Way".to_string()),
            city: Some("Testville".to_string()),
            region: Some("FL".to_string()),
            postal_code: Some("00000".to_string()),
            country: Some("US".to_string()),
            attendant_ref: Some("attendant-hq".to_string()),
            utc_offset_minutes: 0,
            windows,
            holidays,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn cm24_site_hours_are_pure_and_holiday_aware() {
        // Monday 2026-11-16 10:00 UTC = 1794823200; 22:00 = 1794866400.
        // Sunday 2026-11-15 10:00 UTC = 1794736800.
        let mon_9_to_17 = vec![DayWindow { weekday: 0, start_min: 540, end_min: 1020 }];
        let site = cm24_site(mon_9_to_17.clone(), Vec::new());
        assert!(site_is_open(&site, 1_794_823_200)); // Mon 10:00 inside
        assert!(!site_is_open(&site, 1_794_866_400)); // Mon 22:00 outside
        assert!(!site_is_open(&site, 1_794_736_800)); // Sun 10:00, no window
        // No windows = open at any time.
        let always = cm24_site(Vec::new(), Vec::new());
        assert!(site_is_open(&always, 1_794_866_400));
        // A holiday date closes the site all day even inside a window.
        let holiday = cm24_site(mon_9_to_17, vec!["2026-11-16".to_string()]);
        assert!(!site_is_open(&holiday, 1_794_823_200));
        // Fixed offset shifts local time: UTC-5 makes Mon 10:00 UTC
        // 05:00 local — outside a 09:00-17:00 window.
        let mut shifted = cm24_site(
            vec![DayWindow { weekday: 0, start_min: 540, end_min: 1020 }],
            Vec::new(),
        );
        shifted.utc_offset_minutes = -300;
        assert!(!site_is_open(&shifted, 1_794_823_200));
    }

    #[test]
    fn cm24_validation_and_closed_kind_vocabulary() {
        assert_eq!(parse_site_resource_kind("queue"), Some("queue"));
        assert_eq!(parse_site_resource_kind("Call-Queue"), Some("queue"));
        assert_eq!(parse_site_resource_kind("DID"), Some("number"));
        assert_eq!(parse_site_resource_kind("port_order"), Some("port_order"));
        assert_eq!(parse_site_resource_kind("user"), Some("user"));
        assert_eq!(parse_site_resource_kind("extension"), Some("extension"));
        assert_eq!(parse_site_resource_kind("attendant"), Some("attendant"));
        assert_eq!(parse_site_resource_kind("carrier-pigeon"), None);
        let ok = cm24_site(Vec::new(), Vec::new());
        assert!(validate_site(&ok).is_empty());
        let mut bad = cm24_site(vec![DayWindow { weekday: 7, start_min: 600, end_min: 600 }], Vec::new());
        bad.name = "  ".to_string();
        bad.utc_offset_minutes = 9999;
        let problems = validate_site(&bad);
        assert!(problems.contains(&"empty_name".to_string()));
        assert!(problems.contains(&"bad_utc_offset".to_string()));
        assert!(problems.contains(&"bad_weekday".to_string()));
        assert!(problems.contains(&"bad_window".to_string()));
        // Honesty stamps ride every site payload.
        let v = ok.json();
        assert_eq!(v["pbx_provisioning_seam"], "not_wired");
        assert_eq!(v["carrier_seam"], "not_wired");
        assert_eq!(v["routing_seam"], "not_wired");
        assert_eq!(v["attendant_registry"], "external_il_receptionist_service_ref_only");
    }

    #[test]
    fn cm24_assignment_views_are_pure() {
        let mk = |id: &str, tenant: &str, site: &str, kind: &str, r: &str| SiteAssignmentRecord {
            id: id.to_string(),
            tenant_id: tenant.to_string(),
            site_id: site.to_string(),
            resource_kind: kind.to_string(),
            resource_ref: r.to_string(),
            created_at: 0,
        };
        let assignments = vec![
            mk("a1", "t1", "site-1", "queue", "queue-1"),
            mk("a2", "t1", "site-1", "number", "+14075550100"),
            mk("a3", "t1", "site-2", "queue", "queue-1"),
            mk("a4", "t2", "site-1", "queue", "queue-1"),
        ];
        let for_site = assignments_for_site(&assignments, "t1", "site-1");
        assert_eq!(for_site.len(), 2);
        assert_eq!(for_site[0].id, "a1");
        assert_eq!(for_site[1].id, "a2");
        // A resource may be scoped to several sites; tenants never mix.
        assert_eq!(
            sites_for_resource(&assignments, "t1", "queue", "queue-1"),
            vec!["site-1".to_string(), "site-2".to_string()]
        );
        assert_eq!(
            sites_for_resource(&assignments, "t2", "queue", "queue-1"),
            vec!["site-1".to_string()]
        );
        assert!(sites_for_resource(&assignments, "t1", "number", "+19999999999").is_empty());
    }


    // --- CM-27 (lane L-94) ------------------------------------------------

    fn cm27_queue() -> CallQueueRecord {
        CallQueueRecord {
            id: "queue-1".to_string(),
            tenant_id: "t1".to_string(),
            name: "Support".to_string(),
            members: vec![
                QueueMember { member_id: "user-a".to_string(), address: "1001".to_string() },
                QueueMember { member_id: "user-b".to_string(), address: "1002".to_string() },
            ],
            ring_strategy: QueueRingStrategy::Simultaneous,
            greeting_ref: None,
            hold_music_ref: None,
            hold_message_ref: None,
            announce_position: false,
            announce_wait: false,
            announcement_interval_secs: 30,
            max_wait_secs: 0,
            average_handle_time_secs: 120,
            ring_timeout_secs: 20,
            overflow: QueueOverflow::Reject,
            rotation_cursor: 0,
            created_at: 0,
            updated_at: 0,
        }
    }

    fn cm27_entry(id: &str, tenant: &str, caller: &str, call: Option<&str>, at: i64) -> QueueEntryRecord {
        QueueEntryRecord {
            id: id.to_string(),
            tenant_id: tenant.to_string(),
            queue_id: "queue-1".to_string(),
            caller: caller.to_string(),
            call_id: call.map(|c| c.to_string()),
            state: "Waiting".to_string(),
            enqueued_at: at,
            dequeued_at: None,
            callback_number: None,
            callback_requested_at: None,
            created_at: at,
            updated_at: at,
        }
    }

    fn cm27_call(id: &str, tenant: &str, state: &str) -> AnchoredCallRecord {
        AnchoredCallRecord {
            id: id.to_string(),
            tenant_id: tenant.to_string(),
            caller: "+14075550001".to_string(),
            callee: "1001".to_string(),
            state: state.to_string(),
            legs: vec![CallLegRecord {
                endpoint: "1001".to_string(),
                address: "1001".to_string(),
                state: "Active".to_string(),
            }],
            active_endpoint: Some("1001".to_string()),
            parked_slot: None,
            parked_by: None,
            picked_up_by: None,
            flip_count: 0,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn cm27_wallboard_derivation_is_pure() {
        let queue = cm27_queue();
        let entries = vec![
            cm27_entry("e1", "t1", "caller-1", Some("call-1"), 1000),
            cm27_entry("e2", "t1", "caller-2", Some("call-2"), 1060),
            cm27_entry("e3", "t2", "caller-x", None, 900),
        ];
        // e3 belongs to another tenant sharing the queue id in
        // this pure fixture: it must not leak into t1's board.
        let states = vec![QueueMemberStateRecord {
            tenant_id: "t1".to_string(),
            queue_id: "queue-1".to_string(),
            member_id: "user-a".to_string(),
            available: true,
            last_call_completed_at: Some(900),
            updated_at: 1100,
        }];
        let calls = vec![cm27_call("call-1", "t1", "Active"), cm27_call("call-2", "t1", "Ended")];
        let board = build_queue_wallboard(&queue, &entries, &states, &calls, 1180);
        assert_eq!(board.waiting_count, 2);
        assert_eq!(board.waiting[0].entry_id, "e1");
        assert_eq!(board.waiting[0].position, 1);
        assert_eq!(board.waiting[0].wait_secs, 180);
        assert_eq!(board.waiting[0].estimated_wait_secs, Some(0));
        assert_eq!(board.waiting[1].wait_secs, 120);
        assert_eq!(board.waiting[1].estimated_wait_secs, Some(120));
        assert_eq!(board.longest_wait_secs, Some(180));
        assert_eq!(board.available_member_count, 1);
        assert_eq!(board.total_member_count, 2);
        // user-b has no reported state: reported=false, never
        // read as available.
        assert!(!board.members[1].reported);
        assert!(!board.members[1].available);
        // Only e1 links a non-Ended call; call-2 has Ended.
        assert_eq!(board.linked_active_call_count, 1);
        let v = board.json();
        assert_eq!(v["freshness"], "snapshot_from_stored_records");
        assert_eq!(v["transport_seam"], "not_wired");
        assert_eq!(v["media_seam"], "not_wired");
    }

    #[test]
    fn cm27_monitor_policy_gate_is_pure() {
        assert_eq!(parse_monitor_mode("monitor"), Some("monitor"));
        assert_eq!(parse_monitor_mode("Whisper"), Some("whisper"));
        assert_eq!(parse_monitor_mode("barge-in"), Some("barge"));
        assert_eq!(parse_monitor_mode("record"), None);
        // No policy at all: every mode disabled.
        assert_eq!(
            check_monitor_permission(None, "monitor", "sup-1"),
            Err("monitor_mode_disabled")
        );
        let mut policy = default_monitoring_policy("t1");
        assert!(!policy.mode_enabled("monitor"));
        policy.monitor_enabled = true;
        // Enabled + empty allowed list = any supervisor.
        assert_eq!(check_monitor_permission(Some(&policy), "monitor", "sup-9"), Ok(()));
        // A disabled mode stays a typed error even for a
        // listed supervisor.
        policy.allowed_supervisors = vec!["sup-1".to_string()];
        assert_eq!(
            check_monitor_permission(Some(&policy), "whisper", "sup-1"),
            Err("monitor_mode_disabled")
        );
        // Enabled mode, unlisted supervisor: the other error.
        assert_eq!(
            check_monitor_permission(Some(&policy), "monitor", "sup-2"),
            Err("supervisor_not_allowed")
        );
        assert_eq!(check_monitor_permission(Some(&policy), "monitor", "sup-1"), Ok(()));
    }

    #[test]
    fn cm27_device_alert_derivation_and_ack_are_pure() {
        assert_eq!(alert_kind_for_reported_state("Unavailable"), Some("device_unavailable"));
        assert_eq!(alert_kind_for_reported_state("Idle"), None);
        assert_eq!(alert_kind_for_reported_state("Busy"), None);
        let mk = |tenant: &str, ext: &str, state: &str, at: i64| ExtensionStateRecord {
            tenant_id: tenant.to_string(),
            extension: ext.to_string(),
            reported_state: state.to_string(),
            updated_at: at,
        };
        let states = vec![
            mk("t1", "1001", "Unavailable", 500),
            mk("t1", "1002", "Idle", 500),
            mk("t2", "1003", "Unavailable", 600),
        ];
        let cands = device_alert_candidates(&states, "t1");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].extension, "1001");
        assert_eq!(cands[0].alert_kind, "device_unavailable");
        assert_eq!(cands[0].source_updated_at, 500);
        // Acknowledgement is a one-way state transition.
        let mut alert = DeviceAlertRecord {
            id: "devalert-1".to_string(),
            tenant_id: "t1".to_string(),
            extension: "1001".to_string(),
            alert_kind: "device_unavailable".to_string(),
            reported_state: "Unavailable".to_string(),
            source_updated_at: 500,
            source_occurrence: 1,
            state: "Open".to_string(),
            created_at: 500,
            updated_at: 500,
            acknowledged_at: None,
            acknowledged_by: None,
        };
        assert_eq!(alert.apply_acknowledge(Some("sup-1".to_string()), 700), Ok(()));
        assert_eq!(alert.state, "Acknowledged");
        assert_eq!(
            alert.apply_acknowledge(None, 800),
            Err("alert_already_acknowledged")
        );
        let v = alert.json();
        assert_eq!(v["delivery_seam"], "not_wired");
        assert_eq!(v["delivery_state"], "not_delivered");
        // A monitor session ends once, and never claims audio.
        let mut session = MonitorSessionRecord {
            id: "monitor-1".to_string(),
            tenant_id: "t1".to_string(),
            call_id: "call-1".to_string(),
            supervisor_id: "sup-1".to_string(),
            mode: "whisper".to_string(),
            state: "Active".to_string(),
            created_at: 100,
            updated_at: 100,
            ended_at: None,
        };
        let v = session.json();
        assert_eq!(v["audio_heard"], false);
        assert_eq!(v["whisper_delivered"], false);
        assert_eq!(v["call_joined"], false);
        assert_eq!(v["media_seam"], "not_wired");
        assert_eq!(session.apply_end(200), Ok(()));
        assert_eq!(session.apply_end(300), Err("monitor_session_ended"));
    }

    #[test]
    fn cm27_l113_same_second_flap_yields_two_distinct_candidates() {
        // Lane L-113 regression test for the CM-27 named
        // remainder: an offline -> recover -> offline flap
        // whose reports ALL carry the same second-resolution
        // instant must still derive two candidates, distinct
        // by offline-episode index — deterministically, from
        // the explicit timestamps on the stored reports.
        let mk = |tenant: &str, ext: &str, state: &str, at: i64| ExtensionStateRecord {
            tenant_id: tenant.to_string(),
            extension: ext.to_string(),
            reported_state: state.to_string(),
            updated_at: at,
        };
        let history = vec![
            mk("t1", "1009", "Unavailable", 500),
            mk("t1", "1009", "Idle", 500),
            mk("t1", "1009", "Unavailable", 500),
        ];
        let cands = device_alert_candidates(&history, "t1");
        assert_eq!(cands.len(), 2);
        assert!(cands.iter().all(|c| c.source_updated_at == 500));
        assert_eq!(cands[0].source_occurrence, 1);
        assert_eq!(cands[1].source_occurrence, 2);
        assert_ne!(cands[0], cands[1]);
        // Derivation is a pure function of the stored history:
        // re-deriving reproduces exactly the same candidates
        // (the identities the endpoint's idempotency check
        // matches on), so a re-run materializes no duplicates.
        assert_eq!(device_alert_candidates(&history, "t1"), cands);
        // A repeated Unavailable report with NO intervening
        // recovery is the same episode, not a new transition.
        let no_recovery = vec![
            mk("t1", "1009", "Unavailable", 500),
            mk("t1", "1009", "Unavailable", 500),
            mk("t1", "1009", "Unavailable", 700),
        ];
        let cands = device_alert_candidates(&no_recovery, "t1");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].source_occurrence, 1);
        // Tenant isolation at the pure level: another tenant's
        // identical flap pattern derives only its own episodes.
        let mixed = vec![
            mk("t1", "1009", "Unavailable", 500),
            mk("t2", "1009", "Unavailable", 500),
            mk("t1", "1009", "Idle", 500),
            mk("t2", "1009", "Idle", 500),
            mk("t1", "1009", "Unavailable", 500),
            mk("t2", "1009", "Unavailable", 500),
        ];
        assert_eq!(device_alert_candidates(&mixed, "t1").len(), 2);
        let t2 = device_alert_candidates(&mixed, "t2");
        assert_eq!(t2.len(), 2);
        assert_eq!(t2[1].source_occurrence, 2);
    }



    // --- CM-29 (lane L-96) ------------------------------------------------

    #[test]
    fn cm29_retention_evaluation_is_pure_and_bounded() {
        let created = 1_700_000_000i64;
        let day = 86_400i64;
        // Within the window: not past. Exactly at the boundary: past.
        assert!(!is_past_retention(created, Some(30), true, created + 29 * day));
        assert!(is_past_retention(created, Some(30), true, created + 30 * day));
        assert!(is_past_retention(created, Some(30), true, created + 31 * day));
        // A disabled policy never reports past retention.
        assert!(!is_past_retention(created, Some(30), false, created + 3650 * day));
        // An indefinite window (null days) never reports past.
        assert!(!is_past_retention(created, None, true, created + 3650 * day));
        // A future-dated record is never past.
        assert!(!is_past_retention(created + 10 * day, Some(30), true, created));
    }

    #[test]
    fn cm29_retention_data_class_vocabulary() {
        assert_eq!(parse_retention_data_class("recordings"), Some("recordings"));
        assert_eq!(parse_retention_data_class("call-recordings"), Some("recordings"));
        assert_eq!(parse_retention_data_class("messages"), Some("messages"));
        assert_eq!(parse_retention_data_class("voicemail"), Some("messages"));
        assert_eq!(parse_retention_data_class("transcripts"), Some("transcripts"));
        assert_eq!(parse_retention_data_class("faxes"), None);
        assert_eq!(parse_retention_data_class(""), None);
    }

    #[test]
    fn cm29_changed_fields_derivation() {
        let before = json!({ "name": "Support", "max_wait_secs": 60, "enabled": true });
        let after = json!({ "name": "Support", "max_wait_secs": 90, "enabled": true, "extra": 1 });
        assert_eq!(
            changed_fields(Some(&before), Some(&after)),
            vec!["extra".to_string(), "max_wait_secs".to_string()]
        );
        // Creation: every field of the new record is a change.
        assert_eq!(
            changed_fields(None, Some(&before)),
            vec!["enabled".to_string(), "max_wait_secs".to_string(), "name".to_string()]
        );
        // Deletion mirrors creation; identical records change nothing.
        assert_eq!(changed_fields(Some(&before), None).len(), 3);
        assert!(changed_fields(Some(&before), Some(&before)).is_empty());
        let summary = audit_summary("updated", "call_queue", "queue-1", &changed_fields(Some(&before), Some(&after)));
        assert!(summary.contains("updated call_queue queue-1"));
        assert!(summary.contains("max_wait_secs"));
    }

    #[test]
    fn cm29_transport_mode_vocabulary() {
        assert_eq!(parse_transport_mode("required"), Some("required"));
        assert_eq!(parse_transport_mode("Preferred"), Some("preferred"));
        assert_eq!(parse_transport_mode("disabled"), Some("disabled"));
        assert_eq!(parse_transport_mode("mandatory"), None);
        // The default identity posture claims nothing.
        let d = default_identity_posture("t1");
        assert!(!d.sso_required && !d.mfa_required);
        let v = d.json();
        assert_eq!(v["sso_implemented_here"], false);
        assert_eq!(v["identity_ref"], "G-O1_E-6");
    }

    // --- CM-28 (lane L-95) ------------------------------------------------

    fn cm28_app(state: &str) -> IntegrationAppRecord {
        IntegrationAppRecord {
            id: "app-1".to_string(),
            tenant_id: "t1".to_string(),
            name: "CRM Connector".to_string(),
            kind: "connector".to_string(),
            category: "crm".to_string(),
            capabilities: vec!["sync_contacts".to_string()],
            description: None,
            verification_state: state.to_string(),
            verification_evidence: None,
            verified_at: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn cm28_q37_transition_rule_pins_the_gate() {
        // Draft -> built is the only way forward from draft.
        assert_eq!(integration_transition("draft", "built", None), Ok("built"));
        // A draft CANNOT be verified, even with evidence: Q-37
        // requires built AND verified.
        assert_eq!(
            integration_transition("draft", "verified", Some("sandbox run 1")),
            Err("integration_not_built")
        );
        // Built -> verified without recorded evidence is refused.
        assert_eq!(
            integration_transition("built", "verified", None),
            Err("verification_evidence_required")
        );
        assert_eq!(
            integration_transition("built", "verified", Some("  ")),
            Err("verification_evidence_required")
        );
        // Built + recorded evidence reaches verified.
        assert_eq!(
            integration_transition("built", "verified", Some("sandbox verification 2026-11-17, run 42")),
            Ok("verified")
        );
        // Same-state and unknown targets are illegal; downgrades
        // are always legal (losing verified status never blocks).
        assert_eq!(
            integration_transition("built", "built", None),
            Err("illegal_integration_transition")
        );
        assert_eq!(
            integration_transition("built", "live", None),
            Err("illegal_integration_transition")
        );
        assert_eq!(integration_transition("verified", "built", None), Ok("built"));
        assert_eq!(integration_transition("verified", "draft", None), Ok("draft"));
        assert_eq!(integration_transition("built", "draft", None), Ok("draft"));
    }

    #[test]
    fn cm28_apply_transition_records_evidence_and_listing_flag() {
        let mut app = cm28_app("built");
        assert!(!app.listed_as_integrated());
        assert_eq!(app.apply_transition("verified", None, 100), Err("verification_evidence_required"));
        assert_eq!(app.verification_state, "built", "a refused transition changes nothing");
        app.apply_transition("verified", Some("prod API verification, ticket 7"), 200).unwrap();
        assert_eq!(app.verification_state, "verified");
        assert_eq!(app.verification_evidence.as_deref(), Some("prod API verification, ticket 7"));
        assert_eq!(app.verified_at, Some(200));
        assert!(app.listed_as_integrated());
        let v = app.json();
        assert_eq!(v["listed_as_integrated"], true);
        assert_eq!(v["claims_rule"], "Q-37");
        // Downgrade: listing flag falls immediately, verified_at clears.
        app.apply_transition("built", None, 300).unwrap();
        assert!(!app.listed_as_integrated());
        assert_eq!(app.verified_at, None);
    }

    #[test]
    fn cm28_vocabularies_and_validation() {
        assert_eq!(parse_integration_kind("api-client"), Some("api_client"));
        assert_eq!(parse_integration_kind("widget"), Some("widget"));
        assert_eq!(parse_integration_kind("carrier"), None);
        assert_eq!(parse_integration_category("CRM"), Some("crm"));
        assert_eq!(parse_integration_category("analytics_compliance"), Some("analytics"));
        assert_eq!(parse_integration_category("analytics"), Some("analytics"));
        assert_eq!(parse_integration_category("carrier-pigeons"), None);
        assert_eq!(parse_api_scope("calls.read"), Some("calls.read"));
        assert_eq!(parse_api_scope("webhooks.manage"), Some("webhooks.manage"));
        assert_eq!(parse_api_scope("admin.everything"), None);
        assert_eq!(parse_webhook_event_kind("call.recorded"), Some("call.recorded"));
        assert_eq!(parse_webhook_event_kind("voicemail.deposited"), Some("voicemail.deposited"));
        assert_eq!(parse_webhook_event_kind("sms.delivered"), None);
        assert_eq!(parse_widget_placement("queue-wallboard"), Some("queue_wallboard"));
        assert_eq!(parse_widget_placement("popup"), None);
        assert!(validate_integration_app(&cm28_app("draft")).is_empty());
        let mut bad = cm28_app("draft");
        bad.category = "nope".to_string();
        assert!(validate_integration_app(&bad).contains(&"bad_category".to_string()));
        let mut bad = cm28_app("draft");
        bad.capabilities = vec!["x".to_string(), "x".to_string()];
        assert!(validate_integration_app(&bad).contains(&"duplicate_capability".to_string()));
        let mut bad = cm28_app("draft");
        bad.capabilities = Vec::new();
        assert!(validate_integration_app(&bad).contains(&"empty_capabilities".to_string()));
    }

    #[test]
    fn cm28_credential_json_never_carries_the_reference() {
        let reference = "vault-handle-super-secret-looking-123";
        let rec = IntegrationCredentialRecord {
            id: "cred-1".to_string(),
            tenant_id: "t1".to_string(),
            app_id: "app-1".to_string(),
            label: "primary".to_string(),
            credential_ref_hash: session_hash(reference),
            scopes: vec!["calls.read".to_string()],
            rate_limit_per_minute: 120,
            created_at: 0,
            updated_at: 0,
        };
        let v = rec.json();
        let text = v.to_string();
        assert!(!text.contains(reference), "the reference value must never appear in a payload");
        assert_eq!(v["credential_storage"], "sha256_hash_of_reference_only");
        assert_eq!(v["rate_limit"]["per_minute"], 120);
        assert_eq!(v["rate_limit"]["enforcement_seam"], "not_wired");
        assert_eq!(v["credential_ref_hash"], session_hash(reference));
    }

    #[test]
    fn cm28_webhook_candidates_derive_only_from_stored_state() {
        let subs = vec![
            WebhookSubscriptionRecord {
                id: "whsub-1".to_string(),
                tenant_id: "t1".to_string(),
                app_id: None,
                target_url: "https://example.invalid/hook".to_string(),
                event_kinds: vec!["call.recorded".to_string(), "voicemail.deposited".to_string()],
                active: true,
                created_at: 0,
                updated_at: 0,
            },
            WebhookSubscriptionRecord {
                id: "whsub-2".to_string(),
                tenant_id: "t1".to_string(),
                app_id: None,
                target_url: "https://example.invalid/inactive".to_string(),
                event_kinds: vec!["call.recorded".to_string()],
                active: false,
                created_at: 0,
                updated_at: 0,
            },
            WebhookSubscriptionRecord {
                id: "whsub-3".to_string(),
                tenant_id: "t2".to_string(),
                app_id: None,
                target_url: "https://example.invalid/other".to_string(),
                event_kinds: vec!["call.recorded".to_string()],
                active: true,
                created_at: 0,
                updated_at: 0,
            },
        ];
        let calls = vec![cm27_call("call-1", "t1", "Active"), cm27_call("call-2", "t2", "Active")];
        let cands = webhook_event_candidates(&subs, &calls, &[], &[], &[], "t1");
        // Only the active t1 subscription, only its t1 call.
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].subscription_id, "whsub-1");
        assert_eq!(cands[0].event_kind, "call.recorded");
        assert_eq!(cands[0].source_kind, "anchored_call");
        assert_eq!(cands[0].source_id, "call-1");
        // An event record built from a candidate is stamped
        // not-delivered on every payload.
        let rec = WebhookEventRecord {
            id: "whev-1".to_string(),
            tenant_id: "t1".to_string(),
            subscription_id: cands[0].subscription_id.clone(),
            event_kind: cands[0].event_kind.clone(),
            source_kind: cands[0].source_kind.clone(),
            source_id: cands[0].source_id.clone(),
            source_state: cands[0].source_state.clone(),
            source_updated_at: cands[0].source_updated_at,
            target_url: "https://example.invalid/hook".to_string(),
            created_at: 0,
        };
        let v = rec.json();
        assert_eq!(v["delivery_seam"], "not_wired");
        assert_eq!(v["delivery_state"], "not_delivered");
    }


    // --- CM-25 (lane L-100) -------------------------------------------------

    #[test]
    fn cm25_feature_vocabulary_is_closed_and_normalizes() {
        assert_eq!(parse_comms_feature("voicemail"), Some("voicemail"));
        assert_eq!(parse_comms_feature("Call-Recording"), Some("call_recording"));
        assert_eq!(parse_comms_feature("queue membership"), Some("queue_membership"));
        assert_eq!(parse_comms_feature("video_meetings"), None);
        assert_eq!(parse_comms_feature(""), None);
        let vocab = comms_feature_vocabulary();
        assert_eq!(vocab.len(), COMMS_FEATURES.len());
        assert!(vocab.iter().all(|v| v["owning_row"].as_str().unwrap().starts_with("CM-")));
    }

    #[test]
    fn cm25_effective_features_precedence() {
        let defaults = FeatureDefaultsRecord {
            tenant_id: "t1".to_string(),
            features: vec![
                FeatureSetting { feature: "voicemail".to_string(), enabled: false },
                FeatureSetting { feature: "paging".to_string(), enabled: false },
            ],
            created_at: 0,
            updated_at: 0,
        };
        let overrides = vec![
            FeatureOverrideRecord {
                id: "feature-override-1".to_string(),
                tenant_id: "t1".to_string(),
                user_id: "user-a".to_string(),
                feature: "voicemail".to_string(),
                enabled: true,
                created_at: 0,
                updated_at: 0,
            },
            // Another tenant's override must never leak in.
            FeatureOverrideRecord {
                id: "feature-override-2".to_string(),
                tenant_id: "t2".to_string(),
                user_id: "user-a".to_string(),
                feature: "paging".to_string(),
                enabled: true,
                created_at: 0,
                updated_at: 0,
            },
        ];
        let eff = effective_features(Some(&defaults), &overrides, "t1", "user-a");
        let get = |f: &str| eff.iter().find(|e| e.feature == f).unwrap().clone();
        // User override beats tenant default.
        assert_eq!(get("voicemail"), EffectiveFeature { feature: "voicemail".to_string(), enabled: true, source: "user_override".to_string() });
        // Tenant default applies where no override exists (the
        // t2 override for the same user id is ignored).
        assert_eq!(get("paging"), EffectiveFeature { feature: "paging".to_string(), enabled: false, source: "tenant_default".to_string() });
        // Untouched features fall to the suite default.
        assert_eq!(get("conferencing"), EffectiveFeature { feature: "conferencing".to_string(), enabled: true, source: "suite_default".to_string() });
        assert_eq!(eff.len(), COMMS_FEATURES.len());
        // Another user of the same tenant sees defaults, not
        // user-a's override.
        let eff_b = effective_features(Some(&defaults), &overrides, "t1", "user-b");
        let vm_b = eff_b.iter().find(|e| e.feature == "voicemail").unwrap();
        assert_eq!(vm_b.enabled, false);
        assert_eq!(vm_b.source, "tenant_default");
        // No defaults record at all: everything is suite default.
        let eff_none = effective_features(None, &[], "t1", "user-a");
        assert!(eff_none.iter().all(|e| e.enabled && e.source == "suite_default"));
    }

    #[test]
    fn cm25_console_users_and_devices_aggregate_existing_stores() {
        let mut store = Store::default();
        store.answering_rules.push(AnsweringRuleRecord {
            id: "rule-1".to_string(),
            tenant_id: "t1".to_string(),
            user_id: "user-a".to_string(),
            name: "r".to_string(),
            priority: 1,
            enabled: true,
            caller_match: CallerMatch::Any,
            utc_offset_minutes: 0,
            windows: Vec::new(),
            holidays: Vec::new(),
            action: ForwardAction::Reject,
            created_at: 0,
        });
        store.extension_states.push(ExtensionStateRecord {
            tenant_id: "t1".to_string(),
            extension: "1001".to_string(),
            reported_state: "Idle".to_string(),
            updated_at: 0,
        });
        // Same shape under another tenant must not leak.
        store.answering_rules.push(AnsweringRuleRecord {
            id: "rule-2".to_string(),
            tenant_id: "t2".to_string(),
            user_id: "user-b".to_string(),
            name: "r".to_string(),
            priority: 1,
            enabled: true,
            caller_match: CallerMatch::Any,
            utc_offset_minutes: 0,
            windows: Vec::new(),
            holidays: Vec::new(),
            action: ForwardAction::Reject,
            created_at: 0,
        });
        let users = console_users(&store, "t1");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["user_id"], "user-a");
        assert_eq!(users[0]["answering_rule_count"], 1);
        assert!(users[0]["known_from"].as_array().unwrap().iter().any(|v| v == "answering_rules"));
        let devices = console_devices(&store, "t1");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0]["extension"], "1001");
        assert_eq!(devices[0]["reported_state"], "Idle");
    }

    #[test]
    fn cm25_call_flows_point_at_receptionist_for_attendants() {
        let mut store = Store::default();
        store.sites.push(SiteRecord {
            id: "site-1".to_string(),
            tenant_id: "t1".to_string(),
            name: "HQ".to_string(),
            code: None,
            address_line: None,
            city: None,
            region: None,
            postal_code: None,
            country: None,
            attendant_ref: Some("attendant-9".to_string()),
            utc_offset_minutes: 0,
            windows: Vec::new(),
            holidays: Vec::new(),
            created_at: 0,
            updated_at: 0,
        });
        let flows = console_call_flows(&store, "t1");
        let atts = flows["attendant_flows"].as_array().unwrap();
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0]["attendant_ref"], "attendant-9");
        assert_eq!(atts[0]["owning_service"], "il-receptionist-service");
        assert_eq!(atts[0]["existence"], "not_verified_external_registry");
        assert_eq!(atts[0]["pointer_only"], true);
        assert_eq!(flows["attendant_seam"]["owning_service"], "il-receptionist-service");
    }

    #[test]
    fn cm25_console_mode_default_is_multi_admin_posture_only() {
        assert_eq!(parse_console_mode("single_admin"), Some("single_admin"));
        assert_eq!(parse_console_mode("Single-Admin"), Some("single_admin"));
        assert_eq!(parse_console_mode("multi_admin"), Some("multi_admin"));
        assert_eq!(parse_console_mode("owner_only"), None);
        let store = Store::default();
        let v = console_mode_payload(&store, "personal-family");
        assert_eq!(v["mode"], "multi_admin");
        assert_eq!(v["is_default"], true);
        assert_eq!(v["posture_only"], true);
        assert_eq!(v["auth_model_changed"], false);
    }

}
