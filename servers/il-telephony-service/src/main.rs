//! `il-telephony-service` binary — Interstitium Phone: call routing,
//! number registry and attestation guard over `il-carrier-core`,
//! plus CM-3 answering rules and CM-4 anchored-call control
//! (flip / park / pickup — control-plane records, media not wired),
//! CM-5 call queues (ring strategies, greetings/hold prompt refs,
//! position/wait announcement settings, callback-from-queue,
//! overflow incl. the CM-18 AI receptionist — control-plane
//! decisions and state only, media not wired),
//! CM-8 recording control plane (policy / sessions / retention plan
//! / access-controlled playback seam — no audio captured, media not
//! wired), CM-9 audio conferencing control plane (bridges with
//! salted-hash PINs, roster, host mute/remove/lock, scheduled +
//! ad-hoc lifecycle — no audio mixed, no dial-in reachable, media
//! not wired), CM-26 analytics + reporting (CDRs finalized only
//! from Ended anchored calls or adapter ingest, self-describing
//! dashboard API payloads — volume / answer rate / queue
//! performance / missed-call analysis — QoS aggregated only from
//! adapter-reported samples, never synthesized, and scheduled
//! report definitions whose delivery is not wired),
//! CM-6 voicemail (mailboxes personal + shared/department,
//! message records with an honest not-wired media seam — no
//! audio captured, per-state greetings as Garage pointer
//! records, voicemail-to-email delivery RECORDS with the Mail
//! seam not wired, MWI as a pure derivation, and visual
//! voicemail as the service-level list/get API — no app),
//! CM-7 transcription (transcript records keyed to a voicemail
//! message or an anchored call, requested -> ingested/failed
//! only through the explicit adapter-ingest/fail path — no ASR
//! engine exists in this service, `asr_seam: "not_wired"`,
//! `engine: "none"`, text stored verbatim as reported, the
//! CM-6 message's transcript_ref resolving on ingest, and the
//! visual-voicemail payload carrying ingested text at service
//! level), and
//! CM-24 multi-site (tenant-scoped sites with per-site hours,
//! per-site attendant refs, and resources — CM-5 queues, CM-22
//! numbers, CM-23 port orders, users/extensions — assigned by
//! reference over the existing stores; site-scoped views and a
//! location-based routing DECISION only — no PBX provisioning,
//! no carrier action, `routing_seam: "not_wired"`), and
//! CM-23 number porting (port orders with LOA/CSR data capture,
//! rejection/resubmission, scheduled cutover recorded as data,
//! status tracking via adapter status-ingest only — no carrier
//! API is called, `carrier_seam: "not_wired"`,
//! `date_guarantee: "none_carrier_timeline"` per Q-42), and
//! CM-27 live monitoring (the live-state feed to the CM-25
//! console — wallboards + snapshot feed derived purely from
//! stored records, transport seam not wired; policy-gated
//! supervisor monitor / whisper / barge session records with
//! the media seam not wired and no audio ever claimed heard,
//! whispered, or joined; device-status alerts derived from
//! reported Unavailable states, acknowledgement state, delivery
//! seam not wired), and
//! CM-28 integrations model (tenant-scoped app directory with
//! the Q-37 verification state machine — verified only from
//! built + recorded verification evidence, never granted on
//! creation; API credential records as data with the credential
//! reference stored only as its SHA-256 hash, secret material
//! never generated/stored/returned; webhook subscriptions +
//! event records generated from stored service state with the
//! delivery seam not wired and no outbound HTTP; embeddable
//! widgets as widget-kind directory entries + configuration
//! records only — no UI, no JS emitted), and
//! CM-10 intercom / paging / busy-lamp field control plane
//! (intercom session records with typed dispositions from
//! reported extension state, paging groups with per-member
//! page delivery-state fan-out, BLF subscriptions + lamp states
//! derived purely from anchored calls + reported state — no
//! SIP SUBSCRIBE/NOTIFY, no audio path, media not wired), and
//! the CM-30 E911 location registry (one current location
//! per DID, history + audit, dispatchable read — the carrier
//! emergency route is partner-gated, no emergency call is placed).
//! CM-30 lane L-97 extension: per-user/per-device registered
//! service locations, location-update prompt records derived
//! purely from stored records + reported observations, and an
//! emergency-location READ model — registry and nagging only,
//! `emergency_routing_seam: "not_wired"`, `routed: false`, no
//! emergency call placed/routed/simulated, no carrier/ALI/PSAP
//! integration.
//! CM-29 security + compliance posture (append-only audit log
//! wired into this service's comms-configuration mutations —
//! queues, recording policies, port orders, sites, monitoring
//! policies, integration apps — with the E-9 org activity log
//! as a named not-wired export seam and no audit mutation
//! endpoints; per-tenant retention policies over recordings /
//! messages / transcripts with a dry-run eligibility report
//! only, enforcement not wired; transport posture records
//! stamped posture-data-only with no encryption ever claimed;
//! identity posture records naming the G-O1/E-6 suite-identity
//! seam — no SSO implemented here), and
//! CM-25 comms admin console surface (the comms-specific API /
//! model surface behind the org plane's admin console G-O1 /
//! E-1 — no UI built here, `ui_seam: "not_wired_in_this_service"`):
//! aggregated read models over the existing stores (users,
//! devices, call flows, per-site settings) at
//! `/api/v1/console/*`, CM-2 attendant flows by pointer only
//! (owning service `il-receptionist-service`, never rebuilt),
//! per-user feature toggles (tenant defaults + per-user
//! overrides over a closed feature vocabulary, pure
//! effective-features derivation), and the per-tenant
//! console-mode posture record (`multi_admin` / `single_admin`
//! — posture data only, Bearer auth unchanged), and
//! Lane L-46 built those last two under the brief labels "CM-13" /
//! "CM-16"; the spec rows as written are CM-8 / CM-30 (see lib docs).
//! Spec §2.12 (G-CM1 slice), §2.13. Configuration via environment:
//! `IL_TELEPHONY_SERVICE_ADDR` (default `127.0.0.1:8752`),
//! `IL_TELEPHONY_SERVICE_DB` (default `il-telephony.json`),
//! `IL_TELEPHONY_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL`.

use il_telephony_service::{banner, serve, TelephonyConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_TELEPHONY_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8752".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_TELEPHONY_SERVICE_DB").unwrap_or_else(|_| "il-telephony.json".to_string()),
    );
    let config = TelephonyConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
