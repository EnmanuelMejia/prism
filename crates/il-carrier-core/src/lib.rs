//! `il-carrier-core` — the carrier layer of the Interstitium communications
//! suite (spec §2.13, Amendment 6; underneath G-CM1 / G-CM2 / G-CM3 / G-F1).
//!
//! PSTN interconnection cannot be manufactured on our own hardware, so the
//! suite treats carriers as interchangeable wholesale backends behind this
//! crate. It owns everything above that floor:
//!
//! * the **canonical number inventory** ([`NumberRegistry`]) — the suite's
//!   single source of truth for every DID: tenant, user assignment, carrier,
//!   rate center, E911 status, CNAM, attestation profile (spec rule: if a
//!   number is not in this inventory, it does not exist);
//! * **least-cost routing with health-probe failover** ([`RoutingEngine`])
//!   across live trunks, priced from the spec §2.13 list-price tables;
//! * the **STIR/SHAKEN A-attestation guard** ([`attest`]) — outbound calls
//!   may only present caller IDs that are DIDs in inventory on the sending
//!   carrier, or verified caller IDs. Anything else is *refused* with a
//!   typed error, never silently downgraded to B/C attestation;
//! * the **carrier adapter seam** ([`CarrierAdapter`]) — full-surface
//!   adapters (numbers, ports, fax, SMS, CDR pull) that stop exactly at the
//!   credential seam. This crate performs **no network calls, no signups,
//!   and no purchases**: an adapter constructed without credentials returns
//!   [`CarrierError::SeamNotConfigured`] from every method. Carrier accounts
//!   are owner-gated money items (charter §7.1).
//!
//! The layer sits at the trunk boundary and is deliberately neutral on open
//! decision D7 (the telephony-core choice above it).

use std::collections::BTreeMap;
use std::fmt;

// ---------------------------------------------------------------------------
// Carriers and list-price cost table (spec §2.13 — re-verify at signup)
// ---------------------------------------------------------------------------

/// A wholesale carrier backend. Carriers are interchangeable inputs, never
/// the product.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Carrier {
    /// Primary carrier (facilities-based, A-attestation by construction).
    Telnyx,
    /// Hot failover (facilities-based, cheapest DIDs, free port-ins).
    SignalWire,
    /// Optional tertiary leg (reseller; attestation inherited upstream,
    /// which is why it can never be primary — spec §2.13).
    VoipMs,
}

impl Carrier {
    /// Configured routing priority: lower wins. Priority is the primary
    /// sort key for route selection; cost breaks ties (spec §2.13 routing:
    /// configured priority + cost among healthy trunks).
    pub fn default_priority(self) -> u32 {
        match self {
            Carrier::Telnyx => 1,
            Carrier::SignalWire => 2,
            Carrier::VoipMs => 3,
        }
    }

    /// Published list prices from spec §2.13 (fetched 2026-10-22; marked
    /// re-verify at signup). Encoded as data so routing and the CDR/billing
    /// ledger share one source.
    pub fn cost_table(self) -> CarrierCosts {
        match self {
            Carrier::Telnyx => CarrierCosts {
                carrier: self,
                did_monthly_cents: 100,          // DIDs from $1.00/mo
                e911_monthly_cents: 150,         // E911 $1.50/mo per number
                outbound_per_min_micro_usd: 5_000, // outbound US from $0.005/min
                inbound_per_min_micro_usd: 3_200,  // inbound US local from $0.0032/min
                fax_page_micro_usd: Some(7_000),   // Programmable Fax $0.007/page
                sms_segment_micro_usd: Some(4_000), // $0.004/segment (+ surcharges)
                port_in_micro_usd: None,            // per-number fee, re-verify
            },
            Carrier::SignalWire => CarrierCosts {
                carrier: self,
                did_monthly_cents: 50,           // DIDs $0.50/mo local
                e911_monthly_cents: 75,          // E911 $0.75/mo
                outbound_per_min_micro_usd: 8_000, // outbound $0.0080/min PSTN
                inbound_per_min_micro_usd: 6_600,  // inbound $0.0066/min PSTN
                fax_page_micro_usd: None, // fax via T.38 trunks, no per-page API price in spec
                sms_segment_micro_usd: None, // not in the spec's list-price table
                port_in_micro_usd: Some(0), // port-in free (port-out $5.00/number)
            },
            Carrier::VoipMs => CarrierCosts {
                carrier: self,
                did_monthly_cents: 85, // DIDs $0.85–$1.25/mo (low end)
                e911_monthly_cents: 150, // $1.50/mo
                outbound_per_min_micro_usd: 10_000, // ~$0.01/min US value route
                inbound_per_min_micro_usd: 9_000,   // $0.009–$0.0125/min (low end)
                fax_page_micro_usd: None, // Virtual Fax is per-DID + usage, not per-page list
                sms_segment_micro_usd: None,
                port_in_micro_usd: Some(0), // free US/CA porting
            },
        }
    }
}

impl fmt::Display for Carrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Carrier::Telnyx => write!(f, "Telnyx"),
            Carrier::SignalWire => write!(f, "SignalWire"),
            Carrier::VoipMs => write!(f, "VoIP.ms"),
        }
    }
}

/// One carrier's list prices (spec §2.13). Money is integer-only: cents for
/// monthly charges, micro-USD (1 USD = 1,000,000) for per-unit rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarrierCosts {
    pub carrier: Carrier,
    /// DID rental, cents/month.
    pub did_monthly_cents: u32,
    /// E911 registration, cents/month per number.
    pub e911_monthly_cents: u32,
    /// Outbound voice, micro-USD per minute.
    pub outbound_per_min_micro_usd: u32,
    /// Inbound voice, micro-USD per minute.
    pub inbound_per_min_micro_usd: u32,
    /// Per-page HTTPS fax API price, micro-USD, where the carrier publishes
    /// one (Telnyx only, in the spec table).
    pub fax_page_micro_usd: Option<u32>,
    /// Per-segment SMS price, micro-USD, where published in the spec table.
    pub sms_segment_micro_usd: Option<u32>,
    /// Port-in fee per number, micro-USD (`Some(0)` = free), where published.
    pub port_in_micro_usd: Option<u32>,
}

// ---------------------------------------------------------------------------
// Canonical model: Number, E911Registration, Trunk, Route
// ---------------------------------------------------------------------------

/// What a number is for. One number can carry voice + SMS (+ fax on the
/// same DID per CM-11/CM-17); `kind` records its primary provisioning role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NumberKind {
    Voice,
    Fax,
}

/// E911 registration state for a number (spec CM-30 / Q-41). Voice numbers
/// must be [`E911Status::Registered`] before first real use; fax DIDs carry
/// no E911.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum E911Status {
    /// Fax DIDs and other numbers that must not carry E911.
    NotRequired,
    /// Voice number with no registration on file — must not be used.
    Missing,
    /// Registration submitted to the carrier, not yet confirmed.
    Pending,
    /// Registered dispatchable location on file with the carrier.
    Registered,
}

/// An E911 registration record: status plus the dispatchable location
/// (street address + floor/suite specificity, RAY BAUM's Act) where one is
/// on file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E911Registration {
    pub status: E911Status,
    pub dispatchable_address: Option<String>,
}

impl E911Registration {
    pub fn not_required() -> Self {
        E911Registration { status: E911Status::NotRequired, dispatchable_address: None }
    }
    pub fn missing() -> Self {
        E911Registration { status: E911Status::Missing, dispatchable_address: None }
    }
    pub fn pending(dispatchable_address: impl Into<String>) -> Self {
        E911Registration {
            status: E911Status::Pending,
            dispatchable_address: Some(dispatchable_address.into()),
        }
    }
    pub fn registered(dispatchable_address: impl Into<String>) -> Self {
        E911Registration {
            status: E911Status::Registered,
            dispatchable_address: Some(dispatchable_address.into()),
        }
    }
    pub fn is_registered(&self) -> bool {
        self.status == E911Status::Registered
    }
}

/// The STIR/SHAKEN attestation profile a number carries on its home
/// carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttestationProfile {
    /// The carrier signs our calls A-level for this number (Telnyx /
    /// SignalWire numbers homed in our account).
    FullA,
    /// Attestation is inherited from upstream carriers and not in our
    /// control (VoIP.ms) — can never ground an A-attestation decision.
    InheritedUpstream,
}

/// A telephone number in the canonical inventory (spec §2.13 model).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Number {
    /// The DID (E.164), the inventory key.
    pub did: String,
    /// Owning tenant (e.g. the Interstitium Labs business tenant or the
    /// personal/family tenant). Inventories never leak across tenants.
    pub tenant_id: String,
    /// Assigned user within the tenant, if any (a main line may be
    /// unassigned).
    pub assignee_user_id: Option<String>,
    /// The carrier this DID is homed on (a hard PSTN fact: exactly one).
    pub carrier: Carrier,
    pub kind: NumberKind,
    pub rate_center: Option<String>,
    pub e911: E911Registration,
    /// Outbound CNAM record (≤15 chars at the carrier), if set.
    pub cnam: Option<String>,
    pub attestation_profile: AttestationProfile,
    /// Fax capability flag (spec §2.13 inventory fields).
    pub fax_capable: bool,
    /// RespOrg ID where the number is toll-free (keeps Rung-2 dual-carrier
    /// toll-free routing possible later).
    pub resp_org_id: Option<String>,
}

impl Number {
    /// A number with spec defaults: voice numbers start with E911
    /// [`E911Status::Missing`] (must be registered before first use), fax
    /// numbers with [`E911Status::NotRequired`]; the attestation profile
    /// follows the home carrier.
    pub fn new(did: impl Into<String>, tenant_id: impl Into<String>, carrier: Carrier, kind: NumberKind) -> Self {
        Number {
            did: did.into(),
            tenant_id: tenant_id.into(),
            assignee_user_id: None,
            carrier,
            kind,
            rate_center: None,
            e911: match kind {
                NumberKind::Voice => E911Registration::missing(),
                NumberKind::Fax => E911Registration::not_required(),
            },
            cnam: None,
            attestation_profile: match carrier {
                Carrier::Telnyx | Carrier::SignalWire => AttestationProfile::FullA,
                Carrier::VoipMs => AttestationProfile::InheritedUpstream,
            },
            fax_capable: kind == NumberKind::Fax,
            resp_org_id: None,
        }
    }

    pub fn assigned_to(mut self, user_id: impl Into<String>) -> Self {
        self.assignee_user_id = Some(user_id.into());
        self
    }
}

/// A SIP trunk to one carrier, with the health state the routing engine's
/// probes maintain (SIP OPTIONS + test calls demote a failing carrier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trunk {
    pub carrier: Carrier,
    pub healthy: bool,
    /// Configured priority (lower wins); see [`Carrier::default_priority`].
    pub priority: u32,
}

impl Trunk {
    pub fn new(carrier: Carrier) -> Self {
        Trunk { carrier, healthy: true, priority: carrier.default_priority() }
    }
}

/// An outbound route: a destination class priced on one carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Destination prefix this route covers ("" = default route).
    pub destination_prefix: String,
    pub carrier: Carrier,
    pub outbound_per_min_micro_usd: u32,
}

/// The routing engine's decision for one outbound call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub carrier: Carrier,
    pub trunk_priority: u32,
    pub route: Route,
    /// The attestation the guard granted for this call. Only ever `A` —
    /// anything else is a refusal, not a decision.
    pub attestation: Attestation,
}

// ---------------------------------------------------------------------------
// Jobs: FaxJob and MessageJob state machines
// ---------------------------------------------------------------------------

/// Fax transports, in the spec §2.13 stack order. G.711 passthrough over
/// the open internet is *never* a designed path and has no variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaxTransport {
    /// Primary: carrier HTTPS fax API (store-and-forward).
    HttpsApi,
    /// Fallback: T.38 over the SIP trunk.
    T38,
    /// Tertiary: VoIP.ms Virtual Fax (independent upstream).
    VoipMsVirtualFax,
}

/// Fax job states (spec §2.13 / F-4): `Queued → Sending → Delivered |
/// Failed`, with `Failed → Queued` as the retry edge. `Delivered` is
/// terminal and is set only from a carrier delivery confirmation (machine
/// receipt), never from "we sent it".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaxState {
    Queued,
    Sending,
    Delivered,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaxJob {
    pub id: String,
    pub tenant_id: String,
    /// Sending DID (must be in inventory; checked by the service layer
    /// against the registry before submission).
    pub from: String,
    pub to: String,
    pub pages: u32,
    pub state: FaxState,
    pub transport: FaxTransport,
    pub carrier: Option<Carrier>,
    pub attempts: u32,
}

impl FaxJob {
    pub fn new(
        id: impl Into<String>,
        tenant_id: impl Into<String>,
        from: impl Into<String>,
        to: impl Into<String>,
        pages: u32,
    ) -> Self {
        FaxJob {
            id: id.into(),
            tenant_id: tenant_id.into(),
            from: from.into(),
            to: to.into(),
            pages,
            state: FaxState::Queued,
            transport: FaxTransport::HttpsApi,
            carrier: None,
            attempts: 0,
        }
    }

    /// Move the job to `next`, enforcing the legal transition set.
    pub fn transition(&mut self, next: FaxState) -> Result<()> {
        let legal = matches!(
            (self.state, next),
            (FaxState::Queued, FaxState::Sending)
                | (FaxState::Sending, FaxState::Delivered)
                | (FaxState::Sending, FaxState::Failed)
                | (FaxState::Failed, FaxState::Queued)
        );
        if !legal {
            return Err(CarrierError::IllegalFaxTransition { from: self.state, to: next });
        }
        if next == FaxState::Sending {
            self.attempts += 1;
        }
        self.state = next;
        Ok(())
    }

    pub fn start_sending(&mut self, carrier: Carrier, transport: FaxTransport) -> Result<()> {
        self.transition(FaxState::Sending)?;
        self.carrier = Some(carrier);
        self.transport = transport;
        Ok(())
    }

    pub fn mark_delivered(&mut self) -> Result<()> {
        self.transition(FaxState::Delivered)
    }

    pub fn mark_failed(&mut self) -> Result<()> {
        self.transition(FaxState::Failed)
    }

    pub fn retry(&mut self) -> Result<()> {
        self.transition(FaxState::Queued)
    }
}

/// Message (SMS/MMS) job states: `Queued → Sent → Delivered`, with failure
/// reachable from `Queued` or `Sent`. `Delivered` and `Failed` are
/// terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageState {
    Queued,
    Sent,
    Delivered,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageJob {
    pub id: String,
    pub tenant_id: String,
    pub from: String,
    pub to: String,
    /// Billed segments (carrier SMS is priced per segment).
    pub segments: u32,
    pub state: MessageState,
    pub carrier: Option<Carrier>,
}

impl MessageJob {
    pub fn new(
        id: impl Into<String>,
        tenant_id: impl Into<String>,
        from: impl Into<String>,
        to: impl Into<String>,
        segments: u32,
    ) -> Self {
        MessageJob {
            id: id.into(),
            tenant_id: tenant_id.into(),
            from: from.into(),
            to: to.into(),
            segments,
            state: MessageState::Queued,
            carrier: None,
        }
    }

    pub fn transition(&mut self, next: MessageState) -> Result<()> {
        let legal = matches!(
            (self.state, next),
            (MessageState::Queued, MessageState::Sent)
                | (MessageState::Queued, MessageState::Failed)
                | (MessageState::Sent, MessageState::Delivered)
                | (MessageState::Sent, MessageState::Failed)
        );
        if !legal {
            return Err(CarrierError::IllegalMessageTransition { from: self.state, to: next });
        }
        self.state = next;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why the attestation guard refused a caller ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationRefusal {
    /// The caller ID is neither an in-inventory DID nor a verified caller
    /// ID for the sending carrier.
    UnknownCallerId,
    /// The DID is in inventory but homed on a different carrier than the
    /// sending one.
    WrongCarrier { homed_on: Carrier },
    /// The DID is in inventory on the sending carrier but assigned to no
    /// user and not designated sendable — treated as not provisioned for
    /// sending. (Reserved; the guard currently keys on inventory + carrier.)
    UnassignedDid,
    /// The home carrier cannot sign A-level for this number (attestation
    /// inherited upstream — VoIP.ms).
    CarrierCannotAttestA { carrier: Carrier },
}

impl fmt::Display for AttestationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttestationRefusal::UnknownCallerId => {
                write!(f, "caller ID is not in inventory and not a verified caller ID")
            }
            AttestationRefusal::WrongCarrier { homed_on } => {
                write!(f, "DID is homed on {homed_on}, not on the sending carrier")
            }
            AttestationRefusal::UnassignedDid => write!(f, "DID is not assigned for sending"),
            AttestationRefusal::CarrierCannotAttestA { carrier } => {
                write!(f, "{carrier} cannot sign A-level attestation for this number")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CarrierError {
    /// A DID can be assigned exactly once, globally — a second assignment
    /// (any tenant, any carrier) is rejected.
    DuplicateDid { did: String },
    NumberNotFound { did: String },
    /// A tenant tried to act on another tenant's number.
    TenantMismatch { did: String },
    /// The attestation guard refused to send. Never a silent downgrade.
    AttestationRefused { caller_id: String, carrier: Carrier, reason: AttestationRefusal },
    /// Every trunk is unhealthy (or none is configured).
    NoHealthyTrunk,
    /// The adapter was constructed without credentials: the operation stops
    /// at the credential seam. No network call was made.
    SeamNotConfigured { carrier: Carrier, operation: &'static str },
    /// Credentials were supplied but the live transport is not wired in
    /// this crate — by design it still makes no network calls.
    LiveCallNotWired { carrier: Carrier, operation: &'static str },
    IllegalFaxTransition { from: FaxState, to: FaxState },
    IllegalMessageTransition { from: MessageState, to: MessageState },
}

impl fmt::Display for CarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CarrierError::DuplicateDid { did } => write!(f, "DID {did} is already in inventory"),
            CarrierError::NumberNotFound { did } => write!(f, "DID {did} is not in inventory"),
            CarrierError::TenantMismatch { did } => {
                write!(f, "DID {did} belongs to a different tenant")
            }
            CarrierError::AttestationRefused { caller_id, carrier, reason } => {
                write!(f, "attestation refused for caller ID {caller_id} via {carrier}: {reason}")
            }
            CarrierError::NoHealthyTrunk => write!(f, "no healthy trunk available"),
            CarrierError::SeamNotConfigured { carrier, operation } => {
                write!(f, "{carrier} adapter: credential seam not configured (operation: {operation})")
            }
            CarrierError::LiveCallNotWired { carrier, operation } => {
                write!(f, "{carrier} adapter: live transport not wired in il-carrier-core (operation: {operation})")
            }
            CarrierError::IllegalFaxTransition { from, to } => {
                write!(f, "illegal fax job transition {from:?} -> {to:?}")
            }
            CarrierError::IllegalMessageTransition { from, to } => {
                write!(f, "illegal message job transition {from:?} -> {to:?}")
            }
        }
    }
}

impl std::error::Error for CarrierError {}

pub type Result<T> = std::result::Result<T, CarrierError>;

// ---------------------------------------------------------------------------
// NumberRegistry — the single source of truth for every DID
// ---------------------------------------------------------------------------

/// A caller ID verified with a carrier for a tenant without being a DID we
/// host (attestation-guard input (b), spec §2.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCallerId {
    pub number: String,
    pub tenant_id: String,
    pub carrier: Carrier,
}

/// The canonical number inventory. A DID exists to the suite iff it is in
/// this registry. All lookups that take a tenant are tenant-scoped: a
/// lookup scoped to tenant A never returns tenant B's numbers.
#[derive(Debug, Default)]
pub struct NumberRegistry {
    numbers: BTreeMap<String, Number>,
    verified_caller_ids: Vec<VerifiedCallerId>,
}

impl NumberRegistry {
    pub fn new() -> Self {
        NumberRegistry::default()
    }

    /// Assign a number into inventory. Fails on double-assign of the same
    /// DID — globally, regardless of tenant or carrier.
    pub fn assign(&mut self, number: Number) -> Result<()> {
        if self.numbers.contains_key(&number.did) {
            return Err(CarrierError::DuplicateDid { did: number.did });
        }
        self.numbers.insert(number.did.clone(), number);
        Ok(())
    }

    /// Unscoped DID resolution (system-level: routing, attestation).
    pub fn resolve(&self, did: &str) -> Option<&Number> {
        self.numbers.get(did)
    }

    /// Tenant-scoped resolution: returns the number only if it belongs to
    /// `tenant_id`; another tenant's number resolves to `None`.
    pub fn resolve_scoped(&self, tenant_id: &str, did: &str) -> Option<&Number> {
        self.numbers.get(did).filter(|n| n.tenant_id == tenant_id)
    }

    /// Release a number from a tenant's inventory, returning it. Fails if
    /// the DID is unknown, or belongs to a different tenant.
    pub fn release(&mut self, tenant_id: &str, did: &str) -> Result<Number> {
        match self.numbers.get(did) {
            None => Err(CarrierError::NumberNotFound { did: did.to_string() }),
            Some(n) if n.tenant_id != tenant_id => {
                Err(CarrierError::TenantMismatch { did: did.to_string() })
            }
            Some(_) => Ok(self.numbers.remove(did).expect("presence checked above")),
        }
    }

    /// All numbers belonging to one tenant (and only that tenant).
    pub fn list_for_tenant(&self, tenant_id: &str) -> Vec<&Number> {
        self.numbers.values().filter(|n| n.tenant_id == tenant_id).collect()
    }

    pub fn add_verified_caller_id(&mut self, v: VerifiedCallerId) {
        if !self.verified_caller_ids.contains(&v) {
            self.verified_caller_ids.push(v);
        }
    }

    pub fn is_verified_caller_id(&self, caller_id: &str, carrier: Carrier) -> bool {
        self.verified_caller_ids
            .iter()
            .any(|v| v.number == caller_id && v.carrier == carrier)
    }

    pub fn len(&self) -> usize {
        self.numbers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.numbers.is_empty()
    }
}

// ---------------------------------------------------------------------------
// STIR/SHAKEN attestation guard
// ---------------------------------------------------------------------------

/// The attestation level the guard grants. Only `A` exists as a grant:
/// anything that cannot be A-attested is a refusal, never a downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Attestation {
    A,
}

/// Decide whether `caller_id` may be presented on an outbound call sent via
/// `sending_carrier`, at A-level attestation.
///
/// Grants [`Attestation::A`] only if the caller ID is
/// (a) a DID in inventory homed on the sending carrier whose attestation
/// profile is [`AttestationProfile::FullA`], or
/// (b) a verified caller ID for the sending carrier.
/// Otherwise returns [`CarrierError::AttestationRefused`] with the reason.
pub fn attest(caller_id: &str, sending_carrier: Carrier, registry: &NumberRegistry) -> Result<Attestation> {
    if let Some(number) = registry.resolve(caller_id) {
        if number.carrier != sending_carrier {
            return Err(CarrierError::AttestationRefused {
                caller_id: caller_id.to_string(),
                carrier: sending_carrier,
                reason: AttestationRefusal::WrongCarrier { homed_on: number.carrier },
            });
        }
        if number.attestation_profile != AttestationProfile::FullA {
            return Err(CarrierError::AttestationRefused {
                caller_id: caller_id.to_string(),
                carrier: sending_carrier,
                reason: AttestationRefusal::CarrierCannotAttestA { carrier: sending_carrier },
            });
        }
        return Ok(Attestation::A);
    }
    if registry.is_verified_caller_id(caller_id, sending_carrier) {
        return Ok(Attestation::A);
    }
    Err(CarrierError::AttestationRefused {
        caller_id: caller_id.to_string(),
        carrier: sending_carrier,
        reason: AttestationRefusal::UnknownCallerId,
    })
}

// ---------------------------------------------------------------------------
// Routing engine — least-cost selection among healthy trunks, with failover
// ---------------------------------------------------------------------------

/// Outbound routing over the live trunks. Selection order among *healthy*
/// trunks: configured priority first, then lowest outbound per-minute cost
/// (least-cost). A candidate trunk is usable only if the attestation guard
/// grants A for the caller ID on that carrier — so a call whose caller ID
/// is homed on the failover carrier routes there even while the primary is
/// healthy, and a call no healthy trunk can attest is refused, not sent.
#[derive(Debug, Clone)]
pub struct RoutingEngine {
    pub trunks: Vec<Trunk>,
}

impl RoutingEngine {
    pub fn new(trunks: Vec<Trunk>) -> Self {
        RoutingEngine { trunks }
    }

    /// The spec launch configuration: Telnyx primary + SignalWire hot
    /// failover, both healthy.
    pub fn launch_default() -> Self {
        RoutingEngine::new(vec![Trunk::new(Carrier::Telnyx), Trunk::new(Carrier::SignalWire)])
    }

    /// Health-probe input: mark a carrier's trunk healthy/unhealthy.
    /// Demoting the primary makes the next [`RoutingEngine::select`] fail
    /// over automatically.
    pub fn set_health(&mut self, carrier: Carrier, healthy: bool) {
        for trunk in &mut self.trunks {
            if trunk.carrier == carrier {
                trunk.healthy = healthy;
            }
        }
    }

    pub fn healthy_trunks(&self) -> Vec<&Trunk> {
        self.trunks.iter().filter(|t| t.healthy).collect()
    }

    /// Select the trunk + route for an outbound call to `destination`
    /// presenting `caller_id`.
    ///
    /// Errors: [`CarrierError::NoHealthyTrunk`] when no trunk is healthy;
    /// [`CarrierError::AttestationRefused`] when healthy trunks exist but
    /// none of them can A-attest the caller ID.
    pub fn select(
        &self,
        registry: &NumberRegistry,
        caller_id: &str,
        destination: &str,
    ) -> Result<RouteDecision> {
        let mut candidates: Vec<&Trunk> = self.healthy_trunks();
        if candidates.is_empty() {
            return Err(CarrierError::NoHealthyTrunk);
        }
        candidates.sort_by_key(|t| (t.priority, t.carrier.cost_table().outbound_per_min_micro_usd));

        let mut refusal: Option<CarrierError> = None;
        for trunk in candidates {
            match attest(caller_id, trunk.carrier, registry) {
                Ok(attestation) => {
                    let costs = trunk.carrier.cost_table();
                    return Ok(RouteDecision {
                        carrier: trunk.carrier,
                        trunk_priority: trunk.priority,
                        route: Route {
                            destination_prefix: destination.to_string(),
                            carrier: trunk.carrier,
                            outbound_per_min_micro_usd: costs.outbound_per_min_micro_usd,
                        },
                        attestation,
                    });
                }
                Err(e) => {
                    if refusal.is_none() {
                        refusal = Some(e);
                    }
                }
            }
        }
        Err(refusal.expect("at least one candidate was tried"))
    }
}

impl Default for RoutingEngine {
    fn default() -> Self {
        Self::launch_default()
    }
}

// ---------------------------------------------------------------------------
// CarrierAdapter — the credential seam
// ---------------------------------------------------------------------------

/// A request to provision (order) a new number through a carrier adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionRequest {
    pub tenant_id: String,
    pub kind: NumberKind,
    pub rate_center: Option<String>,
}

/// A request to port an existing number in (spec CM-23 / Q-42: LOA + CSR
/// data are the carrier process's inputs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInRequest {
    pub did: String,
    pub tenant_id: String,
    /// Signed letter of authorization on file.
    pub loa_signed: bool,
    /// Losing carrier's customer service record account identifier.
    pub csr_account: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortState {
    Submitted,
    Rejected,
    FocConfirmed,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInOutcome {
    pub did: String,
    pub state: PortState,
}

/// One rated call detail record (CDR/billing ledger input, spec §2.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdrRecord {
    pub id: String,
    pub tenant_id: String,
    pub kind: CdrKind,
    pub from: String,
    pub to: String,
    /// Minutes, pages, or segments, per `kind`.
    pub units: u32,
    pub rated_micro_usd: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CdrKind {
    VoiceMinute,
    FaxPage,
    SmsSegment,
}

/// The full adapter surface (spec design rule 4: an adapter must implement
/// numbers, ports, E911-adjacent provisioning, messaging, fax, and CDR pull
/// or it does not qualify as a failover).
///
/// Implementations in this crate stop at the credential seam: constructed
/// without credentials, every method returns
/// [`CarrierError::SeamNotConfigured`]. No implementation in this crate
/// makes a network call.
pub trait CarrierAdapter {
    fn carrier(&self) -> Carrier;
    fn is_configured(&self) -> bool;
    fn provision_number(&self, req: &ProvisionRequest) -> Result<Number>;
    fn port_in(&self, req: &PortInRequest) -> Result<PortInOutcome>;
    fn send_fax(&self, job: &FaxJob) -> Result<()>;
    fn send_sms(&self, job: &MessageJob) -> Result<()>;
    fn pull_cdr(&self, tenant_id: &str) -> Result<Vec<CdrRecord>>;
}

/// Opaque carrier API credential, held by an adapter. The value is never
/// logged or exposed; in production it is loaded from the suite's secret
/// store, scoped per tenant (spec design rule 3).
#[derive(Clone)]
pub struct CarrierCredentials {
    api_key: String,
}

impl CarrierCredentials {
    pub fn new(api_key: impl Into<String>) -> Self {
        CarrierCredentials { api_key: api_key.into() }
    }
    fn is_present(&self) -> bool {
        !self.api_key.is_empty()
    }
}

impl fmt::Debug for CarrierCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CarrierCredentials(<redacted>)")
    }
}

/// Shared seam behavior for the built-in adapters: no credentials →
/// `SeamNotConfigured`; credentials present → `LiveCallNotWired` (the live
/// transport is deliberately not part of this crate).
fn seam<T>(carrier: Carrier, credentials: &Option<CarrierCredentials>, operation: &'static str) -> Result<T> {
    match credentials {
        Some(c) if c.is_present() => Err(CarrierError::LiveCallNotWired { carrier, operation }),
        _ => Err(CarrierError::SeamNotConfigured { carrier, operation }),
    }
}

/// Telnyx adapter (primary carrier) — Mission Control API v2 surface, up to
/// the credential seam.
#[derive(Debug, Default)]
pub struct TelnyxAdapter {
    credentials: Option<CarrierCredentials>,
}

impl TelnyxAdapter {
    /// Constructed without credentials: every method returns
    /// [`CarrierError::SeamNotConfigured`].
    pub fn new() -> Self {
        TelnyxAdapter { credentials: None }
    }
    pub fn with_credentials(credentials: CarrierCredentials) -> Self {
        TelnyxAdapter { credentials: Some(credentials) }
    }
}

impl CarrierAdapter for TelnyxAdapter {
    fn carrier(&self) -> Carrier {
        Carrier::Telnyx
    }
    fn is_configured(&self) -> bool {
        self.credentials.as_ref().is_some_and(|c| c.is_present())
    }
    fn provision_number(&self, _req: &ProvisionRequest) -> Result<Number> {
        seam(self.carrier(), &self.credentials, "provision_number")
    }
    fn port_in(&self, _req: &PortInRequest) -> Result<PortInOutcome> {
        seam(self.carrier(), &self.credentials, "port_in")
    }
    fn send_fax(&self, _job: &FaxJob) -> Result<()> {
        seam(self.carrier(), &self.credentials, "send_fax")
    }
    fn send_sms(&self, _job: &MessageJob) -> Result<()> {
        seam(self.carrier(), &self.credentials, "send_sms")
    }
    fn pull_cdr(&self, _tenant_id: &str) -> Result<Vec<CdrRecord>> {
        seam(self.carrier(), &self.credentials, "pull_cdr")
    }
}

/// SignalWire adapter (hot failover) — REST/LaML-compatible surface, up to
/// the credential seam.
#[derive(Debug, Default)]
pub struct SignalWireAdapter {
    credentials: Option<CarrierCredentials>,
}

impl SignalWireAdapter {
    /// Constructed without credentials: every method returns
    /// [`CarrierError::SeamNotConfigured`].
    pub fn new() -> Self {
        SignalWireAdapter { credentials: None }
    }
    pub fn with_credentials(credentials: CarrierCredentials) -> Self {
        SignalWireAdapter { credentials: Some(credentials) }
    }
}

impl CarrierAdapter for SignalWireAdapter {
    fn carrier(&self) -> Carrier {
        Carrier::SignalWire
    }
    fn is_configured(&self) -> bool {
        self.credentials.as_ref().is_some_and(|c| c.is_present())
    }
    fn provision_number(&self, _req: &ProvisionRequest) -> Result<Number> {
        seam(self.carrier(), &self.credentials, "provision_number")
    }
    fn port_in(&self, _req: &PortInRequest) -> Result<PortInOutcome> {
        seam(self.carrier(), &self.credentials, "port_in")
    }
    fn send_fax(&self, _job: &FaxJob) -> Result<()> {
        seam(self.carrier(), &self.credentials, "send_fax")
    }
    fn send_sms(&self, _job: &MessageJob) -> Result<()> {
        seam(self.carrier(), &self.credentials, "send_sms")
    }
    fn pull_cdr(&self, _tenant_id: &str) -> Result<Vec<CdrRecord>> {
        seam(self.carrier(), &self.credentials, "pull_cdr")
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT_A: &str = "interstitium-labs";
    const TENANT_B: &str = "personal-family";

    fn voice_number(did: &str, tenant: &str, carrier: Carrier) -> Number {
        Number::new(did, tenant, carrier, NumberKind::Voice)
    }

    fn registry_with_main_line() -> NumberRegistry {
        let mut reg = NumberRegistry::new();
        reg.assign(voice_number("+14075550100", TENANT_A, Carrier::Telnyx)).unwrap();
        reg
    }

    // -- Registry -----------------------------------------------------------

    #[test]
    fn registry_assign_resolve_release() {
        let mut reg = NumberRegistry::new();
        reg.assign(voice_number("+14075550101", TENANT_A, Carrier::Telnyx).assigned_to("user-enmanuel"))
            .unwrap();
        let n = reg.resolve("+14075550101").expect("assigned DID resolves");
        assert_eq!(n.tenant_id, TENANT_A);
        assert_eq!(n.assignee_user_id.as_deref(), Some("user-enmanuel"));
        assert_eq!(n.carrier, Carrier::Telnyx);

        let released = reg.release(TENANT_A, "+14075550101").unwrap();
        assert_eq!(released.did, "+14075550101");
        assert!(reg.resolve("+14075550101").is_none());
        // After release the DID can be assigned again.
        reg.assign(voice_number("+14075550101", TENANT_A, Carrier::SignalWire)).unwrap();
    }

    #[test]
    fn registry_double_assign_rejected() {
        let mut reg = registry_with_main_line();
        // Same tenant, same carrier.
        assert_eq!(
            reg.assign(voice_number("+14075550100", TENANT_A, Carrier::Telnyx)),
            Err(CarrierError::DuplicateDid { did: "+14075550100".to_string() })
        );
        // Different tenant and carrier: still a double-assign — a DID is
        // globally unique.
        assert_eq!(
            reg.assign(voice_number("+14075550100", TENANT_B, Carrier::SignalWire)),
            Err(CarrierError::DuplicateDid { did: "+14075550100".to_string() })
        );
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn registry_release_unknown_and_wrong_tenant() {
        let mut reg = registry_with_main_line();
        assert_eq!(
            reg.release(TENANT_A, "+19995550199"),
            Err(CarrierError::NumberNotFound { did: "+19995550199".to_string() })
        );
        assert_eq!(
            reg.release(TENANT_B, "+14075550100"),
            Err(CarrierError::TenantMismatch { did: "+14075550100".to_string() })
        );
        // The failed releases did not disturb the inventory.
        assert!(reg.resolve("+14075550100").is_some());
    }

    #[test]
    fn registry_tenant_isolation() {
        let mut reg = NumberRegistry::new();
        reg.assign(voice_number("+14075550100", TENANT_A, Carrier::Telnyx)).unwrap();
        reg.assign(voice_number("+14075550101", TENANT_A, Carrier::Telnyx)).unwrap();
        reg.assign(voice_number("+16175550102", TENANT_B, Carrier::SignalWire)).unwrap();

        // Scoped lookup: tenant A never sees tenant B's number, and vice versa.
        assert!(reg.resolve_scoped(TENANT_A, "+16175550102").is_none());
        assert!(reg.resolve_scoped(TENANT_B, "+14075550100").is_none());
        assert!(reg.resolve_scoped(TENANT_A, "+14075550100").is_some());
        assert!(reg.resolve_scoped(TENANT_B, "+16175550102").is_some());

        // Per-tenant listing is exact.
        let a: Vec<&str> = reg.list_for_tenant(TENANT_A).iter().map(|n| n.did.as_str()).collect();
        let b: Vec<&str> = reg.list_for_tenant(TENANT_B).iter().map(|n| n.did.as_str()).collect();
        assert_eq!(a, vec!["+14075550100", "+14075550101"]);
        assert_eq!(b, vec!["+16175550102"]);
    }

    // -- Cost table -----------------------------------------------------------

    #[test]
    fn cost_table_matches_spec_list_prices() {
        let telnyx = Carrier::Telnyx.cost_table();
        assert_eq!(telnyx.did_monthly_cents, 100); // $1.00/mo primary
        assert_eq!(telnyx.e911_monthly_cents, 150);
        assert_eq!(telnyx.fax_page_micro_usd, Some(7_000)); // $0.007/page

        let signalwire = Carrier::SignalWire.cost_table();
        assert_eq!(signalwire.did_monthly_cents, 50); // $0.50/mo failover
        assert_eq!(signalwire.e911_monthly_cents, 75);
        assert_eq!(signalwire.port_in_micro_usd, Some(0)); // free port-ins

        // Priority order: Telnyx primary, SignalWire failover, VoIP.ms last.
        assert!(Carrier::Telnyx.default_priority() < Carrier::SignalWire.default_priority());
        assert!(Carrier::SignalWire.default_priority() < Carrier::VoipMs.default_priority());
    }

    // -- Routing --------------------------------------------------------------

    #[test]
    fn routing_picks_primary_when_healthy() {
        let reg = registry_with_main_line();
        let engine = RoutingEngine::launch_default();
        let decision = engine.select(&reg, "+14075550100", "+16175550199").unwrap();
        assert_eq!(decision.carrier, Carrier::Telnyx);
        assert_eq!(decision.trunk_priority, 1);
        assert_eq!(decision.attestation, Attestation::A);
        assert_eq!(decision.route.outbound_per_min_micro_usd, 5_000);
    }

    #[test]
    fn routing_fails_over_when_primary_unhealthy() {
        let mut reg = registry_with_main_line();
        // The failover trunk can only send if the caller ID is homed on it
        // or verified there; home a second DID on SignalWire for this call.
        reg.assign(voice_number("+14075550103", TENANT_A, Carrier::SignalWire)).unwrap();

        let mut engine = RoutingEngine::launch_default();
        engine.set_health(Carrier::Telnyx, false);
        let decision = engine.select(&reg, "+14075550103", "+16175550199").unwrap();
        assert_eq!(decision.carrier, Carrier::SignalWire);
        assert_eq!(decision.attestation, Attestation::A);

        // And the Telnyx-homed DID is refused (not silently sent) while its
        // home carrier is down and it is not verified on the failover.
        match engine.select(&reg, "+14075550100", "+16175550199") {
            Err(CarrierError::AttestationRefused { reason: AttestationRefusal::WrongCarrier { .. }, .. }) => {}
            other => panic!("expected WrongCarrier attestation refusal, got {other:?}"),
        }
    }

    #[test]
    fn routing_errors_when_none_healthy() {
        let reg = registry_with_main_line();
        let mut engine = RoutingEngine::launch_default();
        engine.set_health(Carrier::Telnyx, false);
        engine.set_health(Carrier::SignalWire, false);
        assert_eq!(
            engine.select(&reg, "+14075550100", "+16175550199"),
            Err(CarrierError::NoHealthyTrunk)
        );
    }

    // -- Attestation guard ------------------------------------------------------

    #[test]
    fn attest_allows_in_inventory_did_on_its_carrier() {
        let reg = registry_with_main_line();
        assert_eq!(attest("+14075550100", Carrier::Telnyx, &reg), Ok(Attestation::A));
    }

    #[test]
    fn attest_refuses_unknown_did() {
        let reg = registry_with_main_line();
        match attest("+19995550199", Carrier::Telnyx, &reg) {
            Err(CarrierError::AttestationRefused {
                reason: AttestationRefusal::UnknownCallerId,
                ..
            }) => {}
            other => panic!("expected UnknownCallerId refusal, got {other:?}"),
        }
    }

    #[test]
    fn attest_refuses_did_on_wrong_carrier() {
        let reg = registry_with_main_line();
        match attest("+14075550100", Carrier::SignalWire, &reg) {
            Err(CarrierError::AttestationRefused {
                reason: AttestationRefusal::WrongCarrier { homed_on: Carrier::Telnyx },
                ..
            }) => {}
            other => panic!("expected WrongCarrier refusal, got {other:?}"),
        }
    }

    #[test]
    fn attest_allows_verified_caller_id_and_refuses_voipms_inherited() {
        let mut reg = registry_with_main_line();
        reg.add_verified_caller_id(VerifiedCallerId {
            number: "+14075550177".to_string(),
            tenant_id: TENANT_A.to_string(),
            carrier: Carrier::SignalWire,
        });
        assert_eq!(attest("+14075550177", Carrier::SignalWire, &reg), Ok(Attestation::A));
        // Verified on SignalWire does not transfer to Telnyx.
        assert!(attest("+14075550177", Carrier::Telnyx, &reg).is_err());

        // A VoIP.ms-homed DID can never ground an A attestation.
        reg.assign(voice_number("+14075550178", TENANT_A, Carrier::VoipMs)).unwrap();
        match attest("+14075550178", Carrier::VoipMs, &reg) {
            Err(CarrierError::AttestationRefused {
                reason: AttestationRefusal::CarrierCannotAttestA { .. },
                ..
            }) => {}
            other => panic!("expected CarrierCannotAttestA refusal, got {other:?}"),
        }
    }

    // -- Fax job state machine ---------------------------------------------------

    #[test]
    fn fax_job_legal_transitions() {
        let mut job = FaxJob::new("fax-1", TENANT_A, "+14075550100", "+16175550199", 3);
        assert_eq!(job.state, FaxState::Queued);
        job.start_sending(Carrier::Telnyx, FaxTransport::HttpsApi).unwrap();
        assert_eq!(job.state, FaxState::Sending);
        assert_eq!(job.attempts, 1);
        assert_eq!(job.carrier, Some(Carrier::Telnyx));
        job.mark_delivered().unwrap();
        assert_eq!(job.state, FaxState::Delivered);

        // Failure + retry path.
        let mut job2 = FaxJob::new("fax-2", TENANT_A, "+14075550100", "+16175550199", 1);
        job2.start_sending(Carrier::Telnyx, FaxTransport::HttpsApi).unwrap();
        job2.mark_failed().unwrap();
        job2.retry().unwrap();
        assert_eq!(job2.state, FaxState::Queued);
        job2.start_sending(Carrier::SignalWire, FaxTransport::T38).unwrap();
        assert_eq!(job2.attempts, 2);
        job2.mark_delivered().unwrap();
    }

    #[test]
    fn fax_job_illegal_transitions() {
        let mut job = FaxJob::new("fax-3", TENANT_A, "+14075550100", "+16175550199", 2);
        // Queued cannot jump straight to Delivered.
        assert_eq!(
            job.mark_delivered(),
            Err(CarrierError::IllegalFaxTransition { from: FaxState::Queued, to: FaxState::Delivered })
        );
        job.start_sending(Carrier::Telnyx, FaxTransport::HttpsApi).unwrap();
        // Sending cannot go back to Queued.
        assert_eq!(
            job.retry(),
            Err(CarrierError::IllegalFaxTransition { from: FaxState::Sending, to: FaxState::Queued })
        );
        job.mark_delivered().unwrap();
        // Delivered is terminal.
        assert_eq!(
            job.mark_failed(),
            Err(CarrierError::IllegalFaxTransition { from: FaxState::Delivered, to: FaxState::Failed })
        );
        assert_eq!(job.state, FaxState::Delivered);
    }

    #[test]
    fn message_job_state_machine() {
        let mut job = MessageJob::new("msg-1", TENANT_A, "+14075550100", "+16175550199", 2);
        assert!(job.transition(MessageState::Delivered).is_err()); // Queued -> Delivered illegal
        job.transition(MessageState::Sent).unwrap();
        job.transition(MessageState::Delivered).unwrap();
        assert!(job.transition(MessageState::Failed).is_err()); // Delivered is terminal
    }

    // -- Adapter seam ---------------------------------------------------------------

    fn assert_seam_not_configured<A: CarrierAdapter>(adapter: &A, carrier: Carrier) {
        assert_eq!(adapter.carrier(), carrier);
        assert!(!adapter.is_configured());
        let provision = ProvisionRequest {
            tenant_id: TENANT_A.to_string(),
            kind: NumberKind::Voice,
            rate_center: None,
        };
        assert_eq!(
            adapter.provision_number(&provision),
            Err(CarrierError::SeamNotConfigured { carrier, operation: "provision_number" })
        );
        let port = PortInRequest {
            did: "+14075550100".to_string(),
            tenant_id: TENANT_A.to_string(),
            loa_signed: true,
            csr_account: "acct-1".to_string(),
        };
        assert_eq!(
            adapter.port_in(&port),
            Err(CarrierError::SeamNotConfigured { carrier, operation: "port_in" })
        );
        let fax = FaxJob::new("fax-seam", TENANT_A, "+14075550100", "+16175550199", 1);
        assert_eq!(
            adapter.send_fax(&fax),
            Err(CarrierError::SeamNotConfigured { carrier, operation: "send_fax" })
        );
        let sms = MessageJob::new("msg-seam", TENANT_A, "+14075550100", "+16175550199", 1);
        assert_eq!(
            adapter.send_sms(&sms),
            Err(CarrierError::SeamNotConfigured { carrier, operation: "send_sms" })
        );
        assert_eq!(
            adapter.pull_cdr(TENANT_A),
            Err(CarrierError::SeamNotConfigured { carrier, operation: "pull_cdr" })
        );
    }

    #[test]
    fn telnyx_adapter_seam_not_configured_without_credentials() {
        assert_seam_not_configured(&TelnyxAdapter::new(), Carrier::Telnyx);
    }

    #[test]
    fn signalwire_adapter_seam_not_configured_without_credentials() {
        assert_seam_not_configured(&SignalWireAdapter::new(), Carrier::SignalWire);
    }

    #[test]
    fn adapter_with_credentials_still_makes_no_network_calls() {
        let adapter = TelnyxAdapter::with_credentials(CarrierCredentials::new("test-key-not-real"));
        assert!(adapter.is_configured());
        let sms = MessageJob::new("msg-2", TENANT_A, "+14075550100", "+16175550199", 1);
        assert_eq!(
            adapter.send_sms(&sms),
            Err(CarrierError::LiveCallNotWired { carrier: Carrier::Telnyx, operation: "send_sms" })
        );
    }

    // -- Model defaults ---------------------------------------------------------------

    #[test]
    fn number_defaults_follow_spec() {
        let voice = voice_number("+14075550100", TENANT_A, Carrier::Telnyx);
        assert_eq!(voice.e911.status, E911Status::Missing); // must register before first use
        assert_eq!(voice.attestation_profile, AttestationProfile::FullA);
        assert!(!voice.fax_capable);

        let fax = Number::new("+14075550109", TENANT_A, Carrier::Telnyx, NumberKind::Fax);
        assert_eq!(fax.e911.status, E911Status::NotRequired); // fax DIDs carry no E911
        assert!(fax.fax_capable);
    }
}
