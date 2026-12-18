//! `il-vpn-control` — Interstitium VPN Control: the G-V1 control plane
//! over `il-vpn-core` (spec §2.6): network/peer enrollment, address
//! allocation, and client-config distribution.
//!
//! # HARD LINE — configuration only
//!
//! This service manages **configuration and records only**. It never
//! starts or stops a tunnel, never runs `wg` / `wg-quick`, never
//! touches a network interface, and never alters host network state
//! in any way. Its outputs are config texts (rendered by
//! `il-vpn-core`) and JSON records. Whether any rendered config is
//! ever applied anywhere is a deployment act outside this service.
//!
//! # What is implemented (Lane L-23, 2026-11-17)
//!
//! - **Networks** — `POST /api/v1/networks` {name, subnet,
//!   listen_port?, dns?} creates an `il-vpn-core` [`Network`] with a
//!   freshly generated server keypair. The server takes the first
//!   usable address of the subnet (the subnet address + 1, or the
//!   address as written when the CIDR carries host bits). `GET
//!   /api/v1/networks` and `GET /api/v1/networks/{id}` return the
//!   **public view** only.
//! - **Server private key — redaction is response-side.** The server
//!   private key is stored in the service store (it has to be: the
//!   server config renders from it) and is **never returned by any
//!   public response** — not at creation, not in list/get. The one
//!   exception is the owner-gated server-config endpoint below,
//!   which is the sensitive endpoint of this service by design. The
//!   integration tests assert the persisted private-key string
//!   appears in the store file and in NO public response body.
//! - **Peers (devices)** — `POST /api/v1/networks/{id}/peers` {name,
//!   public_key?, posture}. The address is allocated by the core's
//!   `allocate_address` (lowest free; exhaustion is a typed 409).
//!   - If `public_key` is **omitted**, the service generates the
//!     peer keypair and returns the peer private key **exactly once**,
//!     in the creation response (client-config material). It is never
//!     returned again by any endpoint; the service retains it in its
//!     own store solely so it can render that peer's client config
//!     on demand.
//!   - If `public_key` is **supplied** (BYO), the service never holds
//!     the peer's private key; rendering that peer's client config
//!     then requires the caller to supply `client_private_key` in
//!     the config request (validated by the core against the public
//!     key), otherwise the request is a typed 409.
//!   `GET …/peers` returns public keys + addresses only. `DELETE
//!   …/peers/{pid}` revokes the peer: it is removed from the network
//!   and **its address returns to the free pool and WILL be handed to
//!   a future peer** (lowest-free allocation) — a revoked device that
//!   kept its old config could therefore collide with the address's
//!   new holder; revocation hygiene (rotating the server keypair /
//!   reissuing configs) is an operator duty, recorded here.
//! - **Client config** — `POST /api/v1/networks/{id}/peers/{pid}/config`
//!   {server_endpoint, client_private_key?} returns the rendered
//!   wg-quick client config (core `render_client_config`) as
//!   `text/plain` — the deliverable a client device would consume.
//! - **Server config (THE sensitive endpoint)** — `GET
//!   /api/v1/networks/{id}/server-config` returns the rendered
//!   wg-quick server config as `text/plain`. This body **does**
//!   include the server private key, so it is gated to the network
//!   owner's Bearer identity: any other account gets **404** (tenant
//!   isolation by 404, as across the suite — existence is not
//!   leaked), and an unauthenticated request gets 401.
//! - **Validation flows through the core**: duplicate peer public
//!   key → 409, AllowedIPs overlap → 409, subnet exhaustion → 409,
//!   bad CIDR / key / endpoint → 400, all as typed `{error, code}`
//!   JSON.
//!
//! # Ownership / auth
//!
//! Bearer tokens, the suite pattern: validated against the auth
//! service's introspection endpoint when `IL_AUTH_INTROSPECT_URL` is
//! configured (the returned identity id owns what it creates), and/or
//! against service tokens injected via configuration. Service tokens
//! map to the shared `service-token` identity unless an explicit
//! token→identity map is injected (`ServiceAuth::with_identities`;
//! env: `IL_VPN_CONTROL_TOKEN_IDENTITIES` as `token=identity;…`, plus
//! the plain list `IL_VPN_CONTROL_TOKENS`). A network is visible
//! only to its owner's identity; every other identity sees 404.
//!
//! # Per-row accounting (spec §2.6, V- rows) — what this lane adds
//!
//! - V-2 (per-device keys/profiles): the enrollment half is now a
//!   real service — networks/peers are created, keyed, addressed and
//!   persisted over the core model. The data plane that would carry
//!   the connections is NOT built (Boringtun/wireguard-rs remainder).
//! - V-10 (connection profiles): client profiles (the core
//!   `ClientProfile` posture) are stored per peer and rendered into
//!   distributable client configs by this service. Auto-connect /
//!   quick-connect client-OS behavior is NOT implemented.
//! - V-3/V-4/V-8: posture flags only, exactly as the core models
//!   them — this service distributes the configs that carry them; it
//!   enforces nothing (no kill switch, no firewall, no DNS service).
//! - NOT touched by this lane: V-1 data plane, V-5 port forwarding,
//!   V-6 multi-hop chaining, V-7 NetShield (G-V2), V-9 Tor-over-VPN,
//!   V-11 stealth (G-V4), V-13/G-V3 global network, V-14 router
//!   deployment, V-15 logging posture of any running tunnel (there
//!   is no running tunnel in this service, ever).
//!
//! Persistence rides `il-platform`'s JSON document store: one JSON
//! document, atomically rewritten per mutation; networks, peers and
//! keys survive restarts.

use il_platform::{health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
use il_vpn_core::{
    allocate_address, generate_keypair, render, render_client_config, validate_key, Cidr,
    ClientProfile, Interface, Network, Peer, VpnError,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, extended with a token->identity map)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    /// (token hash, identity the token acts as)
    token_identities: Vec<(String, String)>,
    introspect_url: Option<String>,
}

impl ServiceAuth {
    /// Suite pattern: every listed token acts as `service-token`.
    pub fn new(tokens: &[&str], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth {
            token_identities: tokens
                .iter()
                .map(|t| (session_hash(t), "service-token".to_string()))
                .collect(),
            introspect_url,
        }
    }

    /// Explicit token→identity map (tests, per-account service tokens).
    pub fn with_identities(pairs: &[(&str, &str)], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth {
            token_identities: pairs
                .iter()
                .map(|(t, id)| (session_hash(t), id.to_string()))
                .collect(),
            introspect_url,
        }
    }

    pub fn from_env() -> ServiceAuth {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for part in std::env::var("IL_VPN_CONTROL_TOKEN_IDENTITIES")
            .unwrap_or_default()
            .split(';')
        {
            if let Some((token, identity)) = part.trim().split_once('=') {
                if !token.trim().is_empty() && !identity.trim().is_empty() {
                    pairs.push((token.trim().to_string(), identity.trim().to_string()));
                }
            }
        }
        let mut auth = ServiceAuth::with_identities(
            &pairs.iter().map(|(t, i)| (t.as_str(), i.as_str())).collect::<Vec<_>>(),
            std::env::var("IL_AUTH_INTROSPECT_URL").ok(),
        );
        for token in std::env::var("IL_VPN_CONTROL_TOKENS").unwrap_or_default().split(',') {
            let token = token.trim();
            if !token.is_empty() {
                auth.token_identities
                    .push((session_hash(token), "service-token".to_string()));
            }
        }
        auth
    }

    fn authenticate(&self, request: &Request) -> Result<String, PlatformError> {
        let token = request
            .bearer_token()
            .ok_or_else(|| PlatformError::unauthorized("missing or malformed session token"))?;
        let hash = session_hash(token);
        if let Some((_, identity)) = self.token_identities.iter().find(|(h, _)| h == &hash) {
            return Ok(identity.clone());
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
    use std::io::{Read, Write};
    use std::net::TcpStream;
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

pub struct VpnControlConfig {
    pub auth: ServiceAuth,
}

impl VpnControlConfig {
    pub fn from_env() -> VpnControlConfig {
        VpnControlConfig { auth: ServiceAuth::from_env() }
    }

    pub fn new(auth: ServiceAuth) -> VpnControlConfig {
        VpnControlConfig { auth }
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerMeta {
    pub id: String,
    pub name: String,
    pub public_key: String,
    /// Set only when the service generated this peer's keypair at
    /// enrollment. Retained in the store SOLELY to render this peer's
    /// client config on demand; returned to a caller exactly once
    /// (the enrollment response) and thereafter only inside that
    /// peer's own rendered client config. Never in any list/get view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_private_key: Option<String>,
    pub posture: ClientProfile,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredNetwork {
    /// Human-facing network name (the core model carries ids/owner;
    /// the display name lives here).
    pub name: String,
    /// The core network, INCLUDING the server private key. This is
    /// the persisted record — public API views are built from it by
    /// `network_json`, which never emits the private key.
    pub network: Network,
    pub peers: Vec<PeerMeta>,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Default)]
struct Store {
    networks: Vec<StoredNetwork>,
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Typed errors: {error, code} with a 4xx/5xx status
// ---------------------------------------------------------------------------

fn typed_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(status, json!({ "error": message, "code": code }))
}

fn unauthorized() -> Response {
    typed_response(401, "unauthorized", "missing, malformed or invalid session token")
}

fn network_not_found() -> Response {
    typed_response(404, "network_not_found", "network not found")
}

fn peer_not_found() -> Response {
    typed_response(404, "peer_not_found", "peer not found")
}

fn vpn_error_response(err: &VpnError) -> Response {
    match err {
        VpnError::DuplicatePeerPublicKey(_) => {
            typed_response(409, "duplicate_peer_public_key", &err.to_string())
        }
        VpnError::AllowedIpsOverlap { .. } => {
            typed_response(409, "allowed_ips_overlap", &err.to_string())
        }
        VpnError::SubnetExhausted(_) => {
            typed_response(409, "subnet_exhausted", &err.to_string())
        }
        VpnError::InvalidCidr { .. } => typed_response(400, "invalid_cidr", &err.to_string()),
        VpnError::InvalidKey { .. } => typed_response(400, "invalid_key", &err.to_string()),
        VpnError::InvalidIp(_) => typed_response(400, "invalid_ip", &err.to_string()),
        VpnError::InvalidEndpoint(_) => {
            typed_response(400, "invalid_endpoint", &err.to_string())
        }
        VpnError::InvalidField { .. } => {
            typed_response(400, "invalid_field", &err.to_string())
        }
        VpnError::PeerNotFound(_) => peer_not_found(),
        VpnError::Parse { .. } => typed_response(400, "parse_error", &err.to_string()),
        VpnError::AllZeroSharedSecret => {
            typed_response(400, "weak_key", &err.to_string())
        }
    }
}

fn text_response(status: u16, body: String) -> Response {
    Response { status, content_type: "text/plain; charset=utf-8", body }
}

// ---------------------------------------------------------------------------
// Public views (NO private keys anywhere — see crate docs)
// ---------------------------------------------------------------------------

fn server_public_key(network: &Network) -> String {
    network
        .interface
        .public_key()
        .unwrap_or_else(|_| "<invalid>".to_string())
}

/// The public view of a network: identity, addressing and the server
/// PUBLIC key. The server private key is never part of this view.
fn network_json(sn: &StoredNetwork) -> Value {
    let net = &sn.network;
    let first = net.interface.addresses.first();
    json!({
        "id": net.id,
        "name": sn.name,
        "owner": net.owner,
        "server_public_key": server_public_key(net),
        "address": first.map(|c| c.addr.to_string()),
        "subnet": first.map(|c| c.network().to_string()),
        "addresses": net.interface.addresses.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        "listen_port": net.interface.listen_port,
        "dns": net.interface.dns.iter().map(|d| d.to_string()).collect::<Vec<_>>(),
        "peer_count": sn.peers.len(),
        "created_at": sn.created_at,
    })
}

/// The public view of a peer: id, name, PUBLIC key, allocated
/// address and posture. No private key material of any kind.
fn peer_json(sn: &StoredNetwork, meta: &PeerMeta) -> Value {
    let peer = sn.network.peers.iter().find(|p| p.public_key == meta.public_key);
    json!({
        "id": meta.id,
        "network_id": sn.network.id,
        "name": meta.name,
        "public_key": meta.public_key,
        "address": peer.and_then(|p| p.allowed_ips.first()).map(|c| c.addr.to_string()),
        "allowed_ips": peer.map(|p| p.allowed_ips.iter().map(|c| c.to_string()).collect::<Vec<_>>()).unwrap_or_default(),
        "posture": {
            "full_tunnel": meta.posture.full_tunnel,
            "dns_via_tunnel": meta.posture.dns_via_tunnel,
            "kill_switch": meta.posture.kill_switch,
        },
        "key_origin": if meta.generated_private_key.is_some() { "service-generated" } else { "byo-public-key" },
        "created_at": meta.created_at,
    })
}

/// Find a network by id AS SEEN BY `owner`: another owner's network
/// does not exist as far as the caller is told (404 isolation).
fn find_network(store: &Shared, id: &str, owner: &str) -> Option<StoredNetwork> {
    store.read(|s| {
        s.networks
            .iter()
            .find(|sn| sn.network.id == id && sn.network.owner == owner)
            .cloned()
    })
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium VPN Control</title></head>
<body>
<h1>Interstitium VPN Control</h1>
<p>The VPN control plane: network and peer (device) enrollment,
address allocation, and client-config distribution, over the
WireGuard configuration core. An Interstitium Labs product. This
service manages CONFIGURATION ONLY — it never starts or stops a
tunnel, never touches a network interface, and never alters host
network state. The server private key is never returned by any
public API response; the owner-only server-config endpoint is the
one sensitive exception, and a service-generated peer private key
is revealed exactly once, at enrollment.</p>
</body>
</html>"#;

#[derive(Deserialize)]
struct CreateNetworkRequest {
    name: String,
    subnet: String,
    #[serde(default)]
    listen_port: Option<u16>,
    #[serde(default)]
    dns: Vec<String>,
}

/// The server's own address inside a freshly created network: the
/// address as written when the CIDR carries host bits, otherwise the
/// first usable address (network address + 1; the address itself for
/// a single-address subnet).
fn server_address(subnet: &Cidr) -> IpAddr {
    if subnet.addr != subnet.network_addr() || subnet.is_host_route() {
        return subnet.addr;
    }
    match subnet.addr {
        IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) + 1)),
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) + 1)),
    }
}

fn create_network(store: &Shared, config: &VpnControlConfig, request: &Request) -> Response {
    let owner = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(_) => return unauthorized(),
    };
    let req: CreateNetworkRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return typed_response(400, "bad_request", &e.message),
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "a network name is required");
    }
    let subnet = match Cidr::from_str(&req.subnet) {
        Ok(c) => c,
        Err(e) => return vpn_error_response(&e),
    };
    let mut dns: Vec<IpAddr> = Vec::new();
    for d in &req.dns {
        match d.trim().parse::<IpAddr>() {
            Ok(ip) => dns.push(ip),
            Err(_) => {
                return typed_response(400, "invalid_dns", &format!("unparsable DNS address {d:?}"))
            }
        }
    }
    let keypair = generate_keypair();
    let address = match Cidr::new(server_address(&subnet), subnet.prefix) {
        Ok(c) => c,
        Err(e) => return vpn_error_response(&e),
    };
    let network = Network {
        id: Uuid::new_v4().to_string(),
        owner: owner.clone(),
        interface: Interface {
            name: "wg0".to_string(),
            private_key: keypair.private_key,
            addresses: vec![address],
            listen_port: Some(req.listen_port.unwrap_or(51820)),
            dns,
            mtu: None,
        },
        peers: vec![],
    };
    if let Err(e) = network.validate() {
        return vpn_error_response(&e);
    }
    let stored = StoredNetwork {
        name: req.name.trim().to_string(),
        network,
        peers: vec![],
        created_at: now_unix(),
    };
    // Creation response: the public view (server PUBLIC key + record).
    // The server private key is deliberately absent — it exists only
    // in the persisted store and in the owner-gated server-config.
    let body = network_json(&stored);
    let result = store.mutate(|s| {
        s.networks.push(stored);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_networks(store: &Shared, config: &VpnControlConfig, request: &Request) -> Response {
    let owner = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(_) => return unauthorized(),
    };
    store.read(|s| {
        let nets: Vec<Value> = s
            .networks
            .iter()
            .filter(|sn| sn.network.owner == owner)
            .map(network_json)
            .collect();
        Response::json(200, json!(nets))
    })
}

fn get_network(store: &Shared, config: &VpnControlConfig, request: &Request, id: &str) -> Response {
    let owner = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(_) => return unauthorized(),
    };
    match find_network(store, id, &owner) {
        Some(sn) => Response::json(200, network_json(&sn)),
        None => network_not_found(),
    }
}

fn server_config(store: &Shared, config: &VpnControlConfig, request: &Request, id: &str) -> Response {
    let owner = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(_) => return unauthorized(),
    };
    // Owner-only, by the same 404 isolation as every other route:
    // another account is told the network does not exist. This is
    // the sensitive endpoint — the rendered body includes the server
    // private key, because a server config is not usable without it.
    let sn = match find_network(store, id, &owner) {
        Some(sn) => sn,
        None => return network_not_found(),
    };
    match render(&sn.network) {
        Ok(text) => text_response(200, text),
        Err(e) => vpn_error_response(&e),
    }
}

#[derive(Deserialize)]
struct CreatePeerRequest {
    name: String,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    posture: Option<ClientProfile>,
}

fn create_peer(
    store: &Shared,
    config: &VpnControlConfig,
    request: &Request,
    network_id: &str,
) -> Response {
    let owner = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(_) => return unauthorized(),
    };
    let sn = match find_network(store, network_id, &owner) {
        Some(sn) => sn,
        None => return network_not_found(),
    };
    let req: CreatePeerRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return typed_response(400, "bad_request", &e.message),
    };
    if req.name.trim().is_empty() {
        return typed_response(400, "bad_request", "a peer name is required");
    }
    // Key material: BYO public key, or a service-generated keypair
    // whose private half is revealed ONCE, in this response only.
    let (public_key, generated_private_key) = match &req.public_key {
        Some(pk) => {
            if let Err(e) = validate_key(pk, "public") {
                return vpn_error_response(&e);
            }
            (pk.clone(), None)
        }
        None => {
            let kp = generate_keypair();
            (kp.public_key, Some(kp.private_key))
        }
    };
    if sn.network.peers.iter().any(|p| p.public_key == public_key) {
        return vpn_error_response(&VpnError::DuplicatePeerPublicKey(public_key));
    }
    // Address allocation flows through the core: lowest free address,
    // typed exhaustion.
    let address = match allocate_address(&sn.network, &[]) {
        Ok(ip) => ip,
        Err(e) => return vpn_error_response(&e),
    };
    let max_prefix = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let host_route = match Cidr::new(address, max_prefix) {
        Ok(c) => c,
        Err(e) => return vpn_error_response(&e),
    };
    let peer = Peer {
        public_key: public_key.clone(),
        preshared_key: None,
        endpoint: None,
        allowed_ips: vec![host_route],
        persistent_keepalive: Some(25),
    };
    // Full-network validation through the core before anything is
    // persisted (duplicate keys, AllowedIPs overlap, key shapes).
    let mut candidate = sn.network.clone();
    candidate.peers.push(peer);
    if let Err(e) = candidate.validate() {
        return vpn_error_response(&e);
    }
    let meta = PeerMeta {
        id: Uuid::new_v4().to_string(),
        name: req.name.trim().to_string(),
        public_key,
        generated_private_key: generated_private_key.clone(),
        posture: req.posture.unwrap_or_default(),
        created_at: now_unix(),
    };
    let mut body = peer_json(&StoredNetwork { network: candidate, ..sn.clone() }, &meta);
    if let Some(priv_key) = &generated_private_key {
        // ONE-TIME REVEAL: the only response that ever carries this
        // peer's private key (besides its own rendered client config).
        body["private_key"] = json!(priv_key);
        body["private_key_reveal"] = json!("one-time: this peer private key is returned only in this creation response; store it with the client config");
    }
    let meta_clone = meta.clone();
    let result = store.mutate(|s| {
        let stored = s
            .networks
            .iter_mut()
            .find(|x| x.network.id == network_id && x.network.owner == owner)
            .ok_or_else(|| PlatformError::not_found("network not found"))?;
        stored.network.peers.push(Peer {
            public_key: meta_clone.public_key.clone(),
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec![host_route],
            persistent_keepalive: Some(25),
        });
        stored.peers.push(meta_clone);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(201, body),
        Err(e) => Response::from_error(&e),
    }
}

fn list_peers(store: &Shared, config: &VpnControlConfig, request: &Request, network_id: &str) -> Response {
    let owner = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(_) => return unauthorized(),
    };
    let sn = match find_network(store, network_id, &owner) {
        Some(sn) => sn,
        None => return network_not_found(),
    };
    let peers: Vec<Value> = sn.peers.iter().map(|m| peer_json(&sn, m)).collect();
    Response::json(200, json!(peers))
}

fn delete_peer(
    store: &Shared,
    config: &VpnControlConfig,
    request: &Request,
    network_id: &str,
    peer_id: &str,
) -> Response {
    let owner = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(_) => return unauthorized(),
    };
    let sn = match find_network(store, network_id, &owner) {
        Some(sn) => sn,
        None => return network_not_found(),
    };
    let meta = match sn.peers.iter().find(|m| m.id == peer_id) {
        Some(m) => m.clone(),
        None => return peer_not_found(),
    };
    let released = sn
        .network
        .peers
        .iter()
        .find(|p| p.public_key == meta.public_key)
        .and_then(|p| p.allowed_ips.first())
        .map(|c| c.addr.to_string());
    let public_key = meta.public_key.clone();
    let result = store.mutate(|s| {
        let stored = s
            .networks
            .iter_mut()
            .find(|x| x.network.id == network_id && x.network.owner == owner)
            .ok_or_else(|| PlatformError::not_found("network not found"))?;
        stored.network.peers.retain(|p| p.public_key != public_key);
        stored.peers.retain(|m| m.id != peer_id);
        Ok(())
    });
    match result {
        Ok(()) => Response::json(
            200,
            json!({
                "deleted": true,
                "id": peer_id,
                "public_key": public_key,
                // The freed address returns to the pool: lowest-free
                // allocation will hand it to a future peer. See the
                // crate docs for the revocation implication.
                "address_released": released,
            }),
        ),
        Err(e) => Response::from_error(&e),
    }
}

#[derive(Deserialize)]
struct ClientConfigRequest {
    server_endpoint: String,
    /// Required only for BYO-key peers (the service never held their
    /// private key); validated by the core against the peer's
    /// public key. Ignored for service-generated peers.
    #[serde(default)]
    client_private_key: Option<String>,
}

fn client_config(
    store: &Shared,
    config: &VpnControlConfig,
    request: &Request,
    network_id: &str,
    peer_id: &str,
) -> Response {
    let owner = match config.auth.authenticate(request) {
        Ok(id) => id,
        Err(_) => return unauthorized(),
    };
    let sn = match find_network(store, network_id, &owner) {
        Some(sn) => sn,
        None => return network_not_found(),
    };
    let meta = match sn.peers.iter().find(|m| m.id == peer_id) {
        Some(m) => m.clone(),
        None => return peer_not_found(),
    };
    let req: ClientConfigRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return typed_response(400, "bad_request", &e.message),
    };
    let private_key = match (&req.client_private_key, &meta.generated_private_key) {
        (Some(pk), _) => pk.clone(),
        (None, Some(pk)) => pk.clone(),
        (None, None) => {
            return typed_response(
                409,
                "client_private_key_unavailable",
                "this peer enrolled with its own public key, so the service never held its private key; supply client_private_key to render its client config",
            )
        }
    };
    match render_client_config(&sn.network, &meta.public_key, &private_key, &req.server_endpoint, &meta.posture) {
        Ok(text) => text_response(200, text),
        Err(e) => vpn_error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

fn route(store: &Shared, config: &VpnControlConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json("il-vpn-control", "Interstitium VPN Control", env!("CARGO_PKG_VERSION")),
        ),
        ("POST", ["api", "v1", "networks"]) => create_network(store, config, request),
        ("GET", ["api", "v1", "networks"]) => list_networks(store, config, request),
        ("GET", ["api", "v1", "networks", id]) => get_network(store, config, request, id),
        ("GET", ["api", "v1", "networks", id, "server-config"]) => {
            server_config(store, config, request, id)
        }
        ("POST", ["api", "v1", "networks", id, "peers"]) => create_peer(store, config, request, id),
        ("GET", ["api", "v1", "networks", id, "peers"]) => list_peers(store, config, request, id),
        ("DELETE", ["api", "v1", "networks", id, "peers", pid]) => {
            delete_peer(store, config, request, id, pid)
        }
        ("POST", ["api", "v1", "networks", id, "peers", pid, "config"]) => {
            client_config(store, config, request, id, pid)
        }
        _ => typed_response(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: VpnControlConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&store, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium VPN Control", "il-vpn-control", addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_address_is_first_usable() {
        assert_eq!(server_address(&Cidr::from_str("10.44.0.0/24").unwrap()), "10.44.0.1".parse::<IpAddr>().unwrap());
        // Host bits written in the CIDR are honored as the server address.
        assert_eq!(server_address(&Cidr::from_str("10.44.0.5/24").unwrap()), "10.44.0.5".parse::<IpAddr>().unwrap());
        assert_eq!(server_address(&Cidr::from_str("fd00::/64").unwrap()), "fd00::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn public_views_carry_no_private_key_material() {
        let kp = generate_keypair();
        let sn = StoredNetwork {
            name: "home".to_string(),
            network: Network {
                id: "net-1".to_string(),
                owner: "user-alice".to_string(),
                interface: Interface {
                    name: "wg0".to_string(),
                    private_key: kp.private_key.clone(),
                    addresses: vec![Cidr::from_str("10.44.0.1/24").unwrap()],
                    listen_port: Some(51820),
                    dns: vec![],
                    mtu: None,
                },
                peers: vec![],
            },
            peers: vec![],
            created_at: 0,
        };
        let view = network_json(&sn).to_string();
        assert!(view.contains(&kp.public_key));
        assert!(!view.contains(&kp.private_key), "public view must never carry the server private key");
    }
}
