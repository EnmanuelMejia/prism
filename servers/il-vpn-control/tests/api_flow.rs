//! Lane L-23 integration tests for `il-vpn-control`: in-process HTTP
//! in the suite `api_flow` style, over the real `il-vpn-core`
//! model / allocation / rendering. Covers: network creation with
//! server-key redaction (response-side: the private key is in the
//! persisted store and in NO public response), peer enrollment
//! (service-generated with one-time private-key reveal, and BYO
//! public key), lowest-free allocation, client-config rendering,
//! address reallocation after deletion, owner-only server-config
//! (other account 404, unauthenticated 401), duplicate-key 409,
//! typed validation errors, subnet exhaustion, and tenant isolation.

use il_vpn_control::{serve, ServiceAuth, VpnControlConfig};
use il_vpn_core::generate_keypair;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const ALICE: &str = "alice-test-token";
const BOB: &str = "bob-test-token";
const ALICE_ID: &str = "user-alice";
const BOB_ID: &str = "user-bob";

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-vpn-control-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = VpnControlConfig::new(ServiceAuth::with_identities(
        &[(ALICE, ALICE_ID), (BOB, BOB_ID)],
        None,
    ));
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn request_raw(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_str.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body_str);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body_text)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let (status, text) = request_raw(addr, method, path, token, body);
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value)
}

/// The server private key, read from the persisted store file — the
/// ground truth for the redaction assertions.
fn stored_server_private_key(store: &PathBuf, network_id: &str) -> String {
    let text = std::fs::read_to_string(store).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    doc["networks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["network"]["id"] == network_id)
        .unwrap()["network"]["interface"]["private_key"]
        .as_str()
        .unwrap()
        .to_string()
}

fn create_network(addr: &str, token: &str, subnet: &str) -> (String, Value) {
    let (status, net) = request(
        addr,
        "POST",
        "/api/v1/networks",
        Some(token),
        Some(&json!({ "name": "home-net", "subnet": subnet })),
    );
    assert_eq!(status, 201, "network creation failed: {net}");
    (net["id"].as_str().unwrap().to_string(), net)
}

#[test]
fn full_flow_redaction_reallocation_and_owner_gating() {
    let (addr, store) = start("full");
    let mut public_bodies: Vec<String> = Vec::new();

    // --- Create network (Alice) -------------------------------------
    let (status, net_text) = request_raw(
        &addr,
        "POST",
        "/api/v1/networks",
        Some(ALICE),
        Some(&json!({ "name": "home-net", "subnet": "10.44.0.0/24", "dns": ["10.44.0.1"] })),
    );
    assert_eq!(status, 201);
    public_bodies.push(net_text.clone());
    let net: Value = serde_json::from_str(&net_text).unwrap();
    let net_id = net["id"].as_str().unwrap().to_string();
    let server_public = net["server_public_key"].as_str().unwrap().to_string();
    assert_eq!(net["owner"], ALICE_ID);
    assert_eq!(net["address"], "10.44.0.1");
    assert_eq!(net["subnet"], "10.44.0.0/24");
    assert_eq!(net["listen_port"], 51820);
    assert!(net.get("private_key").is_none(), "creation response must not carry a private_key field");

    // The server private key exists — in the persisted store.
    let server_private = stored_server_private_key(&store, &net_id);
    assert!(!server_private.is_empty());
    assert_ne!(server_private, server_public);
    let store_text = std::fs::read_to_string(&store).unwrap();
    assert!(store_text.contains(&server_private), "server private key must be present in the persisted store");

    // --- Enroll peer 1: service-generated, one-time reveal ----------
    let (status, peer1_text) = request_raw(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(ALICE),
        Some(&json!({ "name": "laptop", "posture": { "full_tunnel": true, "dns_via_tunnel": true, "kill_switch": true } })),
    );
    assert_eq!(status, 201);
    let peer1: Value = serde_json::from_str(&peer1_text).unwrap();
    let peer1_id = peer1["id"].as_str().unwrap().to_string();
    let peer1_public = peer1["public_key"].as_str().unwrap().to_string();
    let peer1_private = peer1["private_key"]
        .as_str()
        .expect("service-generated enrollment must reveal the private key once")
        .to_string();
    assert_eq!(peer1["address"], "10.44.0.2", "first peer gets the lowest free address");
    assert_eq!(peer1["key_origin"], "service-generated");

    // --- Enroll peer 2: BYO public key -------------------------------
    let byo = generate_keypair();
    let (status, peer2) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(ALICE),
        Some(&json!({ "name": "phone", "public_key": byo.public_key })),
    );
    assert_eq!(status, 201);
    let peer2_id = peer2["id"].as_str().unwrap().to_string();
    assert_eq!(peer2["address"], "10.44.0.3", "allocations are lowest-free and distinct");
    assert_ne!(peer2["address"], peer1["address"]);
    assert!(peer2.get("private_key").is_none(), "BYO enrollment has no private key to reveal");
    assert_eq!(peer2["key_origin"], "byo-public-key");

    // --- Duplicate public key -> 409 typed ---------------------------
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(ALICE),
        Some(&json!({ "name": "phone-again", "public_key": byo.public_key })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "duplicate_peer_public_key");

    // --- Public views: list/get networks, list peers ------------------
    let (status, list_text) = request_raw(&addr, "GET", "/api/v1/networks", Some(ALICE), None);
    assert_eq!(status, 200);
    public_bodies.push(list_text);
    let (status, get_text) = request_raw(&addr, "GET", &format!("/api/v1/networks/{net_id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    public_bodies.push(get_text);
    let (status, peers_text) = request_raw(&addr, "GET", &format!("/api/v1/networks/{net_id}/peers"), Some(ALICE), None);
    assert_eq!(status, 200);
    public_bodies.push(peers_text.clone());
    let peers: Value = serde_json::from_str(&peers_text).unwrap();
    assert_eq!(peers.as_array().unwrap().len(), 2);
    assert!(peers.as_array().unwrap().iter().any(|p| p["public_key"] == peer1_public));

    // REDACTION: the server private key appears in NO public response
    // body, and neither does peer 1's private key outside its one-time
    // reveal (checked here against list/get views).
    for body in &public_bodies {
        assert!(
            !body.contains(&server_private),
            "server private key leaked into a public response: {body}"
        );
        assert!(
            !body.contains(&peer1_private),
            "peer private key leaked into a public list/get response: {body}"
        );
    }

    // --- Client config for the generated peer -------------------------
    let (status, cfg) = request_raw(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers/{peer1_id}/config"),
        Some(ALICE),
        Some(&json!({ "server_endpoint": "vpn.example.com:51820" })),
    );
    assert_eq!(status, 200);
    assert!(cfg.contains(&format!("PrivateKey = {peer1_private}")));
    assert!(cfg.contains("Address = 10.44.0.2/32"));
    assert!(cfg.contains(&format!("PublicKey = {server_public}")));
    assert!(cfg.contains("Endpoint = vpn.example.com:51820"));
    assert!(cfg.contains("AllowedIPs = 0.0.0.0/0, ::/0"), "full-tunnel posture renders full-tunnel AllowedIPs: {cfg}");
    assert!(cfg.contains("kill_switch=true"));

    // --- Client config for the BYO peer -------------------------------
    // Without its private key the service cannot render it: typed 409.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers/{peer2_id}/config"),
        Some(ALICE),
        Some(&json!({ "server_endpoint": "vpn.example.com:51820" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "client_private_key_unavailable");
    // Supplying the key renders it (core validates it against the
    // enrolled public key).
    let (status, cfg) = request_raw(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers/{peer2_id}/config"),
        Some(ALICE),
        Some(&json!({ "server_endpoint": "vpn.example.com:51820", "client_private_key": byo.private_key })),
    );
    assert_eq!(status, 200);
    assert!(cfg.contains("Address = 10.44.0.3/32"));
    assert!(cfg.contains("AllowedIPs = 10.44.0.0/24"), "default posture is split-tunnel: {cfg}");

    // --- Server config: owner only ------------------------------------
    let (status, server_cfg) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/networks/{net_id}/server-config"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert!(server_cfg.contains("[Interface]"));
    assert!(
        server_cfg.contains(&format!("PrivateKey = {server_private}")),
        "the owner-gated server config is the one body that carries the server private key"
    );
    // A different account gets 404 (isolation), never the config.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/networks/{net_id}/server-config"),
        Some(BOB),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "network_not_found");
    // Unauthenticated gets 401.
    let (status, _) = request_raw(&addr, "GET", &format!("/api/v1/networks/{net_id}/server-config"), None, None);
    assert_eq!(status, 401);

    // --- Tenant isolation across the surface ---------------------------
    let (status, bob_list) = request(&addr, "GET", "/api/v1/networks", Some(BOB), None);
    assert_eq!(status, 200);
    assert!(bob_list.as_array().unwrap().is_empty(), "Bob must not see Alice's networks");
    let (status, _) = request(&addr, "GET", &format!("/api/v1/networks/{net_id}"), Some(BOB), None);
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/networks/{net_id}/peers"), Some(BOB), None);
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(BOB),
        Some(&json!({ "name": "intruder" })),
    );
    assert_eq!(status, 404, "Bob cannot enroll peers into Alice's network");

    // --- Delete peer 1: its address is reallocated ----------------------
    let (status, deleted) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/networks/{net_id}/peers/{peer1_id}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["address_released"], "10.44.0.2");

    let (status, peer3) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(ALICE),
        Some(&json!({ "name": "tablet" })),
    );
    assert_eq!(status, 201);
    assert_eq!(peer3["address"], "10.44.0.2", "the freed address returns to the pool and is reallocated lowest-free");

    // Deleting a nonexistent peer is a typed 404.
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/networks/{net_id}/peers/{peer1_id}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "peer_not_found");

    let _ = std::fs::remove_file(&store);
}

#[test]
fn validation_errors_are_typed() {
    let (addr, store) = start("validation");
    // Bad CIDRs -> 400 invalid_cidr.
    for subnet in ["nonsense", "10.44.0.0/33", "10.44.0.0", "fd00::/129"] {
        let (status, body) = request(
            &addr,
            "POST",
            "/api/v1/networks",
            Some(ALICE),
            Some(&json!({ "name": "bad", "subnet": subnet })),
        );
        assert_eq!(status, 400, "subnet {subnet}");
        assert_eq!(body["code"], "invalid_cidr", "subnet {subnet}");
    }
    // listen_port 0 -> 400 typed (core field validation).
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/networks",
        Some(ALICE),
        Some(&json!({ "name": "badport", "subnet": "10.45.0.0/24", "listen_port": 0 })),
    );
    assert_eq!(status, 400);
    assert!(body["error"].is_string() && body["code"].is_string());

    let (net_id, _) = create_network(&addr, ALICE, "10.46.0.0/24");
    // Bad peer public key -> 400 invalid_key.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(ALICE),
        Some(&json!({ "name": "badkey", "public_key": "not-a-key" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_key");
    // Bad endpoint on config -> 400 invalid_endpoint.
    let (status, peer) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(ALICE),
        Some(&json!({ "name": "laptop" })),
    );
    assert_eq!(status, 201);
    let pid = peer["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers/{pid}/config"),
        Some(ALICE),
        Some(&json!({ "server_endpoint": "no-port-here" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_endpoint");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn subnet_exhaustion_is_409() {
    let (addr, store) = start("exhaustion");
    // /30: server takes .1, exactly one peer address (.2) exists.
    let (net_id, _) = create_network(&addr, ALICE, "10.99.0.0/30");
    let (status, peer) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(ALICE),
        Some(&json!({ "name": "only" })),
    );
    assert_eq!(status, 201);
    assert_eq!(peer["address"], "10.99.0.2");
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/networks/{net_id}/peers"),
        Some(ALICE),
        Some(&json!({ "name": "one-too-many" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "subnet_exhausted");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unauthenticated_is_401() {
    let (addr, store) = start("unauth");
    let (net_id, _) = create_network(&addr, ALICE, "10.47.0.0/24");
    for (method, path, body) in [
        ("POST", "/api/v1/networks".to_string(), Some(json!({ "name": "x", "subnet": "10.48.0.0/24" }))),
        ("GET", "/api/v1/networks".to_string(), None),
        ("GET", format!("/api/v1/networks/{net_id}"), None),
        ("GET", format!("/api/v1/networks/{net_id}/server-config"), None),
        ("POST", format!("/api/v1/networks/{net_id}/peers"), Some(json!({ "name": "x" }))),
        ("GET", format!("/api/v1/networks/{net_id}/peers"), None),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-vpn-control");
    let _ = std::fs::remove_file(&store);
}
