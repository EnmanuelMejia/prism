//! Lane L-6 integration tests for `il-telephony-service`: in-process HTTP
//! in the `suite_flow` style, over the real carrier-core registry,
//! routing engine (with health-probe failover) and attestation guard.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane6-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";
const DID_A: &str = "+14075550300";
const DEST: &str = "+16175550199";

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-telephony-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = TelephonyConfig { auth: ServiceAuth::new(&[TOKEN], None) };
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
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
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    let value: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);
    (status, value)
}

fn assign(addr: &str, did: &str, tenant: &str, carrier: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": did, "tenant": tenant, "carrier": carrier, "kind": "Voice" })),
    )
}

#[test]
fn route_happy_path_returns_full_decision() {
    let (addr, store) = start("happy");
    let (status, _) = assign(&addr, DID_A, TENANT_A, "Telnyx");
    assert_eq!(status, 201);
    let (status, decision) = request(
        &addr,
        "POST",
        "/api/v1/calls/route",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "from": DID_A, "to": DEST })),
    );
    assert_eq!(status, 200);
    assert_eq!(decision["carrier"], "Telnyx");
    assert_eq!(decision["trunk_priority"], 1);
    assert_eq!(decision["attestation"], "A");
    assert_eq!(decision["outbound_per_min_micro_usd"], 5000);
    assert_eq!(decision["destination_prefix"], DEST);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn route_fails_over_when_primary_trunk_unhealthy() {
    let (addr, store) = start("failover");
    // A caller ID verified on BOTH carriers can be sent on either trunk;
    // that is what makes a pure health failover observable.
    let external = "+14075550399";
    for carrier in ["Telnyx", "SignalWire"] {
        let (status, _) = request(
            &addr,
            "POST",
            "/api/v1/verified-caller-ids",
            Some(TOKEN),
            Some(&json!({ "number": external, "tenant": TENANT_A, "carrier": carrier })),
        );
        assert_eq!(status, 201);
    }
    let route = |addr: &str| {
        request(
            addr,
            "POST",
            "/api/v1/calls/route",
            Some(TOKEN),
            Some(&json!({ "tenant": TENANT_A, "from": external, "to": DEST })),
        )
    };
    let (status, decision) = route(&addr);
    assert_eq!(status, 200);
    assert_eq!(decision["carrier"], "Telnyx");

    // Health probe demotes the primary: the decision switches.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/trunks/health",
        Some(TOKEN),
        Some(&json!({ "carrier": "Telnyx", "healthy": false })),
    );
    assert_eq!(status, 200);
    let (status, decision) = route(&addr);
    assert_eq!(status, 200);
    assert_eq!(decision["carrier"], "SignalWire");
    assert_eq!(decision["attestation"], "A");

    // Both down: a typed no-healthy-trunk refusal, not a route.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/trunks/health",
        Some(TOKEN),
        Some(&json!({ "carrier": "SignalWire", "healthy": false })),
    );
    assert_eq!(status, 200);
    let (status, body) = route(&addr);
    assert_eq!(status, 503);
    assert_eq!(body["code"], "no_healthy_trunk");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn attestation_refusal_surfaces_typed() {
    let (addr, store) = start("attest");
    // Unknown caller ID: refused by the guard, never routed.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/calls/route",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "from": "+19995550199", "to": DEST })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "attestation_refused");

    // A VoIP.ms-homed DID can never ground an A attestation.
    let (status, _) = assign(&addr, "+14075550301", TENANT_A, "VoipMs");
    assert_eq!(status, 201);
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/calls/route",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "from": "+14075550301", "to": DEST })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "attestation_refused");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn tenant_isolation_on_list_assign_and_route() {
    let (addr, store) = start("tenants");
    let (status, _) = assign(&addr, DID_A, TENANT_A, "Telnyx");
    assert_eq!(status, 201);
    let (status, _) = assign(&addr, "+16175550302", TENANT_B, "SignalWire");
    assert_eq!(status, 201);

    // Lists are exact per tenant: no leakage either way.
    let (status, list_a) = request(
        &addr,
        "GET",
        &format!("/api/v1/numbers?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let dids_a: Vec<&str> = list_a.as_array().unwrap().iter().map(|n| n["did"].as_str().unwrap()).collect();
    assert_eq!(dids_a, vec![DID_A]);
    let (status, list_b) = request(
        &addr,
        "GET",
        &format!("/api/v1/numbers?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let dids_b: Vec<&str> = list_b.as_array().unwrap().iter().map(|n| n["did"].as_str().unwrap()).collect();
    assert_eq!(dids_b, vec!["+16175550302"]);

    // Double-assign: same tenant AND cross-tenant both conflict (a DID is
    // globally unique in the canonical registry).
    let (status, body) = assign(&addr, DID_A, TENANT_A, "Telnyx");
    assert_eq!(status, 409);
    assert_eq!(body["code"], "duplicate_did");
    let (status, body) = assign(&addr, DID_A, TENANT_B, "SignalWire");
    assert_eq!(status, 409);
    assert_eq!(body["code"], "duplicate_did");

    // Routing another tenant's DID is a tenant mismatch, not a route.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/calls/route",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_B, "from": DID_A, "to": DEST })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "tenant_mismatch");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unauthenticated_is_401() {
    let (addr, store) = start("unauth");
    for (method, path, body) in [
        ("POST", "/api/v1/calls/route".to_string(), Some(json!({ "tenant": TENANT_A, "from": DID_A, "to": DEST }))),
        ("GET", format!("/api/v1/numbers?tenant={TENANT_A}"), None),
        ("POST", "/api/v1/numbers".to_string(), Some(json!({ "did": DID_A, "tenant": TENANT_A, "carrier": "Telnyx", "kind": "Voice" }))),
        ("POST", "/api/v1/trunks/health".to_string(), Some(json!({ "carrier": "Telnyx", "healthy": false }))),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-telephony-service");
    let _ = std::fs::remove_file(&store);
}
