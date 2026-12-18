//! End-to-end exercise of the Interstitium Aliases API over real
//! HTTP. Covers every behavior the lane brief names, including the
//! honesty seams: the production domain prover is NotWired (a
//! token-correct verify leaves the domain unverified and returns
//! 409 domain_proof_not_wired), aliases on an unverified custom
//! domain cannot be activated, the resolver is a decision core only
//! (no mail is delivered anywhere), and counters move only through
//! record-forward.

use il_alias_service::{AliasConfig, DomainProver, ProofResult, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

struct AlwaysProver;
impl DomainProver for AlwaysProver {
    fn prove(&self, _domain: &str, _raw_token: &str) -> ProofResult {
        ProofResult::Proved
    }
}

fn auth_config() -> AliasConfig {
    AliasConfig {
        auth: ServiceAuth::new(
            &[(ALICE, "alice@example.com"), (BOB, "bob@example.com")],
            None,
        ),
        alias_domain: "alias.interstitiumlabs.dev".to_string(),
    }
}

fn fresh_store() -> PathBuf {
    let store_path = std::env::temp_dir().join(format!(
        "il-alias-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    store_path
}

fn start_server_at(store_path: PathBuf, proving: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        if proving {
            il_alias_service::serve_with_prover(
                listener,
                &store_path,
                auth_config(),
                Arc::new(AlwaysProver),
            );
        } else {
            il_alias_service::serve(listener, &store_path, auth_config());
        }
    });
    addr
}

fn start_server() -> (String, PathBuf) {
    let store = fresh_store();
    (start_server_at(store.clone(), false), store)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(body_text).unwrap_or(Value::Null))
}

fn create_hide_alias(addr: &str) -> Value {
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/aliases",
        Some(ALICE),
        Some(&json!({ "kind": "hide_my_email", "target": "alice@example.com" })),
    );
    assert_eq!(status, 201, "hide alias create: {body}");
    body
}

fn add_domain(addr: &str, token: &str, domain: &str) -> Value {
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/domains",
        Some(token),
        Some(&json!({ "domain": domain })),
    );
    assert_eq!(status, 201, "domain add: {body}");
    body
}

#[test]
fn generated_alias_activates_immediately() {
    let (addr, _store) = start_server();
    let body = create_hide_alias(&addr);
    assert_eq!(body["state"], "active");
    assert_eq!(body["kind"], "hide_my_email");
    let address = body["address"].as_str().unwrap();
    assert!(address.ends_with("@alias.interstitiumlabs.dev"), "{address}");
    assert_eq!(body["target"], "alice@example.com");
    assert_eq!(body["forward_count"], 0);
    // A second generated alias gets a different address (collision retry path).
    let body2 = create_hide_alias(&addr);
    assert_ne!(body2["address"], body["address"]);
}

#[test]
fn custom_domain_alias_blocked_until_verified() {
    let (addr, _store) = start_server();
    let dom = add_domain(&addr, ALICE, "shop.example.com");
    let dom_id = dom["id"].as_str().unwrap().to_string();
    // Created as a record, but disabled while the domain is unverified.
    let (status, alias) = request(
        &addr,
        "POST",
        "/api/v1/aliases",
        Some(ALICE),
        Some(&json!({
            "kind": "custom_domain",
            "local_part": "receipts",
            "domain": "shop.example.com",
            "target": "alice@example.com"
        })),
    );
    assert_eq!(status, 201, "{alias}");
    assert_eq!(alias["state"], "disabled");
    let alias_id = alias["id"].as_str().unwrap().to_string();
    // Enable is refused with the typed code.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/aliases/{alias_id}/enable"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "domain_unverified");
    // The resolver agrees it does not forward: the alias record is
    // disabled (its blocked state), so the reason is alias_disabled.
    // The domain_unverified resolver reason is exercised separately
    // in domain_unverified_resolver_reason (active alias, domain
    // un-verified by token rotation).
    let (status, res) = request(
        &addr,
        "GET",
        "/api/v1/resolve?address=receipts%40shop.example.com",
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(res["decision"], "reject");
    assert_eq!(res["reason"], "alias_disabled");
    let _ = dom_id;
}

#[test]
fn domain_proof_not_wired_in_production() {
    let (addr, _store) = start_server();
    let dom = add_domain(&addr, ALICE, "shop.example.com");
    let token = dom["verification_token"].as_str().unwrap().to_string();
    let dom_id = dom["id"].as_str().unwrap().to_string();
    // The stored record never exposes a token/hash in its public view.
    assert!(dom.get("verification_token_hash").is_none());
    // Wrong token -> 400 mismatch, prover never consulted.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/domains/{dom_id}/verify"),
        Some(ALICE),
        Some(&json!({ "token": "wrong-token" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "domain_token_mismatch");
    // Token-correct -> 409 not wired, domain stays unverified.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/domains/{dom_id}/verify"),
        Some(ALICE),
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "domain_proof_not_wired");
    let (status, list) = request(&addr, "GET", "/api/v1/domains", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(list["domains"][0]["state"], "unverified");
}

#[test]
fn domain_double_proves_and_alias_activates() {
    let store = fresh_store();
    let addr = start_server_at(store, true);
    let dom = add_domain(&addr, ALICE, "shop.example.com");
    let token = dom["verification_token"].as_str().unwrap().to_string();
    let dom_id = dom["id"].as_str().unwrap().to_string();
    let (status, alias) = request(
        &addr,
        "POST",
        "/api/v1/aliases",
        Some(ALICE),
        Some(&json!({
            "kind": "custom_domain",
            "local_part": "receipts",
            "domain": "shop.example.com",
            "target": "alice@example.com"
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(alias["state"], "disabled");
    let alias_id = alias["id"].as_str().unwrap().to_string();
    let (status, verified) = request(
        &addr,
        "POST",
        &format!("/api/v1/domains/{dom_id}/verify"),
        Some(ALICE),
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 200, "{verified}");
    assert_eq!(verified["state"], "verified");
    let (status, enabled) = request(
        &addr,
        "POST",
        &format!("/api/v1/aliases/{alias_id}/enable"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200, "{enabled}");
    assert_eq!(enabled["state"], "active");
    let (_, res) = request(
        &addr,
        "GET",
        "/api/v1/resolve?address=receipts%40shop.example.com",
        Some(ALICE),
        None,
    );
    assert_eq!(res["decision"], "forward");
    assert_eq!(res["target"], "alice@example.com");
}

#[test]
fn domain_unverified_resolver_reason() {
    // An ACTIVE custom-domain alias whose domain loses verification
    // (token rotation un-verifies) resolves as domain_unverified —
    // distinct from disabled / deleted / unknown.
    let store = fresh_store();
    let addr = start_server_at(store, true);
    let dom = add_domain(&addr, ALICE, "shop.example.com");
    let token = dom["verification_token"].as_str().unwrap().to_string();
    let dom_id = dom["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/domains/{dom_id}/verify"),
        Some(ALICE),
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 200);
    let (status, alias) = request(
        &addr,
        "POST",
        "/api/v1/aliases",
        Some(ALICE),
        Some(&json!({
            "kind": "custom_domain",
            "local_part": "receipts",
            "domain": "shop.example.com",
            "target": "alice@example.com"
        })),
    );
    assert_eq!(status, 201, "{alias}");
    assert_eq!(alias["state"], "active");
    // Rotate the token: the domain returns to unverified.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/domains/{dom_id}/rotate-token"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    let (_, res) = request(
        &addr,
        "GET",
        "/api/v1/resolve?address=receipts%40shop.example.com",
        Some(ALICE),
        None,
    );
    assert_eq!(res["decision"], "reject");
    assert_eq!(res["reason"], "domain_unverified");
}

#[test]
fn resolver_forwards_active_alias() {
    let (addr, _store) = start_server();
    let alias = create_hide_alias(&addr);
    let address = alias["address"].as_str().unwrap().to_string();
    let encoded = address.replace('@', "%40");
    let (status, res) = request(
        &addr,
        "GET",
        &format!("/api/v1/resolve?address={encoded}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(res["decision"], "forward");
    assert_eq!(res["target"], "alice@example.com");
    assert_eq!(res["alias_id"], alias["id"]);
}

#[test]
fn resolver_rejects_disabled_deleted_unknown_distinctly() {
    let (addr, _store) = start_server();
    let alias = create_hide_alias(&addr);
    let id = alias["id"].as_str().unwrap().to_string();
    let address = alias["address"].as_str().unwrap().to_string();
    let encoded = address.replace('@', "%40");
    // Disabled
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/aliases/{id}/disable"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    let (_, res) = request(
        &addr,
        "GET",
        &format!("/api/v1/resolve?address={encoded}"),
        Some(ALICE),
        None,
    );
    assert_eq!(res["reason"], "alias_disabled");
    // Unknown
    let (_, res) = request(
        &addr,
        "GET",
        "/api/v1/resolve?address=ghost%40alias.interstitiumlabs.dev",
        Some(ALICE),
        None,
    );
    assert_eq!(res["reason"], "unknown_alias");
    // Deleted (after re-enable, so delete is the only change)
    request(&addr, "POST", &format!("/api/v1/aliases/{id}/enable"), Some(ALICE), None);
    request(&addr, "DELETE", &format!("/api/v1/aliases/{id}"), Some(ALICE), None);
    let (_, res) = request(
        &addr,
        "GET",
        &format!("/api/v1/resolve?address={encoded}"),
        Some(ALICE),
        None,
    );
    assert_eq!(res["reason"], "alias_deleted");
}

#[test]
fn cross_account_alias_is_404() {
    let (addr, _store) = start_server();
    let alias = create_hide_alias(&addr);
    let id = alias["id"].as_str().unwrap().to_string();
    for (method, path) in [
        ("GET", format!("/api/v1/aliases/{id}")),
        ("DELETE", format!("/api/v1/aliases/{id}")),
    ] {
        let (status, body) = request(&addr, method, &path, Some(BOB), None);
        assert_eq!(status, 404, "{method} {path}: {body}");
        assert_eq!(body["code"], "not_found");
    }
    // Bob's list does not contain Alice's alias.
    let (_, list) = request(&addr, "GET", "/api/v1/aliases", Some(BOB), None);
    assert_eq!(list["aliases"].as_array().unwrap().len(), 0);
    // Alice's alias is untouched.
    let (status, got) = request(&addr, "GET", &format!("/api/v1/aliases/{id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(got["state"], "active");
}

#[test]
fn deleted_alias_tombstone_distinct_from_unknown() {
    let (addr, _store) = start_server();
    let alias = create_hide_alias(&addr);
    let id = alias["id"].as_str().unwrap().to_string();
    let address = alias["address"].as_str().unwrap().to_string();
    let (status, deleted) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/aliases/{id}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(deleted["state"], "deleted");
    // The tombstone record is still readable by its owner and listed
    // under the deleted filter.
    let (status, got) = request(&addr, "GET", &format!("/api/v1/aliases/{id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(got["state"], "deleted");
    let (_, list) = request(&addr, "GET", "/api/v1/aliases?state=deleted", Some(ALICE), None);
    assert_eq!(list["aliases"].as_array().unwrap().len(), 1);
    let (_, list) = request(&addr, "GET", "/api/v1/aliases?state=active", Some(ALICE), None);
    assert_eq!(list["aliases"].as_array().unwrap().len(), 0);
    // Resolver: deleted != unknown.
    let encoded = address.replace('@', "%40");
    let (_, res) = request(
        &addr,
        "GET",
        &format!("/api/v1/resolve?address={encoded}"),
        Some(ALICE),
        None,
    );
    assert_eq!(res["reason"], "alias_deleted");
    let (_, res) = request(
        &addr,
        "GET",
        "/api/v1/resolve?address=never%40alias.interstitiumlabs.dev",
        Some(ALICE),
        None,
    );
    assert_eq!(res["reason"], "unknown_alias");
}

#[test]
fn counters_increment_only_via_record_forward() {
    let (addr, _store) = start_server();
    let alias = create_hide_alias(&addr);
    let id = alias["id"].as_str().unwrap().to_string();
    assert_eq!(alias["forward_count"], 0);
    assert_eq!(alias["reply_count"], 0);
    assert_eq!(alias["send_count"], 0);
    // Reads, label updates and state changes do not move counters.
    request(
        &addr,
        "PATCH",
        &format!("/api/v1/aliases/{id}"),
        Some(ALICE),
        Some(&json!({ "label": "shopping" })),
    );
    request(&addr, "POST", &format!("/api/v1/aliases/{id}/disable"), Some(ALICE), None);
    request(&addr, "POST", &format!("/api/v1/aliases/{id}/enable"), Some(ALICE), None);
    let (_, got) = request(&addr, "GET", &format!("/api/v1/aliases/{id}"), Some(ALICE), None);
    assert_eq!(got["label"], "shopping");
    assert_eq!(got["forward_count"], 0);
    // record-forward moves exactly the named counter.
    let (status, after) = request(
        &addr,
        "POST",
        &format!("/api/v1/aliases/{id}/record-forward"),
        Some(ALICE),
        Some(&json!({})),
    );
    assert_eq!(status, 200, "{after}");
    assert_eq!(after["forward_count"], 1);
    assert_eq!(after["reply_count"], 0);
    let (_, after) = request(
        &addr,
        "POST",
        &format!("/api/v1/aliases/{id}/record-forward"),
        Some(ALICE),
        Some(&json!({ "kind": "reply" })),
    );
    assert_eq!(after["forward_count"], 1);
    assert_eq!(after["reply_count"], 1);
    let (_, after) = request(
        &addr,
        "POST",
        &format!("/api/v1/aliases/{id}/record-forward"),
        Some(ALICE),
        Some(&json!({ "kind": "send" })),
    );
    assert_eq!(after["send_count"], 1);
    // Cross-account record-forward is 404 and moves nothing.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/aliases/{id}/record-forward"),
        Some(BOB),
        Some(&json!({})),
    );
    assert_eq!(status, 404);
    let (_, got) = request(&addr, "GET", &format!("/api/v1/aliases/{id}"), Some(ALICE), None);
    assert_eq!(got["forward_count"], 1);
}

#[test]
fn target_validation_and_plus_address() {
    let (addr, _store) = start_server();
    // Bad shape -> 400 invalid_target.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/aliases",
        Some(ALICE),
        Some(&json!({ "kind": "hide_my_email", "target": "not-an-email" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_target");
    // Another account's address -> 403 cross_account_target.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/aliases",
        Some(ALICE),
        Some(&json!({ "kind": "hide_my_email", "target": "bob@example.com" })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "cross_account_target");
    // Nobody's address -> 400 target_not_owned.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/aliases",
        Some(ALICE),
        Some(&json!({ "kind": "hide_my_email", "target": "alice@other.example.com" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "target_not_owned");
    // Register it, then it works; plus-address derives from the target.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/addresses",
        Some(ALICE),
        Some(&json!({ "address": "alice@other.example.com" })),
    );
    assert_eq!(status, 201);
    let (status, plus) = request(
        &addr,
        "POST",
        "/api/v1/aliases",
        Some(ALICE),
        Some(&json!({
            "kind": "plus_address",
            "tag": "news",
            "target": "alice@other.example.com"
        })),
    );
    assert_eq!(status, 201, "{plus}");
    assert_eq!(plus["address"], "alice+news@other.example.com");
    assert_eq!(plus["state"], "active");
}

#[test]
fn unauthenticated_is_401_and_health_is_public() {
    let (addr, _store) = start_server();
    let (status, body) = request(&addr, "GET", "/api/v1/aliases", None, None);
    assert_eq!(status, 401);
    assert_eq!(body["code"], "unauthorized");
    let (status, body) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["service"], "il-alias-service");
}

#[test]
fn state_survives_restart_via_json_store() {
    let store = fresh_store();
    let addr = start_server_at(store.clone(), false);
    let alias = create_hide_alias(&addr);
    let id = alias["id"].as_str().unwrap().to_string();
    request(
        &addr,
        "POST",
        &format!("/api/v1/aliases/{id}/record-forward"),
        Some(ALICE),
        Some(&json!({})),
    );
    // Restart on the same store file: exact state is restored.
    let addr2 = start_server_at(store, false);
    let (status, got) = request(
        &addr2,
        "GET",
        &format!("/api/v1/aliases/{id}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["address"], alias["address"]);
    assert_eq!(got["forward_count"], 1);
}
