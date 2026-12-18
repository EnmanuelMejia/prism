//! Lane L-40 integration tests for `il-telephony-service`: CM-3
//! answering rules + CM-4 flip/park/pickup over in-process HTTP, in
//! the `api_flow` style. Every anchored-call assertion also checks
//! the honesty stamp: `media_seam` is "not_wired" — these are
//! control-plane records, no real call is moved by this service.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane40-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";
// 2026-11-16 is a Monday; noon UTC is inside Mon-Fri 09:00-17:00.
const MON_NOON_UTC: i64 = 1_794_830_400;
const SUN_NOON_UTC: i64 = 1_794_744_000;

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

fn seq_rule(tenant: &str, user: &str) -> Value {
    json!({
        "tenant": tenant,
        "user_id": user,
        "name": "follow-me",
        "priority": 10,
        "caller_match": { "type": "Any" },
        "action": {
            "type": "Ring",
            "mode": "Sequential",
            "ring_timeout_secs": 15,
            "targets": [
                { "endpoint": "desk", "address": "101" },
                { "endpoint": "mobile", "address": "+14075550101" }
            ]
        }
    })
}

#[test]
fn cm3_rules_crud_and_answer_plan_follow_me() {
    let (addr, store) = start("cm3crud");
    // Create: sequential follow-me rule for one user.
    let (status, rule) = request(&addr, "POST", "/api/v1/answering-rules", Some(TOKEN), Some(&seq_rule(TENANT_A, "enmanuel")));
    assert_eq!(status, 201);
    let rule_id = rule["id"].as_str().unwrap().to_string();
    assert!(rule_id.starts_with("rule-"));

    // A second tenant's rule for the same user name must not leak in.
    let (status, _) = request(&addr, "POST", "/api/v1/answering-rules", Some(TOKEN), Some(&seq_rule(TENANT_B, "enmanuel")));
    assert_eq!(status, 201);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/answering-rules?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1, "tenant A's list holds only tenant A's rule");

    // Answer plan: sequential legs at offsets 0 and 15 (the timeout).
    let (status, plan) = request(
        &addr,
        "POST",
        "/api/v1/calls/answer-plan",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "user_id": "enmanuel", "caller": "+16175550199", "at_unix": MON_NOON_UTC })),
    );
    assert_eq!(status, 200);
    assert_eq!(plan["matched_rule_id"], rule_id.as_str());
    assert_eq!(plan["disposition"], "ring");
    assert_eq!(plan["simultaneous"], false);
    let legs = plan["legs"].as_array().unwrap();
    assert_eq!(legs.len(), 2);
    assert_eq!(legs[0]["endpoint"], "desk");
    assert_eq!(legs[0]["start_offset_secs"], 0);
    assert_eq!(legs[1]["endpoint"], "mobile");
    assert_eq!(legs[1]["start_offset_secs"], 15);

    // Another user of the same tenant has no rules: typed no-match.
    let (status, plan) = request(
        &addr,
        "POST",
        "/api/v1/calls/answer-plan",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "user_id": "oscar", "caller": "+16175550199", "at_unix": MON_NOON_UTC })),
    );
    assert_eq!(status, 200);
    assert_eq!(plan["disposition"], "no_rule_matched");
    assert_eq!(plan["legs"].as_array().unwrap().len(), 0);

    // Update: disable the rule -> the plan stops matching.
    let mut disabled = seq_rule(TENANT_A, "enmanuel");
    disabled["enabled"] = json!(false);
    let (status, _) = request(&addr, "PUT", &format!("/api/v1/answering-rules/{rule_id}"), Some(TOKEN), Some(&disabled));
    assert_eq!(status, 200);
    let (status, plan) = request(
        &addr,
        "POST",
        "/api/v1/calls/answer-plan",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "user_id": "enmanuel", "caller": "+16175550199", "at_unix": MON_NOON_UTC })),
    );
    assert_eq!(status, 200);
    assert_eq!(plan["disposition"], "no_rule_matched");

    // Cross-tenant GET is a 404; delete is tenant-scoped too.
    let (status, body) = request(&addr, "GET", &format!("/api/v1/answering-rules/{rule_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "rule_not_found");
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/answering-rules/{rule_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/answering-rules/{rule_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm3_business_hours_rule_and_invalid_rule_rejection() {
    let (addr, store) = start("cm3hours");
    let biz = json!({
        "tenant": TENANT_A,
        "user_id": "enmanuel",
        "name": "business hours simultaneous",
        "priority": 5,
        "caller_match": { "type": "Prefix", "prefix": "+1617" },
        "windows": (0..5).map(|weekday| json!({ "weekday": weekday, "start_min": 540, "end_min": 1020 })).collect::<Vec<_>>(),
        "action": {
            "type": "Ring",
            "mode": "Simultaneous",
            "targets": [
                { "endpoint": "desk", "address": "101" },
                { "endpoint": "desktop", "address": "101" }
            ]
        }
    });
    let (status, _) = request(&addr, "POST", "/api/v1/answering-rules", Some(TOKEN), Some(&biz));
    assert_eq!(status, 201);

    let plan_at = |at: i64, caller: &str| {
        request(
            &addr,
            "POST",
            "/api/v1/calls/answer-plan",
            Some(TOKEN),
            Some(&json!({ "tenant": TENANT_A, "user_id": "enmanuel", "caller": caller, "at_unix": at })),
        )
    };
    let (status, plan) = plan_at(MON_NOON_UTC, "+16175550199");
    assert_eq!(status, 200);
    assert_eq!(plan["disposition"], "ring");
    assert_eq!(plan["simultaneous"], true);
    assert!(plan["legs"].as_array().unwrap().iter().all(|l| l["start_offset_secs"] == 0));
    let (_, plan) = plan_at(SUN_NOON_UTC, "+16175550199");
    assert_eq!(plan["disposition"], "no_rule_matched", "Sunday is outside the windows");
    let (_, plan) = plan_at(MON_NOON_UTC, "+14075550100");
    assert_eq!(plan["disposition"], "no_rule_matched", "caller prefix does not match");

    // Invalid rules are rejected typed, with the problem codes named.
    let mut bad = seq_rule(TENANT_A, "enmanuel");
    bad["action"]["targets"] = json!([]);
    let (status, body) = request(&addr, "POST", "/api/v1/answering-rules", Some(TOKEN), Some(&bad));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_rule");
    assert!(body["details"].as_array().unwrap().iter().any(|d| d == "empty_targets"));
    let _ = std::fs::remove_file(&store);
}

fn create_call(addr: &str, tenant: &str, endpoint: &str, state: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/anchored-calls",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant,
            "caller": "+16175550199",
            "callee": "+14075550300",
            "endpoint": endpoint,
            "address": format!("addr-{endpoint}"),
            "state": state
        })),
    )
}

#[test]
fn cm4_flip_park_retrieve_flow_over_http() {
    let (addr, store) = start("cm4flow");
    let (status, call) = create_call(&addr, TENANT_A, "desk", "active");
    assert_eq!(status, 201);
    assert_eq!(call["state"], "Active");
    assert_eq!(call["media_seam"], "not_wired");
    let id = call["id"].as_str().unwrap().to_string();

    // Flip desk -> mobile: leg swap, call stays active.
    let (status, call) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/flip"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "endpoint": "mobile", "address": "addr-mobile" })),
    );
    assert_eq!(status, 200);
    assert_eq!(call["state"], "Active");
    assert_eq!(call["active_endpoint"], "mobile");
    assert_eq!(call["flip_count"], 1);

    // Park: lowest free slot for the tenant; the parked list shows it.
    let (status, call) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/park"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(call["state"], "Parked");
    assert_eq!(call["parked_slot"], "park-1");
    assert_eq!(call["parked_by"], "mobile");
    let (status, parked) = request(&addr, "GET", &format!("/api/v1/parked-calls?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(parked.as_array().unwrap().len(), 1);
    let (status, parked_b) = request(&addr, "GET", &format!("/api/v1/parked-calls?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(parked_b.as_array().unwrap().len(), 0, "parked calls never leak across tenants");

    // A parked call cannot be flipped (typed 409).
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/flip"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "endpoint": "desktop", "address": "addr-desktop" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");
    assert_eq!(body["error"], "call_not_active");

    // Retrieve from the desktop: active again, slot freed.
    let (status, call) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/retrieve"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "endpoint": "desktop", "address": "addr-desktop" })),
    );
    assert_eq!(status, 200);
    assert_eq!(call["state"], "Active");
    assert_eq!(call["active_endpoint"], "desktop");
    assert_eq!(call["parked_slot"], Value::Null);

    // End is terminal; a second end is a typed 409.
    let (status, call) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(call["state"], "Ended");
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["error"], "call_ended");

    // Cross-tenant access is a 404.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/anchored-calls/{id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm4_pickup_group_flow_over_http() {
    let (addr, store) = start("cm4pickup");
    // Group: desk + desktop may pick up each other's ringing calls.
    let (status, group) = request(
        &addr,
        "POST",
        "/api/v1/pickup-groups",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "front desk", "member_endpoints": ["desk", "desktop"] })),
    );
    assert_eq!(status, 201);
    let group_id = group["id"].as_str().unwrap().to_string();

    // A one-member group is invalid (pickup is inherently plural).
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/pickup-groups",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "solo", "member_endpoints": ["desk"] })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_pickup_group");

    let (status, call) = create_call(&addr, TENANT_A, "desk", "ringing");
    assert_eq!(status, 201);
    let id = call["id"].as_str().unwrap().to_string();

    // A non-member endpoint may not pick up (typed 403).
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/pickup"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "endpoint": "mobile", "address": "addr-mobile" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "pickup_not_permitted");

    // The group member picks up: ringing leg ends, desktop leg active.
    let (status, call) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/pickup"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "endpoint": "desktop", "address": "addr-desktop" })),
    );
    assert_eq!(status, 200);
    assert_eq!(call["state"], "Active");
    assert_eq!(call["picked_up_by"], "desktop");
    assert_eq!(call["media_seam"], "not_wired");
    let legs = call["legs"].as_array().unwrap();
    assert_eq!(legs[0]["state"], "Ended");
    assert_eq!(legs[1]["state"], "Active");

    // Picking up an already-active call is a typed 409.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id}/pickup"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "endpoint": "desk", "address": "addr-desk" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");

    // Deleting the group removes the permission for the next call.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/pickup-groups/{group_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, call2) = create_call(&addr, TENANT_A, "desk", "ringing");
    assert_eq!(status, 201);
    let id2 = call2["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{id2}/pickup"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "endpoint": "desktop", "address": "addr-desktop" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "pickup_not_permitted");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm3_cm4_routes_require_auth() {
    let (addr, store) = start("cm34auth");
    for (method, path, body) in [
        ("POST", "/api/v1/answering-rules".to_string(), Some(seq_rule(TENANT_A, "enmanuel"))),
        ("GET", format!("/api/v1/answering-rules?tenant={TENANT_A}"), None),
        ("POST", "/api/v1/calls/answer-plan".to_string(), Some(json!({ "tenant": TENANT_A, "user_id": "enmanuel", "caller": "+1", "at_unix": MON_NOON_UTC }))),
        ("POST", "/api/v1/anchored-calls".to_string(), Some(json!({ "tenant": TENANT_A, "caller": "+1", "callee": "+2", "endpoint": "desk", "address": "101" }))),
        ("GET", format!("/api/v1/anchored-calls?tenant={TENANT_A}"), None),
        ("GET", format!("/api/v1/parked-calls?tenant={TENANT_A}"), None),
        ("POST", "/api/v1/pickup-groups".to_string(), Some(json!({ "tenant": TENANT_A, "name": "g", "member_endpoints": ["a", "b"] }))),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let _ = std::fs::remove_file(&store);
}
