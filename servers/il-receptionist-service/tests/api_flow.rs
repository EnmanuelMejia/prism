//! Lane L-12 integration tests for `il-receptionist-service`: in-process
//! HTTP in the suite style, over the real carrier-core registry /
//! routing engine / attestation guard. No telephony is driven: a full
//! call flow is exercised through the session endpoints only.

use il_receptionist_service::{serve, ReceptionistConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane12-test-token";
const TENANT: &str = "interstitium-labs";
const OTHER_TENANT: &str = "personal-family";
const ENTRY_DID: &str = "+14075550100";
const TARGET_DID: &str = "+16175550199";
const MEMBER_A: &str = "+14075550201";
const MEMBER_B: &str = "+14075550202";
const CALLER: &str = "+17865550111";

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-receptionist-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = ReceptionistConfig::new(ServiceAuth::new(&[TOKEN], None));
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

fn seed_entry_number(addr: &str) {
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": ENTRY_DID, "tenant": TENANT, "carrier": "Telnyx", "kind": "Voice" })),
    );
    assert_eq!(status, 201);
}

fn post_ok(addr: &str, path: &str, body: Value) -> Value {
    let (status, value) = request(addr, "POST", path, Some(TOKEN), Some(&body));
    assert_eq!(status, 201, "POST {path} -> {status}: {value}");
    value
}

/// Build the standard attendant used by most tests:
/// root menu "Welcome" (1 -> submenu, 2 -> voicemail box, 3 -> queue,
/// timeout -> disconnect), submenu "Sales" (1 -> route to TARGET_DID),
/// fallback -> voicemail box. Returns (attendant_id, box_id, queue_id).
fn build_attendant(addr: &str, root_extra: Value) -> (String, String, String) {
    let box_rec = post_ok(
        addr,
        "/api/v1/boxes",
        json!({ "tenant": TENANT, "owner_did": ENTRY_DID }),
    );
    let box_id = box_rec["id"].as_str().unwrap().to_string();
    let queue = post_ok(
        addr,
        "/api/v1/queues",
        json!({ "tenant": TENANT, "name": "support", "strategy": "RoundRobin",
                "member_dids": [MEMBER_A, MEMBER_B] }),
    );
    let queue_id = queue["id"].as_str().unwrap().to_string();
    post_ok(
        addr,
        "/api/v1/menus",
        json!({ "id": "menu-sub", "tenant": TENANT,
                "prompt_text": "Sales. Press 1 for the sales desk.",
                "options": [{ "digit": "1", "action": { "type": "RouteToNumber", "did": TARGET_DID } }],
                "timeout_action": { "type": "Disconnect" },
                "invalid_retry_limit": 1 }),
    );
    let mut root = json!({ "id": "menu-root", "tenant": TENANT,
            "prompt_text": "Welcome. Press 1 for sales, 2 for voicemail, 3 for support.",
            "options": [
                { "digit": "1", "action": { "type": "SubMenu", "menu_id": "menu-sub" } },
                { "digit": "2", "action": { "type": "RouteToVoicemail", "box_id": box_id } },
                { "digit": "3", "action": { "type": "RouteToQueue", "queue_id": queue_id } }
            ],
            "timeout_action": { "type": "Disconnect" },
            "invalid_retry_limit": 1 });
    if let (Some(dst), Some(src)) = (root.as_object_mut(), root_extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    post_ok(addr, "/api/v1/menus", root);
    let att = post_ok(
        addr,
        "/api/v1/attendants",
        json!({ "tenant": TENANT, "name": "Main attendant", "entry_did": ENTRY_DID,
                "root_menu_id": "menu-root",
                "fallback_action": { "type": "RouteToVoicemail", "box_id": box_id } }),
    );
    (att["id"].as_str().unwrap().to_string(), box_id, queue_id)
}

fn open_session(addr: &str, attendant_id: &str) -> (String, Value) {
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "attendant_id": attendant_id, "caller": CALLER })),
    );
    assert_eq!(status, 201, "{body}");
    (body["session"]["id"].as_str().unwrap().to_string(), body)
}

fn send_input(addr: &str, session_id: &str, body: Value) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/sessions/{session_id}/input"),
        Some(TOKEN),
        Some(&body),
    )
}

fn effect_types(body: &Value) -> Vec<String> {
    body["effects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn full_session_walk_greeting_submenu_route_with_carrier_decision() {
    let (addr, store) = start("walk");
    seed_entry_number(&addr);
    let (att_id, _, _) = build_attendant(&addr, json!({}));

    let (session_id, opened) = open_session(&addr, &att_id);
    assert_eq!(effect_types(&opened), vec!["PlayPrompt"]);
    assert!(opened["effects"][0]["text"].as_str().unwrap().contains("Welcome"));

    // Digit 1 -> submenu prompt.
    let (status, step1) = send_input(&addr, &session_id, json!({ "digit": "1" }));
    assert_eq!(status, 200);
    assert_eq!(effect_types(&step1), vec!["PlayPrompt"]);
    assert!(step1["effects"][0]["text"].as_str().unwrap().contains("Sales"));
    assert_eq!(step1["session"]["current_menu_id"], "menu-sub");
    assert_eq!(step1["session"]["ended"], false);

    // Digit 1 in the submenu -> Route effect carrying a real
    // carrier-core decision for the target DID, then End.
    let (status, step2) = send_input(&addr, &session_id, json!({ "digit": "1" }));
    assert_eq!(status, 200);
    assert_eq!(effect_types(&step2), vec!["Route", "End"]);
    let route = &step2["effects"][0];
    assert_eq!(route["target_did"], TARGET_DID);
    assert_eq!(route["carrier"], "Telnyx");
    assert_eq!(route["attestation"], "A");
    assert_eq!(route["trunk_priority"], 1);
    assert_eq!(step2["effects"][1]["reason"], "routed_to_number");
    assert_eq!(step2["session"]["ended"], true);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn invalid_digits_exhaust_retries_then_fallback_runs() {
    let (addr, store) = start("invalid");
    seed_entry_number(&addr);
    let (att_id, box_id, _) = build_attendant(&addr, json!({}));
    let (session_id, _) = open_session(&addr, &att_id);

    // invalid_retry_limit = 1: the first bad digit re-prompts.
    let (status, step1) = send_input(&addr, &session_id, json!({ "digit": "9" }));
    assert_eq!(status, 200);
    assert_eq!(effect_types(&step1), vec!["PlayPrompt"]);
    assert_eq!(step1["session"]["ended"], false);
    assert_eq!(step1["session"]["invalid_count"], 1);

    // The second bad digit exhausts the retries -> fallback action
    // (route to the voicemail box).
    let (status, step2) = send_input(&addr, &session_id, json!({ "digit": "9" }));
    assert_eq!(status, 200);
    assert_eq!(effect_types(&step2), vec!["RecordVoicemail", "End"]);
    assert_eq!(step2["effects"][0]["box_id"], box_id);
    assert_eq!(step2["effects"][1]["reason"], "fallback_voicemail");
    assert_eq!(step2["session"]["ended"], true);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn timeout_follows_the_menu_timeout_action() {
    let (addr, store) = start("timeout");
    seed_entry_number(&addr);
    let (att_id, _, _) = build_attendant(&addr, json!({}));
    let (session_id, _) = open_session(&addr, &att_id);

    let (status, step) = send_input(&addr, &session_id, json!({ "input_type": "timeout" }));
    assert_eq!(status, 200);
    assert_eq!(effect_types(&step), vec!["End"]);
    assert_eq!(step["effects"][0]["reason"], "disconnect");
    assert_eq!(step["session"]["ended"], true);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn queue_route_uses_round_robin_across_sessions() {
    let (addr, store) = start("queue");
    seed_entry_number(&addr);
    let (att_id, _, _) = build_attendant(&addr, json!({}));

    // First caller pressing 3 lands on member A...
    let (s1, _) = open_session(&addr, &att_id);
    let (status, step1) = send_input(&addr, &s1, json!({ "digit": "3" }));
    assert_eq!(status, 200);
    assert_eq!(effect_types(&step1), vec!["Route", "End"]);
    assert_eq!(step1["effects"][0]["target_did"], MEMBER_A);
    assert_eq!(step1["effects"][1]["reason"], "routed_to_queue");

    // ...and the queue state persisted service-side, so the next
    // caller lands on member B.
    let (s2, _) = open_session(&addr, &att_id);
    let (status, step2) = send_input(&addr, &s2, json!({ "digit": "3" }));
    assert_eq!(status, 200);
    assert_eq!(step2["effects"][0]["target_did"], MEMBER_B);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn closed_hours_schedule_runs_fallback_at_session_open() {
    let (addr, store) = start("hours");
    seed_entry_number(&addr);
    // A schedule with no windows at all is never open.
    let sched = post_ok(
        &addr,
        "/api/v1/schedules",
        json!({ "tenant": TENANT, "name": "Never open", "utc_offset_minutes": 0,
                "windows": [], "holidays": [] }),
    );
    let sched_id = sched["id"].as_str().unwrap().to_string();
    let (att_id, box_id, _) =
        build_attendant(&addr, json!({}));
    // Rebuild the attendant with the schedule attached: update it.
    let (status, updated) = request(
        &addr,
        "PUT",
        &format!("/api/v1/attendants/{att_id}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "name": "Main attendant", "entry_did": ENTRY_DID,
                      "root_menu_id": "menu-root", "hours_schedule_id": sched_id,
                      "fallback_action": { "type": "RouteToVoicemail", "box_id": box_id } })),
    );
    assert_eq!(status, 200, "{updated}");

    let (_, opened) = open_session(&addr, &att_id);
    assert_eq!(effect_types(&opened), vec!["RecordVoicemail", "End"]);
    assert_eq!(opened["effects"][1]["reason"], "fallback_voicemail");
    assert_eq!(opened["session"]["ended"], true);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn voicemail_record_list_and_mark_read() {
    let (addr, store) = start("voicemail");
    let box_rec = post_ok(&addr, "/api/v1/boxes", json!({ "tenant": TENANT, "owner_did": ENTRY_DID }));
    let box_id = box_rec["id"].as_str().unwrap().to_string();

    let msg = post_ok(
        &addr,
        &format!("/api/v1/boxes/{box_id}/messages"),
        json!({ "tenant": TENANT, "caller": CALLER, "at": 1794830400,
                "duration_secs": 42, "audio_ref": "garage://voicemail/abc.ogg" }),
    );
    assert_eq!(msg["read"], false);
    assert_eq!(msg["duration_secs"], 42);
    assert_eq!(msg["audio_ref"], "garage://voicemail/abc.ogg");
    let msg_id = msg["id"].as_str().unwrap().to_string();

    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/boxes/{box_id}/messages?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);

    let (status, marked) = request(
        &addr,
        "POST",
        &format!("/api/v1/boxes/{box_id}/messages/{msg_id}/read?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(marked["read"], true);

    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/boxes/{box_id}/messages?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list[0]["read"], true);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn menu_validation_rejects_dangling_submenu_and_unreachable_menu() {
    let (addr, store) = start("validation");
    seed_entry_number(&addr);
    // Menus can be created freely before any attendant exists...
    post_ok(
        &addr,
        "/api/v1/menus",
        json!({ "id": "menu-bad", "tenant": TENANT, "prompt_text": "Bad root",
                "options": [{ "digit": "1", "action": { "type": "SubMenu", "menu_id": "ghost" } }],
                "timeout_action": { "type": "Disconnect" }, "invalid_retry_limit": 1 }),
    );
    post_ok(
        &addr,
        "/api/v1/menus",
        json!({ "id": "menu-orphan", "tenant": TENANT, "prompt_text": "Orphan",
                "options": [{ "digit": "1", "action": { "type": "Disconnect" } }],
                "timeout_action": { "type": "Disconnect" }, "invalid_retry_limit": 1 }),
    );
    // ...but saving an attendant rooted at that graph is rejected with
    // the typed graph error naming both problems.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/attendants",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "name": "Bad", "entry_did": ENTRY_DID,
                      "root_menu_id": "menu-bad",
                      "fallback_action": { "type": "Disconnect" } })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "menu_graph_invalid");
    let details = body["details"].as_array().unwrap();
    assert!(
        details.iter().any(|d| d.as_str().unwrap().starts_with("dangling_submenu:")),
        "{details:?}"
    );
    assert!(
        details.iter().any(|d| d.as_str().unwrap().starts_with("unreachable_menu:")),
        "{details:?}"
    );
    // The rejected attendant was not persisted.
    let (status, list) =
        request(&addr, "GET", &format!("/api/v1/attendants?tenant={TENANT}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(list.as_array().unwrap().is_empty());
    let _ = std::fs::remove_file(&store);
}

#[test]
fn crud_round_trip_for_queues_and_schedules() {
    let (addr, store) = start("crud");
    let q = post_ok(
        &addr,
        "/api/v1/queues",
        json!({ "tenant": TENANT, "name": "sales", "strategy": "LongestIdle",
                "member_dids": [MEMBER_A] }),
    );
    let qid = q["id"].as_str().unwrap().to_string();
    let (status, got) =
        request(&addr, "GET", &format!("/api/v1/queues/{qid}?tenant={TENANT}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(got["strategy"], "LongestIdle");

    let (status, upd) = request(
        &addr,
        "PUT",
        &format!("/api/v1/queues/{qid}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "name": "sales", "strategy": "RingAll",
                      "member_dids": [MEMBER_A, MEMBER_B] })),
    );
    assert_eq!(status, 200);
    assert_eq!(upd["member_dids"].as_array().unwrap().len(), 2);

    // A bad strategy is a typed 400.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/queues",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "name": "x", "strategy": "Random",
                      "member_dids": [] })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_strategy");

    let s = post_ok(
        &addr,
        "/api/v1/schedules",
        json!({ "tenant": TENANT, "name": "Office", "utc_offset_minutes": -300,
                "windows": [{ "weekday": 0, "start_min": 540, "end_min": 1020 }],
                "holidays": ["2026-12-25"] }),
    );
    assert_eq!(s["utc_offset_minutes"], -300);
    let sid = s["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/schedules/{sid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) =
        request(&addr, "GET", &format!("/api/v1/schedules/{sid}?tenant={TENANT}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn tenant_isolation_is_404() {
    let (addr, store) = start("isolation");
    seed_entry_number(&addr);
    let (att_id, box_id, queue_id) = build_attendant(&addr, json!({}));
    let (session_id, _) = open_session(&addr, &att_id);

    for path in [
        format!("/api/v1/attendants/{att_id}?tenant={OTHER_TENANT}"),
        format!("/api/v1/menus/menu-root?tenant={OTHER_TENANT}"),
        format!("/api/v1/queues/{queue_id}?tenant={OTHER_TENANT}"),
        format!("/api/v1/boxes/{box_id}?tenant={OTHER_TENANT}"),
        format!("/api/v1/boxes/{box_id}/messages?tenant={OTHER_TENANT}"),
        format!("/api/v1/sessions/{session_id}?tenant={OTHER_TENANT}"),
    ] {
        let (status, _) = request(&addr, "GET", &path, Some(TOKEN), None);
        assert_eq!(status, 404, "GET {path} as the other tenant must be 404");
    }
    // Lists for the other tenant are empty, and a session cannot be
    // opened on another tenant's attendant.
    let (status, list) =
        request(&addr, "GET", &format!("/api/v1/attendants?tenant={OTHER_TENANT}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(list.as_array().unwrap().is_empty());
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": OTHER_TENANT, "attendant_id": att_id })),
    );
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unauthenticated_is_401() {
    let (addr, store) = start("unauth");
    seed_entry_number(&addr);
    for (method, path, body) in [
        ("POST", "/api/v1/attendants".to_string(), Some(json!({ "name": "x", "entry_did": ENTRY_DID, "root_menu_id": "m", "fallback_action": { "type": "Disconnect" } }))),
        ("GET", "/api/v1/attendants".to_string(), None),
        ("POST", "/api/v1/menus".to_string(), Some(json!({ "prompt_text": "x", "timeout_action": { "type": "Disconnect" } }))),
        ("GET", "/api/v1/menus".to_string(), None),
        ("POST", "/api/v1/queues".to_string(), Some(json!({ "name": "q", "strategy": "RingAll" }))),
        ("GET", "/api/v1/queues".to_string(), None),
        ("POST", "/api/v1/boxes".to_string(), Some(json!({ "owner_did": ENTRY_DID }))),
        ("GET", "/api/v1/boxes".to_string(), None),
        ("POST", "/api/v1/schedules".to_string(), Some(json!({ "name": "s", "utc_offset_minutes": 0 }))),
        ("GET", "/api/v1/schedules".to_string(), None),
        ("POST", "/api/v1/sessions".to_string(), Some(json!({ "attendant_id": "x" }))),
        ("POST", "/api/v1/numbers".to_string(), Some(json!({ "did": "+1", "tenant": TENANT, "carrier": "Telnyx", "kind": "Voice" }))),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-receptionist-service");
    let _ = std::fs::remove_file(&store);
}
