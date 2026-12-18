//! Lane L-56 integration tests for `il-telephony-service`: CM-5 call
//! queues over in-process HTTP, in the `api_flow` / `cm3_cm4_flow`
//! style. Spec row CM-5 as written: ring strategies (simultaneous,
//! rotating, longest-idle), queue greetings + hold music/messages,
//! position + wait announcements, callback-from-queue, overflow
//! destinations (incl. the AI receptionist, CM-18).
//! Every assertion also checks the honesty stamp: `media_seam` is
//! "not_wired" — plans are decisions, no member is rung, no prompt
//! plays, no announcement is spoken, no callback is placed.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane56-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";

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

fn queue_body(tenant: &str, strategy: &str) -> Value {
    json!({
        "tenant": tenant,
        "name": "support",
        "members": [
            { "member_id": "ana", "address": "201" },
            { "member_id": "ben", "address": "202" },
            { "member_id": "cy", "address": "203" }
        ],
        "ring_strategy": strategy,
        "greeting_ref": "garage://prompts/support-greeting.wav",
        "hold_music_ref": "garage://prompts/hold-music.wav",
        "hold_message_ref": "garage://prompts/hold-message.wav",
        "announce_position": true,
        "announce_wait": true,
        "announcement_interval_secs": 30,
        "max_wait_secs": 0,
        "average_handle_time_secs": 120,
        "ring_timeout_secs": 20,
        "overflow": { "type": "ToVoicemail", "box_ref": "box-support" }
    })
}

fn create_queue(addr: &str, tenant: &str, strategy: &str) -> (u16, Value) {
    request(addr, "POST", "/api/v1/call-queues", Some(TOKEN), Some(&queue_body(tenant, strategy)))
}

fn set_state(addr: &str, queue_id: &str, member: &str, available: bool, last: Option<i64>) {
    let (status, _) = request(
        addr,
        "POST",
        &format!("/api/v1/call-queues/{queue_id}/member-state"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "member_id": member, "available": available, "last_call_completed_at": last })),
    );
    assert_eq!(status, 200, "member-state for {member}");
}

fn ring_plan(addr: &str, queue_id: &str, at: i64) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/call-queues/{queue_id}/ring-plan"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "at_unix": at })),
    )
}

#[test]
fn queue_crud_and_tenant_isolation() {
    let (addr, store) = start("cm5crud");
    let (status, q) = create_queue(&addr, TENANT_A, "Simultaneous");
    assert_eq!(status, 201);
    assert_eq!(q["media_seam"], "not_wired");
    assert_eq!(q["greeting_ref"], "garage://prompts/support-greeting.wav");
    assert_eq!(q["hold_music_ref"], "garage://prompts/hold-music.wav");
    assert_eq!(q["hold_message_ref"], "garage://prompts/hold-message.wav");
    let qid = q["id"].as_str().unwrap().to_string();
    assert!(qid.starts_with("queue-"));

    let (status, _) = create_queue(&addr, TENANT_B, "Simultaneous");
    assert_eq!(status, 201);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/call-queues?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1, "tenant A's list holds only tenant A's queue");

    // Cross-tenant GET is a 404.
    let (status, body) = request(&addr, "GET", &format!("/api/v1/call-queues/{qid}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "queue_not_found");

    // Update: rename + change strategy; rotation cursor is preserved state.
    let mut upd = queue_body(TENANT_A, "LongestIdle");
    upd["name"] = json!("support-vip");
    let (status, q) = request(&addr, "PUT", &format!("/api/v1/call-queues/{qid}"), Some(TOKEN), Some(&upd));
    assert_eq!(status, 200);
    assert_eq!(q["name"], "support-vip");
    assert_eq!(q["ring_strategy"], "LongestIdle");

    // Invalid queue: duplicate member ids are rejected typed.
    let mut bad = queue_body(TENANT_A, "Simultaneous");
    bad["members"] = json!([{ "member_id": "ana", "address": "201" }, { "member_id": "ana", "address": "299" }]);
    let (status, body) = request(&addr, "POST", "/api/v1/call-queues", Some(TOKEN), Some(&bad));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_queue");
    assert!(body["details"].as_array().unwrap().iter().any(|d| d == "duplicate_member_id"));

    // Member state for a non-member is a typed 404.
    let (status, body) = request(
        &addr, "POST", &format!("/api/v1/call-queues/{qid}/member-state"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "member_id": "nobody", "available": true })),
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "queue_member_not_found");

    // Delete is tenant-scoped.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/call-queues/{qid}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/call-queues/{qid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/call-queues/{qid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn ring_plan_simultaneous_all_available() {
    let (addr, store) = start("cm5simul");
    let (_, q) = create_queue(&addr, TENANT_A, "Simultaneous");
    let qid = q["id"].as_str().unwrap().to_string();
    set_state(&addr, &qid, "ana", true, Some(900));
    set_state(&addr, &qid, "ben", false, Some(900));
    set_state(&addr, &qid, "cy", true, Some(900));
    let (status, plan) = ring_plan(&addr, &qid, 1000);
    assert_eq!(status, 200);
    assert_eq!(plan["disposition"], "ring");
    assert_eq!(plan["simultaneous"], true);
    assert_eq!(plan["execution"], "decision_only_not_executed");
    assert_eq!(plan["media_seam"], "not_wired");
    let legs = plan["legs"].as_array().unwrap();
    assert_eq!(legs.len(), 2, "all AVAILABLE members ring; the unavailable member does not");
    assert_eq!(legs[0]["member_id"], "ana");
    assert_eq!(legs[1]["member_id"], "cy");
    assert!(legs.iter().all(|l| l["start_offset_secs"] == 0), "simultaneous = every leg at offset 0");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn ring_plan_rotating_advances_cursor() {
    let (addr, store) = start("cm5rotate");
    let (_, q) = create_queue(&addr, TENANT_A, "Rotating");
    let qid = q["id"].as_str().unwrap().to_string();
    for m in ["ana", "ben", "cy"] {
        set_state(&addr, &qid, m, true, Some(900));
    }
    let (_, plan1) = ring_plan(&addr, &qid, 1000);
    assert_eq!(plan1["legs"][0]["member_id"], "ana");
    assert_eq!(plan1["next_cursor"], 1);
    let (_, plan2) = ring_plan(&addr, &qid, 1000);
    let ids: Vec<&str> = plan2["legs"].as_array().unwrap().iter().map(|l| l["member_id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["ben", "cy", "ana"], "second plan starts at the advanced cursor and wraps");
    let offsets: Vec<i64> = plan2["legs"].as_array().unwrap().iter().map(|l| l["start_offset_secs"].as_i64().unwrap()).collect();
    assert_eq!(offsets, vec![0, 20, 40]);
    // The cursor persisted on the queue record itself.
    let (_, q) = request(&addr, "GET", &format!("/api/v1/call-queues/{qid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(q["rotation_cursor"], 2);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn ring_plan_longest_idle_orders_by_idle_desc() {
    let (addr, store) = start("cm5idle");
    let (_, q) = create_queue(&addr, TENANT_A, "LongestIdle");
    let qid = q["id"].as_str().unwrap().to_string();
    set_state(&addr, &qid, "ana", true, Some(900)); // idle 100 at t=1000
    set_state(&addr, &qid, "ben", true, None); // never completed a call: idle longest
    set_state(&addr, &qid, "cy", true, Some(100)); // idle 900
    let (status, plan) = ring_plan(&addr, &qid, 1000);
    assert_eq!(status, 200);
    let ids: Vec<&str> = plan["legs"].as_array().unwrap().iter().map(|l| l["member_id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["ben", "cy", "ana"], "idle duration descending");
    let _ = std::fs::remove_file(&store);
}

fn enqueue(addr: &str, queue_id: &str, caller: &str, at: i64) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/call-queues/{queue_id}/entries"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "caller": caller, "enqueued_at": at })),
    )
}

#[test]
fn position_computation_by_enqueue_order() {
    let (addr, store) = start("cm5position");
    let (_, q) = create_queue(&addr, TENANT_A, "Simultaneous");
    let qid = q["id"].as_str().unwrap().to_string();
    set_state(&addr, &qid, "ana", true, Some(0));
    set_state(&addr, &qid, "ben", true, Some(0));
    // Enqueue out of wall order: positions follow enqueue timestamps.
    let (_, e2) = enqueue(&addr, &qid, "+1002", 200);
    let (_, e1) = enqueue(&addr, &qid, "+1001", 100);
    let (_, e3) = enqueue(&addr, &qid, "+1003", 300);
    assert_eq!(e1["position"], 1);
    assert_eq!(e2["position"], 1, "at its enqueue instant e2 was briefly first; positions recompute on read");
    let pos = |entry: &Value| {
        let id = entry["id"].as_str().unwrap();
        request(&addr, "GET", &format!("/api/v1/call-queues/{qid}/entries/{id}/position?tenant={TENANT_A}&at_unix=400"), Some(TOKEN), None)
    };
    let (_, p1) = pos(&e1);
    assert_eq!(p1["position"], 1);
    assert_eq!(p1["estimated_wait_secs"], 0, "first in line: (1-1) x stated AHT / available");
    assert_eq!(p1["estimate_basis"], "estimate_computed_from_queue_average_handle_time_not_measured");
    assert_eq!(p1["announcement"]["position_announcement_enabled"], true);
    assert_eq!(p1["announcement"]["wait_announcement_enabled"], true);
    assert_eq!(p1["announcement"]["announcement_playback_seam"], "not_wired");
    let (_, p2) = pos(&e2);
    assert_eq!(p2["position"], 2);
    assert_eq!(p2["estimated_wait_secs"], 60, "(2-1) x 120s stated AHT / 2 available members");
    let (_, p3) = pos(&e3);
    assert_eq!(p3["position"], 3);
    assert_eq!(p3["estimated_wait_secs"], 120);

    // Dequeue the head: everyone behind moves up one.
    let head_id = e1["id"].as_str().unwrap();
    let (status, gone) = request(
        &addr, "POST", &format!("/api/v1/call-queues/{qid}/entries/{head_id}/dequeue"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(gone["state"], "Dequeued");
    let (_, p2) = pos(&e2);
    assert_eq!(p2["position"], 1);
    let (_, p_gone) = pos(&e1);
    assert_eq!(p_gone["position"], Value::Null, "a dequeued caller holds no position");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn overflow_disposition_when_no_members_available() {
    let (addr, store) = start("cm5overflow");
    let (_, q) = create_queue(&addr, TENANT_A, "Simultaneous");
    let qid = q["id"].as_str().unwrap().to_string();
    // Nobody reports available (ben explicitly unavailable, others silent).
    set_state(&addr, &qid, "ben", false, Some(0));
    let (status, plan) = ring_plan(&addr, &qid, 1000);
    assert_eq!(status, 200);
    assert_eq!(plan["disposition"], "overflow");
    assert_eq!(plan["overflow_disposition"], "voicemail");
    assert_eq!(plan["overflow_target"], "box-support");
    assert_eq!(plan["legs"].as_array().unwrap().len(), 0);
    assert_eq!(plan["available_count"], 0);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn overflow_to_ai_receptionist_and_max_wait_overflow() {
    let (addr, store) = start("cm5overflowai");
    let mut body = queue_body(TENANT_A, "Simultaneous");
    body["overflow"] = json!({ "type": "AiReceptionist", "receptionist_ref": "cm18-main" });
    body["max_wait_secs"] = json!(60);
    let (status, q) = request(&addr, "POST", "/api/v1/call-queues", Some(TOKEN), Some(&body));
    assert_eq!(status, 201);
    let qid = q["id"].as_str().unwrap().to_string();
    // No members available -> AI receptionist overflow (row CM-5 / CM-18).
    let (_, plan) = ring_plan(&addr, &qid, 1000);
    assert_eq!(plan["overflow_disposition"], "ai_receptionist");
    assert_eq!(plan["overflow_target"], "cm18-main");
    // A member IS available, but the oldest caller exceeded max wait.
    set_state(&addr, &qid, "ana", true, Some(0));
    let (_, _e) = enqueue(&addr, &qid, "+1001", 0);
    let (_, plan) = ring_plan(&addr, &qid, 1000);
    assert_eq!(plan["disposition"], "overflow", "max-wait-exceeded callers overflow even with members available");
    assert_eq!(plan["overflow_disposition"], "ai_receptionist");
    assert!(plan["overflow_entry_id"].is_string());
    let _ = std::fs::remove_file(&store);
}

#[test]
fn callback_from_queue_records_request_and_leaves_waiting_list() {
    let (addr, store) = start("cm5callback");
    let (_, q) = create_queue(&addr, TENANT_A, "Simultaneous");
    let qid = q["id"].as_str().unwrap().to_string();
    let (_, e1) = enqueue(&addr, &qid, "+1001", 100);
    let (_, e2) = enqueue(&addr, &qid, "+1002", 200);
    let e1_id = e1["id"].as_str().unwrap().to_string();
    let (status, cb) = request(
        &addr, "POST", &format!("/api/v1/call-queues/{qid}/entries/{e1_id}/callback"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "callback_number": "+16175550199" })),
    );
    assert_eq!(status, 200);
    assert_eq!(cb["state"], "CallbackRequested");
    assert_eq!(cb["callback_number"], "+16175550199");
    assert_eq!(cb["callback_state"], "requested_not_placed", "no callback call is placed by this service");
    assert_eq!(cb["media_seam"], "not_wired");
    // The remaining caller is now first.
    let e2_id = e2["id"].as_str().unwrap();
    let (_, p) = request(&addr, "GET", &format!("/api/v1/call-queues/{qid}/entries/{e2_id}/position?tenant={TENANT_A}&at_unix=300"), Some(TOKEN), None);
    assert_eq!(p["position"], 1);
    // A second callback on the same entry is a typed 409.
    let (status, body) = request(
        &addr, "POST", &format!("/api/v1/call-queues/{qid}/entries/{e1_id}/callback"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "callback_number": "+16175550199" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn queue_records_carry_media_seam_not_wired() {
    let (addr, store) = start("cm5seam");
    let (_, q) = create_queue(&addr, TENANT_A, "Rotating");
    let qid = q["id"].as_str().unwrap().to_string();
    assert_eq!(q["media_seam"], "not_wired");
    assert_eq!(q["prompt_playback_seam"], "not_wired");
    set_state(&addr, &qid, "ana", true, Some(0));
    let (_, states) = request(&addr, "GET", &format!("/api/v1/call-queues/{qid}/member-states?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(states[0]["media_seam"], "not_wired");
    assert_eq!(states[0]["presence_source"], "reported_state_not_live_presence");
    let (_, e) = enqueue(&addr, &qid, "+1001", 100);
    assert_eq!(e["media_seam"], "not_wired");
    let (_, plan) = ring_plan(&addr, &qid, 1000);
    assert_eq!(plan["media_seam"], "not_wired");
    assert_eq!(plan["execution"], "decision_only_not_executed");
    let eid = e["id"].as_str().unwrap();
    let (_, p) = request(&addr, "GET", &format!("/api/v1/call-queues/{qid}/entries/{eid}/position?tenant={TENANT_A}&at_unix=200"), Some(TOKEN), None);
    assert_eq!(p["media_seam"], "not_wired");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm5_routes_require_auth() {
    let (addr, store) = start("cm5auth");
    for (method, path, body) in [
        ("POST", "/api/v1/call-queues".to_string(), Some(queue_body(TENANT_A, "Simultaneous"))),
        ("GET", format!("/api/v1/call-queues?tenant={TENANT_A}"), None),
        ("POST", "/api/v1/call-queues/queue-1/ring-plan".to_string(), Some(json!({ "tenant": TENANT_A }))),
        ("POST", "/api/v1/call-queues/queue-1/entries".to_string(), Some(json!({ "tenant": TENANT_A, "caller": "+1" }))),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let _ = std::fs::remove_file(&store);
}
