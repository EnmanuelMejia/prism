//! Lane L-94 integration tests for `il-telephony-service`: CM-27
//! live monitoring over in-process HTTP, in the `cm24_flow` style.
//! Spec row CM-27 as written: "**Live monitoring**: queue
//! wallboards, supervisor call monitor / whisper / barge,
//! device-status alerts" — "Comms core live-state feed to the
//! console (CM-25); monitor modes are policy-gated per tenant".
//! CM-25 (the console) is a separate row: this file pins the
//! FEED, not a UI. Every assertion checks the honesty stamps:
//! `transport_seam` / `media_seam` / `delivery_seam` are
//! "not_wired", the feed is a snapshot from stored records, and
//! no monitor record ever claims audio was heard, whispered,
//! or joined.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane94-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";
const AT: i64 = 1_794_823_200;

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

fn create_queue(addr: &str, tenant: &str, name: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/call-queues",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant,
            "name": name,
            "members": [
                { "member_id": "user-a", "address": "1001" },
                { "member_id": "user-b", "address": "1002" }
            ],
            "ring_strategy": "Simultaneous",
            "average_handle_time_secs": 120,
            "overflow": { "type": "Reject" }
        })),
    )
}

fn set_member_state(addr: &str, tenant: &str, queue_id: &str, member: &str, available: bool) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/call-queues/{queue_id}/member-state"),
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "member_id": member, "available": available })),
    )
}

fn enqueue(addr: &str, tenant: &str, queue_id: &str, caller: &str, call_id: Option<&str>) -> (u16, Value) {
    let mut body = json!({ "tenant": tenant, "caller": caller });
    if let Some(c) = call_id {
        body["call_id"] = json!(c);
    }
    request(addr, "POST", &format!("/api/v1/call-queues/{queue_id}/entries"), Some(TOKEN), Some(&body))
}

fn create_call(addr: &str, tenant: &str, state: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/anchored-calls",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant, "caller": "+14075550100", "callee": "1001",
            "endpoint": "1001", "address": "1001", "state": state
        })),
    )
}

fn set_extension(addr: &str, tenant: &str, ext: &str, state: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/extension-states",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "extension": ext, "state": state })),
    )
}

fn set_policy(addr: &str, tenant: &str, monitor: bool, whisper: bool, barge: bool, sups: Value) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/monitoring-policies",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant, "monitor_enabled": monitor, "whisper_enabled": whisper,
            "barge_enabled": barge, "allowed_supervisors": sups
        })),
    )
}

fn create_session(addr: &str, tenant: &str, call_id: &str, sup: &str, mode: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/monitor-sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "call_id": call_id, "supervisor_id": sup, "mode": mode })),
    )
}

#[test]
fn wallboard_derivation_from_seeded_records() {
    let (addr, _store) = start("cm27wall");
    let (status, queue) = create_queue(&addr, TENANT_A, "Support");
    assert_eq!(status, 201);
    let qid = queue["id"].as_str().unwrap().to_string();
    assert_eq!(set_member_state(&addr, TENANT_A, &qid, "user-a", true).0, 200);
    // user-b reports unavailable for queue duty.
    assert_eq!(set_member_state(&addr, TENANT_A, &qid, "user-b", false).0, 200);
    let (status, call) = create_call(&addr, TENANT_A, "active");
    assert_eq!(status, 201);
    let call_id = call["id"].as_str().unwrap().to_string();
    assert_eq!(enqueue(&addr, TENANT_A, &qid, "caller-1", Some(&call_id)).0, 201);
    assert_eq!(enqueue(&addr, TENANT_A, &qid, "caller-2", None).0, 201);

    let (status, boards) = request(
        &addr,
        "GET",
        &format!("/api/v1/live-wallboards?tenant={TENANT_A}&at={AT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(boards["freshness"], "snapshot_from_stored_records");
    assert_eq!(boards["transport_seam"], "not_wired");
    let list = boards["wallboards"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    let b = &list[0];
    assert_eq!(b["queue_id"], qid);
    assert_eq!(b["queue_name"], "Support");
    assert_eq!(b["waiting_count"], 2);
    assert_eq!(b["available_member_count"], 1);
    assert_eq!(b["total_member_count"], 2);
    assert_eq!(b["linked_active_call_count"], 1);
    assert_eq!(b["waiting"][0]["caller"], "caller-1");
    assert_eq!(b["waiting"][0]["position"], 1);
    assert_eq!(b["waiting"][1]["position"], 2);
    // Estimated wait is the CM-5 pure estimator over stated
    // queue data: position 2 with AHT 120 and 1 available = 120.
    assert_eq!(b["waiting"][1]["estimated_wait_secs"], 120);
    assert_eq!(b["media_seam"], "not_wired");

    // The single-queue read agrees.
    let (status, one) = request(
        &addr,
        "GET",
        &format!("/api/v1/live-wallboards/{qid}?tenant={TENANT_A}&at={AT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(one["waiting_count"], 2);
    let (status, err) = request(
        &addr,
        "GET",
        &format!("/api/v1/live-wallboards/queue-999?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(err["code"], "queue_not_found");
}

#[test]
fn live_feed_is_a_snapshot_over_tenant_records() {
    let (addr, _store) = start("cm27feed");
    let (_, queue) = create_queue(&addr, TENANT_A, "Support");
    let qid = queue["id"].as_str().unwrap().to_string();
    assert_eq!(enqueue(&addr, TENANT_A, &qid, "caller-1", None).0, 201);
    let (_, call) = create_call(&addr, TENANT_A, "active");
    let _call_id = call["id"].as_str().unwrap().to_string();
    assert_eq!(set_extension(&addr, TENANT_A, "1001", "InCall").0, 200);
    assert_eq!(set_extension(&addr, TENANT_A, "1009", "offline").0, 200);
    // Materialize the device alert so the feed carries it.
    let (status, derived) = request(
        &addr,
        "POST",
        "/api/v1/device-alerts/derive",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(derived["created_count"], 1);

    let (status, feed) = request(
        &addr,
        "GET",
        &format!("/api/v1/live-feed?tenant={TENANT_A}&at={AT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(feed["feed_kind"], "live_state_snapshot");
    assert_eq!(feed["console_ref"], "CM-25");
    assert_eq!(feed["freshness"], "snapshot_from_stored_records");
    assert_eq!(feed["transport_seam"], "not_wired");
    assert_eq!(feed["generated_at"], AT);
    assert_eq!(feed["wallboards"].as_array().unwrap().len(), 1);
    assert_eq!(feed["wallboards"][0]["waiting_count"], 1);
    assert_eq!(feed["calls_by_state"]["Active"], 1);
    assert_eq!(feed["calls_by_state"]["Ended"], 0);
    assert_eq!(feed["active_calls"].as_array().unwrap().len(), 1);
    assert_eq!(feed["extension_states"].as_array().unwrap().len(), 2);
    assert_eq!(feed["device_alerts"].as_array().unwrap().len(), 1);
    assert_eq!(feed["device_alerts"][0]["extension"], "1009");
    // No policy stored yet: the feed shows the all-disabled default.
    assert_eq!(feed["monitoring_policy"]["is_default"], true);
    assert_eq!(feed["monitoring_policy"]["monitor_enabled"], false);
    assert_eq!(feed["active_monitor_sessions"].as_array().unwrap().len(), 0);
}

#[test]
fn tenant_isolation_and_auth() {
    let (addr, _store) = start("cm27iso");
    let (_, queue) = create_queue(&addr, TENANT_A, "Support");
    let qid = queue["id"].as_str().unwrap().to_string();
    assert_eq!(enqueue(&addr, TENANT_A, &qid, "caller-1", None).0, 201);
    assert_eq!(set_policy(&addr, TENANT_A, true, false, false, json!([])).0, 201);
    assert_eq!(set_extension(&addr, TENANT_A, "1009", "offline").0, 200);
    assert_eq!(
        request(&addr, "POST", "/api/v1/device-alerts/derive", Some(TOKEN), Some(&json!({ "tenant": TENANT_A }))).0,
        200
    );
    // Tenant B sees none of A's feed, wallboards, policy, or alerts.
    let (status, feed) = request(&addr, "GET", &format!("/api/v1/live-feed?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(feed["wallboards"].as_array().unwrap().len(), 0);
    assert_eq!(feed["device_alerts"].as_array().unwrap().len(), 0);
    assert_eq!(feed["monitoring_policy"]["monitor_enabled"], false);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/live-wallboards/{qid}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, alerts) = request(&addr, "GET", &format!("/api/v1/device-alerts?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(alerts.as_array().unwrap().len(), 0);
    // Missing tenant is a typed 400; no/bad token is 401.
    let (status, err) = request(&addr, "GET", "/api/v1/live-feed", Some(TOKEN), None);
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_request");
    let (status, _) = request(&addr, "GET", &format!("/api/v1/live-feed?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/live-wallboards?tenant={TENANT_A}"), Some("wrong"), None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "POST", "/api/v1/monitor-sessions", None, Some(&json!({
        "tenant": TENANT_A, "call_id": "call-1", "supervisor_id": "sup-1", "mode": "monitor"
    })));
    assert_eq!(status, 401);
}

#[test]
fn policy_gating_disabled_mode_and_supervisor() {
    let (addr, _store) = start("cm27gate");
    let (_, call) = create_call(&addr, TENANT_A, "active");
    let call_id = call["id"].as_str().unwrap().to_string();
    // No policy at all: every mode is disabled — typed 403.
    let (status, err) = create_session(&addr, TENANT_A, &call_id, "sup-1", "monitor");
    assert_eq!(status, 403);
    assert_eq!(err["code"], "monitor_mode_disabled");
    // Policy enables monitor only, for sup-1 only.
    let (status, policy) = set_policy(&addr, TENANT_A, true, false, false, json!(["sup-1"]));
    assert_eq!(status, 201);
    assert_eq!(policy["monitor_enabled"], true);
    assert_eq!(policy["whisper_enabled"], false);
    assert_eq!(policy["is_default"], false);
    assert_eq!(policy["media_seam"], "not_wired");
    // Disabled modes are typed errors even for sup-1.
    for mode in ["whisper", "barge"] {
        let (status, err) = create_session(&addr, TENANT_A, &call_id, "sup-1", mode);
        assert_eq!(status, 403, "{mode}");
        assert_eq!(err["code"], "monitor_mode_disabled", "{mode}");
    }
    // Enabled mode, unlisted supervisor: the other typed error.
    let (status, err) = create_session(&addr, TENANT_A, &call_id, "sup-2", "monitor");
    assert_eq!(status, 403);
    assert_eq!(err["code"], "supervisor_not_allowed");
    // Unknown mode is a typed 400.
    let (status, err) = create_session(&addr, TENANT_A, &call_id, "sup-1", "record");
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_monitor_mode");
    // Updating the policy (200) can enable whisper tenant-wide.
    let (status, policy) = set_policy(&addr, TENANT_A, true, true, false, json!([]));
    assert_eq!(status, 200);
    assert_eq!(policy["whisper_enabled"], true);
    let (status, _) = create_session(&addr, TENANT_A, &call_id, "sup-9", "whisper");
    assert_eq!(status, 201);
    // GET returns the stored policy, not the default.
    let (status, got) = request(&addr, "GET", &format!("/api/v1/monitoring-policies?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(got["is_default"], false);
    // Tenant B still has the all-disabled default.
    let (status, got) = request(&addr, "GET", &format!("/api/v1/monitoring-policies?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(got["is_default"], true);
}

#[test]
fn monitor_session_lifecycle_and_no_media_claims() {
    let (addr, _store) = start("cm27sess");
    assert_eq!(set_policy(&addr, TENANT_A, true, true, true, json!([])).0, 201);
    let (_, call) = create_call(&addr, TENANT_A, "active");
    let call_id = call["id"].as_str().unwrap().to_string();
    // Enabled mode creates a session record with the media
    // seam stamped and every audio claim false.
    let (status, session) = create_session(&addr, TENANT_A, &call_id, "sup-1", "barge");
    assert_eq!(status, 201);
    assert_eq!(session["mode"], "barge");
    assert_eq!(session["state"], "Active");
    assert_eq!(session["call_id"], call_id);
    assert_eq!(session["media_seam"], "not_wired");
    assert_eq!(session["audio_heard"], false);
    assert_eq!(session["whisper_delivered"], false);
    assert_eq!(session["call_joined"], false);
    let sid = session["id"].as_str().unwrap().to_string();

    // List (with call filter) and get agree; tenant B sees none.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/monitor-sessions?tenant={TENANT_A}&call_id={call_id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
    let (status, got) = request(&addr, "GET", &format!("/api/v1/monitor-sessions/{sid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(got["id"], sid);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/monitor-sessions/{sid}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);

    // A nonexistent call and a non-active call are typed errors.
    let (status, err) = create_session(&addr, TENANT_A, "call-999", "sup-1", "monitor");
    assert_eq!(status, 404);
    assert_eq!(err["code"], "call_not_found");
    let (_, ringing) = create_call(&addr, TENANT_A, "ringing");
    let ringing_id = ringing["id"].as_str().unwrap().to_string();
    let (status, err) = create_session(&addr, TENANT_A, &ringing_id, "sup-1", "monitor");
    assert_eq!(status, 409);
    assert_eq!(err["code"], "call_not_active");

    // End is a one-way lifecycle transition.
    let (status, ended) = request(
        &addr,
        "POST",
        &format!("/api/v1/monitor-sessions/{sid}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(ended["state"], "Ended");
    assert!(ended["ended_at"].is_number());
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/monitor-sessions/{sid}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 409);
    assert_eq!(err["code"], "monitor_session_ended");
}

#[test]
fn device_alert_derivation_and_acknowledgement() {
    let (addr, _store) = start("cm27alert");
    assert_eq!(set_extension(&addr, TENANT_A, "1001", "Idle").0, 200);
    assert_eq!(set_extension(&addr, TENANT_A, "1009", "offline").0, 200);
    assert_eq!(set_extension(&addr, TENANT_A, "1010", "Unavailable").0, 200);
    assert_eq!(set_extension(&addr, TENANT_B, "2001", "offline").0, 200);

    // Derivation is pure over reported data: only the two
    // Unavailable devices of tenant A produce alerts.
    let (status, derived) = request(
        &addr,
        "POST",
        "/api/v1/device-alerts/derive",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(derived["created_count"], 2);
    assert_eq!(derived["delivery_seam"], "not_wired");
    assert_eq!(derived["delivery_state"], "not_delivered");
    let created = derived["created"].as_array().unwrap();
    assert!(created.iter().all(|a| a["state"] == "Open"));
    assert!(created.iter().all(|a| a["alert_kind"] == "device_unavailable"));
    assert!(created.iter().all(|a| a["reported_state"] == "Unavailable"));
    // Re-deriving the same reports is idempotent.
    let (status, again) = request(
        &addr,
        "POST",
        "/api/v1/device-alerts/derive",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(again["created_count"], 0);
    assert_eq!(again["existing_count"], 2);

    let (status, alerts) = request(&addr, "GET", &format!("/api/v1/device-alerts?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(alerts.as_array().unwrap().len(), 2);
    let alert_id = alerts[0]["id"].as_str().unwrap().to_string();
    // Tenant B cannot read or acknowledge A's alert.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/device-alerts/{alert_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    // Acknowledgement moves Open -> Acknowledged, once.
    let (status, acked) = request(
        &addr,
        "POST",
        &format!("/api/v1/device-alerts/{alert_id}/acknowledge"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "acknowledged_by": "sup-1" })),
    );
    assert_eq!(status, 200);
    assert_eq!(acked["state"], "Acknowledged");
    assert_eq!(acked["acknowledged_by"], "sup-1");
    assert!(acked["acknowledged_at"].is_number());
    assert_eq!(acked["delivery_state"], "not_delivered");
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/device-alerts/{alert_id}/acknowledge"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 409);
    assert_eq!(err["code"], "alert_already_acknowledged");
    // The state filter separates open from acknowledged.
    let (status, open) = request(&addr, "GET", &format!("/api/v1/device-alerts?tenant={TENANT_A}&state=Open"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(open.as_array().unwrap().len(), 1);
    // A device that recovers and is reported offline again at
    // a new instant derives a NEW alert (new source instant).
    // Reported instants are second-resolution, so cross a
    // second boundary before the new report.
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert_eq!(set_extension(&addr, TENANT_A, "1009", "Idle").0, 200);
    assert_eq!(set_extension(&addr, TENANT_A, "1009", "offline").0, 200);
    let (status, derived) = request(
        &addr,
        "POST",
        "/api/v1/device-alerts/derive",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(derived["created_count"], 1);
}
