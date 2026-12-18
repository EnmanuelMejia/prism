//! Lane L-100 integration tests for `il-telephony-service`: CM-25
//! comms admin console surface over in-process HTTP, in the
//! `cm29_flow` style. Spec row CM-25 as written: "**Comms admin
//! console**: users, devices, call flows, per-user feature
//! toggles, per-site settings" — "Delivered inside the org
//! plane's admin console (G-O1, E-1) with comms-specific
//! surfaces; the personal tenant uses the same console in
//! single-admin mode". Every assertion checks the honesty
//! bounds: NO UI is claimed (`ui_seam` names the org plane),
//! read models aggregate the EXISTING stores only, CM-2
//! attendant flows are pointers naming
//! `il-receptionist-service` (never rebuilt or verified here),
//! unreported devices are never read as present, toggles are
//! data over a closed vocabulary, and single-admin mode is
//! posture only (`auth_model_changed: false`).

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane100-test-token";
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

fn seed_rule(addr: &str, tenant: &str, user: &str) {
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/answering-rules",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant, "user_id": user, "name": "follow-me", "priority": 10,
            "caller_match": { "type": "Any" },
            "action": { "type": "ForwardTo", "address": "+14075550199" }
        })),
    );
    assert_eq!(status, 201);
}

fn seed_queue(addr: &str, tenant: &str) -> String {
    let (status, q) = request(
        addr,
        "POST",
        "/api/v1/call-queues",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant, "name": "Support",
            "members": [{ "member_id": "user-a", "address": "1001" }],
            "ring_strategy": "Simultaneous", "average_handle_time_secs": 120,
            "max_wait_secs": 60, "overflow": { "type": "Reject" }
        })),
    );
    assert_eq!(status, 201);
    q["id"].as_str().unwrap().to_string()
}

fn seed_site_with_attendant(addr: &str, tenant: &str) -> String {
    let (status, site) = request(
        addr,
        "POST",
        "/api/v1/sites",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant, "name": "HQ", "code": "ORL",
            "attendant_ref": "attendant-main"
        })),
    );
    assert_eq!(status, 201);
    site["id"].as_str().unwrap().to_string()
}

fn effective(addr: &str, tenant: &str, user: &str) -> Value {
    let (status, body) = request(
        addr,
        "GET",
        &format!("/api/v1/console/effective-features?tenant={tenant}&user={user}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    body
}

fn feature_of<'a>(eff: &'a Value, name: &str) -> &'a Value {
    eff["features"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["feature"] == name)
        .unwrap()
}

#[test]
fn overview_aggregates_seeded_records_with_honest_seams() {
    let (addr, _store) = start("cm25overview");
    seed_rule(&addr, TENANT_A, "user-a");
    let qid = seed_queue(&addr, TENANT_A);
    seed_site_with_attendant(&addr, TENANT_A);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/extension-states",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "extension": "1001", "state": "idle" })),
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({
            "did": "+14075550100", "tenant": TENANT_A, "carrier": "Telnyx",
            "kind": "Voice", "assignee": "user-a"
        })),
    );
    assert_eq!(status, 201);

    let (status, ov) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/overview?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    // The console itself is the org plane's — no UI claimed here.
    assert_eq!(ov["console_ref"], "CM-25");
    assert_eq!(ov["console_plane"], "org_plane_admin_console");
    assert_eq!(ov["console_plane_refs"], json!(["G-O1", "E-1"]));
    assert_eq!(ov["ui_seam"], "not_wired_in_this_service");
    assert_eq!(ov["freshness"], "snapshot_from_stored_records");
    assert_eq!(ov["counts"]["users"], 1);
    assert_eq!(ov["counts"]["answering_rules"], 1);
    assert_eq!(ov["counts"]["queues"], 1);
    assert_eq!(ov["counts"]["sites"], 1);
    assert_eq!(ov["counts"]["numbers"], 1);
    assert_eq!(ov["counts"]["attendant_refs"], 1);
    // The seeded user is known from three stores at once.
    let user = &ov["users"][0];
    assert_eq!(user["user_id"], "user-a");
    assert_eq!(user["answering_rule_count"], 1);
    assert_eq!(user["dids"], json!(["+14075550100"]));
    assert_eq!(user["queue_ids"], json!([qid]));
    assert_eq!(user["extensions"], json!(["1001"]));
    // Device 1001 carries its reported state.
    let dev = ov["devices"].as_array().unwrap().iter().find(|d| d["extension"] == "1001").unwrap();
    assert_eq!(dev["reported_state"], "Idle");
    // The queue flow summary is this service's own (CM-5).
    assert_eq!(ov["call_flows"]["queues"][0]["owning_service"], "il-telephony-service");
    assert_eq!(ov["call_flows"]["queues"][0]["owning_row"], "CM-5");
    // Default console mode until a record says otherwise.
    assert_eq!(ov["console_mode"]["mode"], "multi_admin");
    assert_eq!(ov["console_mode"]["is_default"], true);
    // Feature posture starts at suite defaults.
    assert_eq!(ov["features"]["tenant_defaults_is_default"], true);
    assert_eq!(ov["features"]["override_count"], 0);
    assert_eq!(ov["features"]["vocabulary"].as_array().unwrap().len(), 10);
}

#[test]
fn users_and_devices_read_models_and_tenant_isolation() {
    let (addr, _store) = start("cm25users");
    seed_rule(&addr, TENANT_A, "user-a");
    seed_queue(&addr, TENANT_A);
    seed_rule(&addr, TENANT_B, "user-b");

    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/users?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["user_store"], "none_read_model_over_existing_stores");
    let users = body["users"].as_array().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["user_id"], "user-a");
    // Queue membership is one of the knowing stores.
    assert!(users[0]["known_from"].as_array().unwrap().iter().any(|v| v == "queue_membership"));

    // Tenant B sees only its own user.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/users?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let users = body["users"].as_array().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["user_id"], "user-b");

    // Devices: 1001 is known from the queue address but has NO
    // reported state — it must read as unreported, never present.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/devices?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let devs = body["devices"].as_array().unwrap();
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0]["extension"], "1001");
    assert!(devs[0]["reported_state"].is_null());
    assert_eq!(devs[0]["presence_source"], "unreported");

    // Missing tenant is a typed 400; missing auth is a 401.
    let (status, body) = request(&addr, "GET", "/api/v1/console/users", Some(TOKEN), None);
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/users?tenant={TENANT_A}"),
        None,
        None,
    );
    assert_eq!(status, 401);
}

#[test]
fn call_flows_name_the_receptionist_pointer_honestly() {
    let (addr, _store) = start("cm25flows");
    seed_rule(&addr, TENANT_A, "user-a");
    seed_queue(&addr, TENANT_A);
    seed_site_with_attendant(&addr, TENANT_A);

    let (status, flows) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/call-flows?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(flows["console_ref"], "CM-25");
    assert_eq!(flows["answering_rules"][0]["owning_row"], "CM-3");
    assert_eq!(flows["queues"][0]["member_count"], 1);
    // The attendant flow is a POINTER: owning service named,
    // existence never claimed verified, nothing rebuilt here.
    let att = &flows["attendant_flows"][0];
    assert_eq!(att["attendant_ref"], "attendant-main");
    assert_eq!(att["owning_service"], "il-receptionist-service");
    assert_eq!(att["owning_row"], "CM-2");
    assert_eq!(att["existence"], "not_verified_external_registry");
    assert_eq!(att["pointer_only"], true);
    assert_eq!(flows["attendant_seam"]["owning_service"], "il-receptionist-service");
    assert_eq!(flows["attendant_seam"]["seam"], "external_ref_only");

    // Per-site settings surface carries the CM-24 record.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/sites?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["settings_source"], "CM-24");
    assert_eq!(body["sites"][0]["name"], "HQ");
    assert_eq!(body["sites"][0]["attendant_ref"], "attendant-main");
    assert_eq!(body["sites"][0]["assignment_count"], 0);
}

#[test]
fn feature_toggles_crud_and_effective_derivation() {
    let (addr, _store) = start("cm25toggles");
    // Suite default: everything enabled, sourced as such.
    let eff = effective(&addr, TENANT_A, "user-a");
    assert_eq!(feature_of(&eff, "voicemail")["enabled"], true);
    assert_eq!(feature_of(&eff, "voicemail")["source"], "suite_default");
    assert_eq!(eff["features"].as_array().unwrap().len(), 10);

    // Tenant defaults: voicemail + paging off for the tenant.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/console/feature-defaults",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A,
            "features": [
                { "feature": "voicemail", "enabled": false },
                { "feature": "paging", "enabled": false }
            ]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(body["features"]["voicemail"], false);
    let eff = effective(&addr, TENANT_A, "user-a");
    assert_eq!(feature_of(&eff, "voicemail")["enabled"], false);
    assert_eq!(feature_of(&eff, "voicemail")["source"], "tenant_default");
    assert_eq!(feature_of(&eff, "conferencing")["source"], "suite_default");

    // Per-user override re-enables voicemail for user-a only.
    let (status, ov) = request(
        &addr,
        "POST",
        "/api/v1/console/feature-overrides",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "user_id": "user-a",
            "feature": "voicemail", "enabled": true
        })),
    );
    assert_eq!(status, 201);
    let oid = ov["id"].as_str().unwrap().to_string();
    let eff = effective(&addr, TENANT_A, "user-a");
    assert_eq!(feature_of(&eff, "voicemail")["enabled"], true);
    assert_eq!(feature_of(&eff, "voicemail")["source"], "user_override");
    // user-b still follows the tenant default.
    let eff_b = effective(&addr, TENANT_A, "user-b");
    assert_eq!(feature_of(&eff_b, "voicemail")["enabled"], false);
    assert_eq!(feature_of(&eff_b, "voicemail")["source"], "tenant_default");

    // Upsert on the same user+feature replaces (200, same id).
    let (status, ov2) = request(
        &addr,
        "POST",
        "/api/v1/console/feature-overrides",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "user_id": "user-a",
            "feature": "voicemail", "enabled": false
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(ov2["id"], oid);
    let eff = effective(&addr, TENANT_A, "user-a");
    assert_eq!(feature_of(&eff, "voicemail")["enabled"], false);

    // The toggled user now appears in the console user model,
    // known from the override store.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/users?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert!(body["users"].as_array().unwrap().iter().any(|u| {
        u["user_id"] == "user-a"
            && u["known_from"].as_array().unwrap().iter().any(|v| v == "feature_override")
    }));

    // Deleting the override restores the tenant-default value.
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/console/feature-overrides/{oid}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["deleted"], true);
    let eff = effective(&addr, TENANT_A, "user-a");
    assert_eq!(feature_of(&eff, "voicemail")["enabled"], false);
    assert_eq!(feature_of(&eff, "voicemail")["source"], "tenant_default");
}

#[test]
fn feature_toggles_reject_unknown_features_and_stay_tenant_scoped() {
    let (addr, _store) = start("cm25scope");
    // Unknown feature: typed 400 with the closed vocabulary.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/console/feature-overrides",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "user_id": "user-a",
            "feature": "video_meetings", "enabled": true
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_feature");
    assert_eq!(body["vocabulary"].as_array().unwrap().len(), 10);
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/console/feature-defaults",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A,
            "features": [{ "feature": "holograms", "enabled": true }]
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_feature");

    // An override created under tenant A is invisible to B:
    // get/delete under B are typed 404s, and B's effective
    // features ignore A's defaults entirely.
    let (status, ov) = request(
        &addr,
        "POST",
        "/api/v1/console/feature-overrides",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "user_id": "user-a",
            "feature": "paging", "enabled": false
        })),
    );
    assert_eq!(status, 201);
    let oid = ov["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/feature-overrides/{oid}?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/console/feature-overrides/{oid}?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/feature-overrides?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["overrides"].as_array().unwrap().len(), 0);
    let eff_b = effective(&addr, TENANT_B, "user-a");
    assert_eq!(feature_of(&eff_b, "paging")["enabled"], true);
    assert_eq!(feature_of(&eff_b, "paging")["source"], "suite_default");

    // Mutations require auth.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/console/feature-overrides",
        None,
        Some(&json!({
            "tenant": TENANT_A, "user_id": "user-a",
            "feature": "paging", "enabled": false
        })),
    );
    assert_eq!(status, 401);
}

#[test]
fn console_mode_is_posture_only_single_admin() {
    let (addr, _store) = start("cm25mode");
    // Default posture: multi_admin, stamped default + posture-only.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/mode?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "multi_admin");
    assert_eq!(body["is_default"], true);
    assert_eq!(body["posture_only"], true);
    assert_eq!(body["auth_model_changed"], false);

    // The personal tenant records single-admin mode.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/console/mode",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_B, "mode": "single_admin" })),
    );
    assert_eq!(status, 201);
    assert_eq!(body["mode"], "single_admin");
    assert_eq!(body["posture_only"], true);
    assert_eq!(body["auth_model_changed"], false);
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/mode?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "single_admin");
    assert_eq!(body["is_default"], false);

    // The overview reports the same posture; tenant A is
    // untouched (still the multi_admin default).
    let (status, ov) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/overview?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(ov["console_mode"]["mode"], "single_admin");
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/console/mode?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "multi_admin");

    // Unknown modes are typed 400s; upsert replaces (200).
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/console/mode",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_B, "mode": "owner_only" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_console_mode");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/console/mode",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_B, "mode": "multi_admin" })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "multi_admin");
}

#[test]
fn console_mutations_append_cm29_audit_records() {
    let (addr, _store) = start("cm25audit");
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/console/mode",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "mode": "single_admin" })),
    );
    assert_eq!(status, 201);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/console/feature-overrides",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "user_id": "user-a",
            "feature": "intercom", "enabled": false
        })),
    );
    assert_eq!(status, 201);
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/audit-log?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let entries = body["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["resource_kind"] == "console_mode" && e["action"] == "created"));
    assert!(entries.iter().any(|e| e["resource_kind"] == "feature_override" && e["action"] == "created"));
}
