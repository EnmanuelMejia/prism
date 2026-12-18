//! Lane L-46 integration tests for `il-telephony-service`, in the
//! `api_flow` / `cm3_cm4_flow` style, over in-process HTTP.
//!
//! ROW-vs-BRIEF MISMATCH (flagged in the lane report and lib docs):
//! this file keeps the brief's `cm13_cm16` name for traceability,
//! but spec row CM-13 as written is *team messaging* and CM-16 as
//! written is a *video-meetings pointer* (no build duplicated).
//! The functionality built and tested here is spec row **CM-8**
//! (call recording) and spec row **CM-30** (E911), as written.
//!
//! Honesty assertions throughout: every recording session carries
//! `media_seam: "not_wired"` and `capture_state: "not_captured"`,
//! with null duration / storage ref / audio artifact — no audio
//! exists. The E911 dispatchable read reports
//! `emergency_call_placed: false` — no emergency call is placed
//! or simulated. Retention returns a plan, never a deletion.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane46-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";
const DID_A: &str = "+14075550300";
const DID_B: &str = "+14075550301";
/// Percent-encoded forms for query strings (a raw `+` is a space there).
const DID_A_Q: &str = "%2B14075550300";
const DID_B_Q: &str = "%2B14075550301";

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

fn did_policy(tenant: &str, did: &str, mode: &str, retention_days: u32) -> Value {
    json!({
        "tenant": tenant,
        "scope_kind": "did",
        "scope_id": did,
        "did": did,
        "mode": mode,
        "consent_announcement": true,
        "retention_days": retention_days,
        "storage_class": "garage-standard",
        "storage_ref": format!("recordings/{tenant}")
    })
}

fn create_active_call(addr: &str, tenant: &str) -> String {
    let (status, call) = request(
        addr,
        "POST",
        "/api/v1/anchored-calls",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant,
            "caller": "+16175550199",
            "callee": DID_A,
            "endpoint": "desk",
            "address": "addr-desk",
            "state": "active"
        })),
    );
    assert_eq!(status, 201);
    call["id"].as_str().unwrap().to_string()
}

fn start_session(addr: &str, tenant: &str, call_id: &str, did: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/recording-sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "call_id": call_id, "did": did })),
    )
}

#[test]
fn recording_policy_crud_and_tenant_isolation() {
    let (addr, store) = start("recpol");
    let (status, policy) =
        request(&addr, "POST", "/api/v1/recording-policies", Some(TOKEN), Some(&did_policy(TENANT_A, DID_A, "always", 90)));
    assert_eq!(status, 201);
    let pid = policy["id"].as_str().unwrap().to_string();
    assert!(pid.starts_with("rec-policy-"));
    assert_eq!(policy["mode"], "always");
    assert_eq!(policy["consent_announcement"], true);
    assert_eq!(policy["retention_days"], 90);
    assert_eq!(policy["media_seam"], "not_wired");

    // Same DID under another tenant is a distinct policy; lists isolate.
    let (status, _) =
        request(&addr, "POST", "/api/v1/recording-policies", Some(TOKEN), Some(&did_policy(TENANT_B, DID_A, "never", 7)));
    assert_eq!(status, 201);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/recording-policies?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1, "tenant A's list holds only tenant A's policy");

    // Cross-tenant GET is a typed 404.
    let (status, body) =
        request(&addr, "GET", &format!("/api/v1/recording-policies/{pid}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "policy_not_found");

    // Update: mode + retention change in place.
    let mut upd = did_policy(TENANT_A, DID_A, "on_demand", 30);
    upd["consent_announcement"] = json!(false);
    let (status, policy) = request(&addr, "PUT", &format!("/api/v1/recording-policies/{pid}"), Some(TOKEN), Some(&upd));
    assert_eq!(status, 200);
    assert_eq!(policy["mode"], "on_demand");
    assert_eq!(policy["retention_days"], 30);
    assert_eq!(policy["consent_announcement"], false);

    // Invalid policies are rejected typed.
    let (status, body) =
        request(&addr, "POST", "/api/v1/recording-policies", Some(TOKEN), Some(&did_policy(TENANT_A, DID_B, "sometimes", 90)));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_recording_policy");
    assert!(body["details"].as_array().unwrap().iter().any(|d| d == "bad_mode"));

    // Delete is tenant-scoped.
    let (status, _) =
        request(&addr, "DELETE", &format!("/api/v1/recording-policies/{pid}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, _) =
        request(&addr, "DELETE", &format!("/api/v1/recording-policies/{pid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) =
        request(&addr, "GET", &format!("/api/v1/recording-policies/{pid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn recording_session_never_claims_captured_audio_without_seam() {
    let (addr, store) = start("recsess");
    let (status, _) =
        request(&addr, "POST", "/api/v1/recording-policies", Some(TOKEN), Some(&did_policy(TENANT_A, DID_A, "always", 90)));
    assert_eq!(status, 201);
    let call_id = create_active_call(&addr, TENANT_A);

    // A session for an unknown call is a typed 404.
    let (status, body) = start_session(&addr, TENANT_A, "call-999", DID_A);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "call_not_found");

    let (status, sess) = start_session(&addr, TENANT_A, &call_id, DID_A);
    assert_eq!(status, 201);
    assert_eq!(sess["session_state"], "open");
    assert_eq!(sess["capture_state"], "not_captured");
    assert_eq!(sess["media_seam"], "not_wired");
    assert_eq!(sess["duration_secs"], Value::Null, "no duration is fabricated");
    assert_eq!(sess["storage_ref"], Value::Null, "nothing was written to storage");
    assert_eq!(sess["audio_artifact"], Value::Null, "no audio artifact exists");
    assert_eq!(sess["consent_announcement"], true, "the Q-43 policy flag is snapshotted");
    let sid = sess["id"].as_str().unwrap().to_string();

    // A second open session for the same call is a typed 409.
    let (status, _) = start_session(&addr, TENANT_A, &call_id, DID_A);
    assert_eq!(status, 409);

    // Stop closes the control plane only — capture stays not_captured.
    let (status, sess) = request(
        &addr,
        "POST",
        &format!("/api/v1/recording-sessions/{sid}/stop"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(sess["session_state"], "closed");
    assert!(sess["stopped_at"].as_i64().is_some());
    assert_eq!(sess["capture_state"], "not_captured");
    assert_eq!(sess["duration_secs"], Value::Null);
    assert_eq!(sess["audio_artifact"], Value::Null);

    // A second stop is a typed 409.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/recording-sessions/{sid}/stop"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");

    // A "never" policy refuses session start typed 403.
    let (status, _) =
        request(&addr, "POST", "/api/v1/recording-policies", Some(TOKEN), Some(&did_policy(TENANT_A, DID_B, "never", 90)));
    assert_eq!(status, 201);
    let call2 = create_active_call(&addr, TENANT_A);
    let (status, body) = start_session(&addr, TENANT_A, &call2, DID_B);
    assert_eq!(status, 403);
    assert_eq!(body["code"], "recording_not_permitted");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn retention_plan_marks_only_expired() {
    let (addr, store) = start("recplan");
    // DID_A: 1-day retention. DID_B: ~10-year retention.
    let (status, _) =
        request(&addr, "POST", "/api/v1/recording-policies", Some(TOKEN), Some(&did_policy(TENANT_A, DID_A, "always", 1)));
    assert_eq!(status, 201);
    let (status, _) =
        request(&addr, "POST", "/api/v1/recording-policies", Some(TOKEN), Some(&did_policy(TENANT_A, DID_B, "always", 3650)));
    assert_eq!(status, 201);

    let call_a = create_active_call(&addr, TENANT_A);
    let (status, sess_a) = start_session(&addr, TENANT_A, &call_a, DID_A);
    assert_eq!(status, 201);
    let sid_a = sess_a["id"].as_str().unwrap().to_string();
    let started_a = sess_a["started_at"].as_i64().unwrap();
    let call_b = create_active_call(&addr, TENANT_A);
    let (status, sess_b) = start_session(&addr, TENANT_A, &call_b, DID_B);
    assert_eq!(status, 201);
    let sid_b = sess_b["id"].as_str().unwrap().to_string();

    // Evaluate two days after start: only the 1-day session expires.
    let (status, plan) = request(
        &addr,
        "POST",
        "/api/v1/recording-retention/plan",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "at_unix": started_a + 2 * 86_400 })),
    );
    assert_eq!(status, 200);
    assert_eq!(plan["expired_count"], 1);
    assert_eq!(plan["kept_count"], 1);
    let expired = plan["expired"].as_array().unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0]["session_id"], sid_a.as_str());
    assert_ne!(expired[0]["session_id"], sid_b.as_str());
    // A plan, never an execution.
    assert_eq!(plan["deletion"], "not_executed");
    assert_eq!(plan["object_store_seam"], "not_wired");

    // Both sessions still exist afterwards — nothing was deleted.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/recording-sessions?tenant={TENANT_A}&role=admin"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 2);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn recording_access_requires_tenant_and_role() {
    let (addr, store) = start("recaccess");
    let (status, _) =
        request(&addr, "POST", "/api/v1/recording-policies", Some(TOKEN), Some(&did_policy(TENANT_A, DID_A, "on_demand", 90)));
    assert_eq!(status, 201);
    let call_id = create_active_call(&addr, TENANT_A);
    let (status, sess) = start_session(&addr, TENANT_A, &call_id, DID_A);
    assert_eq!(status, 201);
    let sid = sess["id"].as_str().unwrap().to_string();

    // No role, and a plain member role, are both refused typed 403.
    for path in [
        format!("/api/v1/recording-sessions?tenant={TENANT_A}"),
        format!("/api/v1/recording-sessions?tenant={TENANT_A}&role=member"),
        format!("/api/v1/recording-sessions/{sid}?tenant={TENANT_A}&role=member"),
    ] {
        let (status, body) = request(&addr, "GET", &path, Some(TOKEN), None);
        assert_eq!(status, 403, "GET {path}");
        assert_eq!(body["code"], "recording_access_denied");
    }
    // A permitted role inside the owning tenant succeeds.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/recording-sessions?tenant={TENANT_A}&role=supervisor"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Tenant isolation holds even for a permitted role: tenant B
    // sees an empty list and a 404 for tenant A's session.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/recording-sessions?tenant={TENANT_B}&role=admin"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/recording-sessions/{sid}?tenant={TENANT_B}&role=admin"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "recording_not_found");

    // Playback: member role refused; admin gets the seam response —
    // typed not-wired, no audio, ever.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/recording-sessions/{sid}/playback"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "role": "member" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "recording_access_denied");
    let (status, play) = request(
        &addr,
        "POST",
        &format!("/api/v1/recording-sessions/{sid}/playback"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "role": "admin" })),
    );
    assert_eq!(status, 200);
    assert_eq!(play["playback_seam"], "not_wired");
    assert_eq!(play["audio_available"], false);
    assert_eq!(play["audio_artifact"], Value::Null);
    // Playback under the wrong tenant is a 404 even with a good role.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/recording-sessions/{sid}/playback"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_B, "role": "admin" })),
    );
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

fn e911_addr(tenant: &str, did: &str, street: &str) -> Value {
    json!({
        "tenant": tenant,
        "did": did,
        "user_id": "enmanuel",
        "device_id": "desk-1",
        "street_address": street,
        "city": "Orlando",
        "state": "FL",
        "postal_code": "32801",
        "country": "US",
        "actor": "lane46-test"
    })
}

#[test]
fn e911_registry_one_current_location_per_did_with_history() {
    let (addr, store) = start("e911one");
    let (status, loc1) =
        request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&e911_addr(TENANT_A, DID_A, "100 Main Street")));
    assert_eq!(status, 201);
    assert_eq!(loc1["status"], "Current");
    assert_eq!(loc1["version"], 1);
    let loc1_id = loc1["id"].as_str().unwrap().to_string();

    // Registering a new location for the same DID supersedes the old.
    let mut second = e911_addr(TENANT_A, DID_A, "200 Pine Avenue");
    second["unit"] = json!("Suite 4");
    let (status, loc2) = request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&second));
    assert_eq!(status, 201);
    assert_eq!(loc2["status"], "Current");
    assert_eq!(loc2["version"], 2);

    // History is retained: both records list, exactly one Current.
    let (status, list) =
        request(&addr, "GET", &format!("/api/v1/e911-locations?tenant={TENANT_A}&did={DID_A_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let items = list.as_array().unwrap();
    assert_eq!(items.len(), 2, "superseded history is retained");
    let currents: Vec<&Value> = items.iter().filter(|l| l["status"] == "Current").collect();
    assert_eq!(currents.len(), 1, "exactly one current location per DID");
    assert_eq!(currents[0]["street_address"], "200 Pine Avenue");
    let old = items.iter().find(|l| l["id"] == loc1_id.as_str()).unwrap();
    assert_eq!(old["status"], "Superseded");
    assert!(old["superseded_at"].as_i64().is_some());

    // The current read agrees.
    let (status, cur) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-locations/current?tenant={TENANT_A}&did={DID_A_Q}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(cur["street_address"], "200 Pine Avenue");

    // Audit trail: registered, superseded, registered — in order.
    let (status, audit) =
        request(&addr, "GET", &format!("/api/v1/e911-audit?tenant={TENANT_A}&did={DID_A_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let actions: Vec<&str> = audit.as_array().unwrap().iter().map(|a| a["action"].as_str().unwrap()).collect();
    assert_eq!(actions, vec!["registered", "superseded", "registered"]);

    // A PUT update also supersedes (history immutable, version 3).
    let (status, loc3) = request(
        &addr,
        "PUT",
        &format!("/api/v1/e911-locations/{}", loc2["id"].as_str().unwrap()),
        Some(TOKEN),
        Some(&e911_addr(TENANT_A, DID_A, "300 Oak Boulevard")),
    );
    assert_eq!(status, 200);
    assert_eq!(loc3["version"], 3);
    assert_eq!(loc3["status"], "Current");
    // Updating the now-superseded record is a typed 409.
    let (status, body) = request(
        &addr,
        "PUT",
        &format!("/api/v1/e911-locations/{loc1_id}"),
        Some(TOKEN),
        Some(&e911_addr(TENANT_A, DID_A, "400 Elm Street")),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "location_superseded");

    // Tenant isolation: tenant B has no locations and no audit.
    let (status, list) =
        request(&addr, "GET", &format!("/api/v1/e911-locations?tenant={TENANT_B}&did={DID_A_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-locations/current?tenant={TENANT_B}&did={DID_A_Q}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn e911_address_validation_rejects_incomplete() {
    let (addr, store) = start("e911valid");
    // Missing street + city, bad state shape, short postal code.
    let bad = json!({
        "tenant": TENANT_A,
        "did": DID_A,
        "street_address": "",
        "city": "",
        "state": "Florida",
        "postal_code": "3280",
        "country": "US"
    });
    let (status, body) = request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&bad));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_e911_address");
    let details: Vec<&str> = body["details"].as_array().unwrap().iter().map(|d| d.as_str().unwrap()).collect();
    assert!(details.contains(&"missing_street_address"), "details: {details:?}");
    assert!(details.contains(&"missing_city"), "details: {details:?}");
    assert!(details.contains(&"bad_state"), "details: {details:?}");
    assert!(details.contains(&"bad_postal_code"), "details: {details:?}");

    // A missing country is named too.
    let mut no_country = e911_addr(TENANT_A, DID_A, "100 Main Street");
    no_country["country"] = json!("");
    let (status, body) = request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&no_country));
    assert_eq!(status, 400);
    assert!(body["details"].as_array().unwrap().iter().any(|d| d == "missing_country"));

    // Nothing was registered by the rejected attempts.
    let (status, list) =
        request(&addr, "GET", &format!("/api/v1/e911-locations?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);

    // ZIP+4 and a non-US postal code are accepted shapes.
    let mut zip4 = e911_addr(TENANT_A, DID_A, "100 Main Street");
    zip4["postal_code"] = json!("32801-1234");
    let (status, _) = request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&zip4));
    assert_eq!(status, 201);
    let (status, ca) = request(
        &addr,
        "POST",
        "/api/v1/e911-locations",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "did": DID_B,
            "street_address": "111 Wellington Street", "city": "Ottawa",
            "state": "ON", "postal_code": "K1A 0B1", "country": "CA"
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(ca["dispatchable_address"], "111 Wellington Street, Ottawa, ON K1A 0B1, CA");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn e911_dispatchable_readback_matches_registered_location() {
    let (addr, store) = start("e911disp");
    // No registration yet: the dispatchable read is a typed 404.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-dispatchable?tenant={TENANT_A}&did={DID_A_Q}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "e911_location_not_found");

    let mut reg = e911_addr(TENANT_A, DID_A, "100 Main Street");
    reg["unit"] = json!("Suite 4");
    reg["location_detail"] = json!("2nd floor");
    let (status, loc) = request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&reg));
    assert_eq!(status, 201);

    let (status, disp) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-dispatchable?tenant={TENANT_A}&did={DID_A_Q}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(disp["location_id"], loc["id"]);
    assert_eq!(disp["dispatchable_address"], loc["dispatchable_address"]);
    assert_eq!(
        disp["dispatchable_address"],
        "100 Main Street Suite 4, Orlando, FL 32801, US (2nd floor)"
    );
    assert_eq!(disp["street_address"], "100 Main Street");
    assert_eq!(disp["city"], "Orlando");
    assert_eq!(disp["state"], "FL");
    assert_eq!(disp["postal_code"], "32801");
    assert_eq!(disp["country"], "US");
    assert_eq!(disp["location_update_prompt"], false, "a fresh registration does not prompt");
    // Honesty: the carrier route is partner-gated, nothing was called.
    assert_eq!(disp["emergency_routing_seam"], "partner_gated_not_wired");
    assert_eq!(disp["emergency_call_placed"], false);

    // Q-41 staleness: reading far in the future raises the prompt.
    let future = loc["created_at"].as_i64().unwrap() + 91 * 86_400;
    let (status, disp) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-dispatchable?tenant={TENANT_A}&did={DID_A_Q}&at_unix={future}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(disp["location_update_prompt"], true);

    // After a move + re-registration, the readback follows the new
    // current location — never the stale one.
    let (status, _) =
        request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&e911_addr(TENANT_A, DID_A, "200 Pine Avenue")));
    assert_eq!(status, 201);
    let (status, disp) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-dispatchable?tenant={TENANT_A}&did={DID_A_Q}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(disp["dispatchable_address"], "200 Pine Avenue, Orlando, FL 32801, US");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm8_cm30_routes_require_auth() {
    let (addr, store) = start("l46auth");
    for (method, path, body) in [
        ("POST", "/api/v1/recording-policies".to_string(), Some(did_policy(TENANT_A, DID_A, "always", 90))),
        ("GET", format!("/api/v1/recording-policies?tenant={TENANT_A}"), None),
        ("POST", "/api/v1/recording-sessions".to_string(), Some(json!({ "tenant": TENANT_A, "call_id": "c", "did": DID_A }))),
        ("GET", format!("/api/v1/recording-sessions?tenant={TENANT_A}&role=admin"), None),
        ("POST", "/api/v1/recording-retention/plan".to_string(), Some(json!({ "tenant": TENANT_A }))),
        ("POST", "/api/v1/e911-locations".to_string(), Some(e911_addr(TENANT_A, DID_A, "100 Main Street"))),
        ("GET", format!("/api/v1/e911-locations?tenant={TENANT_A}"), None),
        ("GET", format!("/api/v1/e911-dispatchable?tenant={TENANT_A}&did={DID_A_Q}"), None),
        ("GET", format!("/api/v1/e911-audit?tenant={TENANT_A}"), None),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let _ = std::fs::remove_file(&store);
}
