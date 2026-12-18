//! Lane L-59 integration tests for `il-telephony-service`: CM-9 audio
//! conferencing over in-process HTTP, in the `api_flow` / `cm5_flow`
//! style. Spec row CM-9 as written: "Audio conferencing: dial-in
//! bridges with PINs, host controls (mute, remove, lock), scheduled +
//! ad-hoc conferences".
//! Every assertion also checks the honesty stamp: `media_seam` is
//! "not_wired" and `bridge_state` is "not_wired_no_media" — no audio
//! is mixed, no dial-in is reachable, the DID is a registry ref only.

use il_telephony_service::{hash_pin, serve, verify_pin, ConferenceRecord, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane59-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";
const HOST_PIN: &str = "2468";
const PART_PIN: &str = "1357";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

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

fn conf_body(tenant: &str) -> Value {
    json!({
        "tenant": tenant,
        "name": "weekly-standup",
        "bridge_did": "+14075550100",
        "host_pin": HOST_PIN,
        "participant_pin": PART_PIN,
        "max_participants": 10,
        "kind": "ad_hoc",
        "host_required": false,
        "pin_lockout_threshold": 5
    })
}

fn create_conf(addr: &str, tenant: &str) -> (u16, Value) {
    request(addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&conf_body(tenant)))
}

fn join(addr: &str, conf_id: &str, participant: &str, pin: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/conferences/{conf_id}/join"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "participant_id": participant, "pin": pin })),
    )
}

fn control(addr: &str, conf_id: &str, action: &str, body: Value) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/conferences/{conf_id}/{action}"),
        Some(TOKEN),
        Some(&body),
    )
}

fn roster(addr: &str, conf_id: &str) -> Vec<Value> {
    let (status, items) = request(
        addr,
        "GET",
        &format!("/api/v1/conferences/{conf_id}/participants?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    items.as_array().unwrap().clone()
}

#[test]
fn conference_crud_and_tenant_isolation() {
    let (addr, _store) = start("cm9crud");
    // A CM-8 recording policy to link by id.
    let (status, policy) = request(
        &addr,
        "POST",
        "/api/v1/recording-policies",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "scope_kind": "tenant", "scope_id": TENANT_A,
            "mode": "on_demand", "consent_announcement": true
        })),
    );
    assert_eq!(status, 201);
    let policy_id = policy["id"].as_str().unwrap().to_string();

    let mut body = conf_body(TENANT_A);
    body["recording_policy_id"] = json!(policy_id);
    let (status, conf) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&body));
    assert_eq!(status, 201);
    assert_eq!(conf["name"], "weekly-standup");
    assert_eq!(conf["bridge_did"], "+14075550100");
    assert_eq!(conf["state"], "Open", "ad-hoc conferences start Open");
    assert_eq!(conf["recording_policy_id"], policy_id);
    assert_eq!(conf["host_pin_set"], true);
    assert_eq!(conf["participant_pin_set"], true);
    assert!(conf["host_pin_hash"].is_null(), "PIN hashes are never exposed by the API");
    assert!(!conf.to_string().contains(HOST_PIN), "no plaintext host PIN in the response");
    assert!(!conf.to_string().contains(PART_PIN), "no plaintext participant PIN in the response");
    let cid = conf["id"].as_str().unwrap().to_string();

    // A recording-policy link to another tenant's / a missing policy is refused.
    let mut bad = conf_body(TENANT_A);
    bad["recording_policy_id"] = json!("rec-policy-missing");
    let (status, _) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&bad));
    assert_eq!(status, 404);

    // Identical host/participant PINs would break role separation.
    let mut same = conf_body(TENANT_A);
    same["participant_pin"] = json!(HOST_PIN);
    let (status, err) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&same));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "pins_must_differ");

    // Tenant isolation: B sees nothing of A's conferences.
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/conferences?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/conferences/{cid}?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404, "cross-tenant read is a 404, never a leak");
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/conferences?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);

    // Update (PINs omitted = unchanged) + delete.
    let mut upd = conf_body(TENANT_A);
    upd["name"] = json!("weekly-standup-v2");
    upd.as_object_mut().unwrap().remove("host_pin");
    upd.as_object_mut().unwrap().remove("participant_pin");
    let (status, conf2) = request(
        &addr,
        "PUT",
        &format!("/api/v1/conferences/{cid}"),
        Some(TOKEN),
        Some(&upd),
    );
    assert_eq!(status, 200);
    assert_eq!(conf2["name"], "weekly-standup-v2");
    // The unchanged PINs still verify after the update.
    let (status, _) = join(&addr, &cid, "ana", PART_PIN);
    assert_eq!(status, 201, "participant PIN survives a PIN-less update");

    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/conferences/{cid}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/conferences/{cid}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn pin_roles_are_separated_and_verified_by_hash() {
    // Pure-function level: the stored form is a salted hash, and the
    // two roles verify against different hashes/salts.
    let conf = ConferenceRecord {
        id: "conf-x".to_string(),
        tenant_id: TENANT_A.to_string(),
        name: "pure".to_string(),
        bridge_did: "+14075550100".to_string(),
        host_pin_hash: hash_pin("salt-host", HOST_PIN),
        host_pin_salt: "salt-host".to_string(),
        participant_pin_hash: hash_pin("salt-part", PART_PIN),
        participant_pin_salt: "salt-part".to_string(),
        max_participants: 10,
        kind: "ad_hoc".to_string(),
        scheduled_start: None,
        scheduled_end: None,
        host_required: false,
        recording_policy_id: None,
        state: "Open".to_string(),
        locked: false,
        failed_pin_attempts: 0,
        pin_lockout_threshold: 5,
        pin_locked: false,
        created_at: 0,
        updated_at: 0,
        ended_at: None,
    };
    assert!(verify_pin(&conf, HOST_PIN, "host"));
    assert!(verify_pin(&conf, PART_PIN, "participant"));
    assert!(!verify_pin(&conf, HOST_PIN, "participant"), "host PIN must not validate as participant");
    assert!(!verify_pin(&conf, PART_PIN, "host"), "participant PIN must not validate as host");
    assert_ne!(conf.host_pin_hash, HOST_PIN, "stored form is a hash, not the PIN");

    // API level: the PIN class decides the roster role.
    let (addr, _store) = start("cm9pins");
    let (status, conf) = create_conf(&addr, TENANT_A);
    assert_eq!(status, 201);
    let cid = conf["id"].as_str().unwrap().to_string();

    let (status, p) = join(&addr, &cid, "ana", PART_PIN);
    assert_eq!(status, 201);
    assert_eq!(p["role"], "participant");
    assert_eq!(p["joined_via"], "participant_pin");

    let (status, h) = join(&addr, &cid, "henry-host", HOST_PIN);
    assert_eq!(status, 201);
    assert_eq!(h["role"], "host");
    assert_eq!(h["joined_via"], "host_pin");

    let (status, err) = join(&addr, &cid, "mallory", "9999");
    assert_eq!(status, 401);
    assert_eq!(err["code"], "invalid_pin");
}

#[test]
fn pin_lockout_after_failed_attempts() {
    let (addr, _store) = start("cm9lockout");
    let mut body = conf_body(TENANT_A);
    body["pin_lockout_threshold"] = json!(3);
    let (status, conf) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&body));
    assert_eq!(status, 201);
    let cid = conf["id"].as_str().unwrap().to_string();

    for i in 1..=3 {
        let (status, err) = join(&addr, &cid, "mallory", "0000");
        assert_eq!(status, 401, "failed attempt {i}");
        if i < 3 {
            assert_eq!(err["code"], "invalid_pin");
            assert_eq!(err["pin_locked"], false);
        } else {
            assert_eq!(err["code"], "pin_locked", "the threshold attempt trips the lockout");
            assert_eq!(err["pin_locked"], true);
            assert_eq!(err["failed_pin_attempts"], 3);
        }
    }
    // Even the correct PIN is refused while pin-locked.
    let (status, err) = join(&addr, &cid, "ana", PART_PIN);
    assert_eq!(status, 409);
    assert_eq!(err["code"], "pin_locked");

    // A wrong host PIN cannot unlock; the real host PIN can.
    let (status, _) = control(
        &addr,
        &cid,
        "pin-unlock",
        json!({ "tenant": TENANT_A, "host_pin": "0000" }),
    );
    assert_eq!(status, 403);
    let (status, conf2) = control(
        &addr,
        &cid,
        "pin-unlock",
        json!({ "tenant": TENANT_A, "host_pin": HOST_PIN }),
    );
    assert_eq!(status, 200);
    assert_eq!(conf2["pin_locked"], false);
    assert_eq!(conf2["failed_pin_attempts"], 0);

    let (status, _) = join(&addr, &cid, "ana", PART_PIN);
    assert_eq!(status, 201, "joins work again after the host unlock");
}

#[test]
fn host_controls_mute_remove_lock_are_state_only() {
    let (addr, _store) = start("cm9controls");
    let (status, conf) = create_conf(&addr, TENANT_A);
    assert_eq!(status, 201);
    let cid = conf["id"].as_str().unwrap().to_string();
    let (status, host) = join(&addr, &cid, "henry-host", HOST_PIN);
    assert_eq!(status, 201);
    let (status, ana) = join(&addr, &cid, "ana", PART_PIN);
    assert_eq!(status, 201);
    let ana_entry = ana["id"].as_str().unwrap().to_string();

    // A non-host cannot drive host controls.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/conferences/{cid}/participants/{ana_entry}/mute"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "actor_participant_id": "ana", "muted": true })),
    );
    assert_eq!(status, 403, "a participant cannot mute — host controls are host-only");

    // Host mutes: a state flag only — the record itself says no audio changes.
    let (status, muted) = request(
        &addr,
        "POST",
        &format!("/api/v1/conferences/{cid}/participants/{ana_entry}/mute"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "actor_participant_id": "henry-host", "muted": true })),
    );
    assert_eq!(status, 200);
    assert_eq!(muted["muted"], true);
    assert_eq!(muted["mute_is_state_only"], true);
    assert_eq!(muted["mute_affects_audio"], false);
    assert_eq!(muted["media_seam"], "not_wired");

    // Host removes: roster state Removed, entry stays on the record.
    let (status, removed) = request(
        &addr,
        "POST",
        &format!("/api/v1/conferences/{cid}/participants/{ana_entry}/remove"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "actor_participant_id": "henry-host" })),
    );
    assert_eq!(status, 200);
    assert_eq!(removed["state"], "Removed");
    let entries = roster(&addr, &cid);
    assert_eq!(entries.len(), 2, "host + removed participant both remain on the roster record");
    assert_eq!(entries.iter().filter(|e| e["state"] == "Joined").count(), 1);
    let _ = host;

    // host_required: a participant PIN cannot open the conference alone.
    let mut hr = conf_body(TENANT_A);
    hr["host_required"] = json!(true);
    hr["name"] = json!("host-first");
    let (status, conf2) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&hr));
    assert_eq!(status, 201);
    let cid2 = conf2["id"].as_str().unwrap().to_string();
    let (status, err) = join(&addr, &cid2, "early-bird", PART_PIN);
    assert_eq!(status, 409);
    assert_eq!(err["code"], "host_required");
    let (status, _) = join(&addr, &cid2, "henry-host", HOST_PIN);
    assert_eq!(status, 201);
    let (status, _) = join(&addr, &cid2, "early-bird", PART_PIN);
    assert_eq!(status, 201, "once the host is in, participants may join");
}

#[test]
fn locked_conference_refuses_new_joins() {
    let (addr, _store) = start("cm9locked");
    let (status, conf) = create_conf(&addr, TENANT_A);
    assert_eq!(status, 201);
    let cid = conf["id"].as_str().unwrap().to_string();
    assert_eq!(join(&addr, &cid, "henry-host", HOST_PIN).0, 201);
    assert_eq!(join(&addr, &cid, "ana", PART_PIN).0, 201);

    let (status, locked) = control(
        &addr,
        &cid,
        "lock",
        json!({ "tenant": TENANT_A, "actor_participant_id": "henry-host" }),
    );
    assert_eq!(status, 200);
    assert_eq!(locked["locked"], true);

    let (status, err) = join(&addr, &cid, "latecomer", PART_PIN);
    assert_eq!(status, 409);
    assert_eq!(err["code"], "conference_locked");

    // Existing roster is unaffected by the lock.
    let entries = roster(&addr, &cid);
    assert_eq!(entries.iter().filter(|e| e["state"] == "Joined").count(), 2);

    let (status, unlocked) = control(
        &addr,
        &cid,
        "unlock",
        json!({ "tenant": TENANT_A, "actor_participant_id": "henry-host" }),
    );
    assert_eq!(status, 200);
    assert_eq!(unlocked["locked"], false);
    assert_eq!(join(&addr, &cid, "latecomer", PART_PIN).0, 201, "joins resume after unlock");
}

#[test]
fn lifecycle_transitions_legal_and_illegal() {
    let (addr, _store) = start("cm9lifecycle");
    let t = now();

    // Scheduled in the future: starts Scheduled, joins refused until the window.
    let mut sched = conf_body(TENANT_A);
    sched["kind"] = json!("scheduled");
    sched["scheduled_start"] = json!(t + 3600);
    sched["scheduled_end"] = json!(t + 7200);
    let (status, conf) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&sched));
    assert_eq!(status, 201);
    assert_eq!(conf["state"], "Scheduled");
    let cid = conf["id"].as_str().unwrap().to_string();
    let (status, err) = join(&addr, &cid, "ana", PART_PIN);
    assert_eq!(status, 409);
    assert_eq!(err["code"], "conference_not_open");

    // Pure evaluation at the window start opens it.
    let (status, ev) = control(
        &addr,
        &cid,
        "evaluate",
        json!({ "tenant": TENANT_A, "at_unix": t + 3600 }),
    );
    assert_eq!(status, 200);
    assert_eq!(ev["evaluated_state"], "Open");
    assert_eq!(ev["state"], "Open");

    // First join activates; host end terminates; everything after is illegal.
    assert_eq!(join(&addr, &cid, "henry-host", HOST_PIN).0, 201);
    let (status, got) = request(
        &addr,
        "GET",
        &format!("/api/v1/conferences/{cid}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(got["state"], "Active", "first join moves Open -> Active");
    let (status, ended) = control(
        &addr,
        &cid,
        "end",
        json!({ "tenant": TENANT_A, "actor_participant_id": "henry-host" }),
    );
    assert_eq!(status, 200);
    assert_eq!(ended["state"], "Ended");
    let (status, err) = control(
        &addr,
        &cid,
        "end",
        json!({ "tenant": TENANT_A, "actor_participant_id": "henry-host" }),
    );
    assert_eq!(status, 409, "ending an ended conference is an illegal transition");
    assert_eq!(err["code"], "conference_ended");
    let (status, err) = join(&addr, &cid, "ana", PART_PIN);
    assert_eq!(status, 409);
    assert_eq!(err["code"], "conference_ended");

    // A scheduled window that has fully passed with an empty roster is Ended.
    let mut past = conf_body(TENANT_A);
    past["kind"] = json!("scheduled");
    past["scheduled_start"] = json!(t - 7200);
    past["scheduled_end"] = json!(t - 3600);
    let (status, conf3) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&past));
    assert_eq!(status, 201);
    assert_eq!(conf3["state"], "Ended", "window end + empty roster = Ended");

    // A scheduled window already in progress opens immediately.
    let mut live = conf_body(TENANT_A);
    live["kind"] = json!("scheduled");
    live["scheduled_start"] = json!(t - 60);
    live["scheduled_end"] = json!(t + 3600);
    let (status, conf4) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&live));
    assert_eq!(status, 201);
    assert_eq!(conf4["state"], "Open");
}

#[test]
fn conference_records_carry_media_seam_not_wired() {
    let (addr, _store) = start("cm9seam");
    let (status, conf) = create_conf(&addr, TENANT_A);
    assert_eq!(status, 201);
    assert_eq!(conf["media_seam"], "not_wired");
    assert_eq!(conf["bridge_state"], "not_wired_no_media");
    assert_eq!(conf["dial_in_reachable"], false, "the DID is a registry reference only");
    let cid = conf["id"].as_str().unwrap().to_string();

    let (status, entry) = join(&addr, &cid, "ana", PART_PIN);
    assert_eq!(status, 201);
    assert_eq!(entry["media_seam"], "not_wired");

    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/conferences?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert!(items.as_array().unwrap().iter().all(|c| c["media_seam"] == "not_wired"));
    for e in roster(&addr, &cid) {
        assert_eq!(e["media_seam"], "not_wired");
    }
}
