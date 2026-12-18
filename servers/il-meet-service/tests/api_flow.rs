//! Lane L-14 integration tests for `il-meet-service`: in-process HTTP
//! in the suite style, over the real `il-meet-core` state machine.
//! No media exists in this service; an Admitted participant is a
//! lifecycle state, never a connected call.

use il_meet_core::PlanCaps;
use il_meet_service::{serve, MeetConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane14-test-token";
const TENANT: &str = "interstitium-labs";
const OTHER_TENANT: &str = "personal-family";
const HOST: &str = "host@example.com";
const NOW: i64 = 1_700_000_000;

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-meet-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = MeetConfig::new(ServiceAuth::new(&[TOKEN], None));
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

fn create_meeting(addr: &str, extra: Value) -> Value {
    let mut body = json!({
        "tenant": TENANT,
        "organizer": HOST,
        "title": "Weekly sync",
        "scheduled_start": NOW,
        "scheduled_end": NOW + 3600,
    });
    if let (Some(obj), Some(extra_obj)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    let (status, meeting) = request(addr, "POST", "/api/v1/meetings", Some(TOKEN), Some(&body));
    assert_eq!(status, 201, "create meeting: {meeting}");
    meeting
}

fn issue_token(addr: &str, meeting_id: &str, role: &str, ttl_secs: i64) -> String {
    let (status, body) = request(
        addr,
        "POST",
        &format!("/api/v1/meetings/{meeting_id}/join-tokens"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "role": role, "ttl_secs": ttl_secs })),
    );
    assert_eq!(status, 201, "issue token: {body}");
    body["token"].as_str().unwrap().to_string()
}

fn join(addr: &str, meeting_id: &str, body: Value) -> (u16, Value) {
    // Join is capability-authorized (token or password), not Bearer.
    request(addr, "POST", &format!("/api/v1/meetings/{meeting_id}/join"), None, Some(&body))
}

#[test]
fn unauthenticated_requests_get_401() {
    let (addr, _store) = start("unauth");
    let (status, _) = request(&addr, "GET", "/api/v1/meetings", None, None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "GET", "/api/v1/meetings", Some("wrong-token"), None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "POST", "/api/v1/rooms", None, Some(&json!({ "name": "R" })));
    assert_eq!(status, 401);
    // Health stays public, as in the rest of the suite.
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-meet-service");
}

#[test]
fn room_defaults_flow_into_meeting() {
    let (addr, _store) = start("room");
    let (status, room) = request(
        &addr,
        "POST",
        "/api/v1/rooms",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "name": "Board Room", "waiting_room": true, "mute_on_entry": true })),
    );
    assert_eq!(status, 201);
    let room_id = room["id"].as_str().unwrap().to_string();
    let meeting = create_meeting(&addr, json!({ "room_id": room_id }));
    assert_eq!(meeting["waiting_room"], true);
    assert_eq!(meeting["settings"]["mute_on_entry"], true);
    assert_eq!(meeting["room_id"], room_id);
}

#[test]
fn waiting_room_flow_and_host_bypass() {
    let (addr, _store) = start("waiting");
    let meeting = create_meeting(&addr, json!({ "waiting_room": true }));
    let mid = meeting["id"].as_str().unwrap().to_string();
    let raw = issue_token(&addr, &mid, "Guest", 3600);
    // Guest with a valid token parks in the waiting room.
    let (status, guest) = join(&addr, &mid, json!({ "display_name": "Guest One", "token": raw }));
    assert_eq!(status, 201);
    assert_eq!(guest["state"], "JoinRequested");
    let pid = guest["id"].as_str().unwrap().to_string();
    // Host admits.
    let (status, admitted) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/participants/{pid}/admit"),
        Some(TOKEN),
        Some(&json!({})),
    );
    assert_eq!(status, 200);
    assert_eq!(admitted["state"], "Admitted");
    // The host bypasses the waiting room entirely.
    let (status, host) = join(
        &addr,
        &mid,
        json!({ "display_name": "The Host", "identity": HOST }),
    );
    assert_eq!(status, 201);
    assert_eq!(host["state"], "Admitted");
    assert_eq!(host["is_host"], true);
}

#[test]
fn admit_before_request_is_typed_error() {
    // There is no HTTP path that creates an Invited participant without
    // joining, so admit-before-request is covered at the core level;
    // here: admitting an unknown participant is a typed 404, and
    // admitting an already-admitted participant is a typed 409.
    let (addr, _store) = start("admit-err");
    let meeting = create_meeting(&addr, json!({}));
    let mid = meeting["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/participants/nope/admit"),
        Some(TOKEN),
        Some(&json!({})),
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "participant_not_found");
    let (_, host) = join(&addr, &mid, json!({ "display_name": "Host", "identity": HOST }));
    let pid = host["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/participants/{pid}/admit"),
        Some(TOKEN),
        Some(&json!({})),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");
}

#[test]
fn denied_participant_cannot_rejoin_with_same_token() {
    let (addr, _store) = start("denied");
    let meeting = create_meeting(&addr, json!({ "waiting_room": true }));
    let mid = meeting["id"].as_str().unwrap().to_string();
    let raw = issue_token(&addr, &mid, "Guest", 3600);
    let (_, guest) = join(&addr, &mid, json!({ "display_name": "Guest", "token": raw.clone() }));
    let pid = guest["id"].as_str().unwrap().to_string();
    let (status, denied) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/participants/{pid}/deny"),
        Some(TOKEN),
        Some(&json!({})),
    );
    assert_eq!(status, 200);
    assert_eq!(denied["state"], "Denied");
    // The deny revoked the token: re-join with it is refused.
    let (status, body) = join(&addr, &mid, json!({ "display_name": "Guest", "token": raw }));
    assert_eq!(status, 401);
    assert_eq!(body["code"], "token_revoked");
}

#[test]
fn token_expiry_and_wrong_meeting_rejected() {
    let (addr, _store) = start("token-scope");
    let a = create_meeting(&addr, json!({}));
    let b = create_meeting(&addr, json!({ "title": "Other meeting" }));
    let a_id = a["id"].as_str().unwrap().to_string();
    let b_id = b["id"].as_str().unwrap().to_string();
    // Wrong meeting: a token for A presented to B.
    let raw_a = issue_token(&addr, &a_id, "Guest", 3600);
    let (status, body) = join(&addr, &b_id, json!({ "display_name": "G", "token": raw_a }));
    assert_eq!(status, 403);
    assert_eq!(body["code"], "token_wrong_meeting");
    // Expired: a 1-second token, joined after it lapses.
    let raw_short = issue_token(&addr, &a_id, "Guest", 1);
    std::thread::sleep(std::time::Duration::from_millis(1200));
    let (status, body) = join(&addr, &a_id, json!({ "display_name": "G", "token": raw_short }));
    assert_eq!(status, 401);
    assert_eq!(body["code"], "token_expired");
    // Unknown token is a 401 token_invalid.
    let (status, body) = join(&addr, &a_id, json!({ "display_name": "G", "token": "f".repeat(64) }));
    assert_eq!(status, 401);
    assert_eq!(body["code"], "token_invalid");
}

#[test]
fn password_meeting_wrong_password_refused_and_hash_never_stored() {
    let (addr, store) = start("password");
    let meeting = create_meeting(&addr, json!({ "password": "s3cret-pw" }));
    let mid = meeting["id"].as_str().unwrap().to_string();
    assert_eq!(meeting["has_password"], true);
    // No password at all.
    let (status, body) = join(&addr, &mid, json!({ "display_name": "G" }));
    assert_eq!(status, 401);
    assert_eq!(body["code"], "password_required");
    // Wrong password.
    let (status, body) = join(&addr, &mid, json!({ "display_name": "G", "password": "nope" }));
    assert_eq!(status, 403);
    assert_eq!(body["code"], "wrong_password");
    // Right password joins (no waiting room on this meeting).
    let (status, p) = join(&addr, &mid, json!({ "display_name": "G", "password": "s3cret-pw" }));
    assert_eq!(status, 201);
    assert_eq!(p["state"], "Admitted");
    // The raw password appears nowhere: not in API output, not in the
    // persisted store file.
    let text = std::fs::read_to_string(&store).unwrap();
    assert!(!text.contains("s3cret-pw"), "store file must never contain the raw password");
    let (status, fetched) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert!(!fetched.to_string().contains("s3cret-pw"));
    assert!(fetched.get("password_hash").is_none(), "the hash is not exposed either");
}

#[test]
fn recording_record_round_trip() {
    let (addr, _store) = start("recording");
    let meeting = create_meeting(&addr, json!({}));
    let mid = meeting["id"].as_str().unwrap().to_string();
    // Non-host start is refused (host-only, T-5).
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/recordings"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "requested_by": "guest@example.com" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "host_only");
    // Host starts a recording record.
    let (status, rec) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/recordings"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "requested_by": HOST, "announced": true, "participants_consented": true })),
    );
    assert_eq!(status, 201);
    assert_eq!(rec["state"], "Recording");
    let rid = rec["id"].as_str().unwrap().to_string();
    // Stop it with size + opaque blob ref.
    let (status, stopped) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/recordings/{rid}/stop"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "size_bytes": 4242, "blob_ref": "garage://rec/xyz" })),
    );
    assert_eq!(status, 200);
    assert_eq!(stopped["state"], "Stopped");
    assert_eq!(stopped["size_bytes"], 4242);
    assert_eq!(stopped["blob_ref"], "garage://rec/xyz");
    // List round-trips the record.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{mid}/recordings?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    // Double stop is a typed 409.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/recordings/{rid}/stop"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_recording_transition");
}

#[test]
fn tenant_isolation_is_404() {
    let (addr, _store) = start("tenants");
    let meeting = create_meeting(&addr, json!({}));
    let mid = meeting["id"].as_str().unwrap().to_string();
    // Another tenant cannot see the meeting...
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{mid}?tenant={OTHER_TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "meeting_not_found");
    // ...nor list it...
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings?tenant={OTHER_TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    // ...nor join it under their tenant.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/join"),
        None,
        Some(&json!({ "display_name": "Sneaky", "tenant": OTHER_TENANT })),
    );
    assert_eq!(status, 404);
}

#[test]
fn lock_blocks_guests_but_not_host() {
    let (addr, _store) = start("lock");
    let meeting = create_meeting(&addr, json!({}));
    let mid = meeting["id"].as_str().unwrap().to_string();
    let (status, locked) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/lock?tenant={TENANT}"),
        Some(TOKEN),
        Some(&json!({})),
    );
    assert_eq!(status, 200);
    assert_eq!(locked["locked"], true);
    let (status, body) = join(&addr, &mid, json!({ "display_name": "Late Guest" }));
    assert_eq!(status, 403);
    assert_eq!(body["code"], "meeting_locked");
    let (status, host) = join(&addr, &mid, json!({ "display_name": "Host", "identity": HOST }));
    assert_eq!(status, 201);
    assert_eq!(host["state"], "Admitted");
}

#[test]
fn meeting_crud_patch_and_delete() {
    let (addr, _store) = start("crud");
    let meeting = create_meeting(&addr, json!({ "series_id": "series-1", "recurrence_note": "weekly" }));
    let mid = meeting["id"].as_str().unwrap().to_string();
    assert_eq!(meeting["series_id"], "series-1");
    assert_eq!(meeting["recurrence_note"], "weekly");
    let (status, patched) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/meetings/{mid}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "title": "Renamed" })),
    );
    assert_eq!(status, 200);
    assert_eq!(patched["title"], "Renamed");
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
}

// ---------------------------------------------------------------------------
// L-104: T-7 links/day + active-meeting limiters over HTTP.
// The deterministic day-boundary case (new day resets the count) is
// covered in il-meet-core, where `now` is an explicit parameter; the
// HTTP layer reads the real clock once per request, as before.
// ---------------------------------------------------------------------------

fn start_with_caps(tag: &str, caps: PlanCaps) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-meet-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = MeetConfig::with_caps(ServiceAuth::new(&[TOKEN], None), caps);
    std::thread::spawn(move || serve(listener, &store_path, config));
    addr
}

fn create_meeting_raw(addr: &str, organizer: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/meetings",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "organizer": organizer,
            "title": "Sync",
            "scheduled_start": NOW,
            "scheduled_end": NOW + 3600,
        })),
    )
}

fn lifecycle(addr: &str, meeting_id: &str, action: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/meetings/{meeting_id}/{action}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT })),
    )
}

#[test]
fn free_plan_link_limit_over_http() {
    let addr = start_with_caps("links-free", PlanCaps::free());
    // The 5th link of the day succeeds...
    for _ in 0..5 {
        let (status, _) = create_meeting_raw(&addr, HOST);
        assert_eq!(status, 201);
    }
    // ...the 6th is rejected with the distinct link-limit error.
    let (status, body) = create_meeting_raw(&addr, HOST);
    assert_eq!(status, 409);
    assert_eq!(body["code"], "link_limit_reached");
    // Organizer isolation: another organizer's allowance is intact.
    let (status, _) = create_meeting_raw(&addr, "other@example.com");
    assert_eq!(status, 201);
}

#[test]
fn unlimited_plan_links_over_http() {
    // Default config is the top tier: links are unlimited (None).
    let (addr, _store) = start("links-unlimited");
    for _ in 0..8 {
        let (status, _) = create_meeting_raw(&addr, HOST);
        assert_eq!(status, 201);
    }
}

#[test]
fn free_plan_active_limit_over_http() {
    let addr = start_with_caps("active-free", PlanCaps::free());
    let (_, a) = create_meeting_raw(&addr, HOST);
    let (_, b) = create_meeting_raw(&addr, HOST);
    let a_id = a["id"].as_str().unwrap().to_string();
    let b_id = b["id"].as_str().unwrap().to_string();
    assert_eq!(a["state"], "Scheduled");
    // One active meeting is allowed.
    let (status, started) = lifecycle(&addr, &a_id, "start");
    assert_eq!(status, 200);
    assert_eq!(started["state"], "Active");
    // Starting a second while the first is active is rejected with
    // the distinct active-limit error, and B stays Scheduled.
    let (status, body) = lifecycle(&addr, &b_id, "start");
    assert_eq!(status, 409);
    assert_eq!(body["code"], "active_meeting_limit_reached");
    let (status, fetched) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{b_id}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(fetched["state"], "Scheduled");
    // After the first ends, starting the second succeeds.
    let (status, ended) = lifecycle(&addr, &a_id, "end");
    assert_eq!(status, 200);
    assert_eq!(ended["state"], "Ended");
    let (status, started) = lifecycle(&addr, &b_id, "start");
    assert_eq!(status, 200);
    assert_eq!(started["state"], "Active");
    // Double-start is a typed illegal transition, not a cap error.
    let (status, body) = lifecycle(&addr, &b_id, "start");
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");
}

#[test]
fn two_active_tier_over_http_and_organizer_isolation() {
    // Default config is the top tier: 2 concurrent active meetings.
    let (addr, _store) = start("active-two");
    let mut ids = Vec::new();
    for _ in 0..3 {
        let (_, m) = create_meeting_raw(&addr, HOST);
        ids.push(m["id"].as_str().unwrap().to_string());
    }
    assert_eq!(lifecycle(&addr, &ids[0], "start").0, 200);
    assert_eq!(lifecycle(&addr, &ids[1], "start").0, 200);
    let (status, body) = lifecycle(&addr, &ids[2], "start");
    assert_eq!(status, 409);
    assert_eq!(body["code"], "active_meeting_limit_reached");
    // Organizer isolation: another organizer can still start theirs.
    let (_, other) = create_meeting_raw(&addr, "other@example.com");
    let other_id = other["id"].as_str().unwrap().to_string();
    let (status, started) = lifecycle(&addr, &other_id, "start");
    assert_eq!(status, 200);
    assert_eq!(started["state"], "Active");
}
