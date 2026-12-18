//! Lane L-67 integration tests for `il-telephony-service`: CM-10
//! intercom / paging / busy-lamp field over in-process HTTP, in the
//! `api_flow` / `cm9_flow` style. Spec row CM-10 as written:
//! "**Intercom / paging / busy-lamp field**: one-way intercom to an
//! extension, paging groups, desk-phone BLF presence lamps |
//! Comms core endpoint features over SIP | CUSTOM (extension)".
//! Every assertion also checks the honesty stamps: `media_seam` is
//! "not_wired", intercom/page records carry `audio_flowed: false`,
//! a page is never reported heard, and BLF payloads carry
//! `sip_subscribe_notify: "not_wired"` — no SIP stack, no audio
//! path, no SUBSCRIBE/NOTIFY exists in this service.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane67-test-token";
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

fn report_state(addr: &str, tenant: &str, extension: &str, state: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/extension-states",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "extension": extension, "state": state })),
    )
}

fn create_call(addr: &str, tenant: &str, endpoint: &str, state: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/anchored-calls",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant, "caller": "+16175550199", "callee": "+14075550300",
            "endpoint": endpoint, "address": format!("addr-{endpoint}"), "state": state
        })),
    )
}

fn subscribe(addr: &str, tenant: &str, watcher: &str, watched: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/blf-subscriptions",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "watcher_extension": watcher, "watched_extension": watched })),
    )
}

fn lamps(addr: &str, tenant: &str, watcher: &str) -> Vec<Value> {
    let (status, items) = request(
        addr,
        "GET",
        &format!("/api/v1/blf-lamps?tenant={tenant}&watcher={watcher}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    items.as_array().unwrap().clone()
}

#[test]
fn intercom_session_records_are_state_only() {
    let (addr, _store) = start("cm10intercom");

    // No reported state for the target: the typed outcome says so.
    let (status, s1) = request(
        &addr,
        "POST",
        "/api/v1/intercom-sessions",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "initiator_extension": "1001",
            "target_extension": "1002", "auto_answer": true
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(s1["state"], "Recorded");
    assert_eq!(s1["disposition"], "not_delivered_no_endpoint");
    assert_eq!(s1["one_way"], true);
    assert_eq!(s1["auto_answer"], true, "auto-answer is carried as data");
    assert_eq!(s1["auto_answer_is_data_only"], true);
    assert_eq!(s1["audio_flowed"], false, "no audio flowed — there is no audio path");
    assert_eq!(s1["media_seam"], "not_wired");
    let sid = s1["id"].as_str().unwrap().to_string();

    // Reported busy -> target_busy; reported declined -> target_declined.
    assert_eq!(report_state(&addr, TENANT_A, "1003", "busy").0, 200);
    let (status, s2) = request(
        &addr,
        "POST",
        "/api/v1/intercom-sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "initiator_extension": "1001", "target_extension": "1003" })),
    );
    assert_eq!(status, 201);
    assert_eq!(s2["disposition"], "target_busy");
    assert_eq!(s2["reported_target_state"], "Busy");
    assert_eq!(s2["audio_flowed"], false);

    assert_eq!(report_state(&addr, TENANT_A, "1004", "declined").0, 200);
    let (status, s3) = request(
        &addr,
        "POST",
        "/api/v1/intercom-sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "initiator_extension": "1001", "target_extension": "1004" })),
    );
    assert_eq!(status, 201);
    assert_eq!(s3["disposition"], "target_declined");

    // Reported idle -> recorded_only (still never delivered on media).
    assert_eq!(report_state(&addr, TENANT_A, "1005", "idle").0, 200);
    let (status, s4) = request(
        &addr,
        "POST",
        "/api/v1/intercom-sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "initiator_extension": "1001", "target_extension": "1005" })),
    );
    assert_eq!(status, 201);
    assert_eq!(s4["disposition"], "recorded_only");

    // Self-intercom is refused; an unknown reported state is refused.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/intercom-sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "initiator_extension": "1001", "target_extension": "1001" })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "same_extension");
    let (status, err) = report_state(&addr, TENANT_A, "1006", "napping");
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_reported_state");

    // End is a state transition; ending twice is a typed 409.
    let (status, ended) = request(
        &addr,
        "POST",
        &format!("/api/v1/intercom-sessions/{sid}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(ended["state"], "Ended");
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/intercom-sessions/{sid}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 409);
    assert_eq!(err["code"], "illegal_transition");

    // Listing is tenant-scoped and every record is state-only.
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/intercom-sessions?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 4);
    assert!(items
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["media_seam"] == "not_wired" && r["audio_flowed"] == false));
}

#[test]
fn paging_group_fanout_records_per_member_states() {
    let (addr, _store) = start("cm10paging");

    // Group CRUD + validation.
    let (status, group) = request(
        &addr,
        "POST",
        "/api/v1/paging-groups",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "name": "warehouse",
            "member_extensions": ["1002", "1003", "1004"]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(group["media_seam"], "not_wired");
    let gid = group["id"].as_str().unwrap().to_string();

    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/paging-groups",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "name": "dupes",
            "member_extensions": ["1002", "1002"]
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_paging_group");

    // Member reported states drive the per-member delivery entries.
    assert_eq!(report_state(&addr, TENANT_A, "1002", "idle").0, 200);
    assert_eq!(report_state(&addr, TENANT_A, "1003", "in_call").0, 200);
    // 1004 reports nothing.

    let (status, page) = request(
        &addr,
        "POST",
        &format!("/api/v1/paging-groups/{gid}/pages"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "initiator_extension": "1001",
            "message_ref": "garage://prompts/evacuation"
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(page["paging_group_id"], gid);
    assert_eq!(page["message_ref"], "garage://prompts/evacuation");
    assert_eq!(page["page_heard"], false, "a page is never reported heard");
    assert_eq!(page["audio_flowed"], false);
    assert_eq!(page["media_seam"], "not_wired");
    let deliveries = page["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 3, "one delivery entry per group member");
    assert_eq!(deliveries[0]["extension"], "1002");
    assert_eq!(deliveries[0]["delivery_state"], "not_delivered_media_not_wired");
    assert_eq!(deliveries[0]["reported_state"], "Idle");
    assert_eq!(deliveries[1]["extension"], "1003");
    assert_eq!(deliveries[1]["delivery_state"], "not_delivered_target_busy");
    assert_eq!(deliveries[2]["extension"], "1004");
    assert_eq!(deliveries[2]["delivery_state"], "not_delivered_no_endpoint");
    assert!(deliveries[2]["reported_state"].is_null());

    // The page request is listed back, tenant-scoped.
    let (status, pages) = request(
        &addr,
        "GET",
        &format!("/api/v1/page-requests?tenant={TENANT_A}&paging_group_id={gid}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(pages.as_array().unwrap().len(), 1);

    // Update replaces membership; delete removes the group.
    let (status, updated) = request(
        &addr,
        "PUT",
        &format!("/api/v1/paging-groups/{gid}"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "name": "warehouse",
            "member_extensions": ["1002"]
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(updated["member_extensions"].as_array().unwrap().len(), 1);
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/paging-groups/{gid}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/paging-groups/{gid}/pages"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "initiator_extension": "1001" })),
    );
    assert_eq!(status, 404, "paging a deleted group is a 404");
}

#[test]
fn blf_lamp_state_derivation_from_call_states() {
    let (addr, _store) = start("cm10blfcalls");
    let (status, sub) = subscribe(&addr, TENANT_A, "1001", "1002");
    assert_eq!(status, 201);
    assert_eq!(sub["sip_subscribe_notify"], "not_wired", "no SIP SUBSCRIBE exists — the record says so");
    assert_eq!(sub["media_seam"], "not_wired");

    // No calls, no reports: Idle, derived from nothing — named "none".
    let ls = lamps(&addr, TENANT_A, "1001");
    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0]["lamp_state"], "Idle");
    assert_eq!(ls[0]["derived_from"], "none");
    assert_eq!(ls[0]["extension"], "1002");
    assert_eq!(ls[0]["watcher_extension"], "1001");
    assert_eq!(ls[0]["sip_subscribe_notify"], "not_wired");

    // A ringing anchored call at the watched extension lights Ringing.
    let (status, call) = create_call(&addr, TENANT_A, "1002", "ringing");
    assert_eq!(status, 201);
    let call_id = call["id"].as_str().unwrap().to_string();
    let ls = lamps(&addr, TENANT_A, "1001");
    assert_eq!(ls[0]["lamp_state"], "Ringing");
    assert_eq!(ls[0]["derived_from"], "anchored_calls");
    assert_eq!(ls[0]["anchored_call_ids"][0], call_id);

    // Pickup by the ringing endpoint itself is refused (403, not a
    // pickup-group member of itself); end this call and anchor a
    // fresh Active one to exercise the InCall / Held lamps.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{call_id}/pickup"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "endpoint": "1002", "address": "addr-1002" })),
    );
    assert_eq!(status, 403);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{call_id}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    let ls = lamps(&addr, TENANT_A, "1001");
    assert_eq!(ls[0]["lamp_state"], "Idle", "an ended call lights no lamp");
    assert_eq!(ls[0]["derived_from"], "none");

    let (status, call2) = create_call(&addr, TENANT_A, "1002", "active");
    assert_eq!(status, 201);
    let call2_id = call2["id"].as_str().unwrap().to_string();
    let ls = lamps(&addr, TENANT_A, "1001");
    assert_eq!(ls[0]["lamp_state"], "InCall");
    assert_eq!(ls[0]["derived_from"], "anchored_calls");

    // Park the active call: the held leg reads Held on the lamp.
    let (status, parked) = request(
        &addr,
        "POST",
        &format!("/api/v1/anchored-calls/{call2_id}/park"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(parked["state"], "Parked");
    let ls = lamps(&addr, TENANT_A, "1001");
    assert_eq!(ls[0]["lamp_state"], "Held");
    assert_eq!(ls[0]["derived_from"], "anchored_calls");
}

#[test]
fn blf_derivation_uses_reported_state_when_no_calls() {
    let (addr, _store) = start("cm10blfreported");
    assert_eq!(subscribe(&addr, TENANT_A, "1001", "1002").0, 201);
    assert_eq!(subscribe(&addr, TENANT_A, "1001", "1003").0, 201);

    assert_eq!(report_state(&addr, TENANT_A, "1002", "busy").0, 200);
    assert_eq!(report_state(&addr, TENANT_A, "1003", "held").0, 200);

    let ls = lamps(&addr, TENANT_A, "1001");
    assert_eq!(ls.len(), 2);
    let by_ext = |ext: &str| ls.iter().find(|l| l["extension"] == ext).unwrap().clone();
    assert_eq!(by_ext("1002")["lamp_state"], "InCall", "reported Busy reads InCall");
    assert_eq!(by_ext("1002")["derived_from"], "reported_state");
    assert_eq!(by_ext("1002")["reported_state"], "Busy");
    assert!(by_ext("1002")["anchored_call_ids"].as_array().unwrap().is_empty());
    assert_eq!(by_ext("1003")["lamp_state"], "Held");
    assert_eq!(by_ext("1003")["derived_from"], "reported_state");

    // A duplicate subscription is a typed 409; self-watch is a 400.
    let (status, err) = subscribe(&addr, TENANT_A, "1001", "1002");
    assert_eq!(status, 409);
    assert_eq!(err["code"], "duplicate_blf_subscription");
    let (status, err) = subscribe(&addr, TENANT_A, "1001", "1001");
    assert_eq!(status, 400);
    assert_eq!(err["code"], "same_extension");

    // Extension-state listing echoes the reported input, honestly sourced.
    let (status, states) = request(
        &addr,
        "GET",
        &format!("/api/v1/extension-states?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(states.as_array().unwrap().len(), 2);
    assert!(states
        .as_array()
        .unwrap()
        .iter()
        .all(|st| st["presence_source"] == "reported_state_not_live_presence"));
}

#[test]
fn paging_and_intercom_tenant_isolation_and_auth() {
    let (addr, _store) = start("cm10isolation");

    // Auth: every CM-10 surface refuses a missing token.
    for (method, path) in [
        ("POST", "/api/v1/intercom-sessions"),
        ("POST", "/api/v1/paging-groups"),
        ("POST", "/api/v1/blf-subscriptions"),
        ("POST", "/api/v1/extension-states"),
        ("GET", "/api/v1/blf-lamps?tenant=interstitium-labs"),
        ("GET", "/api/v1/paging-groups?tenant=interstitium-labs"),
        ("GET", "/api/v1/intercom-sessions?tenant=interstitium-labs"),
    ] {
        let empty = json!({});
        let body = if method == "POST" { Some(&empty) } else { None };
        let (status, _) = request(&addr, method, path, None, body);
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
    }

    // Tenant A creates one of everything.
    assert_eq!(report_state(&addr, TENANT_A, "1002", "idle").0, 200);
    let (status, group) = request(
        &addr,
        "POST",
        "/api/v1/paging-groups",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "a-group", "member_extensions": ["1002"] })),
    );
    assert_eq!(status, 201);
    let gid = group["id"].as_str().unwrap().to_string();
    let (status, session) = request(
        &addr,
        "POST",
        "/api/v1/intercom-sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "initiator_extension": "1001", "target_extension": "1002" })),
    );
    assert_eq!(status, 201);
    let sid = session["id"].as_str().unwrap().to_string();
    assert_eq!(subscribe(&addr, TENANT_A, "1001", "1002").0, 201);

    // Tenant B sees none of it: lists are empty, reads are 404,
    // cross-tenant page / end attempts are 404, never leaks.
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/paging-groups?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/paging-groups/{gid}?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/paging-groups/{gid}/pages"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_B, "initiator_extension": "2001" })),
    );
    assert_eq!(status, 404, "tenant B cannot page tenant A's group");
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/intercom-sessions?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/intercom-sessions/{sid}?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/intercom-sessions/{sid}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_B })),
    );
    assert_eq!(status, 404);
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/blf-subscriptions?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/blf-lamps?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0, "tenant B has no lamps");
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/extension-states?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);

    // Tenant B's own reported state for the same extension number
    // does not change tenant A's intercom disposition inputs:
    // B reports 1002 busy, A's 1002 is still idle -> recorded_only.
    assert_eq!(report_state(&addr, TENANT_B, "1002", "busy").0, 200);
    let (status, s_a) = request(
        &addr,
        "POST",
        "/api/v1/intercom-sessions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "initiator_extension": "1001", "target_extension": "1002" })),
    );
    assert_eq!(status, 201);
    assert_eq!(s_a["disposition"], "recorded_only");
    assert_eq!(s_a["reported_target_state"], "Idle");
}
