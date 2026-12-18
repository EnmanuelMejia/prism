//! Lane L-70 integration tests for `il-telephony-service`: CM-6
//! voicemail over in-process HTTP, in the `api_flow` / `cm10_flow`
//! style. Spec row CM-6 as written: "**Voicemail**: personal +
//! shared/department boxes, per-state greetings,
//! voicemail-to-email, message-waiting indication, visual
//! voicemail in the apps | Comms core voicemail store on Garage;
//! delivery into Mail (Stalwart) as audio + attachment | CUSTOM
//! (extension)". Every assertion also checks the honesty stamps:
//! `media_seam` is "not_wired", `audio_available` is false, no
//! duration is invented, voicemail-to-email deliveries stay
//! "not_delivered" with the Mail seam named, and visual voicemail
//! declares itself a service-level API surface, not an app.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane70-test-token";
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

fn create_box(addr: &str, tenant: &str, body: Value) -> (u16, Value) {
    let mut b = body;
    b["tenant"] = json!(tenant);
    request(addr, "POST", "/api/v1/voicemail-boxes", Some(TOKEN), Some(&b))
}

fn deposit(addr: &str, tenant: &str, box_id: &str, body: Value) -> (u16, Value) {
    let mut b = body;
    b["tenant"] = json!(tenant);
    request(
        addr,
        "POST",
        &format!("/api/v1/voicemail-boxes/{box_id}/messages"),
        Some(TOKEN),
        Some(&b),
    )
}

fn transition(addr: &str, tenant: &str, msg_id: &str, to: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/voicemail-messages/{msg_id}/transition"),
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "to_state": to })),
    )
}

fn mwi(addr: &str, tenant: &str, box_id: &str) -> Value {
    let (status, v) = request(
        addr,
        "GET",
        &format!("/api/v1/voicemail-boxes/{box_id}/mwi?tenant={tenant}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    v
}

#[test]
fn box_crud_and_shared_membership() {
    let (addr, _store) = start("cm6boxes");
    // Personal box.
    let (status, b) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" }),
    );
    assert_eq!(status, 201);
    assert_eq!(b["kind"], "personal");
    assert_eq!(b["owner_extension"], "1002");
    assert_eq!(b["media_seam"], "not_wired");
    assert_eq!(b["storage_seam"], "garage_not_wired");
    let box_id = b["id"].as_str().unwrap().to_string();

    // Personal without an owner is a typed validation failure.
    let (status, err) = create_box(&addr, TENANT_A, json!({ "name": "x", "kind": "personal" }));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_voicemail_box");
    assert!(err["details"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d == "personal_box_requires_owner_extension"));

    // Shared/department box with a member list.
    let (status, s) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Support", "kind": "shared", "member_extensions": ["1002", "1003"] }),
    );
    assert_eq!(status, 201);
    assert_eq!(s["member_extensions"], json!(["1002", "1003"]));
    // "department" is accepted as the shared kind's alias.
    let (status, d) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Sales", "kind": "department", "member_extensions": ["1004"] }),
    );
    assert_eq!(status, 201);
    assert_eq!(d["kind"], "shared");
    // Shared without members fails validation.
    let (status, _) = create_box(&addr, TENANT_A, json!({ "name": "Empty", "kind": "shared" }));
    assert_eq!(status, 400);

    // List + get + update + delete.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 3);
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/voicemail-boxes/{box_id}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Enmanuel M", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 200);
    let (status, got) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes/{box_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(got["name"], "Enmanuel M");
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/voicemail-boxes/{box_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes/{box_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn deposit_and_state_transitions_with_illegal_typed_error() {
    let (addr, _store) = start("cm6msgs");
    let (_, b) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" }),
    );
    let box_id = b["id"].as_str().unwrap().to_string();

    // Deposit: no duration was reported, so none is invented.
    let (status, m) = deposit(
        &addr,
        TENANT_A,
        &box_id,
        json!({ "caller": "+16175550199", "callee_extension": "1002", "audio_ref": "garage://vm/a.wav" }),
    );
    assert_eq!(status, 201);
    assert_eq!(m["state"], "New");
    assert_eq!(m["audio_available"], false);
    assert_eq!(m["media_seam"], "not_wired");
    assert!(m["duration_secs"].is_null());
    assert!(m["transcript_ref"].is_null());
    // CM-7 (lane L-73) superseded this one seam wording: the
    // record/ingest path is real, the ASR engine is still not wired.
    assert_eq!(
        m["transcript_seam"],
        "asr_engine_not_wired_adapter_ingest_only_cm7"
    );
    let mid = m["id"].as_str().unwrap().to_string();

    // An adapter-reported duration is carried verbatim.
    let (status, m2) = deposit(
        &addr,
        TENANT_A,
        &box_id,
        json!({ "caller": "+16175550100", "duration_secs": 42 }),
    );
    assert_eq!(status, 201);
    assert_eq!(m2["duration_secs"], 42);

    // New -> Deleted directly is illegal: typed 409.
    let (status, err) = transition(&addr, TENANT_A, &mid, "deleted");
    assert_eq!(status, 409);
    assert_eq!(err["code"], "illegal_voicemail_transition");
    // Legal walk: New -> Heard -> Saved -> Trashed -> Heard (restore)
    // -> Trashed -> Deleted (permanent, pointer cleared).
    for to in ["heard", "saved", "trashed"] {
        let (status, _) = transition(&addr, TENANT_A, &mid, to);
        assert_eq!(status, 200, "to {to}");
    }
    // Trashed messages leave the default visual list but are listed by state.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes/{box_id}/messages?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (status, trash) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes/{box_id}/messages?tenant={TENANT_A}&state=trashed"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(trash.as_array().unwrap().len(), 1);
    let (status, restored) = transition(&addr, TENANT_A, &mid, "heard");
    assert_eq!(status, 200);
    assert!(restored["trashed_at"].is_null());
    let (status, _) = transition(&addr, TENANT_A, &mid, "trashed");
    assert_eq!(status, 200);
    let (status, gone) = transition(&addr, TENANT_A, &mid, "deleted");
    assert_eq!(status, 200);
    assert_eq!(gone["state"], "Deleted");
    assert!(gone["audio_ref"].is_null(), "permanent deletion clears the pointer");
    // Deleted is terminal.
    let (status, _) = transition(&addr, TENANT_A, &mid, "heard");
    assert_eq!(status, 409);
    // Deposit against a missing box is a 404.
    let (status, _) = deposit(&addr, TENANT_A, "vmbox-nope", json!({ "caller": "+1" }));
    assert_eq!(status, 404);
}

#[test]
fn greetings_are_per_state_records() {
    let (addr, _store) = start("cm6greet");
    let (_, b) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" }),
    );
    let box_id = b["id"].as_str().unwrap().to_string();
    for state in ["default", "busy", "no_answer", "extended_absence"] {
        let (status, g) = request(
            &addr,
            "POST",
            "/api/v1/voicemail-greetings",
            Some(TOKEN),
            Some(&json!({
                "tenant": TENANT_A, "box_id": box_id, "greeting_state": state,
                "audio_ref": format!("garage://greetings/{state}.wav")
            })),
        );
        assert_eq!(status, 201, "state {state}");
        assert_eq!(g["audio_is_pointer_only"], true);
        assert_eq!(g["media_seam"], "not_wired");
    }
    // One greeting per (box, state): a duplicate is a typed 409.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-greetings",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "box_id": box_id, "greeting_state": "busy" })),
    );
    assert_eq!(status, 409);
    assert_eq!(err["code"], "duplicate_greeting_state");
    // A bad state and a missing box are typed failures.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-greetings",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "box_id": box_id, "greeting_state": "lunch" })),
    );
    assert_eq!(status, 400);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-greetings",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "box_id": "vmbox-nope", "greeting_state": "busy" })),
    );
    assert_eq!(status, 404);
    // List for the box carries all four states.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-greetings?tenant={TENANT_A}&box_id={box_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 4);
}

#[test]
fn voicemail_to_email_delivery_record_is_honest() {
    let (addr, _store) = start("cm6email");
    // Box with voicemail-to-email enabled.
    let (_, b) = create_box(
        &addr,
        TENANT_A,
        json!({
            "name": "Enmanuel", "kind": "personal", "owner_extension": "1002",
            "voicemail_to_email_enabled": true, "email_recipient": "owner@example.com"
        }),
    );
    let box_id = b["id"].as_str().unwrap().to_string();
    let (status, m) = deposit(
        &addr,
        TENANT_A,
        &box_id,
        json!({ "caller": "+16175550199", "audio_ref": "garage://vm/b.wav" }),
    );
    assert_eq!(status, 201);
    let d = &m["email_delivery"];
    assert_eq!(d["delivery_state"], "not_delivered");
    assert_eq!(d["delivery_seam"], "mail_not_wired");
    assert_eq!(d["recipient"], "owner@example.com");
    assert_eq!(d["attachment_ref"], "garage://vm/b.wav");
    // The delivery record is listable and says the same.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-deliveries?tenant={TENANT_A}&box_id={box_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    // A box without the feature creates NO delivery record.
    let (_, b2) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Quiet", "kind": "personal", "owner_extension": "1005" }),
    );
    let box2 = b2["id"].as_str().unwrap().to_string();
    let (status, m2) = deposit(&addr, TENANT_A, &box2, json!({ "caller": "+16175550199" }));
    assert_eq!(status, 201);
    assert!(m2.get("email_delivery").is_none());
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-deliveries?tenant={TENANT_A}&box_id={box2}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    // Enabling the feature without a recipient is rejected.
    let (status, _) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Bad", "kind": "personal", "owner_extension": "1006", "voicemail_to_email_enabled": true }),
    );
    assert_eq!(status, 400);
}

#[test]
fn mwi_derivation_turns_on_and_off() {
    let (addr, _store) = start("cm6mwi");
    let (_, b) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Support", "kind": "shared", "member_extensions": ["1002", "1003"] }),
    );
    let box_id = b["id"].as_str().unwrap().to_string();
    let off = mwi(&addr, TENANT_A, &box_id);
    assert_eq!(off["mwi_on"], false);
    assert_eq!(off["new_count"], 0);
    assert_eq!(off["derived_from"], "voicemail_messages");
    assert_eq!(off["extensions"], json!(["1002", "1003"]));
    assert_eq!(off["sip_mwi_notify"], "not_wired");
    let (_, m) = deposit(&addr, TENANT_A, &box_id, json!({ "caller": "+16175550199" }));
    let mid = m["id"].as_str().unwrap().to_string();
    let on = mwi(&addr, TENANT_A, &box_id);
    assert_eq!(on["mwi_on"], true);
    assert_eq!(on["new_count"], 1);
    let (status, _) = transition(&addr, TENANT_A, &mid, "heard");
    assert_eq!(status, 200);
    let off = mwi(&addr, TENANT_A, &box_id);
    assert_eq!(off["mwi_on"], false);
}

#[test]
fn visual_voicemail_is_the_service_level_api() {
    let (addr, _store) = start("cm6visual");
    let (_, b) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" }),
    );
    let box_id = b["id"].as_str().unwrap().to_string();
    let _ = deposit(&addr, TENANT_A, &box_id, json!({ "caller": "+16175550199" }));
    let (status, v) = request(
        &addr,
        "GET",
        &format!("/api/v1/visual-voicemail?tenant={TENANT_A}&box_id={box_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(v["surface"], "visual_voicemail");
    assert_eq!(v["delivery_level"], "service_level_api_only_no_app");
    assert_eq!(v["audio_available"], false);
    assert_eq!(v["messages"].as_array().unwrap().len(), 1);
    assert_eq!(
        v["messages"][0]["visual_voicemail"],
        "service_level_api_metadata_only_no_audio_no_app"
    );
}

#[test]
fn tenant_isolation_and_auth() {
    let (addr, _store) = start("cm6iso");
    let (_, b) = create_box(
        &addr,
        TENANT_A,
        json!({ "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" }),
    );
    let box_id = b["id"].as_str().unwrap().to_string();
    let (_, m) = deposit(&addr, TENANT_A, &box_id, json!({ "caller": "+16175550199" }));
    let mid = m["id"].as_str().unwrap().to_string();
    // Tenant B sees none of tenant A's boxes, messages or MWI.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes/{box_id}?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-messages/{mid}?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes/{box_id}/mwi?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = transition(&addr, TENANT_B, &mid, "heard");
    assert_eq!(status, 404);
    // No token / bad token are refused.
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-boxes?tenant={TENANT_A}"),
        None,
        None,
    );
    assert_eq!(status, 401);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some("wrong-token"),
        Some(&json!({ "tenant": TENANT_A, "name": "x", "kind": "personal", "owner_extension": "1" })),
    );
    assert_eq!(status, 401);
}
