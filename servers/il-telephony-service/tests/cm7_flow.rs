//! Lane L-73 integration tests for `il-telephony-service`: CM-7
//! transcription over in-process HTTP, in the `cm6_flow` style.
//! Spec row CM-7 as written: "**Transcription**: voicemail-to-text
//! in the inbox; call transcription feeding the AI layer | Shared
//! ASR pipeline (G-CM3's speech stack, used by CM-6/CM-21):
//! transcripts stored with the call/voicemail record | CUSTOM
//! (extension)". Every assertion also checks the honesty core:
//! `asr_seam` is "not_wired", `engine` is "none", a requested
//! transcript never self-completes and carries no text, and
//! ingested text is stored verbatim as reported. CM-21 summaries /
//! sentiment / action items are a SEPARATE row and are NOT built
//! or asserted here.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane73-test-token";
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

/// Create a box + deposit one message; returns (box_id, message_id).
fn box_with_message(addr: &str, tenant: &str) -> (String, String) {
    let (status, b) = request(
        addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 201);
    let box_id = b["id"].as_str().unwrap().to_string();
    let (status, m) = request(
        addr,
        "POST",
        &format!("/api/v1/voicemail-boxes/{box_id}/messages"),
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "caller": "+16175550199", "duration_secs": 30 })),
    );
    assert_eq!(status, 201);
    (box_id, m["id"].as_str().unwrap().to_string())
}

fn request_transcript(addr: &str, tenant: &str, kind: &str, subject_id: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/transcripts",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "subject_kind": kind, "subject_id": subject_id })),
    )
}

fn ingest(addr: &str, tenant: &str, tid: &str, body: Value) -> (u16, Value) {
    let mut b = body;
    b["tenant"] = json!(tenant);
    request(addr, "POST", &format!("/api/v1/transcripts/{tid}/ingest"), Some(TOKEN), Some(&b))
}

fn get_transcript(addr: &str, tenant: &str, tid: &str) -> (u16, Value) {
    request(
        addr,
        "GET",
        &format!("/api/v1/transcripts/{tid}?tenant={tenant}"),
        Some(TOKEN),
        None,
    )
}

const SEGMENTS: &str = "Please call me back about the estimate.";

fn sample_ingest() -> Value {
    json!({
        "language": "en",
        "reported_duration_secs": 30,
        "ingest_source": "test-asr-adapter",
        "segments": [
            { "speaker": "caller", "start_offset_secs": 0.0, "end_offset_secs": 12.0, "text": SEGMENTS },
            { "speaker": "caller", "text": "Thanks." }
        ]
    })
}

#[test]
fn request_creates_pending_that_does_not_self_complete() {
    let (addr, _store) = start("cm7pending");
    let (box_id, mid) = box_with_message(&addr, TENANT_A);
    let (status, t) = request_transcript(&addr, TENANT_A, "voicemail_message", &mid);
    assert_eq!(status, 201);
    assert_eq!(t["status"], "requested");
    assert_eq!(t["subject_kind"], "voicemail_message");
    assert_eq!(t["subject_id"], mid);
    assert_eq!(t["box_id"], box_id);
    assert_eq!(t["asr_seam"], "not_wired");
    assert_eq!(t["engine"], "none");
    assert_eq!(t["segments"].as_array().unwrap().len(), 0);
    assert!(t["full_text"].is_null(), "a pending transcript has no text");
    assert!(t["language"].is_null());
    let tid = t["id"].as_str().unwrap().to_string();

    // Re-reading it changes nothing: it never self-completes.
    let (status, again) = get_transcript(&addr, TENANT_A, &tid);
    assert_eq!(status, 200);
    assert_eq!(again["status"], "requested");
    assert!(again["full_text"].is_null());
    assert!(again["ingested_at"].is_null());

    // The CM-6 message still points nowhere, and the inbox
    // payload carries no transcript text.
    let (status, m) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-messages/{mid}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert!(m["transcript_ref"].is_null());
    let (status, inbox) = request(
        &addr,
        "GET",
        &format!("/api/v1/visual-voicemail?tenant={TENANT_A}&box_id={box_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert!(inbox["messages"][0]["transcript_text"].is_null());
    assert!(inbox["messages"][0]["transcript"].is_null());
}

#[test]
fn ingest_stores_verbatim_and_resolves_cm6_transcript_ref() {
    let (addr, _store) = start("cm7ingest");
    let (_box_id, mid) = box_with_message(&addr, TENANT_A);
    let (_, t) = request_transcript(&addr, TENANT_A, "voicemail_message", &mid);
    let tid = t["id"].as_str().unwrap().to_string();

    let (status, ing) = ingest(&addr, TENANT_A, &tid, sample_ingest());
    assert_eq!(status, 200);
    assert_eq!(ing["status"], "ingested");
    assert_eq!(ing["language"], "en");
    assert_eq!(ing["ingest_source"], "test-asr-adapter");
    // Stored verbatim, in order, offsets only as reported.
    assert_eq!(ing["segments"][0]["speaker"], "caller");
    assert_eq!(ing["segments"][0]["text"], SEGMENTS);
    assert_eq!(ing["segments"][0]["start_offset_secs"], 0.0);
    assert_eq!(ing["segments"][0]["end_offset_secs"], 12.0);
    assert!(ing["segments"][1]["start_offset_secs"].is_null());
    assert_eq!(ing["full_text"], format!("{SEGMENTS}\nThanks."));
    // Coverage derives only from the reported numbers:
    // 12 covered seconds of a reported 30.
    assert_eq!(ing["coverage"]["covered_secs"], 12.0);
    assert_eq!(ing["coverage"]["reported_duration_secs"], 30);
    assert_eq!(ing["coverage"]["coverage_ratio"], 0.4);
    assert!(ing["ingested_at"].is_i64());

    // The CM-6 record resolves through the service's own store.
    let (status, m) = request(
        &addr,
        "GET",
        &format!("/api/v1/voicemail-messages/{mid}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(m["transcript_ref"], tid);
    assert_eq!(
        m["transcript_seam"],
        "asr_engine_not_wired_adapter_ingest_only_cm7"
    );
    // A second ingest is an illegal transition: typed 409.
    let (status, err) = ingest(&addr, TENANT_A, &tid, sample_ingest());
    assert_eq!(status, 409);
    assert_eq!(err["code"], "illegal_transcript_transition");
}

#[test]
fn inbox_payload_carries_ingested_text() {
    let (addr, _store) = start("cm7inbox");
    let (box_id, mid) = box_with_message(&addr, TENANT_A);
    let (_, t) = request_transcript(&addr, TENANT_A, "voicemail_message", &mid);
    let tid = t["id"].as_str().unwrap().to_string();
    let (status, _) = ingest(&addr, TENANT_A, &tid, sample_ingest());
    assert_eq!(status, 200);

    // The row's "voicemail-to-text in the inbox", at service level.
    let (status, inbox) = request(
        &addr,
        "GET",
        &format!("/api/v1/visual-voicemail?tenant={TENANT_A}&box_id={box_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(inbox["delivery_level"], "service_level_api_only_no_app");
    assert_eq!(inbox["asr_seam"], "not_wired");
    let msg = &inbox["messages"][0];
    assert_eq!(msg["transcript_ref"], tid);
    assert_eq!(msg["transcript_text"], format!("{SEGMENTS}\nThanks."));
    assert_eq!(msg["transcript"]["id"], tid);
    assert_eq!(msg["transcript"]["status"], "ingested");
}

#[test]
fn call_subject_transcripts() {
    let (addr, _store) = start("cm7call");
    let (status, call) = request(
        &addr,
        "POST",
        "/api/v1/anchored-calls",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "caller": "+16175550199", "callee": "+16175550100",
            "endpoint": "desk", "address": "1002", "state": "active"
        })),
    );
    assert_eq!(status, 201);
    let call_id = call["id"].as_str().unwrap().to_string();

    let (status, t) = request_transcript(&addr, TENANT_A, "call", &call_id);
    assert_eq!(status, 201);
    assert_eq!(t["subject_kind"], "call");
    assert!(t["box_id"].is_null());
    let tid = t["id"].as_str().unwrap().to_string();
    let (status, ing) = ingest(&addr, TENANT_A, &tid, sample_ingest());
    assert_eq!(status, 200);
    assert_eq!(ing["subject_id"], call_id);

    // List by subject returns exactly this record — the read
    // surface CM-21 / CM-26 consume elsewhere.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/transcripts?tenant={TENANT_A}&subject_kind=call&subject_id={call_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["id"], tid);
    // No CM-21 outputs are claimed or present.
    assert!(list[0].get("summary").is_none());
    assert!(list[0].get("sentiment").is_none());
    assert!(list[0].get("action_items").is_none());
}

#[test]
fn failed_state_typed_reasons() {
    let (addr, _store) = start("cm7fail");
    let (_, mid) = box_with_message(&addr, TENANT_A);
    let (_, t) = request_transcript(&addr, TENANT_A, "voicemail_message", &mid);
    let tid = t["id"].as_str().unwrap().to_string();

    // An untyped / unknown reason is a typed 400.
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/transcripts/{tid}/fail"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "reason": "it broke" })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_failure_reason");

    let (status, f) = request(
        &addr,
        "POST",
        &format!("/api/v1/transcripts/{tid}/fail"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "reason": "audio_unavailable", "detail": "no audio pointer on the message" })),
    );
    assert_eq!(status, 200);
    assert_eq!(f["status"], "failed");
    assert_eq!(f["failure_reason"], "audio_unavailable");
    assert!(f["full_text"].is_null(), "a failed transcript has no text");

    // Failed is terminal: neither ingest nor a second fail moves it.
    let (status, _) = ingest(&addr, TENANT_A, &tid, sample_ingest());
    assert_eq!(status, 409);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/transcripts/{tid}/fail"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "reason": "adapter_timeout" })),
    );
    assert_eq!(status, 409);
}

#[test]
fn ingest_validation_and_missing_subjects() {
    let (addr, _store) = start("cm7valid");
    // A transcript against a subject that does not exist: 404.
    let (status, err) = request_transcript(&addr, TENANT_A, "voicemail_message", "vmsg-nope");
    assert_eq!(status, 404);
    assert_eq!(err["code"], "transcript_subject_not_found");
    let (status, _) = request_transcript(&addr, TENANT_A, "call", "call-nope");
    assert_eq!(status, 404);
    // A bad subject kind is a typed 400.
    let (status, err) = request_transcript(&addr, TENANT_A, "sms", "x");
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_subject_kind");

    let (_, mid) = box_with_message(&addr, TENANT_A);
    let (_, t) = request_transcript(&addr, TENANT_A, "voicemail_message", &mid);
    let tid = t["id"].as_str().unwrap().to_string();
    // Empty segments / empty text are rejected, nothing is stored.
    let (status, err) = ingest(&addr, TENANT_A, &tid, json!({ "segments": [] }));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_transcript_ingest");
    let (status, err) = ingest(
        &addr,
        TENANT_A,
        &tid,
        json!({ "segments": [{ "speaker": "caller", "text": "  " }] }),
    );
    assert_eq!(status, 400);
    assert!(err["details"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d == "empty_segment_text"));
    let (status, still) = get_transcript(&addr, TENANT_A, &tid);
    assert_eq!(status, 200);
    assert_eq!(still["status"], "requested");
}

#[test]
fn tenant_isolation_and_auth() {
    let (addr, _store) = start("cm7iso");
    let (box_id, mid) = box_with_message(&addr, TENANT_A);
    let (_, t) = request_transcript(&addr, TENANT_A, "voicemail_message", &mid);
    let tid = t["id"].as_str().unwrap().to_string();

    // Tenant B cannot see, list, ingest into, or fail A's record,
    // and cannot request a transcript against A's message.
    let (status, _) = get_transcript(&addr, TENANT_B, &tid);
    assert_eq!(status, 404);
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/transcripts?tenant={TENANT_B}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (status, _) = ingest(&addr, TENANT_B, &tid, sample_ingest());
    assert_eq!(status, 404);
    let (status, _) = request_transcript(&addr, TENANT_B, "voicemail_message", &mid);
    assert_eq!(status, 404);
    // Tenant B's inbox view of A's box does not exist at all.
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/visual-voicemail?tenant={TENANT_B}&box_id={box_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    // No token / bad token are refused.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/transcripts/{tid}?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/transcripts",
        Some("wrong-token"),
        Some(&json!({ "tenant": TENANT_A, "subject_kind": "call", "subject_id": "x" })),
    );
    assert_eq!(status, 401);
}
