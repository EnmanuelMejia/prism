//! Lane L-83 integration tests for `il-telephony-service`: CM-21
//! AI call intelligence over in-process HTTP, in the `cm7_flow`
//! style. Spec row CM-21 as written: "**AI call intelligence**
//! (RingSense class): real-time + post-call transcription,
//! summaries, action items, topic/sentiment flags on recorded
//! calls" — "G-CM3 over the CM-7 transcript pipeline; outputs
//! land on the call record (CM-26 analytics consume them)".
//! Every assertion also checks the honesty core: `analysis_seam`
//! is "not_wired", `analysis_engine` is "none", a record starts
//! in `awaiting_analysis` and never self-completes, and ingested
//! outputs are stored verbatim as reported. Transcription
//! itself is CM-7 and is NOT rebuilt or asserted here; CM-26 is
//! not modified — its join surface is the stable record id plus
//! the flags readable via this list/get API.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane83-test-token";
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

fn anchored_call(addr: &str, tenant: &str) -> String {
    let (status, call) = request(
        addr,
        "POST",
        "/api/v1/anchored-calls",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant, "caller": "+16175550199", "callee": "+16175550100",
            "endpoint": "desk", "address": "1002", "state": "active"
        })),
    );
    assert_eq!(status, 201);
    call["id"].as_str().unwrap().to_string()
}

fn create_intel(addr: &str, tenant: &str, call_id: &str, mode: Option<&str>) -> (u16, Value) {
    let mut body = json!({ "tenant": tenant, "call_id": call_id });
    if let Some(m) = mode {
        body["analysis_mode"] = json!(m);
    }
    request(addr, "POST", "/api/v1/call-intelligence", Some(TOKEN), Some(&body))
}

fn ingest(addr: &str, tenant: &str, rid: &str, body: Value) -> (u16, Value) {
    let mut b = body;
    b["tenant"] = json!(tenant);
    request(addr, "POST", &format!("/api/v1/call-intelligence/{rid}/ingest"), Some(TOKEN), Some(&b))
}

fn get_intel(addr: &str, tenant: &str, rid: &str) -> (u16, Value) {
    request(addr, "GET", &format!("/api/v1/call-intelligence/{rid}?tenant={tenant}"), Some(TOKEN), None)
}

fn get_call(addr: &str, tenant: &str, call_id: &str) -> (u16, Value) {
    request(addr, "GET", &format!("/api/v1/anchored-calls/{call_id}?tenant={tenant}"), Some(TOKEN), None)
}

const SUMMARY: &str = "Caller asked for the estimate and a Friday install.";

fn post_call_ingest() -> Value {
    json!({
        "analysis_mode": "post_call",
        "summary": SUMMARY,
        "summary_source": "test-analysis-adapter",
        "ingest_source": "test-analysis-adapter",
        "transcript_ref": "transcript-9",
        "action_items": [
            { "text": "Send the estimate", "assignee": "agent-7", "due": "2026-11-20" },
            { "text": "Confirm the install window" }
        ],
        "topic_flags": ["billing", "scheduling"],
        "sentiment_flags": ["neutral"]
    })
}

fn realtime_ingest(summary: &str, topics: Value) -> Value {
    json!({
        "analysis_mode": "realtime",
        "summary": summary,
        "summary_source": "test-realtime-adapter",
        "ingest_source": "test-realtime-adapter",
        "topic_flags": topics,
        "sentiment_flags": ["positive"]
    })
}

#[test]
fn creation_is_awaiting_analysis_and_never_self_completes() {
    let (addr, _store) = start("cm21await");
    let call_id = anchored_call(&addr, TENANT_A);
    let (status, rec) = create_intel(&addr, TENANT_A, &call_id, None);
    assert_eq!(status, 201);
    assert_eq!(rec["status"], "awaiting_analysis");
    assert_eq!(rec["call_id"], call_id);
    assert_eq!(rec["analysis_seam"], "not_wired");
    assert_eq!(rec["analysis_engine"], "none");
    assert_eq!(rec["revisions"].as_array().unwrap().len(), 0);
    assert!(rec["current_revision"].is_null());
    assert!(rec["analysis_mode"].is_null());
    let rid = rec["id"].as_str().unwrap().to_string();

    // Re-reading changes nothing: it never self-completes and
    // carries no summary, flags, or action items.
    let (status, again) = get_intel(&addr, TENANT_A, &rid);
    assert_eq!(status, 200);
    assert_eq!(again["status"], "awaiting_analysis");
    assert_eq!(again["revisions"].as_array().unwrap().len(), 0);

    // The call record's intelligence view agrees: no intelligence.
    let (status, call) = get_call(&addr, TENANT_A, &call_id);
    assert_eq!(status, 200);
    assert_eq!(call["intelligence"]["has_intelligence"], false);
    assert_eq!(call["intelligence"]["intelligence_record_id"], rid);
    assert_eq!(call["intelligence"]["status"], "awaiting_analysis");
    assert_eq!(call["intelligence"]["topic_flag_count"], 0);
    assert_eq!(call["intelligence"]["analysis_engine"], "none");

    // Exactly one record per (tenant, call).
    let (status, err) = create_intel(&addr, TENANT_A, &call_id, None);
    assert_eq!(status, 409);
    assert_eq!(err["code"], "duplicate_call_intelligence");
    // A bad reported mode at creation is a typed 400.
    let call2 = anchored_call(&addr, TENANT_A);
    let (status, err) = create_intel(&addr, TENANT_A, &call2, Some("batch"));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_analysis_mode");
}

#[test]
fn post_call_ingest_is_verbatim_and_flags_are_readable() {
    let (addr, _store) = start("cm21post");
    let call_id = anchored_call(&addr, TENANT_A);
    let (_, rec) = create_intel(&addr, TENANT_A, &call_id, Some("post_call"));
    let rid = rec["id"].as_str().unwrap().to_string();

    let (status, ing) = ingest(&addr, TENANT_A, &rid, post_call_ingest());
    assert_eq!(status, 200);
    assert_eq!(ing["status"], "analyzed");
    assert_eq!(ing["analysis_mode"], "post_call");
    assert_eq!(ing["revision_count"], 1);
    assert_eq!(ing["current_revision"], 1);
    let rev = &ing["revisions"][0];
    assert_eq!(rev["is_current"], true);
    // Stored verbatim, with its reported source.
    assert_eq!(rev["summary"], SUMMARY);
    assert_eq!(rev["summary_source"], "test-analysis-adapter");
    assert_eq!(rev["transcript_ref"], "transcript-9");
    assert_eq!(rev["action_items"][0]["text"], "Send the estimate");
    assert_eq!(rev["action_items"][0]["assignee"], "agent-7");
    assert_eq!(rev["action_items"][0]["due"], "2026-11-20");
    assert!(rev["action_items"][1]["assignee"].is_null());
    assert_eq!(rev["topic_flags"], json!(["billing", "scheduling"]));
    assert_eq!(rev["sentiment_flags"], json!(["neutral"]));
    assert_eq!(rev["analysis_seam"], "not_wired");
    assert_eq!(rev["analysis_engine"], "none");

    // The list/get API is the CM-26 join surface: stable id +
    // flags readable as reported data.
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/call-intelligence?tenant={TENANT_A}&call_id={call_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["id"], rid);
    assert_eq!(list[0]["revisions"][0]["topic_flags"], json!(["billing", "scheduling"]));
}

#[test]
fn second_post_call_ingest_is_a_typed_conflict_no_supersede() {
    let (addr, _store) = start("cm21conflict");
    let call_id = anchored_call(&addr, TENANT_A);
    let (_, rec) = create_intel(&addr, TENANT_A, &call_id, None);
    let rid = rec["id"].as_str().unwrap().to_string();
    assert_eq!(ingest(&addr, TENANT_A, &rid, post_call_ingest()).0, 200);

    // Documented rule: post-call is single-shot, no supersede.
    let (status, err) = ingest(&addr, TENANT_A, &rid, post_call_ingest());
    assert_eq!(status, 409);
    assert_eq!(err["code"], "post_call_already_ingested");
    // A realtime ingest against a post-call record conflicts too
    // (same single-shot code: the record is already ingested).
    let (status, err) = ingest(&addr, TENANT_A, &rid, realtime_ingest("x", json!(["billing"])));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "post_call_already_ingested");
    // The stored record is unchanged by either refused ingest.
    let (_, after) = get_intel(&addr, TENANT_A, &rid);
    assert_eq!(after["revision_count"], 1);
    assert_eq!(after["revisions"][0]["summary"], SUMMARY);
}

#[test]
fn realtime_ingests_append_revisions_with_history_and_current() {
    let (addr, _store) = start("cm21realtime");
    let call_id = anchored_call(&addr, TENANT_A);
    let (_, rec) = create_intel(&addr, TENANT_A, &call_id, Some("realtime"));
    let rid = rec["id"].as_str().unwrap().to_string();

    let (status, first) = ingest(&addr, TENANT_A, &rid, realtime_ingest("Partial: greeting.", json!(["sales"])));
    assert_eq!(status, 200);
    assert_eq!(first["revision_count"], 1);
    assert_eq!(first["revisions"][0]["is_current"], true);

    let (status, second) = ingest(
        &addr,
        TENANT_A,
        &rid,
        realtime_ingest("Partial: greeting and billing question.", json!(["sales", "billing"])),
    );
    assert_eq!(status, 200);
    assert_eq!(second["status"], "analyzed");
    assert_eq!(second["revision_count"], 2);
    assert_eq!(second["current_revision"], 2);
    // History retained verbatim; only the latest is current.
    assert_eq!(second["revisions"][0]["summary"], "Partial: greeting.");
    assert_eq!(second["revisions"][0]["is_current"], false);
    assert_eq!(second["revisions"][1]["summary"], "Partial: greeting and billing question.");
    assert_eq!(second["revisions"][1]["is_current"], true);

    // A post-call ingest against a realtime record is a mode
    // mismatch, typed 409.
    let (status, err) = ingest(&addr, TENANT_A, &rid, post_call_ingest());
    assert_eq!(status, 409);
    assert_eq!(err["code"], "analysis_mode_mismatch");
    let (_, after) = get_intel(&addr, TENANT_A, &rid);
    assert_eq!(after["revision_count"], 2);
}

#[test]
fn call_record_intelligence_view_counts_stored_reported_flags() {
    let (addr, _store) = start("cm21view");
    let call_id = anchored_call(&addr, TENANT_A);
    // Before any record exists: a zero view, not an error.
    let (status, call) = get_call(&addr, TENANT_A, &call_id);
    assert_eq!(status, 200);
    assert_eq!(call["intelligence"]["has_intelligence"], false);
    assert!(call["intelligence"]["intelligence_record_id"].is_null());

    let (_, rec) = create_intel(&addr, TENANT_A, &call_id, None);
    let rid = rec["id"].as_str().unwrap().to_string();
    assert_eq!(ingest(&addr, TENANT_A, &rid, post_call_ingest()).0, 200);

    let (status, call) = get_call(&addr, TENANT_A, &call_id);
    assert_eq!(status, 200);
    let view = &call["intelligence"];
    assert_eq!(view["has_intelligence"], true);
    assert_eq!(view["intelligence_record_id"], rid);
    assert_eq!(view["current_revision"], 1);
    assert_eq!(view["revision_count"], 1);
    // Counts derived purely by counting stored reported data:
    // 2 topics, 1 sentiment, 2 action items in the ingest above.
    assert_eq!(view["topic_flag_count"], 2);
    assert_eq!(view["sentiment_flag_count"], 1);
    assert_eq!(view["action_item_count"], 2);
    assert_eq!(view["counts_derived_from"], "stored_reported_revisions_current_only");
    // The list payload for the tenant carries the same view.
    let (status, calls) = request(&addr, "GET", &format!("/api/v1/anchored-calls?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(calls[0]["intelligence"]["topic_flag_count"], 2);
}

#[test]
fn ingest_validation_rejects_untyped_flags_and_sourceless_summaries() {
    let (addr, _store) = start("cm21valid");
    let call_id = anchored_call(&addr, TENANT_A);
    let (_, rec) = create_intel(&addr, TENANT_A, &call_id, None);
    let rid = rec["id"].as_str().unwrap().to_string();

    // Unknown topic / sentiment values are typed 400s, not stored.
    let mut bad = post_call_ingest();
    bad["topic_flags"] = json!(["vibes"]);
    let (status, err) = ingest(&addr, TENANT_A, &rid, bad);
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_call_intelligence_ingest");
    assert!(err["details"].as_array().unwrap().iter().any(|d| d == "bad_topic_flag"));
    let mut bad = post_call_ingest();
    bad["sentiment_flags"] = json!(["ecstatic"]);
    let (status, err) = ingest(&addr, TENANT_A, &rid, bad);
    assert_eq!(status, 400);
    assert!(err["details"].as_array().unwrap().iter().any(|d| d == "bad_sentiment_flag"));
    // A summary without its reported source is refused.
    let mut bad = post_call_ingest();
    bad.as_object_mut().unwrap().remove("summary_source");
    let (status, err) = ingest(&addr, TENANT_A, &rid, bad);
    assert_eq!(status, 400);
    assert!(err["details"].as_array().unwrap().iter().any(|d| d == "missing_summary_source"));
    // An empty ingest is refused; a bad mode is a typed 400.
    let (status, err) = ingest(&addr, TENANT_A, &rid, json!({ "analysis_mode": "post_call" }));
    assert_eq!(status, 400);
    assert!(err["details"].as_array().unwrap().iter().any(|d| d == "empty_intelligence_ingest"));
    let (status, err) = ingest(&addr, TENANT_A, &rid, json!({ "analysis_mode": "batch", "topic_flags": ["billing"] }));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_analysis_mode");
    // Nothing was stored by any refused ingest.
    let (_, after) = get_intel(&addr, TENANT_A, &rid);
    assert_eq!(after["status"], "awaiting_analysis");
    assert_eq!(after["revision_count"], 0);
}

#[test]
fn missing_subject_404_and_tenant_isolation_and_auth() {
    let (addr, _store) = start("cm21iso");
    // A record against a call that does not exist: typed 404.
    let (status, err) = create_intel(&addr, TENANT_A, "call-nope", None);
    assert_eq!(status, 404);
    assert_eq!(err["code"], "call_intelligence_subject_not_found");

    let call_id = anchored_call(&addr, TENANT_A);
    let (_, rec) = create_intel(&addr, TENANT_A, &call_id, None);
    let rid = rec["id"].as_str().unwrap().to_string();
    assert_eq!(ingest(&addr, TENANT_A, &rid, post_call_ingest()).0, 200);

    // Tenant B cannot see, list, or ingest into A's record, and
    // cannot create a record against A's call.
    let (status, _) = get_intel(&addr, TENANT_B, &rid);
    assert_eq!(status, 404);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/call-intelligence?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (status, _) = ingest(&addr, TENANT_B, &rid, post_call_ingest());
    assert_eq!(status, 404);
    let (status, _) = create_intel(&addr, TENANT_B, &call_id, None);
    assert_eq!(status, 404);
    // Tenant B's view of A's call does not exist at all.
    let (status, _) = get_call(&addr, TENANT_B, &call_id);
    assert_eq!(status, 404);
    // No token / bad token are refused.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/call-intelligence/{rid}?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/call-intelligence",
        Some("wrong-token"),
        Some(&json!({ "tenant": TENANT_A, "call_id": call_id })),
    );
    assert_eq!(status, 401);
}
