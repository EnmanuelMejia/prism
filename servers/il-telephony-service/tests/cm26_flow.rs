//! Lane L-61 integration tests for `il-telephony-service`: CM-26
//! analytics + reporting over in-process HTTP, in the `api_flow` /
//! `cm5_flow` / `cm9_flow` style. Spec row CM-26 as written:
//! "Analytics + reporting: call detail records, dashboards
//! (volume, answer rate, queue performance, missed-call analysis),
//! QoS reports (MOS/jitter/loss class), scheduled report delivery"
//! — "Comms core CDR store + reporting service; AI flags (CM-21)
//! join the same record".
//! Honesty assertions throughout: a CDR exists only for a
//! finalized (Ended) anchored call or an adapter-reported call;
//! QoS aggregates only reported samples; dashboards are API
//! payloads ("api_payload_only_no_ui"); a report schedule is a
//! definition only ("not_delivered").

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane61-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";
// 2026-11-16 00:00:00 UTC.
const DAY0: i64 = 1_794_787_200;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!("il-telephony-test-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    let config = TelephonyConfig { auth: ServiceAuth::new(&[TOKEN], None) };
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn request(addr: &str, method: &str, path: &str, token: Option<&str>, body: Option<&Value>) -> (u16, Value) {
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

fn ingest(addr: &str, tenant: &str, caller: &str, disposition: &str, started_at: i64, extra: Value) -> (u16, Value) {
    let mut body = json!({
        "tenant": tenant,
        "caller": caller,
        "callee": "+14075550300",
        "started_at": started_at,
        "ended_at": started_at + 60,
        "disposition": disposition,
    });
    if let (Some(dst), Some(src)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    request(addr, "POST", "/api/v1/cdrs", Some(TOKEN), Some(&body))
}

fn summary(addr: &str, tenant: &str) -> Value {
    let (status, v) = request(addr, "GET", &format!("/api/v1/analytics/summary?tenant={tenant}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    v
}

#[test]
fn cdr_created_only_for_finalized_calls() {
    let (addr, _store) = start("cm26finalize");
    // Anchor a call (ringing), try to finalize before it ends.
    let (status, call) = request(&addr, "POST", "/api/v1/anchored-calls", Some(TOKEN), Some(&json!({
        "tenant": TENANT_A, "caller": "+16175550199", "callee": "+14075550300",
        "endpoint": "desk", "address": "addr-desk", "state": "active"
    })));
    assert_eq!(status, 201);
    let call_id = call["id"].as_str().unwrap().to_string();

    let (status, err) = request(&addr, "POST", &format!("/api/v1/anchored-calls/{call_id}/finalize-cdr"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "disposition": "answered" })));
    assert_eq!(status, 409, "no CDR for a call that has not ended");
    assert_eq!(err["code"], "cdr_call_not_finalized");
    let (status, items) = request(&addr, "GET", &format!("/api/v1/cdrs?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0, "the refused finalization created nothing");

    // A bad disposition is refused typed, before any state change.
    let (status, err) = request(&addr, "POST", &format!("/api/v1/anchored-calls/{call_id}/finalize-cdr"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "disposition": "sort_of_answered" })));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_disposition");

    // End the call, then finalize: the CDR derives from the call record.
    let (status, _) = request(&addr, "POST", &format!("/api/v1/anchored-calls/{call_id}/end"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })));
    assert_eq!(status, 200);
    let (status, cdr) = request(&addr, "POST", &format!("/api/v1/anchored-calls/{call_id}/finalize-cdr"), Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "disposition": "answered",
            "ai_flags": { "topics": ["billing"], "sentiment": "neutral", "flags": ["cm21-reported"] }
        })));
    assert_eq!(status, 201);
    assert_eq!(cdr["call_id"], call_id);
    assert_eq!(cdr["caller"], "+16175550199");
    assert_eq!(cdr["callee"], "+14075550300");
    assert_eq!(cdr["disposition"], "answered");
    assert_eq!(cdr["source"], "anchored_call_finalize");
    assert_eq!(cdr["started_at"], call["created_at"]);
    assert_eq!(cdr["duration_secs"], cdr["ended_at"].as_i64().unwrap() - cdr["started_at"].as_i64().unwrap());
    assert_eq!(cdr["qos"], Value::Null, "finalization invents no QoS");
    assert_eq!(cdr["qos_measured"], false);
    assert_eq!(cdr["ai_flags"]["topics"][0], "billing", "CM-21 flags join the same record, as reported");
    assert_eq!(cdr["ai_flags"]["source"], "cm21_reported_only_not_generated_here");

    // One call, one CDR.
    let (status, err) = request(&addr, "POST", &format!("/api/v1/anchored-calls/{call_id}/finalize-cdr"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "disposition": "answered" })));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "duplicate_cdr");

    // Unknown call is a 404, and ingest validates its window/disposition.
    let (status, _) = request(&addr, "POST", "/api/v1/anchored-calls/nope/finalize-cdr", Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "disposition": "answered" })));
    assert_eq!(status, 404);
    let (status, err) = ingest(&addr, TENANT_A, "+1x", "answered", 100, json!({ "ended_at": 50 }));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_cdr_window");
}

#[test]
fn answer_rate_definition_and_empty_set_null() {
    let (addr, _store) = start("cm26rate");
    let empty = summary(&addr, TENANT_A);
    assert_eq!(empty["total_cdrs"], 0);
    assert_eq!(empty["answer_rate"], Value::Null, "empty set: null, never 0/0 presented as a rate");
    assert_eq!(empty["answer_rate_denominator"], 0);
    assert!(empty["definitions"]["answer_rate"].as_str().unwrap().contains("answered / (answered + missed)"),
        "the payload states its own definition");

    assert_eq!(ingest(&addr, TENANT_A, "+1a", "answered", DAY0, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1b", "answered", DAY0 + 60, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1c", "answered", DAY0 + 120, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1d", "missed", DAY0 + 180, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1e", "rejected", DAY0 + 240, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1f", "voicemail", DAY0 + 300, json!({})).0, 201);
    let s = summary(&addr, TENANT_A);
    assert_eq!(s["total_cdrs"], 6);
    assert_eq!(s["answer_rate"], 0.75, "3 / (3 + 1); rejected and voicemail excluded");
    assert_eq!(s["answer_rate_denominator"], 4);
}

#[test]
fn volume_buckets_by_period() {
    let (addr, _store) = start("cm26volume");
    assert_eq!(ingest(&addr, TENANT_A, "+1a", "answered", DAY0 + 100, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1b", "missed", DAY0 + 1800, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1c", "answered", DAY0 + 3600, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1d", "answered", DAY0 + 86_400, json!({})).0, 201);

    let (status, s) = request(&addr, "GET", &format!("/api/v1/analytics/summary?tenant={TENANT_A}&granularity=hour"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let buckets = s["volume_buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 3);
    assert_eq!(buckets[0]["bucket_start"], DAY0);
    assert_eq!(buckets[0]["total"], 2);
    assert_eq!(buckets[0]["answered"], 1);
    assert_eq!(buckets[0]["missed"], 1);
    assert_eq!(buckets[1]["bucket_start"], DAY0 + 3600);

    let (status, s) = request(&addr, "GET", &format!("/api/v1/analytics/summary?tenant={TENANT_A}&granularity=day"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let buckets = s["volume_buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 2);
    assert_eq!(buckets[0]["total"], 3);
    assert_eq!(buckets[1]["total"], 1);

    // The period filter bounds buckets to [from, to).
    let (status, s) = request(&addr, "GET",
        &format!("/api/v1/analytics/summary?tenant={TENANT_A}&from={}&to={}", DAY0 + 3600, DAY0 + 7200), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(s["total_cdrs"], 1);
    let (status, err) = request(&addr, "GET", &format!("/api/v1/analytics/summary?tenant={TENANT_A}&granularity=week"), Some(TOKEN), None);
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_granularity");
}

#[test]
fn queue_performance_from_queue_records() {
    let (addr, _store) = start("cm26queues");
    let (status, q) = request(&addr, "POST", "/api/v1/call-queues", Some(TOKEN), Some(&json!({
        "tenant": TENANT_A, "name": "support",
        "members": [{ "member_id": "ana", "address": "201" }],
        "ring_strategy": "Simultaneous",
        "overflow": { "type": "ToVoicemail", "box_ref": "box-support" }
    })));
    assert_eq!(status, 201);
    let qid = q["id"].as_str().unwrap().to_string();

    // Two entries: one dequeued after ~120s of waiting, one still waiting.
    let t = now();
    let (status, e1) = request(&addr, "POST", &format!("/api/v1/call-queues/{qid}/entries"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "caller": "+16175550199", "enqueued_at": t - 120 })));
    assert_eq!(status, 201);
    let e1_id = e1["id"].as_str().unwrap().to_string();
    let (status, _) = request(&addr, "POST", &format!("/api/v1/call-queues/{qid}/entries"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "caller": "+14075550111", "enqueued_at": t - 30 })));
    assert_eq!(status, 201);
    let (status, _) = request(&addr, "POST", &format!("/api/v1/call-queues/{qid}/entries/{e1_id}/dequeue"), Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })));
    assert_eq!(status, 200);

    // CDRs carrying the queue id: one answered, one missed + overflowed.
    assert_eq!(ingest(&addr, TENANT_A, "+16175550199", "answered", DAY0, json!({ "queue_id": qid })).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+14075550111", "missed", DAY0 + 60,
        json!({ "queue_id": qid, "queue_overflowed": true, "overflow_disposition": "voicemail" })).0, 201);
    // A CDR for a different queue must not leak into this queue's row.
    assert_eq!(ingest(&addr, TENANT_A, "+1999", "answered", DAY0, json!({ "queue_id": "queue-other" })).0, 201);

    let (status, report) = request(&addr, "GET", &format!("/api/v1/analytics/queues?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(report["dashboard_delivery"], "api_payload_only_no_ui");
    let queues = report["queues"].as_array().unwrap();
    let row = queues.iter().find(|r| r["queue_id"] == qid).expect("queue row present");
    assert_eq!(row["offered"], 2, "offered counts queue entry records");
    assert_eq!(row["answered"], 1);
    assert_eq!(row["overflowed"], 1);
    assert_eq!(row["cdr_total"], 2);
    assert_eq!(row["wait_sample_size"], 1, "only the dequeued entry contributes a wait");
    let wait = row["average_wait_secs"].as_f64().unwrap();
    assert!((100.0..140.0).contains(&wait), "average wait from entry records (~120s), got {wait}");
    let other = queues.iter().find(|r| r["queue_id"] == "queue-other").expect("cdr-only queue row present");
    assert_eq!(other["offered"], 0);
    assert_eq!(other["average_wait_secs"], Value::Null, "no dequeued entries: null wait, never invented");
}

#[test]
fn missed_call_analysis_groups_and_retains_callers() {
    let (addr, _store) = start("cm26missed");
    assert_eq!(ingest(&addr, TENANT_A, "+16175550199", "missed", DAY0 + 100, json!({ "queue_id": "queue-1" })).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+14075550111", "missed", DAY0 + 700, json!({ "queue_id": "queue-1" })).0, 201);
    let (status, third) = ingest(&addr, TENANT_A, "+12125550100", "missed", DAY0 + 7200, json!({ "callee": "+14075550999" }));
    assert_eq!(status, 201);
    let _ = third;
    assert_eq!(ingest(&addr, TENANT_A, "+1999", "answered", DAY0 + 100, json!({})).0, 201);

    let (status, report) = request(&addr, "GET", &format!("/api/v1/analytics/missed-calls?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(report["total_missed"], 3);
    let by_did = report["by_did"].as_array().unwrap();
    assert_eq!(by_did[0]["key"], "+14075550300");
    assert_eq!(by_did[0]["count"], 2);
    assert!(by_did.iter().any(|g| g["key"] == "+14075550999" && g["count"] == 1));
    let by_queue = report["by_queue"].as_array().unwrap();
    assert!(by_queue.iter().any(|g| g["key"] == "queue-1" && g["count"] == 2));
    assert!(by_queue.iter().any(|g| g["key"] == "no_queue" && g["count"] == 1));
    let by_hour = report["by_hour"].as_array().unwrap();
    assert!(by_hour.iter().any(|g| g["key"] == DAY0.to_string() && g["count"] == 2), "hour groups keyed by bucket start");
    let callback = report["callback_list"].as_array().unwrap();
    assert_eq!(callback.len(), 3);
    let callers: Vec<&str> = callback.iter().map(|c| c["caller"].as_str().unwrap()).collect();
    assert!(callers.contains(&"+16175550199") && callers.contains(&"+14075550111") && callers.contains(&"+12125550100"),
        "every missed caller is retained for the callback list");
    assert!(callback.iter().all(|c| c["callee"].is_string() && c["started_at"].is_i64()));
}

#[test]
fn qos_aggregates_only_reported_samples_never_synthesizes() {
    let (addr, _store) = start("cm26qos");
    assert_eq!(ingest(&addr, TENANT_A, "+1a", "answered", DAY0, json!({
        "qos": { "mos": 4.0, "jitter_ms": 10.0, "packet_loss_pct": 1.0 }
    })).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1b", "answered", DAY0 + 60, json!({
        "qos": { "mos": 5.0, "packet_loss_pct": 3.0, "latency_ms": 80.0 }
    })).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1c", "missed", DAY0 + 120, json!({})).0, 201);

    let (status, report) = request(&addr, "GET", &format!("/api/v1/analytics/qos?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(report["total_cdrs"], 3);
    let qos = &report["qos"];
    assert_eq!(qos["sample_size"], 2);
    assert_eq!(qos["unmeasured_count"], 1, "the CDR with no qos block is counted unmeasured and excluded");
    assert_eq!(qos["mos"]["average"], 4.5);
    assert_eq!(qos["mos"]["sample_size"], 2);
    assert_eq!(qos["jitter_ms"]["average"], 10.0);
    assert_eq!(qos["jitter_ms"]["sample_size"], 1, "only one sample reported jitter");
    assert_eq!(qos["packet_loss_pct"]["average"], 2.0);
    assert_eq!(qos["latency_ms"]["average"], 80.0);

    // A tenant with CDRs but no QoS at all: averages are null, not invented.
    assert_eq!(ingest(&addr, TENANT_B, "+1z", "answered", DAY0, json!({})).0, 201);
    let (status, report) = request(&addr, "GET", &format!("/api/v1/analytics/qos?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(report["qos"]["sample_size"], 0);
    assert_eq!(report["qos"]["unmeasured_count"], 1);
    assert_eq!(report["qos"]["mos"]["average"], Value::Null, "no reported samples, no synthesized MOS");
}

#[test]
fn analytics_tenant_isolation_and_auth() {
    let (addr, _store) = start("cm26isolation");
    assert_eq!(ingest(&addr, TENANT_A, "+1a", "answered", DAY0, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_A, "+1b", "missed", DAY0 + 60, json!({})).0, 201);
    assert_eq!(ingest(&addr, TENANT_B, "+1z", "missed", DAY0, json!({})).0, 201);

    // No token / wrong token: every analytics + CDR surface refuses.
    for path in [
        format!("/api/v1/analytics/summary?tenant={TENANT_A}"),
        format!("/api/v1/analytics/queues?tenant={TENANT_A}"),
        format!("/api/v1/analytics/missed-calls?tenant={TENANT_A}"),
        format!("/api/v1/analytics/qos?tenant={TENANT_A}"),
        format!("/api/v1/cdrs?tenant={TENANT_A}"),
    ] {
        assert_eq!(request(&addr, "GET", &path, None, None).0, 401, "unauthenticated: {path}");
        assert_eq!(request(&addr, "GET", &path, Some("wrong-token"), None).0, 401, "bad token: {path}");
    }
    assert_eq!(request(&addr, "POST", "/api/v1/cdrs", None, Some(&json!({
        "tenant": TENANT_A, "caller": "+1", "callee": "+2", "started_at": 0, "ended_at": 1, "disposition": "answered"
    }))).0, 401, "unauthenticated ingest refused");

    // Tenant B sees only its own CDRs and aggregates.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/cdrs?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
    let b = summary(&addr, TENANT_B);
    assert_eq!(b["total_cdrs"], 1);
    assert_eq!(b["answer_rate"], 0.0, "0 answered / (0 + 1 missed) is a real 0.0, distinct from the empty-set null");
    let a = summary(&addr, TENANT_A);
    assert_eq!(a["total_cdrs"], 2);

    // Cross-tenant CDR read by id is a 404, never a leak.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/cdrs?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let a_cdr_id = items[0]["id"].as_str().unwrap().to_string();
    let (status, _) = request(&addr, "GET", &format!("/api/v1/cdrs/{a_cdr_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    // Missing tenant param is a typed 400.
    assert_eq!(request(&addr, "GET", "/api/v1/analytics/summary", Some(TOKEN), None).0, 400);
}

#[test]
fn scheduled_report_delivery_is_definition_only_not_delivered() {
    let (addr, _store) = start("cm26sched");
    let (status, sched) = request(&addr, "POST", "/api/v1/report-schedules", Some(TOKEN), Some(&json!({
        "tenant": TENANT_A, "report_kind": "summary", "cadence": "daily",
        "recipient": "ops@example.com", "granularity": "day"
    })));
    assert_eq!(status, 201);
    assert_eq!(sched["delivery_seam"], "not_wired");
    assert_eq!(sched["delivery_state"], "not_delivered", "a schedule never claims a delivery happened");
    assert_eq!(sched["last_delivery_at"], Value::Null);
    let sid = sched["id"].as_str().unwrap().to_string();

    let (status, err) = request(&addr, "POST", "/api/v1/report-schedules", Some(TOKEN), Some(&json!({
        "tenant": TENANT_A, "report_kind": "everything", "cadence": "hourly", "recipient": "ops@example.com"
    })));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_report_schedule");

    // Tenant isolation on schedules.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/report-schedules?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, items) = request(&addr, "GET", &format!("/api/v1/report-schedules?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/report-schedules/{sid}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404, "cross-tenant delete is refused");
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/report-schedules/{sid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
}
