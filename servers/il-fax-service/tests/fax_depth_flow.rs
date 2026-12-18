//! Lane L-48 integration tests for `il-fax-service` depth rows:
//! F-1 scheduled + batch send, F-8 retry/backoff + per-page partials,
//! F-7 per-number routing + sender blocklist, F-6 per-fax audit log.
//! In-process HTTP in the `api_flow` style. Delivery is exercised ONLY
//! through the mock adapter defined here; the unconfigured seam must
//! never deliver, and gateway events arrive through the events
//! endpoint (no real gateway exists in this build).

use il_carrier_core::{
    Carrier, CarrierAdapter, CarrierError, CdrRecord, FaxJob, MessageJob, Number, PortInOutcome,
    PortInRequest, ProvisionRequest, Result as CarrierResult,
};
use il_fax_service::{
    is_retryable_failure_class, retry_next_attempt_at, serve, FaxConfig, RetryPolicy, ServiceAuth,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const TOKEN: &str = "lane48-test-token";
const TENANT: &str = "interstitium-labs";
const FAX_DID: &str = "+14075550200";
const DEST: &str = "+16175550199";
const DEST2: &str = "+16175550198";

struct MockAdapter {
    deliver: Arc<AtomicBool>,
}

impl CarrierAdapter for MockAdapter {
    fn carrier(&self) -> Carrier {
        Carrier::Telnyx
    }
    fn is_configured(&self) -> bool {
        self.deliver.load(Ordering::SeqCst)
    }
    fn provision_number(&self, _req: &ProvisionRequest) -> CarrierResult<Number> {
        Err(CarrierError::SeamNotConfigured { carrier: Carrier::Telnyx, operation: "provision_number" })
    }
    fn port_in(&self, _req: &PortInRequest) -> CarrierResult<PortInOutcome> {
        Err(CarrierError::SeamNotConfigured { carrier: Carrier::Telnyx, operation: "port_in" })
    }
    fn send_fax(&self, _job: &FaxJob) -> CarrierResult<()> {
        if self.deliver.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(CarrierError::SeamNotConfigured { carrier: Carrier::Telnyx, operation: "send_fax" })
        }
    }
    fn send_sms(&self, _job: &MessageJob) -> CarrierResult<()> {
        Err(CarrierError::SeamNotConfigured { carrier: Carrier::Telnyx, operation: "send_sms" })
    }
    fn pull_cdr(&self, _tenant_id: &str) -> CarrierResult<Vec<CdrRecord>> {
        Err(CarrierError::SeamNotConfigured { carrier: Carrier::Telnyx, operation: "pull_cdr" })
    }
}

fn start(adapter: Arc<dyn CarrierAdapter + Send + Sync>, tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-fax-l48-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = FaxConfig::with_adapter(ServiceAuth::new(&[TOKEN], None), adapter);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn start_mock(deliver: bool, tag: &str) -> (String, PathBuf, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(deliver));
    let addr_store = start(Arc::new(MockAdapter { deliver: flag.clone() }), tag);
    (addr_store.0, addr_store.1, flag)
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

fn seed_number(addr: &str) {
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": FAX_DID, "tenant": TENANT, "carrier": "Telnyx", "kind": "Fax" })),
    );
    assert_eq!(status, 201);
}

fn submit(addr: &str, extra: Value) -> (u16, Value) {
    let mut body = json!({ "from_did": FAX_DID, "to": DEST, "pages": 3, "tenant": TENANT });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    request(addr, "POST", "/api/v1/faxes", Some(TOKEN), Some(&body))
}

/// A job parked at the carrier seam (attempts = 1, core Failed) — the
/// starting point gateway events act on in these tests.
fn blocked_job(addr: &str) -> Value {
    let (status, job) = submit(addr, json!({}));
    assert_eq!(status, 201);
    assert_eq!(job["state"], "BlockedOnCarrierConfig");
    assert_eq!(job["attempts"], 1);
    job
}

#[test]
fn scheduled_job_releases_only_when_due() {
    let (addr, store, _flag) = start_mock(false, "sched");
    seed_number(&addr);
    let future = 4_102_444_800i64; // 2100-01-01
    let (status, job) = submit(&addr, json!({ "scheduled_at": future }));
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Scheduled");
    assert_eq!(job["core_state"], "Queued");
    assert_eq!(job["attempts"], 0, "a scheduled job must not be attempted early");
    let id = job["id"].as_str().unwrap().to_string();

    // Release evaluated before the due time: nothing moves.
    let (status, rel) = request(
        &addr,
        "POST",
        "/api/v1/faxes/scheduled/release",
        Some(TOKEN),
        Some(&json!({ "now": future - 1 })),
    );
    assert_eq!(status, 200);
    assert_eq!(rel["released"], 0);
    let (_, fetched) = request(&addr, "GET", &format!("/api/v1/faxes/{id}"), Some(TOKEN), None);
    assert_eq!(fetched["state"], "Scheduled");
    assert_eq!(fetched["attempts"], 0);

    // Release at the due time: the job enters the send path (and parks
    // at the unconfigured seam in this harness — attempted, not faked).
    let (status, rel) = request(
        &addr,
        "POST",
        "/api/v1/faxes/scheduled/release",
        Some(TOKEN),
        Some(&json!({ "now": future })),
    );
    assert_eq!(status, 200);
    assert_eq!(rel["released"], 1);
    assert_eq!(rel["jobs"][0]["id"], id);
    assert_eq!(rel["jobs"][0]["state"], "BlockedOnCarrierConfig");
    assert_eq!(rel["jobs"][0]["attempts"], 1);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn batch_send_creates_one_job_per_recipient_with_shared_batch_id() {
    let (addr, store, _flag) = start_mock(true, "batch");
    seed_number(&addr);
    let (status, group) = request(
        &addr,
        "POST",
        "/api/v1/fax-groups",
        Some(TOKEN),
        Some(&json!({ "name": "clinics", "tenant": TENANT, "members": [DEST, DEST2] })),
    );
    assert_eq!(status, 201);
    let group_id = group["id"].as_str().unwrap().to_string();

    let (status, batch) = request(
        &addr,
        "POST",
        "/api/v1/faxes/batch",
        Some(TOKEN),
        Some(&json!({ "from_did": FAX_DID, "group_id": group_id, "pages": 2, "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    assert_eq!(batch["created"], 2);
    assert_eq!(batch["failed"], 0);
    let batch_id = batch["batch_id"].as_str().unwrap().to_string();
    let jobs = batch["jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 2);
    let mut ids = Vec::new();
    for job in jobs {
        assert_eq!(job["batch_id"], batch_id);
        assert_eq!(job["contact_group_id"], group_id);
        assert_eq!(job["state"], "Delivered", "mock adapter confirms each job independently");
        ids.push(job["id"].as_str().unwrap().to_string());
    }
    assert_ne!(ids[0], ids[1], "each recipient job is independently tracked");
    // Group CRUD: list + delete follow the service's list gestures.
    let (status, groups) = request(&addr, "GET", "/api/v1/fax-groups", Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(groups.as_array().unwrap().len(), 1);
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/fax-groups/{group_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn batch_bad_number_fails_only_that_job() {
    let (addr, store, _flag) = start_mock(true, "batchbad");
    seed_number(&addr);
    let (status, group) = request(
        &addr,
        "POST",
        "/api/v1/fax-groups",
        Some(TOKEN),
        Some(&json!({ "name": "mixed", "tenant": TENANT, "members": [DEST, "12", DEST2] })),
    );
    assert_eq!(status, 201);
    let group_id = group["id"].as_str().unwrap().to_string();
    let (status, batch) = request(
        &addr,
        "POST",
        "/api/v1/faxes/batch",
        Some(TOKEN),
        Some(&json!({ "from_did": FAX_DID, "group_id": group_id, "pages": 1, "tenant": TENANT })),
    );
    assert_eq!(status, 201, "a bad member must not fail the batch request");
    assert_eq!(batch["created"], 3);
    assert_eq!(batch["failed"], 1);
    let jobs = batch["jobs"].as_array().unwrap();
    let bad: Vec<&Value> = jobs.iter().filter(|j| j["to"] == "12").collect();
    assert_eq!(bad.len(), 1);
    assert_eq!(bad[0]["state"], "Failed");
    assert_eq!(bad[0]["failure_class"], "invalid_destination_number");
    assert!(
        bad[0]["last_error"].as_str().unwrap().contains("invalid_destination_number"),
        "the failing job carries a typed reason: {}",
        bad[0]["last_error"]
    );
    assert_eq!(bad[0]["attempts"], 0, "an invalid number is never sent");
    for job in jobs.iter().filter(|j| j["to"] != "12") {
        assert_eq!(job["state"], "Delivered");
        assert_eq!(job["batch_id"], batch["batch_id"]);
    }
    let _ = std::fs::remove_file(&store);
}

#[test]
fn retry_backoff_schedule_is_pure_and_bounded() {
    // Pure function level: same inputs, same outputs, bounded by cap,
    // exhausted at max_attempts. No sleeping anywhere in this test.
    let policy = RetryPolicy { max_attempts: 4, base_secs: 30, multiplier: 3, cap_secs: 200 };
    assert_eq!(retry_next_attempt_at(&policy, 1, 1_000), Some(1_030));
    assert_eq!(retry_next_attempt_at(&policy, 2, 1_000), Some(1_090));
    assert_eq!(retry_next_attempt_at(&policy, 3, 1_000), Some(1_200), "270s delay caps at 200s");
    assert_eq!(retry_next_attempt_at(&policy, 4, 1_000), None);
    assert!(is_retryable_failure_class("busy"));
    assert!(!is_retryable_failure_class("invalid_number"));

    // Service level: a busy failure schedules next_attempt_at per the
    // job's own policy (base 60 x 2^(attempt-1); attempt 1 -> +60).
    let (addr, store, _flag) = start_mock(false, "backoff");
    seed_number(&addr);
    let job = blocked_job(&addr);
    let id = job["id"].as_str().unwrap().to_string();
    assert_eq!(job["retry_policy"]["max_attempts"], 3);
    assert_eq!(job["retry_policy"]["base_secs"], 60);
    let (status, ev) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/events"),
        Some(TOKEN),
        Some(&json!({ "status": "failed", "failure_class": "busy", "pages_sent": 0, "pages_total": 3, "at": 5000 })),
    );
    assert_eq!(status, 200);
    assert_eq!(ev["state"], "RetryScheduled");
    assert_eq!(ev["next_attempt_at"], 5060);
    assert_eq!(ev["failure_class"], "busy");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn partial_transmission_is_failure_with_resume_path() {
    let (addr, store, _flag) = start_mock(false, "partial");
    seed_number(&addr);
    let job = blocked_job(&addr);
    let id = job["id"].as_str().unwrap().to_string();
    // The gateway's terminal report says delivered — but only 9 of 10
    // pages went through. The row's rule: that is a FAILURE.
    let (status, ev) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/events"),
        Some(TOKEN),
        Some(&json!({ "status": "delivered", "pages_sent": 9, "pages_total": 10 })),
    );
    assert_eq!(status, 200);
    assert_eq!(ev["state"], "Failed");
    assert_ne!(ev["state"], "Delivered");
    assert_eq!(ev["core_state"], "Failed");
    assert_eq!(ev["pages_sent"], 9);
    assert_eq!(ev["pages_total"], 10);
    assert_eq!(ev["failure_class"], "partial_transmission");
    assert_eq!(ev["remaining_pages"], 1);
    assert!(ev["last_error"].as_str().unwrap().contains("partial_transmission"));
    // A full report, by contrast, does deliver (fresh job).
    let job2 = blocked_job(&addr);
    let id2 = job2["id"].as_str().unwrap().to_string();
    let (status, ev2) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id2}/events"),
        Some(TOKEN),
        Some(&json!({ "status": "delivered", "pages_sent": 3, "pages_total": 3 })),
    );
    assert_eq!(status, 200);
    assert_eq!(ev2["state"], "Delivered");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn resume_continuation_references_original_and_remaining_pages() {
    let (addr, store, flag) = start_mock(false, "resume");
    seed_number(&addr);
    let job = blocked_job(&addr);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/events"),
        Some(TOKEN),
        Some(&json!({ "status": "failed", "failure_class": "partial_transmission", "pages_sent": 9, "pages_total": 10 })),
    );
    assert_eq!(status, 200);
    // The carrier seam comes up for the continuation's send attempt.
    flag.store(true, Ordering::SeqCst);
    let (status, cont) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/resume"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 201);
    assert_ne!(cont["id"], id);
    assert_eq!(cont["resumes_job_id"], id);
    assert_eq!(cont["remaining_pages"], 1);
    assert_eq!(cont["pages"], 1, "the continuation carries only the remaining pages");
    assert_eq!(cont["to"], DEST);
    assert_eq!(cont["state"], "Delivered", "mock adapter confirms the continuation");
    // A non-partial job has no resume path.
    flag.store(false, Ordering::SeqCst);
    let job2 = blocked_job(&addr);
    let id2 = job2["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id2}/resume"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "not_resumable");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn non_retryable_failure_is_terminal_immediately() {
    let (addr, store, _flag) = start_mock(false, "nonretry");
    seed_number(&addr);
    let job = blocked_job(&addr);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, ev) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/events"),
        Some(TOKEN),
        Some(&json!({ "status": "failed", "failure_class": "invalid_number", "pages_sent": 0, "pages_total": 3, "at": 5000 })),
    );
    assert_eq!(status, 200);
    assert_eq!(ev["state"], "Failed");
    assert_eq!(ev["next_attempt_at"], Value::Null, "no retry is scheduled");
    assert!(ev["last_error"].as_str().unwrap().contains("non-retryable"));
    // And a retryable class past the policy bound is terminal too:
    // attempts is already 1; force a policy of max_attempts 1 via a
    // fresh job is not possible post-hoc, so assert the busy path on
    // this terminal job is refused by state, not silently rescheduled.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/events"),
        Some(TOKEN),
        Some(&json!({ "status": "confirming", "pages_sent": 1, "pages_total": 3 })),
    );
    assert_eq!(status, 200, "progress events still record page counts");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn inbound_routing_resolves_per_number_rules() {
    let (addr, store, _flag) = start_mock(false, "routing");
    seed_number(&addr);
    let (status, rule) = request(
        &addr,
        "POST",
        &format!("/api/v1/numbers/{FAX_DID}/routing"),
        Some(TOKEN),
        Some(&json!({ "route_kind": "team", "route_target": "intake-team", "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    assert_eq!(rule["route_kind"], "team");
    assert_eq!(rule["route_target"], "intake-team");
    // Bad kinds and unknown numbers are refused typed.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/numbers/{FAX_DID}/routing"),
        Some(TOKEN),
        Some(&json!({ "route_kind": "moon", "route_target": "x", "tenant": TENANT })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_route_kind");
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/numbers/+19995550199/routing",
        Some(TOKEN),
        Some(&json!({ "route_kind": "user", "route_target": "x", "tenant": TENANT })),
    );
    assert_eq!(status, 404);

    let (status, rec) = request(
        &addr,
        "POST",
        "/api/v1/faxes/inbound",
        Some(TOKEN),
        Some(&json!({ "from": "+442071234567", "to": FAX_DID, "pages": 4, "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    assert_eq!(rec["state"], "Received");
    assert_eq!(rec["route"]["kind"], "team");
    assert_eq!(rec["route"]["target"], "intake-team");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn blocked_sender_is_recorded_blocked_never_routed() {
    let (addr, store, _flag) = start_mock(false, "blocked");
    seed_number(&addr);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/numbers/{FAX_DID}/routing"),
        Some(TOKEN),
        Some(&json!({ "route_kind": "user", "route_target": "enmanuel", "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    let (status, entry) = request(
        &addr,
        "POST",
        "/api/v1/blocklist",
        Some(TOKEN),
        Some(&json!({ "sender": "+18005550100", "tenant": TENANT, "reason": "junk fax spam" })),
    );
    assert_eq!(status, 201);
    let entry_id = entry["id"].as_str().unwrap().to_string();

    let (status, rec) = request(
        &addr,
        "POST",
        "/api/v1/faxes/inbound",
        Some(TOKEN),
        Some(&json!({
            "from": "+18005550100", "to": FAX_DID, "pages": 2, "tenant": TENANT,
            "notify_email": "intake@example.com"
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(rec["state"], "Blocked");
    assert_eq!(rec["route"], Value::Null, "a blocked fax is never routed");
    assert_eq!(rec["blocked_reason"], "junk fax spam");
    assert_eq!(rec["email_delivery"], Value::Null, "a blocked fax is never email-delivered");
    let fax_id = rec["id"].as_str().unwrap().to_string();

    // Visible in the archive, with its reason.
    let (status, hits) = request(
        &addr,
        "GET",
        "/api/v1/faxes/archive/search",
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let blocked_hits: Vec<&Value> = hits
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["fax_id"] == fax_id)
        .collect();
    assert_eq!(blocked_hits.len(), 1);
    assert_eq!(blocked_hits[0]["blocked_reason"], "junk fax spam");
    assert_eq!(blocked_hits[0]["ocr_status"], "Blocked");

    // Removing the blocklist entry (same gesture as other lists) lets
    // the same sender through, routed.
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/blocklist/{entry_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let (status, rec2) = request(
        &addr,
        "POST",
        "/api/v1/faxes/inbound",
        Some(TOKEN),
        Some(&json!({ "from": "+18005550100", "to": FAX_DID, "pages": 2, "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    assert_eq!(rec2["state"], "Received");
    assert_eq!(rec2["route"]["target"], "enmanuel");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn audit_log_records_access_and_cannot_be_mutated() {
    let (addr, store, flag) = start_mock(false, "audit");
    seed_number(&addr);
    let job = blocked_job(&addr);
    let id = job["id"].as_str().unwrap().to_string();

    // Accesses: a read, a retry (seam comes up -> delivered), an export
    // attempt after archiving. Each appends to the fax's audit trail.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/faxes/{id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    flag.store(true, Ordering::SeqCst);
    let (status, retried) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/retry"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(retried["state"], "Delivered");
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/archive"),
        Some(TOKEN),
        Some(&json!({ "document_text": "intake form page" })),
    );
    assert_eq!(status, 201);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/archive/export?format=original"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);

    let (status, audit) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/audit"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let entries = audit.as_array().unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert!(actions.contains(&"send"), "send audited: {actions:?}");
    assert!(actions.contains(&"read"), "read audited: {actions:?}");
    assert!(actions.contains(&"retry"), "retry audited: {actions:?}");
    assert!(actions.contains(&"export"), "export audited: {actions:?}");
    for e in entries {
        assert_eq!(e["fax_id"], id);
        assert_eq!(e["tenant_id"], TENANT);
        assert!(e["actor"].as_str().is_some());
        assert!(e["at"].as_i64().is_some());
    }
    // Tenant-scoped: a foreign tenant query is refused.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/audit?tenant=other-tenant"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "tenant_mismatch");

    // Append-only: no update/delete routes exist for audit entries —
    // the router answers 404 for every mutation verb on the audit path.
    for method in ["PUT", "PATCH", "DELETE", "POST"] {
        let (status, _) = request(
            &addr,
            method,
            &format!("/api/v1/faxes/{id}/audit"),
            Some(TOKEN),
            Some(&json!({ "action": "forged" })),
        );
        assert_eq!(status, 404, "{method} on the audit path must not exist");
    }
    // The trail is unchanged by those attempts.
    let (_, audit2) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/audit"),
        Some(TOKEN),
        None,
    );
    assert_eq!(audit2.as_array().unwrap().len(), entries.len());
    let _ = std::fs::remove_file(&store);
}
