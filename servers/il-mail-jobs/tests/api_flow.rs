//! End-to-end exercise of the Interstitium Mail jobs API over
//! real HTTP: the real `il-mail-core` model behind the real
//! service on a real TCP socket, with the store on disk. Covers
//! the lane brief's named behaviors, including the transport
//! honesty rule: with the production NotWired transport a due job
//! becomes Ready with `transport_not_wired` recorded and its
//! message stays Queued — never Sent; only a test-double
//! transport's Ok confirmation drives the core machine to Sent.

use il_mail_jobs::{
    JobsConfig, Receipt, ServiceAuth, Transport, TransportError,
};
use il_mail_core::Message;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const T0: i64 = 1_763_395_200; // fixed fixture instant

/// Test double: always confirms, receipt id names the message.
struct OkTransport;
impl Transport for OkTransport {
    fn dispatch(&self, message: &Message) -> Result<Receipt, TransportError> {
        Ok(Receipt { id: format!("test-receipt-{}", message.id.as_str()) })
    }
}

/// Test double: always fails with a retryable transport error.
struct FailTransport;
impl Transport for FailTransport {
    fn dispatch(&self, _message: &Message) -> Result<Receipt, TransportError> {
        Err(TransportError::Failed("simulated_transport_failure".to_string()))
    }
}

fn start_server_with(
    transport: Option<Arc<dyn Transport>>,
    store_path: Option<PathBuf>,
) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = store_path.unwrap_or_else(|| {
        std::env::temp_dir().join(format!(
            "il-mail-jobs-test-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    });
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = JobsConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        match transport {
            Some(t) => il_mail_jobs::serve_with_transport(listener, &path_clone, config, t),
            // Production wiring: NotWiredTransport.
            None => il_mail_jobs::serve(listener, &path_clone, config),
        }
    });
    (addr, store_path)
}

fn start_server() -> (String, PathBuf) {
    start_server_with(None, None)
}

/// Raw HTTP request; returns (status, body text).
fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body_text)
}

fn jrequest(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let (status, text) = request(addr, method, path, token, body);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Seed a Queued message: draft -> queue via the substrate seams.
fn seed_queued(addr: &str, token: &str, id: &str) -> Value {
    let payload = json!({
        "id": id,
        "from": "owner@example.com",
        "to": ["bob@example.com"],
        "subject": format!("queued {id}"),
        "message_id_header": format!("<{id}@x>"),
        "body_text": "hello",
    });
    let (status, resp) = jrequest(addr, "POST", "/api/v1/drafts", Some(token), Some(&payload));
    assert_eq!(status, 201, "draft {id}: {resp}");
    let (status, resp) =
        jrequest(addr, "POST", &format!("/api/v1/drafts/{id}/queue"), Some(token), None);
    assert_eq!(status, 200, "queue {id}: {resp}");
    assert_eq!(resp["send_status"], "queued");
    assert_eq!(resp["folder_id"], "outbox");
    resp
}

/// Seed a stored (Regular) Inbox message via the substrate seam.
fn seed_inbox(addr: &str, token: &str, id: &str) -> Value {
    let payload = json!({
        "id": id,
        "folder_id": "inbox",
        "from": "alice@example.com",
        "to": ["owner@example.com"],
        "subject": format!("inbox {id}"),
        "message_id_header": format!("<{id}@x>"),
        "body_text": "read me later",
    });
    let (status, resp) = jrequest(addr, "POST", "/api/v1/messages", Some(token), Some(&payload));
    assert_eq!(status, 201, "seed {id}: {resp}");
    resp
}

fn schedule(addr: &str, token: &str, message_id: &str, run_at: i64) -> (u16, Value) {
    jrequest(
        addr,
        "POST",
        "/api/v1/jobs",
        Some(token),
        Some(&json!({ "kind": "scheduled_send", "message_id": message_id, "run_at": run_at })),
    )
}

fn get_job(addr: &str, token: &str, job_id: &str) -> (u16, Value) {
    jrequest(addr, "GET", &format!("/api/v1/jobs/{job_id}"), Some(token), None)
}

fn get_message(addr: &str, token: &str, id: &str) -> (u16, Value) {
    jrequest(addr, "GET", &format!("/api/v1/messages/{id}"), Some(token), None)
}

fn tick(addr: &str, token: &str, now: i64) -> (u16, Value) {
    jrequest(addr, "POST", "/api/v1/tick", Some(token), Some(&json!({ "now": now })))
}

#[test]
fn unauthenticated_is_401_and_health_is_public() {
    let (addr, _store) = start_server();
    let (status, body) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["service"], "il-mail-jobs");
    assert_eq!(body["product"], "Interstitium Mail Jobs");

    for (method, path) in [
        ("GET", "/api/v1/jobs"),
        ("POST", "/api/v1/jobs"),
        ("POST", "/api/v1/tick"),
    ] {
        let body = if method == "POST" { Some(json!({ "now": T0 })) } else { None };
        let (status, resp) = jrequest(&addr, method, path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path}: {resp}");
        assert_eq!(resp["code"], "unauthorized");
        let (status, _) = jrequest(&addr, method, path, Some("bogus-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with bogus token");
    }
}

#[test]
fn schedule_requires_a_queued_message() {
    let (addr, _store) = start_server();
    // Nonexistent message -> 404.
    let (status, resp) = schedule(&addr, OWNER, "nope", T0 + 100);
    assert_eq!(status, 404, "{resp}");
    // A draft that was never queued -> 409 message_not_queued.
    let payload = json!({
        "id": "d-1",
        "from": "owner@example.com",
        "to": ["bob@example.com"],
        "subject": "not queued",
        "message_id_header": "<d1@x>",
        "body_text": "hi",
    });
    let (status, _) = jrequest(&addr, "POST", "/api/v1/drafts", Some(OWNER), Some(&payload));
    assert_eq!(status, 201);
    let (status, resp) = schedule(&addr, OWNER, "d-1", T0 + 100);
    assert_eq!(status, 409, "{resp}");
    assert_eq!(resp["code"], "message_not_queued");
    // Duplicate active job for the same message -> 409.
    seed_queued(&addr, OWNER, "q-1");
    let (status, _) = schedule(&addr, OWNER, "q-1", T0 + 100);
    assert_eq!(status, 201);
    let (status, resp) = schedule(&addr, OWNER, "q-1", T0 + 200);
    assert_eq!(status, 409, "{resp}");
    assert_eq!(resp["code"], "duplicate_job");
}

#[test]
fn notwired_tick_makes_job_ready_and_message_stays_queued() {
    let (addr, _store) = start_server(); // production NotWired transport
    seed_queued(&addr, OWNER, "m-1");
    let (status, job) = schedule(&addr, OWNER, "m-1", T0 + 100);
    assert_eq!(status, 201, "{job}");
    assert_eq!(job["state"], "pending");
    assert_eq!(job["kind"], "scheduled_send");
    let job_id = job["id"].as_str().unwrap().to_string();

    // Tick before due: nothing happens.
    let (status, resp) = tick(&addr, OWNER, T0 + 50);
    assert_eq!(status, 200);
    assert_eq!(resp["results"].as_array().unwrap().len(), 0);
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "pending");

    // Tick at due with NotWired: Ready + typed error, no dispatch,
    // attempts untouched, message still Queued in Outbox.
    let (status, resp) = tick(&addr, OWNER, T0 + 100);
    assert_eq!(status, 200);
    let results = resp["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["action"], "dispatch");
    assert_eq!(results[0]["outcome"], "ready_not_wired");
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "ready");
    assert_eq!(job["last_error"], "transport_not_wired");
    assert_eq!(job["attempts"], 0);
    assert!(job["receipt"].is_null());
    let (_, msg) = get_message(&addr, OWNER, "m-1");
    assert_eq!(msg["send_status"], "queued");
    assert_eq!(msg["folder_id"], "outbox");
}

#[test]
fn ok_transport_dispatches_and_message_is_sent_with_receipt() {
    let (addr, _store) = start_server_with(Some(Arc::new(OkTransport)), None);
    seed_queued(&addr, OWNER, "m-2");
    let (_, job) = schedule(&addr, OWNER, "m-2", T0 + 100);
    let job_id = job["id"].as_str().unwrap().to_string();

    let (_, resp) = tick(&addr, OWNER, T0 + 100);
    assert_eq!(resp["results"][0]["outcome"], "dispatched");
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "dispatched");
    assert_eq!(job["receipt"], "test-receipt-m-2");
    assert_eq!(job["dispatched_at"], T0 + 100);
    assert!(job["last_error"].is_null());
    // The core machine was driven: Queued -> Sent, Outbox -> Sent.
    let (_, msg) = get_message(&addr, OWNER, "m-2");
    assert_eq!(msg["send_status"], "sent");
    assert_eq!(msg["folder_id"], "sent");
}

#[test]
fn failing_transport_backs_off_and_fails_at_cap() {
    let (addr, _store) = start_server_with(Some(Arc::new(FailTransport)), None);
    seed_queued(&addr, OWNER, "m-3");
    let (_, job) = schedule(&addr, OWNER, "m-3", T0);
    let job_id = job["id"].as_str().unwrap().to_string();

    // Attempt 1 at due: Ready, backoff +60.
    let (_, resp) = tick(&addr, OWNER, T0);
    assert_eq!(resp["results"][0]["outcome"], "retry_scheduled");
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "ready");
    assert_eq!(job["attempts"], 1);
    assert_eq!(job["last_error"], "simulated_transport_failure");
    assert_eq!(job["next_attempt_at"], T0 + 60);

    // Tick during backoff: no new attempt.
    let (_, resp) = tick(&addr, OWNER, T0 + 30);
    assert_eq!(resp["results"].as_array().unwrap().len(), 0);
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["attempts"], 1);

    // Attempts 2 and 3: backoff +120, +240.
    let (_, _) = tick(&addr, OWNER, T0 + 60);
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["attempts"], 2);
    assert_eq!(job["next_attempt_at"], T0 + 180);
    let (_, _) = tick(&addr, OWNER, T0 + 180);
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["attempts"], 3);
    assert_eq!(job["next_attempt_at"], T0 + 420);

    // Attempt 4 hits the cap: job Failed, core marks message Failed.
    let (_, resp) = tick(&addr, OWNER, T0 + 420);
    assert_eq!(resp["results"][0]["outcome"], "failed");
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "failed");
    assert_eq!(job["attempts"], 4);
    let (_, msg) = get_message(&addr, OWNER, "m-3");
    assert_eq!(msg["send_status"], "failed");
    assert_eq!(msg["folder_id"], "outbox");
}

#[test]
fn cancel_pending_job_recalls_message_to_drafts() {
    let (addr, _store) = start_server();
    seed_queued(&addr, OWNER, "m-4");
    let (_, job) = schedule(&addr, OWNER, "m-4", T0 + 100);
    let job_id = job["id"].as_str().unwrap().to_string();

    let (status, job) =
        jrequest(&addr, "DELETE", &format!("/api/v1/jobs/{job_id}"), Some(OWNER), None);
    assert_eq!(status, 200, "{job}");
    assert_eq!(job["state"], "cancelled");
    // Pre-job state restored: the message is a Draft in Drafts.
    let (_, msg) = get_message(&addr, OWNER, "m-4");
    assert_eq!(msg["send_status"], "draft");
    assert_eq!(msg["folder_id"], "drafts");
    // A cancelled job cannot be cancelled again.
    let (status, resp) =
        jrequest(&addr, "DELETE", &format!("/api/v1/jobs/{job_id}"), Some(OWNER), None);
    assert_eq!(status, 409);
    assert_eq!(resp["code"], "job_not_cancellable");
}

#[test]
fn cancel_after_dispatch_is_409() {
    let (addr, _store) = start_server_with(Some(Arc::new(OkTransport)), None);
    seed_queued(&addr, OWNER, "m-5");
    let (_, job) = schedule(&addr, OWNER, "m-5", T0);
    let job_id = job["id"].as_str().unwrap().to_string();
    let (_, _) = tick(&addr, OWNER, T0);
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "dispatched");

    let (status, resp) =
        jrequest(&addr, "DELETE", &format!("/api/v1/jobs/{job_id}"), Some(OWNER), None);
    assert_eq!(status, 409);
    assert_eq!(resp["code"], "job_not_cancellable");
}

#[test]
fn undo_within_window_recalls_and_after_window_is_409() {
    let (addr, _store) = start_server();
    // Within the window (now < run_at): recall succeeds.
    seed_queued(&addr, OWNER, "m-6");
    let (_, job) = schedule(&addr, OWNER, "m-6", T0 + 100);
    let job_id = job["id"].as_str().unwrap().to_string();
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/jobs/{job_id}/undo"),
        Some(OWNER),
        Some(&json!({ "now": T0 + 99 })),
    );
    assert_eq!(status, 200, "{resp}");
    assert_eq!(resp["undone"], true);
    assert_eq!(resp["state"], "cancelled");
    let (_, msg) = get_message(&addr, OWNER, "m-6");
    assert_eq!(msg["send_status"], "draft");
    assert_eq!(msg["folder_id"], "drafts");

    // At run_at the window is closed: 409, nothing changes.
    seed_queued(&addr, OWNER, "m-7");
    let (_, job) = schedule(&addr, OWNER, "m-7", T0 + 100);
    let job_id = job["id"].as_str().unwrap().to_string();
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/jobs/{job_id}/undo"),
        Some(OWNER),
        Some(&json!({ "now": T0 + 100 })),
    );
    assert_eq!(status, 409, "{resp}");
    assert_eq!(resp["code"], "undo_window_closed");
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "pending");
    let (_, msg) = get_message(&addr, OWNER, "m-7");
    assert_eq!(msg["send_status"], "queued");
}

#[test]
fn snooze_moves_message_and_tick_returns_it() {
    let (addr, _store) = start_server();
    seed_inbox(&addr, OWNER, "s-1");
    let (status, job) = jrequest(
        &addr,
        "POST",
        "/api/v1/jobs",
        Some(OWNER),
        Some(&json!({ "kind": "snooze", "message_id": "s-1", "run_at": T0 + 500 })),
    );
    assert_eq!(status, 201, "{job}");
    assert_eq!(job["kind"], "snooze");
    assert_eq!(job["return_folder_id"], "inbox");
    let snoozed_folder = job["snoozed_folder_id"].as_str().unwrap().to_string();
    assert!(!snoozed_folder.is_empty());
    let job_id = job["id"].as_str().unwrap().to_string();

    // Snoozing moved the message immediately.
    let (_, msg) = get_message(&addr, OWNER, "s-1");
    assert_eq!(msg["folder_id"], snoozed_folder);

    // Tick before the return time: still snoozed.
    let (_, resp) = tick(&addr, OWNER, T0 + 499);
    assert_eq!(resp["results"].as_array().unwrap().len(), 0);
    let (_, msg) = get_message(&addr, OWNER, "s-1");
    assert_eq!(msg["folder_id"], snoozed_folder);

    // Tick at the return time: back in Inbox, job Dispatched.
    let (_, resp) = tick(&addr, OWNER, T0 + 500);
    assert_eq!(resp["results"][0]["action"], "return_snoozed");
    assert_eq!(resp["results"][0]["outcome"], "returned");
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "dispatched");
    assert_eq!(job["receipt"], "snooze_returned:inbox");
    let (_, msg) = get_message(&addr, OWNER, "s-1");
    assert_eq!(msg["folder_id"], "inbox");
}

#[test]
fn cross_account_isolation_is_404() {
    let (addr, _store) = start_server();
    seed_queued(&addr, OWNER, "x-1");
    let (_, job) = schedule(&addr, OWNER, "x-1", T0 + 100);
    let job_id = job["id"].as_str().unwrap().to_string();

    // Alice cannot see, cancel, undo, or tick the owner's job.
    let (status, _) = get_job(&addr, ALICE, &job_id);
    assert_eq!(status, 404);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/jobs", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["jobs"].as_array().unwrap().len(), 0);
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/jobs/{job_id}"), Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/jobs/{job_id}/undo"),
        Some(ALICE),
        Some(&json!({ "now": T0 })),
    );
    assert_eq!(status, 404);
    let (_, resp) = tick(&addr, ALICE, T0 + 100);
    assert_eq!(resp["results"].as_array().unwrap().len(), 0);
    // The owner's job and message are untouched by all of it.
    let (_, job) = get_job(&addr, OWNER, &job_id);
    assert_eq!(job["state"], "pending");
    let (_, msg) = get_message(&addr, OWNER, "x-1");
    assert_eq!(msg["send_status"], "queued");
}

#[test]
fn state_survives_restart_via_json_store() {
    let store_path = std::env::temp_dir().join(format!(
        "il-mail-jobs-restart-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let (addr, _) = start_server_with(None, Some(store_path.clone()));
    seed_queued(&addr, OWNER, "r-1");
    let (_, job) = schedule(&addr, OWNER, "r-1", T0 + 100);
    let job_id = job["id"].as_str().unwrap().to_string();

    // A second server over the same store restores jobs exactly.
    let (addr2, _) = start_server_with(None, Some(store_path.clone()));
    let (status, job) = get_job(&addr2, OWNER, &job_id);
    assert_eq!(status, 200, "{job}");
    assert_eq!(job["state"], "pending");
    assert_eq!(job["message_id"], "r-1");
    let (_, msg) = get_message(&addr2, OWNER, "r-1");
    assert_eq!(msg["send_status"], "queued");
    let _ = std::fs::remove_file(&store_path);
}
