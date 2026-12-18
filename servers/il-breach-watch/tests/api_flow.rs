//! End-to-end exercise of the Interstitium Breach Watch API over
//! real HTTP. Covers every behavior the lane brief names, including
//! the honesty seam: the production feed is NotWired (a sync records
//! a `not_wired` attempt, imports nothing, and the corpus stays
//! empty), while a test double feed -- named as such -- is the only
//! way breach records enter the corpus in tests. Findings are
//! derived by the matcher, never stored: deleting a watch removes
//! its findings while the corpus record remains.

use il_breach_watch::{
    BreachConfig, BreachFeed, BreachRecord, FeedError, ServiceAuth,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// Test double feed: returns a fixed, in-test record set. This is
/// the ONLY feed that imports anything in these tests, and it is
/// named `test-double` in every record's `source` and in sync
/// attempt history so seeded data can never pass as real.
struct TestDoubleFeed {
    records: Vec<BreachRecord>,
}

impl BreachFeed for TestDoubleFeed {
    fn name(&self) -> &str {
        "test-double"
    }
    fn fetch(&self) -> Result<Vec<BreachRecord>, FeedError> {
        Ok(self.records.clone())
    }
}

fn record(id: &str, name: &str, affected: &str) -> BreachRecord {
    BreachRecord {
        id: id.to_string(),
        source: "test-double".to_string(),
        breach_name: name.to_string(),
        breach_date: "2024-03-01".to_string(),
        data_classes: vec!["email addresses".to_string(), "passwords".to_string()],
        affected_identifier: affected.to_string(),
        severity: Some("high".to_string()),
        reference: None,
    }
}

fn auth_config() -> BreachConfig {
    BreachConfig {
        auth: ServiceAuth::new(
            &[(ALICE, "alice@example.com"), (BOB, "bob@example.com")],
            None,
        ),
    }
}

fn fresh_store() -> PathBuf {
    let store_path = std::env::temp_dir().join(format!(
        "il-breach-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    store_path
}

/// Start a server. `feed_records = None` starts the PRODUCTION
/// server (NotWiredFeed); `Some(records)` starts one driven by the
/// test double feed carrying exactly those records.
fn start_server(feed_records: Option<Vec<BreachRecord>>) -> String {
    let store_path = fresh_store();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || match feed_records {
        Some(records) => {
            il_breach_watch::serve_with_feed(
                listener,
                &store_path,
                auth_config(),
                Arc::new(TestDoubleFeed { records }),
            );
        }
        None => {
            il_breach_watch::serve(listener, &store_path, auth_config());
        }
    });
    addr
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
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
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(body_text).unwrap_or(Value::Null))
}

fn create_watch(addr: &str, token: &str, kind: &str, value: &str) -> Value {
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/watches",
        Some(token),
        Some(&json!({ "kind": kind, "value": value })),
    );
    assert_eq!(status, 201, "watch create: {body}");
    body
}

fn sync_ok(addr: &str, token: &str) -> Value {
    let (status, body) = request(addr, "POST", "/api/v1/sync", Some(token), None);
    assert_eq!(status, 200, "sync: {body}");
    body
}

fn findings(addr: &str, token: &str, path: &str) -> Vec<Value> {
    let (status, body) = request(addr, "GET", path, Some(token), None);
    assert_eq!(status, 200, "findings: {body}");
    body["findings"].as_array().unwrap().clone()
}

#[test]
fn watch_crud_and_duplicate_conflict() {
    let addr = start_server(None);
    // Create normalizes: case and surrounding whitespace are folded.
    let watch = create_watch(&addr, ALICE, "email", " Alice@Example.COM ");
    assert_eq!(watch["value"], "alice@example.com");
    assert_eq!(watch["kind"], "email");
    assert_eq!(watch["state"], "active");
    assert_eq!(watch["account_id"], "alice@example.com");
    let id = watch["id"].as_str().unwrap().to_string();

    // Duplicate on the same normalized value -> 409 typed.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/watches",
        Some(ALICE),
        Some(&json!({ "kind": "email", "value": "alice@example.com" })),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "duplicate_watch");

    // Invalid shape -> 400 typed.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/watches",
        Some(ALICE),
        Some(&json!({ "kind": "email", "value": "not-an-email" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_watch_value");

    // List + get.
    let (status, body) = request(&addr, "GET", "/api/v1/watches", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["watches"].as_array().unwrap().len(), 1);
    let (status, body) = request(&addr, "GET", &format!("/api/v1/watches/{id}"), Some(ALICE), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], id);

    // Pause then reactivate via PATCH.
    let (status, body) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/watches/{id}"),
        Some(ALICE),
        Some(&json!({ "state": "paused" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["state"], "paused");
    let (status, body) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/watches/{id}"),
        Some(ALICE),
        Some(&json!({ "state": "active" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["state"], "active");

    // Delete, then it is gone.
    let (status, _body) = request(&addr, "DELETE", &format!("/api/v1/watches/{id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    let (status, body) = request(&addr, "GET", &format!("/api/v1/watches/{id}"), Some(ALICE), None);
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["code"], "not_found");
    let (status, body) = request(&addr, "GET", "/api/v1/watches", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["watches"].as_array().unwrap().len(), 0);
}

#[test]
fn domain_watch_matches_email_breach() {
    let addr = start_server(Some(vec![
        record("b-victim", "Shop Leak", "victim@shop.example.com"),
        record("b-other", "Other Leak", "someone@elsewhere.example.org"),
        record("b-bare", "Bare Domain Leak", "shop.example.com"),
    ]));
    create_watch(&addr, ALICE, "domain", "Shop.Example.COM");
    let synced = sync_ok(&addr, ALICE);
    assert_eq!(synced["imported"], 3);

    let found = findings(&addr, ALICE, "/api/v1/findings");
    // Exactly one: the email at the watched domain. The other-domain
    // email does not match, and a bare-domain affected identifier is
    // NOT an email at the domain, so it does not match either.
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["breach_id"], "b-victim");
    assert_eq!(found[0]["identifier"], "victim@shop.example.com");
    assert_eq!(found[0]["breach_name"], "Shop Leak");
}

#[test]
fn production_sync_not_wired_imports_nothing() {
    let addr = start_server(None);
    create_watch(&addr, ALICE, "email", "alice@example.com");

    // Production sync: typed 409, attempt recorded, nothing imported.
    let (status, body) = request(&addr, "POST", "/api/v1/sync", Some(ALICE), None);
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "feed_not_wired");

    let (status, body) = request(&addr, "GET", "/api/v1/corpus", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["count"], 0);
    assert!(body["corpus"].as_array().unwrap().is_empty());

    assert!(findings(&addr, ALICE, "/api/v1/findings").is_empty());

    let (status, body) = request(&addr, "GET", "/api/v1/sync-attempts", Some(ALICE), None);
    assert_eq!(status, 200);
    let attempts = body["sync_attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 1, "{body}");
    assert_eq!(attempts[0]["outcome"], "not_wired");
    assert_eq!(attempts[0]["feed"], "not-wired");
    assert_eq!(attempts[0]["imported"], 0);

    // A second attempt appends honestly; corpus still empty.
    let (status, _body) = request(&addr, "POST", "/api/v1/sync", Some(ALICE), None);
    assert_eq!(status, 409);
    let (status, body) = request(&addr, "GET", "/api/v1/sync-attempts", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["sync_attempts"].as_array().unwrap().len(), 2);
    let (status, body) = request(&addr, "GET", "/api/v1/corpus", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["count"], 0);
}

#[test]
fn test_double_feed_imports_and_findings_derive() {
    let addr = start_server(Some(vec![
        record("b-alice", "Alice Breach", "alice@example.com"),
        record("b-stranger", "Stranger Breach", "stranger@other.example.com"),
    ]));
    let watch = create_watch(&addr, ALICE, "email", "alice@example.com");
    let watch_id = watch["id"].as_str().unwrap().to_string();

    let synced = sync_ok(&addr, ALICE);
    assert_eq!(synced["feed"], "test-double");
    assert_eq!(synced["imported"], 2);
    assert_eq!(synced["corpus_size"], 2);

    // Findings derive from watches x corpus: only Alice's breach.
    let found = findings(&addr, ALICE, "/api/v1/findings");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["breach_id"], "b-alice");
    assert_eq!(found[0]["acked"], false);

    // Re-sync imports nothing new (dedup by record id).
    let synced = sync_ok(&addr, ALICE);
    assert_eq!(synced["imported"], 0);
    assert_eq!(synced["corpus_size"], 2);
    assert_eq!(findings(&addr, ALICE, "/api/v1/findings").len(), 1);

    // Findings are DERIVED, not stored rows: deleting the watch
    // removes the finding while the corpus record remains.
    let (status, _body) =
        request(&addr, "DELETE", &format!("/api/v1/watches/{watch_id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert!(findings(&addr, ALICE, "/api/v1/findings").is_empty());
    let (status, body) = request(&addr, "GET", "/api/v1/corpus", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["count"], 2);
}

#[test]
fn ack_flow_and_unacked_filter() {
    let addr = start_server(Some(vec![
        record("b-one", "Breach One", "alice@example.com"),
        record("b-two", "Breach Two", "alice@example.com"),
    ]));
    create_watch(&addr, ALICE, "email", "alice@example.com");
    sync_ok(&addr, ALICE);

    assert_eq!(findings(&addr, ALICE, "/api/v1/findings").len(), 2);
    assert_eq!(findings(&addr, ALICE, "/api/v1/findings?unacked=true").len(), 2);

    // Ack one finding.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/findings/ack",
        Some(ALICE),
        Some(&json!({ "breach_id": "b-one", "identifier": "Alice@Example.com" })),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["breach_id"], "b-one");
    assert_eq!(body["identifier"], "alice@example.com");
    assert_eq!(body["account_id"], "alice@example.com");

    // All findings still list both; exactly one is acked.
    let all = findings(&addr, ALICE, "/api/v1/findings");
    assert_eq!(all.len(), 2);
    assert_eq!(all.iter().filter(|f| f["acked"] == true).count(), 1);
    // The unacked filter exposes only the other one.
    let unacked = findings(&addr, ALICE, "/api/v1/findings?unacked=true");
    assert_eq!(unacked.len(), 1, "{unacked:?}");
    assert_eq!(unacked[0]["breach_id"], "b-two");

    // Acking again is idempotent (200, same ack).
    let (status, _body) = request(
        &addr,
        "POST",
        "/api/v1/findings/ack",
        Some(ALICE),
        Some(&json!({ "breach_id": "b-one", "identifier": "alice@example.com" })),
    );
    assert_eq!(status, 200);
    assert_eq!(findings(&addr, ALICE, "/api/v1/findings?unacked=true").len(), 1);

    // Acking a finding the matcher does not derive for the caller
    // is 404 -- for a nonexistent breach, and for Bob, who has no
    // watch matching Alice's breaches.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/findings/ack",
        Some(ALICE),
        Some(&json!({ "breach_id": "b-nope", "identifier": "alice@example.com" })),
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["code"], "not_found");
    let (status, _body) = request(
        &addr,
        "POST",
        "/api/v1/findings/ack",
        Some(BOB),
        Some(&json!({ "breach_id": "b-two", "identifier": "alice@example.com" })),
    );
    assert_eq!(status, 404);
}

#[test]
fn cross_account_isolation_404() {
    let addr = start_server(None);
    let watch = create_watch(&addr, ALICE, "email", "alice@example.com");
    let id = watch["id"].as_str().unwrap().to_string();

    // Bob cannot see, patch or delete Alice's watch: 404 in every
    // case, never a hint the record exists.
    let (status, body) = request(&addr, "GET", &format!("/api/v1/watches/{id}"), Some(BOB), None);
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["code"], "not_found");
    let (status, _body) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/watches/{id}"),
        Some(BOB),
        Some(&json!({ "state": "paused" })),
    );
    assert_eq!(status, 404);
    let (status, _body) = request(&addr, "DELETE", &format!("/api/v1/watches/{id}"), Some(BOB), None);
    assert_eq!(status, 404);

    // Bob's own list is empty; Alice's still holds the watch,
    // un-paused by Bob's attempt.
    let (status, body) = request(&addr, "GET", "/api/v1/watches", Some(BOB), None);
    assert_eq!(status, 200);
    assert_eq!(body["watches"].as_array().unwrap().len(), 0);
    let (status, body) = request(&addr, "GET", &format!("/api/v1/watches/{id}"), Some(ALICE), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["state"], "active");

    // Bob's findings are empty even though Alice has a watch, and
    // unauthenticated access is 401.
    assert!(findings(&addr, BOB, "/api/v1/findings").is_empty());
    let (status, body) = request(&addr, "GET", "/api/v1/watches", None, None);
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["code"], "unauthorized");
}
