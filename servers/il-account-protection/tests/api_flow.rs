//! P-16 account protection over real HTTP: bootstrap enrolment, event
//! ingestion scoped to the token's account, decision read-back, account
//! isolation, and 401s for unauthenticated calls.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

fn start_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || il_account_protection::serve(listener));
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
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    let value: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);
    (status, value)
}

fn register(addr: &str, account_id: &str) -> String {
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "account_id": account_id })),
    );
    assert_eq!(status, 201);
    body["token"].as_str().unwrap().to_string()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn events_decision_isolation_and_auth() {
    let addr = start_server();
    let t = now();

    // Unauthenticated: events, decision, and event list are all 401.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/events",
        None,
        Some(&json!({ "kind": "login_failure", "at": t })),
    );
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "GET", "/api/v1/decision", None, None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "GET", "/api/v1/decision", Some("bogus-token"), None);
    assert_eq!(status, 401);

    let token_a = register(&addr, "acct-a");
    let token_b = register(&addr, "acct-b");
    // Duplicate registration conflicts.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "account_id": "acct-a" })),
    );
    assert_eq!(status, 409);

    // Account A: a failure burst in the recent past → StepUp.
    for i in 0..5 {
        let (status, _) = request(
            &addr,
            "POST",
            "/api/v1/events",
            Some(&token_a),
            Some(&json!({ "kind": "login_failure", "at": t - 500 + i * 60 })),
        );
        assert_eq!(status, 201);
    }
    let (status, decision) = request(&addr, "GET", "/api/v1/decision", Some(&token_a), None);
    assert_eq!(status, 200);
    assert_eq!(decision["account_id"], "acct-a");
    assert_eq!(decision["decision"], "step_up");
    assert_eq!(decision["hits"][0]["rule"], "failure_burst");

    // Isolation: account B sees none of A's risk.
    let (status, decision_b) = request(&addr, "GET", "/api/v1/decision", Some(&token_b), None);
    assert_eq!(status, 200);
    assert_eq!(decision_b["decision"], "allow");
    assert_eq!(decision_b["hits"].as_array().unwrap().len(), 0);
    let (status, events_b) = request(&addr, "GET", "/api/v1/events", Some(&token_b), None);
    assert_eq!(status, 200);
    assert_eq!(events_b.as_array().unwrap().len(), 0);

    // Account-scoping: A cannot ingest an event claiming to be B's.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/events",
        Some(&token_a),
        Some(&json!({ "kind": "login_success", "at": t, "account_id": "acct-b" })),
    );
    assert_eq!(status, 403);
    let (status, events_b) = request(&addr, "GET", "/api/v1/events", Some(&token_b), None);
    assert_eq!(status, 200);
    assert_eq!(events_b.as_array().unwrap().len(), 0);

    // A hard hit for B: a dormant export → Lock, while A stays StepUp.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/events",
        Some(&token_b),
        Some(&json!({ "kind": "export_performed", "at": t })),
    );
    assert_eq!(status, 201);
    let (status, decision_b) = request(&addr, "GET", "/api/v1/decision", Some(&token_b), None);
    assert_eq!(status, 200);
    assert_eq!(decision_b["decision"], "lock");
    assert_eq!(decision_b["hits"][0]["rule"], "export_after_dormancy");
    let (status, decision_a) = request(&addr, "GET", "/api/v1/decision", Some(&token_a), None);
    assert_eq!(status, 200);
    assert_eq!(decision_a["decision"], "step_up");
}
