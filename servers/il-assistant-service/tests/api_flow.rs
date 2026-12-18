//! End-to-end exercise of the Interstitium Assistant API over real
//! HTTP: the real `il-assistant-core` model behind the real service
//! on a real TCP socket, with the store on disk. Covers every
//! behavior the lane brief names, including the honesty rules: in
//! production the provider is the core's NotWired — completion is a
//! typed 409, the user turn remains stored, and no assistant
//! message is fabricated — while a test-double provider's replies
//! are stored with its name as provenance.

use il_assistant_core::{
    CompletionRequest, CompletionResponse, Message, ModelProvider, ProviderError, Role,
};
use il_assistant_service::{AssistantConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";

fn auth() -> ServiceAuth {
    ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None)
}

fn start(config: AssistantConfig) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-assistant-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        il_assistant_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

/// Production server: the core's NotWired provider.
fn start_production() -> (String, PathBuf) {
    start(AssistantConfig::production(auth()))
}

/// A scripted double provider named `test-double-echo`. Its replies
/// are canned text written here, in the test — exactly the core's
/// documented test-double posture. It replies to the most recent
/// user message in the assembled context it was handed.
struct EchoDouble;

impl ModelProvider for EchoDouble {
    fn complete(
        &self,
        req: &CompletionRequest,
    ) -> Result<CompletionResponse, ProviderError> {
        let last_user = req
            .messages
            .iter()
            .rev()
            .find(|m| m.role == Role::User)
            .map(|m| m.plain_text())
            .unwrap_or_default();
        Ok(CompletionResponse {
            message: Message::text(
                format!("double-msg-{}", req.messages.len()),
                Role::Assistant,
                format!("test-double reply to: {last_user}"),
            ),
            model_id: "test-double-echo".to_string(),
        })
    }
}

fn start_with_double() -> (String, PathBuf) {
    start(AssistantConfig::with_provider(
        auth(),
        "test-double-echo",
        Arc::new(EchoDouble),
    ))
}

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
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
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

fn create_conversation(addr: &str, token: &str, payload: Value) -> Value {
    let (status, resp) =
        jrequest(addr, "POST", "/api/v1/conversations", Some(token), Some(&payload));
    assert_eq!(status, 201, "create: {resp}");
    resp
}

#[test]
fn unauthenticated_401() {
    let (addr, _store) = start_production();
    // Health is public and names the service.
    let (status, body) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["service"], "il-assistant-service");
    assert_eq!(body["product"], "Interstitium Assistant");

    let conv = create_conversation(&addr, OWNER, json!({ "id": "conv-secret", "title": "Secret" }));
    assert_eq!(conv["owner"], "owner-1");
    for (method, path) in [
        ("GET", "/api/v1/policy".to_string()),
        ("GET", "/policy".to_string()),
        ("GET", "/api/v1/conversations".to_string()),
        ("POST", "/api/v1/conversations".to_string()),
        ("GET", "/api/v1/conversations/conv-secret".to_string()),
        ("PATCH", "/api/v1/conversations/conv-secret".to_string()),
        ("DELETE", "/api/v1/conversations/conv-secret".to_string()),
        ("GET", "/api/v1/conversations/conv-secret/messages".to_string()),
        ("POST", "/api/v1/conversations/conv-secret/messages".to_string()),
        ("POST", "/api/v1/conversations/conv-secret/complete".to_string()),
        ("POST", "/conversations/conv-secret/complete".to_string()),
    ] {
        let (status, body) = jrequest(&addr, method, &path, None, None);
        assert_eq!(status, 401, "{method} {path}: {body}");
        assert_eq!(body["code"], "unauthorized");
        let (status, _) = jrequest(&addr, method, &path, Some("bogus-token"), None);
        assert_eq!(status, 401, "{method} {path} with bogus token");
    }
}

#[test]
fn conversation_crud_isolation() {
    let (addr, _store) = start_production();
    // Create: the record carries the brief's shape.
    let mine = create_conversation(
        &addr,
        OWNER,
        json!({ "id": "conv-1", "title": "First chat" }),
    );
    assert_eq!(mine["id"], "conv-1");
    assert_eq!(mine["owner"], "owner-1");
    assert_eq!(mine["title"], "First chat");
    assert!(mine["created_at"].as_i64().unwrap() > 0);
    assert_eq!(mine["updated_at"], mine["created_at"]);
    assert_eq!(mine["messages"].as_array().unwrap().len(), 0);

    create_conversation(&addr, OWNER, json!({ "id": "conv-2" }));
    create_conversation(&addr, ALICE, json!({ "id": "conv-alice", "title": "Alice chat" }));

    // Duplicate id is a typed conflict.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations",
        Some(ALICE),
        Some(&json!({ "id": "conv-1" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "conversation_exists");

    // Get round-trips.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations/conv-1", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["title"], "First chat");

    // Lists are per-account.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations", Some(OWNER), None);
    assert_eq!(status, 200);
    let ids: Vec<&str> = body["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["conv-1", "conv-2"]);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations", Some(ALICE), None);
    assert_eq!(status, 200);
    let ids: Vec<&str> = body["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["conv-alice"]);

    // Update: title changes, and can be cleared back to null.
    let (status, body) = jrequest(
        &addr,
        "PATCH",
        "/api/v1/conversations/conv-1",
        Some(OWNER),
        Some(&json!({ "title": "Renamed" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["title"], "Renamed");
    let (status, body) = jrequest(
        &addr,
        "PATCH",
        "/api/v1/conversations/conv-1",
        Some(OWNER),
        Some(&json!({ "title": null })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["title"], Value::Null);

    // Direct append: a user message and a system message are stored
    // with no provider provenance.
    let (status, msg) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-1/messages",
        Some(OWNER),
        Some(&json!({ "role": "system", "content": "Be terse." })),
    );
    assert_eq!(status, 201, "{msg}");
    assert_eq!(msg["role"], "system");
    assert_eq!(msg["provenance"], Value::Null);
    let (status, msg) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-1/messages",
        Some(OWNER),
        Some(&json!({ "role": "user", "content": "hello" })),
    );
    assert_eq!(status, 201);
    assert_eq!(msg["text"], "hello");
    let (status, body) =
        jrequest(&addr, "GET", "/api/v1/conversations/conv-1/messages", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["messages"].as_array().unwrap().len(), 2);

    // Delete removes the record: get and a second delete are 404,
    // and the list no longer contains it.
    let (status, body) =
        jrequest(&addr, "DELETE", "/api/v1/conversations/conv-1", Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["deleted"], "removed");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/conversations/conv-1", Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "DELETE", "/api/v1/conversations/conv-1", Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations", Some(OWNER), None);
    assert_eq!(status, 200);
    let ids: Vec<&str> = body["conversations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["conv-2"]);
}

#[test]
fn cross_account_conversation_404() {
    let (addr, _store) = start_production();
    create_conversation(&addr, OWNER, json!({ "id": "conv-mine", "title": "Mine" }));
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-mine/messages",
        Some(OWNER),
        Some(&json!({ "role": "user", "content": "private" })),
    );
    assert_eq!(status, 201);

    // Alice cannot read, rename, delete, append to, list messages
    // of, or complete the owner's conversation — every attempt is a
    // 404, as if it did not exist.
    for (method, path, payload) in [
        ("GET", "/api/v1/conversations/conv-mine", None),
        ("PATCH", "/api/v1/conversations/conv-mine", Some(json!({ "title": "hijack" }))),
        ("DELETE", "/api/v1/conversations/conv-mine", None),
        ("GET", "/api/v1/conversations/conv-mine/messages", None),
        (
            "POST",
            "/api/v1/conversations/conv-mine/messages",
            Some(json!({ "role": "user", "content": "intrusion" })),
        ),
        (
            "POST",
            "/api/v1/conversations/conv-mine/complete",
            Some(json!({ "content": "intrusion" })),
        ),
    ] {
        let (status, body) = jrequest(&addr, method, path, Some(ALICE), payload.as_ref());
        assert_eq!(status, 404, "{method} {path}: {body}");
        assert_eq!(body["code"], "not_found");
    }

    // And the owner's conversation is untouched by all of the above.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations/conv-mine", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["title"], "Mine");
    assert_eq!(body["messages"].as_array().unwrap().len(), 1);
    assert_eq!(body["messages"][0]["text"], "private");
}

#[test]
fn completion_not_wired_in_production_keeps_user_turn() {
    let (addr, _store) = start_production();
    create_conversation(&addr, OWNER, json!({ "id": "conv-nw", "title": "Not wired" }));

    // Production completion: the core's NotWired provider answers
    // with a typed 409 — never a fabricated assistant message.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-nw/complete",
        Some(OWNER),
        Some(&json!({ "content": "What is the airspeed of a swallow?" })),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "provider_not_wired");

    // State is honest: the user turn REMAINS stored, and there is
    // no assistant turn.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations/conv-nw", Some(OWNER), None);
    assert_eq!(status, 200);
    let messages = body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1, "{body}");
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[0]["text"], "What is the airspeed of a swallow?");
    assert_eq!(messages[0]["provenance"], Value::Null);

    // A second attempt behaves identically and appends a second
    // user turn — still no assistant message ever appears.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/conversations/conv-nw/complete",
        Some(OWNER),
        Some(&json!({ "content": "African or European?" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "provider_not_wired");
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations/conv-nw", Some(OWNER), None);
    assert_eq!(status, 200);
    let messages = body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().all(|m| m["role"] == "user"));
}

#[test]
fn completion_via_test_double_stores_provenance() {
    let (addr, _store) = start_with_double();
    create_conversation(&addr, OWNER, json!({ "id": "conv-dbl", "title": "Double" }));
    // A system message first, so the assembled context the double
    // receives exercises the core's assembly (system first).
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-dbl/messages",
        Some(OWNER),
        Some(&json!({ "role": "system", "content": "You are a test." })),
    );
    assert_eq!(status, 201);

    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-dbl/complete",
        Some(OWNER),
        Some(&json!({ "content": "ping" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["provider"], "test-double-echo");
    assert_eq!(body["model_id"], "test-double-echo");
    let assistant = &body["assistant_message"];
    assert_eq!(assistant["role"], "assistant");
    assert_eq!(assistant["text"], "test-double reply to: ping");
    // Provenance: the reply is stamped with the name of the
    // provider that produced it.
    assert_eq!(assistant["provenance"], "test-double-echo");
    assert_eq!(assistant["provider"], "test-double-echo");

    // The stored conversation holds system, user, assistant — in
    // order — and the assistant turn's provenance persisted.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations/conv-dbl", Some(OWNER), None);
    assert_eq!(status, 200);
    let messages = body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 3, "{body}");
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["provenance"], Value::Null);
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["text"], "ping");
    assert_eq!(messages[2]["role"], "assistant");
    assert_eq!(messages[2]["text"], "test-double reply to: ping");
    assert_eq!(messages[2]["provenance"], "test-double-echo");

    // A second completion sees the grown history (the double's
    // context included the first exchange) and appends a second
    // provenanced assistant turn.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-dbl/complete",
        Some(OWNER),
        Some(&json!({ "content": "pong" })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["assistant_message"]["text"], "test-double reply to: pong");
    let (status, body) = jrequest(&addr, "GET", "/api/v1/conversations/conv-dbl", Some(OWNER), None);
    assert_eq!(status, 200);
    let messages = body["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 5);
    assert_eq!(messages[4]["role"], "assistant");
    assert_eq!(messages[4]["provenance"], "test-double-echo");
}

#[test]
fn policy_endpoint_reports_not_wired_honestly() {
    let (addr, _store) = start_production();
    for path in ["/api/v1/policy", "/policy"] {
        let (status, body) = jrequest(&addr, "GET", path, Some(OWNER), None);
        assert_eq!(status, 200, "{path}: {body}");
        // No provider is configured in production, stated plainly.
        assert_eq!(body["provider"], "not-wired", "{path}");
        assert_eq!(body["wired"], false, "{path}");
        assert_eq!(body["providers_configured"].as_array().unwrap().len(), 0, "{path}");
        assert_eq!(body["production_provider"], "not-wired", "{path}");
        // The core's own policy data: web search OFF by default
        // (A-3), the 7-day guest/free retention figure (A-2), the
        // Fast/Thinking modes (A-5), and no streaming claim.
        assert_eq!(body["web_search"]["enabled"], false, "{path}");
        assert_eq!(body["web_search"]["default"], "off", "{path}");
        assert_eq!(body["retention"]["guest_retention_days"], 7, "{path}");
        assert_eq!(body["modes"], json!(["fast", "thinking"]), "{path}");
        assert_eq!(body["streaming"], false, "{path}");
        assert_eq!(body["tools"]["execution_wired"], false, "{path}");
    }

    // With a double wired, the policy surface names it instead —
    // the endpoint reports the actual configuration, not a script.
    let (addr2, _store2) = start_with_double();
    let (status, body) = jrequest(&addr2, "GET", "/api/v1/policy", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["provider"], "test-double-echo");
    assert_eq!(body["wired"], true);
    assert_eq!(body["providers_configured"], json!(["test-double-echo"]));
}

#[test]
fn assistant_append_rejected_no_provenance() {
    let (addr, _store) = start_with_double();
    create_conversation(&addr, OWNER, json!({ "id": "conv-forge", "title": "Forge" }));

    // A client can never inject an assistant message directly: it
    // would carry no provider, and a message with no provider
    // NEVER appears.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-forge/messages",
        Some(OWNER),
        Some(&json!({ "role": "assistant", "content": "I am totally a model" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "assistant_provenance_required");

    // Tool messages are refused too: no tool execution is wired.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/conversations/conv-forge/messages",
        Some(OWNER),
        Some(&json!({ "role": "tool", "content": "result" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "tool_messages_not_supported");

    // Nothing was stored.
    let (status, body) =
        jrequest(&addr, "GET", "/api/v1/conversations/conv-forge", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["messages"].as_array().unwrap().len(), 0);
}
