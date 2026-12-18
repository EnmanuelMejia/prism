//! Lane L-9 integration tests for `il-messaging-service`: in-process
//! HTTP in the `suite_flow` style, over the real carrier-core registry /
//! attestation guard / message state machine. Delivery is exercised
//! ONLY through the mock adapter defined here; the unconfigured seam
//! must never deliver.

use il_carrier_core::{
    Carrier, CarrierAdapter, CarrierError, CdrRecord, FaxJob, MessageJob, Number, PortInOutcome,
    PortInRequest, ProvisionRequest, Result as CarrierResult,
};
use il_messaging_service::{serve, MessagingConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const TOKEN: &str = "lane9-test-token";
const TENANT: &str = "interstitium-labs";
const OTHER_TENANT: &str = "personal-family";
const SMS_DID: &str = "+14075550300";
const OTHER_DID: &str = "+16175550301";
const REMOTE: &str = "+16175550199";

/// Mock carrier adapter (test harness only): delivers when `deliver` is
/// set, otherwise stops at the credential seam exactly like an
/// unconfigured real adapter.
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
        Err(CarrierError::SeamNotConfigured { carrier: Carrier::Telnyx, operation: "send_fax" })
    }
    fn send_sms(&self, _job: &MessageJob) -> CarrierResult<()> {
        if self.deliver.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(CarrierError::SeamNotConfigured { carrier: Carrier::Telnyx, operation: "send_sms" })
        }
    }
    fn pull_cdr(&self, _tenant_id: &str) -> CarrierResult<Vec<CdrRecord>> {
        Err(CarrierError::SeamNotConfigured { carrier: Carrier::Telnyx, operation: "pull_cdr" })
    }
}

fn start(adapter: Arc<dyn CarrierAdapter + Send + Sync>, tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-messaging-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = MessagingConfig::with_adapter(ServiceAuth::new(&[TOKEN], None), adapter);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn start_unconfigured(tag: &str) -> (String, PathBuf) {
    start(Arc::new(il_carrier_core::TelnyxAdapter::new()), tag)
}

fn start_mock(tag: &str) -> (String, PathBuf) {
    start(
        Arc::new(MockAdapter { deliver: Arc::new(AtomicBool::new(true)) }),
        tag,
    )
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

fn seed_numbers(addr: &str) {
    // A voice DID for the launch tenant (voice numbers carry SMS, CM-11)
    // and a voice DID owned by the other tenant.
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": SMS_DID, "tenant": TENANT, "carrier": "Telnyx", "kind": "Voice" })),
    );
    assert_eq!(status, 201);
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": OTHER_DID, "tenant": OTHER_TENANT, "carrier": "Telnyx", "kind": "Voice" })),
    );
    assert_eq!(status, 201);
}

#[test]
fn send_happy_path_via_mock_reaches_delivered() {
    let (addr, store) = start_mock("delivered");
    seed_numbers(&addr);
    let (status, msg) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": SMS_DID, "to": REMOTE, "body": "Hello from Interstitium" })),
    );
    assert_eq!(status, 201);
    assert_eq!(msg["state"], "Delivered");
    assert_eq!(msg["core_state"], "Delivered");
    assert_eq!(msg["message_type"], "SMS");
    assert_eq!(msg["carrier"], "Telnyx");
    let id = msg["id"].as_str().unwrap().to_string();

    let (status, fetched) =
        request(&addr, "GET", &format!("/api/v1/messages/{id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(fetched["state"], "Delivered");
    assert_eq!(fetched["body"], "Hello from Interstitium");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn mms_media_refs_are_opaque_and_typed_mms() {
    let (addr, store) = start_mock("mms");
    seed_numbers(&addr);
    let (status, msg) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": SMS_DID, "to": REMOTE, "body": "photo attached",
                       "media_refs": ["garage://msg-media/abc123"] })),
    );
    assert_eq!(status, 201);
    assert_eq!(msg["state"], "Delivered");
    assert_eq!(msg["message_type"], "MMS");
    assert_eq!(msg["media_refs"][0], "garage://msg-media/abc123");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unconfigured_seam_blocks_never_delivers() {
    let (addr, store) = start_unconfigured("blocked");
    seed_numbers(&addr);
    let (status, msg) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": SMS_DID, "to": REMOTE, "body": "hi" })),
    );
    assert_eq!(status, 201);
    assert_eq!(msg["state"], "BlockedOnCarrierConfig");
    assert_eq!(msg["core_state"], "Failed");
    assert_ne!(msg["state"], "Delivered");
    let id = msg["id"].as_str().unwrap().to_string();
    let (status, fetched) =
        request(&addr, "GET", &format!("/api/v1/messages/{id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(fetched["state"], "BlockedOnCarrierConfig");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unknown_and_foreign_did_rejected_typed() {
    let (addr, store) = start_mock("dids");
    seed_numbers(&addr);
    // Unknown DID: the attestation guard refuses.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": "+19995550199", "to": REMOTE, "body": "hi" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "attestation_refused");
    // Foreign DID: in inventory but owned by the other tenant.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": OTHER_DID, "to": REMOTE, "body": "hi" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "tenant_mismatch");
    // Empty body with no media is a typed 400.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": SMS_DID, "to": REMOTE, "body": "" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn inbound_records_and_threads_into_the_right_conversation() {
    let (addr, store) = start_mock("inbound");
    seed_numbers(&addr);
    // One outbound first, so the conversation exists from both directions.
    let (status, out) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": SMS_DID, "to": REMOTE, "body": "question for you" })),
    );
    assert_eq!(status, 201);
    let conv_id = out["conversation_id"].as_str().unwrap().to_string();

    let (status, rec) = request(
        &addr,
        "POST",
        "/api/v1/messages/inbound",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from": REMOTE, "to": SMS_DID, "body": "answer back" })),
    );
    assert_eq!(status, 201);
    assert_eq!(rec["direction"], "inbound");
    assert_eq!(rec["state"], "Received");
    // Inbound threads into the SAME conversation (local/remote swapped).
    assert_eq!(rec["conversation_id"], conv_id);

    let (status, convs) =
        request(&addr, "GET", "/api/v1/conversations?tenant=interstitium-labs", Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(convs.as_array().unwrap().len(), 1);
    assert_eq!(convs[0]["id"], conv_id);
    assert_eq!(convs[0]["local_did"], SMS_DID);
    assert_eq!(convs[0]["remote_party"], REMOTE);
    assert_eq!(convs[0]["message_count"], 2);

    let (status, msgs) = request(
        &addr,
        "GET",
        &format!("/api/v1/conversations/{conv_id}/messages?tenant=interstitium-labs"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let arr = msgs.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(arr.iter().any(|m| m["body"] == "answer back" && m["direction"] == "inbound"));
    let _ = std::fs::remove_file(&store);
}

#[test]
fn conversation_tenant_isolation_is_404() {
    let (addr, store) = start_mock("isolation");
    seed_numbers(&addr);
    let (status, out) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": SMS_DID, "to": REMOTE, "body": "private" })),
    );
    assert_eq!(status, 201);
    let conv_id = out["conversation_id"].as_str().unwrap().to_string();
    let msg_id = out["id"].as_str().unwrap().to_string();

    // The other tenant's conversation list does not contain it.
    let (status, convs) =
        request(&addr, "GET", "/api/v1/conversations?tenant=personal-family", Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(convs.as_array().unwrap().is_empty());

    // Asking for its messages as the other tenant: 404, not 403.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/conversations/{conv_id}/messages?tenant=personal-family"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "conversation_not_found");

    // Same for the message record itself when scoped to the other tenant.
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/messages/{msg_id}?tenant=personal-family"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn channel_flow_team_messaging_slice() {
    let (addr, store) = start_unconfigured("channels");
    let (status, ch) = request(
        &addr,
        "POST",
        "/api/v1/channels",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "name": "ops", "members": ["user-enmanuel", "user-lahiri"] })),
    );
    assert_eq!(status, 201);
    assert_eq!(ch["name"], "ops");
    assert_eq!(ch["members"].as_array().unwrap().len(), 2);
    let ch_id = ch["id"].as_str().unwrap().to_string();

    let (status, posted) = request(
        &addr,
        "POST",
        &format!("/api/v1/channels/{ch_id}/messages"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "sender": "user-enmanuel", "body": "standup in 5" })),
    );
    assert_eq!(status, 201);
    assert_eq!(posted["body"], "standup in 5");

    let (status, msgs) = request(
        &addr,
        "GET",
        &format!("/api/v1/channels/{ch_id}/messages?tenant=interstitium-labs"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(msgs.as_array().unwrap().len(), 1);

    // Tenant isolation on channels: other tenant gets 404.
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/channels/{ch_id}/messages?tenant=personal-family"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, chans) =
        request(&addr, "GET", "/api/v1/channels?tenant=personal-family", Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(chans.as_array().unwrap().is_empty());
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unauthenticated_is_401() {
    let (addr, store) = start_unconfigured("unauth");
    seed_numbers(&addr);
    for (method, path, body) in [
        ("POST", "/api/v1/messages".to_string(), Some(json!({ "from_did": SMS_DID, "to": REMOTE, "body": "x" }))),
        ("GET", "/api/v1/messages".to_string(), None),
        ("POST", "/api/v1/messages/inbound".to_string(), Some(json!({ "from": REMOTE, "to": SMS_DID, "body": "x" }))),
        ("GET", "/api/v1/conversations".to_string(), None),
        ("POST", "/api/v1/channels".to_string(), Some(json!({ "name": "ops" }))),
        ("GET", "/api/v1/channels".to_string(), None),
        ("POST", "/api/v1/numbers".to_string(), Some(json!({ "did": "+1", "tenant": TENANT, "carrier": "Telnyx", "kind": "Voice" }))),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-messaging-service");
    let _ = std::fs::remove_file(&store);
}
