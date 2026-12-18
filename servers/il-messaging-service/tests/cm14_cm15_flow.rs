//! Lane L-42 integration tests for `il-messaging-service`:
//! CM-14 presence + status and CM-15 shared SMS inbox, in the same
//! in-process HTTP style as `api_flow.rs`. Presence signals are fed
//! only through the authenticated feed endpoint (no live comms-core /
//! calendar subscription exists in this build); SMS delivery is
//! exercised only through the mock carrier adapter defined here.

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

const TOKEN: &str = "lane42-test-token";
const TENANT: &str = "interstitium-labs";
const OTHER_TENANT: &str = "personal-family";
const SHARED_DID: &str = "+14075550400";
const PERSONAL_DID: &str = "+14075550401";
const OTHER_DID: &str = "+16175550402";
const REMOTE: &str = "+16175550199";
const REMOTE2: &str = "+17865550188";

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
        "il-messaging-l42-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = MessagingConfig::with_adapter(ServiceAuth::new(&[TOKEN], None), adapter);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn start_mock(tag: &str) -> (String, PathBuf) {
    start(
        Arc::new(MockAdapter { deliver: Arc::new(AtomicBool::new(true)) }),
        tag,
    )
}

fn start_unconfigured(tag: &str) -> (String, PathBuf) {
    start(Arc::new(il_carrier_core::TelnyxAdapter::new()), tag)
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

fn add_number(addr: &str, did: &str, tenant: &str, assignee: Option<&str>) {
    let mut body = json!({ "did": did, "tenant": tenant, "carrier": "Telnyx", "kind": "Voice" });
    if let Some(a) = assignee {
        body["assignee"] = json!(a);
    }
    let (status, _) = request(addr, "POST", "/api/v1/numbers", Some(TOKEN), Some(&body));
    assert_eq!(status, 201);
}

fn seed_numbers(addr: &str) {
    add_number(addr, SHARED_DID, TENANT, None);
    add_number(addr, PERSONAL_DID, TENANT, Some("user-enmanuel"));
    add_number(addr, OTHER_DID, OTHER_TENANT, None);
}

fn signal(addr: &str, user: &str, source: &str, state: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/presence/{user}/signals"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "source": source, "state": state })),
    )
}

fn inbound(addr: &str, from: &str, to: &str, body: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/messages/inbound",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from": from, "to": to, "body": body })),
    )
}

fn create_inbox(addr: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/inboxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "did": SHARED_DID, "name": "Support",
                       "members": ["user-enmanuel", "user-lahiri"] })),
    )
}

// ---------------------------------------------------------------------------
// CM-14 presence + status
// ---------------------------------------------------------------------------

#[test]
fn cm14_phone_on_call_wins_and_calendar_free_is_available() {
    let (addr, store) = start_mock("p-phone");
    // Calendar says free.
    let (status, p) = signal(&addr, "user-enmanuel", "calendar", "Free");
    assert_eq!(status, 200);
    assert_eq!(p["effective_availability"], "Available");
    assert_eq!(p["effective_source"], "calendar");
    // Phone goes on a call: the call state wins.
    let (status, p) = signal(&addr, "user-enmanuel", "phone", "OnCall");
    assert_eq!(status, 200);
    assert_eq!(p["effective_availability"], "OnCall");
    assert_eq!(p["effective_source"], "phone");
    assert_eq!(p["signals"]["phone"]["state"], "OnCall");
    assert_eq!(p["signals"]["phone"]["stale"], false);
    // Call ends: back to available.
    let (status, p) = signal(&addr, "user-enmanuel", "phone", "Available");
    assert_eq!(status, 200);
    assert_eq!(p["effective_availability"], "Available");
    // Meeting and out-of-office precedence over the wire.
    let (_, p) = signal(&addr, "user-enmanuel", "meeting", "InMeeting");
    assert_eq!(p["effective_availability"], "InMeeting");
    let (_, p) = signal(&addr, "user-enmanuel", "calendar", "OutOfOffice");
    assert_eq!(p["effective_availability"], "OutOfOffice");
    assert_eq!(p["effective_source"], "calendar");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm14_manual_status_and_custom_status_message_with_expiry() {
    let (addr, store) = start_mock("p-manual");
    let (status, p) = request(
        &addr,
        "POST",
        "/api/v1/presence/user-lahiri/status",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "manual_status": "DoNotDisturb",
                      "custom_status_message": "heads down on a build",
                      "custom_status_clear_at": 4_102_444_800i64 })),
    );
    assert_eq!(status, 200);
    assert_eq!(p["effective_availability"], "DoNotDisturb");
    assert_eq!(p["effective_source"], "manual");
    assert_eq!(p["custom_status_message"], "heads down on a build");

    // An already-expired custom status is reported as absent.
    let (status, p) = request(
        &addr,
        "POST",
        "/api/v1/presence/user-oscar/status",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "custom_status_message": "old note",
                      "custom_status_clear_at": 1 })),
    );
    assert_eq!(status, 200);
    assert!(p["custom_status_message"].is_null());
    // No signals and no manual status: Unknown, never Available.
    assert_eq!(p["effective_availability"], "Unknown");
    assert_eq!(p["effective_source"], "none");

    // Clearing the manual status returns Lahiri to Unknown (no signals).
    let (status, p) = request(
        &addr,
        "POST",
        "/api/v1/presence/user-lahiri/status",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "clear_manual_status": true })),
    );
    assert_eq!(status, 200);
    assert_eq!(p["effective_availability"], "Unknown");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm14_stale_signal_is_ignored_never_available() {
    let (addr, store) = start_mock("p-stale");
    // A phone signal observed in 1970 is stale on arrival.
    let (status, p) = request(
        &addr,
        "POST",
        "/api/v1/presence/user-enmanuel/signals",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "source": "phone", "state": "Available",
                      "observed_at": 1 })),
    );
    assert_eq!(status, 200);
    assert_eq!(p["signals"]["phone"]["stale"], true);
    assert_eq!(p["effective_availability"], "Unknown");
    assert_ne!(p["effective_availability"], "Available");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm14_presence_validation_tenant_isolation_and_auth() {
    let (addr, store) = start_mock("p-iso");
    // Invalid source / state are typed 400s.
    let (status, body) = signal(&addr, "user-enmanuel", "pager", "Available");
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_presence_source");
    let (status, body) = signal(&addr, "user-enmanuel", "phone", "InMeeting");
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_presence_state");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/presence/user-enmanuel/status",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "manual_status": "Chilling" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_manual_status");

    // A user never signalled: 404.
    let (status, body) =
        request(&addr, "GET", "/api/v1/presence/user-ghost?tenant=interstitium-labs", Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "presence_not_found");

    // Tenant isolation: Enmanuel's record does not exist for the other
    // tenant (404), and the other tenant's list is empty.
    let (status, _) = signal(&addr, "user-enmanuel", "phone", "OnCall");
    assert_eq!(status, 200);
    let (status, _) =
        request(&addr, "GET", "/api/v1/presence/user-enmanuel?tenant=personal-family", Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, list) =
        request(&addr, "GET", "/api/v1/presence?tenant=personal-family", Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(list.as_array().unwrap().is_empty());
    let (status, list) =
        request(&addr, "GET", "/api/v1/presence?tenant=interstitium-labs", Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Auth: every new presence route is 401 without a token.
    for (method, path) in [
        ("POST", "/api/v1/presence/user-enmanuel/signals".to_string()),
        ("POST", "/api/v1/presence/user-enmanuel/status".to_string()),
        ("GET", "/api/v1/presence/user-enmanuel".to_string()),
        ("GET", "/api/v1/presence".to_string()),
    ] {
        let (status, _) = request(&addr, method, &path, None, Some(&json!({})));
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
    }
    let _ = std::fs::remove_file(&store);
}

// ---------------------------------------------------------------------------
// CM-15 shared SMS inbox
// ---------------------------------------------------------------------------

#[test]
fn cm15_inbox_assignment_workflow_end_to_end() {
    let (addr, store) = start_mock("i-flow");
    seed_numbers(&addr);
    let (status, inbox) = create_inbox(&addr);
    assert_eq!(status, 201);
    assert_eq!(inbox["did"], SHARED_DID);
    assert_eq!(inbox["members"].as_array().unwrap().len(), 2);
    let inbox_id = inbox["id"].as_str().unwrap().to_string();

    // A customer texts the shared number; the conversation appears in
    // the inbox as Open / unassigned.
    let (status, rec) = inbound(&addr, REMOTE, SHARED_DID, "my order never arrived");
    assert_eq!(status, 201);
    let conv_id = rec["conversation_id"].as_str().unwrap().to_string();
    let (status, convs) = request(
        &addr,
        "GET",
        &format!("/api/v1/inboxes/{inbox_id}/conversations?tenant=interstitium-labs"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let arr = convs.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], conv_id);
    assert_eq!(arr[0]["remote_party"], REMOTE);
    assert_eq!(arr[0]["work"]["status"], "Open");
    assert!(arr[0]["work"]["assignee"].is_null());

    // Assign to a team member.
    let (status, work) = request(
        &addr,
        "POST",
        &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/assign"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "assignee": "user-lahiri" })),
    );
    assert_eq!(status, 200);
    assert_eq!(work["status"], "Assigned");
    assert_eq!(work["assignee"], "user-lahiri");

    // Start work, leave an internal note, resolve.
    let (status, work) = request(
        &addr,
        "POST",
        &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/status"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "status": "InProgress" })),
    );
    assert_eq!(status, 200);
    assert_eq!(work["status"], "InProgress");
    let (status, note) = request(
        &addr,
        "POST",
        &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/notes"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "author": "user-lahiri", "body": "reshipment queued" })),
    );
    assert_eq!(status, 201);
    assert_eq!(note["body"], "reshipment queued");
    let (status, work) = request(
        &addr,
        "POST",
        &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/status"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "status": "Resolved" })),
    );
    assert_eq!(status, 200);
    assert_eq!(work["status"], "Resolved");

    // The note is visible to the team in the inbox view; the SMS
    // conversation itself still contains only the real message (the
    // internal note was never sent or recorded as a message).
    let (status, convs) = request(
        &addr,
        "GET",
        &format!("/api/v1/inboxes/{inbox_id}/conversations?tenant=interstitium-labs"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(convs[0]["notes"].as_array().unwrap().len(), 1);
    assert_eq!(convs[0]["notes"][0]["body"], "reshipment queued");
    let (status, msgs) = request(
        &addr,
        "GET",
        &format!("/api/v1/conversations/{conv_id}/messages?tenant=interstitium-labs"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(msgs.as_array().unwrap().len(), 1);

    // Reopen: Resolved -> Open clears the assignee.
    let (status, work) = request(
        &addr,
        "POST",
        &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/status"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "status": "Open" })),
    );
    assert_eq!(status, 200);
    assert_eq!(work["status"], "Open");
    assert!(work["assignee"].is_null());
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm15_personal_number_cannot_become_shared_inbox() {
    let (addr, store) = start_mock("i-personal");
    seed_numbers(&addr);
    // The personally assigned DID: refused, with the leakage reason.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/inboxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "did": PERSONAL_DID, "name": "Leak",
                       "members": ["user-lahiri"] })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "personal_number");

    // And a personal number's conversations surface through NO inbox:
    // a text to the personal DID does not appear in the shared inbox.
    let (status, inbox) = create_inbox(&addr);
    assert_eq!(status, 201);
    let inbox_id = inbox["id"].as_str().unwrap().to_string();
    let (status, _) = inbound(&addr, REMOTE, PERSONAL_DID, "personal text, not for the team");
    assert_eq!(status, 201);
    let (status, _) = inbound(&addr, REMOTE2, SHARED_DID, "team text");
    assert_eq!(status, 201);
    let (status, convs) = request(
        &addr,
        "GET",
        &format!("/api/v1/inboxes/{inbox_id}/conversations?tenant=interstitium-labs"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let arr = convs.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["remote_party"], REMOTE2);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm15_membership_tenant_and_transition_guards() {
    let (addr, store) = start_mock("i-guards");
    seed_numbers(&addr);
    let (status, inbox) = create_inbox(&addr);
    assert_eq!(status, 201);
    let inbox_id = inbox["id"].as_str().unwrap().to_string();
    let (status, rec) = inbound(&addr, REMOTE, SHARED_DID, "help please");
    assert_eq!(status, 201);
    let conv_id = rec["conversation_id"].as_str().unwrap().to_string();

    // Non-member cannot be assigned, and cannot author notes.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/assign"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "assignee": "user-stranger" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "not_inbox_member");
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/notes"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "author": "user-stranger", "body": "snoop" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "not_inbox_member");

    // Illegal transitions are 409: Open -> Resolved, Open -> InProgress.
    for target in ["Resolved", "InProgress"] {
        let (status, body) = request(
            &addr,
            "POST",
            &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/status"),
            Some(TOKEN),
            Some(&json!({ "tenant": TENANT, "status": target })),
        );
        assert_eq!(status, 409, "Open -> {target} must be refused");
        assert_eq!(body["code"], "illegal_transition");
    }
    // Assigned via the status endpoint is refused (assign endpoint only).
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/inboxes/{inbox_id}/conversations/{conv_id}/status"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "status": "Assigned" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");

    // Tenant isolation: the other tenant sees no inbox (404 / empty).
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/inboxes/{inbox_id}?tenant=personal-family"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/inboxes/{inbox_id}/conversations?tenant=personal-family"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, boxes) =
        request(&addr, "GET", "/api/v1/inboxes?tenant=personal-family", Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(boxes.as_array().unwrap().is_empty());

    // Duplicate inbox for the same number, unknown number, foreign
    // number, and an empty team are all refused typed.
    let (status, body) = create_inbox(&addr);
    assert_eq!(status, 409);
    assert_eq!(body["code"], "duplicate_inbox");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/inboxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "did": "+19995550199", "name": "Ghost",
                       "members": ["user-lahiri"] })),
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "number_not_found");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/inboxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "did": OTHER_DID, "name": "Foreign",
                       "members": ["user-lahiri"] })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "tenant_mismatch");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/inboxes",
        Some(TOKEN),
        Some(&json!({ "tenant": OTHER_TENANT, "did": OTHER_DID, "name": "Empty",
                       "members": [] })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");

    // Auth on the inbox routes.
    let (status, _) = request(&addr, "POST", "/api/v1/inboxes", None, Some(&json!({})));
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "GET", "/api/v1/inboxes", None, None);
    assert_eq!(status, 401);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cm15_inbox_reply_uses_the_existing_carrier_seam() {
    // With a delivering mock adapter, a reply sent from the shared
    // number through the normal CM-11 path reaches Delivered and joins
    // the inbox conversation.
    let (addr, store) = start_mock("i-reply");
    seed_numbers(&addr);
    let (status, inbox) = create_inbox(&addr);
    assert_eq!(status, 201);
    let inbox_id = inbox["id"].as_str().unwrap().to_string();
    let (status, rec) = inbound(&addr, REMOTE, SHARED_DID, "are you open today?");
    assert_eq!(status, 201);
    let conv_id = rec["conversation_id"].as_str().unwrap().to_string();
    let (status, sent) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": SHARED_DID, "to": REMOTE,
                      "body": "yes, until six" })),
    );
    assert_eq!(status, 201);
    assert_eq!(sent["state"], "Delivered");
    assert_eq!(sent["conversation_id"], conv_id);
    let (status, convs) = request(
        &addr,
        "GET",
        &format!("/api/v1/inboxes/{inbox_id}/conversations?tenant=interstitium-labs"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(convs[0]["message_count"], 2);
    let _ = std::fs::remove_file(&store);

    // With the unconfigured seam, the same reply is blocked — the
    // inbox never manufactures a delivery the seam did not confirm.
    let (addr, store) = start_unconfigured("i-reply-blocked");
    seed_numbers(&addr);
    let (status, _) = create_inbox(&addr);
    assert_eq!(status, 201);
    let (status, sent) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "from_did": SHARED_DID, "to": REMOTE,
                      "body": "yes, until six" })),
    );
    assert_eq!(status, 201);
    assert_eq!(sent["state"], "BlockedOnCarrierConfig");
    assert_ne!(sent["state"], "Delivered");
    let _ = std::fs::remove_file(&store);
}
