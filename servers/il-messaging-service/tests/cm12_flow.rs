//! Lane L-53 integration tests for `il-messaging-service` CM-12 SMS
//! automation: template library, auto-reply rules (keyword classes,
//! priority, office-hours gate), scheduled sends, and loop safety —
//! in-process HTTP in the `suite_flow` style. Delivery is exercised
//! ONLY through the mock adapter defined here; the unconfigured seam
//! must park at BlockedOnCarrierConfig, never Delivered.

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

const TOKEN: &str = "lane53-test-token";
const TENANT: &str = "interstitium-labs";
const OTHER_TENANT: &str = "personal-family";
const SMS_DID: &str = "+14075550300";
const OTHER_DID: &str = "+16175550301";
const REMOTE: &str = "+16175550199";
const REMOTE2: &str = "+16175550200";
const REMOTE3: &str = "+16175550201";
const REMOTE4: &str = "+16175550202";
const REMOTE5: &str = "+16175550203";

// Fixed evaluation instants (UTC): Monday 2026-11-16 and Saturday
// 2026-11-14. Office hours in these tests are Mon-Fri 09:00-17:00 UTC.
const MON_0859: i64 = 1_794_819_540;
const MON_0900: i64 = 1_794_819_600;
const MON_1000: i64 = 1_794_823_200;
const MON_1700: i64 = 1_794_848_400;
const SAT_1000: i64 = 1_794_650_400;

/// Mock carrier adapter (test harness only): delivers when `deliver`
/// is set, otherwise stops at the credential seam exactly like an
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

fn inbound(addr: &str, from: &str, body: &str) -> Value {
    let (status, msg) = request(
        addr,
        "POST",
        "/api/v1/messages/inbound",
        Some(TOKEN),
        Some(&json!({ "to": SMS_DID, "from": from, "body": body, "tenant": TENANT })),
    );
    assert_eq!(status, 201, "inbound failed: {msg}");
    msg
}

fn auto_reply(addr: &str, message_id: &str, now: Option<i64>) -> (u16, Value) {
    let mut body = json!({ "message_id": message_id, "tenant": TENANT });
    if let Some(n) = now {
        body["now"] = json!(n);
    }
    request(addr, "POST", "/api/v1/automation/auto-reply", Some(TOKEN), Some(&body))
}

fn create_rule(addr: &str, rule: Value) -> Value {
    let (status, out) = request(addr, "POST", "/api/v1/automation/rules", Some(TOKEN), Some(&rule));
    assert_eq!(status, 201, "rule creation failed: {out}");
    out
}

#[test]
fn template_render_substitutes_and_rejects_missing_variables() {
    let (addr, _store) = start_mock("cm12-templates");
    seed_numbers(&addr);
    let (status, tpl) = request(
        &addr,
        "POST",
        "/api/v1/templates",
        Some(TOKEN),
        Some(&json!({
            "name": "appt-confirm",
            "body": "Hi {name}, your appointment is confirmed for {when}.",
            "category": "appointment-confirmation",
            "tenant": TENANT,
        })),
    );
    assert_eq!(status, 201, "{tpl}");
    assert_eq!(tpl["category"], "appointment-confirmation");
    assert_eq!(tpl["placeholders"], json!(["name", "when"]));
    let id = tpl["id"].as_str().unwrap().to_string();

    // Duplicate name for the same tenant is a 409.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/templates",
        Some(TOKEN),
        Some(&json!({ "name": "appt-confirm", "body": "other", "tenant": TENANT })),
    );
    assert_eq!(status, 409);
    assert_eq!(err["code"], "duplicate_template");

    // Render substitutes every variable.
    let (status, out) = request(
        &addr,
        "POST",
        &format!("/api/v1/templates/{id}/render"),
        Some(TOKEN),
        Some(&json!({ "variables": { "name": "Enmanuel", "when": "Tue 10:00" }, "tenant": TENANT })),
    );
    assert_eq!(status, 200);
    assert_eq!(out["text"], "Hi Enmanuel, your appointment is confirmed for Tue 10:00.");

    // A missing variable is a typed 400 — never a silent blank.
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/templates/{id}/render"),
        Some(TOKEN),
        Some(&json!({ "variables": { "name": "Enmanuel" }, "tenant": TENANT })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "missing_variable");

    // Update then delete.
    let (status, upd) = request(
        &addr,
        "PUT",
        &format!("/api/v1/templates/{id}"),
        Some(TOKEN),
        Some(&json!({ "body": "Confirmed: {when}.", "tenant": TENANT })),
    );
    assert_eq!(status, 200);
    assert_eq!(upd["body"], "Confirmed: {when}.");
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/templates/{id}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/templates/{id}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn auto_reply_keyword_match_classes_and_priority() {
    let (addr, _store) = start_mock("cm12-rules");
    seed_numbers(&addr);
    // A disabled top-priority catch-all must never fire.
    create_rule(&addr, json!({
        "did": SMS_DID, "name": "disabled-catchall", "priority": 0, "enabled": false,
        "trigger": { "type": "Any" }, "body": "NEVER SENT", "tenant": TENANT,
    }));
    let pricing = create_rule(&addr, json!({
        "did": SMS_DID, "name": "pricing", "priority": 1,
        "trigger": { "type": "Contains", "keyword": "price" },
        "body": "Pricing reply body.", "tenant": TENANT,
    }));
    create_rule(&addr, json!({
        "did": SMS_DID, "name": "hours", "priority": 2,
        "trigger": { "type": "Exact", "keyword": "hours" },
        "body": "Hours reply body.", "tenant": TENANT,
    }));
    create_rule(&addr, json!({
        "did": SMS_DID, "name": "appt", "priority": 3,
        "trigger": { "type": "Prefix", "keyword": "appt" },
        "body": "Appointment reply body.", "tenant": TENANT,
    }));
    create_rule(&addr, json!({
        "did": SMS_DID, "name": "fallback", "priority": 4,
        "trigger": { "type": "Any" }, "body": "Fallback reply body.", "tenant": TENANT,
    }));

    // Contains (case-insensitive) wins by priority over the fallback.
    let msg = inbound(&addr, REMOTE, "What is the PRICE?");
    let (status, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), None);
    assert_eq!(status, 201, "{out}");
    assert_eq!(out["intent"]["rule_id"], pricing["id"]);
    assert_eq!(out["intent"]["body"], "Pricing reply body.");
    assert_eq!(out["message"]["state"], "Delivered");
    assert_eq!(out["message"]["to"], REMOTE);
    assert_eq!(out["message"]["from"], SMS_DID);

    // Exact: "HOURS" matches the trimmed, case-insensitive exact rule.
    let msg = inbound(&addr, REMOTE2, "HOURS");
    let (_, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), None);
    assert_eq!(out["intent"]["body"], "Hours reply body.");

    // Prefix: "Appt tomorrow?" starts with the keyword.
    let msg = inbound(&addr, REMOTE3, "Appt tomorrow?");
    let (_, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), None);
    assert_eq!(out["intent"]["body"], "Appointment reply body.");

    // Any: everything else lands on the fallback.
    let msg = inbound(&addr, REMOTE4, "just saying hello");
    let (_, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), None);
    assert_eq!(out["intent"]["body"], "Fallback reply body.");
}

#[test]
fn after_hours_rule_fires_only_outside_office_hours() {
    let (addr, _store) = start_mock("cm12-afterhours");
    seed_numbers(&addr);
    let windows: Vec<Value> = (0..5)
        .map(|weekday| json!({ "weekday": weekday, "start_min": 540, "end_min": 1020 }))
        .collect();
    let (status, oh) = request(
        &addr,
        "POST",
        "/api/v1/automation/office-hours",
        Some(TOKEN),
        Some(&json!({
            "did": SMS_DID, "utc_offset_minutes": 0, "windows": windows, "tenant": TENANT,
        })),
    );
    assert_eq!(status, 201, "{oh}");
    create_rule(&addr, json!({
        "did": SMS_DID, "name": "after-hours", "priority": 1,
        "trigger": { "type": "Any" }, "body": "We are closed; we reply at 9 AM.",
        "when": "AfterHours", "office_hours_id": oh["id"], "cooldown_secs": 0,
        "tenant": TENANT,
    }));

    // Saturday 10:00 UTC: outside Mon-Fri 9-5, the rule fires.
    let msg = inbound(&addr, REMOTE, "are you open?");
    let (status, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(SAT_1000));
    assert_eq!(status, 201, "{out}");
    assert_eq!(out["intent"]["body"], "We are closed; we reply at 9 AM.");
    assert_eq!(out["message"]["state"], "Delivered");

    // Monday 10:00 UTC: inside hours, it does not fire.
    let msg = inbound(&addr, REMOTE2, "are you open?");
    let (status, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(MON_1000));
    assert_eq!(status, 200);
    assert!(out["intent"].is_null());
    assert_eq!(out["reason"], "no_matching_rule");

    // Boundaries: 09:00 is inside (start inclusive) — no fire;
    // 08:59 and 17:00 (end exclusive) are outside — fire.
    let msg = inbound(&addr, REMOTE3, "hi");
    let (_, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(MON_0900));
    assert!(out["intent"].is_null(), "09:00 sharp is inside hours: {out}");
    let msg = inbound(&addr, REMOTE4, "hi");
    let (_, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(MON_0859));
    assert_eq!(out["intent"]["body"], "We are closed; we reply at 9 AM.");
    let msg = inbound(&addr, REMOTE5, "hi");
    let (_, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(MON_1700));
    assert_eq!(out["intent"]["body"], "We are closed; we reply at 9 AM.");
}

#[test]
fn scheduled_send_releases_only_when_due_through_seam() {
    let (addr, _store) = start_mock("cm12-scheduled");
    seed_numbers(&addr);
    let (status, tpl) = request(
        &addr,
        "POST",
        "/api/v1/templates",
        Some(TOKEN),
        Some(&json!({
            "name": "reminder", "body": "Reminder: {thing} at {when}.",
            "category": "appointment-confirmation", "tenant": TENANT,
        })),
    );
    assert_eq!(status, 201);
    let (status, sched) = request(
        &addr,
        "POST",
        "/api/v1/automation/scheduled",
        Some(TOKEN),
        Some(&json!({
            "from_did": SMS_DID, "to": REMOTE, "template_id": tpl["id"],
            "variables": { "thing": "dentist", "when": "Tue 10 AM" },
            "send_at": 2_000_000_000, "tenant": TENANT,
        })),
    );
    assert_eq!(status, 201, "{sched}");
    assert_eq!(sched["status"], "Scheduled");
    let sched_id = sched["id"].as_str().unwrap().to_string();

    // Not yet due: release is a no-op and nothing is sent.
    let (status, out) = request(
        &addr,
        "POST",
        "/api/v1/automation/scheduled/release",
        Some(TOKEN),
        Some(&json!({ "now": 1_999_999_999, "tenant": TENANT })),
    );
    assert_eq!(status, 200);
    assert_eq!(out["released"], 0);
    let (_, got) = request(
        &addr,
        "GET",
        &format!("/api/v1/automation/scheduled/{sched_id}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(got["status"], "Scheduled");

    // Due: released through the seam, template rendered, Delivered
    // only because the mock adapter confirms.
    let (status, out) = request(
        &addr,
        "POST",
        "/api/v1/automation/scheduled/release",
        Some(TOKEN),
        Some(&json!({ "now": 2_000_000_000, "tenant": TENANT })),
    );
    assert_eq!(status, 200);
    assert_eq!(out["released"], 1);
    assert_eq!(out["messages"][0]["state"], "Delivered");
    assert_eq!(out["messages"][0]["body"], "Reminder: dentist at Tue 10 AM.");
    let (_, got) = request(
        &addr,
        "GET",
        &format!("/api/v1/automation/scheduled/{sched_id}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(got["status"], "Released");
    assert_eq!(got["released_message_id"], out["messages"][0]["id"]);

    // A second release does not re-send.
    let (_, out) = request(
        &addr,
        "POST",
        "/api/v1/automation/scheduled/release",
        Some(TOKEN),
        Some(&json!({ "now": 2_000_003_600, "tenant": TENANT })),
    );
    assert_eq!(out["released"], 0);

    // Cancelled records never release.
    let (_, sched2) = request(
        &addr,
        "POST",
        "/api/v1/automation/scheduled",
        Some(TOKEN),
        Some(&json!({
            "from_did": SMS_DID, "to": REMOTE, "body": "never sent",
            "send_at": 2_000_000_100, "tenant": TENANT,
        })),
    );
    let id2 = sched2["id"].as_str().unwrap().to_string();
    let (status, cancelled) = request(
        &addr,
        "POST",
        &format!("/api/v1/automation/scheduled/{id2}/cancel?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(cancelled["status"], "Cancelled");
    let (_, out) = request(
        &addr,
        "POST",
        "/api/v1/automation/scheduled/release",
        Some(TOKEN),
        Some(&json!({ "now": 2_000_000_200, "tenant": TENANT })),
    );
    assert_eq!(out["released"], 0);

    // Seam honesty: with the real unconfigured adapter, a due release
    // parks at BlockedOnCarrierConfig — never Delivered.
    let (addr2, _store2) = start_unconfigured("cm12-scheduled-blocked");
    seed_numbers(&addr2);
    let (_, sched3) = request(
        &addr2,
        "POST",
        "/api/v1/automation/scheduled",
        Some(TOKEN),
        Some(&json!({
            "from_did": SMS_DID, "to": REMOTE, "body": "blocked body",
            "send_at": 2_000_000_000, "tenant": TENANT,
        })),
    );
    assert_eq!(sched3["status"], "Scheduled");
    let (_, out) = request(
        &addr2,
        "POST",
        "/api/v1/automation/scheduled/release",
        Some(TOKEN),
        Some(&json!({ "now": 2_000_000_000, "tenant": TENANT })),
    );
    assert_eq!(out["released"], 1);
    assert_eq!(out["messages"][0]["state"], "BlockedOnCarrierConfig");
}

#[test]
fn auto_reply_never_fires_on_outbound() {
    let (addr, _store) = start_mock("cm12-outbound");
    seed_numbers(&addr);
    create_rule(&addr, json!({
        "did": SMS_DID, "name": "catchall", "priority": 1,
        "trigger": { "type": "Any" }, "body": "auto reply body",
        "cooldown_secs": 0, "tenant": TENANT,
    }));
    // An outbound message sent through the CM-11 path (e.g. this
    // service's own earlier auto-reply) must never trigger a reply.
    let (status, sent) = request(
        &addr,
        "POST",
        "/api/v1/messages",
        Some(TOKEN),
        Some(&json!({
            "from_did": SMS_DID, "to": REMOTE, "body": "our own outbound text",
            "tenant": TENANT,
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(sent["state"], "Delivered");
    let (status, out) = auto_reply(&addr, sent["id"].as_str().unwrap(), None);
    assert_eq!(status, 200);
    assert!(out["intent"].is_null());
    assert_eq!(out["reason"], "not_inbound");
    // And no new message was created by the evaluation.
    let (_, msgs) = request(
        &addr,
        "GET",
        &format!("/api/v1/messages?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(msgs.as_array().unwrap().len(), 1);
}

#[test]
fn auto_reply_cooldown_prevents_ping_pong() {
    let (addr, _store) = start_mock("cm12-cooldown");
    seed_numbers(&addr);
    create_rule(&addr, json!({
        "did": SMS_DID, "name": "catchall", "priority": 1,
        "trigger": { "type": "Any" }, "body": "automated reply",
        "cooldown_secs": 600, "tenant": TENANT,
    }));
    // First inbound from a conversation: fires.
    let msg = inbound(&addr, REMOTE, "hello bot");
    let (status, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(MON_1000));
    assert_eq!(status, 201, "{out}");
    assert_eq!(out["intent"]["body"], "automated reply");
    // A second inbound 60s later (e.g. the other party's own bot
    // answering ours): the cooldown blocks a ping-pong reply.
    let msg = inbound(&addr, REMOTE, "automated reply");
    let (status, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(MON_1000 + 60));
    assert_eq!(status, 200);
    assert!(out["intent"].is_null());
    assert_eq!(out["reason"], "cooldown_active");
    // The cap is per conversation: a different party is unaffected.
    let msg = inbound(&addr, REMOTE2, "hello bot");
    let (status, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(MON_1000 + 60));
    assert_eq!(status, 201, "{out}");
    // After the cooldown window, the first conversation may be
    // auto-replied to again.
    let msg = inbound(&addr, REMOTE, "still there?");
    let (status, out) = auto_reply(&addr, msg["id"].as_str().unwrap(), Some(MON_1000 + 600));
    assert_eq!(status, 201, "{out}");
    assert_eq!(out["intent"]["body"], "automated reply");
}

#[test]
fn automation_tenant_isolation_and_auth() {
    let (addr, _store) = start_mock("cm12-isolation");
    seed_numbers(&addr);
    // Auth: every automation route 401s without a token.
    let (status, _) = request(&addr, "GET", "/api/v1/templates", None, None);
    assert_eq!(status, 401);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/templates",
        None,
        Some(&json!({ "name": "x", "body": "y" })),
    );
    assert_eq!(status, 401);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/automation/auto-reply",
        None,
        Some(&json!({ "message_id": "whatever" })),
    );
    assert_eq!(status, 401);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/automation/scheduled/release",
        None,
        Some(&json!({})),
    );
    assert_eq!(status, 401);

    // Tenant isolation: records created under TENANT are invisible
    // (404 / empty) under OTHER_TENANT.
    let (_, tpl) = request(
        &addr,
        "POST",
        "/api/v1/templates",
        Some(TOKEN),
        Some(&json!({ "name": "private-tpl", "body": "Hi {name}", "tenant": TENANT })),
    );
    let tpl_id = tpl["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/templates/{tpl_id}?tenant={OTHER_TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (_, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/templates?tenant={OTHER_TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/templates/{tpl_id}/render"),
        Some(TOKEN),
        Some(&json!({ "variables": { "name": "X" }, "tenant": OTHER_TENANT })),
    );
    assert_eq!(status, 404);

    let windows: Vec<Value> = (0..5)
        .map(|weekday| json!({ "weekday": weekday, "start_min": 540, "end_min": 1020 }))
        .collect();
    let (_, oh) = request(
        &addr,
        "POST",
        "/api/v1/automation/office-hours",
        Some(TOKEN),
        Some(&json!({
            "did": SMS_DID, "utc_offset_minutes": 0, "windows": windows, "tenant": TENANT,
        })),
    );
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/automation/office-hours/{}?tenant={OTHER_TENANT}", oh["id"].as_str().unwrap()),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);

    let rule = create_rule(&addr, json!({
        "did": SMS_DID, "name": "tenant-rule", "priority": 1,
        "trigger": { "type": "Any" }, "body": "reply", "tenant": TENANT,
    }));
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/automation/rules/{}?tenant={OTHER_TENANT}", rule["id"].as_str().unwrap()),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);

    // A rule cannot be created for another tenant's DID.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/automation/rules",
        Some(TOKEN),
        Some(&json!({
            "did": OTHER_DID, "name": "cross-tenant", "priority": 1,
            "trigger": { "type": "Any" }, "body": "reply", "tenant": TENANT,
        })),
    );
    assert_eq!(status, 403);
    assert_eq!(err["code"], "tenant_mismatch");

    // Scheduled records are tenant-scoped too, including cancel.
    let (_, sched) = request(
        &addr,
        "POST",
        "/api/v1/automation/scheduled",
        Some(TOKEN),
        Some(&json!({
            "from_did": SMS_DID, "to": REMOTE, "body": "later",
            "send_at": 2_000_000_000, "tenant": TENANT,
        })),
    );
    let sched_id = sched["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/automation/scheduled/{sched_id}?tenant={OTHER_TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/automation/scheduled/{sched_id}/cancel?tenant={OTHER_TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (_, got) = request(
        &addr,
        "GET",
        &format!("/api/v1/automation/scheduled/{sched_id}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(got["status"], "Scheduled");
}
