//! Lane L-106 integration tests for `il-fax-service`: F-2 inbound
//! Mail/Drive landing records and F-8 real-time alert records.
//!
//! Honesty fixtures: landing/alert success states are exercised ONLY
//! through the named test doubles below. With the default seams, a
//! Mail landing must stop at `BlockedOnMailConfig`, a Drive landing
//! at `BlockedOnDriveConfig`, and an alert at
//! `BlockedOnNotificationConfig` — never `Landed`, never `Notified`.

use il_carrier_core::{
    Carrier, CarrierAdapter, CarrierError, CdrRecord, FaxJob, MessageJob, Number, PortInOutcome,
    PortInRequest, ProvisionRequest, Result as CarrierResult,
};
use il_fax_service::{
    serve, FaxConfig, FaxAlertRecord, FaxConfig as Config, FaxDriveAdapter, FaxEmailDelivery,
    FaxJobRecord, FaxLandingRecord, FaxMailAdapter, FaxNotificationAdapter, FaxOcrAdapter,
    SeamResult, ServiceAuth, UnconfiguredOcrAdapter,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const TOKEN: &str = "lane106-test-token";
const TENANT: &str = "interstitium-labs";
const FAX_DID: &str = "+14075550200";
const DEST: &str = "+16175550199";
const SENDER: &str = "+442071234567";
const BLOCKED_SENDER: &str = "+18005550100";
const OWNER: &str = "enmanuel";

// --- Test doubles -----------------------------------------------------------

struct MockCarrier {
    deliver: Arc<AtomicBool>,
}

impl CarrierAdapter for MockCarrier {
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

/// Mail test double: F-3 email stays blocked; the F-2 inbox landing
/// operation confirms when `land` is set (named as a test double).
struct MockMailAdapter {
    land: Arc<AtomicBool>,
}

impl FaxMailAdapter for MockMailAdapter {
    fn name(&self) -> &str {
        "mock-mail-test-double"
    }
    fn send_fax_email(&self, _delivery: &FaxEmailDelivery) -> SeamResult<()> {
        Err(il_fax_service::FaxSeamError::NotConfigured { operation: "send_fax_email" })
    }
    fn land_in_mail_inbox(&self, _landing: &FaxLandingRecord) -> SeamResult<()> {
        if self.land.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(il_fax_service::FaxSeamError::NotConfigured { operation: "land_in_mail_inbox" })
        }
    }
}

struct MockDriveAdapter {
    land: Arc<AtomicBool>,
}

impl FaxDriveAdapter for MockDriveAdapter {
    fn name(&self) -> &str {
        "mock-drive-test-double"
    }
    fn archive_in_drive(&self, _landing: &FaxLandingRecord) -> SeamResult<()> {
        if self.land.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(il_fax_service::FaxSeamError::NotConfigured { operation: "archive_in_drive" })
        }
    }
}

struct MockNotificationAdapter {
    notify: Arc<AtomicBool>,
}

impl FaxNotificationAdapter for MockNotificationAdapter {
    fn name(&self) -> &str {
        "mock-notification-test-double"
    }
    fn notify_alert(&self, _alert: &FaxAlertRecord) -> SeamResult<()> {
        if self.notify.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(il_fax_service::FaxSeamError::NotConfigured { operation: "notify_alert" })
        }
    }
}

struct MockOcr;
impl FaxOcrAdapter for MockOcr {
    fn name(&self) -> &str {
        "mock-ocr-test-double"
    }
    fn extract_text(&self, _job: &FaxJobRecord, _ref: Option<&str>) -> SeamResult<String> {
        Err(il_fax_service::FaxSeamError::NotConfigured { operation: "extract_text" })
    }
}

// --- Harness -----------------------------------------------------------------

fn start(config: Config, tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path =
        std::env::temp_dir().join(format!("il-fax106-test-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

/// Default seams everywhere except the carrier flag.
fn start_default(tag: &str, deliver: bool) -> (String, PathBuf, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(deliver));
    let config = FaxConfig::with_adapter(
        ServiceAuth::new(&[TOKEN], None),
        Arc::new(MockCarrier { deliver: flag.clone() }),
    );
    let (addr, store) = start(config, tag);
    (addr, store, flag)
}

/// All L-106 seams as test doubles that confirm.
fn start_landing_doubles(tag: &str) -> (String, PathBuf) {
    let mail: Arc<dyn FaxMailAdapter + Send + Sync> =
        Arc::new(MockMailAdapter { land: Arc::new(AtomicBool::new(true)) });
    let drive: Arc<dyn FaxDriveAdapter + Send + Sync> =
        Arc::new(MockDriveAdapter { land: Arc::new(AtomicBool::new(true)) });
    let notify: Arc<dyn FaxNotificationAdapter + Send + Sync> =
        Arc::new(MockNotificationAdapter { notify: Arc::new(AtomicBool::new(true)) });
    let ocr: Arc<dyn FaxOcrAdapter + Send + Sync> = Arc::new(UnconfiguredOcrAdapter);
    let _ = MockOcr;
    let config = FaxConfig::with_extended_seams(
        ServiceAuth::new(&[TOKEN], None),
        Arc::new(MockCarrier { deliver: Arc::new(AtomicBool::new(false)) }),
        mail,
        ocr,
        drive,
        notify,
    );
    start(config, tag)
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

fn seed_number(addr: &str, assignee: Option<&str>) {
    let mut body = json!({ "did": FAX_DID, "tenant": TENANT, "carrier": "Telnyx", "kind": "Fax" });
    if let Some(a) = assignee {
        body["assignee"] = json!(a);
    }
    let (status, _) = request(addr, "POST", "/api/v1/numbers", Some(TOKEN), Some(&body));
    assert_eq!(status, 201);
}

fn inbound(addr: &str, from: &str, pages: u32, extra: Value) -> (u16, Value) {
    let mut body = json!({ "from": from, "to": FAX_DID, "pages": pages, "tenant": TENANT });
    if let Value::Object(map) = extra {
        for (k, v) in map {
            body[k] = v;
        }
    }
    request(addr, "POST", "/api/v1/faxes/inbound", Some(TOKEN), Some(&body))
}

fn landings(addr: &str, id: &str) -> Value {
    let (status, v) = request(addr, "GET", &format!("/api/v1/faxes/{id}/landings"), Some(TOKEN), None);
    assert_eq!(status, 200);
    v
}

fn alerts(addr: &str, id: &str) -> Value {
    let (status, v) = request(addr, "GET", &format!("/api/v1/faxes/{id}/alerts"), Some(TOKEN), None);
    assert_eq!(status, 200);
    v
}

fn submit(addr: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({ "from_did": FAX_DID, "to": DEST, "pages": 3, "tenant": TENANT })),
    )
}

fn event(addr: &str, id: &str, body: Value) -> (u16, Value) {
    request(addr, "POST", &format!("/api/v1/faxes/{id}/events"), Some(TOKEN), Some(&body))
}

// --- F-2 landing -------------------------------------------------------------

#[test]
fn inbound_creates_both_landings_with_facts_and_blocked_seams_by_default() {
    let (addr, store, _flag) = start_default("land-default", false);
    seed_number(&addr, None);
    let (status, rec) = inbound(&addr, SENDER, 5, json!({ "notify_email": "owner@example.com" }));
    assert_eq!(status, 201);
    assert_eq!(rec["state"], "Received", "a blocked landing seam never blocks the receive");
    let id = rec["id"].as_str().unwrap().to_string();

    // Response embeds both landings.
    let embedded = rec["landings"].as_array().unwrap();
    assert_eq!(embedded.len(), 2);

    let list = landings(&addr, &id);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 2);
    let mail: Vec<&Value> = list.iter().filter(|l| l["kind"] == "mail_inbox").collect();
    let drive: Vec<&Value> = list.iter().filter(|l| l["kind"] == "drive_archive").collect();
    assert_eq!(mail.len(), 1);
    assert_eq!(drive.len(), 1);
    // Unrouted: destination falls back to the receiving DID itself.
    assert_eq!(mail[0]["destination"], FAX_DID);
    assert_eq!(mail[0]["inbox_owner"], FAX_DID);
    assert_eq!(mail[0]["status"], "BlockedOnMailConfig");
    assert_eq!(drive[0]["destination"], format!("fax-archive/{FAX_DID}"));
    assert_eq!(drive[0]["archive_location"], format!("fax-archive/{FAX_DID}"));
    assert_eq!(drive[0]["status"], "BlockedOnDriveConfig");
    for l in list {
        assert_eq!(l["fax_id"], id);
        assert_eq!(l["sender_number"], SENDER);
        assert_eq!(l["from_number"], SENDER);
        assert_eq!(l["to_number"], FAX_DID);
        assert_eq!(l["pages"], 5);
        assert_ne!(l["status"], "Landed");
    }
    // The F-3 fax-to-email record is unchanged and DISTINCT from the
    // Mail-inbox landing: separate record, separate listing.
    assert_eq!(rec["email_delivery"]["status"], "BlockedOnMailConfig");
    assert_eq!(rec["email_delivery"]["to_email"], "owner@example.com");
    assert_eq!(rec["email_delivery"]["from_number"], SENDER);
    let (status, deliveries) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/email-deliveries"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(deliveries.as_array().unwrap().len(), 1);

    // The receive alert exists too, blocked at the notification seam.
    assert_eq!(rec["receive_alert"]["kind"], "receive");
    assert_eq!(rec["receive_alert"]["recipient"], FAX_DID);
    assert_eq!(rec["receive_alert"]["sender_number"], SENDER);
    assert_eq!(rec["receive_alert"]["status"], "BlockedOnNotificationConfig");
    let all = alerts(&addr, &id);
    assert_eq!(all.as_array().unwrap().len(), 1);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn blocked_sender_inbound_creates_no_landings_and_no_receive_alert() {
    let (addr, store, _flag) = start_default("land-blocked", false);
    seed_number(&addr, None);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/numbers/{FAX_DID}/routing"),
        Some(TOKEN),
        Some(&json!({ "route_kind": "user", "route_target": OWNER, "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/blocklist",
        Some(TOKEN),
        Some(&json!({ "sender": BLOCKED_SENDER, "tenant": TENANT, "reason": "junk fax spam" })),
    );
    assert_eq!(status, 201);

    let (status, rec) = inbound(
        &addr,
        BLOCKED_SENDER,
        2,
        json!({ "notify_email": "owner@example.com" }),
    );
    assert_eq!(status, 201);
    assert_eq!(rec["state"], "Blocked");
    assert_eq!(rec["landings"], Value::Null, "a blocked fax is never landed");
    assert_eq!(rec["receive_alert"], Value::Null, "a blocked fax raises no receive alert");
    assert_eq!(rec["email_delivery"], Value::Null);
    let id = rec["id"].as_str().unwrap().to_string();
    assert_eq!(landings(&addr, &id).as_array().unwrap().len(), 0);
    assert_eq!(alerts(&addr, &id).as_array().unwrap().len(), 0);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn routed_inbound_lands_to_routing_target_and_receive_alert_names_it() {
    let (addr, store, _flag) = start_default("land-routed", false);
    seed_number(&addr, None);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/numbers/{FAX_DID}/routing"),
        Some(TOKEN),
        Some(&json!({ "route_kind": "team", "route_target": "intake-team", "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    let (status, rec) = inbound(&addr, SENDER, 4, json!({}));
    assert_eq!(status, 201);
    assert_eq!(rec["route"]["target"], "intake-team");
    let id = rec["id"].as_str().unwrap().to_string();
    let list = landings(&addr, &id);
    let mail: Vec<&Value> =
        list.as_array().unwrap().iter().filter(|l| l["kind"] == "mail_inbox").collect();
    let drive: Vec<&Value> =
        list.as_array().unwrap().iter().filter(|l| l["kind"] == "drive_archive").collect();
    assert_eq!(mail[0]["destination"], "intake-team");
    assert_eq!(mail[0]["inbox_owner"], "intake-team");
    assert_eq!(drive[0]["destination"], "fax-archive/intake-team");
    assert_eq!(drive[0]["archive_location"], "fax-archive/intake-team");

    let all = alerts(&addr, &id);
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["kind"], "receive");
    assert_eq!(all[0]["recipient"], "intake-team");
    assert_eq!(all[0]["sender_number"], SENDER);
    assert_eq!(all[0]["pages"], 4);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn landing_and_alert_success_only_via_test_doubles() {
    let (addr, store) = start_landing_doubles("land-doubles");
    seed_number(&addr, Some(OWNER));
    let (status, rec) = inbound(&addr, SENDER, 2, json!({}));
    assert_eq!(status, 201);
    // No routing rule: destination falls back to the DID's assignee.
    let id = rec["id"].as_str().unwrap().to_string();
    let list = landings(&addr, &id);
    for l in list.as_array().unwrap() {
        assert_eq!(l["status"], "Landed");
        assert!(l["seam_adapter"].as_str().unwrap().contains("test-double"));
    }
    let mail: Vec<&Value> =
        list.as_array().unwrap().iter().filter(|l| l["kind"] == "mail_inbox").collect();
    assert_eq!(mail[0]["destination"], OWNER);
    let all = alerts(&addr, &id);
    assert_eq!(all[0]["status"], "Notified");
    assert_eq!(all[0]["seam_adapter"], "mock-notification-test-double");
    assert_eq!(all[0]["recipient"], OWNER);
    let _ = std::fs::remove_file(&store);
}

// --- F-8 alerts ---------------------------------------------------------------

#[test]
fn delivered_outbound_emits_exactly_one_delivery_final_alert() {
    let (addr, store, _flag) = start_default("alert-delivered", true);
    seed_number(&addr, Some(OWNER));
    let (status, job) = submit(&addr);
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Delivered");
    assert_eq!(job["delivery_alert"]["kind"], "delivery_final");
    assert_eq!(job["delivery_alert"]["final_state"], "Delivered");
    let id = job["id"].as_str().unwrap().to_string();
    let all = alerts(&addr, &id);
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 1, "exactly one delivery-final alert");
    assert_eq!(all[0]["kind"], "delivery_final");
    assert_eq!(all[0]["fax_id"], id);
    assert_eq!(all[0]["recipient"], OWNER, "the sending user (DID assignee)");
    assert_eq!(all[0]["final_state"], "Delivered");
    assert_eq!(all[0]["pages_sent"], 3);
    assert_eq!(all[0]["pages_total"], 3);
    assert_eq!(all[0]["status"], "BlockedOnNotificationConfig");
    // A gateway event on a delivered fax is refused — no duplicate.
    let (status, _) = event(&addr, &id, json!({ "status": "delivered", "pages_sent": 3, "pages_total": 3 }));
    assert_eq!(status, 409);
    assert_eq!(alerts(&addr, &id).as_array().unwrap().len(), 1);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn terminal_partial_failure_emits_one_alert_carrying_page_facts() {
    let (addr, store, _flag) = start_default("alert-partial", false);
    seed_number(&addr, Some(OWNER));
    let (status, job) = submit(&addr);
    assert_eq!(status, 201);
    assert_eq!(job["state"], "BlockedOnCarrierConfig");
    let id = job["id"].as_str().unwrap().to_string();
    assert_eq!(alerts(&addr, &id).as_array().unwrap().len(), 0, "blocked at the seam is not final");

    let (status, ev) = event(
        &addr,
        &id,
        json!({ "status": "delivered", "pages_sent": 9, "pages_total": 10 }),
    );
    assert_eq!(status, 200);
    assert_eq!(ev["state"], "Failed");
    assert_eq!(ev["delivery_alert"]["kind"], "delivery_final");
    assert_eq!(ev["delivery_alert"]["pages_sent"], 9);
    assert_eq!(ev["delivery_alert"]["pages_total"], 10);
    let all = alerts(&addr, &id);
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["final_state"], "Failed");
    assert_eq!(all[0]["failure_class"], "partial_transmission");
    assert_eq!(all[0]["pages_sent"], 9);
    assert_eq!(all[0]["pages_total"], 10);
    assert!(
        all[0]["pages_sent"].as_i64().unwrap() < all[0]["pages_total"].as_i64().unwrap(),
        "partial facts must show pages_sent < pages_total"
    );
    assert_eq!(all[0]["recipient"], OWNER);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn terminal_non_retryable_failure_emits_one_delivery_final_alert() {
    let (addr, store, _flag) = start_default("alert-terminal", false);
    seed_number(&addr, None);
    let (_, job) = submit(&addr);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, ev) = event(
        &addr,
        &id,
        json!({ "status": "failed", "failure_class": "invalid_number", "pages_sent": 0, "pages_total": 3, "at": 5000 }),
    );
    assert_eq!(status, 200);
    assert_eq!(ev["state"], "Failed");
    let all = alerts(&addr, &id);
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["final_state"], "Failed");
    assert_eq!(all[0]["failure_class"], "invalid_number");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn non_final_transitions_emit_no_alert_and_retry_then_deliver_emits_exactly_one() {
    let (addr, store, flag) = start_default("alert-nonfinal", false);
    seed_number(&addr, Some(OWNER));
    let (_, job) = submit(&addr);
    assert_eq!(job["state"], "BlockedOnCarrierConfig");
    assert_eq!(job["delivery_alert"], Value::Null);
    let id = job["id"].as_str().unwrap().to_string();
    assert_eq!(alerts(&addr, &id).as_array().unwrap().len(), 0);

    // Non-final gateway transitions: no alert.
    for (st, extra) in [
        ("sending", json!({ "pages_sent": 1, "pages_total": 3 })),
        ("confirming", json!({ "pages_sent": 2, "pages_total": 3 })),
        ("progress", json!({ "pages_sent": 2, "pages_total": 3 })),
    ] {
        let (status, _) = event(&addr, &id, {
            let mut b = json!({ "status": st });
            for (k, v) in extra.as_object().unwrap() {
                b[k] = v.clone();
            }
            b
        });
        assert_eq!(status, 200, "{st}");
        assert_eq!(alerts(&addr, &id).as_array().unwrap().len(), 0, "{st} is non-final");
    }
    // Retryable failure schedules a retry — still non-final, no alert.
    let (status, ev) = event(
        &addr,
        &id,
        json!({ "status": "failed", "failure_class": "busy", "pages_sent": 0, "pages_total": 3, "at": 5000 }),
    );
    assert_eq!(status, 200);
    assert_eq!(ev["state"], "RetryScheduled");
    assert_eq!(alerts(&addr, &id).as_array().unwrap().len(), 0);

    // Retry (core Failed -> Queued) with the carrier now up delivers:
    // exactly one delivery-final alert total for this fax.
    flag.store(true, Ordering::SeqCst);
    let (status, retried) =
        request(&addr, "POST", &format!("/api/v1/faxes/{id}/retry"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(retried["state"], "Delivered");
    let all = alerts(&addr, &id);
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 1, "retry-then-deliver emits exactly one final alert total");
    assert_eq!(all[0]["kind"], "delivery_final");
    assert_eq!(all[0]["final_state"], "Delivered");
    assert_eq!(all[0]["recipient"], OWNER);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn landing_and_alert_routes_require_auth() {
    let (addr, store, _flag) = start_default("land-auth", false);
    seed_number(&addr, None);
    let (_, rec) = inbound(&addr, SENDER, 1, json!({}));
    let id = rec["id"].as_str().unwrap().to_string();
    for path in [
        format!("/api/v1/faxes/{id}/landings"),
        format!("/api/v1/faxes/{id}/alerts"),
    ] {
        let (status, _) = request(&addr, "GET", &path, None, None);
        assert_eq!(status, 401, "GET {path} without a token must be 401");
        let (status, _) = request(&addr, "GET", &path, Some("wrong-token"), None);
        assert_eq!(status, 401, "GET {path} with a bad token must be 401");
        let (status, _) = request(&addr, "GET", &path, Some(TOKEN), None);
        assert_eq!(status, 200);
    }
    let (status, body) = request(
        &addr,
        "GET",
        "/api/v1/faxes/no-such-fax/landings",
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "job_not_found");
    let _ = std::fs::remove_file(&store);
}
