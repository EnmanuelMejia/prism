//! Lane L-6 integration tests for `il-fax-service`: in-process HTTP in the
//! `suite_flow` style, over the real carrier-core registry / attestation
//! guard / fax state machine. Delivery is exercised ONLY through the mock
//! adapter defined here; the unconfigured seam must never deliver.

use il_carrier_core::{
    Carrier, CarrierAdapter, CarrierError, CdrRecord, FaxJob, MessageJob, Number, PortInOutcome,
    PortInRequest, ProvisionRequest, Result as CarrierResult,
};
use il_fax_service::{serve, FaxConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const TOKEN: &str = "lane6-test-token";
const TENANT: &str = "interstitium-labs";
const FAX_DID: &str = "+14075550200";
const VOICE_DID: &str = "+14075550201";
const DEST: &str = "+16175550199";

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
        "il-fax-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = FaxConfig::with_adapter(ServiceAuth::new(&[TOKEN], None), adapter);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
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

fn seed_numbers(addr: &str) {
    // A fax DID (kind Fax => fax_capable) and a voice-only DID.
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": FAX_DID, "tenant": TENANT, "carrier": "Telnyx", "kind": "Fax" })),
    );
    assert_eq!(status, 201);
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": VOICE_DID, "tenant": TENANT, "carrier": "Telnyx", "kind": "Voice" })),
    );
    assert_eq!(status, 201);
}

#[test]
fn submit_then_status_flow_unconfigured_seam_blocks_never_delivers() {
    let (addr, store) = start_unconfigured("blocked");
    seed_numbers(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({ "from_did": FAX_DID, "to": DEST, "pages": 3, "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "BlockedOnCarrierConfig");
    assert_eq!(job["core_state"], "Failed");
    assert_eq!(job["attempts"], 1);
    let id = job["id"].as_str().unwrap().to_string();

    let (status, fetched) = request(&addr, "GET", &format!("/api/v1/faxes/{id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(fetched["state"], "BlockedOnCarrierConfig");
    assert_ne!(fetched["state"], "Delivered");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn mock_adapter_delivery_reaches_delivered_with_cover_page() {
    let deliver = Arc::new(AtomicBool::new(true));
    let (addr, store) = start(Arc::new(MockAdapter { deliver }), "delivered");
    seed_numbers(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "pages": 2, "tenant": TENANT,
            "cover": { "to": DEST, "from": FAX_DID, "company": "Interstitium Labs",
                       "subject": "Intake records", "message": "2 pages follow." }
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Delivered");
    assert_eq!(job["carrier"], "Telnyx");
    let cover = job["cover_page_text"].as_str().unwrap();
    assert!(cover.contains("INTERSTITIUM LABS"));
    assert!(cover.contains("Intake records"));
    assert!(cover.contains("CONFIDENTIALITY NOTICE"));
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cover_note_shorthand_renders_a_cover_page() {
    let deliver = Arc::new(AtomicBool::new(true));
    let (addr, store) = start(Arc::new(MockAdapter { deliver }), "covernote");
    seed_numbers(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({ "from_did": FAX_DID, "to": DEST, "pages": 1, "tenant": TENANT,
                       "cover_note": "Please file under account 7." })),
    );
    assert_eq!(status, 201);
    assert!(job["cover_page_text"].as_str().unwrap().contains("Please file under account 7."));
    let _ = std::fs::remove_file(&store);
}

#[test]
fn non_fax_did_rejected() {
    let (addr, store) = start_unconfigured("nonfax");
    seed_numbers(&addr);
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({ "from_did": VOICE_DID, "to": DEST, "pages": 1, "tenant": TENANT })),
    );
    assert_eq!(status, 422);
    assert_eq!(body["code"], "not_fax_capable");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unknown_did_attestation_refusal() {
    let (addr, store) = start_unconfigured("unknown");
    seed_numbers(&addr);
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({ "from_did": "+19995550199", "to": DEST, "pages": 1, "tenant": TENANT })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "attestation_refused");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn retry_legality_delivered_cannot_retry_blocked_can() {
    let deliver = Arc::new(AtomicBool::new(false));
    let mock = Arc::new(MockAdapter { deliver: deliver.clone() });
    let (addr, store) = start(mock, "retry");
    seed_numbers(&addr);
    // Seam down: job blocks.
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({ "from_did": FAX_DID, "to": DEST, "pages": 1, "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "BlockedOnCarrierConfig");
    let id = job["id"].as_str().unwrap().to_string();

    // Carrier comes up; retry is legal from Blocked (core Failed -> Queued).
    deliver.store(true, Ordering::SeqCst);
    let (status, retried) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/retry"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(retried["state"], "Delivered");
    assert_eq!(retried["attempts"], 2);

    // Delivered is terminal in the carrier-core machine: retry is refused.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/retry"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn inbound_record_round_trip() {
    let (addr, store) = start_unconfigured("inbound");
    seed_numbers(&addr);
    let (status, rec) = request(
        &addr,
        "POST",
        "/api/v1/faxes/inbound",
        Some(TOKEN),
        Some(&json!({ "from": "+442071234567", "to": FAX_DID, "pages": 5, "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    assert_eq!(rec["direction"], "inbound");
    assert_eq!(rec["state"], "Received");
    assert_eq!(rec["from"], "+442071234567"); // caller ID preserved
    assert_eq!(rec["pages"], 5);
    let id = rec["id"].as_str().unwrap().to_string();
    let (status, fetched) = request(&addr, "GET", &format!("/api/v1/faxes/{id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(fetched["state"], "Received");
    // Inbound records cannot be retried.
    let (status, _) = request(&addr, "POST", &format!("/api/v1/faxes/{id}/retry"), Some(TOKEN), None);
    assert_eq!(status, 409);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unauthenticated_is_401() {
    let (addr, store) = start_unconfigured("unauth");
    seed_numbers(&addr);
    for (method, path, body) in [
        ("POST", "/api/v1/faxes".to_string(), Some(json!({ "from_did": FAX_DID, "to": DEST, "pages": 1 }))),
        ("GET", "/api/v1/faxes".to_string(), None),
        ("POST", "/api/v1/faxes/inbound".to_string(), Some(json!({ "from": "+1", "to": FAX_DID, "pages": 1 }))),
        ("POST", "/api/v1/numbers".to_string(), Some(json!({ "did": "+1", "tenant": TENANT, "carrier": "Telnyx", "kind": "Fax" }))),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    // Health stays public, like every suite service.
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-fax-service");
    let _ = std::fs::remove_file(&store);
}
