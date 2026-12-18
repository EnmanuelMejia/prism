//! Lane L-39 integration tests for `il-fax-service`: the F-3
//! (email<->fax) and F-5 (searchable archive) slices, in the same
//! in-process HTTP style as `api_flow.rs`.
//!
//! Honesty fixtures: delivery/extraction are exercised ONLY through the
//! named test doubles below (`MockMailAdapter`, `MockOcrAdapter`). With
//! the default unconfigured seams, an email delivery must stop at
//! `BlockedOnMailConfig` and an archive entry at `BlockedOnOcrConfig` —
//! never `Emailed`, never content-indexed.

use il_carrier_core::{
    Carrier, CarrierAdapter, CarrierError, CdrRecord, FaxJob, MessageJob, Number, PortInOutcome,
    PortInRequest, ProvisionRequest, Result as CarrierResult,
};
use il_fax_service::{
    serve, FaxConfig, FaxEmailDelivery, FaxJobRecord, FaxMailAdapter, FaxOcrAdapter, SeamResult,
    ServiceAuth,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const TOKEN: &str = "lane39-test-token";
const TENANT: &str = "interstitium-labs";
const FAX_DID: &str = "+14075550200";
const DEST: &str = "+16175550199";
const SENDER: &str = "+442071234567";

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

/// Test double for the F-3 mail seam: confirms delivery when `deliver`
/// is set, otherwise stops at the seam like an unconfigured adapter.
struct MockMailAdapter {
    deliver: Arc<AtomicBool>,
}

impl FaxMailAdapter for MockMailAdapter {
    fn name(&self) -> &str {
        "mock-mail-test-double"
    }
    fn send_fax_email(&self, _delivery: &FaxEmailDelivery) -> SeamResult<()> {
        if self.deliver.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(il_fax_service::FaxSeamError::NotConfigured { operation: "send_fax_email" })
        }
    }
}

/// Test double for the F-5 OCR seam: returns canned text, standing in
/// for a real OCR engine (which is NOT wired in this build).
struct MockOcrAdapter;

impl FaxOcrAdapter for MockOcrAdapter {
    fn name(&self) -> &str {
        "mock-ocr-test-double"
    }
    fn extract_text(&self, _job: &FaxJobRecord, _document_ref: Option<&str>) -> SeamResult<String> {
        Ok("Quarterly zebrafish census totals 1234 specimens".to_string())
    }
}

// --- Harness (same shape as api_flow.rs) -------------------------------------

fn start(config: FaxConfig, tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path =
        std::env::temp_dir().join(format!("il-fax39-test-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn start_default(tag: &str) -> (String, PathBuf) {
    // Real unconfigured carrier seam + default mail/OCR seams.
    start(
        FaxConfig::with_adapter(
            ServiceAuth::new(&[TOKEN], None),
            Arc::new(il_carrier_core::TelnyxAdapter::new()),
        ),
        tag,
    )
}

fn start_full(
    tag: &str,
    carrier_deliver: bool,
    mail_deliver: bool,
    ocr_mock: bool,
) -> (String, PathBuf) {
    let mail: Arc<dyn FaxMailAdapter + Send + Sync> = Arc::new(MockMailAdapter {
        deliver: Arc::new(AtomicBool::new(mail_deliver)),
    });
    let ocr: Arc<dyn FaxOcrAdapter + Send + Sync> = if ocr_mock {
        Arc::new(MockOcrAdapter)
    } else {
        Arc::new(il_fax_service::UnconfiguredOcrAdapter)
    };
    start(
        FaxConfig::with_seams(
            ServiceAuth::new(&[TOKEN], None),
            Arc::new(MockCarrier { deliver: Arc::new(AtomicBool::new(carrier_deliver)) }),
            mail,
            ocr,
        ),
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
        Some(&json!({ "did": FAX_DID, "tenant": TENANT, "carrier": "Telnyx", "kind": "Fax" })),
    );
    assert_eq!(status, 201);
}

fn send_inbound(addr: &str, extra: Value) -> (u16, Value) {
    let mut body = json!({ "from": SENDER, "to": FAX_DID, "pages": 4, "tenant": TENANT });
    if let Value::Object(map) = extra {
        for (k, v) in map {
            body[k] = v;
        }
    }
    request(addr, "POST", "/api/v1/faxes/inbound", Some(TOKEN), Some(&body))
}

// --- F-3: email-to-fax --------------------------------------------------------

#[test]
fn f3_email_to_fax_attachments_become_body_and_reach_delivered_via_mock_carrier() {
    let (addr, store) = start_full("e2f-deliver", true, false, false);
    seed_numbers(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes/email-to-fax",
        Some(TOKEN),
        Some(&json!({
            "from_email": "enmanuel@example.com",
            "to_address": "+16175550199@fax.interstitiumlabs.dev",
            "from_did": FAX_DID,
            "tenant": TENANT,
            "subject": "Intake forms",
            "attachments": [
                { "filename": "intake.pdf", "content_type": "application/pdf", "pages": 2 },
                { "filename": "id.png", "content_type": "image/png", "pages": 1 }
            ]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["to"], DEST); // number extracted from the fax address
    assert_eq!(job["pages"], 3); // attachment pages sum to the body
    assert_eq!(job["source"], "email");
    assert_eq!(job["email_from"], "enmanuel@example.com");
    assert_eq!(job["state"], "Delivered"); // mock carrier confirmed
    assert_eq!(job["attachments"].as_array().unwrap().len(), 2);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f3_email_to_fax_body_only_mail_is_one_text_page_and_seam_blocks_honestly() {
    let (addr, store) = start_default("e2f-blocked");
    seed_numbers(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes/email-to-fax",
        Some(TOKEN),
        Some(&json!({
            "from_email": "enmanuel@example.com",
            "to_address": "6175550199@fax.interstitiumlabs.dev",
            "from_did": FAX_DID,
            "tenant": TENANT,
            "body": "One page of notes."
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["pages"], 1);
    assert_eq!(job["state"], "BlockedOnCarrierConfig");
    assert_ne!(job["state"], "Delivered");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f3_email_to_fax_rejects_bad_address_unsupported_attachment_and_empty_mail() {
    let (addr, store) = start_full("e2f-reject", true, false, false);
    seed_numbers(&addr);
    // Not a fax address.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes/email-to-fax",
        Some(TOKEN),
        Some(&json!({
            "from_email": "a@example.com", "to_address": "+16175550199@example.com",
            "from_did": FAX_DID, "tenant": TENANT, "body": "hi"
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_fax_address");
    // Unsupported attachment type.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes/email-to-fax",
        Some(TOKEN),
        Some(&json!({
            "from_email": "a@example.com", "to_address": "+16175550199@fax.interstitiumlabs.dev",
            "from_did": FAX_DID, "tenant": TENANT,
            "attachments": [{ "filename": "x.zip", "content_type": "application/zip", "pages": 1 }]
        })),
    );
    assert_eq!(status, 422);
    assert_eq!(body["code"], "unsupported_attachment");
    // No attachments, no body: nothing to fax.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes/email-to-fax",
        Some(TOKEN),
        Some(&json!({
            "from_email": "a@example.com", "to_address": "+16175550199@fax.interstitiumlabs.dev",
            "from_did": FAX_DID, "tenant": TENANT
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "no_fax_body");
    let _ = std::fs::remove_file(&store);
}

// --- F-3: fax-to-email --------------------------------------------------------

#[test]
fn f3_fax_to_email_blocked_on_mail_config_by_default_and_identifies_sender() {
    let (addr, store) = start_default("f2e-blocked");
    seed_numbers(&addr);
    let (status, rec) = send_inbound(
        &addr,
        json!({ "notify_email": "enmanuel@example.com" }),
    );
    assert_eq!(status, 201);
    let delivery = &rec["email_delivery"];
    assert_eq!(delivery["status"], "BlockedOnMailConfig");
    assert_eq!(delivery["from_number"], SENDER);
    assert!(delivery["subject"].as_str().unwrap().contains(SENDER));
    assert!(delivery["body"].as_str().unwrap().contains(SENDER));
    assert_eq!(delivery["attachment_content_type"], "application/pdf");
    assert_eq!(delivery["pages"], 4);
    let id = rec["id"].as_str().unwrap().to_string();
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/email-deliveries"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["status"], "BlockedOnMailConfig");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f3_fax_to_email_emailed_only_when_mail_test_double_confirms() {
    let (addr, store) = start_full("f2e-sent", false, true, false);
    seed_numbers(&addr);
    let (status, rec) = send_inbound(&addr, json!({}));
    assert_eq!(status, 201);
    assert!(rec.get("email_delivery").is_none() || rec["email_delivery"].is_null());
    let id = rec["id"].as_str().unwrap().to_string();
    let (status, delivery) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/email"),
        Some(TOKEN),
        Some(&json!({ "to_email": "enmanuel@example.com" })),
    );
    assert_eq!(status, 201);
    assert_eq!(delivery["status"], "Emailed");
    assert_eq!(delivery["mail_adapter"], "mock-mail-test-double");
    assert_eq!(delivery["from_number"], SENDER);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f3_fax_to_email_refuses_outbound_jobs() {
    let (addr, store) = start_full("f2e-wrongdir", true, true, false);
    seed_numbers(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({ "from_did": FAX_DID, "to": DEST, "pages": 1, "tenant": TENANT })),
    );
    assert_eq!(status, 201);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{id}/email"),
        Some(TOKEN),
        Some(&json!({ "to_email": "enmanuel@example.com" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "wrong_direction");
    let _ = std::fs::remove_file(&store);
}

// --- F-5: archive -------------------------------------------------------------

fn archive(addr: &str, id: &str, body: Value) -> (u16, Value) {
    request(addr, "POST", &format!("/api/v1/faxes/{id}/archive"), Some(TOKEN), Some(&body))
}

fn search(addr: &str, query: &str) -> (u16, Value) {
    request(addr, "GET", &format!("/api/v1/faxes/archive/search?{query}"), Some(TOKEN), None)
}

#[test]
fn f5_archive_supplied_text_searchable_by_content_number_contact_and_date() {
    let (addr, store) = start_default("arch-supplied");
    seed_numbers(&addr);
    let (_, rec) = send_inbound(&addr, json!({ "contact": "Dr. Zebrafish Clinic" }));
    let id = rec["id"].as_str().unwrap().to_string();
    let created = rec["created_at"].as_i64().unwrap();
    let (status, entry) = archive(
        &addr,
        &id,
        json!({ "document_text": "Referral letter for patient intake zebrafish review" }),
    );
    assert_eq!(status, 201);
    assert_eq!(entry["ocr_status"], "Indexed");
    assert_eq!(entry["text_source"], "supplied_text"); // NOT labeled OCR
    assert!(entry["ocr_engine"].is_null());

    let (status, hits) = search(&addr, "q=zebrafish");
    assert_eq!(status, 200);
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["fax_id"], id);
    let (_, hits) = search(&addr, "q=nonexistentword");
    assert_eq!(hits.as_array().unwrap().len(), 0);
    // By number (partial digits match either side).
    let (_, hits) = search(&addr, "number=44207123");
    assert_eq!(hits.as_array().unwrap().len(), 1);
    // By contact (case-insensitive substring).
    let (_, hits) = search(&addr, "contact=zebrafish%20clinic");
    assert_eq!(hits.as_array().unwrap().len(), 1);
    // By date range: inside hits, outside misses.
    let (_, hits) = search(&addr, &format!("date_from={}&date_to={}", created - 10, created + 10));
    assert_eq!(hits.as_array().unwrap().len(), 1);
    let (_, hits) = search(&addr, &format!("date_from={}", created + 1000));
    assert_eq!(hits.as_array().unwrap().len(), 0);
    // Direction filter.
    let (_, hits) = search(&addr, "direction=outbound");
    assert_eq!(hits.as_array().unwrap().len(), 0);
    let (_, hits) = search(&addr, "direction=inbound");
    assert_eq!(hits.as_array().unwrap().len(), 1);
    // Bad date is a typed 400.
    let (status, body) = search(&addr, "date_from=soon");
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_date");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f5_archive_without_ocr_seam_is_metadata_only_and_never_content_searchable() {
    let (addr, store) = start_default("arch-blocked");
    seed_numbers(&addr);
    let (_, rec) = send_inbound(&addr, json!({}));
    let id = rec["id"].as_str().unwrap().to_string();
    let (status, entry) = archive(&addr, &id, json!({ "document_ref": "garage/faxes/in.pdf" }));
    assert_eq!(status, 201);
    assert_eq!(entry["ocr_status"], "BlockedOnOcrConfig");
    assert_eq!(entry["text_source"], "none");
    assert!(entry["extracted_text"].is_null());
    // Metadata search still finds it; content search cannot.
    let (_, hits) = search(&addr, "number=442071234567");
    assert_eq!(hits.as_array().unwrap().len(), 1);
    let (_, hits) = search(&addr, "q=anything");
    assert_eq!(hits.as_array().unwrap().len(), 0);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f5_archive_ocr_test_double_indexes_its_text_and_names_the_engine() {
    let (addr, store) = start_full("arch-ocr", false, false, true);
    seed_numbers(&addr);
    let (_, rec) = send_inbound(&addr, json!({}));
    let id = rec["id"].as_str().unwrap().to_string();
    let (status, entry) = archive(&addr, &id, json!({ "document_ref": "garage/faxes/in.pdf" }));
    assert_eq!(status, 201);
    assert_eq!(entry["ocr_status"], "Indexed");
    assert_eq!(entry["text_source"], "ocr");
    assert_eq!(entry["ocr_engine"], "mock-ocr-test-double");
    let (_, hits) = search(&addr, "q=zebrafish");
    assert_eq!(hits.as_array().unwrap().len(), 1);
    let (_, hits) = search(&addr, "q=census");
    assert_eq!(hits.as_array().unwrap().len(), 1);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f5_archive_duplicate_is_409_and_attachment_text_is_supplied_text() {
    let (addr, store) = start_full("arch-dup", true, false, false);
    seed_numbers(&addr);
    // Email-to-fax with attachment document_text: archiving the sent fax
    // indexes that text as supplied text (it came with the mail hook).
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes/email-to-fax",
        Some(TOKEN),
        Some(&json!({
            "from_email": "a@example.com",
            "to_address": "+16175550199@fax.interstitiumlabs.dev",
            "from_did": FAX_DID, "tenant": TENANT,
            "attachments": [{
                "filename": "note.txt", "content_type": "text/plain", "pages": 1,
                "document_text": "Purple monkey dishwasher memo"
            }]
        })),
    );
    assert_eq!(status, 201);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, entry) = archive(&addr, &id, json!({}));
    assert_eq!(status, 201);
    assert_eq!(entry["text_source"], "supplied_text");
    let (_, hits) = search(&addr, "q=monkey");
    assert_eq!(hits.as_array().unwrap().len(), 1);
    let (status, body) = archive(&addr, &id, json!({}));
    assert_eq!(status, 409);
    assert_eq!(body["code"], "already_archived");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f5_retention_purge_removes_only_expired_entries() {
    let (addr, store) = start_default("arch-retention");
    seed_numbers(&addr);
    let mut ids = Vec::new();
    for (tag, retain_until) in [("expired", Some(1000)), ("future", Some(9_999_999_999i64)), ("none", None)] {
        let (_, rec) = send_inbound(&addr, json!({}));
        let id = rec["id"].as_str().unwrap().to_string();
        let mut body = json!({ "document_text": format!("retention {tag} document") });
        if let Some(until) = retain_until {
            body["retain_until"] = json!(until);
            body["retention_policy"] = json!("test-policy");
        }
        let (status, _) = archive(&addr, &id, body);
        assert_eq!(status, 201);
        ids.push(id);
    }
    // Retention can also be set after ingest.
    let (status, updated) = request(
        &addr,
        "POST",
        &format!("/api/v1/faxes/{}/archive/retention", ids[2]),
        Some(TOKEN),
        Some(&json!({ "retention_policy": "keep", "retain_until": 9_999_999_999i64 })),
    );
    assert_eq!(status, 200);
    assert_eq!(updated["retention_policy"], "keep");

    let (status, result) = request(
        &addr,
        "POST",
        "/api/v1/faxes/archive/purge-expired",
        Some(TOKEN),
        Some(&json!({ "now": 2000 })),
    );
    assert_eq!(status, 200);
    assert_eq!(result["purged"], 1);
    assert_eq!(result["purged_fax_ids"][0], ids[0]);
    let (_, hits) = search(&addr, "q=retention");
    assert_eq!(hits.as_array().unwrap().len(), 2);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f5_export_original_returns_held_text_and_pdf_export_stops_at_object_store_seam() {
    let (addr, store) = start_default("arch-export");
    seed_numbers(&addr);
    let (_, rec) = send_inbound(&addr, json!({}));
    let id = rec["id"].as_str().unwrap().to_string();
    // Unarchived export is 404.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/archive/export?format=original"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "not_archived");
    let (status, _) = archive(&addr, &id, json!({ "document_text": "Exportable walrus text" }));
    assert_eq!(status, 201);
    let (status, export) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/archive/export?format=original"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(export["content_kind"], "text");
    assert!(export["extracted_text"].as_str().unwrap().contains("walrus"));
    // PDF export: no PDF bytes are held; the seam answers typed 503.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/faxes/{id}/archive/export?format=pdf"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 503);
    assert_eq!(body["code"], "blocked_on_document_store");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn f3_f5_routes_require_auth() {
    let (addr, store) = start_default("authz");
    seed_numbers(&addr);
    let (_, rec) = send_inbound(&addr, json!({}));
    let id = rec["id"].as_str().unwrap().to_string();
    for (method, path, body) in [
        ("POST", "/api/v1/faxes/email-to-fax".to_string(), Some(json!({}))),
        ("POST", format!("/api/v1/faxes/{id}/email"), Some(json!({ "to_email": "a@example.com" }))),
        ("GET", format!("/api/v1/faxes/{id}/email-deliveries"), None),
        ("POST", format!("/api/v1/faxes/{id}/archive"), Some(json!({}))),
        ("GET", "/api/v1/faxes/archive/search?q=x".to_string(), None),
        ("POST", "/api/v1/faxes/archive/purge-expired".to_string(), Some(json!({}))),
        ("GET", format!("/api/v1/faxes/{id}/archive/export"), None),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let _ = std::fs::remove_file(&store);
}
