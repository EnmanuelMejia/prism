//! Lane L-105 integration tests for `il-fax-service` F-1 document
//! intake + multi-document merge on the DIRECT send path
//! (`POST /api/v1/faxes`). In-process HTTP in the `api_flow` style.
//! Delivery is exercised ONLY through the mock adapter defined here;
//! the unconfigured seam must never deliver a merged job either.
//!
//! Hand-computed hashes (Python hashlib, cross-checked in lib unit
//! tests): sha256("%PDF-1.4 fake pdf bytes for lane105 test") =
//! c29dfffb…, sha256(PNG magic + "fake-png") = 0068d2a6…,
//! sha256("hello fax") = d2c0901d….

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

const TOKEN: &str = "lane105-test-token";
const TENANT: &str = "interstitium-labs";
const FAX_DID: &str = "+14075550200";
const DEST: &str = "+16175550199";

const PDF_B64: &str = "JVBERi0xLjQgZmFrZSBwZGYgYnl0ZXMgZm9yIGxhbmUxMDUgdGVzdA==";
const PDF_SHA256: &str = "c29dfffbe5d6b41903c296f5678b50d86179889e93a470a2b37a222743244114";
const PNG_B64: &str = "iVBORw0KGgpmYWtlLXBuZw==";
const PNG_SHA256: &str = "0068d2a62945f51a2326b675e0498191452ee9affeb3ca99eda936a3df26e616";
const HELLO_B64: &str = "aGVsbG8gZmF4";
const HELLO_SHA256: &str = "d2c0901d6da12e48bb0764fb45221e7e3201e87c8b815e3b67ff05d83f2a8fc9";
const DOCX_B64: &str = "UEsgZmFrZSBkb2N4IGJ5dGVz";
const DOCX_SHA256: &str = "ba48d1076945c71e7c419e69545eb39a7fe025da63af0a3e9d0415928e989a24";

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
        "il-fax-l105-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = FaxConfig::with_adapter(ServiceAuth::new(&[TOKEN], None), adapter);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn start_mock(deliver: bool, tag: &str) -> (String, PathBuf) {
    start(Arc::new(MockAdapter { deliver: Arc::new(AtomicBool::new(deliver)) }), tag)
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

fn seed_number(addr: &str) {
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": FAX_DID, "tenant": TENANT, "carrier": "Telnyx", "kind": "Fax" })),
    );
    assert_eq!(status, 201);
}

fn pdf_doc(pages: u32) -> Value {
    json!({ "name": "intake.pdf", "content_type": "application/pdf", "pages": pages, "content_base64": PDF_B64 })
}

fn png_doc(pages: u32) -> Value {
    json!({ "name": "scan.png", "content_type": "image/png", "pages": pages, "content_base64": PNG_B64 })
}

fn list_jobs(addr: &str) -> Vec<Value> {
    let (status, jobs) = request(addr, "GET", "/api/v1/faxes", Some(TOKEN), None);
    assert_eq!(status, 200);
    jobs.as_array().unwrap().clone()
}

#[test]
fn two_documents_merge_into_one_job_in_order_with_hashes_and_summed_pages() {
    let (addr, store) = start_mock(true, "merge");
    seed_number(&addr);
    // No top-level `pages`: the merged total comes from the documents.
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [pdf_doc(2), png_doc(3)]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Delivered", "the merged job flows through the existing seam path");
    assert_eq!(job["pages"], 5, "total pages = sum of document pages (2 + 3)");
    assert_eq!(job["document_count"], 2);
    assert_eq!(job["render_state"], "not_wired_renderer_seam_only");

    let docs = job["documents"].as_array().unwrap();
    assert_eq!(docs.len(), 2);
    // Caller order is kept.
    assert_eq!(docs[0]["name"], "intake.pdf");
    assert_eq!(docs[0]["content_type"], "application/pdf");
    assert_eq!(docs[0]["media_class"], "pdf");
    assert_eq!(docs[0]["byte_len"], 40);
    assert_eq!(docs[0]["sha256"], PDF_SHA256);
    assert_eq!(docs[0]["pages"], 2);
    assert_eq!(docs[1]["name"], "scan.png");
    assert_eq!(docs[1]["media_class"], "image");
    assert_eq!(docs[1]["byte_len"], 16);
    assert_eq!(docs[1]["sha256"], PNG_SHA256);
    assert_eq!(docs[1]["pages"], 3);
    // Page counts are caller-supplied and LABELED as such; rendering
    // stays at the seam on every document.
    for doc in docs {
        assert_eq!(doc["page_count_source"], "supplied");
        assert_eq!(doc["render_state"], "not_wired_renderer_seam_only");
        // No document bytes are stored on the record.
        assert!(doc.get("content_base64").is_none());
        assert!(doc.get("content").is_none());
    }
    // ONE transmission: exactly one job exists.
    assert_eq!(list_jobs(&addr).len(), 1);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unsupported_document_type_is_rejected_typed_and_creates_no_job() {
    let (addr, store) = start_mock(true, "gating");
    seed_number(&addr);
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [pdf_doc(1), { "name": "clip.mp4", "content_type": "video/mp4", "pages": 1, "content_base64": HELLO_B64 }]
        })),
    );
    assert_eq!(status, 422);
    assert_eq!(body["code"], "unsupported_document");
    assert!(body["error"].as_str().unwrap().contains("clip.mp4"));
    assert_eq!(list_jobs(&addr).len(), 0, "a rejected intake creates no job at all");

    // Bad base64 and zero pages are typed refusals too, still no job.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [{ "name": "x.pdf", "content_type": "application/pdf", "pages": 1, "content_base64": "not!base64" }]
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_document_encoding");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [{ "name": "x.pdf", "content_type": "application/pdf", "pages": 0, "content_base64": PDF_B64 }]
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");
    assert_eq!(list_jobs(&addr).len(), 0);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn pdf_image_and_office_classes_are_all_accepted() {
    let (addr, store) = start_mock(true, "classes");
    seed_number(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [
                pdf_doc(1),
                png_doc(1),
                { "name": "form.docx",
                  "content_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                  "pages": 4, "content_base64": DOCX_B64 }
            ]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["pages"], 6);
    let classes: Vec<&str> = job["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["media_class"].as_str().unwrap())
        .collect();
    assert_eq!(classes, vec!["pdf", "image", "office"]);
    assert_eq!(job["documents"][2]["sha256"], DOCX_SHA256);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn recorded_sha256_matches_hand_computed_hash_of_the_bytes() {
    let (addr, store) = start_mock(true, "hash");
    seed_number(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [{ "name": "note.txt", "content_type": "text/plain", "pages": 1, "content_base64": HELLO_B64 }]
        })),
    );
    assert_eq!(status, 201);
    // sha256(b"hello fax"), computed by hand with hashlib.
    assert_eq!(job["documents"][0]["sha256"], HELLO_SHA256);
    assert_eq!(job["documents"][0]["byte_len"], 9);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn single_document_send_and_empty_list_fallback_match_the_existing_path() {
    let (addr, store) = start_mock(true, "single");
    seed_number(&addr);
    // Single document: one job, its pages are the job's pages, and an
    // agreeing explicit `pages` is accepted.
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "pages": 2, "tenant": TENANT,
            "documents": [pdf_doc(2)]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Delivered");
    assert_eq!(job["pages"], 2);
    assert_eq!(job["document_count"], 1);

    // A disagreeing explicit `pages` is refused typed, no job created.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "pages": 9, "tenant": TENANT,
            "documents": [pdf_doc(2)]
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "pages_documents_mismatch");

    // Empty document list: the documented fallback — the existing
    // no-document send, unchanged (pages required, documents empty).
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "pages": 3, "tenant": TENANT, "documents": []
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Delivered");
    assert_eq!(job["pages"], 3);
    assert_eq!(job["document_count"], 0);
    assert_eq!(job["documents"].as_array().unwrap().len(), 0);
    assert_eq!(list_jobs(&addr).len(), 2, "only the two accepted sends exist");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn merged_job_still_blocks_on_unconfigured_carrier_seam() {
    let (addr, store) = start_unconfigured("blocked");
    seed_number(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [pdf_doc(2), png_doc(3)]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "BlockedOnCarrierConfig");
    assert_ne!(job["state"], "Delivered");
    assert_eq!(job["core_state"], "Failed");
    assert_eq!(job["pages"], 5);
    assert_eq!(job["document_count"], 2);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn scheduled_merged_send_releases_as_one_job() {
    let (addr, store) = start_unconfigured("sched");
    seed_number(&addr);
    let future = 4_102_444_800i64; // 2100-01-01
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT, "scheduled_at": future,
            "documents": [pdf_doc(2), png_doc(3)]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Scheduled");
    assert_eq!(job["attempts"], 0, "a scheduled merged job is not attempted early");
    assert_eq!(job["pages"], 5);
    let id = job["id"].as_str().unwrap().to_string();

    let (status, rel) = request(
        &addr,
        "POST",
        "/api/v1/faxes/scheduled/release",
        Some(TOKEN),
        Some(&json!({ "now": future })),
    );
    assert_eq!(status, 200);
    assert_eq!(rel["released"], 1, "the merged send releases as ONE job");
    assert_eq!(rel["jobs"][0]["id"], id);
    assert_eq!(rel["jobs"][0]["state"], "BlockedOnCarrierConfig");
    assert_eq!(rel["jobs"][0]["attempts"], 1);
    assert_eq!(rel["jobs"][0]["document_count"], 2);
    assert_eq!(rel["jobs"][0]["pages"], 5);
    assert_eq!(list_jobs(&addr).len(), 1, "release created no extra jobs");
    let _ = std::fs::remove_file(&store);
}
