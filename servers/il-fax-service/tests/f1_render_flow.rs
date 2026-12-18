//! Lane L-156 integration tests for `il-fax-service` F-1 document
//! rendering: the `FaxRenderAdapter` seam + `TextFaxRenderer` wired
//! into the DIRECT send path (`POST /api/v1/faxes`). In-process HTTP
//! in the `f1_documents_flow` style. Delivery is exercised ONLY
//! through the mock carrier adapter defined here.
//!
//! Honesty rails under test: the DEFAULT config renders nothing
//! (documents keep `not_wired_renderer_seam_only` and supplied page
//! counts); with `TextFaxRenderer` configured, a text document gets
//! the truthful `rendered_text_tiff_g3` state, its TRUE page count,
//! and an in-memory TIFF surfaced base64 in the document view;
//! PDF documents stay not-wired with ANY renderer, and a mixed job
//! claims only `partially_rendered_text_tiff_g3`.

use il_carrier_core::{
    Carrier, CarrierAdapter, CarrierError, CdrRecord, FaxJob, MessageJob, Number, PortInOutcome,
    PortInRequest, ProvisionRequest, Result as CarrierResult,
};
use il_fax_service::{
    base64_decode, base64_encode, serve, FaxConfig, ServiceAuth, TextFaxRenderer,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const TOKEN: &str = "lane156-test-token";
const TENANT: &str = "interstitium-labs";
const FAX_DID: &str = "+14075550200";
const DEST: &str = "+16175550199";

const PDF_B64: &str = "JVBERi0xLjQgZmFrZSBwZGYgYnl0ZXMgZm9yIGxhbmUxMDUgdGVzdA==";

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

fn start(config: FaxConfig, tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-fax-l156-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn mock_carrier() -> Arc<dyn CarrierAdapter + Send + Sync> {
    Arc::new(MockAdapter { deliver: Arc::new(AtomicBool::new(true)) })
}

/// Default config: carrier mock, renderer UNCONFIGURED (pre-L-156).
fn start_default(tag: &str) -> (String, PathBuf) {
    start(
        FaxConfig::with_adapter(ServiceAuth::new(&[TOKEN], None), mock_carrier()),
        tag,
    )
}

/// Renderer configured: the real `TextFaxRenderer`.
fn start_with_renderer(tag: &str) -> (String, PathBuf) {
    start(
        FaxConfig::with_renderer(
            ServiceAuth::new(&[TOKEN], None),
            mock_carrier(),
            Arc::new(TextFaxRenderer),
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

fn text_doc(name: &str, text: &str, supplied_pages: u32) -> Value {
    json!({
        "name": name, "content_type": "text/plain", "pages": supplied_pages,
        "content_base64": base64_encode(text.as_bytes())
    })
}

fn pdf_doc(pages: u32) -> Value {
    json!({ "name": "intake.pdf", "content_type": "application/pdf", "pages": pages, "content_base64": PDF_B64 })
}

#[test]
fn text_document_renders_with_true_pages_and_retrievable_tiff() {
    let (addr, store) = start_with_renderer("render");
    seed_number(&addr);
    // 68 short lines paginate 67 + 1 at 67 rows/page: 2 true pages,
    // whatever the caller supplied (here: 1).
    let text = vec!["fax line"; 68].join("\n");
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [text_doc("notes.txt", &text, 1)]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Delivered");
    assert_eq!(job["pages"], 2, "the job total is the TRUE rendered page count");
    assert_eq!(job["render_state"], "rendered_text_tiff_g3");
    let doc = &job["documents"][0];
    assert_eq!(doc["media_class"], "text");
    assert_eq!(doc["render_state"], "rendered_text_tiff_g3");
    assert_eq!(doc["pages"], 2);
    assert_eq!(doc["page_count_source"], "rendered");
    assert!(doc["render_format"].as_str().unwrap().contains("CCITT T.4"));
    // The artifact is held in memory on the record, labeled as such,
    // and retrievable from the document view as a real TIFF.
    assert_eq!(doc["render_artifact_storage"], "in_memory_on_record_not_persisted");
    let tiff = base64_decode(doc["rendered_tiff_base64"].as_str().unwrap()).unwrap();
    assert_eq!(doc["rendered_byte_len"], tiff.len());
    assert_eq!(&tiff[0..2], b"II");
    assert_eq!(u16::from_le_bytes([tiff[2], tiff[3]]), 42);
    // The persisted store must NOT contain the artifact: no blob
    // persistence is faked (the TIFF lives in memory only).
    let stored = std::fs::read_to_string(&store).unwrap();
    assert!(!stored.contains(doc["rendered_tiff_base64"].as_str().unwrap()));
    // And the artifact is still retrievable on a fresh read (GET).
    let id = job["id"].as_str().unwrap().to_string();
    let (status, fetched) = request(&addr, "GET", &format!("/api/v1/faxes/{id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(fetched["documents"][0]["render_state"], "rendered_text_tiff_g3");
    assert_eq!(
        fetched["documents"][0]["rendered_tiff_base64"],
        doc["rendered_tiff_base64"]
    );
    let _ = std::fs::remove_file(&store);
}

#[test]
fn mixed_text_and_pdf_job_claims_only_partial_render() {
    let (addr, store) = start_with_renderer("mixed");
    seed_number(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [text_doc("note.txt", "hello fax", 1), pdf_doc(3)]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["pages"], 4, "1 rendered text page + 3 supplied PDF pages");
    assert_eq!(
        job["render_state"], "partially_rendered_text_tiff_g3",
        "the job claims only what actually rendered"
    );
    let docs = job["documents"].as_array().unwrap();
    assert_eq!(docs[0]["render_state"], "rendered_text_tiff_g3");
    assert_eq!(docs[0]["pages"], 1);
    assert_eq!(docs[0]["page_count_source"], "rendered");
    // The PDF stays not-wired with ANY renderer configured: its
    // rasterizer is a named remainder, never faked.
    assert_eq!(docs[1]["render_state"], "not_wired_renderer_seam_only");
    assert_eq!(docs[1]["pages"], 3);
    assert_eq!(docs[1]["page_count_source"], "supplied");
    assert!(docs[1]["rendered_tiff_base64"].is_null());
    let _ = std::fs::remove_file(&store);
}

#[test]
fn pdf_only_job_with_renderer_configured_stays_not_wired() {
    let (addr, store) = start_with_renderer("pdfonly");
    seed_number(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [pdf_doc(2)]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["render_state"], "not_wired_renderer_seam_only");
    assert_eq!(job["documents"][0]["render_state"], "not_wired_renderer_seam_only");
    assert_eq!(job["documents"][0]["page_count_source"], "supplied");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn default_config_text_document_stays_not_wired_exactly_as_before() {
    let (addr, store) = start_default("default");
    seed_number(&addr);
    let text = vec!["fax line"; 68].join("\n");
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
            "documents": [text_doc("notes.txt", &text, 2)]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["pages"], 2, "default config: the supplied count stands");
    assert_eq!(job["render_state"], "not_wired_renderer_seam_only");
    let doc = &job["documents"][0];
    assert_eq!(doc["render_state"], "not_wired_renderer_seam_only");
    assert_eq!(doc["page_count_source"], "supplied");
    assert!(doc["rendered_tiff_base64"].is_null());
    assert!(doc["render_format"].is_null());
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cover_page_text_renders_through_the_same_path_when_configured() {
    let (addr, store) = start_with_renderer("cover");
    seed_number(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "pages": 1, "tenant": TENANT,
            "cover_note": "3 pages follow."
        })),
    );
    assert_eq!(status, 201);
    assert!(job["cover_page_text"].as_str().unwrap().contains("CONFIDENTIALITY NOTICE"));
    assert_eq!(job["cover_render_state"], "rendered_text_tiff_g3");
    assert_eq!(job["cover_rendered_pages"], 1);
    assert_eq!(job["cover_render_artifact_storage"], "in_memory_on_record_not_persisted");
    let tiff = base64_decode(job["cover_rendered_tiff_base64"].as_str().unwrap()).unwrap();
    assert_eq!(&tiff[0..2], b"II");
    let _ = std::fs::remove_file(&store);

    // Default config: the cover stays honestly not-wired.
    let (addr, store) = start_default("cover-default");
    seed_number(&addr);
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/faxes",
        Some(TOKEN),
        Some(&json!({
            "from_did": FAX_DID, "to": DEST, "pages": 1, "tenant": TENANT,
            "cover_note": "3 pages follow."
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["cover_render_state"], "not_wired_renderer_seam_only");
    assert!(job["cover_rendered_pages"].is_null());
    assert!(job["cover_rendered_tiff_base64"].is_null());
    let _ = std::fs::remove_file(&store);
}
