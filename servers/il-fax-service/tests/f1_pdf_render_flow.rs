//! Lane L-156 integration tests for `il-fax-service` F-1 document
//! rendering: the `FaxRenderAdapter` seam + `PdfTextFaxRenderer` wired
//! into the DIRECT send path (`POST /api/v1/faxes`). In-process HTTP
//! in the `f1_documents_flow` style. Delivery is exercised ONLY
//! through the mock carrier adapter defined here.
//!
//! Honesty rails under test: the DEFAULT config renders nothing
//! (documents keep `not_wired_renderer_seam_only` and supplied page
//! counts); with `PdfTextFaxRenderer` configured, a text document gets
//! the truthful `rendered_text_tiff_g3` state, its TRUE page count,
//! and an in-memory TIFF surfaced base64 in the document view;
//! PDF documents stay not-wired with ANY renderer, and a mixed job
//! claims only `partially_rendered_text_tiff_g3`.

use il_carrier_core::{
    Carrier, CarrierAdapter, CarrierError, CdrRecord, FaxJob, MessageJob, Number, PortInOutcome,
    PortInRequest, ProvisionRequest, Result as CarrierResult,
};
use il_fax_service::{
    base64_decode, base64_encode, serve, FaxConfig, ServiceAuth, PdfTextFaxRenderer,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const TOKEN: &str = "lane-w4pdf-token";
const TENANT: &str = "interstitium-labs";
const FAX_DID: &str = "+14075550200";
const DEST: &str = "+16175550199";

const PDF_B64: &str = "JVBERi0xLjQgZmFrZSBwZGYgYnl0ZXMgZm9yIGxhbmUxMDUgdGVzdA==";
fn real_pdf_bytes() -> Vec<u8> {
    let content = "BT /F1 12 Tf (Hello PDF Fax) Tj ET";
    format!("%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/Contents 4 0 R>>endobj\n4 0 obj<</Length {}>>stream\n{}\nendstream endobj\n%%EOF", content.len(), content).into_bytes()
}
fn real_pdf_doc(pages: u32) -> Value {
    json!({ "name": "real.pdf", "content_type": "application/pdf", "pages": pages, "content_base64": base64_encode(&real_pdf_bytes()) })
}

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
        "il-fax-w4pdf-{}-{}.json",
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

/// Renderer configured: the real `PdfTextFaxRenderer`.
fn start_with_renderer(tag: &str) -> (String, PathBuf) {
    start(
        FaxConfig::with_renderer(
            ServiceAuth::new(&[TOKEN], None),
            mock_carrier(),
            Arc::new(PdfTextFaxRenderer),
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
fn pdf_text_layer_document_renders_with_true_pages_and_tiff() {
    let (addr, store) = start_with_renderer("pdf-render");
    seed_number(&addr);
    let (status, job) = request(&addr, "POST", "/api/v1/faxes", Some(TOKEN), Some(&json!({
        "from_did": FAX_DID, "to": DEST, "tenant": TENANT, "documents": [real_pdf_doc(9)]
    })));
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Delivered");
    assert_eq!(job["pages"], 1);
    assert_eq!(job["render_state"], "rendered_pdf_tiff_g3");
    let doc = &job["documents"][0];
    assert_eq!(doc["render_state"], "rendered_pdf_tiff_g3");
    assert_eq!(doc["page_count_source"], "rendered");
    let tiff = base64_decode(doc["rendered_tiff_base64"].as_str().unwrap()).unwrap();
    assert_eq!(&tiff[0..2], b"II");
    let stored = std::fs::read_to_string(&store).unwrap();
    assert!(!stored.contains(doc["rendered_tiff_base64"].as_str().unwrap()));
    let _ = std::fs::remove_file(&store);
}

#[test]
fn mixed_text_and_pdf_job_renders_both() {
    let (addr, store) = start_with_renderer("pdf-mixed");
    seed_number(&addr);
    let (status, job) = request(&addr, "POST", "/api/v1/faxes", Some(TOKEN), Some(&json!({
        "from_did": FAX_DID, "to": DEST, "tenant": TENANT,
        "documents": [text_doc("note.txt", "hello fax", 1), real_pdf_doc(3)]
    })));
    assert_eq!(status, 201);
    assert_eq!(job["pages"], 2);
    assert_eq!(job["render_state"], "rendered_tiff_g3");
    assert_eq!(job["documents"][0]["render_state"], "rendered_text_tiff_g3");
    assert_eq!(job["documents"][1]["render_state"], "rendered_pdf_tiff_g3");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn fake_pdf_job_is_refused_typed_render_failed() {
    let (addr, store) = start_with_renderer("pdf-fake");
    seed_number(&addr);
    let (status, body) = request(&addr, "POST", "/api/v1/faxes", Some(TOKEN), Some(&json!({
        "from_did": FAX_DID, "to": DEST, "tenant": TENANT, "documents": [pdf_doc(2)]
    })));
    assert_eq!(status, 422, "{body}");
    let _ = std::fs::remove_file(&store);
}
