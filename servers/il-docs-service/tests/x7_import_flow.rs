//! X-7 DOCX import over real HTTP (Lane L-152): the import route
//! `POST /api/v1/documents/import` takes the export envelope's
//! mirror image — `{format: "docx", data_base64}` — and stores the
//! core importer's document, returning the created document's view
//! plus the import warnings verbatim. The pins here: a successful
//! import is stored and readable with its warnings attached; a
//! refused import (typed core refusal) stores NOTHING; and an
//! export -> import round-trip through the service returns an
//! equal document.

use il_docs_core::{Document, Run};
use il_docs_service::{DocsConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-docs-x7-import-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = DocsConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        il_docs_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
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

/// Test-only standard base64 encoder (shares no code with the
/// service's hand-rolled pair).
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { ALPHABET[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Test-only standard base64 decoder (for reading export envelopes).
fn base64_decode(text: &str) -> Vec<u8> {
    fn value_of(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {}", c as char),
        }
    }
    let bytes = text.as_bytes();
    assert_eq!(bytes.len() % 4, 0);
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let n = chunk
            .iter()
            .fold(0u32, |acc, &c| (acc << 6) | if c == b'=' { 0 } else { value_of(c) });
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    out
}

fn import_body(bytes: &[u8], id: &str) -> Value {
    json!({ "format": "docx", "data_base64": base64_encode(bytes), "id": id, "title": "Imported" })
}

/// A hand-built package (via the core's shared STORED writer) whose
/// document.xml carries an unknown style: imports fine, with the
/// `unknown_style` warning attached.
fn warning_package() -> Vec<u8> {
    let document_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n",
        "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">",
        "<w:body>",
        "<w:p><w:pPr><w:pStyle w:val=\"Subtitle\"/></w:pPr><w:r><w:t>sub</w:t></w:r></w:p>",
        "<w:p><w:r><w:t>body</w:t></w:r></w:p>",
        "</w:body></w:document>"
    );
    il_docs_core::zip_stored(&[("word/document.xml", document_xml.as_bytes())])
}

/// A hand-built package carrying a tracked-change insertion: the
/// core refuses it typed, and the service must store nothing.
fn refused_package() -> Vec<u8> {
    let document_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n",
        "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">",
        "<w:body>",
        "<w:p><w:r><w:t>keep</w:t></w:r><w:ins><w:r><w:t>added</w:t></w:r></w:ins></w:p>",
        "</w:body></w:document>"
    );
    il_docs_core::zip_stored(&[("word/document.xml", document_xml.as_bytes())])
}

#[test]
fn import_stores_and_returns_document_with_warnings() {
    let (addr, _store) = start_server();
    let (status, resp) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/import",
        Some(OWNER),
        Some(&import_body(&warning_package(), "doc-imp")),
    );
    assert_eq!(status, 201, "import: {resp}");
    assert_eq!(resp["id"], "doc-imp");
    assert_eq!(resp["title"], "Imported");
    assert_eq!(resp["format"], "docx");
    assert_eq!(resp["owner"], "owner-1");
    // The warnings list is returned verbatim: code + message.
    let warnings = resp["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0]["code"], "unknown_style");
    assert!(warnings[0]["message"].as_str().unwrap().contains("Subtitle"));
    // The document view rides the same response, blocks imported.
    let blocks = resp["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0]["kind"], "paragraph");
    assert_eq!(blocks[0]["runs"][0]["text"], "sub");
    assert_eq!(blocks[1]["runs"][0]["text"], "body");
    // Imported blocks went through the core op log: one InsertBlock
    // per block, so the revision equals the block count.
    assert_eq!(resp["revision"], 2);

    // And it is really stored: a fresh GET returns the same blocks.
    let (status, got) = jrequest(&addr, "GET", "/api/v1/documents/doc-imp", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(got["blocks"], resp["blocks"]);
    // Another account cannot see it (404 isolation, as everywhere).
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-imp", Some(ALICE), None);
    assert_eq!(status, 404);
}

/// The core's DEFLATED foreign fixture (Word's default output):
/// imports successfully since Lane L-155.
const FOREIGN_DEFLATED_DOCX: &[u8] =
    include_bytes!("../../../crates/il-docs-core/tests/fixtures/foreign-deflated.docx");

#[test]
fn import_deflated_package_stores_successfully() {
    // A DEFLATED package (Word's default output) through the HTTP
    // import route stores successfully (Lane L-155), importing the
    // same document as its STORED twin.
    let (addr, _store) = start_server();
    let (status, resp) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/import",
        Some(OWNER),
        Some(&import_body(FOREIGN_DEFLATED_DOCX, "doc-deflated")),
    );
    assert_eq!(status, 201, "import: {resp}");
    assert_eq!(resp["id"], "doc-deflated");
    assert_eq!(resp["format"], "docx");
    let blocks = resp["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 4);
    assert_eq!(blocks[0]["kind"], "heading");
    assert_eq!(blocks[0]["runs"][0]["text"], "Foreign Title");
    // And it is really stored.
    let (status, got) = jrequest(&addr, "GET", "/api/v1/documents/doc-deflated", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(got["blocks"], resp["blocks"]);
}

#[test]
fn refused_import_stores_nothing() {
    let (addr, _store) = start_server();
    // Meaning-changing construct: typed 422 from the core refusal.
    let (status, resp) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/import",
        Some(OWNER),
        Some(&import_body(&refused_package(), "doc-bad")),
    );
    assert_eq!(status, 422, "refused import: {resp}");
    assert_eq!(resp["code"], "unsupported_construct");
    assert!(resp["error"].as_str().unwrap().contains("w:ins"));

    // Nothing was stored under the refused id, and the caller's
    // document list is empty.
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-bad", Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, list) = jrequest(&addr, "GET", "/api/v1/documents", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(list["documents"].as_array().unwrap().len(), 0);

    // Envelope-level refusals likewise store nothing.
    let (status, resp) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/import",
        Some(OWNER),
        Some(&json!({ "format": "docx", "data_base64": "!!!not-base64!!!", "id": "doc-b64" })),
    );
    assert_eq!(status, 400);
    assert_eq!(resp["code"], "invalid_base64");
    let (status, resp) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/import",
        Some(OWNER),
        Some(&json!({ "format": "pdf", "data_base64": base64_encode(b"%PDF-"), "id": "doc-pdf" })),
    );
    assert_eq!(status, 400);
    assert_eq!(resp["code"], "unsupported_format");
    let (status, list) = jrequest(&addr, "GET", "/api/v1/documents", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(list["documents"].as_array().unwrap().len(), 0);
}

#[test]
fn export_import_round_trip_through_service_returns_equal_document() {
    let (addr, _store) = start_server();
    // Create a document over the round-trippable emit vocabulary.
    let (status, created) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents",
        Some(OWNER),
        Some(&json!({
            "id": "doc-src",
            "title": "Source",
            "blocks": [
                { "kind": "heading", "level": 2, "runs": [{ "text": "Head" }] },
                { "kind": "paragraph", "runs": [
                    { "text": "Hello " },
                    { "text": "bold", "bold": true },
                    { "text": "ital", "italic": true },
                    { "text": "under", "underline": true },
                    { "text": "site", "link": "https://example.com" }
                ] },
                { "kind": "code", "text": "let x = 1;\nlet y = 2;" },
                { "kind": "quote", "runs": [{ "text": "wise words" }] },
                { "kind": "table", "rows": [
                    [[{ "text": "Name" }], [{ "text": "Score" }]],
                    [[{ "text": "Ann" }], [{ "text": "10", "bold": true }]]
                ] }
            ]
        })),
    );
    assert_eq!(status, 201, "create: {created}");

    // Export it as docx through the service.
    let (status, envelope) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-src/export/docx", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(envelope["format"], "docx");
    let package = base64_decode(envelope["data_base64"].as_str().unwrap());
    // The envelope payload is exactly the core exporter's bytes for
    // the document the API returns (the L-132 pin, restated here so
    // the round-trip below starts from proven bytes).
    let source: Document = serde_json::from_value(created.clone()).unwrap();
    assert_eq!(package, il_docs_core::to_docx(&source));

    // Import the package back as a new document.
    let (status, imported) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/import",
        Some(OWNER),
        Some(&import_body(&package, "doc-dst")),
    );
    assert_eq!(status, 201, "import: {imported}");
    assert_eq!(imported["warnings"].as_array().unwrap().len(), 0);

    // The imported document's blocks equal the source's, field for
    // field — including the code block rebuilt from its per-line
    // monospace paragraphs and the link rebuilt from the rels part.
    let (status, got) = jrequest(&addr, "GET", "/api/v1/documents/doc-dst", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(got["blocks"], created["blocks"]);
    let imported_doc: Document = serde_json::from_value(got.clone()).unwrap();
    assert_eq!(imported_doc.blocks, source.blocks);
    // The link target survived the whole trip through the rels part.
    let runs_text: Vec<String> = imported_doc
        .blocks
        .iter()
        .flat_map(|b| match b {
            il_docs_core::Block::Paragraph { runs } => {
                runs.iter().filter_map(|r: &Run| r.link.clone()).collect()
            }
            _ => Vec::new(),
        })
        .collect();
    assert_eq!(runs_text, vec!["https://example.com".to_string()]);
}

#[test]
fn import_requires_auth() {
    let (addr, _store) = start_server();
    let (status, resp) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/import",
        None,
        Some(&import_body(&warning_package(), "doc-anon")),
    );
    assert_eq!(status, 401);
    assert_eq!(resp["code"], "unauthorized");
    // The unauthenticated attempt stored nothing.
    let (status, list) = jrequest(&addr, "GET", "/api/v1/documents", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(list["documents"].as_array().unwrap().len(), 0);
}
