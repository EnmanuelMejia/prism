//! X-7 DOCX export over real HTTP (Lane L-132): the export route
//! serves the core's `.docx` emitter (`il_docs_core::to_docx`) in
//! the Drive blob-download envelope — `{id, format, content_type,
//! size_bytes, data_base64}` — because the shared platform response
//! body is text. The pins here: the envelope's decoded bytes are
//! EXACTLY the core exporter's bytes for the document the API
//! returns, the envelope names the OOXML content type and the true
//! size, and the ACL is the shared export gate (any access holder,
//! Viewers included; no access is 404; no token is 401).

use il_docs_core::Document;
use il_docs_service::{DocsConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-docs-x7-test-{}-{}.json",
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
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None),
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
) -> (u16, Vec<(String, String)>, String) {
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
    let (head, body_text) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
        .collect();
    (status, headers, body_text.to_string())
}

fn jrequest(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let (status, _, text) = request(addr, method, path, token, body);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Test-only standard base64 decoder (the service hand-rolls the
/// encoder; this decoder shares no code with it).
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
    assert_eq!(bytes.len() % 4, 0, "base64 length must be a multiple of 4");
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

fn create_docx_doc(addr: &str) {
    let (status, resp) = jrequest(
        addr,
        "POST",
        "/api/v1/documents",
        Some(OWNER),
        Some(&json!({
            "id": "doc-x7",
            "title": "X7",
            "blocks": [
                { "kind": "heading", "level": 1, "runs": [{ "text": "Title" }] },
                { "kind": "paragraph", "runs": [
                    { "text": "Hello " },
                    { "text": "bold", "bold": true },
                    { "text": " and " },
                    { "text": "link", "link": "https://example.com" }
                ] },
                { "kind": "list", "ordered": true, "items": [[{ "text": "one" }], [{ "text": "two" }]] },
                { "kind": "code", "text": "fn main() {}" },
                { "kind": "quote", "runs": [{ "text": "wise words" }] },
                { "kind": "table", "rows": [
                    [[{ "text": "Name" }], [{ "text": "Score" }]],
                    [[{ "text": "Ann" }], [{ "text": "10" }]]
                ] },
                { "kind": "image", "reference": "blob:9", "alt": "nine" }
            ]
        })),
    );
    assert_eq!(status, 201, "create: {resp}");
}

#[test]
fn docx_export_envelope_decodes_to_core_bytes() {
    let (addr, _store) = start_server();
    create_docx_doc(&addr);

    // The document the API returns, run through the core exporter,
    // is the byte-exact expectation for the envelope payload.
    let (status, doc_json) = jrequest(&addr, "GET", "/api/v1/documents/doc-x7", Some(OWNER), None);
    assert_eq!(status, 200);
    let doc: Document = serde_json::from_value(doc_json).unwrap();
    let expected = il_docs_core::to_docx(&doc);

    let (status, headers, text) =
        request(&addr, "GET", "/api/v1/documents/doc-x7/export/docx", Some(OWNER), None);
    assert_eq!(status, 200);
    assert!(headers.iter().any(|(k, v)| k == "content-type" && v.contains("application/json")));
    let envelope: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(envelope["id"], "doc-x7");
    assert_eq!(envelope["format"], "docx");
    assert_eq!(
        envelope["content_type"],
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    );
    assert_eq!(envelope["size_bytes"], expected.len());
    let decoded = base64_decode(envelope["data_base64"].as_str().unwrap());
    assert_eq!(decoded, expected, "envelope payload must be byte-exactly the core export");
    assert_eq!(&decoded[..2], b"PK");
    // The package really is the OOXML part set (names ride the ZIP
    // local/central headers as plain bytes).
    let as_text = String::from_utf8_lossy(&decoded);
    assert!(as_text.contains("[Content_Types].xml"));
    assert!(as_text.contains("word/document.xml"));
    assert!(as_text.contains("word/_rels/document.xml.rels"));

    // ?format=docx agrees with the path form, byte for byte.
    let (status, envelope2) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-x7/export?format=docx", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(envelope2["data_base64"], envelope["data_base64"]);
    assert_eq!(envelope2["size_bytes"], envelope["size_bytes"]);
}

#[test]
fn docx_export_acl_matches_other_exports() {
    let (addr, _store) = start_server();
    create_docx_doc(&addr);
    // Viewer grant for Bob.
    let (status, grant) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-x7/shares",
        Some(OWNER),
        Some(&json!({ "grantee_account_id": "bob", "role": "viewer" })),
    );
    assert_eq!(status, 201, "{grant}");

    // A Viewer may export docx, exactly as with text/markdown/html.
    let (status, envelope) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-x7/export/docx", Some(BOB), None);
    assert_eq!(status, 200, "{envelope}");
    assert_eq!(envelope["format"], "docx");
    assert!(!base64_decode(envelope["data_base64"].as_str().unwrap()).is_empty());

    // Alice holds no access: 404 isolation, as everywhere else.
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-x7/export/docx", Some(ALICE), None);
    assert_eq!(status, 404);

    // No token: 401.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents/doc-x7/export/docx", None, None);
    assert_eq!(status, 401);
    assert_eq!(body["code"], "unauthorized");
}
