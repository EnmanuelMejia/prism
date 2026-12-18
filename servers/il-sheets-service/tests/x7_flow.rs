//! X-7 XLSX export over real HTTP (Lane L-133): the workbook
//! export route serves the core's `.xlsx` emitter
//! (`il_sheets_core::to_xlsx`) in the house binary envelope —
//! `{workbook_id, format, content_type, size_bytes, data_base64}`
//! — because the shared platform response body is text (the docs
//! service's docx export precedent). The pins here: the envelope's
//! decoded bytes are EXACTLY the core exporter's bytes for a
//! multi-sheet workbook built through the API, the envelope names
//! the OOXML spreadsheet content type and the true size, and the
//! ACL is the CSV export route's ACL (any access holder, Viewers
//! included; no access is 404; no token is 401).

use il_sheets_core::{Cell, Sheet, Workbook};
use il_sheets_service::{serve, ServiceAuth, SheetsConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane133-test-token";
const OWNER: &str = "user-enmanuel";
const OTHER_OWNER: &str = "user-other";

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path =
        std::env::temp_dir().join(format!("il-sheets-x7-test-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    let config = SheetsConfig::new(ServiceAuth::new(&[TOKEN], None));
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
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
    let text = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn set_cell(addr: &str, id: &str, owner: &str, sheet: &str, cell_ref: &str, input: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/sheets/{sheet}/cells/{cell_ref}"),
        Some(TOKEN),
        Some(&json!({ "owner": owner, "input": input })),
    )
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

/// Build a two-sheet workbook through the API and return its id.
/// The same operations run on a core `Workbook` in
/// `expected_workbook` produce the byte-exact expectation.
fn create_multi_sheet_workbook(addr: &str) -> String {
    let (status, wb) = request(
        addr,
        "POST",
        "/api/v1/workbooks",
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "title": "Budget", "sheets": ["Data", "Calc"] })),
    );
    assert_eq!(status, 201, "{wb}");
    let id = wb["id"].as_str().unwrap().to_string();
    for (sheet, cell_ref, input) in [
        ("Data", "A1", "2"),
        ("Data", "A2", "3"),
        ("Data", "B1", "hello"),
        ("Calc", "A1", "=Data!A1+Data!A2"),
    ] {
        let (status, c) = set_cell(addr, &id, OWNER, sheet, cell_ref, input);
        assert_eq!(status, 200, "{sheet} {cell_ref}: {c}");
    }
    // The cross-sheet formula computed through the core: 2 + 3.
    let (status, c) = request(
        addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Calc/cells/A1?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(c["computed"], json!({ "kind": "number", "value": 5.0 }));
    id
}

fn expected_workbook() -> Workbook {
    let mut wb = Workbook {
        sheets: vec![Sheet::new("Data"), Sheet::new("Calc")],
    };
    wb.set_cell("Data", 0, 0, Cell::Number(2.0)).unwrap();
    wb.set_cell("Data", 1, 0, Cell::Number(3.0)).unwrap();
    wb.set_cell("Data", 0, 1, Cell::Text("hello".to_string())).unwrap();
    wb.set_cell("Calc", 0, 0, Cell::formula("=Data!A1+Data!A2")).unwrap();
    wb
}

#[test]
fn xlsx_export_envelope_decodes_to_core_bytes() {
    let (addr, store) = start("envelope");
    let id = create_multi_sheet_workbook(&addr);
    let expected = il_sheets_core::to_xlsx(&expected_workbook());

    let (status, envelope) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/export/xlsx?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{envelope}");
    assert_eq!(envelope["workbook_id"], id);
    assert_eq!(envelope["format"], "xlsx");
    assert_eq!(
        envelope["content_type"],
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    );
    assert_eq!(envelope["size_bytes"], expected.len());
    let decoded = base64_decode(envelope["data_base64"].as_str().unwrap());
    assert_eq!(decoded, expected, "envelope payload must be byte-exactly the core export");
    assert_eq!(&decoded[..2], b"PK");
    // Both sheets are in the package (part names ride the ZIP
    // local/central headers as plain bytes).
    let as_text = String::from_utf8_lossy(&decoded);
    assert!(as_text.contains("xl/worksheets/sheet1.xml"));
    assert!(as_text.contains("xl/worksheets/sheet2.xml"));
    assert!(as_text.contains("xl/sharedStrings.xml"));
    assert!(as_text.contains("xl/styles.xml"));

    // ?format=xlsx on the bare export path agrees, byte for byte.
    let (status, envelope2) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/export?format=xlsx&owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(envelope2["data_base64"], envelope["data_base64"]);
    assert_eq!(envelope2["size_bytes"], envelope["size_bytes"]);

    // Any other workbook-level format is a typed 400.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/export/csv?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "unsupported_format");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn xlsx_export_acl_matches_csv_export() {
    let (addr, store) = start("acl");
    let id = create_multi_sheet_workbook(&addr);

    // A non-grantee cannot export (404), exactly as with CSV.
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/export/xlsx?owner={OTHER_OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);

    // Grant Viewer: a Viewer may export xlsx, as with CSV.
    let (status, grant) = request(
        &addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/shares"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "grantee": OTHER_OWNER, "role": "Viewer" })),
    );
    assert_eq!(status, 201, "{grant}");
    let (status, envelope) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/export/xlsx?owner={OTHER_OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{envelope}");
    assert_eq!(envelope["format"], "xlsx");
    assert!(!base64_decode(envelope["data_base64"].as_str().unwrap()).is_empty());

    // No token: 401.
    let (status, _) =
        request(&addr, "GET", &format!("/api/v1/workbooks/{id}/export/xlsx"), None, None);
    assert_eq!(status, 401);
    let _ = std::fs::remove_file(&store);
}
