//! X-7 XLSX import over real HTTP (Lane L-153): the import route
//! `POST /api/v1/workbooks/import` takes the export envelope's
//! mirror image — `{format: "xlsx", data_base64}` — and stores the
//! core importer's workbook, returning the created workbook's view
//! plus the import warnings verbatim. The pins here: a successful
//! import is stored and readable with its warnings attached; a
//! refused import (typed core refusal) stores NOTHING; an
//! export -> import round-trip through the service returns an
//! equal workbook; and import requires auth.

use il_sheets_service::{serve, ServiceAuth, SheetsConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane153-test-token";
const OWNER: &str = "user-enmanuel";

/// The core's foreign fixture: a Python-zipfile (ZIP_STORED)
/// package authored by hand in Excel shape, carrying named
/// model-external losses (a defined name, a merge, a data
/// validation, an unconsumed part).
const FOREIGN_XLSX: &[u8] =
    include_bytes!("../../../crates/il-sheets-core/tests/fixtures/foreign.xlsx");
/// The same parts DEFLATE-compressed (Excel's default): imports
/// successfully since Lane L-155.
const FOREIGN_DEFLATED_XLSX: &[u8] =
    include_bytes!("../../../crates/il-sheets-core/tests/fixtures/foreign-deflated.xlsx");
/// The same parts bzip2-compressed (method 12): the typed refusal
/// case — a compression method the reader does not implement.
const FOREIGN_BZIP2_XLSX: &[u8] =
    include_bytes!("../../../crates/il-sheets-core/tests/fixtures/foreign-bzip2.xlsx");

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-sheets-x7-import-test-{}-{}.json",
        std::process::id(),
        tag
    ));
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

fn import_body(bytes: &[u8], title: &str) -> Value {
    json!({
        "format": "xlsx",
        "data_base64": base64_encode(bytes),
        "owner": OWNER,
        "title": title,
    })
}

fn list_workbooks(addr: &str) -> Vec<Value> {
    let (status, list) = request(
        addr,
        "GET",
        &format!("/api/v1/workbooks?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    list.as_array().unwrap().clone()
}

#[test]
fn import_stores_and_returns_workbook_with_warnings() {
    let (addr, store) = start("stores");
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/workbooks/import",
        Some(TOKEN),
        Some(&import_body(FOREIGN_XLSX, "Imported")),
    );
    assert_eq!(status, 201, "import: {resp}");
    assert_eq!(resp["title"], "Imported");
    assert_eq!(resp["owner"], OWNER);
    assert_eq!(resp["format"], "xlsx");
    assert_eq!(resp["sheets"], json!(["Foreign", "Second"]));
    assert_eq!(resp["sheet_count"], 2);
    assert_eq!(resp["access"], "Owner");
    let id = resp["id"].as_str().unwrap().to_string();

    // The warnings list is returned verbatim: code + message, one
    // per named loss in the foreign fixture.
    let warnings = resp["warnings"].as_array().unwrap();
    let mut codes: Vec<&str> =
        warnings.iter().map(|w| w["code"].as_str().unwrap()).collect();
    codes.sort();
    assert_eq!(
        codes,
        ["defined_name", "ignored_part", "ignored_worksheet_element", "merged_cells"]
    );
    for w in warnings {
        assert!(!w["message"].as_str().unwrap().is_empty(), "{w}");
    }
    let defined = warnings
        .iter()
        .find(|w| w["code"] == "defined_name")
        .unwrap();
    assert!(defined["message"].as_str().unwrap().contains("TaxRate"));

    // And it is really stored: a fresh GET returns the same view,
    // and its cells read back through the core's cached values.
    let (status, got) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(got["sheets"], resp["sheets"]);
    let (status, cell) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Foreign/cells/A1?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(cell["computed"], json!({ "kind": "text", "value": "inline hello" }));
    let (status, cell) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Foreign/cells/B1?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(cell["computed"], json!({ "kind": "text", "value": "rich text" }));
    assert_eq!(list_workbooks(&addr).len(), 1);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn import_deflated_package_stores_successfully() {
    // A DEFLATED package (Excel's default output) through the HTTP
    // import route stores successfully (Lane L-155): same sheets
    // and same warnings as its STORED twin.
    let (addr, store) = start("deflated");
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/workbooks/import",
        Some(TOKEN),
        Some(&import_body(FOREIGN_DEFLATED_XLSX, "Deflated")),
    );
    assert_eq!(status, 201, "import: {resp}");
    assert_eq!(resp["title"], "Deflated");
    assert_eq!(resp["format"], "xlsx");
    assert_eq!(resp["sheets"], json!(["Foreign", "Second"]));
    let warnings = resp["warnings"].as_array().unwrap();
    let mut codes: Vec<&str> =
        warnings.iter().map(|w| w["code"].as_str().unwrap()).collect();
    codes.sort();
    assert_eq!(
        codes,
        ["defined_name", "ignored_part", "ignored_worksheet_element", "merged_cells"]
    );
    let id = resp["id"].as_str().unwrap().to_string();
    let (status, cell) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Foreign/cells/A1?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(cell["computed"], json!({ "kind": "text", "value": "inline hello" }));
    assert_eq!(list_workbooks(&addr).len(), 1);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn refused_import_stores_nothing() {
    let (addr, store) = start("refused");
    // bzip2 package (method 12): typed 422 from the core refusal,
    // naming the compressed entry. (A DEFLATE package — Excel's
    // default — imports since Lane L-155; see
    // import_deflated_package_stores_successfully.)
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/workbooks/import",
        Some(TOKEN),
        Some(&import_body(FOREIGN_BZIP2_XLSX, "Bzip2")),
    );
    assert_eq!(status, 422, "refused import: {resp}");
    assert_eq!(resp["code"], "unsupported_compression");
    assert!(resp["error"].as_str().unwrap().contains("[Content_Types].xml"));

    // Corrupt DEFLATE package: flip bytes inside the first
    // entry's compressed data. DEFLATE is supported, so this is a
    // corrupt package — 400-class (corrupt_deflate / CRC / length
    // class), never the 422 unsupported class.
    let mut corrupt = FOREIGN_DEFLATED_XLSX.to_vec();
    let name_len = u16::from_le_bytes([corrupt[26], corrupt[27]]) as usize;
    let extra_len = u16::from_le_bytes([corrupt[28], corrupt[29]]) as usize;
    let data_start = 30 + name_len + extra_len;
    for i in 0..5 {
        corrupt[data_start + 5 + i] ^= 0xFF;
    }
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/workbooks/import",
        Some(TOKEN),
        Some(&import_body(&corrupt, "Corrupt")),
    );
    assert_eq!(status, 400, "corrupt deflate import: {resp}");
    assert_ne!(resp["code"], "unsupported_compression");

    // Envelope-level refusals likewise store nothing.
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/workbooks/import",
        Some(TOKEN),
        Some(&json!({ "format": "xlsx", "data_base64": "!!!not-base64!!!", "owner": OWNER })),
    );
    assert_eq!(status, 400);
    assert_eq!(resp["code"], "invalid_base64");
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/workbooks/import",
        Some(TOKEN),
        Some(&json!({ "format": "csv", "data_base64": base64_encode(b"a,b"), "owner": OWNER })),
    );
    assert_eq!(status, 400);
    assert_eq!(resp["code"], "unsupported_format");

    // The owner's workbook list is still empty.
    assert_eq!(list_workbooks(&addr).len(), 0);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn export_import_round_trip_through_service_returns_equal_workbook() {
    let (addr, store) = start("roundtrip");
    // Build a two-sheet workbook through the API.
    let (status, wb) = request(
        &addr,
        "POST",
        "/api/v1/workbooks",
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "title": "Budget", "sheets": ["Data", "Calc"] })),
    );
    assert_eq!(status, 201, "{wb}");
    let src_id = wb["id"].as_str().unwrap().to_string();
    for (sheet, cell_ref, input) in [
        ("Data", "A1", "2"),
        ("Data", "A2", "3"),
        ("Data", "B1", "hello"),
        ("Calc", "A1", "=Data!A1+Data!A2"),
    ] {
        let (status, c) = request(
            &addr,
            "POST",
            &format!("/api/v1/workbooks/{src_id}/sheets/{sheet}/cells/{cell_ref}"),
            Some(TOKEN),
            Some(&json!({ "owner": OWNER, "input": input })),
        );
        assert_eq!(status, 200, "{sheet} {cell_ref}: {c}");
    }

    // Export it as xlsx through the service.
    let (status, envelope) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{src_id}/export/xlsx?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(envelope["format"], "xlsx");
    let package = base64_decode(envelope["data_base64"].as_str().unwrap());
    // The envelope payload is exactly the core exporter's bytes
    // for the same workbook built on the core directly.
    let mut expected = il_sheets_core::Workbook {
        sheets: vec![
            il_sheets_core::Sheet::new("Data"),
            il_sheets_core::Sheet::new("Calc"),
        ],
    };
    expected.set_cell("Data", 0, 0, il_sheets_core::Cell::Number(2.0)).unwrap();
    expected.set_cell("Data", 1, 0, il_sheets_core::Cell::Number(3.0)).unwrap();
    expected
        .set_cell("Data", 0, 1, il_sheets_core::Cell::Text("hello".to_string()))
        .unwrap();
    expected
        .set_cell("Calc", 0, 0, il_sheets_core::Cell::formula("=Data!A1+Data!A2"))
        .unwrap();
    assert_eq!(package, il_sheets_core::to_xlsx(&expected));

    // Import the package back as a new workbook: no warnings, and
    // the cross-sheet formula's computed value survived.
    let (status, imported) = request(
        &addr,
        "POST",
        "/api/v1/workbooks/import",
        Some(TOKEN),
        Some(&import_body(&package, "Round trip")),
    );
    assert_eq!(status, 201, "import: {imported}");
    assert_eq!(imported["warnings"].as_array().unwrap().len(), 0);
    assert_eq!(imported["sheets"], json!(["Data", "Calc"]));
    let dst_id = imported["id"].as_str().unwrap().to_string();
    assert_ne!(dst_id, src_id);
    let (status, cell) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{dst_id}/sheets/Calc/cells/A1?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(cell["computed"], json!({ "kind": "number", "value": 5.0 }));
    assert_eq!(cell["input"], "=Data!A1+Data!A2");

    // Equality, pinned hard: re-exporting the imported workbook
    // produces byte-identical package bytes to the source export
    // (the exporter is deterministic, so equal bytes mean an
    // equal workbook on every field the package carries).
    let (status, envelope2) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{dst_id}/export/xlsx?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(envelope2["data_base64"], envelope["data_base64"]);
    assert_eq!(envelope2["size_bytes"], envelope["size_bytes"]);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn import_requires_auth() {
    let (addr, store) = start("auth");
    let (status, _resp) = request(
        &addr,
        "POST",
        "/api/v1/workbooks/import",
        None,
        Some(&import_body(FOREIGN_XLSX, "Anon")),
    );
    assert_eq!(status, 401);
    // The unauthenticated attempt stored nothing.
    assert_eq!(list_workbooks(&addr).len(), 0);
    let _ = std::fs::remove_file(&store);
}
