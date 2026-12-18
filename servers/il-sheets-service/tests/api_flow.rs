//! Lane L-33 integration tests for `il-sheets-service`: in-process
//! HTTP in the `suite_flow` style. Every formula assertion goes
//! through the real `il-sheets-core` engine via the service — the
//! service itself never evaluates — and core error values (`#NAME?`,
//! `#CYCLE!`) must surface verbatim as data.

use il_sheets_service::{serve, ServiceAuth, SheetsConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane33-test-token";
const OWNER: &str = "user-enmanuel";
const OTHER_OWNER: &str = "user-other";

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path =
        std::env::temp_dir().join(format!("il-sheets-test-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    let config = SheetsConfig::new(ServiceAuth::new(&[TOKEN], None));
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn request_raw(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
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
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body_text)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let (status, text) = request_raw(addr, method, path, token, body);
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value)
}

fn create_workbook(addr: &str, owner: &str, extra: Value) -> (u16, Value) {
    let mut body = json!({ "owner": owner, "title": "Budget" });
    if let (Some(dst), Some(src)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    request(addr, "POST", "/api/v1/workbooks", Some(TOKEN), Some(&body))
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

fn get_cell(addr: &str, id: &str, owner: &str, sheet: &str, cell_ref: &str) -> (u16, Value) {
    request(
        addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/{sheet}/cells/{cell_ref}?owner={owner}"),
        Some(TOKEN),
        None,
    )
}

#[test]
fn create_get_list_isolation() {
    let (addr, store) = start("isolation");
    // Default initial sheet set: the core's own one-sheet default.
    let (status, wb) = create_workbook(&addr, OWNER, json!({}));
    assert_eq!(status, 201);
    assert_eq!(wb["title"], "Budget");
    assert_eq!(wb["owner"], OWNER);
    assert_eq!(wb["access"], "Owner");
    assert_eq!(wb["sheets"], json!(["Sheet1"]));
    let id = wb["id"].as_str().unwrap().to_string();

    // A named initial sheet set replaces the default, in order.
    let (status, wb2) = create_workbook(&addr, OWNER, json!({ "title": "Named", "sheets": ["Data", "Calc"] }));
    assert_eq!(status, 201);
    assert_eq!(wb2["sheets"], json!(["Data", "Calc"]));

    // Get as the owner returns metadata + sheet list.
    let (status, got) = request(&addr, "GET", &format!("/api/v1/workbooks/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(got["id"], id);
    assert_eq!(got["sheets"], json!(["Sheet1"]));

    // Another owner: get is 404, list is empty, delete is 404.
    let (status, body) = request(&addr, "GET", &format!("/api/v1/workbooks/{id}?owner={OTHER_OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "workbook_not_found");
    let (status, list) = request(&addr, "GET", &format!("/api/v1/workbooks?owner={OTHER_OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(list.as_array().unwrap().is_empty());
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/workbooks/{id}?owner={OTHER_OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 404);

    // The owner's list holds both of their workbooks.
    let (status, list) = request(&addr, "GET", &format!("/api/v1/workbooks?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 2);

    // Add a sheet through the core; a duplicate is a typed 409.
    let (status, after) = request(
        &addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/sheets"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "name": "Extra" })),
    );
    assert_eq!(status, 201);
    assert_eq!(after["sheets"], json!(["Sheet1", "Extra"]));
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/sheets"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "name": "Extra" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "duplicate_sheet");

    // Owner delete works and the workbook is gone.
    let (status, del) = request(&addr, "DELETE", &format!("/api/v1/workbooks/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(del["deleted"], true);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/workbooks/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn set_formula_computes_via_core() {
    let (addr, store) = start("formula");
    let (_, wb) = create_workbook(&addr, OWNER, json!({}));
    let id = wb["id"].as_str().unwrap().to_string();

    let (status, c) = set_cell(&addr, &id, OWNER, "Sheet1", "A1", "2");
    assert_eq!(status, 200);
    assert_eq!(c["computed"], json!({ "kind": "number", "value": 2.0 }));
    assert_eq!(c["input"], "2");
    let (status, _) = set_cell(&addr, &id, OWNER, "Sheet1", "A2", "3");
    assert_eq!(status, 200);

    // The formula is evaluated by the core on write; the set
    // response already carries the computed value and changed set.
    let (status, c) = set_cell(&addr, &id, OWNER, "Sheet1", "A3", "=SUM(A1:A2)");
    assert_eq!(status, 200);
    assert_eq!(c["input"], "=SUM(A1:A2)");
    assert_eq!(c["computed"], json!({ "kind": "number", "value": 5.0 }));
    assert_eq!(c["error"], Value::Null);
    let changed_refs: Vec<&str> = c["changed"].as_array().unwrap().iter().map(|a| a["ref"].as_str().unwrap()).collect();
    assert!(changed_refs.contains(&"Sheet1!A3"), "changed set names the edited cell: {changed_refs:?}");

    // Editing a precedent recalcs the dependent through the core.
    let (status, c) = set_cell(&addr, &id, OWNER, "Sheet1", "A1", "10");
    assert_eq!(status, 200);
    let changed_refs: Vec<&str> = c["changed"].as_array().unwrap().iter().map(|a| a["ref"].as_str().unwrap()).collect();
    assert!(changed_refs.contains(&"Sheet1!A3"), "dependent recalc is reported: {changed_refs:?}");
    let (status, got) = get_cell(&addr, &id, OWNER, "Sheet1", "A3");
    assert_eq!(status, 200);
    assert_eq!(got["computed"], json!({ "kind": "number", "value": 13.0 }));

    // Text and boolean inputs are literals, not formulas.
    let (_, c) = set_cell(&addr, &id, OWNER, "Sheet1", "B1", "hello");
    assert_eq!(c["computed"], json!({ "kind": "text", "value": "hello" }));
    let (_, c) = set_cell(&addr, &id, OWNER, "Sheet1", "B2", "TRUE");
    assert_eq!(c["computed"], json!({ "kind": "bool", "value": true }));
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unsupported_function_surfaces_name_error_verbatim() {
    let (addr, store) = start("name-error");
    let (_, wb) = create_workbook(&addr, OWNER, json!({}));
    let id = wb["id"].as_str().unwrap().to_string();

    // VLOOKUP is not one of the core's 12 functions: the core
    // evaluates it to #NAME?, and the service surfaces that code
    // verbatim as data — never hidden, never 0.
    let (status, c) = set_cell(&addr, &id, OWNER, "Sheet1", "A1", "=VLOOKUP(1,1,1)");
    assert_eq!(status, 200);
    assert_eq!(c["computed"], json!({ "kind": "error", "value": "#NAME?" }));
    assert_eq!(c["error"], "#NAME?");

    let (status, got) = get_cell(&addr, &id, OWNER, "Sheet1", "A1");
    assert_eq!(status, 200);
    assert_eq!(got["computed"], json!({ "kind": "error", "value": "#NAME?" }));
    assert_eq!(got["error"], "#NAME?");
    assert_eq!(got["input"], "=VLOOKUP(1,1,1)");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cycle_surfaces_verbatim() {
    let (addr, store) = start("cycle");
    let (_, wb) = create_workbook(&addr, OWNER, json!({}));
    let id = wb["id"].as_str().unwrap().to_string();

    let (status, _) = set_cell(&addr, &id, OWNER, "Sheet1", "A1", "=B1+1");
    assert_eq!(status, 200);
    let (status, c) = set_cell(&addr, &id, OWNER, "Sheet1", "B1", "=A1+1");
    assert_eq!(status, 200);
    assert_eq!(c["computed"], json!({ "kind": "error", "value": "#CYCLE!" }));
    assert_eq!(c["error"], "#CYCLE!");

    // Both members of the cycle read back #CYCLE!, verbatim.
    for cell_ref in ["A1", "B1"] {
        let (status, got) = get_cell(&addr, &id, OWNER, "Sheet1", cell_ref);
        assert_eq!(status, 200);
        assert_eq!(got["computed"], json!({ "kind": "error", "value": "#CYCLE!" }), "{cell_ref} must be #CYCLE!");
        assert_eq!(got["error"], "#CYCLE!");
    }
    let _ = std::fs::remove_file(&store);
}

#[test]
fn range_read_returns_computed_block() {
    let (addr, store) = start("range");
    let (_, wb) = create_workbook(&addr, OWNER, json!({}));
    let id = wb["id"].as_str().unwrap().to_string();

    set_cell(&addr, &id, OWNER, "Sheet1", "A1", "1");
    set_cell(&addr, &id, OWNER, "Sheet1", "A2", "2");
    set_cell(&addr, &id, OWNER, "Sheet1", "B1", "=SUM(A1:A2)");
    set_cell(&addr, &id, OWNER, "Sheet1", "B2", "label");

    let (status, range) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Sheet1/range/A1:B2?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        range["values"],
        json!([
            [{ "kind": "number", "value": 1.0 }, { "kind": "number", "value": 3.0 }],
            [{ "kind": "number", "value": 2.0 }, { "kind": "text", "value": "label" }]
        ])
    );

    // A range over empty cells reads them as the core's Empty value.
    let (status, range) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Sheet1/range/C1:C2?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(range["values"], json!([[{ "kind": "empty" }], [{ "kind": "empty" }]]));

    // Unknown sheet is a typed 404.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Nope/range/A1:B2?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "sheet_not_found");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn viewer_cannot_edit() {
    let (addr, store) = start("sharing");
    let (_, wb) = create_workbook(&addr, OWNER, json!({}));
    let id = wb["id"].as_str().unwrap().to_string();
    set_cell(&addr, &id, OWNER, "Sheet1", "A1", "7");

    // A stranger (non-grantee) is 404 before and after grants exist.
    let (status, _) = get_cell(&addr, &id, OTHER_OWNER, "Sheet1", "A1");
    assert_eq!(status, 404);

    // Grant Viewer to the other owner: reads open up, writes 403.
    let (status, grant) = request(
        &addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/shares"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "grantee": OTHER_OWNER, "role": "Viewer" })),
    );
    assert_eq!(status, 201);
    assert_eq!(grant["workbook_id"], id);
    assert_eq!(grant["grantee"], OTHER_OWNER);
    assert_eq!(grant["role"], "Viewer");

    let (status, got) = get_cell(&addr, &id, OTHER_OWNER, "Sheet1", "A1");
    assert_eq!(status, 200);
    assert_eq!(got["computed"], json!({ "kind": "number", "value": 7.0 }));
    let (status, meta) = request(&addr, "GET", &format!("/api/v1/workbooks/{id}?owner={OTHER_OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(meta["access"], "Viewer");

    let (status, body) = set_cell(&addr, &id, OTHER_OWNER, "Sheet1", "A1", "99");
    assert_eq!(status, 403);
    assert_eq!(body["code"], "forbidden");
    // A Viewer may not add sheets or delete the workbook either.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/sheets"),
        Some(TOKEN),
        Some(&json!({ "owner": OTHER_OWNER, "name": "Nope" })),
    );
    assert_eq!(status, 403);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/workbooks/{id}?owner={OTHER_OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 403);
    // The failed writes changed nothing.
    let (_, got) = get_cell(&addr, &id, OWNER, "Sheet1", "A1");
    assert_eq!(got["computed"], json!({ "kind": "number", "value": 7.0 }));

    // Upgrading the grant to Editor opens editing — but not delete
    // or grant management (owner-only).
    let (status, grant) = request(
        &addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/shares"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "grantee": OTHER_OWNER, "role": "Editor" })),
    );
    assert_eq!(status, 201);
    assert_eq!(grant["role"], "Editor");
    let (status, c) = set_cell(&addr, &id, OTHER_OWNER, "Sheet1", "A1", "8");
    assert_eq!(status, 200);
    assert_eq!(c["computed"], json!({ "kind": "number", "value": 8.0 }));
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/workbooks/{id}?owner={OTHER_OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 403);

    // A grantee may not manage grants; a bad role is a typed 400.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/shares"),
        Some(TOKEN),
        Some(&json!({ "owner": OTHER_OWNER, "grantee": "user-third", "role": "Viewer" })),
    );
    assert_eq!(status, 403);
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/workbooks/{id}/shares"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "grantee": "user-third", "role": "Admin" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_role");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn csv_export_matches_computed_values() {
    let (addr, store) = start("csv");
    let (_, wb) = create_workbook(&addr, OWNER, json!({}));
    let id = wb["id"].as_str().unwrap().to_string();

    set_cell(&addr, &id, OWNER, "Sheet1", "A1", "2");
    set_cell(&addr, &id, OWNER, "Sheet1", "B1", "=A1*3");
    set_cell(&addr, &id, OWNER, "Sheet1", "A2", "Widget, Pro");

    // Computed values (6, not the formula source), RFC-4180 quoting
    // for the comma-bearing text, CRLF records including the last.
    let (status, csv) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Sheet1/export?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(csv, "2,6\r\n\"Widget, Pro\",\r\n");
    assert!(!csv.contains("A1*3"), "formula source must never leak into CSV");

    // A non-grantee cannot export (404); an unknown sheet is 404.
    let (status, _) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Sheet1/export?owner={OTHER_OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/workbooks/{id}/sheets/Nope/export?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unauthenticated_401() {
    let (addr, store) = start("unauth");
    let (_, wb) = create_workbook(&addr, OWNER, json!({}));
    let id = wb["id"].as_str().unwrap().to_string();
    for (method, path, body) in [
        ("POST", "/api/v1/workbooks".to_string(), Some(json!({ "title": "x" }))),
        ("GET", "/api/v1/workbooks".to_string(), None),
        ("GET", format!("/api/v1/workbooks/{id}"), None),
        ("DELETE", format!("/api/v1/workbooks/{id}"), None),
        ("POST", format!("/api/v1/workbooks/{id}/sheets"), Some(json!({ "name": "S2" }))),
        ("POST", format!("/api/v1/workbooks/{id}/shares"), Some(json!({ "grantee": OTHER_OWNER, "role": "Viewer" }))),
        ("GET", format!("/api/v1/workbooks/{id}/sheets/Sheet1/cells/A1"), None),
        ("POST", format!("/api/v1/workbooks/{id}/sheets/Sheet1/cells/A1"), Some(json!({ "input": "1" }))),
        ("GET", format!("/api/v1/workbooks/{id}/sheets/Sheet1/range/A1:B2"), None),
        ("GET", format!("/api/v1/workbooks/{id}/sheets/Sheet1/export"), None),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-sheets-service");
    let _ = std::fs::remove_file(&store);
}
