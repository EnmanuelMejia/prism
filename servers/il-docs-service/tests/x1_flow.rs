//! Row X-1 (Lane L-131) over real HTTP: tables and reference-only
//! images in the docs block model, behind the real service. Covers
//! create → cell/structure ops → get → export round-trips, typed
//! rejection of ragged grids and bad cell coordinates, restart
//! persistence, the core's typed rejection of suggestions over
//! table content, and pre-lane (pre-table/image) document JSON
//! loading unchanged.

use il_docs_core::{Block, Document, Op};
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
        "il-docs-x1-test-{}-{}.json",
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

fn restart_server(store_path: &PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = DocsConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None),
        };
        il_docs_service::serve(listener, &path_clone, config);
    });
    addr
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

fn create_doc(addr: &str, token: &str, payload: Value) -> Value {
    let (status, resp) = jrequest(addr, "POST", "/api/v1/documents", Some(token), Some(&payload));
    assert_eq!(status, 201, "create: {resp}");
    resp
}

fn table_json() -> Value {
    json!({
        "kind": "table",
        "rows": [
            [[{ "text": "Name" }], [{ "text": "Score" }]],
            [[{ "text": "Ann" }], [{ "text": "10" }]],
            [[{ "text": "Bob" }], [{ "text": "20" }]]
        ]
    })
}

fn image_json() -> Value {
    json!({ "kind": "image", "reference": "blob:9", "alt": "nine", "width": 640 })
}

fn post_op(addr: &str, doc: &str, base: u64, op: Value) -> (u16, Value) {
    jrequest(
        addr,
        "POST",
        &format!("/api/v1/documents/{doc}/ops"),
        Some(OWNER),
        Some(&json!({ "base_revision": base, "op": op })),
    )
}

#[test]
fn pre_lane_document_loads_unchanged() {
    // A document serialized before tables/images existed: the block
    // enum's tagged serde shape means the old kinds load exactly,
    // with nothing defaulted or dropped. (This test lives in the
    // service crate because il-docs-core does not depend on
    // serde_json.)
    let json = r#"{
        "id": "old-1", "owner": "alice", "title": "Old",
        "blocks": [
            {"kind": "heading", "level": 2, "runs": [{"text": "Hi"}]},
            {"kind": "paragraph", "runs": [{"text": "body", "bold": true}]},
            {"kind": "list", "ordered": false, "items": [[{"text": "one"}]]},
            {"kind": "code", "text": "x = 1"},
            {"kind": "quote", "runs": [{"text": "q"}]}
        ],
        "created_at": 1700000000, "updated_at": 1700000000, "version": 3
    }"#;
    let doc: Document = serde_json::from_str(json).unwrap();
    assert_eq!(doc.blocks.len(), 5);
    assert_eq!(doc.version, 3);
    assert_eq!(
        il_docs_core::to_markdown(&doc),
        "## Hi\n\n**body**\n\n- one\n\n```\nx = 1\n```\n\n> q\n"
    );
    // An old op from a pre-lane log deserializes unchanged too.
    let op: Op = serde_json::from_str(
        r#"{"op": "insert_text", "block": 1, "offset": 0, "text": "x", "actor": "alice", "lamport": 1}"#,
    )
    .unwrap();
    assert!(matches!(op, Op::InsertText { block: 1, .. }));
    // A new-shape image without the optional dimension fields loads
    // with them absent; a table block round-trips exactly; and an
    // image block's serialized form carries no byte payload.
    let img: Block =
        serde_json::from_str(r#"{"kind": "image", "reference": "blob:9", "alt": "nine"}"#).unwrap();
    match img {
        Block::Image { width, height, .. } => {
            assert_eq!(width, None);
            assert_eq!(height, None);
        }
        other => panic!("unexpected {other:?}"),
    }
    let table: Block = serde_json::from_value(table_json()).unwrap();
    let round: Block = serde_json::from_str(&serde_json::to_string(&table).unwrap()).unwrap();
    assert_eq!(round, table);
    let img_full: Block = serde_json::from_value(image_json()).unwrap();
    let img_str = serde_json::to_string(&img_full).unwrap();
    assert!(img_str.contains("\"kind\":\"image\""), "{img_str}");
    assert!(!img_str.contains("bytes"), "{img_str}");
}

#[test]
fn table_and_image_round_trip_and_restart() {
    let (addr, store_path) = start_server();
    let created = create_doc(
        &addr,
        OWNER,
        json!({ "id": "doc-x1", "title": "X1", "blocks": [table_json(), image_json()] }),
    );
    // Both initial blocks went through the core as InsertBlock ops.
    assert_eq!(created["revision"], 2);
    assert_eq!(created["blocks"][0]["kind"], "table");
    assert_eq!(created["blocks"][1]["kind"], "image");
    assert_eq!(created["blocks"][1]["reference"], "blob:9");

    // Cell text op: actor is stamped server-side, revision advances.
    let (status, body) = post_op(
        &addr,
        "doc-x1",
        2,
        json!({ "op": "insert_cell_text", "block": 0, "row": 1, "col": 0, "offset": 3,
                "text": "a", "actor": "whoever", "lamport": 1 }),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revision"], 3);
    assert_eq!(body["applied"][0]["actor"], "owner-1");
    assert_eq!(body["applied"][0]["op"], "insert_cell_text");

    // Structure op: append a row.
    let (status, body) = post_op(
        &addr,
        "doc-x1",
        3,
        json!({ "op": "insert_table_row", "block": 0, "row": 3,
                "cells": [[{ "text": "Cy" }], [{ "text": "30" }]],
                "actor": "whoever", "lamport": 2 }),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revision"], 4);

    // Cell format op: bold the header cell.
    let (status, body) = post_op(
        &addr,
        "doc-x1",
        4,
        json!({ "op": "format_cell_range", "block": 0, "row": 0, "col": 0,
                "start": 0, "end": 4, "attrs": { "bold": true },
                "actor": "whoever", "lamport": 3 }),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revision"], 5);

    // Typed rejections change nothing: a ragged row insert is a 400
    // invalid_operation, a bad cell is a 400 cell_out_of_range, and
    // an empty image reference at create time is a 400 too.
    let (status, body) = post_op(
        &addr,
        "doc-x1",
        5,
        json!({ "op": "insert_table_row", "block": 0, "row": 1,
                "cells": [[{ "text": "only" }]], "actor": "whoever", "lamport": 4 }),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_operation");
    let (status, body) = post_op(
        &addr,
        "doc-x1",
        5,
        json!({ "op": "insert_cell_text", "block": 0, "row": 9, "col": 0, "offset": 0,
                "text": "x", "actor": "whoever", "lamport": 4 }),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "cell_out_of_range");
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents",
        Some(OWNER),
        Some(&json!({ "title": "Bad image", "blocks": [
            { "kind": "image", "reference": "", "alt": "x" }
        ] })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_operation");

    // Get + all three exports reflect the ops exactly.
    let (status, doc) = jrequest(&addr, "GET", "/api/v1/documents/doc-x1", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(doc["revision"], 5);
    assert_eq!(doc["blocks"][0]["rows"][1][0][0]["text"], "Anna");
    let (status, md) = request(&addr, "GET", "/api/v1/documents/doc-x1/export/markdown", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(
        md,
        "| **Name** | Score |\n| --- | --- |\n| Anna | 10 |\n| Bob | 20 |\n| Cy | 30 |\n\n![nine](blob:9)\n"
    );
    let (status, html) = request(&addr, "GET", "/api/v1/documents/doc-x1/export/html", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(
        html,
        "<table>\n<tr><th><strong>Name</strong></th><th>Score</th></tr>\n<tr><td>Anna</td><td>10</td></tr>\n<tr><td>Bob</td><td>20</td></tr>\n<tr><td>Cy</td><td>30</td></tr>\n</table>\n<img src=\"blob:9\" alt=\"nine\" width=\"640\">\n"
    );
    let (status, text) = request(&addr, "GET", "/api/v1/documents/doc-x1/export/text", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(text, "Name | Score\nAnna | 10\nBob | 20\nCy | 30\n\n[Image: nine (blob:9)]\n");

    // The snapshot at revision 2 replays to the pre-op state.
    let (status, snap) = jrequest(&addr, "GET", "/api/v1/documents/doc-x1/versions/2", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(snap["blocks"][0]["rows"][1][0][0]["text"], "Ann");
    assert_eq!(snap["blocks"][0]["rows"].as_array().unwrap().len(), 3);

    // Restart over the same store: document, op log and exports are
    // restored exactly (the rebuild replays the new ops too).
    let addr2 = restart_server(&store_path);
    let (status, doc2) = jrequest(&addr2, "GET", "/api/v1/documents/doc-x1", Some(OWNER), None);
    assert_eq!(status, 200, "{doc2}");
    assert_eq!(doc2["revision"], 5);
    assert_eq!(doc2["blocks"][0]["rows"][3][0][0]["text"], "Cy");
    assert_eq!(doc2["blocks"][1]["kind"], "image");
    let (status, feed) = jrequest(&addr2, "GET", "/api/v1/documents/doc-x1/ops?since=0", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(feed["ops"].as_array().unwrap().len(), 5);
    assert_eq!(feed["ops"][2]["op"], "insert_cell_text");
    let (status, md2) = request(&addr2, "GET", "/api/v1/documents/doc-x1/export/markdown", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(md2, md);
}

#[test]
fn suggestion_over_table_content_typed_400_whole_block_works() {
    let (addr, _store) = start_server();
    create_doc(
        &addr,
        OWNER,
        json!({ "id": "doc-sx", "title": "SX", "blocks": [
            { "kind": "paragraph", "runs": [{ "text": "intro" }] },
            table_json()
        ] }),
    );
    let (status, grant) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-sx/shares",
        Some(OWNER),
        Some(&json!({ "grantee_account_id": "alice", "role": "editor" })),
    );
    assert!(status == 200 || status == 201, "{grant}");

    // A suggestion carrying a cell op is rejected by the core at
    // propose time: typed 400 invalid_operation, nothing stored.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-sx/suggestions",
        Some(ALICE),
        Some(&json!({ "op": {
            "op": "insert_cell_text", "block": 1, "row": 0, "col": 0, "offset": 0,
            "text": "x", "actor": "whoever", "lamport": 1
        } })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_operation");
    let (status, list) = jrequest(&addr, "GET", "/api/v1/documents/doc-sx/suggestions", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(list["suggestions"].as_array().unwrap().len(), 0);

    // A whole-block suggestion (insert an image block) proposes,
    // renders in the suggested view as its content, and accepts.
    let (status, proposal) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-sx/suggestions",
        Some(ALICE),
        Some(&json!({ "op": {
            "op": "insert_block", "index": 2, "block": image_json(),
            "actor": "whoever", "lamport": 1
        } })),
    );
    assert_eq!(status, 201, "{proposal}");
    let sid = proposal["id"].as_str().unwrap().to_string();
    let (status, view) = jrequest(&addr, "GET", "/api/v1/documents/doc-sx/suggested-view", Some(OWNER), None);
    assert_eq!(status, 200, "{view}");
    let kinds: Vec<&str> = view["blocks"].as_array().unwrap().iter().map(|b| b["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, vec!["paragraph", "table", "image"]);
    let table_view = &view["blocks"][1];
    assert!(table_view["segments"].as_array().unwrap().iter().any(|s| s["kind"] == "original" && s["text"].as_str().unwrap().contains("Name")));
    let image_view = &view["blocks"][2];
    assert_eq!(image_view["inserted_by"], json!(sid));
    assert!(image_view["segments"].as_array().unwrap().iter().any(|s| s["kind"] == "proposed_insert" && s["text"] == "nine"));

    let (status, accepted) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-sx/suggestions/{sid}/accept"), Some(OWNER), None);
    assert_eq!(status, 200, "{accepted}");
    assert_eq!(accepted["revision"], 3);
    let (status, doc) = jrequest(&addr, "GET", "/api/v1/documents/doc-sx", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(doc["blocks"][2]["kind"], "image");
    assert_eq!(doc["blocks"][2]["reference"], "blob:9");
}
