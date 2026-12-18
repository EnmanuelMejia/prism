//! End-to-end exercise of the Interstitium Docs API over real HTTP:
//! the real `il-docs-core` model behind the real service on a real
//! TCP socket, with the store on disk. Covers every behavior the
//! lane brief names, including the honesty rules: stale base
//! revisions conflict (409) instead of being silently merged, and
//! exports are the core's own renderings of only what the core
//! models.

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
        "il-docs-test-{}-{}.json",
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
            auth: ServiceAuth::new(
                &[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")],
                None,
            ),
        };
        il_docs_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

/// Raw HTTP request; returns (status, headers-lowercased, body text).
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

fn create_doc(addr: &str, token: &str, payload: Value) -> Value {
    let (status, resp) = jrequest(addr, "POST", "/api/v1/documents", Some(token), Some(&payload));
    assert_eq!(status, 201, "create: {resp}");
    resp
}

fn insert_text_op(block: usize, offset: usize, text: &str, lamport: u64) -> Value {
    json!({
        "op": "insert_text", "block": block, "offset": offset,
        "text": text, "actor": "whoever", "lamport": lamport,
    })
}

#[test]
fn unauthenticated_401() {
    let (addr, _store) = start_server();
    let (status, body) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["product"], "Interstitium Docs");
    assert_eq!(body["service"], "il-docs-service");

    let doc = create_doc(&addr, OWNER, json!({ "title": "Secret", "initial_text": "hidden" }));
    let id = doc["id"].as_str().unwrap().to_string();
    for (method, path) in [
        ("GET", "/api/v1/documents".to_string()),
        ("POST", "/api/v1/documents".to_string()),
        ("GET", format!("/api/v1/documents/{id}")),
        ("DELETE", format!("/api/v1/documents/{id}")),
        ("GET", format!("/api/v1/documents/{id}/ops")),
        ("POST", format!("/api/v1/documents/{id}/ops")),
        ("GET", format!("/api/v1/documents/{id}/export/text")),
        ("GET", format!("/api/v1/documents/{id}/shares")),
    ] {
        let (status, body) = jrequest(&addr, method, &path, None, None);
        assert_eq!(status, 401, "{method} {path}: {body}");
        assert_eq!(body["code"], "unauthorized");
        let (status, _) = jrequest(&addr, method, &path, Some("bogus-token"), None);
        assert_eq!(status, 401, "{method} {path} with bogus token");
    }
}

#[test]
fn create_get_list_isolation() {
    let (addr, _store) = start_server();
    let mine = create_doc(
        &addr,
        OWNER,
        json!({ "id": "doc-mine", "title": "Mine", "initial_text": "Hello world" }),
    );
    // Initial content went through the core as one InsertBlock op.
    assert_eq!(mine["revision"], 1);
    assert_eq!(mine["version"], 1);
    assert_eq!(mine["owner"], "owner-1");
    assert_eq!(mine["access"], "owner");
    assert_eq!(mine["blocks"][0]["kind"], "paragraph");
    assert_eq!(mine["blocks"][0]["runs"][0]["text"], "Hello world");

    create_doc(&addr, OWNER, json!({ "id": "doc-mine-2", "title": "Second" }));
    create_doc(&addr, ALICE, json!({ "id": "doc-alice", "title": "Alice doc" }));

    // Get round-trips the created state.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents/doc-mine", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["title"], "Mine");
    assert_eq!(body["revision"], 1);

    // Lists are per-account: each sees only their own (plus shares).
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents", Some(OWNER), None);
    assert_eq!(status, 200);
    let ids: Vec<&str> =
        body["documents"].as_array().unwrap().iter().map(|d| d["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["doc-mine", "doc-mine-2"]);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents", Some(ALICE), None);
    assert_eq!(status, 200);
    let ids: Vec<&str> =
        body["documents"].as_array().unwrap().iter().map(|d| d["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["doc-alice"]);

    // Alice cannot read, edit, export, share or delete the owner's
    // document — every attempt is a 404, as if it did not exist.
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-mine", Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-mine/ops",
        Some(ALICE),
        Some(&json!({ "base_revision": 1, "op": insert_text_op(0, 0, "x", 1) })),
    );
    assert_eq!(status, 404);
    let (status, _) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-mine/export/text", Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-mine/ops", Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "DELETE", "/api/v1/documents/doc-mine", Some(ALICE), None);
    assert_eq!(status, 404);

    // And the owner's document is untouched by all of the above.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents/doc-mine", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["revision"], 1);
}

#[test]
fn op_post_advances_revision_and_log_feeds_second_client() {
    let (addr, _store) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-sync", "title": "Sync", "initial_text": "Hello world" }));
    // Share Editor access to Alice: she is the second client.
    let (status, grant) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-sync/shares",
        Some(OWNER),
        Some(&json!({ "grantee_account_id": "alice", "role": "editor" })),
    );
    assert_eq!(status, 201, "{grant}");
    assert_eq!(grant["doc_id"], "doc-sync");
    assert_eq!(grant["role"], "editor");

    // Alice posts an insert at her base revision (1). The service
    // stamps her identity as the op's actor.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-sync/ops",
        Some(ALICE),
        Some(&json!({ "base_revision": 1, "op": insert_text_op(0, 5, " brave", 1) })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revision"], 2);
    assert_eq!(body["applied"][0]["actor"], "alice");

    // The document state advanced through the core.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents/doc-sync", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["revision"], 2);
    assert_eq!(body["blocks"][0]["runs"][0]["text"], "Hello brave world");

    // The op log since revision 1 is exactly Alice's op — the feed
    // the owner (as the other client) consumes to catch up.
    let (status, feed) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-sync/ops?since=1", Some(OWNER), None);
    assert_eq!(status, 200, "{feed}");
    assert_eq!(feed["current_revision"], 2);
    assert_eq!(feed["ops"].as_array().unwrap().len(), 1);
    assert_eq!(feed["entries"][0]["revision"], 2);
    assert_eq!(feed["entries"][0]["op"]["op"], "insert_text");
    assert_eq!(feed["entries"][0]["op"]["text"], " brave");

    // A second client replaying the full feed through the core from
    // the snapshot at revision 0 converges on the same state.
    let (status, snap0) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-sync/versions/0", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(snap0["blocks"].as_array().unwrap().len(), 0);
    let (status, full) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-sync/ops?since=0", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(full["ops"].as_array().unwrap().len(), 2);
    let mut replayed: Document = serde_json::from_value(snap0.clone()).unwrap();
    for op_value in full["ops"].as_array().unwrap() {
        let op: il_docs_core::Op = serde_json::from_value(op_value.clone()).unwrap();
        il_docs_core::apply(&mut replayed, &op).unwrap();
    }
    let (status, current) = jrequest(&addr, "GET", "/api/v1/documents/doc-sync", Some(OWNER), None);
    assert_eq!(status, 200);
    let current_doc: Document = serde_json::from_value(current).unwrap();
    assert_eq!(replayed.blocks, current_doc.blocks);
    assert_eq!(replayed.version, current_doc.version);

    // Snapshot at the current revision equals the live document.
    let (status, snap2) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-sync/versions/2", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(snap2["blocks"][0]["runs"][0]["text"], "Hello brave world");
    // Beyond the log is a typed 400.
    let (status, body) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-sync/versions/9", Some(OWNER), None);
    assert_eq!(status, 400);
    assert_eq!(body["code"], "version_out_of_range");

    // A malformed op is a typed core error, and changes nothing.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-sync/ops",
        Some(OWNER),
        Some(&json!({ "base_revision": 2, "op": insert_text_op(0, 999, "x", 2) })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "offset_out_of_range");
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents/doc-sync", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["revision"], 2);
}

#[test]
fn stale_base_revision_conflicts_409() {
    let (addr, _store) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-stale", "title": "Stale", "initial_text": "abc" }));
    // Advance to revision 2.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-stale/ops",
        Some(OWNER),
        Some(&json!({ "base_revision": 1, "op": insert_text_op(0, 3, "d", 1) })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["revision"], 2);

    // A second post at the now-stale base 1 conflicts — typed 409
    // carrying the current revision — and is NOT applied.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-stale/ops",
        Some(OWNER),
        Some(&json!({ "base_revision": 1, "op": insert_text_op(0, 3, "X", 2) })),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "revision_conflict");
    assert_eq!(body["current_revision"], 2);
    assert_eq!(body["base_revision"], 1);

    // A future base conflicts the same way.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-stale/ops",
        Some(OWNER),
        Some(&json!({ "base_revision": 99, "op": insert_text_op(0, 3, "X", 2) })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "revision_conflict");

    // State is exactly as the one accepted op left it.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents/doc-stale", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["revision"], 2);
    assert_eq!(body["blocks"][0]["runs"][0]["text"], "abcd");
}

#[test]
fn viewer_cannot_post_ops() {
    let (addr, _store) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-view", "title": "View", "initial_text": "read me" }));
    // Viewer grant (PascalCase role spelling is accepted too).
    let (status, grant) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-view/shares",
        Some(OWNER),
        Some(&json!({ "grantee_account_id": "bob", "role": "Viewer" })),
    );
    assert_eq!(status, 201, "{grant}");
    assert_eq!(grant["role"], "viewer");

    // Bob can read, consume the feed and export...
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents/doc-view", Some(BOB), None);
    assert_eq!(status, 200);
    assert_eq!(body["access"], "viewer");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-view/ops", Some(BOB), None);
    assert_eq!(status, 200);
    let (status, _, text) = request(&addr, "GET", "/api/v1/documents/doc-view/export/text", Some(BOB), None);
    assert_eq!(status, 200);
    assert!(text.contains("read me"));

    // ...but posting ops is 403, and so are owner-only actions.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-view/ops",
        Some(BOB),
        Some(&json!({ "base_revision": 1, "op": insert_text_op(0, 0, "nope", 1) })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden");
    let (status, _) = jrequest(&addr, "DELETE", "/api/v1/documents/doc-view", Some(BOB), None);
    assert_eq!(status, 403);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-view/shares",
        Some(BOB),
        Some(&json!({ "grantee_account_id": "alice", "role": "editor" })),
    );
    assert_eq!(status, 403);

    // The document is unchanged.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents/doc-view", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["revision"], 1);

    // Revoking the grant restores full 404 isolation for Bob.
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        "/api/v1/documents/doc-view/shares/bob",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revoked"], true);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-view", Some(BOB), None);
    assert_eq!(status, 404);
    // Revoking again is a typed 404.
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        "/api/v1/documents/doc-view/shares/bob",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "share_not_found");
}

#[test]
fn export_text_and_markdown_match_core_model() {
    let (addr, _store) = start_server();
    let created = create_doc(
        &addr,
        OWNER,
        json!({
            "id": "doc-export",
            "title": "Export me",
            "blocks": [
                { "kind": "heading", "level": 1, "runs": [{ "text": "Title" }] },
                { "kind": "paragraph", "runs": [
                    { "text": "Hello " },
                    { "text": "bold", "bold": true },
                    { "text": " and " },
                    { "text": "link", "link": "https://example.com" }
                ] },
                { "kind": "list", "ordered": false, "items": [[{ "text": "one" }], [{ "text": "two" }]] },
                { "kind": "code", "text": "fn main() {}" },
                { "kind": "quote", "runs": [{ "text": "wise words" }] }
            ]
        }),
    );
    assert_eq!(created["revision"], 5);

    // Markdown export is byte-for-byte the core's renderer over the
    // document the API returns.
    let (status, doc_json) = jrequest(&addr, "GET", "/api/v1/documents/doc-export", Some(OWNER), None);
    assert_eq!(status, 200);
    let doc: Document = serde_json::from_value(doc_json).unwrap();
    let (status, headers, md) =
        request(&addr, "GET", "/api/v1/documents/doc-export/export/markdown", Some(OWNER), None);
    assert_eq!(status, 200);
    assert!(headers.iter().any(|(k, v)| k == "content-type" && v.contains("text/markdown")));
    assert_eq!(md, il_docs_core::to_markdown(&doc));
    assert_eq!(
        md,
        "# Title\n\nHello **bold** and [link](https://example.com)\n\n- one\n- two\n\n```\nfn main() {}\n```\n\n> wise words\n"
    );

    // Plain text: formatting dropped, link target kept, same model.
    let (status, headers, text) =
        request(&addr, "GET", "/api/v1/documents/doc-export/export/text", Some(OWNER), None);
    assert_eq!(status, 200);
    assert!(headers.iter().any(|(k, v)| k == "content-type" && v.contains("text/plain")));
    assert_eq!(
        text,
        "Title\n\nHello bold and link (https://example.com)\n\n- one\n- two\n\nfn main() {}\n\nwise words\n"
    );

    // ?format= agrees with the path form; html is the core renderer;
    // an unknown format is a typed 400.
    let (status, _, md2) =
        request(&addr, "GET", "/api/v1/documents/doc-export/export?format=md", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(md2, md);
    let (status, _, html) =
        request(&addr, "GET", "/api/v1/documents/doc-export/export/html", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(html, il_docs_core::to_html(&doc));
    // (PDF was this test's unknown-format example until Lane
    // L-154 made it a real export format; `rtf` is still unknown.)
    let (status, body) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-export/export/rtf", Some(OWNER), None);
    assert_eq!(status, 400);
    assert_eq!(body["code"], "unsupported_format");
}

#[test]
fn delete_removes_from_list_and_get_404() {
    let (addr, _store) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-del", "title": "Doomed", "initial_text": "bye" }));
    create_doc(&addr, OWNER, json!({ "id": "doc-keep", "title": "Keeper" }));

    let (status, body) = jrequest(&addr, "DELETE", "/api/v1/documents/doc-del", Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["deleted"], "removed");

    // Gone: get, ops feed, export and a second delete are all 404,
    // and the list no longer contains it.
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-del", Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-del/ops", Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "DELETE", "/api/v1/documents/doc-del", Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/documents", Some(OWNER), None);
    assert_eq!(status, 200);
    let ids: Vec<&str> =
        body["documents"].as_array().unwrap().iter().map(|d| d["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["doc-keep"]);
}

#[test]
fn state_survives_restart_via_json_store() {
    let (addr, store_path) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-persist", "title": "Persist", "initial_text": "stored" }));
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-persist/shares",
        Some(OWNER),
        Some(&json!({ "grantee_account_id": "alice", "role": "editor" })),
    );
    assert_eq!(status, 201);
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-persist/ops",
        Some(ALICE),
        Some(&json!({ "base_revision": 1, "op": insert_text_op(0, 6, " well", 1) })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["revision"], 2);

    // Second instance over the same store file: document, op log
    // and share grant are all restored exactly.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener.local_addr().unwrap().to_string();
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = DocsConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None),
        };
        il_docs_service::serve(listener, &path_clone, config);
    });
    let (status, body) = jrequest(&addr2, "GET", "/api/v1/documents/doc-persist", Some(ALICE), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["access"], "editor");
    assert_eq!(body["revision"], 2);
    assert_eq!(body["blocks"][0]["runs"][0]["text"], "stored well");
    let (status, feed) =
        jrequest(&addr2, "GET", "/api/v1/documents/doc-persist/ops?since=0", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(feed["ops"].as_array().unwrap().len(), 2);
    let (status, shares) =
        jrequest(&addr2, "GET", "/api/v1/documents/doc-persist/shares", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(shares["shares"].as_array().unwrap().len(), 1);
    assert_eq!(shares["shares"][0]["grantee_account_id"], "alice");
}
