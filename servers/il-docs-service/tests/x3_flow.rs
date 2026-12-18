//! Row X-3 over real HTTP: comments (the core model exposed
//! faithfully) and track-changes-style suggestions (propose / list /
//! get / accept / reject + the suggested view), including the
//! honesty rules: proposing never mutates the document, a consumed
//! target conflicts instead of silently applying nothing, resolved
//! suggestions cannot be resolved again, pending suggestions never
//! leak into the clean exports, and comments + suggestions survive
//! a restart via the JSON store.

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
        "il-docs-x3-test-{}-{}.json",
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

fn share(addr: &str, doc: &str, grantee: &str, role: &str) {
    let (status, grant) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/documents/{doc}/shares"),
        Some(OWNER),
        Some(&json!({ "grantee_account_id": grantee, "role": role })),
    );
    assert!(status == 200 || status == 201, "share {grantee}: {status} {grant}");
}

fn insert_text_op(block: usize, offset: usize, text: &str, lamport: u64) -> Value {
    json!({
        "op": "insert_text", "block": block, "offset": offset,
        "text": text, "actor": "whoever", "lamport": lamport,
    })
}

fn delete_text_op(block: usize, offset: usize, len: usize, lamport: u64) -> Value {
    json!({
        "op": "delete_text", "block": block, "offset": offset,
        "len": len, "actor": "whoever", "lamport": lamport,
    })
}

fn doc_text(addr: &str, token: &str, doc: &str) -> (u64, String) {
    let (status, body) = jrequest(addr, "GET", &format!("/api/v1/documents/{doc}"), Some(token), None);
    assert_eq!(status, 200, "{body}");
    (
        body["revision"].as_u64().unwrap(),
        body["blocks"][0]["runs"][0]["text"].as_str().unwrap_or("").to_string(),
    )
}

#[test]
fn comments_crud_acl_and_anchor_rules() {
    let (addr, _store) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-c", "title": "C", "initial_text": "Hello world" }));
    share(&addr, "doc-c", "alice", "editor");
    share(&addr, "doc-c", "bob", "viewer");

    // No access at all: Bob-before-grant would be 404 — use a doc
    // Bob has no grant on to prove isolation for the new surface.
    create_doc(&addr, OWNER, json!({ "id": "doc-private", "title": "P", "initial_text": "x" }));
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-private/comments", Some(BOB), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-private/comments",
        Some(BOB),
        Some(&json!({ "block": 0, "text": "hi" })),
    );
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-private/suggestions", Some(BOB), None);
    assert_eq!(status, 404);
    // Unauthenticated is 401 on the new surface too.
    let (status, _) = jrequest(&addr, "GET", "/api/v1/documents/doc-c/comments", None, None);
    assert_eq!(status, 401);

    // A Viewer may comment (discussion is not a document write).
    // The range is stored as given — the core's best-effort anchor.
    let (status, comment) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-c/comments",
        Some(BOB),
        Some(&json!({ "block": 0, "range": [0, 5], "text": "check the greeting" })),
    );
    assert_eq!(status, 201, "{comment}");
    assert_eq!(comment["author"], "bob");
    assert_eq!(comment["block"], 0);
    assert_eq!(comment["range"], json!([0, 5]));
    assert_eq!(comment["resolved"], false);
    let cid = comment["id"].as_str().unwrap().to_string();

    // Anchoring to a nonexistent block is a typed 400.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-c/comments",
        Some(OWNER),
        Some(&json!({ "block": 42, "text": "nowhere" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "block_out_of_range");

    // Reply by the Editor; list + get round-trip.
    let (status, after) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/documents/doc-c/comments/{cid}/replies"),
        Some(ALICE),
        Some(&json!({ "text": "on it" })),
    );
    assert_eq!(status, 200, "{after}");
    assert_eq!(after["replies"].as_array().unwrap().len(), 1);
    assert_eq!(after["replies"][0]["author"], "alice");
    let (status, list) = jrequest(&addr, "GET", "/api/v1/documents/doc-c/comments", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(list["comments"].as_array().unwrap().len(), 1);
    let (status, got) = jrequest(&addr, "GET", &format!("/api/v1/documents/doc-c/comments/{cid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(got["text"], "check the greeting");
    let (status, body) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-c/comments/missing", Some(OWNER), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "comment_not_found");

    // A second Viewer-authored comment: Alice (not its author, but a
    // writer) may resolve it; Bob may not resolve Alice's comment —
    // first make Alice's comment and try Bob on it.
    let (status, c2) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-c/comments",
        Some(ALICE),
        Some(&json!({ "block": 0, "text": "alice note" })),
    );
    assert_eq!(status, 201);
    let cid2 = c2["id"].as_str().unwrap().to_string();
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/documents/doc-c/comments/{cid2}/resolve"),
        Some(BOB),
        None,
    );
    assert_eq!(status, 403);
    // The author (Bob, a Viewer) resolves his own comment.
    let (status, resolved) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/documents/doc-c/comments/{cid}/resolve"),
        Some(BOB),
        None,
    );
    assert_eq!(status, 200, "{resolved}");
    assert_eq!(resolved["resolved"], true);
    // And the Editor resolves hers.
    let (status, resolved2) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/documents/doc-c/comments/{cid2}/resolve"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(resolved2["resolved"], true);
}

#[test]
fn suggestion_propose_accept_transforms_and_attributes() {
    let (addr, _store) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-s", "title": "S", "initial_text": "Hello world" }));
    share(&addr, "doc-s", "alice", "editor");
    share(&addr, "doc-s", "bob", "viewer");

    // Alice (Editor) proposes an insert at offset 5 against
    // revision 1. Proposing must not mutate the document.
    let (status, proposal) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-s/suggestions",
        Some(ALICE),
        Some(&json!({ "base_revision": 1, "op": insert_text_op(0, 5, "Y", 1) })),
    );
    assert_eq!(status, 201, "{proposal}");
    assert_eq!(proposal["state"], "pending");
    assert_eq!(proposal["author"], "alice");
    assert_eq!(proposal["base_revision"], 1);
    assert_eq!(proposal["ops"][0]["actor"], "alice");
    let sid = proposal["id"].as_str().unwrap().to_string();
    assert_eq!(doc_text(&addr, OWNER, "doc-s"), (1, "Hello world".to_string()));

    // The pending insert does not leak into the clean exports.
    let (status, md) = request(&addr, "GET", "/api/v1/documents/doc-s/export/markdown", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(md, "Hello world\n");

    // A Viewer may read suggestions but may not propose/accept/reject.
    let (status, list) = jrequest(&addr, "GET", "/api/v1/documents/doc-s/suggestions", Some(BOB), None);
    assert_eq!(status, 200);
    assert_eq!(list["suggestions"].as_array().unwrap().len(), 1);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-s/suggestions",
        Some(BOB),
        Some(&json!({ "op": insert_text_op(0, 0, "no", 1) })),
    );
    assert_eq!(status, 403);
    let (status, _) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-s/suggestions/{sid}/accept"), Some(BOB), None);
    assert_eq!(status, 403);
    let (status, _) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-s/suggestions/{sid}/reject"), Some(BOB), None);
    assert_eq!(status, 403);

    // The owner edits the same spot directly (revision 2), then
    // accepts: the proposal is transformed against that edit. The
    // core's (lamport, actor) tie-break orders alice's Y before
    // owner-1's X at the same offset and lamport, deterministically.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-s/ops",
        Some(OWNER),
        Some(&json!({ "base_revision": 1, "op": insert_text_op(0, 5, "X", 1) })),
    );
    assert_eq!(status, 200, "{body}");
    let (status, accepted) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-s/suggestions/{sid}/accept"), Some(OWNER), None);
    assert_eq!(status, 200, "{accepted}");
    assert_eq!(accepted["revision"], 3);
    assert_eq!(accepted["applied"][0]["actor"], "owner-1");
    assert_eq!(accepted["applied"][0]["text"], "Y");
    assert_eq!(accepted["suggestion"]["state"], "accepted");
    assert_eq!(accepted["suggestion"]["author"], "alice");
    assert_eq!(accepted["suggestion"]["resolved_by"], "owner-1");
    assert_eq!(doc_text(&addr, OWNER, "doc-s"), (3, "HelloYX world".to_string()));

    // The accept is an ordinary logged op in the sync feed.
    let (status, feed) = jrequest(&addr, "GET", "/api/v1/documents/doc-s/ops?since=2", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(feed["ops"].as_array().unwrap().len(), 1);
    assert_eq!(feed["ops"][0]["text"], "Y");
    assert_eq!(feed["ops"][0]["actor"], "owner-1");

    // Double-accept: typed 409, nothing changes.
    let (status, body) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-s/suggestions/{sid}/accept"), Some(OWNER), None);
    assert_eq!(status, 409);
    assert_eq!(body["code"], "suggestion_already_resolved");
    assert_eq!(doc_text(&addr, OWNER, "doc-s"), (3, "HelloYX world".to_string()));
}

#[test]
fn suggestion_conflict_409_and_reject_flow() {
    let (addr, _store) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-x", "title": "X", "initial_text": "Hello world" }));
    share(&addr, "doc-x", "alice", "editor");

    // Alice proposes deleting "Hello"; the owner deletes it directly
    // first, consuming the suggestion's target.
    let (status, proposal) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-x/suggestions",
        Some(ALICE),
        Some(&json!({ "base_revision": 1, "op": delete_text_op(0, 0, 5, 1) })),
    );
    assert_eq!(status, 201, "{proposal}");
    let sid = proposal["id"].as_str().unwrap().to_string();
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-x/ops",
        Some(OWNER),
        Some(&json!({ "base_revision": 1, "op": delete_text_op(0, 0, 5, 9) })),
    );
    assert_eq!(status, 200);
    assert_eq!(doc_text(&addr, OWNER, "doc-x"), (2, " world".to_string()));

    // Accept: typed 409 suggestion_conflict — never a silent no-op
    // success — and the suggestion is now Conflicted.
    let (status, body) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-x/suggestions/{sid}/accept"), Some(OWNER), None);
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "suggestion_conflict");
    let (status, got) =
        jrequest(&addr, "GET", &format!("/api/v1/documents/doc-x/suggestions/{sid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(got["state"], "conflicted");
    assert!(got["conflict_reason"].is_string());
    assert_eq!(doc_text(&addr, OWNER, "doc-x"), (2, " world".to_string()));
    // Retrying the accept is already-resolved, not another conflict.
    let (status, body) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-x/suggestions/{sid}/accept"), Some(OWNER), None);
    assert_eq!(status, 409);
    assert_eq!(body["code"], "suggestion_already_resolved");

    // Reject flow: a fresh proposal rejected by its own author (an
    // Editor — self-resolution is allowed for writer roles) leaves
    // the document untouched and is terminal.
    let (status, proposal2) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-x/suggestions",
        Some(ALICE),
        Some(&json!({ "op": insert_text_op(0, 0, "Nope ", 2) })),
    );
    assert_eq!(status, 201, "{proposal2}");
    let sid2 = proposal2["id"].as_str().unwrap().to_string();
    // Default base_revision is the current revision.
    assert_eq!(proposal2["base_revision"], 2);
    let (status, rejected) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-x/suggestions/{sid2}/reject"), Some(ALICE), None);
    assert_eq!(status, 200, "{rejected}");
    assert_eq!(rejected["state"], "rejected");
    assert_eq!(rejected["resolved_by"], "alice");
    assert_eq!(doc_text(&addr, OWNER, "doc-x"), (2, " world".to_string()));
    let (status, body) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-x/suggestions/{sid2}/reject"), Some(OWNER), None);
    assert_eq!(status, 409);
    assert_eq!(body["code"], "suggestion_already_resolved");
    // Unknown suggestion id is a typed 404.
    let (status, body) =
        jrequest(&addr, "GET", "/api/v1/documents/doc-x/suggestions/nope", Some(OWNER), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "suggestion_not_found");
}

#[test]
fn suggested_view_marks_pending_and_export_stays_clean() {
    let (addr, _store) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-v", "title": "V", "initial_text": "Hello world" }));
    share(&addr, "doc-v", "alice", "editor");
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-v/suggestions",
        Some(ALICE),
        Some(&json!({ "op": insert_text_op(0, 5, " brave", 1) })),
    );
    assert_eq!(status, 201);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-v/suggestions",
        Some(ALICE),
        Some(&json!({ "op": delete_text_op(0, 6, 5, 2) })),
    );
    assert_eq!(status, 201);

    let (status, view) = jrequest(&addr, "GET", "/api/v1/documents/doc-v/suggested-view", Some(OWNER), None);
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["doc_id"], "doc-v");
    assert_eq!(view["revision"], 1);
    let segs = view["blocks"][0]["segments"].as_array().unwrap();
    assert!(segs.iter().any(|s| s["kind"] == "original" && s["text"].as_str().unwrap().contains("Hello")));
    assert!(segs.iter().any(|s| s["kind"] == "proposed_insert" && s["text"] == " brave"));
    assert!(segs.iter().any(|s| s["kind"] == "proposed_delete" && s["text"] == "world"));
    // Building the view changed nothing, and exports stay clean.
    assert_eq!(doc_text(&addr, OWNER, "doc-v"), (1, "Hello world".to_string()));
    let (status, md) = request(&addr, "GET", "/api/v1/documents/doc-v/export/markdown", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(md, "Hello world\n");
}

#[test]
fn comments_and_suggestions_survive_restart() {
    let (addr, store_path) = start_server();
    create_doc(&addr, OWNER, json!({ "id": "doc-p", "title": "P", "initial_text": "Hello world" }));
    share(&addr, "doc-p", "alice", "editor");
    let (status, comment) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-p/comments",
        Some(OWNER),
        Some(&json!({ "block": 0, "range": [6, 11], "text": "who is world" })),
    );
    assert_eq!(status, 201);
    let cid = comment["id"].as_str().unwrap().to_string();
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/documents/doc-p/comments/{cid}/replies"),
        Some(ALICE),
        Some(&json!({ "text": "everyone" })),
    );
    assert_eq!(status, 200);
    // One suggestion accepted before the restart, one left pending.
    let (status, p1) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-p/suggestions",
        Some(ALICE),
        Some(&json!({ "op": insert_text_op(0, 5, " brave", 1) })),
    );
    assert_eq!(status, 201);
    let sid1 = p1["id"].as_str().unwrap().to_string();
    let (status, _) =
        jrequest(&addr, "POST", &format!("/api/v1/documents/doc-p/suggestions/{sid1}/accept"), Some(OWNER), None);
    assert_eq!(status, 200);
    let (status, p2) = jrequest(
        &addr,
        "POST",
        "/api/v1/documents/doc-p/suggestions",
        Some(ALICE),
        Some(&json!({ "op": insert_text_op(0, 0, "Dear ", 2) })),
    );
    assert_eq!(status, 201);
    let sid2 = p2["id"].as_str().unwrap().to_string();

    // Second instance over the same store file: comment (with reply),
    // accepted suggestion (with attribution) and pending suggestion
    // are all restored exactly, and the document reflects the accept.
    let addr2 = restart_server(&store_path);
    assert_eq!(doc_text(&addr2, OWNER, "doc-p"), (2, "Hello brave world".to_string()));
    let (status, list) = jrequest(&addr2, "GET", "/api/v1/documents/doc-p/comments", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(list["comments"].as_array().unwrap().len(), 1);
    assert_eq!(list["comments"][0]["text"], "who is world");
    assert_eq!(list["comments"][0]["replies"].as_array().unwrap().len(), 1);
    let (status, list) = jrequest(&addr2, "GET", "/api/v1/documents/doc-p/suggestions", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(list["suggestions"].as_array().unwrap().len(), 2);
    let (status, got1) =
        jrequest(&addr2, "GET", &format!("/api/v1/documents/doc-p/suggestions/{sid1}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(got1["state"], "accepted");
    assert_eq!(got1["author"], "alice");
    assert_eq!(got1["resolved_by"], "owner-1");
    assert_eq!(got1["applied_ops"][0]["actor"], "owner-1");
    let (status, got2) =
        jrequest(&addr2, "GET", &format!("/api/v1/documents/doc-p/suggestions/{sid2}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(got2["state"], "pending");
    // The pending suggestion is still acceptable after the restart.
    let (status, accepted) =
        jrequest(&addr2, "POST", &format!("/api/v1/documents/doc-p/suggestions/{sid2}/accept"), Some(OWNER), None);
    assert_eq!(status, 200, "{accepted}");
    assert_eq!(doc_text(&addr2, OWNER, "doc-p"), (3, "Dear Hello brave world".to_string()));
}
