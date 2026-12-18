//! End-to-end exercise of the Interstitium Mail portal API over real
//! HTTP: the real `il-mail-core` model behind the real service on a
//! real TCP socket, with the store on disk. Covers every behavior the
//! lane brief names, including the send-honesty rule: a queued draft
//! reads `queued` in Outbox — never `sent` — because no transport
//! actor exists in this lane.

use il_mail_portal::{MailConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const T0: i64 = 1_763_395_200; // fixed fixture instant

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-mail-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = MailConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        il_mail_portal::serve(listener, &path_clone, config);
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
    extra_headers: &[(&str, &str)],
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
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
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
    let (status, _, text) = request(addr, method, path, token, body, &[]);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Seed a message into the caller's Inbox via the store endpoint.
fn seed(
    addr: &str,
    token: &str,
    id: &str,
    header_id: &str,
    subject: &str,
    date: i64,
    body: &str,
    extra: Value,
) -> Value {
    let mut payload = json!({
        "id": id,
        "folder_id": "inbox",
        "from": "alice@example.com",
        "to": ["bob@example.com"],
        "subject": subject,
        "date": date,
        "message_id_header": header_id,
        "body_text": body,
    });
    if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    let (status, resp) = jrequest(addr, "POST", "/api/v1/messages", Some(token), Some(&payload));
    assert_eq!(status, 201, "seed {id}: {resp}");
    resp
}

#[test]
fn unauthenticated_is_401_and_health_is_public() {
    let (addr, _store) = start_server();
    let (status, body) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["product"], "Interstitium Mail");
    assert_eq!(body["service"], "il-mail-portal");

    for path in [
        "/api/v1/folders",
        "/api/v1/messages",
        "/api/v1/threads",
        "/api/v1/search",
        "/api/v1/labels",
    ] {
        let (status, body) = jrequest(&addr, "GET", path, None, None);
        assert_eq!(status, 401, "{path}: {body}");
        assert_eq!(body["code"], "unauthorized");
        let (status, _) = jrequest(&addr, "GET", path, Some("bogus-token"), None);
        assert_eq!(status, 401, "{path} with bogus token");
    }
}

#[test]
fn folder_list_with_unread_counts_and_folder_paging() {
    let (addr, _store) = start_server();
    seed(&addr, OWNER, "f-1", "<f1@x>", "One", T0 + 300, "first", json!({}));
    seed(
        &addr,
        OWNER,
        "f-2",
        "<f2@x>",
        "Two",
        T0 + 200,
        "second",
        json!({ "flags": { "read": true, "starred": false, "answered": false } }),
    );
    seed(&addr, OWNER, "f-3", "<f3@x>", "Three", T0 + 100, "third", json!({}));

    let (status, body) = jrequest(&addr, "GET", "/api/v1/folders", Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    let folders = body["folders"].as_array().unwrap();
    // The seven core system folders.
    assert_eq!(folders.len(), 7);
    let inbox = folders.iter().find(|f| f["id"] == "inbox").unwrap();
    assert_eq!(inbox["message_count"], 3);
    assert_eq!(inbox["unread_count"], 2);
    assert!(inbox["size_bytes"].as_u64().unwrap() > 0);
    let drafts = folders.iter().find(|f| f["id"] == "drafts").unwrap();
    assert_eq!(drafts["message_count"], 0);
    assert_eq!(drafts["unread_count"], 0);

    // Paged, deterministic order (date desc): f-1, f-2 on page 1.
    let (status, body) = jrequest(
        &addr,
        "GET",
        "/api/v1/folders/inbox/messages?limit=2&offset=0",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["total"], 3);
    let ids: Vec<&str> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["f-1", "f-2"]);
    let (status, body) = jrequest(
        &addr,
        "GET",
        "/api/v1/folders/inbox/messages?limit=2&offset=2",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["messages"].as_array().unwrap().len(), 1);
    assert_eq!(body["messages"][0]["id"], "f-3");

    // Unknown folder is a typed 404.
    let (status, body) = jrequest(
        &addr,
        "GET",
        "/api/v1/folders/nope/messages",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "folder_not_found");
}

#[test]
fn message_read_with_etag_and_304() {
    let (addr, _store) = start_server();
    let seeded = seed(&addr, OWNER, "e-1", "<e1@x>", "ETag me", T0, "body here", json!({}));
    let etag = seeded["etag"].as_str().unwrap().to_string();
    assert_eq!(etag.len(), 64);

    let (status, body) = jrequest(&addr, "GET", "/api/v1/messages/e-1", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["subject"], "ETag me");
    assert_eq!(body["etag"], etag);

    // If-None-Match with the current ETag -> 304, empty body.
    let (status, _, text) = request(
        &addr,
        "GET",
        "/api/v1/messages/e-1",
        Some(OWNER),
        None,
        &[("If-None-Match", &etag)],
    );
    assert_eq!(status, 304);
    assert!(text.is_empty(), "304 body must be empty, got {text:?}");
    // Quoted form is accepted too.
    let quoted = format!("\"{etag}\"");
    let (status, _, _) = request(
        &addr,
        "GET",
        "/api/v1/messages/e-1",
        Some(OWNER),
        None,
        &[("If-None-Match", &quoted)],
    );
    assert_eq!(status, 304);
    // A stale ETag gets the full 200.
    let (status, _, _) = request(
        &addr,
        "GET",
        "/api/v1/messages/e-1",
        Some(OWNER),
        None,
        &[("If-None-Match", "deadbeef")],
    );
    assert_eq!(status, 200);

    // Changing a flag changes the ETag (core canonical bytes cover flags).
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/e-1/flags",
        Some(OWNER),
        Some(&json!({ "read": true })),
    );
    assert_eq!(status, 200);
    assert_ne!(body["etag"], etag);
}

#[test]
fn thread_view_groups_three_message_chain() {
    let (addr, _store) = start_server();
    seed(&addr, OWNER, "t-a", "<a@x>", "Plan", T0, "root body", json!({}));
    seed(
        &addr,
        OWNER,
        "t-b",
        "<b@x>",
        "Re: Plan",
        T0 + 100,
        "reply one",
        json!({ "in_reply_to": "<a@x>", "references": ["<a@x>"],
                "from": "bob@example.com", "to": ["alice@example.com"] }),
    );
    seed(
        &addr,
        OWNER,
        "t-c",
        "<c@x>",
        "Re: Plan",
        T0 + 200,
        "reply two",
        json!({ "in_reply_to": "<b@x>", "references": ["<a@x>", "<b@x>"] }),
    );
    // An unrelated message forms its own thread.
    seed(&addr, OWNER, "t-z", "<z@x>", "Other", T0 + 300, "alone", json!({}));

    let (status, body) = jrequest(&addr, "GET", "/api/v1/threads", Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["threads"].as_array().unwrap().len(), 2);

    // Thread view by member message: the whole chain, date ascending.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/threads/t-b", Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], "<a@x>");
    assert_eq!(body["summary"]["count"], 3);
    assert_eq!(body["summary"]["unread_count"], 3);
    let ids: Vec<&str> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["t-a", "t-b", "t-c"]);
    assert_eq!(body["messages"][2]["body_text"], "reply two");
}

#[test]
fn search_filters_unread_attachment_and_term() {
    let (addr, _store) = start_server();
    seed(
        &addr,
        OWNER,
        "s-1",
        "<s1@x>",
        "Invoice March",
        T0 + 300,
        "payment due soon",
        json!({ "attachments": [{ "name": "inv.pdf", "mime": "application/pdf",
                                   "size": 10, "blob_ref": "b1" }] }),
    );
    seed(
        &addr,
        OWNER,
        "s-2",
        "<s2@x>",
        "Invoice April",
        T0 + 200,
        "payment due later",
        json!({ "flags": { "read": true, "starred": false, "answered": false } }),
    );
    seed(&addr, OWNER, "s-3", "<s3@x>", "Lunch", T0 + 100, "sandwich payment", json!({}));

    // Term + unread + has_attachment combined: only s-1.
    let (status, body) = jrequest(
        &addr,
        "GET",
        "/api/v1/search?q=invoice&unread_only=true&has_attachment=true",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["messages"][0]["id"], "s-1");

    // Term alone, deterministic date-desc order.
    let (status, body) = jrequest(
        &addr,
        "GET",
        "/api/v1/search?q=payment",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["total"], 3);
    let ids: Vec<&str> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["s-1", "s-2", "s-3"]);

    // Folder filter narrows; unknown folder is a typed 404.
    let (status, body) = jrequest(
        &addr,
        "GET",
        "/api/v1/search?q=payment&folder_id=archive",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["total"], 0);
    let (status, body) = jrequest(
        &addr,
        "GET",
        "/api/v1/search?folder_id=nope",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "folder_not_found");
}

#[test]
fn draft_create_update_queue_and_validation() {
    let (addr, _store) = start_server();

    // Create a draft with no recipient yet.
    let (status, draft) = jrequest(
        &addr,
        "POST",
        "/api/v1/drafts",
        Some(OWNER),
        Some(&json!({
            "from": "owner@example.com",
            "subject": "Hello draft",
            "body_text": "first version",
            "date": T0,
        })),
    );
    assert_eq!(status, 201, "{draft}");
    let draft_id = draft["id"].as_str().unwrap().to_string();
    assert_eq!(draft["folder_id"], "drafts");
    assert_eq!(draft["send_status"], "draft");
    let etag1 = draft["etag"].as_str().unwrap().to_string();

    // Queueing now fails validation: no recipient -> typed 422.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/drafts/{draft_id}/queue"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["code"], "no_recipient");

    // Update without If-Match -> 400 etag_required; with a stale
    // ETag -> 412 etag_mismatch.
    let (status, _, body) = request(
        &addr,
        "PUT",
        &format!("/api/v1/drafts/{draft_id}"),
        Some(OWNER),
        Some(&json!({ "to": ["bob@example.com"] })),
        &[],
    );
    let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    assert_eq!(status, 400);
    assert_eq!(body["code"], "etag_required");
    let (status, _, body) = request(
        &addr,
        "PUT",
        &format!("/api/v1/drafts/{draft_id}"),
        Some(OWNER),
        Some(&json!({ "to": ["bob@example.com"] })),
        &[("If-Match", "stale-etag")],
    );
    let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    assert_eq!(status, 412);
    assert_eq!(body["code"], "etag_mismatch");

    // Update with the current ETag: recipient + body land, ETag moves.
    let (status, _, text) = request(
        &addr,
        "PUT",
        &format!("/api/v1/drafts/{draft_id}"),
        Some(OWNER),
        Some(&json!({ "to": ["bob@example.com"], "body_text": "second version" })),
        &[("If-Match", &etag1)],
    );
    assert_eq!(status, 200, "{text}");
    let updated: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(updated["to"][0], "bob@example.com");
    assert_eq!(updated["body_text"], "second version");
    assert_ne!(updated["etag"], etag1);

    // Queue: state is Queued in Outbox — and explicitly NOT sent.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/drafts/{draft_id}/queue"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["send_status"], "queued");
    assert_eq!(body["folder_id"], "outbox");

    // Re-read confirms the persisted state, still Queued, never Sent.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/messages/{draft_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["send_status"], "queued");

    // A queued message cannot be re-queued, and it is no longer a
    // draft (update is refused) — no API path leads to Sent.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/drafts/{draft_id}/queue"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "invalid_send_transition");
    let etag_now = body["etag"].clone();
    let _ = etag_now;
    let (_, current) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/messages/{draft_id}"),
        Some(OWNER),
        None,
    );
    let (status, _, body) = request(
        &addr,
        "PUT",
        &format!("/api/v1/drafts/{draft_id}"),
        Some(OWNER),
        Some(&json!({ "subject": "too late" })),
        &[("If-Match", current["etag"].as_str().unwrap())],
    );
    let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    assert_eq!(status, 409);
    assert_eq!(body["code"], "not_a_draft");
}

#[test]
fn label_and_flag_round_trip() {
    let (addr, _store) = start_server();
    seed(&addr, OWNER, "l-1", "<l1@x>", "Label me", T0, "body", json!({}));

    let (status, label) = jrequest(
        &addr,
        "POST",
        "/api/v1/labels",
        Some(OWNER),
        Some(&json!({ "name": "urgent" })),
    );
    assert_eq!(status, 201, "{label}");
    let label_id = label["id"].as_str().unwrap().to_string();
    // Duplicate label name (case-insensitive) is a typed 409.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/labels",
        Some(OWNER),
        Some(&json!({ "name": "URGENT" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "name_conflict");

    // Apply: the message gains the label and does NOT move (Q-5).
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/l-1/labels",
        Some(OWNER),
        Some(&json!({ "label_id": label_id })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["label_ids"][0], label_id);
    assert_eq!(body["folder_id"], "inbox");

    // Flags: partial update merges — set starred, read stays false;
    // then set read, starred survives.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/l-1/flags",
        Some(OWNER),
        Some(&json!({ "starred": true })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["flags"]["starred"], true);
    assert_eq!(body["flags"]["read"], false);
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/l-1/flags",
        Some(OWNER),
        Some(&json!({ "read": true, "answered": true })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["flags"]["read"], true);
    assert_eq!(body["flags"]["starred"], true);
    assert_eq!(body["flags"]["answered"], true);

    // Search by label finds it; removing the label empties the list.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/search?label_id={label_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["total"], 1);
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/messages/l-1/labels/{label_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["label_ids"].as_array().unwrap().len(), 0);
}

#[test]
fn move_to_trash_and_permanent_delete() {
    let (addr, _store) = start_server();
    seed(&addr, OWNER, "d-1", "<d1@x>", "Delete me", T0, "body", json!({}));

    // Move to Archive freely (messages move; folder definitions are
    // the immutable part, not messages).
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/d-1/move",
        Some(OWNER),
        Some(&json!({ "folder_id": "archive" })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["folder_id"], "archive");
    // Move into a nonexistent folder: typed 404.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/d-1/move",
        Some(OWNER),
        Some(&json!({ "folder_id": "nope" })),
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "folder_not_found");

    // First delete: moves to Trash, message still readable there.
    let (status, body) = jrequest(&addr, "DELETE", "/api/v1/messages/d-1", Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["deleted"], "trashed");
    let (status, body) = jrequest(&addr, "GET", "/api/v1/messages/d-1", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["folder_id"], "trash");

    // Second delete (from Trash): permanent. Then it's gone.
    let (status, body) = jrequest(&addr, "DELETE", "/api/v1/messages/d-1", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["deleted"], "permanent");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/messages/d-1", Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "DELETE", "/api/v1/messages/d-1", Some(OWNER), None);
    assert_eq!(status, 404);
}

#[test]
fn cross_account_isolation_is_404() {
    let (addr, _store) = start_server();
    seed(&addr, OWNER, "x-1", "<x1@x>", "Owner only", T0, "secret body", json!({}));
    let (status, label) = jrequest(
        &addr,
        "POST",
        "/api/v1/labels",
        Some(OWNER),
        Some(&json!({ "name": "owner-label" })),
    );
    assert_eq!(status, 201);
    let label_id = label["id"].as_str().unwrap().to_string();

    // Alice cannot read, move, flag, label, thread or delete it —
    // every attempt is a 404, exactly as if it did not exist.
    let (status, _) = jrequest(&addr, "GET", "/api/v1/messages/x-1", Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/x-1/move",
        Some(ALICE),
        Some(&json!({ "folder_id": "archive" })),
    );
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/x-1/flags",
        Some(ALICE),
        Some(&json!({ "read": true })),
    );
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/messages/x-1/labels",
        Some(ALICE),
        Some(&json!({ "label_id": label_id })),
    );
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/threads/x-1", Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "DELETE", "/api/v1/messages/x-1", Some(ALICE), None);
    assert_eq!(status, 404);

    // Her own views are empty of the owner's data.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/folders", Some(ALICE), None);
    assert_eq!(status, 200);
    let inbox = body["folders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "inbox")
        .unwrap()
        .clone();
    assert_eq!(inbox["message_count"], 0);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/search?q=secret", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["total"], 0);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/labels", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["labels"].as_array().unwrap().len(), 0);

    // And the owner's message is untouched by all of the above.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/messages/x-1", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["folder_id"], "inbox");
    assert_eq!(body["flags"]["read"], false);
}

#[test]
fn state_survives_restart_via_json_store() {
    let (addr, store_path) = start_server();
    seed(&addr, OWNER, "p-1", "<p1@x>", "Persist me", T0, "stored body", json!({}));
    let (status, draft) = jrequest(
        &addr,
        "POST",
        "/api/v1/drafts",
        Some(OWNER),
        Some(&json!({
            "from": "owner@example.com", "to": ["bob@example.com"],
            "subject": "Persisted draft", "body_text": "keep me", "date": T0,
        })),
    );
    assert_eq!(status, 201);
    let draft_id = draft["id"].as_str().unwrap().to_string();

    // Second instance over the same store file: ids are stable (the
    // core mailbox serializes directly), state is exact.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener.local_addr().unwrap().to_string();
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = MailConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        il_mail_portal::serve(listener, &path_clone, config);
    });
    let (status, body) = jrequest(&addr2, "GET", "/api/v1/messages/p-1", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["subject"], "Persist me");
    let (status, body) = jrequest(
        &addr2,
        "GET",
        &format!("/api/v1/messages/{draft_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["send_status"], "draft");
    assert_eq!(body["folder_id"], "drafts");
}
