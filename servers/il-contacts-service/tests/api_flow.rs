//! End-to-end exercise of the Interstitium Contacts API over real
//! HTTP: the real `il-contacts-core` model behind the real service
//! on a real TCP socket, with the store on disk. Covers every
//! behavior the lane brief names, including the honesty rules:
//! vCard output comes from the core serializer, trash/favorites are
//! service-level state (the core hard-deletes and has no favorite
//! field), and a bad card in an import batch is a typed per-card
//! error, never silent.

use il_contacts_service::{ContactsConfig, ServiceAuth};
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
        "il-contacts-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = ContactsConfig {
            auth: ServiceAuth::new(
                &[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")],
                None,
            ),
        };
        il_contacts_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

fn start_server_on(store_path: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let config = ContactsConfig {
            auth: ServiceAuth::new(
                &[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")],
                None,
            ),
        };
        il_contacts_service::serve(listener, &store_path, config);
    });
    addr
}

/// Raw request: returns (status, full raw response) so tests can
/// assert content types and non-JSON (vCard) bodies.
fn request_raw(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, raw)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
    let bytes = body.map(|b| b.to_string().into_bytes());
    let (status, raw) = request_raw(addr, method, path, token, &[], bytes.as_deref());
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

fn request_with_if_match(
    addr: &str,
    method: &str,
    path: &str,
    token: &str,
    if_match: &str,
    body: Option<&Value>,
) -> (u16, String) {
    let bytes = body.map(|b| b.to_string().into_bytes());
    let (status, raw) = request_raw(
        addr,
        method,
        path,
        Some(token),
        &[("If-Match", if_match)],
        bytes.as_deref(),
    );
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body_text)
}

fn create_book(addr: &str, token: &str, name: &str) -> Value {
    let (status, resp) =
        jrequest(addr, "POST", "/api/v1/books", Some(token), Some(&json!({ "name": name })));
    assert_eq!(status, 201, "create book: {resp}");
    resp
}

fn create_contact(addr: &str, token: &str, book_id: &str, payload: Value) -> Value {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/books/{book_id}/contacts"),
        Some(token),
        Some(&payload),
    );
    assert_eq!(status, 201, "create contact: {resp}");
    resp
}

fn share(addr: &str, book_id: &str, principal: &str, role: &str) -> Value {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/books/{book_id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": principal, "role": role })),
    );
    assert_eq!(status, 201, "share: {resp}");
    resp
}

/// The full-field contact payload the vCard tests lean on.
fn alice_payload() -> Value {
    json!({
        "fn_name": "Alice Example",
        "names": { "given": "Alice", "family": "Example", "additional": ["Marie"] },
        "org": "Interstitium Labs",
        "title": "Engineer",
        "emails": [
            { "kind": "work", "value": "alice@example.com" },
            { "kind": "home", "value": "alice@home.example" }
        ],
        "phones": [
            { "kind": "cell", "value": "+1 (407) 555-0100" },
            { "kind": "work", "value": "407-555-0101" }
        ],
        "addresses": [{
            "kind": "home", "extended": "Suite 5",
            "street": "1200 Example Ave, Apt 3", "locality": "Apopka",
            "region": "FL", "postal_code": "32712", "country": "USA"
        }],
        "urls": ["https://example.com/alice"],
        "birthday": "1990-05-17",
        "anniversary": "2015-06-20",
        "notes": "Line one\nSecond line",
        "groups": ["Friends", "Work"],
        "photo_ref": "garage://photos/alice-example.jpg"
    })
}

#[test]
fn book_crud_and_owner_isolation() {
    let (addr, _store) = start_server();
    let (status, body) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["product"], "Interstitium Contacts");
    assert_eq!(body["service"], "il-contacts-service");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/books", None, None);
    assert_eq!(status, 401);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/books", Some("bogus"), None);
    assert_eq!(status, 401);

    let book = create_book(&addr, OWNER, "Personal");
    let id = book["id"].as_str().unwrap().to_string();
    assert_eq!(book["owner"], "owner-1");
    assert_eq!(book["name"], "Personal");
    assert_eq!(book["access"], "owner");
    assert_eq!(book["role"], "owner");

    create_book(&addr, ALICE, "Alice book");

    // Get + list are owner-scoped.
    let (status, body) = jrequest(&addr, "GET", &format!("/api/v1/books/{id}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["name"], "Personal");
    let (status, body) = jrequest(&addr, "GET", "/api/v1/books", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["books"].as_array().unwrap().len(), 1);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/books", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["books"].as_array().unwrap().len(), 1);
    assert_eq!(body["books"][0]["name"], "Alice book");

    // Alice cannot see, update, share or delete the owner's book:
    // 404 isolation on every route, as if it did not exist.
    for (method, path) in [
        ("GET", format!("/api/v1/books/{id}")),
        ("PUT", format!("/api/v1/books/{id}")),
        ("DELETE", format!("/api/v1/books/{id}")),
        ("GET", format!("/api/v1/books/{id}/contacts")),
        ("GET", format!("/api/v1/books/{id}/shares")),
        ("GET", format!("/api/v1/books/{id}/groups")),
        ("GET", format!("/api/v1/books/{id}/search?q=x")),
        ("GET", format!("/api/v1/books/{id}/trash")),
        ("GET", format!("/api/v1/books/{id}/export")),
        ("GET", format!("/api/v1/books/{id}/export/vcf")),
    ] {
        let (status, _) =
            jrequest(&addr, method, &path, Some(ALICE), Some(&json!({ "name": "x" })));
        assert_eq!(status, 404, "{method} {path}");
    }

    // Invalid input is the core's typed error.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/books",
        Some(OWNER),
        Some(&json!({ "name": " padded " })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_name");

    // Update (owner) round-trips the name.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/books/{id}"),
        Some(OWNER),
        Some(&json!({ "name": "Work" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["name"], "Work");

    // Delete removes it (and its contacts): get/list are empty of it.
    let contact = create_contact(&addr, OWNER, &id, json!({ "fn_name": "Doomed" }));
    let cid = contact["id"].as_str().unwrap().to_string();
    let (status, body) = jrequest(&addr, "DELETE", &format!("/api/v1/books/{id}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["deleted"], "removed");
    let (status, _) = jrequest(&addr, "GET", &format!("/api/v1/books/{id}"), Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/books", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["books"].as_array().unwrap().len(), 0);
}

#[test]
fn book_sharing_view_vs_edit_enforced() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "Team");
    let id = book["id"].as_str().unwrap().to_string();

    // View grant for Alice, edit grant for Bob.
    let grant = share(&addr, &id, "alice", "view");
    assert_eq!(grant["principal"], "alice");
    assert_eq!(grant["role"], "viewer");
    assert_eq!(grant["access"], "view");
    let grant = share(&addr, &id, "bob", "edit");
    assert_eq!(grant["role"], "editor");
    assert_eq!(grant["access"], "edit");

    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/shares"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["shares"].as_array().unwrap().len(), 2);

    let contact = create_contact(&addr, OWNER, &id, alice_payload());
    let cid = contact["id"].as_str().unwrap().to_string();

    // Viewer: reads work (book, contacts, search, groups, export)...
    let (status, body) = jrequest(&addr, "GET", &format!("/api/v1/books/{id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["access"], "viewer");
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts"), Some(ALICE), None);
    assert_eq!(status, 200);
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/search?q=alice"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/export/vcf"), Some(ALICE), None);
    assert_eq!(status, 200);
    // ...but every write is 403: create/edit/trash contact, favorite,
    // import, book update/delete, and share management.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts"),
        Some(ALICE),
        Some(&json!({ "fn_name": "Nope" })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden");
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/books/{id}/contacts/{cid}"),
        Some(ALICE),
        Some(&json!({ "fn_name": "Nope" })),
    );
    assert_eq!(status, 403);
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(ALICE), None);
    assert_eq!(status, 403);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts/{cid}/favorite"),
        Some(ALICE),
        Some(&json!({ "favorite": true })),
    );
    assert_eq!(status, 403);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/import/vcf"),
        Some(ALICE),
        Some(&json!({ "vcf": "BEGIN:VCARD\nVERSION:4.0\nFN:X\nEND:VCARD\n" })),
    );
    assert_eq!(status, 403);
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/books/{id}"),
        Some(ALICE),
        Some(&json!({ "name": "Nope" })),
    );
    assert_eq!(status, 403);
    let (status, _) = jrequest(&addr, "DELETE", &format!("/api/v1/books/{id}"), Some(ALICE), None);
    assert_eq!(status, 403);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/shares"),
        Some(ALICE),
        Some(&json!({ "principal": "alice", "role": "editor" })),
    );
    assert_eq!(status, 403);

    // Editor: contact writes work, book update/delete do not.
    let bobs = create_contact(&addr, BOB, &id, json!({ "fn_name": "Bob Contact" }));
    let bob_cid = bobs["id"].as_str().unwrap().to_string();
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/books/{id}/contacts/{bob_cid}"),
        Some(BOB),
        Some(&json!({ "fn_name": "Bob Contact v2" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["fn_name"], "Bob Contact v2");
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/books/{id}"),
        Some(BOB),
        Some(&json!({ "name": "Nope" })),
    );
    assert_eq!(status, 403);
    let (status, _) = jrequest(&addr, "DELETE", &format!("/api/v1/books/{id}"), Some(BOB), None);
    assert_eq!(status, 403);

    // Granting Owner is refused (typed 400, the core's rule).
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": "alice", "role": "owner" })),
    );
    assert_eq!(status, 400, "{body}");

    // Revoking Alice restores full 404 isolation for her; Bob's edit
    // access is untouched.
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/books/{id}/shares/alice"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["revoked"], true);
    let (status, _) = jrequest(&addr, "GET", &format!("/api/v1/books/{id}"), Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "GET", &format!("/api/v1/books/{id}"), Some(BOB), None);
    assert_eq!(status, 200);
}

#[test]
fn contact_crud_with_etag_precondition() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "Main");
    let id = book["id"].as_str().unwrap().to_string();

    let contact = create_contact(&addr, OWNER, &id, alice_payload());
    let cid = contact["id"].as_str().unwrap().to_string();
    // The full K-2 field set round-trips through the core model.
    assert_eq!(contact["fn_name"], "Alice Example");
    assert_eq!(contact["names"]["given"], "Alice");
    assert_eq!(contact["names"]["family"], "Example");
    assert_eq!(contact["names"]["additional"][0], "Marie");
    assert_eq!(contact["org"], "Interstitium Labs");
    assert_eq!(contact["title"], "Engineer");
    assert_eq!(contact["emails"][0]["kind"], "work");
    assert_eq!(contact["emails"][0]["value"], "alice@example.com");
    assert_eq!(contact["phones"][0]["value"], "+1 (407) 555-0100");
    assert_eq!(contact["addresses"][0]["locality"], "Apopka");
    assert_eq!(contact["addresses"][0]["postal_code"], "32712");
    assert_eq!(contact["birthday"], "1990-05-17");
    assert_eq!(contact["anniversary"], "2015-06-20");
    assert_eq!(contact["groups"], json!(["Friends", "Work"]));
    assert_eq!(contact["photo_ref"], "garage://photos/alice-example.jpg");
    assert_eq!(contact["favorite"], false);
    assert_eq!(contact["trashed"], false);
    let etag = contact["etag"].as_str().unwrap().to_string();
    assert!(etag.starts_with('"') && etag.len() == 66, "quoted sha-256 etag: {etag}");

    // Read back: identical fields and a stable core ETag.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["etag"], etag);
    assert_eq!(body["created_at"], contact["created_at"]);

    // Core validation errors are typed: bad birthday, padded name.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts"),
        Some(OWNER),
        Some(&json!({ "fn_name": "Bad Day", "birthday": "May 17" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_birthday");
    // The anniversary is validated by the same core path: a bad one
    // is the parallel typed error.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts"),
        Some(OWNER),
        Some(&json!({ "fn_name": "Bad Ann", "anniversary": "June 20" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_anniversary");
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts"),
        Some(OWNER),
        Some(&json!({ "fn_name": " padded " })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_name");

    // Replace under a stale If-Match fails 412 and changes nothing;
    // under the current ETag it succeeds and rotates the ETag.
    let mut edited = alice_payload();
    edited["fn_name"] = json!("Alice Example-Mejia");
    let (status, body) = request_with_if_match(
        &addr,
        "PUT",
        &format!("/api/v1/books/{id}/contacts/{cid}"),
        OWNER,
        "\"stale\"",
        Some(&edited),
    );
    assert_eq!(status, 412, "{body}");
    assert!(body.contains("precondition_failed"));
    let (status, body) = request_with_if_match(
        &addr,
        "PUT",
        &format!("/api/v1/books/{id}/contacts/{cid}"),
        OWNER,
        &etag,
        Some(&edited),
    );
    assert_eq!(status, 200, "{body}");
    let updated: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(updated["fn_name"], "Alice Example-Mejia");
    assert_ne!(updated["etag"], etag);
    assert_eq!(updated["created_at"], contact["created_at"]);
    let etag2 = updated["etag"].as_str().unwrap().to_string();

    // Trash (DELETE) under the now-stale first ETag also fails 412;
    // under the current one it succeeds.
    let (status, _) = request_with_if_match(
        &addr,
        "DELETE",
        &format!("/api/v1/books/{id}/contacts/{cid}"),
        OWNER,
        &etag,
        None,
    );
    assert_eq!(status, 412);
    let (status, _) = request_with_if_match(
        &addr,
        "DELETE",
        &format!("/api/v1/books/{id}/contacts/{cid}"),
        OWNER,
        &etag2,
        None,
    );
    assert_eq!(status, 200);

    // A contact id from another book is a 404 in this book.
    let other = create_book(&addr, OWNER, "Other");
    let other_id = other["id"].as_str().unwrap().to_string();
    let stray = create_contact(&addr, OWNER, &other_id, json!({ "fn_name": "Stray" }));
    let stray_id = stray["id"].as_str().unwrap().to_string();
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/contacts/{stray_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn groups_labels_filter() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "Grouped");
    let id = book["id"].as_str().unwrap().to_string();
    create_contact(
        &addr,
        OWNER,
        &id,
        json!({ "fn_name": "Alice", "groups": ["Friends", "Work"] }),
    );
    create_contact(&addr, OWNER, &id, json!({ "fn_name": "Bob", "groups": ["Work"] }));
    create_contact(&addr, OWNER, &id, json!({ "fn_name": "Carol" }));

    // The group listing carries live counts, sorted by name.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/groups"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    let groups = body["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["name"], "Friends");
    assert_eq!(groups[0]["contact_count"], 1);
    assert_eq!(groups[1]["name"], "Work");
    assert_eq!(groups[1]["contact_count"], 2);

    // List filter by group (exact, case-insensitive).
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/contacts?group=work"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let names: Vec<&str> =
        body["contacts"].as_array().unwrap().iter().map(|c| c["fn_name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["Alice", "Bob"]);
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/contacts?group=Friends"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 1);
    // A partial group name matches nothing (exact-name rule).
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/contacts?group=Wor"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 0);
    // No filter = the whole book, in fn_name order.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 3);
}

#[test]
fn search_and_favorites() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "Searchable");
    let id = book["id"].as_str().unwrap().to_string();
    let alice = create_contact(
        &addr,
        OWNER,
        &id,
        json!({
            "fn_name": "Alice Example", "org": "Interstitium Labs",
            "emails": [{ "kind": "work", "value": "alice@example.com" }],
            "phones": [{ "kind": "cell", "value": "+1 407-555-0100" }],
            "groups": ["Friends"], "favorite": true
        }),
    );
    create_contact(
        &addr,
        OWNER,
        &id,
        json!({
            "fn_name": "Bob Builder", "org": "BuildCo",
            "emails": [{ "kind": "work", "value": "bob@build.example" }],
            "groups": ["Work"]
        }),
    );
    create_contact(
        &addr,
        OWNER,
        &id,
        json!({
            "fn_name": "Carol Smith", "org": "Interstitium Labs",
            "emails": [{ "kind": "work", "value": "alice@example.com" }],
            "groups": ["Friends", "Work"]
        }),
    );
    assert_eq!(alice["favorite"], true);

    let search = |path: &str| -> Value {
        let (status, body) = jrequest(&addr, "GET", path, Some(OWNER), None);
        assert_eq!(status, 200, "{body}");
        body
    };
    // Substring over name / org / email / phone, case-insensitive.
    // "alice" hits Alice (name + email) AND Carol (her email is
    // alice@example.com — the shared-email duplicate below).
    let body = search(&format!("/api/v1/books/{id}/search?q=alice"));
    assert_eq!(body["count"], 2);
    assert_eq!(body["contacts"][0]["fn_name"], "Alice Example");
    assert_eq!(body["contacts"][1]["fn_name"], "Carol Smith");
    let body = search(&format!("/api/v1/books/{id}/search?q=alice+example"));
    assert_eq!(body["count"], 1);
    assert_eq!(body["contacts"][0]["fn_name"], "Alice Example");
    let body = search(&format!("/api/v1/books/{id}/search?q=INTERSTITIUM"));
    assert_eq!(body["count"], 2);
    let body = search(&format!("/api/v1/books/{id}/search?q=bob@build"));
    assert_eq!(body["count"], 1);
    let body = search(&format!("/api/v1/books/{id}/search?q=555-0100"));
    assert_eq!(body["count"], 1);
    let body = search(&format!("/api/v1/books/{id}/search?q=zzz-no-match"));
    assert_eq!(body["count"], 0);
    // Empty query = whole book; group filter composes with the query.
    let body = search(&format!("/api/v1/books/{id}/search"));
    assert_eq!(body["count"], 3);
    let body = search(&format!("/api/v1/books/{id}/search?q=interstitium&group=Work"));
    assert_eq!(body["count"], 1);
    assert_eq!(body["contacts"][0]["fn_name"], "Carol Smith");

    // Favorites: filter in search and in list.
    let body = search(&format!("/api/v1/books/{id}/search?favorite=true"));
    assert_eq!(body["count"], 1);
    assert_eq!(body["contacts"][0]["fn_name"], "Alice Example");
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/contacts?favorite=false"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 2);
    // A bad favorite value is a typed 400, not a silent no-filter.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/search?favorite=yes"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");

    // Toggle a favorite on and off through the dedicated endpoint.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/search?q=bob"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let bob_id = body["contacts"][0]["id"].as_str().unwrap().to_string();
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts/{bob_id}/favorite"),
        Some(OWNER),
        Some(&json!({ "favorite": true })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["favorite"], true);
    let body = search(&format!("/api/v1/books/{id}/search?favorite=true"));
    assert_eq!(body["count"], 2);

    // Duplicate detection (report-only): Alice and Carol share an
    // email modulo nothing — the core normalization groups them.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/duplicates"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    let dups = body["duplicates"].as_array().unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0]["kind"], "email");
    assert_eq!(dups[0]["key"], "alice@example.com");
    assert_eq!(dups[0]["contact_ids"].as_array().unwrap().len(), 2);
    // Report-only: the book is untouched.
    let body = search(&format!("/api/v1/books/{id}/search"));
    assert_eq!(body["count"], 3);
}

#[test]
fn trash_and_restore_round_trip() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "Trashy");
    let id = book["id"].as_str().unwrap().to_string();
    let contact = create_contact(&addr, OWNER, &id, json!({ "fn_name": "Trash Me", "groups": ["Work"] }));
    let cid = contact["id"].as_str().unwrap().to_string();
    create_contact(&addr, OWNER, &id, json!({ "fn_name": "Keep Me" }));

    // DELETE moves to trash (service-level state; the core
    // hard-deletes, so this is not a core restore).
    let (status, body) =
        jrequest(&addr, "DELETE", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["deleted"], "trashed");
    assert_eq!(body["trashed"], true);
    assert_eq!(body["permanent"], false);
    assert_eq!(body["contact"]["trashed"], true);
    assert!(body["contact"]["trashed_at"].as_i64().unwrap() > 0);

    // Gone from every live view: get, list, search, groups, export.
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 1);
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/search?q=Trash"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["count"], 0);
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/groups"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["groups"].as_array().unwrap().len(), 0);
    let (status, raw) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/export/vcf"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 200);
    assert!(!raw.contains("Trash Me"), "trashed contact must not export: {raw}");

    // Present in the trash view.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/trash"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 1);
    assert_eq!(body["contacts"][0]["fn_name"], "Trash Me");

    // Trashing again is a 404 (already out of the live model), and a
    // live contact cannot be permanently deleted in one step.
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/search?q=Keep"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let keep_id = body["contacts"][0]["id"].as_str().unwrap().to_string();
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/books/{id}/contacts/{keep_id}/permanent"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "not_trashed");

    // Restore brings it back, fields and etag intact.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts/{cid}/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["fn_name"], "Trash Me");
    assert_eq!(body["trashed"], false);
    assert_eq!(body["etag"], contact["etag"]);
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/trash"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 0);
    // Restoring a live contact is a typed 409.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts/{cid}/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "not_trashed");

    // Trash again, then permanent delete: gone everywhere, restore
    // is a 404 afterwards.
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/books/{id}/contacts/{cid}/permanent"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["permanent"], true);
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/trash"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 0);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts/{cid}/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn vcard_export_import_round_trip() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "Cards");
    let id = book["id"].as_str().unwrap().to_string();
    let alice = create_contact(&addr, OWNER, &id, alice_payload());
    let cid = alice["id"].as_str().unwrap().to_string();
    create_contact(&addr, OWNER, &id, json!({ "fn_name": "Bob Plain" }));

    // Per-contact export: the core's real vCard, correct content type.
    let (status, raw) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/contacts/{cid}/vcard"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 200);
    assert!(raw.to_lowercase().contains("content-type: text/vcard"), "{raw}");
    let vcf = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap();
    assert!(vcf.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
    assert!(vcf.contains(&format!("UID:{cid}\r\n")));
    assert!(vcf.contains("FN:Alice Example\r\n"));
    assert!(vcf.contains("N:Example;Alice;Marie;;\r\n"));
    assert!(vcf.contains("EMAIL;TYPE=work:alice@example.com\r\n"));
    assert!(vcf.contains("BDAY:19900517\r\n"));
    assert!(vcf.contains("ANNIVERSARY:20150620\r\n"));
    assert!(vcf.contains("CATEGORIES:Friends,Work\r\n"));
    assert!(vcf.ends_with("END:VCARD\r\n"));

    // Per-book export carries both cards.
    let (status, raw) =
        request_raw(&addr, "GET", &format!("/api/v1/books/{id}/export/vcf"), Some(OWNER), &[], None);
    assert_eq!(status, 200);
    assert_eq!(raw.matches("BEGIN:VCARD").count(), 2);

    // Import Alice's card into a SECOND book: fields equal.
    let book2 = create_book(&addr, OWNER, "Imported");
    let id2 = book2["id"].as_str().unwrap().to_string();
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id2}/import/vcf"),
        Some(OWNER),
        Some(&json!({ "vcf": vcf })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["imported"], 1);
    assert_eq!(body["failed"], 0);
    assert_eq!(body["results"][0]["status"], "imported");
    assert_eq!(body["results"][0]["unknown_properties"], 0);
    let imported_id = body["results"][0]["contact_id"].as_str().unwrap().to_string();

    let (status, copy) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id2}/contacts/{imported_id}"), Some(OWNER), None);
    assert_eq!(status, 200, "{copy}");
    for field in [
        "fn_name", "names", "org", "title", "emails", "phones", "addresses", "urls", "birthday",
        "anniversary", "notes", "groups", "photo_ref",
    ] {
        assert_eq!(copy[field], alice[field], "field {field} must survive the round trip");
    }
    // The imported copy re-exports to the identical canonical card
    // when its id matches the source UID (fresh book, UID was free).
    if imported_id == cid {
        let (status, raw2) = request_raw(
            &addr,
            "GET",
            &format!("/api/v1/books/{id2}/contacts/{imported_id}/vcard"),
            Some(OWNER),
            &[],
            None,
        );
        assert_eq!(status, 200);
        let vcf2 = raw2.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap();
        assert_eq!(vcf2, vcf);
    }
    // The source book is untouched by the import (K-8 posture:
    // books never merge implicitly).
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 2);

    // JSON export shape; CSV export/import are REAL now (the typed
    // 501s are gone — full CSV coverage lives in
    // `csv_export_import_round_trip_and_access` below).
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/export"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["format"], "json");
    assert_eq!(body["contacts"].as_array().unwrap().len(), 2);
    let (status, raw) =
        request_raw(&addr, "GET", &format!("/api/v1/books/{id}/export/csv"), Some(OWNER), &[], None);
    assert_eq!(status, 200);
    assert_ne!(status, 501);
    assert!(raw.to_lowercase().contains("content-type: text/csv"), "{raw}");
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/import/csv"),
        Some(OWNER),
        Some(&json!({ "csv": "Display Name,Email 1\r\nCsv Person,csv@example.com\r\n" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_ne!(status, 501);
    assert_eq!(body["imported"], 1);
}

#[test]
fn vcard_import_bad_card_typed_error_not_silent() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "Batch");
    let id = book["id"].as_str().unwrap().to_string();

    // Good, bad (no FN — the core's MissingFn), good, bad (version
    // 2.1 — UnsupportedVersion). Raw-stream body form.
    let stream = concat!(
        "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Good One\r\nEMAIL;TYPE=work:good@example.com\r\nEND:VCARD\r\n",
        "BEGIN:VCARD\r\nVERSION:4.0\r\nEMAIL;TYPE=work:nofn@example.com\r\nEND:VCARD\r\n",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Good Two\r\nTEL;CELL:+1 407-555-0199\r\nEND:VCARD\r\n",
        "BEGIN:VCARD\r\nVERSION:2.1\r\nFN:Old Timer\r\nEND:VCARD\r\n",
    );
    let (status, raw) = request_raw(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/import/vcf"),
        Some(OWNER),
        &[("Content-Type", "text/vcard")],
        Some(stream.as_bytes()),
    );
    assert_eq!(status, 200, "{raw}");
    let body: Value =
        serde_json::from_str(raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap()).unwrap();
    // The batch does not fail wholesale, and the bad cards do not
    // vanish silently: per-card typed results, in order.
    assert_eq!(body["total"], 4);
    assert_eq!(body["imported"], 2);
    assert_eq!(body["failed"], 2);
    let results = body["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "imported");
    assert_eq!(results[1]["status"], "error");
    assert_eq!(results[1]["code"], "missing_fn");
    assert!(results[1]["error"].as_str().unwrap().contains("FN"));
    assert_eq!(results[2]["status"], "imported");
    assert_eq!(results[3]["status"], "error");
    assert_eq!(results[3]["code"], "unsupported_version");

    // Exactly the two good cards landed.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts"), Some(OWNER), None);
    assert_eq!(status, 200);
    let names: Vec<&str> =
        body["contacts"].as_array().unwrap().iter().map(|c| c["fn_name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["Good One", "Good Two"]);

    // A stream with no card at all is one reported failure, not a
    // silent zero.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/import/vcf"),
        Some(OWNER),
        Some(&json!({ "vcf": "this is not a vcard" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imported"], 0);
    assert_eq!(body["failed"], 1);
    assert_eq!(body["results"][0]["code"], "missing_begin");
    // An empty import is a typed 400.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/import/vcf"),
        Some(OWNER),
        Some(&json!({ "vcf": "  " })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "empty_import");
}

#[test]
fn state_survives_restart_rebuild() {
    let (addr, store_path) = start_server();
    let book = create_book(&addr, OWNER, "Persist");
    let id = book["id"].as_str().unwrap().to_string();
    share(&addr, &id, "alice", "editor");
    let mut payload = alice_payload();
    payload["favorite"] = json!(true);
    let contact = create_contact(&addr, OWNER, &id, payload);
    let cid = contact["id"].as_str().unwrap().to_string();
    let trashed = create_contact(&addr, OWNER, &id, json!({ "fn_name": "Gone Soon" }));
    let tid = trashed["id"].as_str().unwrap().to_string();
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/books/{id}/contacts/{tid}"), Some(OWNER), None);
    assert_eq!(status, 200);

    // Second instance over the same store file: book, share grant,
    // contact fields, favorite flag, etag and trash state rebuild.
    let addr2 = start_server_on(store_path);
    let (status, body) = jrequest(&addr2, "GET", &format!("/api/v1/books/{id}"), Some(ALICE), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["access"], "editor");
    assert_eq!(body["name"], "Persist");
    let (status, body) =
        jrequest(&addr2, "GET", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["fn_name"], "Alice Example");
    assert_eq!(body["etag"], contact["etag"]);
    assert_eq!(body["favorite"], true);
    assert_eq!(body["groups"], json!(["Friends", "Work"]));
    let (status, body) =
        jrequest(&addr2, "GET", &format!("/api/v1/books/{id}/shares"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["shares"].as_array().unwrap().len(), 1);
    assert_eq!(body["shares"][0]["principal"], "alice");
    // Trash state survived too — and the trashed contact can be
    // restored by the rebuilt instance.
    let (status, body) =
        jrequest(&addr2, "GET", &format!("/api/v1/books/{id}/trash"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 1);
    assert_eq!(body["contacts"][0]["id"], tid);
    let (status, body) = jrequest(
        &addr2,
        "POST",
        &format!("/api/v1/books/{id}/contacts/{tid}/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["fn_name"], "Gone Soon");
    // vCard export still comes from the rebuilt state.
    let (status, raw) = request_raw(
        &addr2,
        "GET",
        &format!("/api/v1/books/{id}/contacts/{cid}/vcard"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 200);
    assert!(raw.contains("FN:Alice Example"));
}

#[test]
fn contact_merge_trash_recovery_and_access() {
    let (addr, store_path) = start_server();
    let book = create_book(&addr, OWNER, "MergeBook");
    let id = book["id"].as_str().unwrap().to_string();
    let target = create_contact(
        &addr,
        OWNER,
        &id,
        json!({
            "fn_name": "Alice Target", "org": "Target Org",
            "emails": [{ "kind": "work", "value": "Alice@Example.com" }],
            "notes": "Target note", "groups": ["Friends"]
        }),
    );
    let target_id = target["id"].as_str().unwrap().to_string();
    let source = create_contact(
        &addr,
        OWNER,
        &id,
        json!({
            "fn_name": "Alice Source", "title": "Engineer",
            "emails": [
                { "kind": "home", "value": "alice@example.com" },
                { "kind": "work", "value": "novel@example.com" }
            ],
            "notes": "Source note", "groups": ["Work"]
        }),
    );
    let source_id = source["id"].as_str().unwrap().to_string();
    let merge_path = format!("/api/v1/books/{id}/contacts/{target_id}/merge");
    let merge_body = json!({ "source_id": source_id });

    // Before the merge, the duplicate report pairs the two.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/duplicates"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["duplicates"].as_array().unwrap().len(), 1);

    // Access matrix matches contact writes: no token 401, a
    // stranger (Bob, no grant yet) 404 isolation, a Viewer 403.
    let (status, _) = jrequest(&addr, "POST", &merge_path, None, Some(&merge_body));
    assert_eq!(status, 401);
    let (status, _) = jrequest(&addr, "POST", &merge_path, Some(BOB), Some(&merge_body));
    assert_eq!(status, 404);
    share(&addr, &id, "alice", "view");
    let (status, body) = jrequest(&addr, "POST", &merge_path, Some(ALICE), Some(&merge_body));
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden");
    share(&addr, &id, "bob", "edit");

    // Self-merge and cross-book merge are the core's typed errors,
    // and both contacts stay intact.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &merge_path,
        Some(OWNER),
        Some(&json!({ "source_id": target_id })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "self_merge");
    let book2 = create_book(&addr, OWNER, "OtherBook");
    let id2 = book2["id"].as_str().unwrap().to_string();
    let stray = create_contact(&addr, OWNER, &id2, json!({ "fn_name": "Stray" }));
    let stray_id = stray["id"].as_str().unwrap().to_string();
    let (status, body) = jrequest(
        &addr,
        "POST",
        &merge_path,
        Some(OWNER),
        Some(&json!({ "source_id": stray_id })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "cross_book_merge");
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts/{target_id}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["emails"].as_array().unwrap().len(), 1);
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id2}/contacts/{stray_id}"), Some(OWNER), None);
    assert_eq!(status, 200);

    // An Editor performs the merge: 200 with the merged contact and
    // the core's per-field report.
    let (status, body) = jrequest(&addr, "POST", &merge_path, Some(BOB), Some(&merge_body));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["source_trashed"], true);
    let merged = &body["contact"];
    assert_eq!(merged["id"], target_id);
    assert_eq!(merged["fn_name"], "Alice Target");
    assert_eq!(merged["org"], "Target Org");
    assert_eq!(merged["title"], "Engineer");
    assert_eq!(merged["emails"].as_array().unwrap().len(), 2);
    assert_eq!(merged["emails"][0]["value"], "Alice@Example.com");
    assert_eq!(merged["emails"][1]["value"], "novel@example.com");
    assert_eq!(merged["notes"], "Target note\n\n---\n\nSource note");
    assert_eq!(merged["groups"], json!(["Friends", "Work"]));
    assert_eq!(body["report"]["emails_added"], 1);
    assert_eq!(body["report"]["groups_added"], 1);
    assert_eq!(body["report"]["notes_combined"], true);
    assert!(body["report"]["fields_filled"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "title"));

    // The source is out of the live views, and the duplicate report
    // no longer pairs it with the target.
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts/{source_id}"), Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/duplicates"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["duplicates"].as_array().unwrap().len(), 0);

    // Recoverability: the source sits in the trash with its
    // PRE-MERGE fields, and the existing restore endpoint brings it
    // back under its own id (the target keeps the merged fields).
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/trash"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 1);
    assert_eq!(body["contacts"][0]["id"], source_id);
    assert_eq!(body["contacts"][0]["fn_name"], "Alice Source");
    assert_eq!(body["contacts"][0]["emails"].as_array().unwrap().len(), 2);

    // Discoverability: the persisted merge log names the pair, the
    // actor and the report.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/merges"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["merges"].as_array().unwrap().len(), 1);
    assert_eq!(body["merges"][0]["source_id"], source_id);
    assert_eq!(body["merges"][0]["target_id"], target_id);
    assert_eq!(body["merges"][0]["actor"], "bob");
    assert_eq!(body["merges"][0]["report"]["emails_added"], 1);

    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/contacts/{source_id}/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["fn_name"], "Alice Source");
    assert_eq!(body["emails"].as_array().unwrap().len(), 2);
    // The target still holds the merged record after the restore.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts/{target_id}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["emails"].as_array().unwrap().len(), 2);
    assert_eq!(body["title"], "Engineer");

    // The merge log survives a restart (a second instance over the
    // same store file still reads it back).
    let addr2 = start_server_on(store_path);
    let (status, body) =
        jrequest(&addr2, "GET", &format!("/api/v1/books/{id}/merges"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["merges"].as_array().unwrap().len(), 1);
    assert_eq!(body["merges"][0]["source_id"], source_id);
}

#[test]
fn csv_export_import_round_trip_and_access() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "CsvBook");
    let id = book["id"].as_str().unwrap().to_string();
    let alice = create_contact(&addr, OWNER, &id, alice_payload());
    create_contact(&addr, OWNER, &id, json!({ "fn_name": "Bob Plain" }));

    // No access at all (Alice holds no grant yet): both directions
    // are the same 404 isolation the vCard endpoints give — the
    // book is indistinguishable from nonexistent. No token is 401.
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/export/csv"), Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/import/csv"),
        Some(ALICE),
        Some(&json!({ "csv": "Display Name\r\nNope\r\n" })),
    );
    assert_eq!(status, 404);
    let (status, _) =
        request_raw(&addr, "GET", &format!("/api/v1/books/{id}/export/csv"), None, &[], None);
    assert_eq!(status, 401);

    // Export: 200 (never 501), text/csv, and byte-for-byte the
    // core codec's output for this book — the fixed header for the
    // set's maxima (1 additional name, 2 emails, 2 phones,
    // 1 address, 1 url, 2 groups), CRLF rows, RFC 4180 quoting.
    let (status, raw) =
        request_raw(&addr, "GET", &format!("/api/v1/books/{id}/export/csv"), Some(OWNER), &[], None);
    assert_eq!(status, 200);
    assert_ne!(status, 501);
    assert!(raw.to_lowercase().contains("content-type: text/csv"), "{raw}");
    let csv = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap();
    let header = concat!(
        "Display Name,Given Name,Family Name,Additional Name 1,Organization,Title,",
        "Email 1,Email 1 Type,Email 2,Email 2 Type,Phone 1,Phone 1 Type,Phone 2,Phone 2 Type,",
        "Address 1 Type,Address 1 PO Box,Address 1 Extended,Address 1 Street,",
        "Address 1 Locality,Address 1 Region,Address 1 Postal Code,Address 1 Country,",
        "URL 1,Birthday,Anniversary,Notes,Group 1,Group 2,Photo Ref\r\n",
    );
    let alice_row = concat!(
        "Alice Example,Alice,Example,Marie,Interstitium Labs,Engineer,",
        "alice@example.com,work,alice@home.example,home,",
        "+1 (407) 555-0100,cell,407-555-0101,work,",
        "home,,Suite 5,\"1200 Example Ave, Apt 3\",Apopka,FL,32712,USA,",
        "https://example.com/alice,1990-05-17,2015-06-20,\"Line one\nSecond line\",",
        "Friends,Work,garage://photos/alice-example.jpg\r\n",
    );
    let bob_fields: Vec<&str> = vec![
        "Bob Plain", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
        "", "", "", "", "", "", "", "", "",
    ];
    assert_eq!(bob_fields.len(), 29);
    let expected = format!("{header}{alice_row}{}\r\n", bob_fields.join(","));
    assert_eq!(csv, expected);
    // The ?format=csv spelling of the export route agrees.
    let (status, raw2) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/export?format=csv"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(raw2.split_once("\r\n\r\n").map(|(_, b)| b), Some(expected.as_str()));

    // Import the exported bytes (raw-body form) into a second book:
    // the report says both rows imported, nothing rejected or
    // unmapped, and the contacts' mapped fields equal the source's.
    let book2 = create_book(&addr, OWNER, "CsvImported");
    let id2 = book2["id"].as_str().unwrap().to_string();
    let (status, raw) = request_raw(
        &addr,
        "POST",
        &format!("/api/v1/books/{id2}/import/csv"),
        Some(OWNER),
        &[("Content-Type", "text/csv")],
        Some(csv.as_bytes()),
    );
    assert_eq!(status, 200, "{raw}");
    assert_ne!(status, 501);
    let body: Value =
        serde_json::from_str(raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap()).unwrap();
    assert_eq!(body["total"], 2);
    assert_eq!(body["imported"], 2);
    assert_eq!(body["failed"], 0);
    assert_eq!(body["unmapped_columns"], json!([]));
    assert_eq!(body["rejected"], json!([]));
    assert_eq!(body["results"][0]["status"], "imported");
    assert_eq!(body["results"][0]["row"], 1);
    let imported_id = body["results"][0]["contact_id"].as_str().unwrap().to_string();
    let (status, copy) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{id2}/contacts/{imported_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{copy}");
    for field in [
        "fn_name", "names", "org", "title", "emails", "phones", "addresses", "urls", "birthday",
        "anniversary", "notes", "groups", "photo_ref",
    ] {
        assert_eq!(copy[field], alice[field], "field {field} must survive the CSV round trip");
    }
    // CSV carries no identity: the import minted a fresh id.
    assert_ne!(imported_id, alice["id"].as_str().unwrap());

    // Import report honesty (JSON body form): an unknown column is
    // reported unmapped, a bad-birthday row is rejected with its
    // typed code, and the good sibling row still imports.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id2}/import/csv"),
        Some(OWNER),
        Some(&json!({ "csv": "Display Name,Birthday,Mystery\r\nOk Row,1990-01-01,x\r\nBad Row,May 17,y\r\n" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total"], 2);
    assert_eq!(body["imported"], 1);
    assert_eq!(body["failed"], 1);
    assert_eq!(body["unmapped_columns"], json!(["Mystery"]));
    assert_eq!(body["rejected"][0]["row"], 2);
    assert_eq!(body["rejected"][0]["code"], "invalid_birthday");
    let results = body["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "imported");
    assert_eq!(results[1]["status"], "error");
    assert_eq!(results[1]["code"], "invalid_birthday");
    // A CSV with no name column at all is a typed 400, and an empty
    // import is the same typed 400 the vCard import gives.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id2}/import/csv"),
        Some(OWNER),
        Some(&json!({ "csv": "Email 1\r\na@example.com\r\n" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "missing_name_column");
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id2}/import/csv"),
        Some(OWNER),
        Some(&json!({ "csv": "  " })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "empty_import");

    // Access matches the vCard endpoints exactly: a Viewer may
    // export CSV (a read) but may NOT import (a write, 403); an
    // Editor may import.
    share(&addr, &id, "alice", "view");
    share(&addr, &id, "bob", "edit");
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/export/csv"), Some(ALICE), None);
    assert_eq!(status, 200);
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/import/csv"),
        Some(ALICE),
        Some(&json!({ "csv": "Display Name\r\nNope\r\n" })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden");
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/books/{id}/import/csv"),
        Some(BOB),
        Some(&json!({ "csv": "Display Name\r\nEditor Row\r\n" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imported"], 1);
}

#[test]
fn anniversary_http_flow() {
    // L-119: the anniversary field flows through the service with no
    // service logic of its own — create / read / replace over HTTP,
    // plus both export codecs over HTTP (the byte-level vCard and
    // CSV assertions for the shared Alice fixture live in the two
    // round-trip tests above; this test pins the dedicated field).
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "Anniversaries");
    let id = book["id"].as_str().unwrap().to_string();

    let contact = create_contact(
        &addr,
        OWNER,
        &id,
        json!({ "fn_name": "Ann Married", "anniversary": "2015-06-20" }),
    );
    let cid = contact["id"].as_str().unwrap().to_string();
    assert_eq!(contact["anniversary"], "2015-06-20");
    // A contact created WITHOUT an anniversary reads back null.
    let plain = create_contact(&addr, OWNER, &id, json!({ "fn_name": "No Ann" }));
    assert_eq!(plain["anniversary"], Value::Null);

    // Read back over HTTP: the value is present.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{id}/contacts/{cid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["anniversary"], "2015-06-20");

    // Replace carries a new anniversary through.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/books/{id}/contacts/{cid}"),
        Some(OWNER),
        Some(&json!({ "fn_name": "Ann Married", "anniversary": "2016-07-21" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["anniversary"], "2016-07-21");

    // vCard export over HTTP carries the ANNIVERSARY property.
    let (status, raw) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/books/{id}/contacts/{cid}/vcard"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 200);
    assert!(raw.contains("ANNIVERSARY:20160721\r\n"), "{raw}");

    // CSV export over HTTP carries the Anniversary column + value.
    let (status, raw) =
        request_raw(&addr, "GET", &format!("/api/v1/books/{id}/export/csv"), Some(OWNER), &[], None);
    assert_eq!(status, 200);
    let csv = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap();
    assert!(csv.contains("Birthday,Anniversary,Notes"), "{csv}");
    assert!(csv.contains(",2016-07-21,"), "{csv}");
}
