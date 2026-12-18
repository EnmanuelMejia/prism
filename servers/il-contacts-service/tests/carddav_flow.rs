//! End-to-end exercise of the CardDAV HTTP layer (K-1 two-way
//! sync, lane L-125) over real HTTP: the real service on a real
//! TCP socket with the store on disk. Covers the resource layer
//! (GET/PUT/DELETE with ETag preconditions), PROPFIND, and the
//! RFC 6578 sync-collection REPORT played as a sync client —
//! including a server-side change made through the JSON API, a
//! stale-ETag conflict, and a restart in the middle of the sync
//! relationship.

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
        "il-contacts-carddav-test-{}-{}.json",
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
/// assert headers (ETag) and non-JSON (vCard / XML) bodies.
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

fn body_of(raw: &str) -> &str {
    raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")
}

fn header_of<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    let head = raw.split_once("\r\n\r\n").map(|(h, _)| h).unwrap_or(raw);
    head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn etag_of(raw: &str) -> String {
    header_of(raw, "etag").expect("response carries an ETag header").to_string()
}

fn jrequest(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let bytes = body.map(|b| b.to_string().into_bytes());
    let (status, raw) = request_raw(addr, method, path, token, &[], bytes.as_deref());
    (status, serde_json::from_str(body_of(&raw)).unwrap_or(Value::Null))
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

fn share(addr: &str, book_id: &str, principal: &str, role: &str) {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/books/{book_id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": principal, "role": role })),
    );
    assert_eq!(status, 201, "share: {resp}");
}

fn card(uid: &str, fn_name: &str, email: &str) -> String {
    format!(
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:{uid}\r\nFN:{fn_name}\r\nEMAIL;TYPE=work:{email}\r\nEND:VCARD\r\n"
    )
}

fn dav_put(
    addr: &str,
    book_id: &str,
    contact_id: &str,
    token: &str,
    headers: &[(&str, &str)],
    vcard: &str,
) -> (u16, String) {
    request_raw(
        addr,
        "PUT",
        &format!("/carddav/{book_id}/{contact_id}.vcf"),
        Some(token),
        headers,
        Some(vcard.as_bytes()),
    )
}

fn dav_get(addr: &str, book_id: &str, contact_id: &str, token: &str) -> (u16, String) {
    request_raw(
        addr,
        "GET",
        &format!("/carddav/{book_id}/{contact_id}.vcf"),
        Some(token),
        &[],
        None,
    )
}

/// A sync-collection REPORT. `token_xml` is the inner XML of the
/// sync-token element form to send: None omits the element, Some
/// sends it with that text ("" = the empty initial-sync token).
fn sync_report(addr: &str, book_id: &str, token: &str, token_xml: Option<&str>) -> (u16, String) {
    let token_element = match token_xml {
        None => String::new(),
        Some(text) => format!("<D:sync-token>{text}</D:sync-token>"),
    };
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:sync-collection xmlns:D=\"DAV:\"><D:sync-level>1</D:sync-level>{token_element}<D:prop><D:getetag/></D:prop></D:sync-collection>"
    );
    request_raw(
        addr,
        "REPORT",
        &format!("/carddav/{book_id}/"),
        Some(token),
        &[("Content-Type", "application/xml")],
        Some(body.as_bytes()),
    )
}

/// The response's NEW sync token: the `<D:sync-token>` that is a
/// direct child of the multistatus (the last one in the body).
fn new_sync_token(raw_body: &str) -> String {
    let marker = "<D:sync-token>";
    let start = raw_body.rfind(marker).expect("multistatus carries a sync-token") + marker.len();
    let end = raw_body[start..].find("</D:sync-token>").expect("sync-token closes") + start;
    raw_body[start..end].to_string()
}

/// The `<D:response>` block naming `href`, if present.
fn response_block<'a>(raw_body: &'a str, href: &str) -> Option<&'a str> {
    let needle = format!("<D:href>{href}</D:href>");
    let at = raw_body.find(&needle)?;
    let start = raw_body[..at].rfind("<D:response>").unwrap_or(at);
    let end = raw_body[at..].find("</D:response>").map(|e| at + e).unwrap_or(raw_body.len());
    Some(&raw_body[start..end])
}

/// The unescaped ETag inside a response block's getetag.
fn block_etag(block: &str) -> String {
    let start = block.find("<D:getetag>").expect("block carries a getetag") + "<D:getetag>".len();
    let end = block[start..].find("</D:getetag>").expect("getetag closes") + start;
    block[start..end].replace("&quot;", "\"")
}

fn response_count(raw_body: &str) -> usize {
    raw_body.matches("<D:response>").count()
}

#[test]
fn carddav_resource_crud_and_preconditions() {
    let (addr, _store) = start_server();
    let book = create_book(&addr, OWNER, "DavBook");
    let bid = book["id"].as_str().unwrap().to_string();

    // Nothing there yet: GET is a 404, and no token is a 401.
    let (status, _) = dav_get(&addr, &bid, "c-new", OWNER);
    assert_eq!(status, 404);
    let (status, _) = request_raw(
        &addr,
        "GET",
        &format!("/carddav/{bid}/c-new.vcf"),
        None,
        &[],
        None,
    );
    assert_eq!(status, 401);

    // Create-only PUT (If-None-Match: *) creates: 201, the new
    // ETag in the header, the card as the body.
    let v1 = card("c-new", "New Person", "new@example.com");
    let (status, raw) = dav_put(&addr, &bid, "c-new", OWNER, &[("If-None-Match", "*")], &v1);
    assert_eq!(status, 201, "{raw}");
    let etag1 = etag_of(&raw);
    assert!(etag1.starts_with('"') && etag1.len() == 66, "core etag shape: {etag1}");
    assert!(body_of(&raw).contains("FN:New Person"));

    // GET returns exactly the core's vCard bytes with that ETag.
    let (status, raw) = dav_get(&addr, &bid, "c-new", OWNER);
    assert_eq!(status, 200);
    assert!(raw.to_lowercase().contains("content-type: text/vcard"), "{raw}");
    assert_eq!(etag_of(&raw), etag1);
    assert!(body_of(&raw).starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
    assert!(body_of(&raw).contains("UID:c-new\r\n"));

    // Create-only against the existing resource is a 412 and the
    // stored card is untouched.
    let (status, _) = dav_put(&addr, &bid, "c-new", OWNER, &[("If-None-Match", "*")], &v1);
    assert_eq!(status, 412);
    // A stale If-Match update is a 412, nothing written.
    let v2 = card("c-new", "New Person Jr", "new@example.com");
    let (status, raw) =
        dav_put(&addr, &bid, "c-new", OWNER, &[("If-Match", "\"stale\"")], &v2);
    assert_eq!(status, 412, "{raw}");
    assert!(body_of(&raw).contains("precondition_failed"));
    let (status, raw) = dav_get(&addr, &bid, "c-new", OWNER);
    assert_eq!(status, 200);
    assert!(body_of(&raw).contains("FN:New Person\r\n"));
    assert_eq!(etag_of(&raw), etag1);
    // Under the current ETag the update lands and rotates the ETag.
    let (status, raw) = dav_put(&addr, &bid, "c-new", OWNER, &[("If-Match", &etag1)], &v2);
    assert_eq!(status, 200, "{raw}");
    let etag2 = etag_of(&raw);
    assert_ne!(etag2, etag1);
    let (status, raw) = dav_get(&addr, &bid, "c-new", OWNER);
    assert_eq!(status, 200);
    assert!(body_of(&raw).contains("FN:New Person Jr\r\n"));
    assert_eq!(etag_of(&raw), etag2);

    // A malformed card is a 400 with the codec's typed error and
    // nothing is stored under that name.
    let (status, raw) = dav_put(&addr, &bid, "c-bad", OWNER, &[], "this is not a vcard");
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("missing_begin"), "{raw}");
    let (status, _) = dav_get(&addr, &bid, "c-bad", OWNER);
    assert_eq!(status, 404);
    // A card whose UID names another resource is refused, and a
    // card with no UID at all takes the resource name.
    let (status, raw) =
        dav_put(&addr, &bid, "c-mismatch", OWNER, &[], &card("c-other", "Wrong", "w@x.example"));
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("uid_mismatch"));
    let (status, _) = dav_get(&addr, &bid, "c-mismatch", OWNER);
    assert_eq!(status, 404);
    let no_uid = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:No Uid\r\nEND:VCARD\r\n";
    let (status, raw) = dav_put(&addr, &bid, "c-nouid", OWNER, &[], no_uid);
    assert_eq!(status, 201, "{raw}");
    let (status, raw) = dav_get(&addr, &bid, "c-nouid", OWNER);
    assert_eq!(status, 200);
    assert!(body_of(&raw).contains("UID:c-nouid\r\n"));

    // DELETE honors If-Match the same way: stale → 412 and the
    // resource survives; current → 204 and it is gone.
    let (status, _) = request_raw(
        &addr,
        "DELETE",
        &format!("/carddav/{bid}/c-new.vcf"),
        Some(OWNER),
        &[("If-Match", &etag1)],
        None,
    );
    assert_eq!(status, 412);
    let (status, _) = dav_get(&addr, &bid, "c-new", OWNER);
    assert_eq!(status, 200);
    let (status, raw) = request_raw(
        &addr,
        "DELETE",
        &format!("/carddav/{bid}/c-new.vcf"),
        Some(OWNER),
        &[("If-Match", &etag2)],
        None,
    );
    assert_eq!(status, 204, "{raw}");
    let (status, _) = dav_get(&addr, &bid, "c-new", OWNER);
    assert_eq!(status, 404);
    // Deleting again is a 404, and the JSON API agrees the contact
    // is gone (a DAV delete is a real removal, not trash).
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{bid}/contacts/c-new"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/books/{bid}/trash"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["contacts"].as_array().unwrap().len(), 0);
}

#[test]
fn carddav_propfind_depth_escaping_and_acl() {
    let (addr, _store) = start_server();
    // XML-special characters in the book name AND a contact name:
    // both must reach the wire escaped, never raw.
    let book = create_book(&addr, OWNER, "Tom & Jerry <Books>");
    let bid = book["id"].as_str().unwrap().to_string();
    let tricky = create_contact(
        &addr,
        OWNER,
        &bid,
        json!({ "fn_name": "A & B <Co> \"Q\"", "emails": [{ "kind": "work", "value": "ab@example.com" }] }),
    );
    let cid = tricky["id"].as_str().unwrap().to_string();
    let href = format!("/carddav/{bid}/{cid}.vcf");
    share(&addr, &bid, "alice", "view");

    let propfind = |token: Option<&str>, depth: Option<&str>| {
        let headers: Vec<(&str, &str)> = depth.map(|d| vec![("Depth", d)]).unwrap_or_default();
        request_raw(&addr, "PROPFIND", &format!("/carddav/{bid}/"), token, &headers, None)
    };

    // No token → 401; a stranger (Bob, no grant) → 404 isolation.
    let (status, _) = propfind(None, Some("0"));
    assert_eq!(status, 401);
    let (status, _) = propfind(Some(BOB), Some("0"));
    assert_eq!(status, 404);

    // Depth 0: the collection alone — escaped displayname,
    // collection+addressbook resourcetype, the sync token.
    let (status, raw) = propfind(Some(OWNER), Some("0"));
    assert_eq!(status, 207, "{raw}");
    assert!(raw.to_lowercase().contains("content-type: application/xml"), "{raw}");
    let body = body_of(&raw);
    assert_eq!(response_count(body), 1);
    assert!(body.contains("Tom &amp; Jerry &lt;Books&gt;"), "{body}");
    assert!(!body.contains("<Books>"), "book name must be escaped: {body}");
    assert!(body.contains("<D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>"));
    assert!(body.contains("<D:sync-token>"), "{body}");
    assert!(body.contains("<CS:getctag>"), "{body}");
    assert!(!body.contains(&href), "depth 0 names no members: {body}");

    // An absent Depth header is treated as 0 (the stated subset
    // choice): collection only.
    let (status, raw) = propfind(Some(OWNER), None);
    assert_eq!(status, 207);
    assert_eq!(response_count(body_of(&raw)), 1);

    // Depth 1: collection + the member, with its escaped name and
    // its (quote-escaped) ETag and content type.
    let (status, raw) = propfind(Some(OWNER), Some("1"));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert_eq!(response_count(body), 2);
    let block = response_block(body, &href).expect("member is named");
    assert!(block.contains("A &amp; B &lt;Co&gt; &quot;Q&quot;"), "{block}");
    assert!(!block.contains("<Co>"), "contact name must be escaped: {block}");
    assert!(block.contains("<D:getcontenttype>text/vcard; charset=utf-8</D:getcontenttype>"));
    assert_eq!(block_etag(block), tricky["etag"].as_str().unwrap());

    // Depth infinity is refused 403 with the RFC error element.
    let (status, raw) = propfind(Some(OWNER), Some("infinity"));
    assert_eq!(status, 403, "{raw}");
    assert!(body_of(&raw).contains("propfind-finite-depth"), "{raw}");

    // PROPFIND on the resource itself (Depth 0) names just it.
    let (status, raw) = request_raw(
        &addr,
        "PROPFIND",
        &format!("/carddav/{bid}/{cid}.vcf"),
        Some(OWNER),
        &[("Depth", "0")],
        None,
    );
    assert_eq!(status, 207);
    assert_eq!(response_count(body_of(&raw)), 1);

    // The Viewer reads over DAV (PROPFIND, GET, REPORT) but every
    // write is a 403 — the JSON endpoints' ACL, verbatim.
    let (status, _) = propfind(Some(ALICE), Some("1"));
    assert_eq!(status, 207);
    let (status, _) = dav_get(&addr, &bid, &cid, ALICE);
    assert_eq!(status, 200);
    let (status, _) = sync_report(&addr, &bid, ALICE, None);
    assert_eq!(status, 207);
    let (status, _) =
        dav_put(&addr, &bid, "c-viewer", ALICE, &[], &card("c-viewer", "Nope", "n@x.example"));
    assert_eq!(status, 403);
    let (status, _) = request_raw(
        &addr,
        "DELETE",
        &format!("/carddav/{bid}/{cid}.vcf"),
        Some(ALICE),
        &[],
        None,
    );
    assert_eq!(status, 403);
    // A collection GET / a resource REPORT are 405s, not silence.
    let (status, _) =
        request_raw(&addr, "GET", &format!("/carddav/{bid}/"), Some(OWNER), &[], None);
    assert_eq!(status, 405);
}

#[test]
fn carddav_sync_two_way_end_to_end_and_restart() {
    let (addr, store_path) = start_server();
    let book = create_book(&addr, OWNER, "SyncBook");
    let bid = book["id"].as_str().unwrap().to_string();

    // Server seed: contact A exists before the client ever syncs.
    let a = create_contact(
        &addr,
        OWNER,
        &bid,
        json!({ "fn_name": "Ann Server", "emails": [{ "kind": "work", "value": "ann@example.com" }] }),
    );
    let a_id = a["id"].as_str().unwrap().to_string();
    let a_href = format!("/carddav/{bid}/{a_id}.vcf");
    let a_etag = a["etag"].as_str().unwrap().to_string();

    // -- Initial sync (empty token): the whole book, one member,
    //    and the token to present next time.
    let (status, raw) = sync_report(&addr, &bid, OWNER, Some(""));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 1);
    let block = response_block(&body, &a_href).expect("initial sync lists A");
    assert_eq!(block_etag(block), a_etag);
    let token1 = new_sync_token(&body);
    assert_ne!(token1, "0");

    // -- The client's own changes: create B and update A over
    //    DAV, the update under A's ETag.
    let (status, raw) =
        dav_put(&addr, &bid, "c-bob", OWNER, &[], &card("c-bob", "Bob Client", "bob@example.com"));
    assert_eq!(status, 201, "{raw}");
    let b_etag1 = etag_of(&raw);
    let b_href = format!("/carddav/{bid}/c-bob.vcf");
    let a_card_v2 = format!(
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:{a_id}\r\nFN:Ann Server-Updated\r\nEMAIL;TYPE=work:ann@example.com\r\nEND:VCARD\r\n"
    );
    let (status, raw) = dav_put(&addr, &bid, &a_id, OWNER, &[("If-Match", &a_etag)], &a_card_v2);
    assert_eq!(status, 200, "{raw}");
    let a_etag2 = etag_of(&raw);
    assert_ne!(a_etag2, a_etag);

    // -- Sync from token1 echoes exactly the client's two changes
    //    (coalesced, at their current ETags); the client stores
    //    the new token.
    let (status, raw) = sync_report(&addr, &bid, OWNER, Some(&token1));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 2, "{body}");
    assert_eq!(block_etag(response_block(&body, &a_href).unwrap()), a_etag2);
    assert_eq!(block_etag(response_block(&body, &b_href).unwrap()), b_etag1);
    let token2 = new_sync_token(&body);

    // -- Server-side changes through the JSON API: create C,
    //    replace B, trash A (the JSON delete).
    let c = create_contact(
        &addr,
        OWNER,
        &bid,
        json!({ "fn_name": "Cid Server", "emails": [{ "kind": "work", "value": "cid@example.com" }] }),
    );
    let c_id = c["id"].as_str().unwrap().to_string();
    let c_href = format!("/carddav/{bid}/{c_id}.vcf");
    let c_etag = c["etag"].as_str().unwrap().to_string();
    let (status, b2) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/books/{bid}/contacts/c-bob"),
        Some(OWNER),
        Some(&json!({ "fn_name": "Bob Server-Wins", "emails": [{ "kind": "work", "value": "bob@example.com" }] })),
    );
    assert_eq!(status, 200, "{b2}");
    let b_etag2 = b2["etag"].as_str().unwrap().to_string();
    assert_ne!(b_etag2, b_etag1);
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/books/{bid}/contacts/{a_id}"), Some(OWNER), None);
    assert_eq!(status, 200);

    // -- The next sync returns EXACTLY the server-side delta:
    //    C created, B updated, A as a 404 tombstone.
    let (status, raw) = sync_report(&addr, &bid, OWNER, Some(&token2));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 3, "{body}");
    assert_eq!(block_etag(response_block(&body, &c_href).unwrap()), c_etag);
    assert_eq!(block_etag(response_block(&body, &b_href).unwrap()), b_etag2);
    let a_block = response_block(&body, &a_href).expect("the delta names A");
    assert!(a_block.contains("HTTP/1.1 404 Not Found"), "{a_block}");
    assert!(!a_block.contains("getetag"), "a tombstone carries no etag: {a_block}");
    let token3 = new_sync_token(&body);
    assert_ne!(token3, token2);

    // -- Conflict: the client PUTs B under its now-stale ETag.
    //    Refused 412, nothing written; the resource and the next
    //    sync both show the server's version — server wins, with
    //    evidence, never a silent overwrite.
    let (status, _) = dav_put(
        &addr,
        &bid,
        "c-bob",
        OWNER,
        &[("If-Match", &b_etag1)],
        &card("c-bob", "Bob Client-Stale", "bob@example.com"),
    );
    assert_eq!(status, 412);
    let (status, raw) = dav_get(&addr, &bid, "c-bob", OWNER);
    assert_eq!(status, 200);
    assert!(body_of(&raw).contains("FN:Bob Server-Wins\r\n"), "{raw}");
    assert_eq!(etag_of(&raw), b_etag2);
    // Syncing from token2 again replays the same delta (the stale
    // PUT logged nothing), still naming the server's B.
    let (status, raw) = sync_report(&addr, &bid, OWNER, Some(&token2));
    assert_eq!(status, 207);
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 3);
    assert_eq!(block_etag(response_block(&body, &b_href).unwrap()), b_etag2);
    // And syncing from token3 is an empty delta at the same token.
    let (status, raw) = sync_report(&addr, &bid, OWNER, Some(&token3));
    assert_eq!(status, 207);
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 0, "{body}");
    assert_eq!(new_sync_token(&body), token3);

    // -- Invalid tokens get the recoverable refusal: 403 with the
    //    valid-sync-token error, for an ahead token and for a
    //    token that is not a token at all.
    let (status, raw) = sync_report(&addr, &bid, OWNER, Some("999999"));
    assert_eq!(status, 403, "{raw}");
    assert!(body_of(&raw).contains("valid-sync-token"), "{raw}");
    let (status, raw) = sync_report(&addr, &bid, OWNER, Some("not-a-token"));
    assert_eq!(status, 403, "{raw}");
    assert!(body_of(&raw).contains("valid-sync-token"), "{raw}");

    // -- Restart: a fresh instance over the same store file. The
    //    token issued BEFORE the restart still yields exactly the
    //    same delta after it (log + tombstones are persisted).
    let addr2 = start_server_on(store_path);
    let (status, raw) = sync_report(&addr2, &bid, OWNER, Some(&token2));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 3, "{body}");
    assert_eq!(block_etag(response_block(&body, &c_href).unwrap()), c_etag);
    assert_eq!(block_etag(response_block(&body, &b_href).unwrap()), b_etag2);
    assert!(response_block(&body, &a_href).unwrap().contains("404 Not Found"));

    // A DAV DELETE on the rebuilt instance lands as a tombstone
    // in the same window (C created-then-deleted since token2
    // coalesces to the deletion).
    let (status, _) = request_raw(
        &addr2,
        "DELETE",
        &format!("/carddav/{bid}/{c_id}.vcf"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 204);
    let (status, raw) = sync_report(&addr2, &bid, OWNER, Some(&token2));
    assert_eq!(status, 207);
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 3, "{body}");
    let c_block = response_block(&body, &c_href).expect("the delta still names C");
    assert!(c_block.contains("HTTP/1.1 404 Not Found"), "{c_block}");
    assert!(!c_block.contains("getetag"), "{c_block}");
    // The collection's PROPFIND token has advanced past token3.
    let (status, raw) = request_raw(
        &addr2,
        "PROPFIND",
        &format!("/carddav/{bid}/"),
        Some(OWNER),
        &[("Depth", "0")],
        None,
    );
    assert_eq!(status, 207);
    let shown: u64 = new_sync_token(body_of(&raw)).parse().unwrap();
    assert!(shown > token3.parse::<u64>().unwrap());
}
