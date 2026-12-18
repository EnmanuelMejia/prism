//! End-to-end exercise of the CardDAV query REPORTs (lane
//! L-127) over real HTTP: `addressbook-query` (RFC 6352 §8.6)
//! with prop-filter / text-match semantics proven against the
//! JSON search over the same data, the limit element, the
//! refusal set (valid-filter vs unsupported-filter),
//! `addressbook-multiget` (§8.7) with mixed live / unknown /
//! foreign / trashed hrefs, and the PROPFIND
//! supported-report-set pinned against what the service
//! actually implements.

use il_contacts_service::{ContactsConfig, ServiceAuth};
use serde_json::{json, Value};
use std::collections::BTreeSet;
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
        "il-contacts-davquery-test-{}-{}.json",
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

/// A vCard with the given extra property lines — the DAV PUT
/// form, so the fixture controls every modeled field.
fn card(uid: &str, fn_name: &str, extra: &str) -> String {
    format!(
        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:{uid}\r\nFN:{fn_name}\r\n{extra}END:VCARD\r\n"
    )
}

fn dav_put(addr: &str, book_id: &str, contact_id: &str, token: &str, body: &str) -> (u16, String) {
    request_raw(
        addr,
        "PUT",
        &format!("/carddav/{book_id}/{contact_id}.vcf"),
        Some(token),
        &[],
        Some(body.as_bytes()),
    )
}

fn report(addr: &str, book_id: &str, token: Option<&str>, body: &str) -> (u16, String) {
    request_raw(
        addr,
        "REPORT",
        &format!("/carddav/{book_id}/"),
        token,
        &[("Content-Type", "application/xml")],
        Some(body.as_bytes()),
    )
}

fn book_query(addr: &str, book_id: &str, token: Option<&str>, inner: &str) -> (u16, String) {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:addressbook-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\">{inner}</C:addressbook-query>"
    );
    report(addr, book_id, token, &body)
}

/// An addressbook-query asking for getetag + address-data with
/// the given filter element (or none).
fn query_filter(addr: &str, book_id: &str, token: &str, filter: &str) -> (u16, String) {
    let inner = format!("<D:prop><D:getetag/><C:address-data/></D:prop>{filter}");
    book_query(addr, book_id, Some(token), &inner)
}

fn response_count(raw_body: &str) -> usize {
    raw_body.matches("<D:response>").count()
}

fn response_block<'a>(raw_body: &'a str, href: &str) -> Option<&'a str> {
    let needle = format!("<D:href>{href}</D:href>");
    let at = raw_body.find(&needle)?;
    let start = raw_body[..at].rfind("<D:response>").unwrap_or(at);
    let end = raw_body[at..].find("</D:response>").map(|e| at + e).unwrap_or(raw_body.len());
    Some(&raw_body[start..end])
}

/// The contact ids a multistatus names, via their hrefs.
fn href_contact_ids(raw_body: &str, book_id: &str) -> BTreeSet<String> {
    let prefix = format!("<D:href>/carddav/{book_id}/");
    let mut out = BTreeSet::new();
    let mut rest = raw_body;
    while let Some(at) = rest.find(&prefix) {
        let tail = &rest[at + prefix.len()..];
        let end = tail.find(".vcf</D:href>").expect("href closes");
        out.insert(tail[..end].to_string());
        rest = &tail[end..];
    }
    out
}

/// The standard fixture, all written over DAV so every modeled
/// field is deliberate: Alice (full record), Bob (email only),
/// Carol (org + email + phone), Dave (phone only).
fn fixture(addr: &str) -> String {
    let book = create_book(addr, OWNER, "QueryBook");
    let bid = book["id"].as_str().unwrap().to_string();
    let put = |cid: &str, body: String| {
        let (status, raw) = dav_put(addr, &bid, cid, OWNER, &body);
        assert_eq!(status, 201, "{raw}");
    };
    put(
        "c-alice",
        card(
            "c-alice",
            "Alice Example",
            "N:Example;Alice;;;\r\nORG:Interstitium Labs\r\nTITLE:Engineer\r\nEMAIL;TYPE=work:alice@example.com\r\nTEL;TYPE=cell:+1-555-0100\r\n",
        ),
    );
    put("c-bob", card("c-bob", "Bob Plain", "EMAIL:bob@example.net\r\n"));
    put(
        "c-carol",
        card(
            "c-carol",
            "Carol Labs",
            "ORG:Labs Co\r\nEMAIL:carol@example.com\r\nTEL:+1-555-0199\r\n",
        ),
    );
    put("c-dave", card("c-dave", "Dave NoMail", "TEL:+1-555-0142\r\n"));
    bid
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn addressbook_query_filters_and_search_agreement() {
    let (addr, _store) = start_server();
    let bid = fixture(&addr);
    let ids = |raw: &str| href_contact_ids(body_of(raw), &bid);

    // The agreement pin: the JSON search for "example" (core
    // search semantics over FN / N / ORG / EMAIL / TEL) and the
    // equivalent DAV anyof query return the SAME set.
    let (status, search) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/books/{bid}/search?q=example"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{search}");
    let json_ids: BTreeSet<String> = search["contacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(json_ids, set(&["c-alice", "c-bob", "c-carol"]), "{search}");
    let anyof = "<C:filter><C:prop-filter name=\"FN\"><C:text-match>example</C:text-match></C:prop-filter><C:prop-filter name=\"N\"><C:text-match>example</C:text-match></C:prop-filter><C:prop-filter name=\"ORG\"><C:text-match>example</C:text-match></C:prop-filter><C:prop-filter name=\"EMAIL\"><C:text-match>example</C:text-match></C:prop-filter><C:prop-filter name=\"TEL\"><C:text-match>example</C:text-match></C:prop-filter></C:filter>";
    let (status, raw) = query_filter(&addr, &bid, OWNER, anyof);
    assert_eq!(status, 207, "{raw}");
    assert_eq!(ids(&raw), json_ids);
    // And the data rides along: Alice's block is her vCard.
    let alice_block =
        response_block(body_of(&raw), &format!("/carddav/{bid}/c-alice.vcf")).unwrap();
    assert!(alice_block.contains("<C:address-data>"), "{alice_block}");
    assert!(alice_block.contains("FN:Alice Example"), "{alice_block}");

    // Per-property filters.
    let q = |filter: &str| {
        let (status, raw) = query_filter(&addr, &bid, OWNER, filter);
        assert_eq!(status, 207, "{raw}");
        ids(&raw)
    };
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"FN\"><C:text-match>alice</C:text-match></C:prop-filter></C:filter>"),
        set(&["c-alice"])
    );
    // EMAIL equals is case-insensitive under the default
    // collation; under i;octet the case must be exact.
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"EMAIL\"><C:text-match match-type=\"equals\">ALICE@EXAMPLE.COM</C:text-match></C:prop-filter></C:filter>"),
        set(&["c-alice"])
    );
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"EMAIL\"><C:text-match collation=\"i;octet\" match-type=\"equals\">ALICE@EXAMPLE.COM</C:text-match></C:prop-filter></C:filter>"),
        set(&[])
    );
    // N over the family part; ORG substring; TITLE (DAV-only
    // field — the JSON search does not index it, by design);
    // TEL starts-with.
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"N\"><C:text-match>example</C:text-match></C:prop-filter></C:filter>"),
        set(&["c-alice"])
    );
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"ORG\"><C:text-match>labs</C:text-match></C:prop-filter></C:filter>"),
        set(&["c-alice", "c-carol"])
    );
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"TITLE\"><C:text-match match-type=\"equals\">Engineer</C:text-match></C:prop-filter></C:filter>"),
        set(&["c-alice"])
    );
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"TEL\"><C:text-match match-type=\"starts-with\">+1-555</C:text-match></C:prop-filter></C:filter>"),
        set(&["c-alice", "c-carol", "c-dave"])
    );
    // allof: FN contains "a" AND EMAIL contains "example.com".
    assert_eq!(
        q("<C:filter test=\"allof\"><C:prop-filter name=\"FN\"><C:text-match>a</C:text-match></C:prop-filter><C:prop-filter name=\"EMAIL\"><C:text-match>example.com</C:text-match></C:prop-filter></C:filter>"),
        set(&["c-alice", "c-carol"])
    );
    // is-not-defined against real definedness; a bare
    // prop-filter is an existence test.
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"ORG\"><C:is-not-defined/></C:prop-filter></C:filter>"),
        set(&["c-bob", "c-dave"])
    );
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"TITLE\"><C:is-not-defined/></C:prop-filter></C:filter>"),
        set(&["c-bob", "c-carol", "c-dave"])
    );
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"EMAIL\"/></C:filter>"),
        set(&["c-alice", "c-bob", "c-carol"])
    );
    // Negated text-match.
    assert_eq!(
        q("<C:filter><C:prop-filter name=\"FN\"><C:text-match negate-condition=\"yes\">alice</C:text-match></C:prop-filter></C:filter>"),
        set(&["c-bob", "c-carol", "c-dave"])
    );
    // An empty filter and no filter both return the whole book.
    assert_eq!(q("<C:filter/>"), set(&["c-alice", "c-bob", "c-carol", "c-dave"]));
    let (status, raw) = query_filter(&addr, &bid, OWNER, "");
    assert_eq!(status, 207);
    assert_eq!(ids(&raw), set(&["c-alice", "c-bob", "c-carol", "c-dave"]));

    // The limit truncates in the book's deterministic order
    // (fn_name, then id): Alice, Bob, Carol, Dave.
    let (status, raw) = book_query(
        &addr,
        &bid,
        Some(OWNER),
        "<D:prop><D:getetag/></D:prop><C:limit><C:nresults>2</C:nresults></C:limit>",
    );
    assert_eq!(status, 207);
    let body = body_of(&raw);
    assert_eq!(response_count(body), 2, "{body}");
    assert!(body.find("c-alice").unwrap() < body.find("c-bob").unwrap());
    assert!(!body.contains("c-carol"));
    // Limit + filter: the first match in that order.
    let (status, raw) = book_query(
        &addr,
        &bid,
        Some(OWNER),
        "<D:prop><D:getetag/></D:prop><C:filter><C:prop-filter name=\"ORG\"><C:text-match>labs</C:text-match></C:prop-filter></C:filter><C:limit><C:nresults>1</C:nresults></C:limit>",
    );
    assert_eq!(status, 207);
    assert_eq!(ids(&raw), set(&["c-alice"]));
    // A getetag-only selection carries no address-data.
    let (status, raw) = book_query(&addr, &bid, Some(OWNER), "<D:prop><D:getetag/></D:prop>");
    assert_eq!(status, 207);
    assert!(!body_of(&raw).contains("address-data"), "{raw}");
}

#[test]
fn addressbook_query_refusals_are_typed() {
    let (addr, _store) = start_server();
    let bid = fixture(&addr);
    share(&addr, &bid, "alice", "view");

    let expect = |inner: &str, status: u16, needle: &str| {
        let (s, raw) = book_query(&addr, &bid, Some(OWNER), inner);
        assert_eq!(s, status, "{raw}");
        assert!(body_of(&raw).contains(needle), "{raw}");
    };
    // Malformed XML → 403 valid-filter.
    let (s, raw) = report(&addr, &bid, Some(OWNER), "<C:addressbook-query><C:filter>");
    assert_eq!(s, 403, "{raw}");
    assert!(body_of(&raw).contains("valid-filter"), "{raw}");
    // A prop-filter with no name; a bad test value; a malformed
    // limit — all valid-filter.
    expect(
        "<C:filter><C:prop-filter><C:text-match>a</C:text-match></C:prop-filter></C:filter>",
        403,
        "valid-filter",
    );
    expect("<C:filter test=\"someof\"/>", 403, "valid-filter");
    expect("<C:limit><C:nresults>many</C:nresults></C:limit>", 403, "valid-filter");
    // NICKNAME: the model does not carry it — unsupported, never
    // a silent empty result. NOTE: carried but not evaluated by
    // this surface — the same honest refusal.
    expect(
        "<C:filter><C:prop-filter name=\"NICKNAME\"><C:text-match>a</C:text-match></C:prop-filter></C:filter>",
        403,
        "unsupported-filter",
    );
    expect(
        "<C:filter><C:prop-filter name=\"NOTE\"><C:text-match>a</C:text-match></C:prop-filter></C:filter>",
        403,
        "unsupported-filter",
    );
    // A param-filter, and an unknown collation.
    expect(
        "<C:filter><C:prop-filter name=\"EMAIL\"><C:param-filter name=\"TYPE\"><C:text-match>work</C:text-match></C:param-filter></C:prop-filter></C:filter>",
        403,
        "unsupported-filter",
    );
    expect(
        "<C:filter><C:prop-filter name=\"FN\"><C:text-match collation=\"i;unicode-casemap\">a</C:text-match></C:prop-filter></C:filter>",
        403,
        "unsupported-filter",
    );

    // ACL, identical to the rest of the DAV surface: no token →
    // 401, stranger → 404 isolation, unknown book → 404, and the
    // Viewer READS (queries are reads).
    let (s, _) = book_query(&addr, &bid, None, "<D:prop/>");
    assert_eq!(s, 401);
    let (s, _) = book_query(&addr, &bid, Some(BOB), "<D:prop/>");
    assert_eq!(s, 404);
    let (s, _) = book_query(&addr, "no-such-book", Some(OWNER), "<D:prop/>");
    assert_eq!(s, 404);
    let (s, raw) = query_filter(&addr, &bid, ALICE, "");
    assert_eq!(s, 207, "{raw}");
    assert_eq!(response_count(body_of(&raw)), 4);
}

#[test]
fn addressbook_multiget_mixed_hrefs() {
    let (addr, _store) = start_server();
    let bid = fixture(&addr);
    // A second book with its own contact (foreign href), and a
    // contact that is then trashed through the JSON API (a
    // trashed record is not a live DAV resource).
    let other = create_book(&addr, OWNER, "OtherBook");
    let oid = other["id"].as_str().unwrap().to_string();
    let (status, _) =
        dav_put(&addr, &oid, "c-foreign", OWNER, &card("c-foreign", "Foreign Person", ""));
    assert_eq!(status, 201);
    let (status, _) = dav_put(&addr, &bid, "c-trash", OWNER, &card("c-trash", "Trash Person", ""));
    assert_eq!(status, 201);
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/books/{bid}/contacts/c-trash"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    share(&addr, &bid, "alice", "view");

    let href = |id: &str| format!("/carddav/{bid}/{id}.vcf");
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:addressbook-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><D:prop><D:getetag/><C:address-data/></D:prop><D:href>{}</D:href><D:href>{}</D:href><D:href>{}</D:href><D:href>/carddav/{oid}/c-foreign.vcf</D:href><D:href>{}</D:href><D:href>/carddav/{bid}/</D:href><D:href>{}</D:href></C:addressbook-multiget>",
        href("c-alice"),
        href("c-dave"),
        href("c-missing"),
        href("c-trash"),
        href("c-alice"),
    );
    let (status, raw) = report(&addr, &bid, Some(OWNER), &body);
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    // One response per requested href, duplicates included, in
    // request order.
    assert_eq!(response_count(body), 7, "{body}");
    let alice_at = body.find(&href("c-alice")).unwrap();
    let dave_at = body.find(&href("c-dave")).unwrap();
    let missing_at = body.find(&href("c-missing")).unwrap();
    let foreign_at = body.find(&format!("/carddav/{oid}/c-foreign.vcf")).unwrap();
    assert!(alice_at < dave_at && dave_at < missing_at && missing_at < foreign_at);
    // Live entries carry the card; unknown, foreign, trashed and
    // collection hrefs are bare 404 entries in the same
    // multistatus.
    let alice_block = response_block(body, &href("c-alice")).unwrap();
    assert!(alice_block.contains("FN:Alice Example"), "{alice_block}");
    assert!(alice_block.contains("<D:getetag>"), "{alice_block}");
    for h in [
        href("c-missing"),
        format!("/carddav/{oid}/c-foreign.vcf"),
        href("c-trash"),
        format!("/carddav/{bid}/"),
    ] {
        let block = response_block(body, &h).unwrap_or_else(|| panic!("entry for {h}: {body}"));
        assert!(block.contains("HTTP/1.1 404 Not Found"), "{block}");
        assert!(!block.contains("getetag"), "{block}");
    }
    assert_eq!(body.matches(&href("c-alice")).count(), 2);

    // A getetag-only selection carries no address-data; a
    // malformed body is a typed 400; ACL matches the surface.
    let body2 = format!(
        "<C:addressbook-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><D:prop><D:getetag/></D:prop><D:href>{}</D:href></C:addressbook-multiget>",
        href("c-bob")
    );
    let (status, raw) = report(&addr, &bid, Some(OWNER), &body2);
    assert_eq!(status, 207);
    assert!(!body_of(&raw).contains("address-data"), "{raw}");
    let (status, raw) = report(&addr, &bid, Some(OWNER), "<C:addressbook-multiget");
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("bad_request"), "{raw}");
    let (status, _) = report(&addr, &bid, Some(ALICE), &body2);
    assert_eq!(status, 207);
    let (status, _) = report(&addr, &bid, Some(BOB), &body2);
    assert_eq!(status, 404);
    let (status, _) = report(&addr, &bid, None, &body2);
    assert_eq!(status, 401);
    let (status, _) = report(&addr, "no-such-book", Some(OWNER), &body2);
    assert_eq!(status, 404);
}

#[test]
fn carddav_advertisement_matches_implementation() {
    let (addr, _store) = start_server();
    let bid = fixture(&addr);
    let (status, raw) = request_raw(
        &addr,
        "PROPFIND",
        &format!("/carddav/{bid}/"),
        Some(OWNER),
        &[("Depth", "0")],
        None,
    );
    assert_eq!(status, 207);
    let body = body_of(&raw);
    // Exactly the three implemented REPORTs are advertised.
    assert_eq!(body.matches("<D:supported-report>").count(), 3, "{body}");
    assert!(body.contains("<D:sync-collection/>"), "{body}");
    assert!(body.contains("<C:addressbook-query/>"), "{body}");
    assert!(body.contains("<C:addressbook-multiget/>"), "{body}");
    // An unadvertised REPORT is refused, typed.
    let (status, raw) = report(
        &addr,
        &bid,
        Some(OWNER),
        "<D:expand-property xmlns:D=\"DAV:\"><D:property name=\"getetag\"/></D:expand-property>",
    );
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("unsupported_report"), "{raw}");
    // A REPORT against a resource (not the collection) is a
    // typed 405 — queries address collections.
    let (status, raw) = request_raw(
        &addr,
        "REPORT",
        &format!("/carddav/{bid}/c-alice.vcf"),
        Some(OWNER),
        &[("Content-Type", "application/xml")],
        Some(b"<C:addressbook-query xmlns:C=\"urn:ietf:params:xml:ns:carddav\"/>".as_slice()),
    );
    assert_eq!(status, 405, "{raw}");
    assert!(body_of(&raw).contains("method_not_allowed"), "{raw}");
}
