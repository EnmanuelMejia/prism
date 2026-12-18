//! End-to-end exercise of the CardDAV principal / home-set
//! discovery surfaces (lane L-128) over real HTTP (RFC 5397 +
//! RFC 6764 shape): current-user-principal derived from the
//! authenticated identity, the principal URL's addressbook-
//! home-set, the ACL-filtered home enumeration (two-user
//! proof), and the `.well-known/carddav` 308 redirect.
//! Discovery adds no REPORT: the supported-report-set stays
//! exactly the three implemented REPORTs.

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
        "il-contacts-discovery-test-{}-{}.json",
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

#[test]
fn discovery_principal_home_and_well_known() {
    let (addr, _store) = start_server();
    // Owner's private book + one shared with Alice; Bob's own.
    let private = create_book(&addr, OWNER, "PrivateBook");
    let private_id = private["id"].as_str().unwrap().to_string();
    let shared = create_book(&addr, OWNER, "SharedBook");
    let shared_id = shared["id"].as_str().unwrap().to_string();
    share(&addr, &shared_id, "alice", "viewer");
    let bobs = create_book(&addr, BOB, "BobBook");
    let bob_id = bobs["id"].as_str().unwrap().to_string();

    let propfind = |path: &str, token: Option<&str>, depth: Option<&str>| {
        let headers: Vec<(&str, &str)> = depth.map(|d| vec![("Depth", d)]).unwrap_or_default();
        request_raw(&addr, "PROPFIND", path, token, &headers, None)
    };
    let hrefs = |body: &str| -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut rest = body;
        while let Some(at) = rest.find("<D:href>") {
            let tail = &rest[at + 8..];
            let end = tail.find("</D:href>").expect("href closes");
            out.insert(tail[..end].to_string());
            rest = &tail[end..];
        }
        out
    };

    // Unauthenticated discovery is 401 on every surface —
    // root, home, principal, well-known — never a leaked set.
    for path in ["/", "/carddav/", "/principals/owner-1/", "/.well-known/carddav"] {
        let method = if path.starts_with("/.well-known") { "GET" } else { "PROPFIND" };
        let (status, _) = request_raw(&addr, method, path, None, &[], None);
        assert_eq!(status, 401, "{method} {path}");
    }

    // The service root names the caller's principal, derived
    // from the session identity alone, plus the home set.
    let (status, raw) = propfind("/", Some(OWNER), Some("0"));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert!(
        body.contains(
            "<D:current-user-principal><D:href>/principals/owner-1/</D:href></D:current-user-principal>"
        ),
        "{body}"
    );
    assert!(
        body.contains("<C:addressbook-home-set><D:href>/carddav/</D:href></C:addressbook-home-set>"),
        "{body}"
    );
    let (status, raw) = propfind("/", Some(ALICE), Some("0"));
    assert_eq!(status, 207);
    assert!(body_of(&raw).contains("/principals/alice/"), "{raw}");
    assert!(!body_of(&raw).contains("/principals/owner-1/"), "{raw}");

    // The principal URL itself: principal resourcetype, its
    // URL, and the address book home set.
    let (status, raw) = propfind("/principals/alice/", Some(ALICE), Some("0"));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert!(body.contains("<D:resourcetype><D:principal/></D:resourcetype>"), "{body}");
    assert!(
        body.contains("<D:principal-url><D:href>/principals/alice/</D:href></D:principal-url>"),
        "{body}"
    );
    assert!(
        body.contains("<C:addressbook-home-set><D:href>/carddav/</D:href></C:addressbook-home-set>"),
        "{body}"
    );
    // A principal path naming someone else is a 404 for the
    // caller — the segment is an address, never identity.
    let (status, _) = propfind("/principals/owner-1/", Some(ALICE), Some("0"));
    assert_eq!(status, 404);
    let (status, _) = propfind("/principals/alice/", Some(OWNER), Some("0"));
    assert_eq!(status, 404);
    let (status, raw) = propfind("/principals/", Some(BOB), Some("0"));
    assert_eq!(status, 207, "{raw}");
    assert!(body_of(&raw).contains("/principals/bob/"), "{raw}");

    // The home enumeration (Depth 1) is the ACL-filtered set:
    // Alice sees the shared book only; the owner both of his;
    // Bob only his own.
    let (status, raw) = propfind("/carddav/", Some(ALICE), Some("1"));
    assert_eq!(status, 207, "{raw}");
    let alice_hrefs = hrefs(body_of(&raw));
    assert!(alice_hrefs.contains(&format!("/carddav/{shared_id}/")), "{alice_hrefs:?}");
    assert!(!alice_hrefs.contains(&format!("/carddav/{private_id}/")), "{alice_hrefs:?}");
    assert!(!alice_hrefs.contains(&format!("/carddav/{bob_id}/")), "{alice_hrefs:?}");
    // Discovery did not become a REPORT advertisement: the
    // shared book's collection response still lists exactly
    // the three implemented REPORTs.
    assert_eq!(body_of(&raw).matches("<D:supported-report>").count(), 3, "{raw}");
    let (status, raw) = propfind("/carddav/", Some(OWNER), Some("1"));
    assert_eq!(status, 207);
    let owner_hrefs = hrefs(body_of(&raw));
    assert!(owner_hrefs.contains(&format!("/carddav/{private_id}/")), "{owner_hrefs:?}");
    assert!(owner_hrefs.contains(&format!("/carddav/{shared_id}/")), "{owner_hrefs:?}");
    assert!(!owner_hrefs.contains(&format!("/carddav/{bob_id}/")), "{owner_hrefs:?}");
    let (status, raw) = propfind("/carddav/", Some(BOB), Some("1"));
    assert_eq!(status, 207);
    let bob_hrefs = hrefs(body_of(&raw));
    assert!(bob_hrefs.contains(&format!("/carddav/{bob_id}/")), "{bob_hrefs:?}");
    assert_eq!(bob_hrefs.len(), 3, "home root + Bob's principal + his one book: {bob_hrefs:?}");
    // Depth 0 on the home names no books at all, and a REPORT
    // on the home (REPORTs address collections) is a 405.
    let (status, raw) = propfind("/carddav/", Some(OWNER), Some("0"));
    assert_eq!(status, 207);
    assert!(!body_of(&raw).contains(&private_id), "{raw}");
    let (status, raw) = request_raw(
        &addr,
        "REPORT",
        "/carddav/",
        Some(OWNER),
        &[("Content-Type", "application/xml")],
        Some(b"<C:addressbook-query xmlns:C=\"urn:ietf:params:xml:ns:carddav\"/>".as_slice()),
    );
    assert_eq!(status, 405, "{raw}");
    assert!(body_of(&raw).contains("method_not_allowed"), "{raw}");

    // The well-known URI redirects (308, the stated choice) to
    // the caller's own principal URL.
    let (status, raw) = request_raw(&addr, "GET", "/.well-known/carddav", Some(OWNER), &[], None);
    assert_eq!(status, 308, "{raw}");
    assert_eq!(header_of(&raw, "location"), Some("/principals/owner-1/"));
    let (status, raw) = request_raw(&addr, "GET", "/.well-known/carddav", Some(ALICE), &[], None);
    assert_eq!(status, 308);
    assert_eq!(header_of(&raw, "location"), Some("/principals/alice/"));
}
