//! End-to-end exercise of the CalDAV HTTP layer (C-6 two-way
//! sync, lane L-126) over real HTTP: the real service on a real
//! TCP socket with the store on disk. Covers the resource layer
//! (GET/PUT/DELETE with ETag preconditions, the single-event
//! iCalendar form, recurring masters), PROPFIND, and the
//! RFC 6578 sync-collection REPORT played as a sync client —
//! including a server-side change made through the JSON API
//! (the surface Meet consumes), a stale-ETag conflict, and a
//! restart in the middle of the sync relationship.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// 2027-03-01T10:00:00Z / 11:00:00Z (a Monday).
const START: i64 = 1_803_895_200;
const END: i64 = 1_803_898_800;

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-caldav-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None));
        il_calendar_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

fn start_server_on(store_path: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None));
        il_calendar_service::serve(listener, &store_path, config);
    });
    addr
}

/// Raw request: returns (status, full raw response) so tests can
/// assert headers (ETag) and non-JSON (iCalendar / XML) bodies.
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

fn create_calendar(addr: &str, token: &str, name: &str) -> Value {
    let (status, resp) =
        jrequest(addr, "POST", "/api/v1/calendars", Some(token), Some(&json!({ "name": name })));
    assert_eq!(status, 201, "create calendar: {resp}");
    resp
}

fn create_event(addr: &str, token: &str, cal_id: &str, payload: Value) -> Value {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(token),
        Some(&payload),
    );
    assert_eq!(status, 201, "create event: {resp}");
    resp
}

fn share(addr: &str, cal_id: &str, principal: &str, role: &str) {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": principal, "role": role })),
    );
    assert_eq!(status, 201, "share: {resp}");
}

/// One event in a VCALENDAR wrapper — the CalDAV resource form.
fn ics(uid: &str, summary: &str, extra: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Interstitium Labs//il-calendar-core//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270301T100000Z\r\nDTEND:20270301T110000Z\r\nSUMMARY:{summary}\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn dav_put(
    addr: &str,
    cal_id: &str,
    event_id: &str,
    token: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    request_raw(
        addr,
        "PUT",
        &format!("/caldav/{cal_id}/{event_id}.ics"),
        Some(token),
        headers,
        Some(body.as_bytes()),
    )
}

fn dav_get(addr: &str, cal_id: &str, event_id: &str, token: &str) -> (u16, String) {
    request_raw(
        addr,
        "GET",
        &format!("/caldav/{cal_id}/{event_id}.ics"),
        Some(token),
        &[],
        None,
    )
}

/// A sync-collection REPORT. `token_xml` is the inner XML of the
/// sync-token element form to send: None omits the element, Some
/// sends it with that text ("" = the empty initial-sync token).
fn sync_report(addr: &str, cal_id: &str, token: &str, token_xml: Option<&str>) -> (u16, String) {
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
        &format!("/caldav/{cal_id}/"),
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
fn caldav_resource_crud_and_preconditions() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, "DavCal");
    let cid = cal["id"].as_str().unwrap().to_string();

    // Nothing there yet: GET is a 404, and no token is a 401.
    let (status, _) = dav_get(&addr, &cid, "e-new", OWNER);
    assert_eq!(status, 404);
    let (status, _) = request_raw(
        &addr,
        "GET",
        &format!("/caldav/{cid}/e-new.ics"),
        None,
        &[],
        None,
    );
    assert_eq!(status, 401);

    // Create-only PUT (If-None-Match: *) creates: 201, the new
    // ETag in the header, the single-event document as the body.
    let v1 = ics("e-new", "New Event", "");
    let (status, raw) = dav_put(&addr, &cid, "e-new", OWNER, &[("If-None-Match", "*")], &v1);
    assert_eq!(status, 201, "{raw}");
    let etag1 = etag_of(&raw);
    assert!(etag1.starts_with('"') && etag1.len() == 66, "core etag shape: {etag1}");
    assert!(body_of(&raw).contains("SUMMARY:New Event"));

    // GET returns the VCALENDAR-wrapped single VEVENT with that
    // ETag, and an If-None-Match GET under it is a 304.
    let (status, raw) = dav_get(&addr, &cid, "e-new", OWNER);
    assert_eq!(status, 200);
    assert!(raw.to_lowercase().contains("content-type: text/calendar"), "{raw}");
    assert_eq!(etag_of(&raw), etag1);
    assert!(body_of(&raw).starts_with("BEGIN:VCALENDAR\r\n"));
    assert_eq!(body_of(&raw).matches("BEGIN:VEVENT").count(), 1);
    assert!(body_of(&raw).contains("UID:e-new\r\n"));
    let (status, raw) = request_raw(
        &addr,
        "GET",
        &format!("/caldav/{cid}/e-new.ics"),
        Some(OWNER),
        &[("If-None-Match", &etag1)],
        None,
    );
    assert_eq!(status, 304, "{raw}");
    assert_eq!(etag_of(&raw), etag1);

    // Create-only against the existing resource is a 412 and the
    // stored event is untouched.
    let (status, _) = dav_put(&addr, &cid, "e-new", OWNER, &[("If-None-Match", "*")], &v1);
    assert_eq!(status, 412);
    // A stale If-Match update is a 412, nothing written.
    let v2 = ics("e-new", "New Event Jr", "");
    let (status, raw) =
        dav_put(&addr, &cid, "e-new", OWNER, &[("If-Match", "\"stale\"")], &v2);
    assert_eq!(status, 412, "{raw}");
    assert!(body_of(&raw).contains("precondition_failed"));
    let (status, raw) = dav_get(&addr, &cid, "e-new", OWNER);
    assert_eq!(status, 200);
    assert!(body_of(&raw).contains("SUMMARY:New Event\r\n"));
    assert_eq!(etag_of(&raw), etag1);
    // Under the current ETag the update lands and rotates the ETag.
    let (status, raw) = dav_put(&addr, &cid, "e-new", OWNER, &[("If-Match", &etag1)], &v2);
    assert_eq!(status, 200, "{raw}");
    let etag2 = etag_of(&raw);
    assert_ne!(etag2, etag1);
    let (status, raw) = dav_get(&addr, &cid, "e-new", OWNER);
    assert_eq!(status, 200);
    assert!(body_of(&raw).contains("SUMMARY:New Event Jr\r\n"));
    assert_eq!(etag_of(&raw), etag2);

    // A body that is not an iCalendar document at all is a 400
    // (invalid_ics), as is a bare VEVENT with no VCALENDAR
    // wrapper; nothing is stored under either name.
    let (status, raw) = dav_put(&addr, &cid, "e-bad", OWNER, &[], "this is not ics");
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("invalid_ics"), "{raw}");
    let (status, _) = dav_get(&addr, &cid, "e-bad", OWNER);
    assert_eq!(status, 404);
    let bare = "BEGIN:VEVENT\r\nUID:e-bare\r\nDTSTART:20270301T100000Z\r\nSUMMARY:Bare\r\nEND:VEVENT\r\n";
    let (status, raw) = dav_put(&addr, &cid, "e-bare", OWNER, &[], bare);
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("invalid_ics"), "{raw}");
    // A document with TWO VEVENTs is not a resource: a typed 400
    // and nothing stored.
    let two = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{}END:VCALENDAR\r\n",
        "BEGIN:VEVENT\r\nUID:e-two\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270301T100000Z\r\nDTEND:20270301T110000Z\r\nSUMMARY:One\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:e-two\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270302T100000Z\r\nDTEND:20270302T110000Z\r\nSUMMARY:Two\r\nEND:VEVENT\r\n"
    );
    let (status, raw) = dav_put(&addr, &cid, "e-two", OWNER, &[], &two);
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("expected_single_event"), "{raw}");
    let (status, _) = dav_get(&addr, &cid, "e-two", OWNER);
    assert_eq!(status, 404);
    // A single VEVENT the parser rejects (a floating DTSTART —
    // no Z, no TZID) surfaces the parser's reason code and
    // stores nothing.
    let floating = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e-float\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270301T100000\r\nDTEND:20270301T110000Z\r\nSUMMARY:Floating\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (status, raw) = dav_put(&addr, &cid, "e-float", OWNER, &[], floating);
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("floating_datetime"), "{raw}");
    let (status, _) = dav_get(&addr, &cid, "e-float", OWNER);
    assert_eq!(status, 404);
    // A document whose UID names another resource is refused,
    // and a document with no UID at all takes the resource name.
    let (status, raw) =
        dav_put(&addr, &cid, "e-mismatch", OWNER, &[], &ics("e-other", "Wrong", ""));
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("uid_mismatch"));
    let (status, _) = dav_get(&addr, &cid, "e-mismatch", OWNER);
    assert_eq!(status, 404);
    let no_uid = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270301T100000Z\r\nDTEND:20270301T110000Z\r\nSUMMARY:No Uid\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (status, raw) = dav_put(&addr, &cid, "e-nouid", OWNER, &[], no_uid);
    assert_eq!(status, 201, "{raw}");
    let (status, raw) = dav_get(&addr, &cid, "e-nouid", OWNER);
    assert_eq!(status, 200);
    assert!(body_of(&raw).contains("UID:e-nouid\r\n"));

    // A recurring resource is the MASTER: the GET carries the
    // RRULE + EXDATE verbatim and exactly one VEVENT (never an
    // expansion), and the master round-trips through a PUT of
    // its own GET body with its content fields unchanged.
    let rec = ics("e-rec", "Weekly Sync", "RRULE:FREQ=WEEKLY;COUNT=4\r\nEXDATE:20270308T100000Z\r\n");
    let (status, raw) = dav_put(&addr, &cid, "e-rec", OWNER, &[], &rec);
    assert_eq!(status, 201, "{raw}");
    let rec_etag1 = etag_of(&raw);
    let (status, raw) = dav_get(&addr, &cid, "e-rec", OWNER);
    assert_eq!(status, 200);
    let master1 = body_of(&raw).to_string();
    assert_eq!(master1.matches("BEGIN:VEVENT").count(), 1, "{master1}");
    assert!(master1.contains("RRULE:FREQ=WEEKLY;COUNT=4\r\n"), "{master1}");
    assert!(master1.contains("EXDATE:20270308T100000Z\r\n"), "{master1}");
    let (status, raw) =
        dav_put(&addr, &cid, "e-rec", OWNER, &[("If-Match", &rec_etag1)], &master1);
    assert_eq!(status, 200, "{raw}");
    let (status, raw) = dav_get(&addr, &cid, "e-rec", OWNER);
    assert_eq!(status, 200);
    let master2 = body_of(&raw);
    let content_lines = |doc: &str| -> Vec<String> {
        doc.lines()
            .filter(|l| {
                l.starts_with("UID:")
                    || l.starts_with("DTSTART")
                    || l.starts_with("DTEND")
                    || l.starts_with("SUMMARY:")
                    || l.starts_with("RRULE:")
                    || l.starts_with("EXDATE")
                    || l.starts_with("STATUS:")
            })
            .map(|l| l.to_string())
            .collect()
    };
    assert_eq!(content_lines(master2), content_lines(&master1));
    // And the DAV-created master is an ordinary event through
    // the JSON API — the view Meet reads — carrying the rule.
    let (status, view) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cid}/events/e-rec"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["title"], "Weekly Sync");
    assert_eq!(view["rrule"], "FREQ=WEEKLY;COUNT=4");

    // DELETE honors If-Match the same way: stale → 412 and the
    // resource survives; current → 204 and it is gone.
    let (status, _) = request_raw(
        &addr,
        "DELETE",
        &format!("/caldav/{cid}/e-new.ics"),
        Some(OWNER),
        &[("If-Match", &etag1)],
        None,
    );
    assert_eq!(status, 412);
    let (status, _) = dav_get(&addr, &cid, "e-new", OWNER);
    assert_eq!(status, 200);
    let (status, raw) = request_raw(
        &addr,
        "DELETE",
        &format!("/caldav/{cid}/e-new.ics"),
        Some(OWNER),
        &[("If-Match", &etag2)],
        None,
    );
    assert_eq!(status, 204, "{raw}");
    let (status, _) = dav_get(&addr, &cid, "e-new", OWNER);
    assert_eq!(status, 404);
    // The JSON API agrees the event is gone (a DAV delete is a
    // real removal on the shared store).
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cid}/events/e-new"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn caldav_propfind_depth_escaping_and_acl() {
    let (addr, _store) = start_server();
    // XML-special characters in the calendar name AND an event
    // title: both must reach the wire escaped, never raw.
    let cal = create_calendar(&addr, OWNER, "Tom & Jerry <Cals>");
    let cid = cal["id"].as_str().unwrap().to_string();
    let tricky = create_event(
        &addr,
        OWNER,
        &cid,
        json!({ "title": "A & B <Meet> \"Q\"", "start": START, "end": END }),
    );
    let eid = tricky["id"].as_str().unwrap().to_string();
    let href = format!("/caldav/{cid}/{eid}.ics");
    share(&addr, &cid, "alice", "viewer");

    let propfind = |token: Option<&str>, depth: Option<&str>| {
        let headers: Vec<(&str, &str)> = depth.map(|d| vec![("Depth", d)]).unwrap_or_default();
        request_raw(&addr, "PROPFIND", &format!("/caldav/{cid}/"), token, &headers, None)
    };

    // No token → 401; a stranger (Bob, no grant) → 404 isolation.
    let (status, _) = propfind(None, Some("0"));
    assert_eq!(status, 401);
    let (status, _) = propfind(Some(BOB), Some("0"));
    assert_eq!(status, 404);

    // Depth 0: the collection alone — escaped displayname,
    // collection+calendar resourcetype, the sync token, and the
    // supported-report-set naming sync-collection.
    let (status, raw) = propfind(Some(OWNER), Some("0"));
    assert_eq!(status, 207, "{raw}");
    assert!(raw.to_lowercase().contains("content-type: application/xml"), "{raw}");
    let body = body_of(&raw);
    assert_eq!(response_count(body), 1);
    assert!(body.contains("Tom &amp; Jerry &lt;Cals&gt;"), "{body}");
    assert!(!body.contains("<Cals>"), "calendar name must be escaped: {body}");
    assert!(body.contains("<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>"));
    assert!(body.contains("<D:sync-token>"), "{body}");
    assert!(body.contains("<CS:getctag>"), "{body}");
    assert!(body.contains("<D:supported-report-set>"), "{body}");
    assert!(body.contains("<D:sync-collection/>"), "{body}");
    assert!(!body.contains(&href), "depth 0 names no members: {body}");

    // An absent Depth header is treated as 0 (the stated subset
    // choice): collection only.
    let (status, raw) = propfind(Some(OWNER), None);
    assert_eq!(status, 207);
    assert_eq!(response_count(body_of(&raw)), 1);

    // Depth 1: collection + the member, with its escaped title
    // and its (quote-escaped) ETag and content type.
    let (status, raw) = propfind(Some(OWNER), Some("1"));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert_eq!(response_count(body), 2);
    let block = response_block(body, &href).expect("member is named");
    assert!(block.contains("A &amp; B &lt;Meet&gt; &quot;Q&quot;"), "{block}");
    assert!(!block.contains("<Meet>"), "event title must be escaped: {block}");
    assert!(block.contains("<D:getcontenttype>text/calendar; charset=utf-8</D:getcontenttype>"));
    assert_eq!(block_etag(block), tricky["etag"].as_str().unwrap());

    // Depth infinity is refused 403 with the RFC error element.
    let (status, raw) = propfind(Some(OWNER), Some("infinity"));
    assert_eq!(status, 403, "{raw}");
    assert!(body_of(&raw).contains("propfind-finite-depth"), "{raw}");

    // PROPFIND on the resource itself (Depth 0) names just it.
    let (status, raw) = request_raw(
        &addr,
        "PROPFIND",
        &format!("/caldav/{cid}/{eid}.ics"),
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
    let (status, _) = dav_get(&addr, &cid, &eid, ALICE);
    assert_eq!(status, 200);
    let (status, _) = sync_report(&addr, &cid, ALICE, None);
    assert_eq!(status, 207);
    let (status, _) =
        dav_put(&addr, &cid, "e-viewer", ALICE, &[], &ics("e-viewer", "Nope", ""));
    assert_eq!(status, 403);
    let (status, _) = request_raw(
        &addr,
        "DELETE",
        &format!("/caldav/{cid}/{eid}.ics"),
        Some(ALICE),
        &[],
        None,
    );
    assert_eq!(status, 403);
    // A collection GET / a resource REPORT are 405s, not silence.
    // (L-128 edit, disclosed: this block previously asserted the
    // free-busy REPORT was refused as unimplemented — the same
    // assertion L-127 had earlier moved off calendar-query when
    // that landed. L-128 implements free-busy, so the block now
    // pins its success instead; free-busy is exercised in full
    // in dav_freebusy_discovery.rs.)
    let (status, _) =
        request_raw(&addr, "GET", &format!("/caldav/{cid}/"), Some(OWNER), &[], None);
    assert_eq!(status, 405);
    let query_body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:free-busy-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20270301T000000Z\" end=\"20270401T000000Z\"/></C:free-busy-query>";
    let (status, raw) = request_raw(
        &addr,
        "REPORT",
        &format!("/caldav/{cid}/"),
        Some(OWNER),
        &[("Content-Type", "application/xml")],
        Some(query_body.as_bytes()),
    );
    assert_eq!(status, 200, "{raw}");
    assert!(body_of(&raw).contains("BEGIN:VFREEBUSY"), "{raw}");
}

#[test]
fn caldav_sync_two_way_end_to_end_and_restart() {
    let (addr, store_path) = start_server();
    let cal = create_calendar(&addr, OWNER, "SyncCal");
    let cid = cal["id"].as_str().unwrap().to_string();

    // Server seed: event A exists before the client ever syncs.
    let a = create_event(
        &addr,
        OWNER,
        &cid,
        json!({ "title": "Ann Server", "start": START, "end": END }),
    );
    let a_id = a["id"].as_str().unwrap().to_string();
    let a_href = format!("/caldav/{cid}/{a_id}.ics");
    let a_etag = a["etag"].as_str().unwrap().to_string();

    // -- Initial sync (empty token): the whole calendar, one
    //    member, and the token to present next time.
    let (status, raw) = sync_report(&addr, &cid, OWNER, Some(""));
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
        dav_put(&addr, &cid, "e-bob", OWNER, &[], &ics("e-bob", "Bob Client", ""));
    assert_eq!(status, 201, "{raw}");
    let b_etag1 = etag_of(&raw);
    let b_href = format!("/caldav/{cid}/e-bob.ics");
    let (status, raw) = dav_put(
        &addr,
        &cid,
        &a_id,
        OWNER,
        &[("If-Match", &a_etag)],
        &ics(&a_id, "Ann Server-Updated", ""),
    );
    assert_eq!(status, 200, "{raw}");
    let a_etag2 = etag_of(&raw);
    assert_ne!(a_etag2, a_etag);

    // The DAV-created event is visible through the JSON API —
    // the event view Meet reads — on the same store.
    let (status, view) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cid}/events/e-bob"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["title"], "Bob Client");
    assert_eq!(view["etag"], b_etag1);

    // -- Sync from token1 echoes exactly the client's two changes
    //    (coalesced, at their current ETags); the client stores
    //    the new token.
    let (status, raw) = sync_report(&addr, &cid, OWNER, Some(&token1));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 2, "{body}");
    assert_eq!(block_etag(response_block(&body, &a_href).unwrap()), a_etag2);
    assert_eq!(block_etag(response_block(&body, &b_href).unwrap()), b_etag1);
    let token2 = new_sync_token(&body);

    // -- Server-side changes through the JSON API (the surface
    //    Meet consumes): create C, replace B, delete A.
    let c = create_event(
        &addr,
        OWNER,
        &cid,
        json!({ "title": "Cid Server", "start": START, "end": END }),
    );
    let c_id = c["id"].as_str().unwrap().to_string();
    let c_href = format!("/caldav/{cid}/{c_id}.ics");
    let c_etag = c["etag"].as_str().unwrap().to_string();
    let (status, b2) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{cid}/events/e-bob"),
        Some(OWNER),
        Some(&json!({ "title": "Bob Server-Wins", "start": START, "end": END })),
    );
    assert_eq!(status, 200, "{b2}");
    let b_etag2 = b2["etag"].as_str().unwrap().to_string();
    assert_ne!(b_etag2, b_etag1);
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/calendars/{cid}/events/{a_id}"), Some(OWNER), None);
    assert_eq!(status, 200);

    // -- The next sync returns EXACTLY the server-side delta:
    //    C created, B updated, A as a 404 tombstone.
    let (status, raw) = sync_report(&addr, &cid, OWNER, Some(&token2));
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
        &cid,
        "e-bob",
        OWNER,
        &[("If-Match", &b_etag1)],
        &ics("e-bob", "Bob Client-Stale", ""),
    );
    assert_eq!(status, 412);
    let (status, raw) = dav_get(&addr, &cid, "e-bob", OWNER);
    assert_eq!(status, 200);
    assert!(body_of(&raw).contains("SUMMARY:Bob Server-Wins\r\n"), "{raw}");
    assert_eq!(etag_of(&raw), b_etag2);
    // Syncing from token2 again replays the same delta (the stale
    // PUT logged nothing), still naming the server's B.
    let (status, raw) = sync_report(&addr, &cid, OWNER, Some(&token2));
    assert_eq!(status, 207);
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 3);
    assert_eq!(block_etag(response_block(&body, &b_href).unwrap()), b_etag2);
    // And syncing from token3 is an empty delta at the same token.
    let (status, raw) = sync_report(&addr, &cid, OWNER, Some(&token3));
    assert_eq!(status, 207);
    let body = body_of(&raw).to_string();
    assert_eq!(response_count(&body), 0, "{body}");
    assert_eq!(new_sync_token(&body), token3);

    // -- Invalid tokens get the recoverable refusal: 403 with the
    //    valid-sync-token error, for an ahead token and for a
    //    token that is not a token at all.
    let (status, raw) = sync_report(&addr, &cid, OWNER, Some("999999"));
    assert_eq!(status, 403, "{raw}");
    assert!(body_of(&raw).contains("valid-sync-token"), "{raw}");
    let (status, raw) = sync_report(&addr, &cid, OWNER, Some("not-a-token"));
    assert_eq!(status, 403, "{raw}");
    assert!(body_of(&raw).contains("valid-sync-token"), "{raw}");

    // -- Restart: a fresh instance over the same store file. The
    //    token issued BEFORE the restart still yields exactly the
    //    same delta after it (log + tombstones are persisted).
    let addr2 = start_server_on(store_path);
    let (status, raw) = sync_report(&addr2, &cid, OWNER, Some(&token2));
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
        &format!("/caldav/{cid}/{c_id}.ics"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 204);
    let (status, raw) = sync_report(&addr2, &cid, OWNER, Some(&token2));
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
        &format!("/caldav/{cid}/"),
        Some(OWNER),
        &[("Depth", "0")],
        None,
    );
    assert_eq!(status, 207);
    let shown: u64 = new_sync_token(body_of(&raw)).parse().unwrap();
    assert!(shown > token3.parse::<u64>().unwrap());
}

#[test]
fn dav_attach_round_trips_between_dav_and_json() {
    // C-9 over CalDAV with NO DAV-specific code: attachments ride
    // the master resource's ICS in both directions.
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, "DavAttach");
    let cid = cal["id"].as_str().unwrap().to_string();

    // DAV PUT with an ATTACH creates the event; the JSON API (the
    // surface Meet reads) returns its attachments.
    let doc = ics(
        "e-attach",
        "Dav With Files",
        "ATTACH;VALUE=URI;FMTTYPE=application/pdf;X-FILENAME=agenda.pdf;X-SIZE=1234:https://example.com/files/agenda.pdf\r\nATTACH;VALUE=URI;X-FILENAME=notes.txt:drive:node-42\r\n",
    );
    let (status, raw) = dav_put(&addr, &cid, "e-attach", OWNER, &[], &doc);
    assert_eq!(status, 201, "{raw}");
    let (status, view) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cid}/events/e-attach"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{view}");
    assert_eq!(
        view["attachments"],
        json!([
            { "filename": "agenda.pdf", "content_type": "application/pdf",
              "reference": "https://example.com/files/agenda.pdf", "size_bytes": 1234 },
            { "filename": "notes.txt", "content_type": null,
              "reference": "drive:node-42", "size_bytes": null }
        ]),
        "{view}"
    );

    // A JSON-created attachment appears in the DAV GET's ICS.
    let ev = create_event(
        &addr,
        OWNER,
        &cid,
        json!({
            "title": "Json With Files", "start": START, "end": END,
            "attachments": [{ "filename": "agenda.pdf", "content_type": "application/pdf",
                               "reference": "https://example.com/files/agenda.pdf", "size_bytes": 1234 }]
        }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();
    let (status, raw) = dav_get(&addr, &cid, &eid, OWNER);
    assert_eq!(status, 200, "{raw}");
    let unfolded = body_of(&raw).replace("\r\n ", "");
    assert!(
        unfolded.contains(
            "ATTACH;VALUE=URI;FMTTYPE=application/pdf;X-FILENAME=agenda.pdf;X-SIZE=1234:https://example.com/files/agenda.pdf\r\n"
        ),
        "{raw}"
    );

    // A DAV PUT carrying an inline BINARY attachment is refused
    // with the parser's typed code and stores nothing.
    let binary = ics(
        "e-binary",
        "Binary",
        "ATTACH;VALUE=BINARY;ENCODING=BASE64;FMTTYPE=application/pdf:aGVsbG8=\r\n",
    );
    let (status, raw) = dav_put(&addr, &cid, "e-binary", OWNER, &[], &binary);
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("unsupported_attachment"), "{raw}");
    let (status, _) = dav_get(&addr, &cid, "e-binary", OWNER);
    assert_eq!(status, 404);
}
