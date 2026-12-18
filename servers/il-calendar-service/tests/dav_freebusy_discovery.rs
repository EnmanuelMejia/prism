//! End-to-end exercise of the CalDAV free-busy REPORT and the
//! principal / home-set discovery surfaces (lane L-128) over
//! real HTTP: `free-busy-query` (RFC 4791 §9.9) on a calendar
//! collection — pinned to agree with the JSON free/busy
//! endpoint over the same data, the core's busy policy
//! (CONFIRMED only, merged) carried verbatim — and on the
//! calendar home; typed refusals; and discovery (RFC 5397 +
//! RFC 6764 shape): current-user-principal derived from the
//! authenticated identity, the principal URL's calendar-home-
//! set, the ACL-filtered home enumeration (two-user proof),
//! and the `.well-known/caldav` 308 redirect.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// 2027-03-01T10:00:00Z (a Monday) — the fixture's anchor.
const START: i64 = 1_803_895_200;
/// The query window: 2027-03-01T00:00:00Z .. 2027-03-20T00:00:00Z.
const WIN_START: i64 = 1_803_859_200;
const WIN_END: i64 = 1_805_500_800;
const WIN_START_S: &str = "20270301T000000Z";
const WIN_END_S: &str = "20270320T000000Z";

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-freebusy-test-{}-{}.json",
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

fn freebusy_report(addr: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
    request_raw(
        addr,
        "REPORT",
        path,
        token,
        &[("Content-Type", "application/xml")],
        Some(body.as_bytes()),
    )
}

fn freebusy_body(start: &str, end: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:free-busy-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"{start}\" end=\"{end}\"/></C:free-busy-query>"
    )
}

/// The FREEBUSY periods of a VFREEBUSY document, as
/// `start/end` string pairs in document order.
fn freebusy_periods(body: &str) -> Vec<String> {
    body.lines()
        .filter_map(|line| line.trim().strip_prefix("FREEBUSY;FBTYPE=BUSY:"))
        .map(|period| period.trim().to_string())
        .collect()
}

/// The fixture calendar's busy shape over the window, known
/// independently of either surface: Alpha 10:00-11:00 and Beta
/// 10:30-11:30 overlap and Gamma 11:30-12:00 touches, so the
/// core merges all three into 10:00-12:00; the tentative hold
/// at 12:00-13:00 and the cancelled event at 13:00-14:00 are
/// excluded by the core's CONFIRMED-only policy; the weekly
/// master (Mondays 15:00, COUNT=4 from Mar 1) contributes
/// Mar 1 / 8 / 15 inside the window. (unix pair, string pair)
fn expected_periods() -> Vec<(i64, i64, &'static str, &'static str)> {
    vec![
        (START, START + 7_200, "20270301T100000Z", "20270301T120000Z"),
        (START + 18_000, START + 21_600, "20270301T150000Z", "20270301T160000Z"),
        (START + 622_800, START + 626_400, "20270308T150000Z", "20270308T160000Z"),
        (START + 1_227_600, START + 1_231_200, "20270315T150000Z", "20270315T160000Z"),
    ]
}

fn fixture(addr: &str) -> String {
    let cal = create_calendar(addr, OWNER, "BusyCal");
    let cid = cal["id"].as_str().unwrap().to_string();
    create_event(addr, OWNER, &cid, json!({ "title": "Alpha", "start": START, "end": START + 3_600 }));
    create_event(
        addr,
        OWNER,
        &cid,
        json!({ "title": "Beta", "start": START + 1_800, "end": START + 5_400 }),
    );
    create_event(
        addr,
        OWNER,
        &cid,
        json!({ "title": "Gamma", "start": START + 5_400, "end": START + 7_200 }),
    );
    create_event(
        addr,
        OWNER,
        &cid,
        json!({
            "title": "Tentative Hold",
            "start": START + 7_200,
            "end": START + 10_800,
            "status": "tentative"
        }),
    );
    create_event(
        addr,
        OWNER,
        &cid,
        json!({
            "title": "Called Off",
            "start": START + 10_800,
            "end": START + 14_400,
            "status": "cancelled"
        }),
    );
    create_event(
        addr,
        OWNER,
        &cid,
        json!({
            "title": "Weekly Sync",
            "start": START + 18_000,
            "end": START + 21_600,
            "rrule": "FREQ=WEEKLY;COUNT=4"
        }),
    );
    cid
}

#[test]
fn freebusy_report_agrees_with_the_json_freebusy_answer() {
    let (addr, _store) = start_server();
    let cid = fixture(&addr);
    share(&addr, &cid, "alice", "viewer");

    // The JSON free/busy answer over the window (the core's
    // free_busy over this calendar's events).
    let (status, fb) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cid}/freebusy?start={WIN_START}&end={WIN_END}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{fb}");
    let json_busy: Vec<(i64, i64)> = fb["busy"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b["start"].as_i64().unwrap(), b["end"].as_i64().unwrap()))
        .collect();
    let expected = expected_periods();
    assert_eq!(
        json_busy,
        expected.iter().map(|(s, e, _, _)| (*s, *e)).collect::<Vec<_>>(),
        "JSON busy set: {fb}"
    );

    // The DAV free-busy REPORT over the same range and the same
    // calendar: a VFREEBUSY document whose periods are the JSON
    // answer's intervals, in the same order, in UTC form.
    let (status, raw) = freebusy_report(
        &addr,
        &format!("/caldav/{cid}/"),
        Some(OWNER),
        &freebusy_body(WIN_START_S, WIN_END_S),
    );
    assert_eq!(status, 200, "{raw}");
    assert!(raw.to_lowercase().contains("content-type: text/calendar"), "{raw}");
    let body = body_of(&raw);
    assert!(body.contains("BEGIN:VCALENDAR\r\n"), "{body}");
    assert!(body.contains("BEGIN:VFREEBUSY\r\n"), "{body}");
    assert!(body.contains("DTSTART:20270301T000000Z\r\n"), "{body}");
    assert!(body.contains("DTEND:20270320T000000Z\r\n"), "{body}");
    // UID + DTSTAMP ride the component (values are minted /
    // current time, so only their presence is pinned).
    assert!(body.lines().any(|l| l.starts_with("UID:")), "{body}");
    assert!(body.lines().any(|l| l.starts_with("DTSTAMP:")), "{body}");
    let periods = freebusy_periods(body);
    let expected_strings: Vec<String> =
        expected.iter().map(|(_, _, s, e)| format!("{s}/{e}")).collect();
    assert_eq!(periods, expected_strings, "{body}");
    // The agreement itself: same count as the JSON answer, and
    // every JSON interval is present in string form above (the
    // expected table is the bridge, checked against both).
    assert_eq!(periods.len(), json_busy.len());
    // No other busy type exists in this model.
    assert!(!body.contains("BUSY-TENTATIVE"), "{body}");
    assert!(!body.contains("BUSY-UNAVAILABLE"), "{body}");

    // A Viewer reads free/busy (it is a read); a stranger gets
    // the usual 404 isolation; no token is a 401.
    let (status, raw) = freebusy_report(
        &addr,
        &format!("/caldav/{cid}/"),
        Some(ALICE),
        &freebusy_body(WIN_START_S, WIN_END_S),
    );
    assert_eq!(status, 200, "{raw}");
    assert_eq!(freebusy_periods(body_of(&raw)), expected_strings);
    let (status, _) = freebusy_report(
        &addr,
        &format!("/caldav/{cid}/"),
        Some(BOB),
        &freebusy_body(WIN_START_S, WIN_END_S),
    );
    assert_eq!(status, 404);
    let (status, _) = freebusy_report(
        &addr,
        &format!("/caldav/{cid}/"),
        None,
        &freebusy_body(WIN_START_S, WIN_END_S),
    );
    assert_eq!(status, 401);
    let (status, _) = freebusy_report(
        &addr,
        "/caldav/no-such-cal/",
        Some(OWNER),
        &freebusy_body(WIN_START_S, WIN_END_S),
    );
    assert_eq!(status, 404);
}

#[test]
fn freebusy_report_home_target_and_typed_refusals() {
    let (addr, _store) = start_server();
    let cid = fixture(&addr);
    // A second calendar of the owner's, with one event the
    // collection target does NOT cover (Mar 2 09:00-10:00).
    let other = create_calendar(&addr, OWNER, "OtherCal");
    let oid = other["id"].as_str().unwrap().to_string();
    let day2 = START + 82_800; // 2027-03-02T09:00:00Z
    create_event(&addr, OWNER, &oid, json!({ "title": "Day Two", "start": day2, "end": day2 + 3_600 }));

    // The home target pools every accessible calendar into the
    // one core call: the collection's four periods plus Day
    // Two's, merged and sorted by the core.
    let (status, raw) = freebusy_report(
        &addr,
        "/caldav/",
        Some(OWNER),
        &freebusy_body(WIN_START_S, WIN_END_S),
    );
    assert_eq!(status, 200, "{raw}");
    let periods = freebusy_periods(body_of(&raw));
    assert_eq!(periods.len(), 5, "{raw}");
    assert!(periods.contains(&"20270302T090000Z/20270302T100000Z".to_string()), "{periods:?}");
    assert_eq!(periods[0], "20270301T100000Z/20270301T120000Z", "{periods:?}");
    // Bob can access no calendar here: his home answer is an
    // empty VFREEBUSY, not an error and never the owner's data.
    let (status, raw) = freebusy_report(
        &addr,
        "/caldav/",
        Some(BOB),
        &freebusy_body(WIN_START_S, WIN_END_S),
    );
    assert_eq!(status, 200, "{raw}");
    assert!(freebusy_periods(body_of(&raw)).is_empty(), "{raw}");
    assert!(body_of(&raw).contains("BEGIN:VFREEBUSY\r\n"), "{raw}");
    // No token on the home target → 401.
    let (status, _) =
        freebusy_report(&addr, "/caldav/", None, &freebusy_body(WIN_START_S, WIN_END_S));
    assert_eq!(status, 401);
    // A non-free-busy REPORT on the home is a typed 400.
    let (status, raw) = freebusy_report(
        &addr,
        "/caldav/",
        Some(OWNER),
        "<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>",
    );
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("unsupported_report"), "{raw}");

    // Malformed time-ranges are typed 400s, on the collection
    // target: a bad date-time, an inverted range, a missing
    // time-range element, a missing end.
    for bad in [
        freebusy_body("soon", WIN_END_S),
        freebusy_body(WIN_END_S, WIN_START_S),
        "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>".to_string(),
        "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20270301T000000Z\"/></C:free-busy-query>".to_string(),
    ] {
        let (status, raw) = freebusy_report(&addr, &format!("/caldav/{cid}/"), Some(OWNER), &bad);
        assert_eq!(status, 400, "{raw}");
        assert!(body_of(&raw).contains("invalid_time_range"), "{raw}");
    }
    // A body that is not a free-busy-query document at all,
    // sent as one, is a typed 400 bad_request.
    let (status, raw) = freebusy_report(
        &addr,
        &format!("/caldav/{cid}/"),
        Some(OWNER),
        "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range",
    );
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("bad_request"), "{raw}");
}

#[test]
fn discovery_principal_home_and_well_known() {
    let (addr, _store) = start_server();
    // Owner's private calendar + one shared with Alice; Bob's
    // own calendar.
    let private = create_calendar(&addr, OWNER, "PrivateCal");
    let private_id = private["id"].as_str().unwrap().to_string();
    let shared = create_calendar(&addr, OWNER, "SharedCal");
    let shared_id = shared["id"].as_str().unwrap().to_string();
    share(&addr, &shared_id, "alice", "viewer");
    let bobs = create_calendar(&addr, BOB, "BobCal");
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
    for path in ["/", "/caldav/", "/principals/owner-1/", "/.well-known/caldav"] {
        let method = if path.starts_with("/.well-known") { "GET" } else { "PROPFIND" };
        let (status, _) = request_raw(&addr, method, path, None, &[], None);
        assert_eq!(status, 401, "{method} {path}");
    }

    // The service root names the caller's principal, derived
    // from the session identity alone.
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
        body.contains("<C:calendar-home-set><D:href>/caldav/</D:href></C:calendar-home-set>"),
        "{body}"
    );
    // Alice's root names ALICE's principal, never the owner's.
    let (status, raw) = propfind("/", Some(ALICE), Some("0"));
    assert_eq!(status, 207);
    assert!(body_of(&raw).contains("/principals/alice/"), "{raw}");
    assert!(!body_of(&raw).contains("/principals/owner-1/"), "{raw}");

    // The principal URL itself: principal resourcetype, its
    // URL, and the calendar home set.
    let (status, raw) = propfind("/principals/alice/", Some(ALICE), Some("0"));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert!(body.contains("<D:resourcetype><D:principal/></D:resourcetype>"), "{body}");
    assert!(
        body.contains("<D:principal-url><D:href>/principals/alice/</D:href></D:principal-url>"),
        "{body}"
    );
    assert!(
        body.contains("<C:calendar-home-set><D:href>/caldav/</D:href></C:calendar-home-set>"),
        "{body}"
    );
    // A principal path naming someone else is a 404 for the
    // caller — the path segment is an address, never a source
    // of identity.
    let (status, _) = propfind("/principals/owner-1/", Some(ALICE), Some("0"));
    assert_eq!(status, 404);
    let (status, _) = propfind("/principals/alice/", Some(OWNER), Some("0"));
    assert_eq!(status, 404);
    // The bare /principals/ path serves the caller's own.
    let (status, raw) = propfind("/principals/", Some(BOB), Some("0"));
    assert_eq!(status, 207, "{raw}");
    assert!(body_of(&raw).contains("/principals/bob/"), "{raw}");

    // The home enumeration (Depth 1 on the home) is the
    // ACL-filtered set: Alice sees the shared calendar only —
    // not the owner's private one, not Bob's. The owner sees
    // both of his; Bob sees only his own.
    let (status, raw) = propfind("/caldav/", Some(ALICE), Some("1"));
    assert_eq!(status, 207, "{raw}");
    let alice_hrefs = hrefs(body_of(&raw));
    assert!(alice_hrefs.contains(&format!("/caldav/{shared_id}/")), "{alice_hrefs:?}");
    assert!(!alice_hrefs.contains(&format!("/caldav/{private_id}/")), "{alice_hrefs:?}");
    assert!(!alice_hrefs.contains(&format!("/caldav/{bob_id}/")), "{alice_hrefs:?}");
    let (status, raw) = propfind("/caldav/", Some(OWNER), Some("1"));
    assert_eq!(status, 207);
    let owner_hrefs = hrefs(body_of(&raw));
    assert!(owner_hrefs.contains(&format!("/caldav/{private_id}/")), "{owner_hrefs:?}");
    assert!(owner_hrefs.contains(&format!("/caldav/{shared_id}/")), "{owner_hrefs:?}");
    assert!(!owner_hrefs.contains(&format!("/caldav/{bob_id}/")), "{owner_hrefs:?}");
    let (status, raw) = propfind("/caldav/", Some(BOB), Some("1"));
    assert_eq!(status, 207);
    let bob_hrefs = hrefs(body_of(&raw));
    assert!(bob_hrefs.contains(&format!("/caldav/{bob_id}/")), "{bob_hrefs:?}");
    assert_eq!(bob_hrefs.len(), 3, "home root + Bob's principal + his one calendar: {bob_hrefs:?}");
    // Depth 0 on the home names no collections at all.
    let (status, raw) = propfind("/caldav/", Some(OWNER), Some("0"));
    assert_eq!(status, 207);
    assert!(!body_of(&raw).contains(&private_id), "{raw}");

    // The well-known URI redirects (308, the stated choice) to
    // the caller's own principal URL.
    let (status, raw) = request_raw(&addr, "GET", "/.well-known/caldav", Some(OWNER), &[], None);
    assert_eq!(status, 308, "{raw}");
    assert_eq!(header_of(&raw, "location"), Some("/principals/owner-1/"));
    let (status, raw) = request_raw(&addr, "GET", "/.well-known/caldav", Some(ALICE), &[], None);
    assert_eq!(status, 308);
    assert_eq!(header_of(&raw, "location"), Some("/principals/alice/"));
}
