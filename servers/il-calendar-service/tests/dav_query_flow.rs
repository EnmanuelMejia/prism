//! End-to-end exercise of the CalDAV query REPORTs (lane
//! L-127) over real HTTP: `calendar-query` (RFC 4791 §9.7) with
//! time-range filters served by the core's `expand` — proven
//! against the JSON range endpoint over the same data — plus
//! text-match / is-not-defined prop-filters, the refusal set
//! (valid-filter vs unsupported-filter), `calendar-multiget`
//! (§9.8) with mixed live / unknown / foreign hrefs, and the
//! PROPFIND supported-report-set pinned against what the
//! service actually implements.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// 2027-03-01T10:00:00Z / 11:00:00Z (a Monday).
const START: i64 = 1_803_895_200;
const END: i64 = 1_803_898_800;
/// 2027-03-10T10:00:00Z / 11:00:00Z.
const BETA_START: i64 = 1_804_672_800;
const BETA_END: i64 = 1_804_676_400;
/// 2027-03-05T00:00:00Z and 2027-03-20T00:00:00Z (query window).
const WIN_START: i64 = 1_804_204_800;
const WIN_END: i64 = 1_805_500_800;

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-davquery-test-{}-{}.json",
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

fn ics_doc(uid: &str, dtstart: &str, dtend: &str, summary: &str, extra: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Interstitium Labs//il-calendar-core//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:{dtstart}\r\nDTEND:{dtend}\r\nSUMMARY:{summary}\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn dav_put(addr: &str, cal_id: &str, event_id: &str, token: &str, body: &str) -> (u16, String) {
    request_raw(
        addr,
        "PUT",
        &format!("/caldav/{cal_id}/{event_id}.ics"),
        Some(token),
        &[],
        Some(body.as_bytes()),
    )
}

fn report(addr: &str, cal_id: &str, token: Option<&str>, body: &str) -> (u16, String) {
    request_raw(
        addr,
        "REPORT",
        &format!("/caldav/{cal_id}/"),
        token,
        &[("Content-Type", "application/xml")],
        Some(body.as_bytes()),
    )
}

fn calendar_query(addr: &str, cal_id: &str, token: Option<&str>, inner: &str) -> (u16, String) {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">{inner}</C:calendar-query>"
    );
    report(addr, cal_id, token, &body)
}

/// A calendar-query whose prop selection asks for getetag +
/// calendar-data and whose filter is the given VEVENT
/// comp-filter content wrapped the RFC way.
fn query_filter(addr: &str, cal_id: &str, token: &str, vevent_inner: &str) -> (u16, String) {
    let inner = format!(
        "<D:prop><D:getetag/><C:calendar-data/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">{vevent_inner}</C:comp-filter></C:comp-filter></C:filter>"
    );
    calendar_query(addr, cal_id, Some(token), &inner)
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

/// The event ids a multistatus names, via their hrefs.
fn href_event_ids(raw_body: &str, cal_id: &str) -> BTreeSet<String> {
    let prefix = format!("<D:href>/caldav/{cal_id}/");
    let mut out = BTreeSet::new();
    let mut rest = raw_body;
    while let Some(at) = rest.find(&prefix) {
        let tail = &rest[at + prefix.len()..];
        let end = tail.find(".ics</D:href>").expect("href closes");
        out.insert(tail[..end].to_string());
        rest = &tail[end..];
    }
    out
}

/// The standard fixture: Alpha (Mar 1, location + description),
/// Beta (Mar 10, bare), a weekly master (Mar 1, COUNT=4, Mar 8
/// EXDATEd), a cancelled event (Mar 12), and an event with an
/// attendee (Mar 3). Returns (cal_id, ids by role).
struct Fixture {
    cid: String,
    alpha: String,
    beta: String,
    weekly: String,
    cancelled: String,
    attendee: String,
}

fn fixture(addr: &str) -> Fixture {
    let cal = create_calendar(addr, OWNER, "QueryCal");
    let cid = cal["id"].as_str().unwrap().to_string();
    let alpha = create_event(
        addr,
        OWNER,
        &cid,
        json!({
            "title": "Alpha Standup",
            "start": START,
            "end": END,
            "location": "Room 1",
            "description": "Daily sync notes"
        }),
    );
    let beta = create_event(
        addr,
        OWNER,
        &cid,
        json!({ "title": "Beta Review", "start": BETA_START, "end": BETA_END }),
    );
    let (status, _) = dav_put(
        addr,
        &cid,
        "e-weekly",
        OWNER,
        &ics_doc(
            "e-weekly",
            "20270301T100000Z",
            "20270301T110000Z",
            "Weekly Sync",
            "RRULE:FREQ=WEEKLY;COUNT=4\r\nEXDATE:20270308T100000Z\r\n",
        ),
    );
    assert_eq!(status, 201);
    let (status, _) = dav_put(
        addr,
        &cid,
        "e-cancelled",
        OWNER,
        &ics_doc(
            "e-cancelled",
            "20270312T100000Z",
            "20270312T110000Z",
            "Called Off",
            "STATUS:CANCELLED\r\n",
        ),
    );
    assert_eq!(status, 201);
    let (status, _) = dav_put(
        addr,
        &cid,
        "e-attendee",
        OWNER,
        &ics_doc(
            "e-attendee",
            "20270303T100000Z",
            "20270303T110000Z",
            "Planning",
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n",
        ),
    );
    assert_eq!(status, 201);
    Fixture {
        cid,
        alpha: alpha["id"].as_str().unwrap().to_string(),
        beta: beta["id"].as_str().unwrap().to_string(),
        weekly: "e-weekly".to_string(),
        cancelled: "e-cancelled".to_string(),
        attendee: "e-attendee".to_string(),
    }
}

#[test]
fn calendar_query_time_range_agrees_with_json_range() {
    let (addr, _store) = start_server();
    let fx = fixture(&addr);

    // The JSON range endpoint over the window (core expand).
    let (status, occ) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{}/occurrences?start={WIN_START}&end={WIN_END}",
            fx.cid
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{occ}");
    let json_ids: BTreeSet<String> = occ["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["event_id"].as_str().unwrap().to_string())
        .collect();
    // Beta (Mar 10), the weekly master (Mar 15 occurrence — the
    // Mar 8 one is EXDATEd), and the cancelled event (Mar 12;
    // expand applies no status policy, and neither does the
    // query). Alpha (Mar 1) and Planning (Mar 3) are outside.
    let expected: BTreeSet<String> =
        [fx.beta.clone(), fx.weekly.clone(), fx.cancelled.clone()].into_iter().collect();
    assert_eq!(json_ids, expected, "JSON range set: {occ}");

    // The DAV time-range query over the same window returns the
    // same set — as MASTER resources (one VEVENT each, the
    // weekly carrying its RRULE verbatim).
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:time-range start=\"20270305T000000Z\" end=\"20270320T000000Z\"/>",
    );
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert_eq!(href_event_ids(body, &fx.cid), expected);
    assert_eq!(response_count(body), 3);
    let weekly_block = response_block(body, &format!("/caldav/{}/e-weekly.ics", fx.cid))
        .expect("the master is returned");
    assert!(weekly_block.contains("RRULE:FREQ=WEEKLY;COUNT=4"), "{weekly_block}");
    assert!(weekly_block.contains("<C:calendar-data>"), "{weekly_block}");
    assert_eq!(weekly_block.matches("BEGIN:VEVENT").count(), 1, "{weekly_block}");

    // A window whose only weekly occurrence is the EXDATEd one:
    // both surfaces agree the master does not match.
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:time-range start=\"20270307T000000Z\" end=\"20270309T000000Z\"/>",
    );
    assert_eq!(status, 207);
    assert_eq!(response_count(body_of(&raw)), 0);
    let (status, occ) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{}/occurrences?start=1804377600&end=1804550400",
            fx.cid
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(occ["occurrences"].as_array().unwrap().len(), 0);

    // An open-ended range (start only) reaches the series tail.
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:time-range start=\"20270321T000000Z\"/>",
    );
    assert_eq!(status, 207);
    let ids = href_event_ids(body_of(&raw), &fx.cid);
    assert_eq!(ids, [fx.weekly.clone()].into_iter().collect::<BTreeSet<String>>());
}

#[test]
fn calendar_query_text_filters_and_prop_selection() {
    let (addr, _store) = start_server();
    let fx = fixture(&addr);
    let ids = |raw: &str| href_event_ids(body_of(raw), &fx.cid);
    let one = |s: &str| [s.to_string()].into_iter().collect::<BTreeSet<String>>();

    // SUMMARY contains, case-insensitive under the default
    // collation — the JSON search rule.
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:prop-filter name=\"SUMMARY\"><C:text-match>standup</C:text-match></C:prop-filter>",
    );
    assert_eq!(status, 207, "{raw}");
    assert_eq!(ids(&raw), one(&fx.alpha));
    // equals under i;octet is case-SENSITIVE (the documented
    // RFC-collation difference): the lowercase needle misses,
    // the exact one hits.
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:prop-filter name=\"SUMMARY\"><C:text-match collation=\"i;octet\" match-type=\"equals\">alpha standup</C:text-match></C:prop-filter>",
    );
    assert_eq!(status, 207);
    assert_eq!(response_count(body_of(&raw)), 0);
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:prop-filter name=\"SUMMARY\"><C:text-match collation=\"i;octet\" match-type=\"equals\">Alpha Standup</C:text-match></C:prop-filter>",
    );
    assert_eq!(status, 207);
    assert_eq!(ids(&raw), one(&fx.alpha));
    // Negated contains: everything but Alpha.
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:prop-filter name=\"SUMMARY\"><C:text-match negate-condition=\"yes\">standup</C:text-match></C:prop-filter>",
    );
    assert_eq!(status, 207);
    assert_eq!(ids(&raw).len(), 4);
    assert!(!ids(&raw).contains(&fx.alpha));
    // DESCRIPTION and STATUS and ATTENDEE filters.
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:prop-filter name=\"DESCRIPTION\"><C:text-match>sync notes</C:text-match></C:prop-filter>",
    );
    assert_eq!(status, 207);
    assert_eq!(ids(&raw), one(&fx.alpha));
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:prop-filter name=\"STATUS\"><C:text-match match-type=\"equals\">CANCELLED</C:text-match></C:prop-filter>",
    );
    assert_eq!(status, 207);
    assert_eq!(ids(&raw), one(&fx.cancelled));
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:prop-filter name=\"ATTENDEE\"><C:text-match>alice@</C:text-match></C:prop-filter>",
    );
    assert_eq!(status, 207);
    assert_eq!(ids(&raw), one(&fx.attendee));
    // is-not-defined LOCATION: every event but Alpha.
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:prop-filter name=\"LOCATION\"><C:is-not-defined/></C:prop-filter>",
    );
    assert_eq!(status, 207);
    let got = ids(&raw);
    assert_eq!(got.len(), 4);
    assert!(!got.contains(&fx.alpha));
    // AND semantics: time-range AND prop-filter together.
    let (status, raw) = query_filter(
        &addr,
        &fx.cid,
        OWNER,
        "<C:time-range start=\"20270305T000000Z\" end=\"20270320T000000Z\"/><C:prop-filter name=\"SUMMARY\"><C:text-match>sync</C:text-match></C:prop-filter>",
    );
    assert_eq!(status, 207);
    assert_eq!(ids(&raw), one(&fx.weekly));
    // No filter element at all: the whole collection.
    let (status, raw) = calendar_query(
        &addr,
        &fx.cid,
        Some(OWNER),
        "<D:prop><D:getetag/><C:calendar-data/></D:prop>",
    );
    assert_eq!(status, 207);
    assert_eq!(response_count(body_of(&raw)), 5);

    // Property selection: getetag only — no calendar-data rides
    // along; propname — names only; an unknown requested prop is
    // a 404 propstat, not a silent drop.
    let (status, raw) = calendar_query(
        &addr,
        &fx.cid,
        Some(OWNER),
        "<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:prop-filter name=\"SUMMARY\"><C:text-match>standup</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter>",
    );
    assert_eq!(status, 207);
    let body = body_of(&raw);
    assert!(body.contains("<D:getetag>"), "{body}");
    assert!(!body.contains("calendar-data"), "{body}");
    let (status, raw) = calendar_query(
        &addr,
        &fx.cid,
        Some(OWNER),
        "<D:propname/><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:prop-filter name=\"SUMMARY\"><C:text-match>standup</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter>",
    );
    assert_eq!(status, 207);
    let body = body_of(&raw);
    assert!(body.contains("<C:calendar-data/>"), "{body}");
    assert!(!body.contains("SUMMARY:Alpha"), "{body}");
    let (status, raw) = calendar_query(
        &addr,
        &fx.cid,
        Some(OWNER),
        "<D:prop><D:getetag/><D:x-custom/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:prop-filter name=\"SUMMARY\"><C:text-match>standup</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter>",
    );
    assert_eq!(status, 207);
    let body = body_of(&raw);
    assert!(body.contains("<D:x-custom/>"), "{body}");
    assert!(body.contains("HTTP/1.1 404 Not Found"), "{body}");
    assert!(body.contains("<D:getetag>"), "{body}");
}

#[test]
fn calendar_query_refusals_are_typed() {
    let (addr, _store) = start_server();
    let fx = fixture(&addr);
    share(&addr, &fx.cid, "alice", "viewer");

    let expect = |inner: &str, status: u16, needle: &str| {
        let (s, raw) = calendar_query(&addr, &fx.cid, Some(OWNER), inner);
        assert_eq!(s, status, "{raw}");
        assert!(body_of(&raw).contains(needle), "{raw}");
    };
    // Malformed XML (unclosed root) → 403 valid-filter.
    let (s, raw) = report(
        &addr,
        &fx.cid,
        Some(OWNER),
        "<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:filter>",
    );
    assert_eq!(s, 403, "{raw}");
    assert!(body_of(&raw).contains("valid-filter"), "{raw}");
    // A bad time-range date-time, and an inverted range.
    expect(
        "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:time-range start=\"soon\" end=\"20270320T000000Z\"/></C:comp-filter></C:comp-filter></C:filter>",
        403,
        "valid-filter",
    );
    expect(
        "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:time-range start=\"20270320T000000Z\" end=\"20270305T000000Z\"/></C:comp-filter></C:comp-filter></C:filter>",
        403,
        "valid-filter",
    );
    // A comp-filter for a component this service does not carry.
    expect(
        "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VTODO\"/></C:comp-filter></C:filter>",
        403,
        "unsupported-filter",
    );
    // text-match on a non-text property.
    expect(
        "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:prop-filter name=\"DTSTART\"><C:text-match>2027</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter>",
        403,
        "unsupported-filter",
    );
    // A param-filter (PARTSTAT is modeled but not filtered).
    expect(
        "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:prop-filter name=\"ATTENDEE\"><C:param-filter name=\"PARTSTAT\"><C:text-match>ACCEPTED</C:text-match></C:param-filter></C:prop-filter></C:comp-filter></C:comp-filter></C:filter>",
        403,
        "unsupported-filter",
    );
    // (L-136 conversion, disclosed: this block asserted the
    // expanded-recurrence form is refused 403 unsupported-filter.
    // That form is now SERVED — the well-formed expand request
    // below answers 207 with expanded instances (full coverage in
    // dav_expand_flow.rs), and what remains a refusal is a
    // MALFORMED expand range: 403 valid-filter.)
    let (s, raw) = calendar_query(
        &addr,
        &fx.cid,
        Some(OWNER),
        "<D:prop><C:calendar-data><C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/></C:calendar-data></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"/></C:comp-filter></C:filter>",
    );
    assert_eq!(s, 207, "{raw}");
    assert!(body_of(&raw).contains("RECURRENCE-ID:"), "{raw}");
    expect(
        "<D:prop><C:calendar-data><C:expand start=\"20270301T000000Z\"/></C:calendar-data></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"/></C:comp-filter></C:filter>",
        403,
        "valid-filter",
    );
    // An unknown collation.
    expect(
        "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:prop-filter name=\"SUMMARY\"><C:text-match collation=\"i;unicode-casemap\">x</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter>",
        403,
        "unsupported-filter",
    );

    // ACL, identical to the rest of the DAV surface: no token →
    // 401, stranger → 404 isolation, an unknown calendar → 404,
    // and the Viewer READS (queries are reads).
    let (s, _) = calendar_query(&addr, &fx.cid, None, "<D:prop/>");
    assert_eq!(s, 401);
    let (s, _) = calendar_query(&addr, &fx.cid, Some(BOB), "<D:prop/>");
    assert_eq!(s, 404);
    let (s, _) = calendar_query(&addr, "no-such-cal", Some(OWNER), "<D:prop/>");
    assert_eq!(s, 404);
    let (s, raw) = query_filter(&addr, &fx.cid, ALICE, "");
    assert_eq!(s, 207, "{raw}");
    assert_eq!(response_count(body_of(&raw)), 5);
}

#[test]
fn calendar_multiget_mixed_hrefs() {
    let (addr, _store) = start_server();
    let fx = fixture(&addr);
    // A second calendar with its own event: its href is foreign
    // to the addressed collection and must read as a 404 entry.
    let other = create_calendar(&addr, OWNER, "OtherCal");
    let oid = other["id"].as_str().unwrap().to_string();
    let foreign = create_event(
        &addr,
        OWNER,
        &oid,
        json!({ "title": "Foreign", "start": START, "end": END }),
    );
    let foreign_id = foreign["id"].as_str().unwrap().to_string();
    share(&addr, &fx.cid, "alice", "viewer");

    let href = |id: &str| format!("/caldav/{}/{id}.ics", fx.cid);
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/><C:calendar-data/></D:prop><D:href>{}</D:href><D:href>{}</D:href><D:href>{}</D:href><D:href>/caldav/{}/{}.ics</D:href><D:href>/caldav/{}/</D:href><D:href>{}</D:href></C:calendar-multiget>",
        href(&fx.alpha),
        href("e-weekly"),
        href("e-missing"),
        oid,
        foreign_id,
        fx.cid,
        href(&fx.alpha),
    );
    let (status, raw) = report(&addr, &fx.cid, Some(OWNER), &body);
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    // One response per requested href, duplicates included, in
    // request order.
    assert_eq!(response_count(body), 6, "{body}");
    let first_alpha = body.find(&href(&fx.alpha)).unwrap();
    let weekly_at = body.find(&href("e-weekly")).unwrap();
    let missing_at = body.find(&href("e-missing")).unwrap();
    let foreign_at = body.find(&format!("/caldav/{oid}/{foreign_id}.ics")).unwrap();
    assert!(first_alpha < weekly_at && weekly_at < missing_at && missing_at < foreign_at);
    // Live entries carry data + the resource's ETag; the weekly
    // master carries its RRULE.
    let alpha_block = response_block(body, &href(&fx.alpha)).unwrap();
    assert!(alpha_block.contains("SUMMARY:Alpha Standup"), "{alpha_block}");
    assert!(alpha_block.contains("<D:getetag>"), "{alpha_block}");
    let weekly_block = response_block(body, &href("e-weekly")).unwrap();
    assert!(weekly_block.contains("RRULE:FREQ=WEEKLY;COUNT=4"), "{weekly_block}");
    // Unknown, foreign and collection hrefs are bare 404 entries
    // in the same multistatus — never a whole-request failure.
    for h in [href("e-missing"), format!("/caldav/{oid}/{foreign_id}.ics"), format!("/caldav/{}/", fx.cid)] {
        let block = response_block(body, &h).unwrap_or_else(|| panic!("entry for {h}: {body}"));
        assert!(block.contains("HTTP/1.1 404 Not Found"), "{block}");
        assert!(!block.contains("getetag"), "{block}");
    }
    // The duplicate Alpha href produced a second full response.
    assert_eq!(body.matches(&href(&fx.alpha)).count(), 2);

    // A getetag-only selection carries no calendar-data.
    let body2 = format!(
        "<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop><D:href>{}</D:href></C:calendar-multiget>",
        href(&fx.beta)
    );
    let (status, raw) = report(&addr, &fx.cid, Some(OWNER), &body2);
    assert_eq!(status, 207);
    assert!(!body_of(&raw).contains("calendar-data"), "{raw}");

    // A malformed multiget body is a typed 400, and ACL matches
    // the rest of the surface (Viewer reads, stranger 404, no
    // token 401, unknown collection 404 as a whole request).
    let (status, raw) = report(&addr, &fx.cid, Some(OWNER), "<C:calendar-multiget");
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("bad_request"), "{raw}");
    let (status, _) = report(&addr, &fx.cid, Some(ALICE), &body2);
    assert_eq!(status, 207);
    let (status, _) = report(&addr, &fx.cid, Some(BOB), &body2);
    assert_eq!(status, 404);
    let (status, _) = report(&addr, &fx.cid, None, &body2);
    assert_eq!(status, 401);
    let (status, _) = report(&addr, "no-such-cal", Some(OWNER), &body2);
    assert_eq!(status, 404);
}

#[test]
fn caldav_advertisement_matches_implementation() {
    let (addr, _store) = start_server();
    let fx = fixture(&addr);
    let (status, raw) = request_raw(
        &addr,
        "PROPFIND",
        &format!("/caldav/{}/", fx.cid),
        Some(OWNER),
        &[("Depth", "0")],
        None,
    );
    assert_eq!(status, 207);
    let body = body_of(&raw);
    // Exactly the four implemented REPORTs are advertised —
    // no more, no fewer. (L-128 edit, disclosed: this count
    // was three before the free-busy REPORT landed, and the
    // block below asserted its refusal; both now pin the
    // implemented reality instead.)
    assert_eq!(body.matches("<D:supported-report>").count(), 4, "{body}");
    assert!(body.contains("<D:sync-collection/>"), "{body}");
    assert!(body.contains("<C:calendar-query/>"), "{body}");
    assert!(body.contains("<C:calendar-multiget/>"), "{body}");
    assert!(body.contains("<C:free-busy-query/>"), "{body}");
    // The advertised free-busy REPORT answers: a VFREEBUSY
    // document for the addressed collection (exercised in
    // full, against the JSON answer, in
    // dav_freebusy_discovery.rs).
    let (status, raw) = report(
        &addr,
        &fx.cid,
        Some(OWNER),
        "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20270301T000000Z\" end=\"20270401T000000Z\"/></C:free-busy-query>",
    );
    assert_eq!(status, 200, "{raw}");
    assert!(body_of(&raw).contains("BEGIN:VFREEBUSY"), "{raw}");
    // A REPORT against a resource (not the collection) is a
    // typed 405 — queries address collections.
    let (status, raw) = request_raw(
        &addr,
        "REPORT",
        &format!("/caldav/{}/e-weekly.ics", fx.cid),
        Some(OWNER),
        &[("Content-Type", "application/xml")],
        Some(b"<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>".as_slice()),
    );
    assert_eq!(status, 405, "{raw}");
    assert!(body_of(&raw).contains("method_not_allowed"), "{raw}");
}
