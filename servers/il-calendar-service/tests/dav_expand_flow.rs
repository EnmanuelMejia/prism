//! End-to-end exercise of the CalDAV expanded-recurrence form
//! (lane L-136, RFC 4791 §9.6.5 `expand` + §9.6.6
//! `limit-recurrence-set`) over real HTTP: instances instead of
//! the master, RECURRENCE-ID / EXDATE semantics, the
//! filter-selects × expand-bounds interaction, limit with and
//! without expand, the typed range discipline, the instance cap
//! (a typed error, never a truncation), and the multiget form.
//! The plain master form's byte-stability is pinned by the
//! pre-existing L-127 suite (dav_query_flow.rs), which passes
//! unmodified apart from its one disclosed conversion.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";

/// 2027-03-01T10:00:00Z / 11:00:00Z (a Monday).
const START: i64 = 1_803_895_200;
const END: i64 = 1_803_898_800;
/// 2027-03-10T10:00:00Z / 11:00:00Z.
const BETA_START: i64 = 1_804_672_800;
const BETA_END: i64 = 1_804_676_400;

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-davexpand-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(&[(OWNER, "owner-1")], None));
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

fn calendar_query(addr: &str, cal_id: &str, inner: &str) -> (u16, String) {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">{inner}</C:calendar-query>"
    );
    report(addr, cal_id, Some(OWNER), &body)
}

/// A calendar-query asking for getetag + calendar-data shaped
/// by `shape_xml` (the expand / limit elements, or empty for the
/// plain form), with an optional VEVENT filter inner XML.
fn shaped_query(
    addr: &str,
    cal_id: &str,
    shape_xml: &str,
    vevent_inner: Option<&str>,
) -> (u16, String) {
    let filter = match vevent_inner {
        Some(inner) => format!(
            "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">{inner}</C:comp-filter></C:comp-filter></C:filter>"
        ),
        None => String::new(),
    };
    let inner = format!(
        "<D:prop><D:getetag/><C:calendar-data>{shape_xml}</C:calendar-data></D:prop>{filter}"
    );
    calendar_query(addr, cal_id, &inner)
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

/// The fixture: Alpha (Mar 1, non-recurring), Beta (Mar 10,
/// non-recurring), and a weekly master (Mar 1, COUNT=4, Mar 8
/// EXDATEd, one attendee). Returns (cal_id, alpha_id, beta_id).
fn fixture(addr: &str) -> (String, String, String) {
    let cal = create_calendar(addr, OWNER, "ExpandCal");
    let cid = cal["id"].as_str().unwrap().to_string();
    let alpha = create_event(
        addr,
        OWNER,
        &cid,
        json!({ "title": "Alpha Standup", "start": START, "end": END }),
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
            "RRULE:FREQ=WEEKLY;COUNT=4\r\nEXDATE:20270308T100000Z\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n",
        ),
    );
    assert_eq!(status, 201);
    (
        cid,
        alpha["id"].as_str().unwrap().to_string(),
        beta["id"].as_str().unwrap().to_string(),
    )
}

const EXPAND_MARCH: &str =
    "<C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/>";

#[test]
fn expand_returns_instances_instead_of_the_master() {
    let (addr, _store) = start_server();
    let (cid, alpha, beta) = fixture(&addr);

    let (status, raw) = shaped_query(&addr, &cid, EXPAND_MARCH, None);
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    // All three resources answer; the weekly's member is the
    // ONLY one whose form changed.
    assert_eq!(response_count(body), 3, "{body}");
    assert_eq!(
        href_event_ids(body, &cid),
        [alpha.clone(), beta.clone(), "e-weekly".to_string()].into_iter().collect()
    );

    let weekly = response_block(body, &format!("/caldav/{cid}/e-weekly.ics")).unwrap();
    // One VEVENT per occurrence overlapping March: Mar 1, 15, 22
    // (COUNT=4 generates Mar 1/8/15/22; Mar 8 is EXDATEd and
    // simply does not appear).
    assert_eq!(weekly.matches("BEGIN:VEVENT").count(), 3, "{weekly}");
    // The master is REPLACED, not accompanied: no RRULE, no
    // EXDATE, and no VEVENT at the master's bare form — every
    // VEVENT carries a RECURRENCE-ID.
    assert!(!weekly.contains("RRULE"), "{weekly}");
    assert!(!weekly.contains("EXDATE"), "{weekly}");
    assert_eq!(weekly.matches("RECURRENCE-ID:").count(), 3, "{weekly}");
    // RECURRENCE-ID = each occurrence's generated start; the
    // instances share the master's UID; DTSTART/DTEND are each
    // occurrence's own window (start + the 1h master duration).
    assert!(weekly.contains("RECURRENCE-ID:20270301T100000Z"), "{weekly}");
    assert!(weekly.contains("RECURRENCE-ID:20270315T100000Z"), "{weekly}");
    assert!(weekly.contains("RECURRENCE-ID:20270322T100000Z"), "{weekly}");
    assert!(!weekly.contains("20270308T100000Z"), "{weekly}");
    assert_eq!(weekly.matches("UID:e-weekly").count(), 3, "{weekly}");
    assert!(weekly.contains("DTSTART:20270315T100000Z"), "{weekly}");
    assert!(weekly.contains("DTEND:20270315T110000Z"), "{weekly}");
    // Chronological instance order.
    let p1 = weekly.find("RECURRENCE-ID:20270301T100000Z").unwrap();
    let p2 = weekly.find("RECURRENCE-ID:20270315T100000Z").unwrap();
    let p3 = weekly.find("RECURRENCE-ID:20270322T100000Z").unwrap();
    assert!(p1 < p2 && p2 < p3, "{weekly}");
    // Per-master data rides on every instance: the attendee is
    // per-master data in this model and appears on all three.
    assert_eq!(weekly.matches("ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com").count(), 3, "{weekly}");
    assert_eq!(weekly.matches("SUMMARY:Weekly Sync").count(), 3, "{weekly}");
    // The member is still a response FOR the master resource:
    // its href and ETag are the resource's own.
    assert!(weekly.contains("<D:getetag>"), "{weekly}");

    // Non-recurring events return exactly as without expand:
    // one master VEVENT, no RECURRENCE-ID.
    let alpha_block = response_block(body, &format!("/caldav/{cid}/{alpha}.ics")).unwrap();
    assert_eq!(alpha_block.matches("BEGIN:VEVENT").count(), 1, "{alpha_block}");
    assert!(!alpha_block.contains("RECURRENCE-ID"), "{alpha_block}");
    assert!(alpha_block.contains("SUMMARY:Alpha Standup"), "{alpha_block}");
}

#[test]
fn expand_and_limit_ranges_are_required_and_strict() {
    let (addr, _store) = start_server();
    let (cid, _, _) = fixture(&addr);
    // The RFC makes both attributes REQUIRED on both elements:
    // missing, unparseable, inverted or empty ranges are 403
    // valid-filter — the same typed discipline as the filter's
    // own time-range.
    for shape in [
        "<C:expand end=\"20270401T000000Z\"/>",
        "<C:expand start=\"20270301T000000Z\"/>",
        "<C:expand start=\"soon\" end=\"20270401T000000Z\"/>",
        "<C:expand start=\"20270401T000000Z\" end=\"20270301T000000Z\"/>",
        "<C:expand start=\"20270301T000000Z\" end=\"20270301T000000Z\"/>",
        "<C:limit-recurrence-set start=\"20270301T000000Z\"/>",
        "<C:limit-recurrence-set start=\"20270401T000000Z\" end=\"20270301T000000Z\"/>",
    ] {
        let (status, raw) = shaped_query(&addr, &cid, shape, None);
        assert_eq!(status, 403, "{shape}: {raw}");
        assert!(body_of(&raw).contains("valid-filter"), "{shape}: {raw}");
    }
    // The same discipline on multiget.
    let (status, raw) = report(
        &addr,
        &cid,
        Some(OWNER),
        &format!(
            "<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data><C:expand start=\"20270301T000000Z\"/></C:calendar-data></D:prop><D:href>/caldav/{cid}/e-weekly.ics</D:href></C:calendar-multiget>"
        ),
    );
    assert_eq!(status, 403, "{raw}");
    assert!(body_of(&raw).contains("valid-filter"), "{raw}");
}

#[test]
fn filter_selects_resources_and_expand_bounds_instances() {
    let (addr, _store) = start_server();
    let (cid, _, _) = fixture(&addr);
    let weekly_href = format!("/caldav/{cid}/e-weekly.ics");

    // The filter's time-range (Mar 14–16) selects the weekly
    // master through its Mar 15 occurrence; the expand range
    // (all of March) bounds the instances — including Mar 1
    // and Mar 22, which lie OUTSIDE the filter range. The
    // filter picks the resource; expand picks its instances.
    let (status, raw) = shaped_query(
        &addr,
        &cid,
        EXPAND_MARCH,
        Some("<C:time-range start=\"20270314T000000Z\" end=\"20270316T000000Z\"/>"),
    );
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert_eq!(response_count(body), 1, "{body}");
    let weekly = response_block(body, &weekly_href).unwrap();
    assert_eq!(weekly.matches("BEGIN:VEVENT").count(), 3, "{weekly}");

    // The mirror image: a wide filter range, a narrow expand
    // range — exactly the Mar 15 instance survives.
    let (status, raw) = shaped_query(
        &addr,
        &cid,
        "<C:expand start=\"20270314T000000Z\" end=\"20270316T000000Z\"/>",
        Some("<C:time-range start=\"20270301T000000Z\" end=\"20270401T000000Z\"/>"),
    );
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    let weekly = response_block(body, &weekly_href).unwrap();
    assert_eq!(weekly.matches("BEGIN:VEVENT").count(), 1, "{weekly}");
    assert!(weekly.contains("RECURRENCE-ID:20270315T100000Z"), "{weekly}");

    // Selected by the filter but with NO occurrence inside the
    // expand range (the series ends Mar 22; the window is
    // Mar 23–25): the resource contributes no member at all.
    let (status, raw) = shaped_query(
        &addr,
        &cid,
        "<C:expand start=\"20270323T000000Z\" end=\"20270325T000000Z\"/>",
        Some("<C:time-range start=\"20270314T000000Z\" end=\"20270316T000000Z\"/>"),
    );
    assert_eq!(status, 207, "{raw}");
    assert_eq!(response_count(body_of(&raw)), 0, "{raw}");
}

#[test]
fn limit_recurrence_set_without_expand_bounds_the_set() {
    let (addr, _store) = start_server();
    let (cid, alpha, beta) = fixture(&addr);
    let all: BTreeSet<String> =
        [alpha.clone(), beta.clone(), "e-weekly".to_string()].into_iter().collect();

    // A limit range the weekly set intersects (Mar 5–20 covers
    // the Mar 15 occurrence): the master returns WHOLE — one
    // VEVENT, RRULE + EXDATE verbatim, never truncated.
    let (status, raw) = shaped_query(
        &addr,
        &cid,
        "<C:limit-recurrence-set start=\"20270305T000000Z\" end=\"20270320T000000Z\"/>",
        None,
    );
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert_eq!(href_event_ids(body, &cid), all, "{body}");
    let weekly = response_block(body, &format!("/caldav/{cid}/e-weekly.ics")).unwrap();
    assert_eq!(weekly.matches("BEGIN:VEVENT").count(), 1, "{weekly}");
    assert!(weekly.contains("RRULE:FREQ=WEEKLY;COUNT=4"), "{weekly}");
    assert!(weekly.contains("EXDATE:20270308T100000Z"), "{weekly}");
    assert!(!weekly.contains("RECURRENCE-ID"), "{weekly}");

    // A limit range whose only weekly occurrence is the EXDATEd
    // one: the recurrence set does not intersect it, so the
    // master is excluded. Non-recurring events have no
    // recurrence set to bound and are unaffected.
    let (status, raw) = shaped_query(
        &addr,
        &cid,
        "<C:limit-recurrence-set start=\"20270307T000000Z\" end=\"20270309T000000Z\"/>",
        None,
    );
    assert_eq!(status, 207, "{raw}");
    let ids = href_event_ids(body_of(&raw), &cid);
    assert_eq!(ids, [alpha.clone(), beta.clone()].into_iter().collect(), "{raw}");

    // A limit range after the series has ended: same exclusion.
    let (status, raw) = shaped_query(
        &addr,
        &cid,
        "<C:limit-recurrence-set start=\"20270405T000000Z\" end=\"20270420T000000Z\"/>",
        None,
    );
    assert_eq!(status, 207, "{raw}");
    assert!(!href_event_ids(body_of(&raw), &cid).contains("e-weekly"), "{raw}");
}

#[test]
fn limit_with_expand_clips_to_the_intersection() {
    let (addr, _store) = start_server();
    let (cid, _, _) = fixture(&addr);
    let weekly_href = format!("/caldav/{cid}/e-weekly.ics");

    // Expand March ∩ limit Mar 14–31: Mar 15 and Mar 22 only.
    let shape = "<C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/><C:limit-recurrence-set start=\"20270314T000000Z\" end=\"20270331T000000Z\"/>";
    let (status, raw) = shaped_query(&addr, &cid, shape, None);
    assert_eq!(status, 207, "{raw}");
    let weekly = response_block(body_of(&raw), &weekly_href).unwrap();
    assert_eq!(weekly.matches("BEGIN:VEVENT").count(), 2, "{weekly}");
    assert!(weekly.contains("RECURRENCE-ID:20270315T100000Z"), "{weekly}");
    assert!(weekly.contains("RECURRENCE-ID:20270322T100000Z"), "{weekly}");
    assert!(!weekly.contains("RECURRENCE-ID:20270301T100000Z"), "{weekly}");

    // Disjoint ranges: the intersection is empty, so no member
    // of the collection answers (the non-recurring events fall
    // outside the intersected window too).
    let shape = "<C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/><C:limit-recurrence-set start=\"20270501T000000Z\" end=\"20270601T000000Z\"/>";
    let (status, raw) = shaped_query(&addr, &cid, shape, None);
    assert_eq!(status, 207, "{raw}");
    assert_eq!(response_count(body_of(&raw)), 0, "{raw}");
}

#[test]
fn expansion_cap_is_a_typed_error_never_a_truncation() {
    let (addr, _store) = start_server();
    let (cid, _, _) = fixture(&addr);
    // An open-ended daily series.
    let (status, _) = dav_put(
        &addr,
        &cid,
        "e-daily",
        OWNER,
        &ics_doc(
            "e-daily",
            "20270101T100000Z",
            "20270101T110000Z",
            "Daily Drill",
            "RRULE:FREQ=DAILY\r\n",
        ),
    );
    assert_eq!(status, 201);
    let daily_href = format!("/caldav/{cid}/e-daily.ics");
    let only_daily = Some(
        "<C:prop-filter name=\"SUMMARY\"><C:text-match>Daily Drill</C:text-match></C:prop-filter>",
    );

    // A month of daily instances is served whole: 31 VEVENTs.
    let (status, raw) = shaped_query(
        &addr,
        &cid,
        "<C:expand start=\"20270101T000000Z\" end=\"20270201T000000Z\"/>",
        only_daily,
    );
    assert_eq!(status, 207, "{raw}");
    let daily = response_block(body_of(&raw), &daily_href).unwrap();
    assert_eq!(daily.matches("BEGIN:VEVENT").count(), 31, "{daily}");
    assert_eq!(daily.matches("RECURRENCE-ID:").count(), 31, "{daily}");

    // Five years of daily instances exceeds the per-resource
    // cap: the whole REPORT fails with the typed error — the
    // client is never handed a silently truncated set.
    let (status, raw) = shaped_query(
        &addr,
        &cid,
        "<C:expand start=\"20270101T000000Z\" end=\"20320101T000000Z\"/>",
        only_daily,
    );
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("expansion_too_large"), "{raw}");
}

#[test]
fn multiget_serves_the_shaped_forms() {
    let (addr, _store) = start_server();
    let (cid, alpha, _) = fixture(&addr);
    let multiget = |shape_xml: &str, href: &str| {
        report(
            &addr,
            &cid,
            Some(OWNER),
            &format!(
                "<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/><C:calendar-data>{shape_xml}</C:calendar-data></D:prop><D:href>{href}</D:href></C:calendar-multiget>"
            ),
        )
    };
    let weekly_href = format!("/caldav/{cid}/e-weekly.ics");

    // Expand on a named recurring resource: its instances.
    let (status, raw) = multiget(EXPAND_MARCH, &weekly_href);
    assert_eq!(status, 207, "{raw}");
    let weekly = response_block(body_of(&raw), &weekly_href).unwrap();
    assert_eq!(weekly.matches("BEGIN:VEVENT").count(), 3, "{weekly}");
    assert!(weekly.contains("RECURRENCE-ID:20270315T100000Z"), "{weekly}");
    assert!(!weekly.contains("RRULE"), "{weekly}");

    // A limit range the set never intersects: the member still
    // answers (the client named this resource and it exists),
    // with an empty VCALENDAR — no instances in range.
    let (status, raw) = multiget(
        "<C:limit-recurrence-set start=\"20270307T000000Z\" end=\"20270309T000000Z\"/>",
        &weekly_href,
    );
    assert_eq!(status, 207, "{raw}");
    let weekly = response_block(body_of(&raw), &weekly_href).unwrap();
    assert!(weekly.contains("BEGIN:VCALENDAR"), "{weekly}");
    assert!(!weekly.contains("BEGIN:VEVENT"), "{weekly}");
    assert!(weekly.contains("HTTP/1.1 200 OK"), "{weekly}");

    // A non-recurring resource outside the expand window: the
    // same empty-VCALENDAR member (Alpha is Mar 1; the window
    // is Mar 5–20).
    let alpha_href = format!("/caldav/{cid}/{alpha}.ics");
    let (status, raw) = multiget(
        "<C:expand start=\"20270305T000000Z\" end=\"20270320T000000Z\"/>",
        &alpha_href,
    );
    assert_eq!(status, 207, "{raw}");
    let alpha_block = response_block(body_of(&raw), &alpha_href).unwrap();
    assert!(!alpha_block.contains("BEGIN:VEVENT"), "{alpha_block}");
    // And inside the window it returns in master form.
    let (status, raw) = multiget(EXPAND_MARCH, &alpha_href);
    assert_eq!(status, 207, "{raw}");
    let alpha_block = response_block(body_of(&raw), &alpha_href).unwrap();
    assert_eq!(alpha_block.matches("BEGIN:VEVENT").count(), 1, "{alpha_block}");
    assert!(alpha_block.contains("SUMMARY:Alpha Standup"), "{alpha_block}");
    assert!(!alpha_block.contains("RECURRENCE-ID"), "{alpha_block}");
}
