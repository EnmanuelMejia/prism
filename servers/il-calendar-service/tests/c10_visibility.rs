//! C-10 invitee-only visibility (lane L-138): the two-user
//! negative pins for the read surfaces the earlier lanes did not
//! already pin, the explicit free/busy detail-freedom pin, and
//! the attendee-relationship rule.
//!
//! Spec row C-10's parity is access control, not encryption:
//! event DETAILS (title, description, location, attendee list,
//! attachment metadata) are visible only to users with a
//! legitimate relationship to the event — the calendar owner and
//! the principals holding a C-2 sharing grant — enforced by the
//! service's one ACL (`visible` / `effective_access`) on every
//! read surface. Event content rests readable by the server
//! operator; that fact is stated in the service docs and on the
//! landing page, and no zero-knowledge claim is made anywhere.
//!
//! Already pinned elsewhere (cited, not duplicated here):
//! calendar get/list + events list + shares list + JSON export +
//! calendar-level occurrences for a stranger
//! (`calendar_crud_and_owner_isolation`), JSON + ICS export for a
//! stranger (`ics_export_acl_matches_json_and_rrule_is_the_core_string`),
//! invitation delivery lists for a stranger
//! (`unconfigured_default_generates_not_wired_records_and_email_sent_stays_false`),
//! import ACL (`import_acl_viewer_forbidden_stranger_not_found`),
//! subscription-link management + indistinguishable feed 404s
//! (tests/subscription_links.rs), DAV PROPFIND on a collection +
//! DAV free-busy on a collection for a stranger
//! (tests/caldav_flow.rs, tests/dav_freebusy_discovery.rs),
//! calendar-query + calendar-multiget for a stranger
//! (tests/dav_query_flow.rs), principal/home discovery filtering
//! (`discovery_principal_home_and_well_known`), and a recipient's
//! inbox PROPFIND naming anyone else
//! (tests/dav_scheduling_post.rs).
//!
//! The gaps pinned here: the JSON single-event / per-event
//! occurrences / reminder list / due list / JSON free-busy /
//! RSVP / reply-audit reads for a stranger; the DAV resource GET
//! + resource PROPFIND / sync-collection / expanded
//! calendar-query for a stranger; free/busy DETAIL-FREEDOM as an
//! explicit assertion (intervals only, no detail strings, on
//! every free/busy surface); and the attendee rule — being an
//! attendee confers NO read access by itself (JSON/DAV reads,
//! RSVP and iTIP REPLY all follow the calendar ACL), while the
//! copy delivered into the attendee's own scheduling inbox IS
//! theirs to read and no one else's.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";
const CAROL: &str = "tok-carol";

/// 2027-01-01T00:00:00Z.
const JAN1: i64 = 1_798_761_600;
const DAY: i64 = 86_400;
/// A timed slot: 2027-01-01 12:00 UTC, one hour.
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

// The fixture event's details. Spaceless tokens, so no iCalendar
// line folding or JSON escaping can split a needle across a
// boundary: if any of these strings appears in a response body,
// the detail leaked, whatever the status code says.
const TITLE: &str = "C10SecretTitleQzx";
const DESCRIPTION: &str = "C10SecretDescQzx";
const LOCATION: &str = "C10SecretLocQzx";
const GUEST: &str = "secret-guest@example.com";
const ATTACH_NAME: &str = "c10-secret-plan.pdf";
const ATTACH_REF: &str = "drive:c10-secret-ref";
const SECRETS: [&str; 6] = [TITLE, DESCRIPTION, LOCATION, GUEST, ATTACH_NAME, ATTACH_REF];

fn assert_detail_free(body: &str, surface: &str) {
    for secret in SECRETS {
        assert!(
            !body.contains(secret),
            "{surface} leaked event detail '{secret}': {body}"
        );
    }
}

fn start_server(pairs: &[(&str, &str)]) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-c10-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    let auth = ServiceAuth::new(pairs, None);
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(auth);
        il_calendar_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

fn suite_server() -> (String, PathBuf) {
    start_server(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")])
}

fn raw_request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.as_bytes()).unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(bytes).unwrap();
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
    let text = body.map(|b| b.to_string());
    let (status, raw) = raw_request(addr, method, path, token, &[], text.as_deref());
    (status, serde_json::from_str(&raw).unwrap_or(Value::Null))
}

/// The owner's calendar holding one secret event: every detail
/// field populated (description, location, an attendee, an
/// attachment, a reminder), recurring daily x3 so the expanded
/// forms have something to expand. Returns (cal_id, event_id).
fn secret_fixture(addr: &str) -> (String, String) {
    let (status, cal) = jrequest(
        addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "C10 Cal" })),
    );
    assert_eq!(status, 201, "create calendar: {cal}");
    let cal_id = cal["id"].as_str().unwrap().to_string();
    let (status, ev) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&json!({
            "title": TITLE,
            "description": DESCRIPTION,
            "location": LOCATION,
            "start": START,
            "end": END,
            "rrule": "FREQ=DAILY;COUNT=3",
            "attendees": [{ "email": GUEST }],
            "attachments": [{
                "filename": ATTACH_NAME,
                "content_type": "application/pdf",
                "reference": ATTACH_REF,
                "size_bytes": 4242,
            }],
            "reminders": [900],
        })),
    );
    assert_eq!(status, 201, "create event: {ev}");
    // The fixture really carries the details (the owner's own
    // read proves the needles exist to be leaked).
    for secret in SECRETS {
        assert!(ev.to_string().contains(secret), "fixture lost '{secret}': {ev}");
    }
    let event_id = ev["id"].as_str().unwrap().to_string();
    (cal_id, event_id)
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

#[test]
fn c10_json_detail_surfaces_hide_event_details_from_a_stranger() {
    let (addr, _store) = suite_server();
    let (cal, eid) = secret_fixture(&addr);
    // Bob holds no grant and no relationship to the event.

    // Single-event read.
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(BOB),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "JSON event get");

    // Per-event occurrence range query (the calendar-level form
    // is pinned in api_flow; this per-event form was not).
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{cal}/events/{eid}/occurrences?start={}&end={}",
            JAN1,
            JAN1 + 3 * DAY
        ),
        Some(BOB),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "JSON per-event occurrences");

    // Reminder list for the event.
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/reminders"),
        Some(BOB),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "JSON reminder list");

    // Due-reminder list for the calendar.
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{cal}/reminders/due?start={}&end={}",
            START - 900,
            START
        ),
        Some(BOB),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "JSON due reminders");

    // JSON free/busy for the calendar (the DAV form's stranger
    // case is pinned in dav_freebusy_discovery; this one was not).
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/freebusy?start={}&end={}", JAN1, JAN1 + DAY),
        Some(BOB),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "JSON freebusy");

    // RSVP: a stranger cannot act on the event either — and the
    // refusal leaks nothing and changes nothing.
    let (status, body) = raw_request(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal}/events/{eid}/rsvp"),
        Some(BOB),
        &[],
        Some(&json!({ "email": GUEST, "status": "accepted" }).to_string()),
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "JSON rsvp");
    let (status, view) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["attendees"][0]["status"], "needs_action", "{view}");

    // iTIP reply audit list (the invitation list's stranger case
    // is pinned in itip_scheduling; the audit list's was not).
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/itip-replies"),
        Some(BOB),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "JSON itip-replies");
}

#[test]
fn c10_dav_detail_surfaces_hide_event_details_from_a_stranger() {
    let (addr, _store) = suite_server();
    let (cal, eid) = secret_fixture(&addr);

    // Resource GET (PROPFIND on the collection is pinned in
    // caldav_flow; the resource GET / PROPFIND were not).
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/caldav/{cal}/{eid}.ics"),
        Some(BOB),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "DAV resource GET");

    let (status, body) = raw_request(
        &addr,
        "PROPFIND",
        &format!("/caldav/{cal}/{eid}.ics"),
        Some(BOB),
        &[("Depth", "0")],
        Some(""),
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "DAV resource PROPFIND");

    // sync-collection REPORT, initial sync (would otherwise
    // enumerate every member with its data).
    let sync_body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:sync-collection xmlns:D=\"DAV:\"><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>";
    let (status, body) = raw_request(
        &addr,
        "REPORT",
        &format!("/caldav/{cal}/"),
        Some(BOB),
        &[("Content-Type", "application/xml")],
        Some(sync_body),
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "DAV sync-collection");

    // calendar-query in the EXPANDED calendar-data form (the
    // plain form's stranger case is pinned in dav_query_flow;
    // the expanded form — one VEVENT per occurrence, details on
    // every instance — was not).
    let expand_body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/><C:calendar-data><C:expand start=\"20270101T000000Z\" end=\"20270110T000000Z\"/></C:calendar-data></D:prop></C:calendar-query>";
    let (status, body) = raw_request(
        &addr,
        "REPORT",
        &format!("/caldav/{cal}/"),
        Some(BOB),
        &[("Content-Type", "application/xml")],
        Some(expand_body),
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "DAV expanded calendar-query");
}

#[test]
fn c10_freebusy_answers_carry_intervals_only_no_details() {
    let (addr, _store) = suite_server();
    let (cal, _eid) = secret_fixture(&addr);
    // Alice may read free/busy (Viewer grant): her answers are
    // the positive case — intervals ARE returned — so detail
    // absence here is a property of the answer's shape, not of
    // an error.
    share(&addr, &cal, "alice", "view");
    // Bob has his own (empty) calendar and no access to the
    // owner's: the home free-busy target pools only his own.
    let (status, bob_cal) = jrequest(
        &addr,
        "POST",
        "/api/v1/calendars",
        Some(BOB),
        Some(&json!({ "name": "Bob Cal" })),
    );
    assert_eq!(status, 201, "{bob_cal}");

    let fb_body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:free-busy-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20270101T000000Z\" end=\"20270102T000000Z\"/></C:free-busy-query>";
    let period = "20270101T120000Z/20270101T130000Z";

    // JSON free/busy as the Viewer: exactly one busy interval
    // whose entries carry start/end and nothing else.
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/freebusy?start={}&end={}", JAN1, JAN1 + DAY),
        Some(ALICE),
        &[],
        None,
    );
    assert_eq!(status, 200, "{body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let busy = parsed["busy"].as_array().unwrap();
    assert_eq!(busy.len(), 1, "{body}");
    assert_eq!(busy[0]["start"], START);
    assert_eq!(busy[0]["end"], END);
    let mut keys: Vec<&str> = busy[0].as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["end", "start"], "busy entry keys: {body}");
    assert_detail_free(&body, "JSON freebusy (viewer)");
    assert!(!body.contains("SUMMARY") && !body.contains("title"), "{body}");

    // DAV free-busy REPORT on the collection, as the Viewer: a
    // VFREEBUSY document — the interval, and no VEVENT property
    // of any kind.
    let (status, body) = raw_request(
        &addr,
        "REPORT",
        &format!("/caldav/{cal}/"),
        Some(ALICE),
        &[("Content-Type", "application/xml")],
        Some(fb_body),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("BEGIN:VFREEBUSY"), "{body}");
    assert!(body.contains(&format!("FREEBUSY;FBTYPE=BUSY:{period}")), "{body}");
    for prop in ["SUMMARY", "DESCRIPTION", "LOCATION", "ATTENDEE", "ATTACH"] {
        assert!(!body.contains(prop), "VFREEBUSY carries {prop}: {body}");
    }
    assert_detail_free(&body, "DAV freebusy collection (viewer)");

    // DAV free-busy on the home target, as the OWNER: pooling
    // every accessible calendar still yields intervals only.
    let (status, body) = raw_request(
        &addr,
        "REPORT",
        "/caldav/",
        Some(OWNER),
        &[("Content-Type", "application/xml")],
        Some(fb_body),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&format!("FREEBUSY;FBTYPE=BUSY:{period}")), "{body}");
    assert_detail_free(&body, "DAV freebusy home (owner)");

    // ...and as Bob, who can access none of the owner's
    // calendars: an answer exists (his own pool) and it is
    // empty of the owner's intervals as well as their details.
    let (status, body) = raw_request(
        &addr,
        "REPORT",
        "/caldav/",
        Some(BOB),
        &[("Content-Type", "application/xml")],
        Some(fb_body),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("BEGIN:VFREEBUSY"), "{body}");
    assert!(!body.contains("FREEBUSY;"), "bob's pool must be empty: {body}");
    assert_detail_free(&body, "DAV freebusy home (unrelated caller)");
}

#[test]
fn c10_attendee_without_a_grant_reads_only_their_own_inbox_copy() {
    // Identities ARE the attendee addresses here (the
    // dav_scheduling_post arrangement): Carol is a local user
    // and an attendee of the organizer's event, and holds NO
    // sharing grant on the organizer's calendar.
    const ORGANIZER: &str = "organizer@example.com";
    const CAROL_ADDR: &str = "carol@example.com";
    let (addr, _store) = start_server(&[(OWNER, ORGANIZER), (CAROL, CAROL_ADDR)]);

    let (status, cal) = jrequest(
        &addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "C10 Attendee Cal" })),
    );
    assert_eq!(status, 201, "{cal}");
    let cal_id = cal["id"].as_str().unwrap().to_string();
    let (status, ev) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&json!({
            "title": TITLE,
            "description": DESCRIPTION,
            "location": LOCATION,
            "start": START,
            "end": END,
            "attendees": [{ "email": CAROL_ADDR }, { "email": "bob@external.example" }],
        })),
    );
    assert_eq!(status, 201, "create event: {ev}");
    let eid = ev["id"].as_str().unwrap().to_string();

    // The model's rule, negative side: attendee status alone
    // grants no read — Carol's JSON and DAV reads of the event
    // are the stranger's 404, detail-free...
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/events/{eid}"),
        Some(CAROL),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "attendee JSON event get (no grant)");
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/caldav/{cal_id}/{eid}.ics"),
        Some(CAROL),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "attendee DAV resource GET (no grant)");

    // ...she cannot RSVP through the JSON endpoint...
    let (status, body) = raw_request(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events/{eid}/rsvp"),
        Some(CAROL),
        &[],
        Some(&json!({ "email": CAROL_ADDR, "status": "accepted" }).to_string()),
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "attendee JSON rsvp (no grant)");

    // ...and she cannot submit an iTIP REPLY through the JSON
    // endpoint either: the reply path follows the calendar ACL
    // (a grant is what the L-137 reply test arranges first).
    let reply = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test Client//EN\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:{eid}\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:{TITLE}\r\nSEQUENCE:0\r\nORGANIZER:mailto:{ORGANIZER}\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:{CAROL_ADDR}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let (status, body) = raw_request(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events/{eid}/itip-reply"),
        Some(CAROL),
        &[],
        Some(&reply),
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "attendee JSON itip-reply (no grant)");
    // Nothing was applied by any of the attempts above.
    let (status, view) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["attendees"][0]["status"], "needs_action", "{view}");

    // The model's rule, positive side: what Carol DOES hold is
    // her own copy — the scheduling message the organizer's DAV
    // POST delivers into HER scheduling inbox.
    let request_msg = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test Client//EN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:{eid}\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:{TITLE}\r\nSEQUENCE:0\r\nORGANIZER:mailto:{ORGANIZER}\r\nATTENDEE:mailto:{CAROL_ADDR}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let (status, resp) = raw_request(
        &addr,
        "POST",
        &format!("/principals/{ORGANIZER}/outbox/"),
        Some(OWNER),
        &[
            ("Originator", &format!("mailto:{ORGANIZER}")),
            ("Recipient", &format!("mailto:{CAROL_ADDR}")),
        ],
        Some(&request_msg),
    );
    assert_eq!(status, 200, "{resp}");
    assert!(resp.contains("2.0;Success"), "{resp}");

    // Her inbox lists the deposit — carrying the event's details,
    // because it is HER copy of HER invitation...
    let (status, inbox) = raw_request(
        &addr,
        "PROPFIND",
        &format!("/principals/{CAROL_ADDR}/inbox/"),
        Some(CAROL),
        &[("Depth", "1")],
        Some(""),
    );
    assert_eq!(status, 207, "{inbox}");
    assert!(inbox.contains(TITLE), "her copy names the event: {inbox}");
    let marker = format!("/principals/{CAROL_ADDR}/inbox/");
    // The first marker occurrence is the collection's own href;
    // the item's id is the marker tail that names a member file
    // (the dav_scheduling_post helper's scan, same rule).
    let mut item_id = String::new();
    let mut rest = inbox.as_str();
    while let Some(pos) = rest.find(&marker) {
        let tail = &rest[pos + marker.len()..];
        if let Some(end) = tail.find(".ics") {
            let candidate = &tail[..end];
            if !candidate.is_empty() && !candidate.contains('/') && !candidate.contains('<') {
                item_id = candidate.to_string();
                break;
            }
        }
        rest = &rest[pos + marker.len()..];
    }
    assert!(!item_id.is_empty(), "no inbox item id in: {inbox}");
    let item_id = item_id.as_str();

    // ...and the deposited message itself reads back in full.
    let (status, item) = raw_request(
        &addr,
        "GET",
        &format!("/principals/{CAROL_ADDR}/inbox/{item_id}.ics"),
        Some(CAROL),
        &[],
        None,
    );
    assert_eq!(status, 200, "{item}");
    assert!(item.contains(&format!("SUMMARY:{TITLE}")), "{item}");
    assert!(item.contains(&format!("DESCRIPTION:{DESCRIPTION}")), "{item}");

    // No one else holds her copy: the organizer addressing
    // Carol's inbox paths is the usual 404 (a principal path
    // names its owner or no one), for the listing and the item.
    let (status, body) = raw_request(
        &addr,
        "PROPFIND",
        &format!("/principals/{CAROL_ADDR}/inbox/"),
        Some(OWNER),
        &[("Depth", "1")],
        Some(""),
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "organizer reading attendee inbox listing");
    let (status, body) = raw_request(
        &addr,
        "GET",
        &format!("/principals/{CAROL_ADDR}/inbox/{item_id}.ics"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_detail_free(&body, "organizer reading attendee inbox item");
}
