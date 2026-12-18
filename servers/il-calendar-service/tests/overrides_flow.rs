//! RECURRENCE-ID detached single-occurrence edits (L-147) over
//! real HTTP: the JSON override endpoints (CRUD, ACL, typed
//! refusals, change-log visibility), free/busy agreement between
//! the JSON and DAV paths, the DAV resource form (GET returns
//! master + detached as one document; PUT accepts it back), the
//! DAV expanded form, and the subscription feed / export shape.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// 2027-01-01T00:00:00Z (a Friday).
const JAN1: i64 = 1_798_761_600;
const DAY: i64 = 86_400;
/// 2027-01-01 12:00 UTC, one hour.
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-overrides-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(
            &[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")],
            None,
        ));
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

fn create_calendar(addr: &str) -> String {
    let (status, resp) = jrequest(
        addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Personal" })),
    );
    assert_eq!(status, 201, "create calendar: {resp}");
    resp["id"].as_str().unwrap().to_string()
}

/// A daily COUNT=5 series from Jan 1 12:00, one hour each.
fn create_series(addr: &str, cal_id: &str) -> Value {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&json!({
            "title": "Standup",
            "start": START,
            "end": END,
            "rrule": "FREQ=DAILY;COUNT=5",
        })),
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
    assert!(status == 201 || status == 200, "share: {resp}");
}

fn put_override(
    addr: &str,
    token: &str,
    cal_id: &str,
    event_id: &str,
    rid: i64,
    payload: Value,
) -> (u16, Value) {
    jrequest(
        addr,
        "PUT",
        &format!("/api/v1/calendars/{cal_id}/events/{event_id}/overrides/{rid}"),
        Some(token),
        Some(&payload),
    )
}

fn sync_report(addr: &str, cal_id: &str, token_xml: Option<&str>) -> (u16, String) {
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
        Some(OWNER),
        &[("Content-Type", "application/xml")],
        Some(body.as_bytes()),
    )
}

fn new_sync_token(raw_body: &str) -> String {
    let marker = "<D:sync-token>";
    let start = raw_body.rfind(marker).expect("multistatus carries a sync-token") + marker.len();
    let end = raw_body[start..].find("</D:sync-token>").expect("sync-token closes") + start;
    raw_body[start..end].to_string()
}

#[test]
fn override_crud_json_api_event_view_and_change_log() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let event = create_series(&addr, &cal_id);
    let eid = event["id"].as_str().unwrap().to_string();
    let etag0 = event["etag"].as_str().unwrap().to_string();
    // The event view's shape: an `overrides` array (empty here).
    assert_eq!(event["overrides"], json!([]));

    // Sync baseline: the token a sync client holds before the
    // override write.
    let (status, raw) = sync_report(&addr, &cal_id, None);
    assert_eq!(status, 207, "{raw}");
    let token0 = new_sync_token(body_of(&raw));

    // Create: Jan 3's instance moves to Jan 3 18:00, retitled.
    let rid = START + 2 * DAY;
    let (status, view) = put_override(
        &addr,
        OWNER,
        &cal_id,
        &eid,
        rid,
        json!({
            "title": "Standup (moved)",
            "start": rid + 6 * 3600,
            "end": rid + 7 * 3600,
            "location": "Room 9",
        }),
    );
    assert_eq!(status, 201, "{view}");
    assert_eq!(view["overrides"].as_array().unwrap().len(), 1);
    assert_eq!(view["overrides"][0]["recurrence_id"], rid);
    assert_eq!(view["overrides"][0]["title"], "Standup (moved)");
    let etag1 = view["etag"].as_str().unwrap().to_string();
    assert_ne!(etag1, etag0, "an override write rotates the ETag");

    // The change log carries it: a sync client polling from
    // token0 sees the event resource with the NEW etag.
    let (status, raw) = sync_report(&addr, &cal_id, Some(&token0));
    assert_eq!(status, 207, "{raw}");
    let body = body_of(&raw);
    assert!(body.contains(&format!("/caldav/{cal_id}/{eid}.ics")), "{body}");
    // The getetag in the XML body is the ETag with its quotes
    // XML-escaped; the hex core must match the JSON view's ETag.
    assert!(body.contains(etag1.trim_matches('"')), "{body}");

    // The list endpoint reads the set back.
    let (status, list) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/events/{eid}/overrides"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list["overrides"][0]["recurrence_id"], rid);

    // The occurrences endpoint serves the instance at its NEW
    // time with the override's title + recurrence_id.
    let (status, occs) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{cal_id}/events/{eid}/occurrences?start={}&end={}",
            JAN1,
            JAN1 + 10 * DAY
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{occs}");
    let moved_occ = occs["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["recurrence_id"] == rid)
        .expect("the overridden occurrence is served")
        .clone();
    assert_eq!(moved_occ["start"], rid + 6 * 3600);
    assert_eq!(moved_occ["title"], "Standup (moved)");
    assert_eq!(moved_occ["overridden"], true);

    // Replace: same recurrence_id, new payload → 200, still one.
    let (status, view) = put_override(
        &addr,
        OWNER,
        &cal_id,
        &eid,
        rid,
        json!({ "title": "Standup (moved twice)", "start": rid + 6 * 3600, "end": rid + 7 * 3600 }),
    );
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["overrides"].as_array().unwrap().len(), 1);
    assert_eq!(view["overrides"][0]["title"], "Standup (moved twice)");

    // Delete: the instance returns to its master form.
    let (status, view) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal_id}/events/{eid}/overrides/{rid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["overrides"], json!([]));
    let (status, occs) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{cal_id}/events/{eid}/occurrences?start={}&end={}",
            JAN1,
            JAN1 + 10 * DAY
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let occ = occs["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["recurrence_id"] == rid)
        .unwrap()
        .clone();
    assert_eq!(occ["start"], rid);
    assert_eq!(occ["overridden"], false);
    // Deleting a nonexistent override is a typed 404.
    let (status, resp) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal_id}/events/{eid}/overrides/{rid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(resp["code"], "override_not_found");
}

#[test]
fn override_acl_matches_event_writes_and_stranger_gets_no_detail() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let event = create_series(&addr, &cal_id);
    let eid = event["id"].as_str().unwrap().to_string();
    let rid = START + DAY;
    let payload = json!({ "title": "Secret moved instance", "start": rid, "end": rid + 3600 });

    share(&addr, &cal_id, "alice", "viewer");
    // A viewer reads (visibility) but cannot write — the same
    // rule as an event replace.
    let (status, _) = put_override(&addr, ALICE, &cal_id, &eid, rid, payload.clone());
    assert_eq!(status, 403);
    let (status, list) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{cal_id}/events/{eid}/overrides"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(list["overrides"], json!([]));
    // An editor CAN write.
    share(&addr, &cal_id, "alice", "editor");
    let (status, _) = put_override(&addr, ALICE, &cal_id, &eid, rid, payload);
    assert_eq!(status, 201);
    // C-10: a stranger (Bob, no grant) gets the isolation 404 on
    // every override surface, and the response carries no detail
    // of the override that exists.
    for (method, path) in [
        ("GET", format!("/api/v1/calendars/{cal_id}/events/{eid}/overrides")),
        ("GET", format!("/api/v1/calendars/{cal_id}/events/{eid}")),
    ] {
        let (status, raw) = request_raw(&addr, method, &path, Some(BOB), &[], None);
        assert_eq!(status, 404, "{method} {path}: {raw}");
        assert!(!body_of(&raw).contains("Secret moved instance"), "{raw}");
    }
    let (status, _) = put_override(&addr, BOB, &cal_id, &eid, rid, json!({ "title": "X", "start": rid, "end": rid + 3600 }));
    assert_eq!(status, 404);
}

#[test]
fn override_membership_and_exdate_conflict_are_typed_400s() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let event = create_series(&addr, &cal_id);
    let eid = event["id"].as_str().unwrap().to_string();
    // Not a generated occurrence start (half an hour off).
    let bad = START + 1800;
    let (status, resp) = put_override(
        &addr,
        OWNER,
        &cal_id,
        &eid,
        bad,
        json!({ "title": "Nope", "start": bad, "end": bad + 3600 }),
    );
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["code"], "override_not_an_occurrence");
    // An EXDATEd occurrence cannot be overridden: the event
    // carries Jan 2 as an exdate.
    let (status, ev2) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&json!({
            "title": "With exdate",
            "start": START,
            "end": END,
            "rrule": "FREQ=DAILY;COUNT=5",
            "exdates": [START + DAY],
        })),
    );
    assert_eq!(status, 201, "{ev2}");
    let eid2 = ev2["id"].as_str().unwrap().to_string();
    let (status, resp) = put_override(
        &addr,
        OWNER,
        &cal_id,
        &eid2,
        START + DAY,
        json!({ "title": "Nope", "start": START + DAY, "end": START + DAY + 3600 }),
    );
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["code"], "exdate_override_conflict");
    // The mirror write through the event body: one create
    // carrying the occurrence as both exdate and override.
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&json!({
            "title": "Both",
            "start": START,
            "end": END,
            "rrule": "FREQ=DAILY;COUNT=5",
            "exdates": [START + DAY],
            "overrides": [{
                "recurrence_id": START + DAY,
                "title": "Both",
                "start": START + DAY,
                "end": START + DAY + 3600,
                "all_day": false,
                "timezone": "UTC",
                "location": null,
                "description": null,
                "attendees": [],
                "reminders": [],
                "attachments": [],
                "status": "confirmed",
            }],
        })),
    );
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["code"], "exdate_override_conflict");
}

#[test]
fn freebusy_json_and_dav_agree_on_moved_and_cancelled_overrides() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let event = create_series(&addr, &cal_id);
    let eid = event["id"].as_str().unwrap().to_string();
    // Jan 2 moves to 20:00-21:00; Jan 3 is cancelled by override.
    let (status, _) = put_override(
        &addr,
        OWNER,
        &cal_id,
        &eid,
        START + DAY,
        json!({
            "title": "Evening",
            "start": START + DAY + 8 * 3600,
            "end": START + DAY + 9 * 3600,
        }),
    );
    assert_eq!(status, 201);
    let (status, _) = put_override(
        &addr,
        OWNER,
        &cal_id,
        &eid,
        START + 2 * DAY,
        json!({
            "title": "Cancelled instance",
            "start": START + 2 * DAY,
            "end": START + 2 * DAY + 3600,
            "status": "cancelled",
        }),
    );
    assert_eq!(status, 201);

    let (ws, we) = (JAN1 + DAY, JAN1 + 3 * DAY);
    let (status, fb) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/freebusy?start={ws}&end={we}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{fb}");
    assert_eq!(
        fb["busy"],
        json!([{ "start": START + DAY + 8 * 3600, "end": START + DAY + 9 * 3600 }]),
        "the JSON free/busy answer is the moved interval only"
    );
    // The DAV free-busy-query over the same window agrees,
    // interval for interval.
    let body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:free-busy-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20270102T000000Z\" end=\"20270104T000000Z\"/></C:free-busy-query>";
    let (status, raw) = request_raw(
        &addr,
        "REPORT",
        &format!("/caldav/{cal_id}/"),
        Some(OWNER),
        &[("Content-Type", "application/xml")],
        Some(body.as_bytes()),
    );
    assert_eq!(status, 200, "{raw}");
    let doc = body_of(&raw);
    assert!(doc.contains("FREEBUSY;FBTYPE=BUSY:20270102T200000Z/20270102T210000Z"), "{doc}");
    assert_eq!(doc.matches("FREEBUSY;FBTYPE=BUSY:").count(), 1, "{doc}");
}

fn dav_put(addr: &str, cal_id: &str, event_id: &str, body: &str) -> (u16, String) {
    request_raw(
        addr,
        "PUT",
        &format!("/caldav/{cal_id}/{event_id}.ics"),
        Some(OWNER),
        &[],
        Some(body.as_bytes()),
    )
}

fn dav_get(addr: &str, cal_id: &str, event_id: &str) -> (u16, String) {
    request_raw(addr, "GET", &format!("/caldav/{cal_id}/{event_id}.ics"), Some(OWNER), &[], None)
}

const MASTER_ICS: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Interstitium Labs//il-calendar-core//EN\r\nBEGIN:VEVENT\r\nUID:e-ovr\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270301T100000Z\r\nDTEND:20270301T110000Z\r\nSUMMARY:Weekly Sync\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[test]
fn dav_get_returns_master_plus_detached_and_put_accepts_it_back() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let (status, raw) = dav_put(&addr, &cal_id, "e-ovr", MASTER_ICS);
    assert_eq!(status, 201, "{raw}");
    // Add an override through the JSON API: the Mar 8 instance
    // (1804500000 = 2027-03-08T10:00:00Z) moves to 18:00.
    let rid: i64 = 1_804_500_000;
    let (status, view) = put_override(
        &addr,
        OWNER,
        &cal_id,
        "e-ovr",
        rid,
        json!({ "title": "Weekly Sync (moved)", "start": rid + 8 * 3600, "end": rid + 9 * 3600 }),
    );
    assert_eq!(status, 201, "{view}");
    // DAV GET: ONE document, master + detached component.
    let (status, raw) = dav_get(&addr, &cal_id, "e-ovr");
    assert_eq!(status, 200, "{raw}");
    let doc = body_of(&raw).to_string();
    assert_eq!(doc.matches("BEGIN:VEVENT").count(), 2, "{doc}");
    assert!(doc.contains("RECURRENCE-ID:20270308T100000Z\r\n"), "{doc}");
    assert!(doc.contains("DTSTART:20270308T180000Z\r\n"), "{doc}");
    assert!(doc.contains("SUMMARY:Weekly Sync (moved)\r\n"), "{doc}");
    // PUT that very document back: accepted (200), and the
    // override survives the round trip.
    let (status, raw) = dav_put(&addr, &cal_id, "e-ovr", &doc);
    assert_eq!(status, 200, "{raw}");
    let (status, view) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/events/e-ovr"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["overrides"].as_array().unwrap().len(), 1, "{view}");
    assert_eq!(view["overrides"][0]["title"], "Weekly Sync (moved)");
}

#[test]
fn dav_put_with_invalid_detached_component_is_a_typed_400() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    // Master + a detached component whose RECURRENCE-ID (Mar 8
    // 10:30) is not a generated occurrence of the weekly rule.
    let doc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e-bad\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270301T100000Z\r\nDTEND:20270301T110000Z\r\nSUMMARY:Weekly Sync\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:e-bad\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270308T180000Z\r\nDTEND:20270308T190000Z\r\nRECURRENCE-ID:20270308T103000Z\r\nSUMMARY:Detached\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (status, raw) = dav_put(&addr, &cal_id, "e-bad", doc);
    assert_eq!(status, 400, "{raw}");
    assert!(body_of(&raw).contains("detached_not_an_occurrence"), "{raw}");
    let (status, _) = dav_get(&addr, &cal_id, "e-bad");
    assert_eq!(status, 404, "nothing was stored");
}

#[test]
fn dav_expanded_form_reflects_overrides() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let (status, raw) = dav_put(&addr, &cal_id, "e-ovr", MASTER_ICS);
    assert_eq!(status, 201, "{raw}");
    let rid: i64 = 1_804_500_000; // 2027-03-08T10:00:00Z
    let (status, _) = put_override(
        &addr,
        OWNER,
        &cal_id,
        "e-ovr",
        rid,
        json!({ "title": "Weekly Sync (moved)", "start": rid + 8 * 3600, "end": rid + 9 * 3600 }),
    );
    assert_eq!(status, 201);
    // Mar 15's instance is cancelled by override.
    let rid2: i64 = 1_805_104_800; // 2027-03-15T10:00:00Z
    let (status, _) = put_override(
        &addr,
        OWNER,
        &cal_id,
        "e-ovr",
        rid2,
        json!({ "title": "Cancelled", "start": rid2, "end": rid2 + 3600, "status": "cancelled" }),
    );
    assert_eq!(status, 201);
    let inner = "<D:prop><D:getetag/><C:calendar-data><C:expand start=\"20270301T000000Z\" end=\"20270401T000000Z\"/></C:calendar-data></D:prop>";
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">{inner}</C:calendar-query>"
    );
    let (status, raw) = request_raw(
        &addr,
        "REPORT",
        &format!("/caldav/{cal_id}/"),
        Some(OWNER),
        &[("Content-Type", "application/xml")],
        Some(body.as_bytes()),
    );
    assert_eq!(status, 207, "{raw}");
    let doc = body_of(&raw);
    // The moved instance: new time, original RECURRENCE-ID,
    // override title. The cancelled instance: absent.
    assert!(doc.contains("DTSTART:20270308T180000Z"), "{doc}");
    assert!(doc.contains("RECURRENCE-ID:20270308T100000Z"), "{doc}");
    assert!(doc.contains("Weekly Sync (moved)"), "{doc}");
    assert!(!doc.contains("20270315"), "{doc}");
}

#[test]
fn export_and_subscription_feed_carry_detached_components() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let event = create_series(&addr, &cal_id);
    let eid = event["id"].as_str().unwrap().to_string();
    let rid = START + DAY;
    let (status, _) = put_override(
        &addr,
        OWNER,
        &cal_id,
        &eid,
        rid,
        json!({ "title": "Standup (moved)", "start": rid + 6 * 3600, "end": rid + 7 * 3600 }),
    );
    assert_eq!(status, 201);
    // Authenticated .ics export.
    let (status, raw) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/export/ics"),
        Some(OWNER),
        &[],
        None,
    );
    assert_eq!(status, 200, "{raw}");
    assert!(body_of(&raw).contains("RECURRENCE-ID:20270102T120000Z\r\n"), "{raw}");
    assert!(body_of(&raw).contains("SUMMARY:Standup (moved)\r\n"), "{raw}");
    // The C-7 subscription feed rides the same serializer.
    let (status, link) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/subscription-links"),
        Some(OWNER),
        Some(&json!({ "label": "Phone" })),
    );
    assert_eq!(status, 201, "{link}");
    let feed_path = link["feed_path"].as_str().unwrap().to_string();
    let (status, raw) = request_raw(&addr, "GET", &feed_path, None, &[], None);
    assert_eq!(status, 200, "{raw}");
    assert!(body_of(&raw).contains("RECURRENCE-ID:20270102T120000Z\r\n"), "{raw}");
}

#[test]
fn override_pre_l147_event_json_loads_without_overrides() {
    // The serde discipline, pinned where serde_json is
    // available: an event JSON with NO `overrides` key (the
    // pre-L-147 stored shape) loads with an empty set, and an
    // event WITH overrides round-trips through JSON intact.
    use il_calendar_core::{CalendarId, Event, EventId, EventOverride, EventStatus};
    let stored = r#"{
        "id": "evt-old", "calendar_id": "cal-1", "title": "Old",
        "start": 100, "end": 200, "all_day": false, "timezone": "UTC",
        "location": null, "description": null, "recurrence": null,
        "exdates": [], "reminders": [], "attendees": [], "attachments": [],
        "status": "confirmed", "created_at": 1, "updated_at": 2
    }"#;
    let loaded: Event = serde_json::from_str(stored).unwrap();
    assert!(loaded.overrides.is_empty());
    assert_eq!(loaded.id, EventId("evt-old".to_string()));
    assert_eq!(loaded.calendar_id, CalendarId("cal-1".to_string()));
    let mut with = loaded.clone();
    with.overrides = vec![EventOverride {
        recurrence_id: 100,
        title: "Detached".to_string(),
        start: 300,
        end: 400,
        all_day: false,
        timezone: "UTC".to_string(),
        location: None,
        description: None,
        attendees: Vec::new(),
        reminders: Vec::new(),
        attachments: Vec::new(),
        status: EventStatus::Confirmed,
    }];
    let text = serde_json::to_string(&with).unwrap();
    let back: Event = serde_json::from_str(&text).unwrap();
    assert_eq!(back, with);
}
