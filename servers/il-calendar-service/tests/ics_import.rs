//! C-8 .ics import over real HTTP: export from one calendar and
//! import into another (the round trip at service level), the ACL
//! shape (Viewer → 403, no access → 404), a malformed file → 400
//! with nothing imported, per-event atomicity (one bad VEVENT
//! does not roll back the good ones, and the report names both),
//! and persistence across a restart rebuild.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// 2027-01-01T00:00:00Z.
const JAN1: i64 = 1_798_761_600;
const DAY: i64 = 86_400;
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-import-test-{}-{}.json",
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

fn raw_request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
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
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let (status, text) = raw_request(addr, method, path, token, None, &bytes);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn import(addr: &str, token: &str, cal_id: &str, ics: &str) -> (u16, Value) {
    let (status, text) = raw_request(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/import"),
        Some(token),
        Some("text/calendar"),
        ics.as_bytes(),
    );
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn create_calendar(addr: &str, token: &str, name: &str) -> String {
    let (status, resp) = jrequest(
        addr,
        "POST",
        "/api/v1/calendars",
        Some(token),
        Some(&json!({ "name": name })),
    );
    assert_eq!(status, 201, "create calendar: {resp}");
    resp["id"].as_str().unwrap().to_string()
}

fn create_event(addr: &str, cal_id: &str, payload: Value) -> Value {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&payload),
    );
    assert_eq!(status, 201, "create event: {resp}");
    resp
}

fn list_events(addr: &str, token: &str, cal_id: &str) -> Vec<Value> {
    let (status, body) =
        jrequest(addr, "GET", &format!("/api/v1/calendars/{cal_id}/events"), Some(token), None);
    assert_eq!(status, 200, "{body}");
    body["events"].as_array().unwrap().clone()
}

#[test]
fn export_then_import_round_trips_into_another_calendar() {
    let (addr, _store) = start_server();
    let src = create_calendar(&addr, OWNER, "Source");
    let dst = create_calendar(&addr, OWNER, "Target");

    let ev = create_event(
        &addr,
        &src,
        json!({
            "title": "Standup", "start": START, "end": END,
            "location": "Office", "description": "Daily, sync; notes",
            "rrule": "FREQ=DAILY;COUNT=5", "exdates": [START + DAY],
            "reminders": [3600, 600],
            "attendees": [{ "email": "alice@example.com", "status": "accepted" }],
            "status": "tentative"
        }),
    );
    let src_eid = ev["id"].as_str().unwrap().to_string();
    create_event(
        &addr,
        &src,
        json!({ "title": "Holiday", "start": JAN1, "end": JAN1 + DAY, "all_day": true }),
    );

    // Export the source as .ics (the core serializer's bytes).
    let (status, ics) =
        raw_request(&addr, "GET", &format!("/api/v1/calendars/{src}/export/ics"), Some(OWNER), None, &[]);
    assert_eq!(status, 200);

    // Import into the target: both events land, with the report
    // carrying the foreign UIDs and no rejections.
    let (status, report) = import(&addr, OWNER, &dst, &ics);
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["calendar_id"], dst);
    assert_eq!(report["calendar_name"], "Source");
    assert_eq!(report["imported_count"], 2);
    assert_eq!(report["rejected_count"], 0);
    let imported_uids: Vec<&str> = report["imported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["foreign_uid"].as_str().unwrap())
        .collect();
    assert!(imported_uids.contains(&src_eid.as_str()), "{imported_uids:?}");
    // The foreign-UID loss is named in the per-event warnings.
    assert!(report["imported"].as_array().unwrap().iter().all(|i| i["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["code"] == "foreign_uid_not_preserved")));

    // The stored events are the model's equal of the source's —
    // under FRESH ids (the core assigns new ids on import).
    let events = list_events(&addr, OWNER, &dst);
    assert_eq!(events.len(), 2);
    let standup = events.iter().find(|e| e["title"] == "Standup").unwrap();
    assert_ne!(standup["id"].as_str().unwrap(), src_eid);
    assert_eq!(standup["start"], START);
    assert_eq!(standup["end"], END);
    assert_eq!(standup["location"], "Office");
    assert_eq!(standup["description"], "Daily, sync; notes");
    assert_eq!(standup["rrule"], "FREQ=DAILY;COUNT=5");
    assert_eq!(standup["exdates"], json!([START + DAY]));
    assert_eq!(standup["status"], "tentative");
    assert_eq!(standup["attendees"][0]["email"], "alice@example.com");
    assert_eq!(standup["attendees"][0]["status"], "accepted");
    let offsets: Vec<i64> = standup["reminders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["offset_seconds"].as_i64().unwrap())
        .collect();
    assert_eq!(offsets, vec![3600, 600]);
    let holiday = events.iter().find(|e| e["title"] == "Holiday").unwrap();
    assert_eq!(holiday["all_day"], true);
    assert_eq!(holiday["start"], JAN1);
    assert_eq!(holiday["end"], JAN1 + DAY);

    // And the target's own .ics export renders the imported events
    // with their new UIDs and the same RRULE string.
    let (status, ics2) =
        raw_request(&addr, "GET", &format!("/api/v1/calendars/{dst}/export/ics"), Some(OWNER), None, &[]);
    assert_eq!(status, 200);
    assert!(ics2.contains("SUMMARY:Standup\r\n"), "{ics2:?}");
    assert!(ics2.contains("RRULE:FREQ=DAILY;COUNT=5\r\n"), "{ics2:?}");
    assert!(ics2.contains(&format!("UID:{}\r\n", standup["id"].as_str().unwrap())), "{ics2:?}");
}

#[test]
fn import_acl_viewer_forbidden_stranger_not_found() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, "ACL");
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": "alice", "role": "view" })),
    );
    assert_eq!(status, 201, "{resp}");

    let ics = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x1\r\n",
        "DTSTAMP:20270101T000000Z\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n",
        "SUMMARY:Nope\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    );
    // Viewer: 403, and nothing lands.
    let (status, body) = import(&addr, ALICE, &cal, ics);
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden");
    // No access at all: the usual 404 isolation.
    let (status, body) = import(&addr, BOB, &cal, ics);
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["code"], "not_found");
    // No token: 401.
    let (status, _text) = raw_request(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal}/import"),
        None,
        Some("text/calendar"),
        ics.as_bytes(),
    );
    assert_eq!(status, 401);
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 0);

    // An Editor CAN import (write access is the rule).
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": "bob", "role": "edit" })),
    );
    assert_eq!(status, 201, "{resp}");
    let (status, body) = import(&addr, BOB, &cal, ics);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imported_count"], 1);
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 1);
}

#[test]
fn malformed_file_is_400_and_imports_nothing() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, "Malformed");
    for bad in [
        "this is not a calendar at all",
        "{\"json\": true}",
        "",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:1.0\r\nEND:VCALENDAR\r\n",
    ] {
        let (status, body) = import(&addr, OWNER, &cal, bad);
        assert_eq!(status, 400, "body {bad:?}: {body}");
        assert_eq!(body["code"], "invalid_ics");
    }
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 0);
}

#[test]
fn partial_import_lands_good_events_and_names_rejections() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, "Partial");
    // One good event, one with a non-UTC TZID, one VTODO.
    let ics = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:good-1\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Good\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:bad-tz\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART;TZID=America/New_York:20270101T120000\r\nDTEND;TZID=America/New_York:20270101T130000\r\n",
        "SUMMARY:Zoned\r\nEND:VEVENT\r\n",
        "BEGIN:VTODO\r\nUID:task-1\r\nSUMMARY:Task\r\nEND:VTODO\r\n",
        "END:VCALENDAR\r\n",
    );
    let (status, report) = import(&addr, OWNER, &cal, ics);
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["imported_count"], 1);
    assert_eq!(report["rejected_count"], 2);
    let rejected = report["rejected"].as_array().unwrap();
    let tz = rejected.iter().find(|r| r["foreign_uid"] == "bad-tz").unwrap();
    assert_eq!(tz["code"], "non_utc_timezone");
    assert!(tz["reason"].as_str().unwrap().contains("America/New_York"), "{tz}");
    let todo = rejected.iter().find(|r| r["component"] == "VTODO").unwrap();
    assert_eq!(todo["code"], "unsupported_component");
    assert_eq!(todo["foreign_uid"], "task-1");

    // Exactly the good event landed — atomic per event, and the
    // store holds nothing from the rejected components.
    let events = list_events(&addr, OWNER, &cal);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["title"], "Good");
}

#[test]
fn imported_events_survive_restart_rebuild() {
    let (addr, store_path) = start_server();
    let cal = create_calendar(&addr, OWNER, "PersistImport");
    let ics = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:p-1\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Persisted import\r\n",
        "RRULE:FREQ=DAILY;COUNT=3\r\n",
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Persisted import\r\nEND:VALARM\r\n",
        "END:VEVENT\r\nEND:VCALENDAR\r\n",
    );
    let (status, report) = import(&addr, OWNER, &cal, ics);
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["imported_count"], 1);
    let imported_id = report["imported"][0]["event"]["id"].as_str().unwrap().to_string();
    let etag_before = report["imported"][0]["event"]["etag"].clone();

    // Second instance over the same store file.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener.local_addr().unwrap().to_string();
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None));
        il_calendar_service::serve(listener, &path_clone, config);
    });
    let events = list_events(&addr2, OWNER, &cal);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], imported_id);
    assert_eq!(events[0]["title"], "Persisted import");
    assert_eq!(events[0]["rrule"], "FREQ=DAILY;COUNT=3");
    assert_eq!(events[0]["reminders"][0]["offset_seconds"], 900);
    assert_eq!(events[0]["etag"], etag_before);
    // Expansion still comes from the rebuilt state.
    let (status, body) = jrequest(
        &addr2,
        "GET",
        &format!(
            "/api/v1/calendars/{cal}/events/{imported_id}/occurrences?start={JAN1}&end={}",
            JAN1 + 3 * DAY
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["occurrences"].as_array().unwrap().len(), 3);
}

#[test]
fn import_carries_uri_attachments_and_rejects_binary() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, "AttachImport");
    // One event with a URI attachment (imports, attachment
    // intact), one with an inline BINARY attachment (typed
    // rejection in the report, nothing stored for it).
    let ics = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:with-file\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:With file\r\n",
        "ATTACH;VALUE=URI;FMTTYPE=application/pdf;X-FILENAME=agenda.pdf;X-SIZE=1234:https://example.com/files/agenda.pdf\r\n",
        "END:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:binary\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Binary\r\n",
        "ATTACH;VALUE=BINARY;ENCODING=BASE64;FMTTYPE=application/pdf:aGVsbG8gd29ybGQ=\r\n",
        "END:VEVENT\r\nEND:VCALENDAR\r\n",
    );
    let (status, report) = import(&addr, OWNER, &cal, ics);
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["imported_count"], 1);
    assert_eq!(report["rejected_count"], 1);
    let rejected = &report["rejected"][0];
    assert_eq!(rejected["foreign_uid"], "binary");
    assert_eq!(rejected["code"], "unsupported_attachment", "{rejected}");
    // The imported event's view carries the attachment, and the
    // base64 bytes appear nowhere in the stored state or report
    // as a reference.
    let imported_event = &report["imported"][0]["event"];
    assert_eq!(imported_event["attachments"][0]["filename"], "agenda.pdf");
    assert_eq!(
        imported_event["attachments"][0]["reference"],
        "https://example.com/files/agenda.pdf"
    );
    assert_eq!(imported_event["attachments"][0]["size_bytes"], 1234);
    assert!(!report.to_string().contains("aGVsbG8"), "{report}");
    let events = list_events(&addr, OWNER, &cal);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["title"], "With file");
}
