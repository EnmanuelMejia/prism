//! C-11 (lane L-139) exercise of the web app's Calendar module
//! against the REAL `il-calendar-service`: calendars and events are
//! seeded through the service's own JSON API (raw HTTP, the
//! `api_flow.rs` harness shape of the service's own tests), then
//! every view is proven against the service's occurrence-range
//! endpoint fetched independently — the agreement pin: a view
//! contains exactly the occurrences the service returns for the
//! same window, no inventions, no drops.
//!
//! Seeded fixture (all UTC, June 2026; Jun 1 2026 is a Monday):
//! - a DAILY recurring "Team Standup" (COUNT=5 from Mon Jun 8 09:00),
//! - a single timed "Dentist Appointment" (Jun 10 14:00, location +
//!   description set),
//! - a midnight-spanning "Night Shift Handover" (Jun 12 23:00 →
//!   Jun 13 01:00),
//! - an all-day "Founders Day" (Jun 15),
//! - a "Dentist Followup" on Jul 20 — outside every June window, so
//!   the search scope rule can be pinned against it.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use il_web_client::{
    CalendarModuleClient, CalendarOccurrence, WebClientError, WebShell,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const BOB: &str = "tok-bob";

const DAY: i64 = 86_400;
/// 2026-06-01T00:00:00Z (a Monday).
const JUN1: i64 = 1_780_272_000;
/// 2026-07-01T00:00:00Z.
const JUL1: i64 = JUN1 + 30 * DAY;

fn start_calendar() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-calendar-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(
            &[(OWNER, "owner-1"), (BOB, "bob")],
            None,
        ));
        il_calendar_service::serve(listener, &store_path, config);
    });
    addr
}

fn raw_request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let text = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Seed the fixture calendar through the service's own API and
/// return (service addr, calendar id).
fn seed() -> (String, String) {
    let addr = start_calendar();
    let (status, cal) = raw_request(
        &addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Work", "timezone": "UTC" })),
    );
    assert_eq!(status, 201, "create calendar: {cal}");
    let cal_id = cal["id"].as_str().unwrap().to_string();

    let mut create = |payload: Value| {
        let (status, resp) = raw_request(
            &addr,
            "POST",
            &format!("/api/v1/calendars/{cal_id}/events"),
            Some(OWNER),
            Some(&payload),
        );
        assert_eq!(status, 201, "create event: {resp}");
        resp["id"].as_str().unwrap().to_string()
    };

    // Recurring: daily standup, Mon Jun 8 .. Fri Jun 12, 09:00-09:30.
    create(json!({
        "title": "Team Standup",
        "start": JUN1 + 7 * DAY + 9 * 3600,
        "end": JUN1 + 7 * DAY + 9 * 3600 + 1800,
        "rrule": "FREQ=DAILY;COUNT=5",
    }));
    // Single timed event with location + description (search fields).
    create(json!({
        "title": "Dentist Appointment",
        "start": JUN1 + 9 * DAY + 14 * 3600,
        "end": JUN1 + 9 * DAY + 15 * 3600,
        "location": "Riverside Clinic",
        "description": "Annual checkup and cleaning",
    }));
    // Midnight-spanning: Fri Jun 12 23:00 -> Sat Jun 13 01:00.
    create(json!({
        "title": "Night Shift Handover",
        "start": JUN1 + 11 * DAY + 23 * 3600,
        "end": JUN1 + 12 * DAY + 3600,
    }));
    // All-day: Mon Jun 15.
    create(json!({
        "title": "Founders Day",
        "start": JUN1 + 14 * DAY,
        "end": JUN1 + 15 * DAY,
        "all_day": true,
    }));
    // Matching title, OUTSIDE the June windows (Mon Jul 20 10:00).
    create(json!({
        "title": "Dentist Followup",
        "start": JUL1 + 19 * DAY + 10 * 3600,
        "end": JUL1 + 19 * DAY + 11 * 3600,
    }));
    (addr, cal_id)
}

/// The service's occurrence rows for a window, fetched independently
/// of the client under test (raw HTTP), as (event_id, start, end)
/// triples in the service's own order.
fn service_occurrences(addr: &str, cal_id: &str, start: i64, end: i64) -> Vec<(String, i64, i64)> {
    let (status, body) = raw_request(
        addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/occurrences?start={start}&end={end}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "occurrences: {body}");
    body["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            (
                o["event_id"].as_str().unwrap().to_string(),
                o["start"].as_i64().unwrap(),
                o["end"].as_i64().unwrap(),
            )
        })
        .collect()
}

fn triples(occs: &[CalendarOccurrence]) -> Vec<(String, i64, i64)> {
    let mut out: Vec<(String, i64, i64)> =
        occs.iter().map(|o| (o.event_id.clone(), o.start, o.end)).collect();
    out.sort();
    out
}

fn sorted(mut v: Vec<(String, i64, i64)>) -> Vec<(String, i64, i64)> {
    v.sort();
    v
}

#[test]
fn calendar_views_agree_with_service_occurrences() {
    let (addr, cal_id) = seed();
    let client = CalendarModuleClient::new(format!("http://{addr}"));

    // The shell navigation already carries the calendar module (the
    // canonical registry entry) — no registry change was needed.
    assert!(WebShell::navigation().iter().any(|m| m.id == "calendar"));

    // Calendars + events through the client.
    let calendars = client.list_calendars(OWNER).unwrap();
    assert_eq!(calendars.len(), 1);
    assert_eq!(calendars[0].id, cal_id);
    assert_eq!(calendars[0].name, "Work");
    assert_eq!(client.get_calendar(OWNER, &cal_id).unwrap().timezone, "UTC");
    let events = client.list_events(OWNER, &cal_id).unwrap();
    assert_eq!(events.len(), 5);
    let standup = events.iter().find(|e| e.title == "Team Standup").unwrap();
    assert_eq!(standup.rrule.as_deref(), Some("FREQ=DAILY;COUNT=5"));
    assert!(!standup.all_day);
    assert!(events.iter().find(|e| e.title == "Founders Day").unwrap().all_day);

    // AGREEMENT PIN — occurrences(): exactly the service's rows for
    // the June window (5 standups + dentist + night shift + all-day
    // = 8; the July followup is outside).
    let june = client.occurrences(OWNER, &cal_id, JUN1, JUL1).unwrap();
    assert_eq!(triples(&june), sorted(service_occurrences(&addr, &cal_id, JUN1, JUL1)));
    assert_eq!(june.len(), 8);

    // Enrichment: the occurrence endpoint carries no all_day /
    // location / description; the join with the event list supplies
    // them, and all-day stays distinct from timed.
    let founders = june.iter().find(|o| o.title == "Founders Day").unwrap();
    assert!(founders.all_day);
    let dentist = june.iter().find(|o| o.title == "Dentist Appointment").unwrap();
    assert!(!dentist.all_day);
    assert_eq!(dentist.location.as_deref(), Some("Riverside Clinic"));
    assert_eq!(dentist.description.as_deref(), Some("Annual checkup and cleaning"));

    // AGENDA: chronological, grouped by start day, and its flattened
    // contents are exactly the service's June occurrences.
    let agenda = client.agenda_view(OWNER, &cal_id, JUN1, JUL1).unwrap();
    let flat: Vec<CalendarOccurrence> =
        agenda.days.iter().flat_map(|d| d.occurrences.iter().cloned()).collect();
    assert_eq!(triples(&flat), sorted(service_occurrences(&addr, &cal_id, JUN1, JUL1)));
    let day_numbers: Vec<u32> = agenda.days.iter().map(|d| d.day).collect();
    assert_eq!(day_numbers, vec![8, 9, 10, 11, 12, 15]);
    assert!(agenda.days.windows(2).all(|w| w[0].day_start < w[1].day_start));

    // WEEK: the week containing Wed Jun 10 starts Monday Jun 8; its
    // 7 cells hold exactly the service's occurrences for that week.
    let week = client.week_view(OWNER, &cal_id, JUN1 + 9 * DAY).unwrap();
    assert_eq!(week.week_start, JUN1 + 7 * DAY);
    assert_eq!(week.days.len(), 7);
    assert_eq!(week.days[0].day, 8);
    assert_eq!(week.days[6].day, 14);
    let week_flat: Vec<CalendarOccurrence> =
        week.days.iter().flat_map(|d| d.occurrences.iter().cloned()).collect();
    assert_eq!(
        triples(&week_flat),
        sorted(service_occurrences(&addr, &cal_id, JUN1 + 7 * DAY, JUN1 + 14 * DAY))
    );
    // Standups land Mon..Fri only.
    for (i, day) in week.days.iter().enumerate() {
        let has_standup = day.occurrences.iter().any(|o| o.title == "Team Standup");
        assert_eq!(has_standup, i < 5, "week day index {i}");
    }
    // Midnight-spanning rule against the real service: the service's
    // Saturday window DOES return the night shift (it overlaps), but
    // the week view places it only in Friday's cell.
    let saturday_service = service_occurrences(&addr, &cal_id, JUN1 + 12 * DAY, JUN1 + 13 * DAY);
    assert!(saturday_service.iter().any(|(_, s, _)| *s == JUN1 + 11 * DAY + 23 * 3600));
    assert!(week.days[4].occurrences.iter().any(|o| o.title == "Night Shift Handover"));
    assert!(!week.days[5].occurrences.iter().any(|o| o.title == "Night Shift Handover"));

    // DAY: Saturday Jun 13's day view is empty under the start-day
    // rule (the night shift started Friday); Friday's holds it.
    let saturday = client.day_view(OWNER, &cal_id, JUN1 + 12 * DAY).unwrap();
    assert!(saturday.occurrences.is_empty());
    let friday = client.day_view(OWNER, &cal_id, JUN1 + 11 * DAY).unwrap();
    assert_eq!(friday.occurrences.len(), 2); // standup + night shift

    // MONTH: June 2026 grid = Jun 1 .. Jul 5 (35 cells, no leading
    // borrow, Jul 1..5 marked out-of-month); its cells hold exactly
    // the service's occurrences for the GRID window.
    let month = client.month_view(OWNER, &cal_id, JUN1 + 14 * DAY).unwrap();
    assert_eq!((month.year, month.month), (2026, 6));
    assert_eq!(month.grid_start, JUN1);
    assert_eq!(month.grid_end, JUL1 + 5 * DAY);
    let cells: Vec<_> = month.weeks.iter().flatten().collect();
    assert_eq!(cells.len(), 35);
    assert!(cells[..30].iter().all(|c| c.in_month));
    assert!(cells[30..].iter().all(|c| !c.in_month));
    let month_flat: Vec<CalendarOccurrence> =
        cells.iter().flat_map(|c| c.day.occurrences.iter().cloned()).collect();
    assert_eq!(
        triples(&month_flat),
        sorted(service_occurrences(&addr, &cal_id, month.grid_start, month.grid_end))
    );
    // The all-day event sits in the Jun 15 cell, flagged all-day.
    let jun15 = &cells[14];
    assert_eq!(jun15.day.day, 15);
    assert_eq!(jun15.day.occurrences.len(), 1);
    assert!(jun15.day.occurrences[0].all_day);
}

#[test]
fn calendar_search_is_range_scoped_and_case_insensitive() {
    let (addr, cal_id) = seed();
    let client = CalendarModuleClient::new(format!("http://{addr}"));

    // Case-insensitive title match inside the range.
    let hits = client.search_occurrences(OWNER, &cal_id, "DENTIST", JUN1, JUL1).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].title, "Dentist Appointment");

    // The July "Dentist Followup" matches the text but is OUTSIDE
    // the June range: absent there, present when the range covers it.
    let wide = client
        .search_occurrences(OWNER, &cal_id, "dentist", JUN1, JUL1 + 31 * DAY)
        .unwrap();
    assert_eq!(wide.len(), 2);

    // Location and description are match fields too.
    assert_eq!(client.search_occurrences(OWNER, &cal_id, "riverside", JUN1, JUL1).unwrap().len(), 1);
    assert_eq!(client.search_occurrences(OWNER, &cal_id, "CLEANING", JUN1, JUL1).unwrap().len(), 1);

    // A recurring event is found via its occurrences: 5 standups.
    let standups = client.search_occurrences(OWNER, &cal_id, "standup", JUN1, JUL1).unwrap();
    assert_eq!(standups.len(), 5);
    // ... and the search result is exactly the matching subset of
    // the service's own occurrence rows for the same range.
    let service = service_occurrences(&addr, &cal_id, JUN1, JUL1);
    let standup_ids: Vec<(String, i64, i64)> = standups
        .iter()
        .map(|o| (o.event_id.clone(), o.start, o.end))
        .collect();
    assert!(standup_ids.iter().all(|t| service.contains(t)));

    // Empty query matches nothing.
    assert!(client.search_occurrences(OWNER, &cal_id, "  ", JUN1, JUL1).unwrap().is_empty());
}

#[test]
fn calendar_invisible_to_second_user_is_typed_refusal_not_data() {
    let (addr, cal_id) = seed();
    let client = CalendarModuleClient::new(format!("http://{addr}"));

    // Bob holds no grant: his calendar list is genuinely empty (the
    // service answered 200 with none), but every direct access to
    // the owner's calendar is the service's indistinguishable 404,
    // surfaced as the client's typed Http error — never as data.
    assert!(client.list_calendars(BOB).unwrap().is_empty());
    let err = client.get_calendar(BOB, &cal_id).unwrap_err();
    assert!(matches!(err, WebClientError::Http(404, _)), "got {err:?}");
    let err = client.occurrences(BOB, &cal_id, JUN1, JUL1).unwrap_err();
    assert!(matches!(err, WebClientError::Http(404, _)), "got {err:?}");
    let err = client.agenda_view(BOB, &cal_id, JUN1, JUL1).unwrap_err();
    assert!(matches!(err, WebClientError::Http(404, _)), "got {err:?}");
    let err = client.search_occurrences(BOB, &cal_id, "dentist", JUN1, JUL1).unwrap_err();
    assert!(matches!(err, WebClientError::Http(404, _)), "got {err:?}");
    // A nonexistent calendar is the SAME refusal for the owner —
    // the two cases are indistinguishable by design.
    let err = client.get_calendar(OWNER, "no-such-calendar").unwrap_err();
    assert!(matches!(err, WebClientError::Http(404, _)), "got {err:?}");
    // And a missing/invalid session is a typed 401, not empty data.
    let err = client.list_calendars("tok-nobody").unwrap_err();
    assert!(matches!(err, WebClientError::Http(401, _)), "got {err:?}");
}
