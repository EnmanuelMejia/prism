//! End-to-end exercise of the Interstitium Calendar API over real
//! HTTP: the real `il-calendar-core` model behind the real service
//! on a real TCP socket, with the store on disk. Covers every
//! behavior the lane brief names, including the honesty rules:
//! recurrence expansion comes from the core, RSVP sends no email,
//! and .ics export is the core serializer's output (.ics import
//! has its own suite: tests/ics_import.rs).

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
/// A timed slot: 2027-01-01 12:00 UTC, one hour.
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-test-{}-{}.json",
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

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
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
    let (status, text) = request(addr, method, path, token, body);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn create_calendar(addr: &str, token: &str, payload: Value) -> Value {
    let (status, resp) = jrequest(addr, "POST", "/api/v1/calendars", Some(token), Some(&payload));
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

fn share(addr: &str, cal_id: &str, principal: &str, role: &str) -> Value {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": principal, "role": role })),
    );
    assert_eq!(status, 201, "share: {resp}");
    resp
}

#[test]
fn calendar_crud_and_owner_isolation() {
    let (addr, _store) = start_server();
    let (status, body) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["product"], "Interstitium Calendar");
    assert_eq!(body["service"], "il-calendar-service");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/calendars", None, None);
    assert_eq!(status, 401);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/calendars", Some("bogus"), None);
    assert_eq!(status, 401);

    let cal = create_calendar(
        &addr,
        OWNER,
        json!({ "name": "Personal", "color": "#3366ff", "timezone": "America/New_York", "visibility": "private" }),
    );
    let id = cal["id"].as_str().unwrap().to_string();
    assert_eq!(cal["owner"], "owner-1");
    assert_eq!(cal["name"], "Personal");
    assert_eq!(cal["color"], "#3366ff");
    assert_eq!(cal["timezone"], "America/New_York");
    assert_eq!(cal["visibility"], "private");
    assert_eq!(cal["access"], "owner");
    assert_eq!(cal["role"], "owner");

    create_calendar(&addr, ALICE, json!({ "name": "Alice cal" }));

    // Get + list are owner-scoped.
    let (status, body) = jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["name"], "Personal");
    let (status, body) = jrequest(&addr, "GET", "/api/v1/calendars", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["calendars"].as_array().unwrap().len(), 1);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/calendars", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["calendars"].as_array().unwrap().len(), 1);
    assert_eq!(body["calendars"][0]["name"], "Alice cal");

    // Alice cannot see, update, share or delete the owner's calendar:
    // 404 isolation on every route, as if it did not exist.
    for (method, path) in [
        ("GET", format!("/api/v1/calendars/{id}")),
        ("PUT", format!("/api/v1/calendars/{id}")),
        ("DELETE", format!("/api/v1/calendars/{id}")),
        ("GET", format!("/api/v1/calendars/{id}/events")),
        ("GET", format!("/api/v1/calendars/{id}/shares")),
        ("GET", format!("/api/v1/calendars/{id}/export")),
        ("GET", format!("/api/v1/calendars/{id}/occurrences?start=0&end=1")),
    ] {
        let (status, _) = jrequest(&addr, method, &path, Some(ALICE), Some(&json!({ "name": "x" })));
        assert_eq!(status, 404, "{method} {path}");
    }

    // Invalid input is the core's typed error.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": " padded " })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_name");

    // Update (owner) round-trips name/color/timezone/visibility.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}"),
        Some(OWNER),
        Some(&json!({ "name": "Work", "color": "#ff0000", "timezone": "UTC", "visibility": "shared" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["name"], "Work");
    assert_eq!(body["color"], "#ff0000");
    assert_eq!(body["visibility"], "shared");

    // Delete removes it: get/list are empty of it afterwards.
    let (status, body) =
        jrequest(&addr, "DELETE", &format!("/api/v1/calendars/{id}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["deleted"], "removed");
    let (status, _) = jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}"), Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/calendars", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["calendars"].as_array().unwrap().len(), 0);
}

#[test]
fn calendar_sharing_view_vs_edit_enforced() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "Team" }));
    let id = cal["id"].as_str().unwrap().to_string();

    // View grant for Alice (C-2 vocabulary: view), edit grant for Bob.
    let grant = share(&addr, &id, "alice", "view");
    assert_eq!(grant["principal"], "alice");
    assert_eq!(grant["role"], "viewer");
    assert_eq!(grant["access"], "view");
    let grant = share(&addr, &id, "bob", "edit");
    assert_eq!(grant["role"], "editor");
    assert_eq!(grant["access"], "edit");

    // Owner lists both grants.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/shares"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["shares"].as_array().unwrap().len(), 2);

    let ev = create_event(
        &addr,
        OWNER,
        &id,
        json!({ "title": "Standup", "start": START, "end": END }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();

    // Viewer: reads work (calendar, events, occurrences, export)...
    let (status, body) = jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["access"], "viewer");
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events"), Some(ALICE), None);
    assert_eq!(status, 200);
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{id}/occurrences?start={JAN1}&end={}", JAN1 + DAY),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    // ...but every write is 403: create/edit/delete event, calendar
    // update/delete, and share management.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/events"),
        Some(ALICE),
        Some(&json!({ "title": "Nope", "start": START, "end": END })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden");
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        Some(ALICE),
        Some(&json!({ "title": "Nope", "start": START, "end": END })),
    );
    assert_eq!(status, 403);
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/calendars/{id}/events/{eid}"), Some(ALICE), None);
    assert_eq!(status, 403);
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}"),
        Some(ALICE),
        Some(&json!({ "name": "Nope" })),
    );
    assert_eq!(status, 403);
    let (status, _) = jrequest(&addr, "DELETE", &format!("/api/v1/calendars/{id}"), Some(ALICE), None);
    assert_eq!(status, 403);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/shares"),
        Some(ALICE),
        Some(&json!({ "principal": "alice", "role": "editor" })),
    );
    assert_eq!(status, 403);

    // Editor: event writes work, calendar update/delete do not.
    let bobs = create_event(
        &addr,
        BOB,
        &id,
        json!({ "title": "Bob event", "start": START + DAY, "end": END + DAY }),
    );
    let bob_eid = bobs["id"].as_str().unwrap().to_string();
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{bob_eid}"),
        Some(BOB),
        Some(&json!({ "title": "Bob event v2", "start": START + DAY, "end": END + DAY })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["title"], "Bob event v2");
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}"),
        Some(BOB),
        Some(&json!({ "name": "Nope" })),
    );
    assert_eq!(status, 403);
    let (status, _) = jrequest(&addr, "DELETE", &format!("/api/v1/calendars/{id}"), Some(BOB), None);
    assert_eq!(status, 403);

    // Granting Owner is refused (typed 400, the core's rule).
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": "alice", "role": "owner" })),
    );
    assert_eq!(status, 400, "{body}");

    // Revoking Alice restores full 404 isolation for her; Bob's edit
    // access is untouched.
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{id}/shares/alice"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["revoked"], true);
    let (status, _) = jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}"), Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}"), Some(BOB), None);
    assert_eq!(status, 200);
}

#[test]
fn event_crud_with_recurrence_round_trip() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "Recurring" }));
    let id = cal["id"].as_str().unwrap().to_string();

    // Create from a draft carrying an RRULE string: the core parses it.
    let ev = create_event(
        &addr,
        OWNER,
        &id,
        json!({
            "title": "Standup", "start": START, "end": END,
            "location": "Office", "rrule": "FREQ=DAILY;COUNT=5",
            "attendees": [{ "email": "alice@example.com" }]
        }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();
    assert_eq!(ev["title"], "Standup");
    assert_eq!(ev["location"], "Office");
    assert_eq!(ev["recurrence"]["freq"], "daily");
    assert_eq!(ev["recurrence"]["count"], 5);
    assert_eq!(ev["rrule"], "FREQ=DAILY;COUNT=5");
    assert_eq!(ev["attendees"][0]["email"], "alice@example.com");
    assert_eq!(ev["attendees"][0]["status"], "needs_action");
    assert!(ev["etag"].as_str().unwrap().starts_with('"'));

    // Read back: identical recurrence + a stable core ETag.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events/{eid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["rrule"], "FREQ=DAILY;COUNT=5");
    assert_eq!(body["etag"], ev["etag"]);
    let etag = body["etag"].as_str().unwrap().to_string();

    // Structured-object recurrence form also round-trips.
    let ev2 = create_event(
        &addr,
        OWNER,
        &id,
        json!({
            "title": "Weekly", "start": START, "end": END,
            "recurrence": { "freq": "weekly", "interval": 1, "count": 3, "until": null, "byday": [] }
        }),
    );
    assert_eq!(ev2["rrule"], "FREQ=WEEKLY;COUNT=3");

    // An out-of-subset RRULE is the core's typed error, not an approximation.
    // L-143 conversion: this case previously used "FREQ=HOURLY";
    // HOURLY is inside the subset since L-143, so the
    // still-refused example in its place is BYSETPOS.
    // L-145 conversion: BYSETPOS is inside the subset since
    // L-145, so the still-refused example in its place is WKST.
    // L-146 conversion: WKST=SU is inside the subset since
    // L-146, so the still-refused example in its place is an
    // INVALID WKST token.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/events"),
        Some(OWNER),
        Some(&json!({ "title": "Bad", "start": START, "end": END, "rrule": "FREQ=DAILY;WKST=XX" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_rrule");
    // End before start is the core's typed error too.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/events"),
        Some(OWNER),
        Some(&json!({ "title": "Bad", "start": END, "end": START })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_time_range");

    // Replace under a stale If-Match fails 412 and changes nothing;
    // under the current ETag it succeeds and rotates the ETag.
    let (status, body) = request_with_if_match(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        OWNER,
        "\"stale\"",
        &json!({ "title": "Moved", "start": START, "end": END, "rrule": "FREQ=DAILY;COUNT=5" }),
    );
    assert_eq!(status, 412, "{body}");
    assert!(body.contains("precondition_failed"));
    let (status, body) = request_with_if_match(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        OWNER,
        &etag,
        &json!({ "title": "Moved", "start": START + 3600, "end": END + 3600, "rrule": "FREQ=DAILY;COUNT=5" }),
    );
    assert_eq!(status, 200, "{body}");
    let updated: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(updated["title"], "Moved");
    assert_ne!(updated["etag"], etag);
    assert_eq!(updated["created_at"], ev["created_at"]);

    // List shows both events sorted by start; delete removes one.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["events"].as_array().unwrap().len(), 2);
    let (status, _) =
        jrequest(&addr, "DELETE", &format!("/api/v1/calendars/{id}/events/{eid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events/{eid}"), Some(OWNER), None);
    assert_eq!(status, 404);
}

fn request_with_if_match(
    addr: &str,
    method: &str,
    path: &str,
    token: &str,
    if_match: &str,
    body: &Value,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.to_string().into_bytes();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nAuthorization: Bearer {token}\r\nIf-Match: {if_match}\r\n\r\n",
        bytes.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body_text)
}

#[test]
fn range_query_returns_expanded_occurrences() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "Range" }));
    let id = cal["id"].as_str().unwrap().to_string();
    // Daily x5 from Jan 1 12:00, plus one single event on Jan 3.
    let ev = create_event(
        &addr,
        OWNER,
        &id,
        json!({ "title": "Daily", "start": START, "end": END, "rrule": "FREQ=DAILY;COUNT=5" }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();
    create_event(
        &addr,
        OWNER,
        &id,
        json!({ "title": "Once", "start": START + 2 * DAY, "end": END + 2 * DAY }),
    );

    // Per-event range query over Jan 2..Jan 4: exactly the Jan 2 and
    // Jan 3 occurrences, expanded by the core (the stored event is one).
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{id}/events/{eid}/occurrences?start={}&end={}",
            JAN1 + DAY,
            JAN1 + 3 * DAY
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let occs = body["occurrences"].as_array().unwrap();
    assert_eq!(occs.len(), 2);
    assert_eq!(occs[0]["start"], START + DAY);
    assert_eq!(occs[1]["start"], START + 2 * DAY);
    assert!(occs.iter().all(|o| o["end"].as_i64().unwrap() - o["start"].as_i64().unwrap() == 3600));

    // COUNT is exhausted: a range after Jan 5 is empty.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{id}/events/{eid}/occurrences?start={}&end={}",
            JAN1 + 10 * DAY,
            JAN1 + 20 * DAY
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["occurrences"].as_array().unwrap().len(), 0);

    // Calendar-level range query merges expanded + stored events:
    // Jan 3 holds the daily occurrence AND the single event.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{id}/occurrences?start={}&end={}",
            JAN1 + 2 * DAY,
            JAN1 + 3 * DAY
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let occs = body["occurrences"].as_array().unwrap();
    assert_eq!(occs.len(), 2);
    let titles: Vec<&str> = occs.iter().map(|o| o["title"].as_str().unwrap()).collect();
    assert!(titles.contains(&"Daily") && titles.contains(&"Once"));

    // A missing range is a typed 400.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{id}/occurrences"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");
}

#[test]
fn reminders_attach_and_read_back() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "Remind" }));
    let id = cal["id"].as_str().unwrap().to_string();

    // Reminders supplied at create (mixed bare-offset and object forms).
    let ev = create_event(
        &addr,
        OWNER,
        &id,
        json!({
            "title": "Dentist", "start": START, "end": END,
            "reminders": [3600, { "offset_seconds": 600 }]
        }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();
    assert_eq!(ev["reminders"].as_array().unwrap().len(), 2);

    // Attach a third afterwards and read all three back.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/events/{eid}/reminders"),
        Some(OWNER),
        Some(&json!({ "offset_seconds": 86400 })),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["reminders"].as_array().unwrap().len(), 3);
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{id}/events/{eid}/reminders"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let offsets: Vec<i64> =
        body["reminders"].as_array().unwrap().iter().map(|r| r["offset_seconds"].as_i64().unwrap()).collect();
    assert_eq!(offsets, vec![3600, 600, 86400]);

    // The core's due tick: in [start-3600, start-600) only the 1-hour
    // reminder fires, at exactly start-3600.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{id}/reminders/due?start={}&end={}",
            START - 3600,
            START - 600
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let due = body["due"].as_array().unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0]["fire_at"], START - 3600);
    assert_eq!(due[0]["offset_seconds"], 3600);
    assert_eq!(due[0]["occurrence_start"], START);

    // Remove one by offset; removing it again is a typed 404.
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{id}/events/{eid}/reminders/600"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["reminders"].as_array().unwrap().len(), 2);
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{id}/events/{eid}/reminders/600"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "reminder_not_found");
}

#[test]
fn rsvp_status_update_tracked() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "RSVP" }));
    let id = cal["id"].as_str().unwrap().to_string();
    let ev = create_event(
        &addr,
        OWNER,
        &id,
        json!({
            "title": "Review", "start": START, "end": END,
            "attendees": [
                { "email": "alice@example.com" },
                { "email": "bob@example.com", "status": "tentative" }
            ]
        }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();
    assert_eq!(ev["attendees"][0]["status"], "needs_action");
    assert_eq!(ev["attendees"][1]["status"], "tentative");
    // Attendees act through suite accounts that can see the calendar
    // (view grants here): with no access at all, the usual 404
    // isolation applies — there is no email-invitation door to act
    // through, because invitations are not built.
    share(&addr, &id, "alice", "view");
    share(&addr, &id, "bob", "view");

    // Alice accepts. The response tracks the status — and states
    // plainly that no invitation email was sent (no mail seam exists).
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/events/{eid}/rsvp"),
        Some(ALICE),
        Some(&json!({ "email": "alice@example.com", "status": "accepted" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["attendee"]["email"], "alice@example.com");
    assert_eq!(body["attendee"]["status"], "accepted");
    assert_eq!(body["email_sent"], false);
    assert_eq!(body["invitation_sent"], false);

    // The update is tracked on the stored event; Bob is untouched.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events/{eid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["attendees"][0]["status"], "accepted");
    assert_eq!(body["attendees"][1]["status"], "tentative");

    // Bob declines; an unknown attendee is a typed 404.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/events/{eid}/rsvp"),
        Some(BOB),
        Some(&json!({ "email": "bob@example.com", "status": "declined" })),
    );
    assert_eq!(status, 200);
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{id}/events/{eid}/rsvp"),
        Some(OWNER),
        Some(&json!({ "email": "mallory@example.com", "status": "accepted" })),
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "attendee_not_found");
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events/{eid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["attendees"][1]["status"], "declined");
}

/// Like `request`, but also returns the raw response headers so a
/// test can assert on Content-Type.
fn request_full(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n");
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    (status, headers.to_string(), body.to_string())
}

#[test]
fn export_is_json_and_ics() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "Export" }));
    let id = cal["id"].as_str().unwrap().to_string();
    create_event(&addr, OWNER, &id, json!({ "title": "One", "start": START, "end": END }));

    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/export"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["format"], "json");
    assert_eq!(body["ics_available"], true);
    assert_eq!(body["calendar"]["name"], "Export");
    assert_eq!(body["events"].as_array().unwrap().len(), 1);
    assert!(body["note"].as_str().unwrap().contains("calendar_to_ics"));

    // .ics is the core serializer's document, served as text/calendar.
    let (status, headers, text) =
        request_full(&addr, "GET", &format!("/api/v1/calendars/{id}/export/ics"), Some(OWNER));
    assert_eq!(status, 200, "{text}");
    assert!(headers.to_lowercase().contains("text/calendar"), "{headers}");
    assert!(text.starts_with("BEGIN:VCALENDAR\r\n"), "{text:?}");
    assert!(text.contains("SUMMARY:One\r\n"), "{text:?}");
    assert!(text.ends_with("END:VCALENDAR\r\n"), "{text:?}");

    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{id}/export/pdf"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "unsupported_format");
}

#[test]
fn ics_export_acl_matches_json_and_rrule_is_the_core_string() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "ICS ACL" }));
    let id = cal["id"].as_str().unwrap().to_string();
    let ev = create_event(
        &addr,
        OWNER,
        &id,
        json!({
            "title": "Standup", "start": START, "end": END,
            "rrule": "FREQ=DAILY;COUNT=5", "exdates": [START + DAY],
            "reminders": [3600],
            "attendees": [{ "email": "alice@example.com", "status": "accepted" }]
        }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();
    // The RRULE string the service echoes for this event...
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events/{eid}"), Some(OWNER), None);
    assert_eq!(status, 200);
    let echoed_rrule = body["rrule"].as_str().unwrap().to_string();
    assert_eq!(echoed_rrule, "FREQ=DAILY;COUNT=5");

    // ...is byte-identical inside the ICS document (no second
    // renderer), alongside the UID, EXDATE, attendee and alarm.
    let (status, headers, text) =
        request_full(&addr, "GET", &format!("/api/v1/calendars/{id}/export/ics"), Some(OWNER));
    assert_eq!(status, 200, "{text}");
    assert!(headers.to_lowercase().contains("text/calendar"), "{headers}");
    assert!(text.contains(&format!("UID:{eid}\r\n")), "{text:?}");
    assert!(text.contains(&format!("RRULE:{echoed_rrule}\r\n")), "{text:?}");
    assert!(text.contains("EXDATE:20270102T120000Z\r\n"), "{text:?}");
    assert!(
        text.contains("ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n"),
        "{text:?}"
    );
    assert!(text.contains("TRIGGER:-PT1H\r\n"), "{text:?}");

    // The ?format=ics form serves the same bytes, deterministically.
    let (status, _headers, text2) =
        request_full(&addr, "GET", &format!("/api/v1/calendars/{id}/export?format=ics"), Some(OWNER));
    assert_eq!(status, 200);
    assert_eq!(text2, text);

    // ACL is identical to the JSON export's: no token is 401, and a
    // caller with no access (Bob) is denied with the same 404
    // isolation from BOTH forms — export is not an ACL back door.
    let (status, _h, _t) = request_full(&addr, "GET", &format!("/api/v1/calendars/{id}/export/ics"), None);
    assert_eq!(status, 401);
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/export"), Some(BOB), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "not_found");
    let (status, _h, text) =
        request_full(&addr, "GET", &format!("/api/v1/calendars/{id}/export/ics"), Some(BOB));
    assert_eq!(status, 404);
    assert!(text.contains("not_found"), "{text}");

    // A Viewer may export (the C-2 rule the JSON form follows).
    share(&addr, &id, "alice", "view");
    let (status, _h, text) =
        request_full(&addr, "GET", &format!("/api/v1/calendars/{id}/export/ics"), Some(ALICE));
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("SUMMARY:Standup\r\n"), "{text:?}");
}

#[test]
fn split_this_and_following_via_put() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "Split" }));
    let id = cal["id"].as_str().unwrap().to_string();
    // Daily x5 from Jan 1 12:00; Jan 4 (START + 3d) is EXDATE-excluded.
    let ev = create_event(
        &addr,
        OWNER,
        &id,
        json!({
            "title": "Standup", "start": START, "end": END,
            "rrule": "FREQ=DAILY;COUNT=5", "exdates": [START + 3 * DAY]
        }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();
    let etag = ev["etag"].as_str().unwrap().to_string();
    let split_at = START + 2 * DAY;
    let split_body = json!({
        "title": "Standup (new)", "start": split_at, "end": split_at + 3600,
        "scope": "this_and_following", "from": split_at
    });

    // A Viewer cannot split (403, the write rule); nothing changes.
    share(&addr, &id, "alice", "view");
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        Some(ALICE),
        Some(&split_body),
    );
    assert_eq!(status, 403);

    // Unknown scope is a typed 400, never a silent whole-series replace;
    // a scoped update without `from` is a typed 400 too.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        Some(OWNER),
        Some(&json!({ "title": "X", "start": START, "end": END, "scope": "everything" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_scope");
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        Some(OWNER),
        Some(&json!({
            "title": "X", "start": split_at, "end": split_at + 3600,
            "scope": "this_and_following"
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");

    // A stale If-Match fails 412 and splits nothing.
    let (status, body) = request_with_if_match(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        OWNER,
        "\"stale\"",
        &split_body,
    );
    assert_eq!(status, 412, "{body}");
    // A non-occurrence split point is the core's typed 400.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        Some(OWNER),
        Some(&json!({
            "title": "X", "start": START + 3600, "end": START + 7200,
            "scope": "this_and_following", "from": START + 3600
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_split_point");
    // Both failures left exactly one event standing, ETag unchanged.
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["events"].as_array().unwrap().len(), 1);
    assert_eq!(body["events"][0]["etag"], etag);

    // The split itself, under the current ETag.
    let (status, body) = request_with_if_match(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{eid}"),
        OWNER,
        &etag,
        &split_body,
    );
    assert_eq!(status, 200, "{body}");
    let resp: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["scope"], "this_and_following");
    assert_eq!(resp["from"], split_at);
    // Head: same id, COUNT truncated to the 2 occurrences before the
    // split, no exdates (the only one was after the split).
    let head = &resp["original"];
    assert_eq!(head["id"], eid);
    assert_eq!(head["title"], "Standup");
    assert_eq!(head["rrule"], "FREQ=DAILY;COUNT=2");
    assert_eq!(head["exdates"].as_array().unwrap().len(), 0);
    assert_ne!(head["etag"], etag);
    assert_eq!(resp["event"]["id"], eid);
    // Tail: new id, starts at the split, carries the body's fields,
    // the remaining COUNT=3, and the exdate that fell after the split.
    let tail = &resp["new_event"];
    let tail_id = tail["id"].as_str().unwrap().to_string();
    assert_ne!(tail_id, eid);
    assert_eq!(tail["title"], "Standup (new)");
    assert_eq!(tail["start"], split_at);
    assert_eq!(tail["rrule"], "FREQ=DAILY;COUNT=3");
    assert_eq!(tail["exdates"], json!([START + 3 * DAY]));
    assert!(tail["etag"].as_str().unwrap().starts_with('"'));
    assert_ne!(tail["etag"], head["etag"]);

    // Both halves are normal events: list shows 2, and the calendar
    // range query expands the union — Jan 1-2 under the old title,
    // Jan 3 + Jan 5 under the new one (Jan 4 excluded on the tail).
    let (status, body) =
        jrequest(&addr, "GET", &format!("/api/v1/calendars/{id}/events"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["events"].as_array().unwrap().len(), 2);
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!(
            "/api/v1/calendars/{id}/occurrences?start={JAN1}&end={}",
            JAN1 + 6 * DAY
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let occs = body["occurrences"].as_array().unwrap();
    let got: Vec<(i64, &str)> = occs
        .iter()
        .map(|o| (o["start"].as_i64().unwrap(), o["title"].as_str().unwrap()))
        .collect();
    assert_eq!(
        got,
        vec![
            (START, "Standup"),
            (START + DAY, "Standup"),
            (split_at, "Standup (new)"),
            (START + 4 * DAY, "Standup (new)"),
        ]
    );

    // ICS export renders both halves with their own UIDs and the
    // core's RRULE strings, and the tail's EXDATE.
    let (status, _headers, text) =
        request_full(&addr, "GET", &format!("/api/v1/calendars/{id}/export/ics"), Some(OWNER));
    assert_eq!(status, 200, "{text}");
    assert!(text.contains(&format!("UID:{eid}\r\n")), "{text:?}");
    assert!(text.contains(&format!("UID:{tail_id}\r\n")), "{text:?}");
    assert!(text.contains("RRULE:FREQ=DAILY;COUNT=2\r\n"), "{text:?}");
    assert!(text.contains("RRULE:FREQ=DAILY;COUNT=3\r\n"), "{text:?}");
    assert!(text.contains("EXDATE:20270104T120000Z\r\n"), "{text:?}");

    // Splitting the tail AT its excluded occurrence is a typed 400
    // (pinned core behavior, surfaced verbatim).
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{tail_id}"),
        Some(OWNER),
        Some(&json!({
            "title": "X", "start": START + 3 * DAY, "end": START + 3 * DAY + 3600,
            "scope": "this_and_following", "from": START + 3 * DAY
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "split_point_excluded");

    // The tail is a normal event afterwards: a scope-less PUT
    // replaces it whole, as before.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{id}/events/{tail_id}"),
        Some(OWNER),
        Some(&json!({
            "title": "Standup (final)", "start": split_at, "end": split_at + 3600,
            "rrule": "FREQ=DAILY;COUNT=3", "exdates": [START + 3 * DAY]
        })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["title"], "Standup (final)");
}

#[test]
fn state_survives_restart_rebuild() {
    let (addr, store_path) = start_server();
    let cal = create_calendar(
        &addr,
        OWNER,
        json!({ "name": "Persist", "color": "#00ff00", "timezone": "UTC", "visibility": "shared" }),
    );
    let id = cal["id"].as_str().unwrap().to_string();
    share(&addr, &id, "alice", "editor");
    let ev = create_event(
        &addr,
        OWNER,
        &id,
        json!({
            "title": "Persisted", "start": START, "end": END,
            "rrule": "FREQ=DAILY;COUNT=5", "reminders": [3600],
            "attendees": [{ "email": "alice@example.com", "status": "accepted" }]
        }),
    );
    let eid = ev["id"].as_str().unwrap().to_string();

    // Second instance over the same store file: calendar, share
    // grant, event, recurrence, reminder and RSVP state all rebuild.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener.local_addr().unwrap().to_string();
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None));
        il_calendar_service::serve(listener, &path_clone, config);
    });
    let (status, body) = jrequest(&addr2, "GET", &format!("/api/v1/calendars/{id}"), Some(ALICE), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["access"], "editor");
    assert_eq!(body["name"], "Persist");
    assert_eq!(body["visibility"], "shared");
    let (status, body) =
        jrequest(&addr2, "GET", &format!("/api/v1/calendars/{id}/events/{eid}"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["title"], "Persisted");
    assert_eq!(body["rrule"], "FREQ=DAILY;COUNT=5");
    assert_eq!(body["reminders"][0]["offset_seconds"], 3600);
    assert_eq!(body["attendees"][0]["status"], "accepted");
    assert_eq!(body["etag"], ev["etag"]);
    let (status, body) =
        jrequest(&addr2, "GET", &format!("/api/v1/calendars/{id}/shares"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["shares"].as_array().unwrap().len(), 1);
    assert_eq!(body["shares"][0]["principal"], "alice");
    // Expansion still comes from the rebuilt state.
    let (status, body) = jrequest(
        &addr2,
        "GET",
        &format!(
            "/api/v1/calendars/{id}/events/{eid}/occurrences?start={JAN1}&end={}",
            JAN1 + 2 * DAY
        ),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["occurrences"].as_array().unwrap().len(), 2);
}

#[test]
fn event_attachments_crud_and_whole_event_replace() {
    let (addr, _store) = start_server();
    let cal = create_calendar(&addr, OWNER, json!({ "name": "AttachCal" }));
    let cid = cal["id"].as_str().unwrap().to_string();

    // An event created without the field carries it as empty —
    // the additive field is present in every event view.
    let plain = create_event(
        &addr,
        OWNER,
        &cid,
        json!({ "title": "Plain", "start": START, "end": END }),
    );
    assert_eq!(plain["attachments"], json!([]));

    // Create with attachments (core field shape): filename,
    // content type, opaque reference, declared size.
    let attachments = json!([
        { "filename": "agenda.pdf", "content_type": "application/pdf",
          "reference": "https://example.com/files/agenda.pdf", "size_bytes": 1234 },
        { "filename": "notes.txt", "content_type": null,
          "reference": "drive:node-42", "size_bytes": null }
    ]);
    let ev = create_event(
        &addr,
        OWNER,
        &cid,
        json!({ "title": "With files", "start": START, "end": END, "attachments": attachments }),
    );
    assert_eq!(ev["attachments"], attachments);
    let eid = ev["id"].as_str().unwrap().to_string();
    let etag_with = ev["etag"].as_str().unwrap().to_string();

    // Read back through GET: identical attachments.
    let (status, view) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cid}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["attachments"], attachments);

    // Whole-event replace idiom: a PUT carrying a different
    // attachment list replaces the attachments WITH the event —
    // there are no sub-resource add/remove endpoints — and the
    // ETag rotates (attachments are in the canonical form).
    let (status, replaced) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{cid}/events/{eid}"),
        Some(OWNER),
        Some(&json!({
            "title": "With files", "start": START, "end": END,
            "attachments": [{ "filename": "only.txt", "content_type": "text/plain",
                               "reference": "drive:node-1", "size_bytes": 5 }]
        })),
    );
    assert_eq!(status, 200, "{replaced}");
    assert_eq!(replaced["attachments"].as_array().unwrap().len(), 1);
    assert_eq!(replaced["attachments"][0]["filename"], "only.txt");
    assert_ne!(replaced["etag"].as_str().unwrap(), etag_with);

    // A PUT with NO attachments field replaces them with none,
    // exactly as it does for attendees/reminders.
    let (status, cleared) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{cid}/events/{eid}"),
        Some(OWNER),
        Some(&json!({ "title": "With files", "start": START, "end": END })),
    );
    assert_eq!(status, 200, "{cleared}");
    assert_eq!(cleared["attachments"], json!([]));

    // Typed validation: an empty filename or an empty reference
    // is a 400 invalid_attachment, and nothing is created.
    for bad in [
        json!({ "filename": "", "content_type": null, "reference": "drive:x", "size_bytes": null }),
        json!({ "filename": "f.pdf", "content_type": null, "reference": "", "size_bytes": null }),
    ] {
        let (status, resp) = jrequest(
            &addr,
            "POST",
            &format!("/api/v1/calendars/{cid}/events"),
            Some(OWNER),
            Some(&json!({ "title": "Bad", "start": START, "end": END, "attachments": [bad] })),
        );
        assert_eq!(status, 400, "{resp}");
        assert_eq!(resp["code"], "invalid_attachment", "{resp}");
    }
    let (status, list) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cid}/events"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list["events"].as_array().unwrap().len(), 2, "only Plain + With files");
}
