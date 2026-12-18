//! Lane L-111 integration tests for the T-6 series sync: a meeting
//! with a structured recurrence rule mirrors into
//! `il-calendar-service` as ONE calendar event carrying the rule in
//! the calendar's own native recurrence model (an `rrule` on the
//! event) plus the series' first window -- the calendar side
//! supports recurrence natively (its core parses/expands RRULE),
//! so the meet service does NOT expand occurrences into
//! per-occurrence events.
//!
//! Proven here, against (a) an in-process stub calendar that stores
//! events, records every request, and can drop the recurrence from
//! its responses (a calendar that does not carry the rule), reject
//! creations, or reject deletions, and (b) the REAL
//! `il-calendar-service` in-process, whose occurrence-expansion
//! endpoint materializes the series the mirror created:
//!
//! - a weekly x4 series mirrors as exactly one event whose `rrule`
//!   is the rule's canonical string and whose location is the ONE
//!   creation join link (the same link serves every occurrence);
//! - the meeting record's sync bookkeeping reflects the occurrence
//!   set as a whole (expected vs mirrored counts): synced only when
//!   the calendar proves it carries the rule;
//! - a calendar that drops the rule records `partial` (mirrored 1
//!   of 4) with the typed reason -- never `synced` -- and the
//!   meeting itself still stands;
//! - a failed creation records `failed` with 0 mirrored;
//! - invalid rules (interval 0, count 0, until <= start, over the
//!   series cap, malformed end condition) are typed 400s that
//!   create nothing and attempt no calendar call;
//! - deleting a series meeting deletes its one recurring event
//!   (which removes the whole mirrored series); a deletion failure
//!   is reported honestly and never blocks the meeting deletion;
//! - rescheduling a series re-syncs the occurrence set through the
//!   L-110 native replacement (same event, new first window, same
//!   rule), with the L-110 token/TTL rule unchanged; a `partial`
//!   series is repaired by a reschedule; a reschedule that would
//!   invalidate the rule is rejected before any call;
//! - non-series meetings are completely unaffected: no `rrule` is
//!   sent and no occurrence bookkeeping is recorded.

use il_meet_core::PlanCaps;
use il_meet_service::{serve, CalendarClient, MeetConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const TOKEN: &str = "lane111-test-token";
const TENANT: &str = "interstitium-labs";
const HOST: &str = "host@example.com";
const DAY: i64 = 86_400;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// ---------------------------------------------------------------------------
// HTTP helper (suite test style)
// ---------------------------------------------------------------------------

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_str.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body_str);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    (status, serde_json::from_str(body_text).unwrap_or(Value::Null))
}

// ---------------------------------------------------------------------------
// Meet server fixture
// ---------------------------------------------------------------------------

fn start_meet(tag: &str, calendar: Option<CalendarClient>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-meet-series-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = MeetConfig::with_calendar(
        ServiceAuth::new(&[TOKEN], None),
        PlanCaps::top_tier(),
        calendar,
    );
    std::thread::spawn(move || serve(listener, &store_path, config));
    addr
}

/// Create a weekly x4 series meeting starting one hour from now.
fn create_weekly_series(addr: &str) -> (u16, Value) {
    let start = now() + 3600;
    request(
        addr,
        "POST",
        "/api/v1/meetings",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "organizer": HOST,
            "title": "Weekly series",
            "scheduled_start": start,
            "scheduled_end": start + 3600,
            "series_id": "series-1",
            "recurrence_note": "Every week, four times",
            "recurrence": { "frequency": "Weekly", "interval": 1, "count": 4 },
        })),
    )
}

fn get_meeting(addr: &str, mid: &str) -> (u16, Value) {
    request(
        addr,
        "GET",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    )
}

fn patch_meeting(addr: &str, mid: &str, patch: Value) -> (u16, Value) {
    let mut body = patch;
    body["tenant"] = json!(TENANT);
    request(addr, "PATCH", &format!("/api/v1/meetings/{mid}"), Some(TOKEN), Some(&body))
}

fn join_with_token(addr: &str, mid: &str, raw_token: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/join"),
        None,
        Some(&json!({ "display_name": "Series Guest", "token": raw_token })),
    )
}

fn raw_token_of(link: &str) -> String {
    link.rsplit("token=").next().unwrap().to_string()
}

// ---------------------------------------------------------------------------
// Stub calendar server: stores calendars + events, records every
// request, answers the real calendar API's shapes (event views
// always carry an `rrule` field -- the stored rule's string, or
// null), with switchable failure modes. `DropRecurrence` models a
// calendar that accepts the event but does NOT carry its
// recurrence: the rule is stripped on the way in, so the event
// stands with only its own window mirrored.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum StubMode {
    Ok,
    DropRecurrence,
    RejectEvents,
    RejectDeletes,
}

#[derive(Clone)]
struct Recorded {
    method: String,
    path: String,
    body: Value,
}

struct Stub {
    addr: String,
    requests: Arc<Mutex<Vec<Recorded>>>,
    events: Arc<Mutex<Vec<Value>>>,
    mode: Arc<Mutex<StubMode>>,
}

fn start_stub(mode: StubMode) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let requests: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let calendars: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let mode = Arc::new(Mutex::new(mode));
    let stub = Stub {
        addr,
        requests: Arc::clone(&requests),
        events: Arc::clone(&events),
        mode: Arc::clone(&mode),
    };
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let recorded = Arc::clone(&requests);
            let events = Arc::clone(&events);
            let calendars = Arc::clone(&calendars);
            let mode = Arc::clone(&mode);
            std::thread::spawn(move || {
                handle_stub(&mut stream, *mode.lock().unwrap(), &recorded, &events, &calendars);
            });
        }
    });
    stub
}

impl Stub {
    fn calls(&self, method: &str, suffix: &str) -> Vec<Recorded> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == method && r.path.ends_with(suffix))
            .cloned()
            .collect()
    }
    fn total_calls(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    fn set_mode(&self, mode: StubMode) {
        *self.mode.lock().unwrap() = mode;
    }
    fn stored_event(&self, event_id: &str) -> Option<Value> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .find(|e| e["id"] == event_id)
            .cloned()
    }
    fn stored_event_count(&self) -> usize {
        self.events.lock().unwrap().len()
    }
}

fn read_http(stream: &mut TcpStream) -> Option<(String, String, Value)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?.to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    Some((method, path, value))
}

fn write_http(stream: &mut TcpStream, status: u16, payload: &str) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

/// The event view the real calendar service returns: the stored
/// event plus its `rrule` rendering (the rule's string, or null
/// when the event carries no recurrence).
fn event_view(stored: &Value) -> Value {
    let mut view = stored.clone();
    if view.get("rrule").is_none() {
        view["rrule"] = Value::Null;
    }
    view
}

/// What the stub stores for an incoming event body under `mode`:
/// in `DropRecurrence` mode the rule never lands.
fn stored_form(mode: StubMode, body: &Value, id: &str) -> Value {
    let mut event = body.clone();
    if mode == StubMode::DropRecurrence {
        if let Some(obj) = event.as_object_mut() {
            obj.remove("rrule");
        }
    }
    event["id"] = json!(id);
    event
}

fn handle_stub(
    stream: &mut TcpStream,
    mode: StubMode,
    recorded: &Arc<Mutex<Vec<Recorded>>>,
    events: &Arc<Mutex<Vec<Value>>>,
    calendars: &Arc<Mutex<Vec<Value>>>,
) {
    let Some((method, path, body)) = read_http(stream) else {
        return;
    };
    recorded.lock().unwrap().push(Recorded {
        method: method.clone(),
        path: path.clone(),
        body: body.clone(),
    });
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match (method.as_str(), segments.as_slice()) {
        ("GET", ["api", "v1", "calendars"]) => {
            let cals = calendars.lock().unwrap().clone();
            write_http(stream, 200, &json!({ "calendars": cals }).to_string());
        }
        ("POST", ["api", "v1", "calendars"]) => {
            let mut cals = calendars.lock().unwrap();
            let cal = json!({
                "id": format!("cal-{}", cals.len() + 1),
                "owner": HOST,
                "name": body["name"],
                "timezone": body["timezone"],
            });
            cals.push(cal.clone());
            write_http(stream, 201, &cal.to_string());
        }
        ("POST", ["api", "v1", "calendars", _cal, "events"]) => match mode {
            StubMode::RejectEvents => write_http(
                stream,
                403,
                &json!({ "error": "viewers cannot create events", "code": "forbidden" })
                    .to_string(),
            ),
            _ => {
                let mut evs = events.lock().unwrap();
                let event = stored_form(mode, &body, &format!("evt-{}", evs.len() + 1));
                evs.push(event.clone());
                write_http(stream, 201, &event_view(&event).to_string());
            }
        },
        ("GET", ["api", "v1", "calendars", _cal, "events", eid]) => {
            match events.lock().unwrap().iter().find(|e| e["id"] == *eid) {
                Some(event) => write_http(stream, 200, &event_view(event).to_string()),
                None => write_http(
                    stream,
                    404,
                    &json!({ "error": "event not found", "code": "event_not_found" }).to_string(),
                ),
            }
        }
        ("PUT", ["api", "v1", "calendars", _cal, "events", eid]) => {
            let mut evs = events.lock().unwrap();
            match evs.iter_mut().find(|e| e["id"] == *eid) {
                Some(slot) => {
                    let updated = stored_form(mode, &body, eid);
                    *slot = updated.clone();
                    write_http(stream, 200, &event_view(&updated).to_string());
                }
                None => write_http(
                    stream,
                    404,
                    &json!({ "error": "event not found", "code": "event_not_found" }).to_string(),
                ),
            }
        }
        ("DELETE", ["api", "v1", "calendars", _cal, "events", eid]) => match mode {
            StubMode::RejectDeletes => write_http(
                stream,
                500,
                &json!({ "error": "no", "code": "calendar_delete_refused" }).to_string(),
            ),
            _ => {
                events.lock().unwrap().retain(|e| e["id"] != *eid);
                write_http(stream, 200, &json!({ "id": eid, "deleted": "removed" }).to_string());
            }
        },
        _ => write_http(
            stream,
            404,
            &json!({ "error": "not found", "code": "not_found" }).to_string(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Tests: mirror shape + bookkeeping
// ---------------------------------------------------------------------------

#[test]
fn weekly_series_mirrors_as_one_recurring_event_with_one_link() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("weekly-ok", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201, "{meeting}");
    let mid = meeting["id"].as_str().unwrap().to_string();
    // The record: single stored event id (as for a one-off), the
    // rule echoed, and the occurrence bookkeeping complete.
    assert_eq!(meeting["calendar_sync"], "synced");
    assert_eq!(meeting["calendar_id"], "cal-1");
    assert_eq!(meeting["calendar_event_id"], "evt-1");
    assert_eq!(meeting["calendar_sync_error"], Value::Null);
    assert_eq!(meeting["calendar_occurrences_expected"], 4);
    assert_eq!(meeting["calendar_occurrences_mirrored"], 4);
    assert_eq!(
        meeting["recurrence"],
        json!({ "frequency": "Weekly", "interval": 1, "count": 4 })
    );
    assert_eq!(meeting["series_id"], "series-1");
    assert_eq!(meeting["recurrence_note"], "Every week, four times");
    let join_link = meeting["join_link"].as_str().unwrap().to_string();

    // Exactly ONE event was created for the whole series, carrying
    // the rule in the calendar's model and the one join link.
    let creates = stub.calls("POST", "/events");
    assert_eq!(creates.len(), 1, "one recurring event, not one per occurrence");
    let body = &creates[0].body;
    assert_eq!(body["rrule"], "FREQ=WEEKLY;COUNT=4");
    assert_eq!(body["location"], join_link);
    assert_eq!(body["start"], meeting["scheduled_start"]);
    assert_eq!(body["end"], meeting["scheduled_end"]);
    assert_eq!(stub.stored_event_count(), 1);

    // The stored record reads back identically (minus the one-time
    // link), and the ONE link joins -- it serves every occurrence;
    // no per-occurrence token exists.
    let (status, fetched) = get_meeting(&meet, &mid);
    assert_eq!(status, 200);
    assert_eq!(fetched["calendar_sync"], "synced");
    assert_eq!(fetched["calendar_occurrences_expected"], 4);
    assert_eq!(fetched["calendar_occurrences_mirrored"], 4);
    assert!(fetched.get("join_link").is_none());
    let (status, participant) = join_with_token(&meet, &mid, &raw_token_of(&join_link));
    assert_eq!(status, 201, "{participant}");
    assert_eq!(participant["state"], "Admitted");
}

#[test]
fn daily_series_with_until_mirrors_with_rrule_until_and_exact_count() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("daily-until", CalendarClient::new(&stub.addr));
    let start = now() + 3600;
    // Every second day until start + 4 days inclusive: starts at
    // +0d, +2d, +4d -- exactly 3 occurrences.
    let until = start + 4 * DAY;
    let (status, meeting) = request(
        &meet,
        "POST",
        "/api/v1/meetings",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "organizer": HOST,
            "title": "Daily series",
            "scheduled_start": start,
            "scheduled_end": start + 1800,
            "recurrence": { "frequency": "Daily", "interval": 2, "until": until },
        })),
    );
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "synced");
    assert_eq!(meeting["calendar_occurrences_expected"], 3);
    assert_eq!(meeting["calendar_occurrences_mirrored"], 3);
    assert_eq!(
        meeting["recurrence"],
        json!({ "frequency": "Daily", "interval": 2, "until": until })
    );
    let creates = stub.calls("POST", "/events");
    assert_eq!(creates.len(), 1);
    let rrule = creates[0].body["rrule"].as_str().unwrap();
    assert!(
        rrule.starts_with("FREQ=DAILY;INTERVAL=2;UNTIL=") && rrule.ends_with('Z'),
        "the until renders in the RRULE UTC basic form: {rrule}"
    );
    assert_eq!(rrule.len(), "FREQ=DAILY;INTERVAL=2;UNTIL=".len() + 16);
}

#[test]
fn partial_mirroring_when_the_calendar_drops_the_recurrence() {
    let stub = start_stub(StubMode::DropRecurrence);
    let meet = start_meet("partial", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201, "the meeting itself still stands: {meeting}");
    let mid = meeting["id"].as_str().unwrap().to_string();
    // The event exists but carries no rule: only the first window
    // is mirrored. Recorded as partial with the counts and the
    // typed reason -- never rounded up to synced.
    assert_eq!(meeting["calendar_sync"], "partial");
    assert_eq!(meeting["calendar_event_id"], "evt-1");
    assert_eq!(meeting["calendar_occurrences_expected"], 4);
    assert_eq!(meeting["calendar_occurrences_mirrored"], 1);
    assert_eq!(
        meeting["calendar_sync_error"], "calendar_recurrence_not_carried"
    );
    let stored = stub.stored_event("evt-1").unwrap();
    assert!(stored.get("rrule").is_none(), "the stub event stands without the rule");
    let (status, fetched) = get_meeting(&meet, &mid);
    assert_eq!(status, 200);
    assert_eq!(fetched["calendar_sync"], "partial");
    assert_eq!(fetched["calendar_occurrences_mirrored"], 1);
}

#[test]
fn series_creation_failure_records_failed_with_zero_mirrored() {
    let stub = start_stub(StubMode::RejectEvents);
    let meet = start_meet("series-failed", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201, "calendar failure never fails creation: {meeting}");
    assert_eq!(meeting["calendar_sync"], "failed");
    assert_eq!(meeting["calendar_sync_error"], "forbidden");
    assert_eq!(meeting["calendar_event_id"], Value::Null);
    assert_eq!(meeting["calendar_occurrences_expected"], 4);
    assert_eq!(meeting["calendar_occurrences_mirrored"], 0);
}

#[test]
fn invalid_recurrence_inputs_are_typed_400s_and_create_nothing() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("invalid-rules", CalendarClient::new(&stub.addr));
    let start = now() + 3600;
    let base = json!({
        "tenant": TENANT,
        "organizer": HOST,
        "title": "Bad series",
        "scheduled_start": start,
        "scheduled_end": start + 3600,
    });
    let cases: Vec<(Value, &str)> = vec![
        // Interval 0 -- the core's typed rejection.
        (json!({ "frequency": "Weekly", "interval": 0, "count": 4 }), "invalid_recurrence"),
        // Count 0.
        (json!({ "frequency": "Weekly", "count": 0 }), "invalid_recurrence"),
        // Until at the first start, and before it.
        (json!({ "frequency": "Daily", "until": start }), "invalid_recurrence"),
        (json!({ "frequency": "Daily", "until": start - 1 }), "invalid_recurrence"),
        // Over the series cap (52): rejected, never truncated.
        (json!({ "frequency": "Weekly", "count": 53 }), "invalid_recurrence"),
        (json!({ "frequency": "Daily", "until": start + 100 * DAY }), "invalid_recurrence"),
        // A frequency outside the Daily/Weekly model.
        (json!({ "frequency": "Monthly", "count": 4 }), "bad_recurrence_frequency"),
        // Both end conditions, and neither.
        (
            json!({ "frequency": "Weekly", "count": 4, "until": start + DAY }),
            "bad_recurrence_end",
        ),
        (json!({ "frequency": "Weekly" }), "bad_recurrence_end"),
    ];
    for (recurrence, code) in cases {
        let mut body = base.clone();
        body["recurrence"] = recurrence;
        let (status, resp) = request(&meet, "POST", "/api/v1/meetings", Some(TOKEN), Some(&body));
        assert_eq!(status, 400, "{resp}");
        assert_eq!(resp["code"], code, "{resp}");
    }
    // Nothing was created and the seam was never touched: rule
    // validation precedes storage, token issuance and any HTTP.
    let (status, list) = request(
        &meet,
        "GET",
        &format!("/api/v1/meetings?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    assert_eq!(stub.total_calls(), 0);
}

#[test]
fn series_meeting_without_a_seam_records_not_wired_and_keeps_its_rule() {
    let meet = start_meet("series-unwired", None);
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "not_wired_calendar_seam_only");
    assert_eq!(meeting["calendar_event_id"], Value::Null);
    assert_eq!(meeting["calendar_occurrences_expected"], Value::Null);
    assert_eq!(meeting["calendar_occurrences_mirrored"], Value::Null);
    assert_eq!(
        meeting["recurrence"],
        json!({ "frequency": "Weekly", "interval": 1, "count": 4 }),
        "the rule is the meeting's own data, seam or no seam"
    );
}

// ---------------------------------------------------------------------------
// Tests: deletion symmetry for a series
// ---------------------------------------------------------------------------

#[test]
fn deleting_a_series_meeting_deletes_its_one_recurring_event() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("series-delete", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201);
    assert_eq!(meeting["calendar_sync"], "synced");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let (status, deleted) = request(
        &meet,
        "DELETE",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["calendar_sync"], "deleted");
    assert_eq!(deleted["calendar_event_id"], "evt-1");
    // Deleting the one recurring event removes the whole mirrored
    // series: exactly one DELETE, and no event remains.
    let deletes = stub.calls("DELETE", "/events/evt-1");
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].path, "/api/v1/calendars/cal-1/events/evt-1");
    assert_eq!(stub.stored_event_count(), 0);
    let (status, _) = get_meeting(&meet, &mid);
    assert_eq!(status, 404);
}

#[test]
fn series_delete_failure_is_recorded_and_never_blocks_the_deletion() {
    let stub = start_stub(StubMode::RejectDeletes);
    let meet = start_meet("series-delete-failed", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201);
    let mid = meeting["id"].as_str().unwrap().to_string();
    let (status, deleted) = request(
        &meet,
        "DELETE",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["calendar_sync"], "failed");
    assert_eq!(deleted["calendar_sync_error"], "calendar_delete_refused");
    let (status, _) = get_meeting(&meet, &mid);
    assert_eq!(status, 404, "the meeting is gone despite the calendar failure");
}

// ---------------------------------------------------------------------------
// Tests: reschedule re-sync for a series (L-110 machinery, L-111 set)
// ---------------------------------------------------------------------------

#[test]
fn rescheduling_a_series_resyncs_the_recurring_event_with_the_same_link() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("series-resync", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201, "{meeting}");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let join_link = meeting["join_link"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();

    // Move the whole series 30 minutes earlier: the new end is
    // still inside the creation token's TTL, so the link must NOT
    // rotate (the L-110 rule, unchanged for a series).
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({ "scheduled_start": start - 1800, "scheduled_end": end - 1800 }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["calendar_sync"], "synced");
    assert_eq!(patched["calendar_occurrences_expected"], 4);
    assert_eq!(patched["calendar_occurrences_mirrored"], 4);
    assert!(patched.get("join_link").is_none(), "no reissue within the TTL");

    // Exactly one native replacement: same event, new first
    // window, the SAME rule, the SAME link.
    let puts = stub.calls("PUT", "/events/evt-1");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].body["rrule"], "FREQ=WEEKLY;COUNT=4");
    assert_eq!(puts[0].body["start"], start - 1800);
    assert_eq!(puts[0].body["end"], end - 1800);
    assert_eq!(puts[0].body["location"], join_link);
    let stored = stub.stored_event("evt-1").unwrap();
    assert_eq!(stored["start"], start - 1800);
    assert_eq!(stored["rrule"], "FREQ=WEEKLY;COUNT=4");
    assert_eq!(stub.calls("POST", "/events").len(), 1, "no recreate, no extra events");
}

#[test]
fn rescheduling_a_series_past_the_token_ttl_reissues_the_one_series_link() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("series-ttl", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201, "{meeting}");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let old_link = meeting["join_link"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();

    // Move the series a full day later: the new end runs past the
    // creation token's expiry, so the L-110 rule reissues the ONE
    // series link and revokes the old token.
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({ "scheduled_start": start + DAY, "scheduled_end": end + DAY }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["calendar_sync"], "synced");
    assert_eq!(patched["calendar_occurrences_expected"], 4);
    assert_eq!(patched["calendar_occurrences_mirrored"], 4);
    let new_link = patched["join_link"].as_str().unwrap().to_string();
    assert_ne!(new_link, old_link);
    let puts = stub.calls("PUT", "/events/evt-1");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].body["location"], new_link, "the event carries the reissued link");
    assert_eq!(puts[0].body["rrule"], "FREQ=WEEKLY;COUNT=4");

    // The old token is revoked; the new one joins.
    let (status, _) = join_with_token(&meet, &mid, &raw_token_of(&old_link));
    assert_eq!(status, 401);
    let (status, participant) = join_with_token(&meet, &mid, &raw_token_of(&new_link));
    assert_eq!(status, 201, "{participant}");
    assert_eq!(participant["state"], "Admitted");
}

#[test]
fn rescheduling_a_partial_series_repairs_it_to_synced() {
    let stub = start_stub(StubMode::DropRecurrence);
    let meet = start_meet("series-repair", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "partial");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();

    // The calendar now carries recurrence again; a reschedule
    // re-syncs the partial series through the native replacement.
    stub.set_mode(StubMode::Ok);
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({ "scheduled_start": start - 1800, "scheduled_end": end - 1800 }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["calendar_sync"], "synced");
    assert_eq!(patched["calendar_occurrences_expected"], 4);
    assert_eq!(patched["calendar_occurrences_mirrored"], 4);
    assert_eq!(patched["calendar_sync_error"], Value::Null);
    let puts = stub.calls("PUT", "/events/evt-1");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].body["rrule"], "FREQ=WEEKLY;COUNT=4");
}

#[test]
fn rescheduling_a_series_beyond_its_until_is_rejected_before_any_call() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("series-beyond-until", CalendarClient::new(&stub.addr));
    let start = now() + 3600;
    let until = start + DAY;
    let (status, meeting) = request(
        &meet,
        "POST",
        "/api/v1/meetings",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "organizer": HOST,
            "title": "Short daily series",
            "scheduled_start": start,
            "scheduled_end": start + 3600,
            "recurrence": { "frequency": "Daily", "until": until },
        })),
    );
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_occurrences_expected"], 2);
    let mid = meeting["id"].as_str().unwrap().to_string();

    // Moving the first window past the rule's until invalidates
    // the rule for the candidate: typed 400, meeting unchanged,
    // and no calendar call is attempted.
    let (status, resp) = patch_meeting(
        &meet,
        &mid,
        json!({ "scheduled_start": until + 3600, "scheduled_end": until + 7200 }),
    );
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["code"], "invalid_recurrence");
    let (status, fetched) = get_meeting(&meet, &mid);
    assert_eq!(status, 200);
    assert_eq!(fetched["scheduled_start"], start);
    assert_eq!(fetched["calendar_sync"], "synced");
    assert_eq!(stub.calls("PUT", "/events/evt-1").len(), 0);
}

#[test]
fn non_series_meetings_send_no_rrule_and_record_no_occurrence_counts() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("plain-unaffected", CalendarClient::new(&stub.addr));
    let start = now() + 3600;
    let (status, meeting) = request(
        &meet,
        "POST",
        "/api/v1/meetings",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "organizer": HOST,
            "title": "Plain one-off",
            "scheduled_start": start,
            "scheduled_end": start + 3600,
        })),
    );
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "synced");
    assert_eq!(meeting["recurrence"], Value::Null);
    assert_eq!(meeting["calendar_occurrences_expected"], Value::Null);
    assert_eq!(meeting["calendar_occurrences_mirrored"], Value::Null);
    let creates = stub.calls("POST", "/events");
    assert_eq!(creates.len(), 1);
    assert!(
        creates[0].body.get("rrule").is_none(),
        "a one-off meeting's event body is byte-for-byte the L-109 shape"
    );
}

// ---------------------------------------------------------------------------
// Against the REAL il-calendar-service: the mirror's recurrence is
// proven by the calendar's own occurrence expansion, end to end.
// ---------------------------------------------------------------------------

#[test]
fn real_calendar_service_series_end_to_end() {
    use il_calendar_service::{
        serve as calendar_serve, CalendarConfig, ServiceAuth as CalendarAuth,
    };
    let cal_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cal_addr = cal_listener.local_addr().unwrap().to_string();
    let cal_store: PathBuf = std::env::temp_dir().join(format!(
        "il-meet-series-real-{}-{}.json",
        std::process::id(),
        "calendar"
    ));
    let _ = std::fs::remove_file(&cal_store);
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(CalendarAuth::new(&[(TOKEN, HOST)], None));
        calendar_serve(cal_listener, &cal_store, config);
    });

    let meet = start_meet("series-real", CalendarClient::new(&cal_addr));
    let (status, meeting) = create_weekly_series(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "synced");
    assert_eq!(meeting["calendar_occurrences_expected"], 4);
    assert_eq!(meeting["calendar_occurrences_mirrored"], 4);
    let mid = meeting["id"].as_str().unwrap().to_string();
    let calendar_id = meeting["calendar_id"].as_str().unwrap().to_string();
    let event_id = meeting["calendar_event_id"].as_str().unwrap().to_string();
    let join_link = meeting["join_link"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();

    // Exactly one event on the real calendar, carrying the rule in
    // its native model and the one join link.
    let (status, events) = request(
        &cal_addr,
        "GET",
        &format!("/api/v1/calendars/{calendar_id}/events"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let events = events["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "one recurring event for the whole series");
    assert_eq!(events[0]["id"], event_id);
    assert_eq!(events[0]["rrule"], "FREQ=WEEKLY;COUNT=4");
    assert_eq!(events[0]["location"], join_link);
    assert_eq!(events[0]["start"], start);

    // The calendar's own expansion materializes exactly the four
    // weekly occurrences the core computed.
    let (status, occ) = request(
        &cal_addr,
        "GET",
        &format!(
            "/api/v1/calendars/{calendar_id}/events/{event_id}/occurrences?start={}&end={}",
            start - 1,
            start + 28 * DAY
        ),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{occ}");
    let occurrences = occ["occurrences"].as_array().unwrap();
    assert_eq!(occurrences.len(), 4);
    for (k, occurrence) in occurrences.iter().enumerate() {
        assert_eq!(occurrence["start"], start + k as i64 * 7 * DAY);
        assert_eq!(occurrence["end"], start + k as i64 * 7 * DAY + 3600);
    }

    // Reschedule the series one hour later on the real service:
    // the native replacement moves the whole occurrence set, the
    // rule rides unchanged, and the link is reissued (the new end
    // outlives the creation token, per the L-110 TTL rule).
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({ "scheduled_start": start + 3600, "scheduled_end": start + 7200 }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["calendar_sync"], "synced");
    assert_eq!(patched["calendar_occurrences_mirrored"], 4);
    let new_link = patched["join_link"].as_str().unwrap().to_string();
    let (status, event) = request(
        &cal_addr,
        "GET",
        &format!("/api/v1/calendars/{calendar_id}/events/{event_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(event["rrule"], "FREQ=WEEKLY;COUNT=4");
    assert_eq!(event["location"], new_link);
    assert_eq!(event["start"], start + 3600);
    let (status, occ) = request(
        &cal_addr,
        "GET",
        &format!(
            "/api/v1/calendars/{calendar_id}/events/{event_id}/occurrences?start={}&end={}",
            start,
            start + 3600 + 28 * DAY
        ),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let occurrences = occ["occurrences"].as_array().unwrap();
    assert_eq!(occurrences.len(), 4);
    assert_eq!(occurrences[0]["start"], start + 3600);

    // Delete symmetry: the meeting deletion removes the recurring
    // event, and with it the whole mirrored series.
    let (status, deleted) = request(
        &meet,
        "DELETE",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["calendar_sync"], "deleted");
    let (status, _) = request(
        &cal_addr,
        "GET",
        &format!("/api/v1/calendars/{calendar_id}/events/{event_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404, "the recurring event is gone");
}
