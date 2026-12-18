//! Lane L-109 integration tests for the T-6 Meet<->Calendar seam:
//! scheduling a meeting in `il-meet-service` mirrors it into
//! `il-calendar-service` over HTTP (a typed client seam in the
//! L-101 / P-11 style), the meeting record carries the honest sync
//! state, and deleting the meeting attempts the event's deletion.
//!
//! The seam is driven against (a) an in-process stub calendar server
//! that records every request it receives, in the same style as the
//! P-11 tests' doubles, and (b) the REAL `il-calendar-service`
//! in-process, so the consumed API shape is proven against the
//! sibling itself, not only against a stub of it.
//!
//! The join link the calendar event carries is the existing join
//! endpoint with ONE Guest capability token issued at creation
//! through the core's existing issuance: the tests prove the token
//! in the link actually joins the meeting through the existing join
//! flow, and that its raw form appears nowhere in later reads.

use il_meet_core::PlanCaps;
use il_meet_service::{serve, CalendarClient, MeetConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const TOKEN: &str = "lane109-test-token";
const TENANT: &str = "interstitium-labs";
const HOST: &str = "host@example.com";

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
        "il-meet-cal-test-{}-{}.json",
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

fn create_meeting(addr: &str) -> (u16, Value) {
    let start = now() + 3600;
    request(
        addr,
        "POST",
        "/api/v1/meetings",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "organizer": HOST,
            "title": "Calendar sync review",
            "scheduled_start": start,
            "scheduled_end": start + 3600,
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

// ---------------------------------------------------------------------------
// Stub calendar server: records every request, answers the real
// calendar API's shapes, with failure modes the seam must type.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum StubMode {
    Ok,
    RejectEvents,
    MalformedEvents,
    RejectDeletes,
}

#[derive(Clone)]
struct Recorded {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Value,
}

struct Stub {
    addr: String,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

fn start_stub(mode: StubMode) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let requests: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let calendars: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let recorded = Arc::clone(&recorded);
            let calendars = Arc::clone(&calendars);
            std::thread::spawn(move || {
                handle_stub(&mut stream, mode, &recorded, &calendars);
            });
        }
    });
    Stub { addr, requests }
}

fn read_http(stream: &mut TcpStream) -> Option<(String, String, Option<String>, Value)> {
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
    let mut authorization = None;
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                authorization = Some(v.trim().to_string());
            }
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
    Some((method, path, authorization, value))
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

fn handle_stub(
    stream: &mut TcpStream,
    mode: StubMode,
    recorded: &Arc<Mutex<Vec<Recorded>>>,
    calendars: &Arc<Mutex<Vec<Value>>>,
) {
    let Some((method, path, authorization, body)) = read_http(stream) else {
        return;
    };
    recorded.lock().unwrap().push(Recorded {
        method: method.clone(),
        path: path.clone(),
        authorization,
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
            StubMode::MalformedEvents => write_http(stream, 200, "this is not json"),
            _ => {
                let mut event = body.clone();
                event["id"] = json!("evt-1");
                write_http(stream, 201, &event.to_string());
            }
        },
        ("DELETE", ["api", "v1", "calendars", _cal, "events", eid]) => match mode {
            StubMode::RejectDeletes => write_http(
                stream,
                500,
                &json!({ "error": "no", "code": "calendar_delete_refused" }).to_string(),
            ),
            _ => write_http(
                stream,
                200,
                &json!({ "id": eid, "deleted": "removed" }).to_string(),
            ),
        },
        _ => write_http(
            stream,
            404,
            &json!({ "error": "not found", "code": "not_found" }).to_string(),
        ),
    }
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
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn scheduling_a_meeting_creates_one_calendar_event_carrying_the_join_link() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("synced", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "{meeting}");
    let mid = meeting["id"].as_str().unwrap().to_string();
    assert_eq!(meeting["calendar_sync"], "synced");
    assert_eq!(meeting["calendar_id"], "cal-1");
    assert_eq!(meeting["calendar_event_id"], "evt-1");
    assert_eq!(meeting["calendar_sync_error"], Value::Null);
    let join_link = meeting["join_link"].as_str().unwrap().to_string();
    assert!(
        join_link.starts_with(&format!("/api/v1/meetings/{mid}/join?token=")),
        "the link is the existing join endpoint + its capability token: {join_link}"
    );

    // Exactly one calendar was ensured and exactly one event created.
    assert_eq!(stub.calls("POST", "/api/v1/calendars").len(), 1);
    let events = stub.calls("POST", "/events");
    assert_eq!(events.len(), 1, "exactly one calendar event per meeting");
    let ev = &events[0];
    assert_eq!(ev.path, "/api/v1/calendars/cal-1/events");
    // Tenant/owner context: the caller's Bearer token was forwarded
    // verbatim on EVERY seam call, and the organizer rides the event.
    for r in stub.requests.lock().unwrap().iter() {
        assert_eq!(
            r.authorization.as_deref(),
            Some(format!("Bearer {TOKEN}").as_str()),
            "seam call {} {} must forward the caller's Bearer token",
            r.method,
            r.path
        );
    }
    assert_eq!(ev.body["title"], meeting["title"]);
    assert_eq!(ev.body["start"], meeting["scheduled_start"]);
    assert_eq!(ev.body["end"], meeting["scheduled_end"]);
    assert_eq!(ev.body["location"], join_link, "the join link rides location");
    assert!(
        ev.body["description"].as_str().unwrap().contains(&join_link),
        "and the description: {}",
        ev.body["description"]
    );
    assert_eq!(ev.body["attendees"][0]["email"], HOST);

    // The stored record shows the same state; the raw token is NOT
    // re-exposed by any later read (it was shown once, at creation).
    let (status, fetched) = get_meeting(&meet, &mid);
    assert_eq!(status, 200);
    assert_eq!(fetched["calendar_sync"], "synced");
    assert_eq!(fetched["calendar_event_id"], "evt-1");
    assert!(fetched.get("join_link").is_none());
    let raw_token = join_link.rsplit("token=").next().unwrap().to_string();
    assert!(!fetched.to_string().contains(&raw_token));

    // The token in the link is the existing capability: it joins
    // through the existing join flow, unchanged. No second token.
    let (status, participant) = request(
        &meet,
        "POST",
        &format!("/api/v1/meetings/{mid}/join"),
        None,
        Some(&json!({ "display_name": "Calendar Guest", "token": raw_token })),
    );
    assert_eq!(status, 201, "{participant}");
    assert_eq!(participant["state"], "Admitted");
    assert_eq!(participant["role"], "Guest");
}

#[test]
fn unconfigured_seam_records_not_wired_and_attempts_no_http() {
    let stub = start_stub(StubMode::Ok);
    // The stub is live and would record any call -- but the meet
    // service under test has NO calendar seam configured.
    let meet = start_meet("not-wired", None);
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "not_wired_calendar_seam_only");
    assert_eq!(meeting["calendar_event_id"], Value::Null);
    assert_eq!(meeting["calendar_id"], Value::Null);
    assert_eq!(meeting["calendar_sync_error"], Value::Null);
    assert!(meeting.get("join_link").is_none(), "no seam, no creation link");
    assert_eq!(stub.total_calls(), 0, "no HTTP call is attempted when unwired");
}

#[test]
fn calendar_rejection_records_typed_failure_and_meeting_stands() {
    let stub = start_stub(StubMode::RejectEvents);
    let meet = start_meet("rejected", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "calendar failure never fails creation: {meeting}");
    assert_eq!(meeting["calendar_sync"], "failed");
    assert_eq!(
        meeting["calendar_sync_error"], "forbidden",
        "the calendar service's own typed code is preserved"
    );
    assert_eq!(meeting["calendar_event_id"], Value::Null);
    let mid = meeting["id"].as_str().unwrap().to_string();
    let (status, fetched) = get_meeting(&meet, &mid);
    assert_eq!(status, 200, "the meeting stands and is readable");
    assert_eq!(fetched["calendar_sync"], "failed");
    assert_eq!(fetched["calendar_sync_error"], "forbidden");
}

#[test]
fn calendar_unreachable_records_typed_failure_and_meeting_stands() {
    // A port with nothing listening: connect is refused.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = listener.local_addr().unwrap().to_string();
    drop(listener);
    let meet = start_meet("unreachable", CalendarClient::new(&dead_addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "failed");
    assert_eq!(meeting["calendar_sync_error"], "calendar_unreachable");
    assert_eq!(meeting["calendar_event_id"], Value::Null);
}

#[test]
fn calendar_malformed_response_records_typed_failure_and_meeting_stands() {
    let stub = start_stub(StubMode::MalformedEvents);
    let meet = start_meet("malformed", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "failed");
    assert_eq!(meeting["calendar_sync_error"], "calendar_malformed_response");
    assert_eq!(meeting["calendar_event_id"], Value::Null);
}

#[test]
fn deleting_a_synced_meeting_deletes_its_calendar_event() {
    let stub = start_stub(StubMode::Ok);
    let meet = start_meet("delete-synced", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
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
    let deletes = stub.calls("DELETE", "/events/evt-1");
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].path, "/api/v1/calendars/cal-1/events/evt-1");
    assert_eq!(
        deletes[0].authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    let (status, _) = get_meeting(&meet, &mid);
    assert_eq!(status, 404);
}

#[test]
fn calendar_delete_failure_never_blocks_meeting_deletion() {
    let stub = start_stub(StubMode::RejectDeletes);
    let meet = start_meet("delete-failed", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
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
    assert_eq!(status, 200, "the deletion proceeds: {deleted}");
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["calendar_sync"], "failed");
    assert_eq!(deleted["calendar_sync_error"], "calendar_delete_refused");
    let (status, _) = get_meeting(&meet, &mid);
    assert_eq!(status, 404, "the meeting is gone despite the calendar failure");
}

// ---------------------------------------------------------------------------
// Against the REAL il-calendar-service: the consumed API shape, the
// owner context, and delete symmetry, proven on the sibling itself.
// ---------------------------------------------------------------------------

#[test]
fn real_calendar_service_end_to_end() {
    use il_calendar_service::{
        serve as calendar_serve, CalendarConfig, ServiceAuth as CalendarAuth,
    };
    // The calendar account is the organizer: the forwarded meet
    // token resolves there to the organizer's identity.
    let cal_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cal_addr = cal_listener.local_addr().unwrap().to_string();
    let cal_store: PathBuf = std::env::temp_dir().join(format!(
        "il-meet-cal-real-{}-{}.json",
        std::process::id(),
        "calendar"
    ));
    let _ = std::fs::remove_file(&cal_store);
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(CalendarAuth::new(&[(TOKEN, HOST)], None));
        calendar_serve(cal_listener, &cal_store, config);
    });

    let meet = start_meet("real", CalendarClient::new(&cal_addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "synced");
    let calendar_id = meeting["calendar_id"].as_str().unwrap().to_string();
    let event_id = meeting["calendar_event_id"].as_str().unwrap().to_string();
    let join_link = meeting["join_link"].as_str().unwrap().to_string();

    // The calendar lives in the organizer's account, named as the
    // seam names it.
    let (status, list) = request(&cal_addr, "GET", "/api/v1/calendars", Some(TOKEN), None);
    assert_eq!(status, 200);
    let calendars = list["calendars"].as_array().unwrap();
    assert_eq!(calendars.len(), 1);
    assert_eq!(calendars[0]["id"], calendar_id);
    assert_eq!(calendars[0]["name"], "Interstitium Meet");
    assert_eq!(calendars[0]["owner"], HOST);

    // Exactly one event, with the meeting's window and the join link.
    let (status, events) = request(
        &cal_addr,
        "GET",
        &format!("/api/v1/calendars/{calendar_id}/events"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let events = events["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], event_id);
    assert_eq!(events[0]["title"], meeting["title"]);
    assert_eq!(events[0]["start"], meeting["scheduled_start"]);
    assert_eq!(events[0]["end"], meeting["scheduled_end"]);
    assert_eq!(events[0]["location"], join_link);
    assert!(events[0]["description"].as_str().unwrap().contains(&join_link));
    assert_eq!(events[0]["attendees"][0]["email"], HOST);

    // Delete symmetry against the real service: the event goes too.
    let mid = meeting["id"].as_str().unwrap().to_string();
    let (status, deleted) = request(
        &meet,
        "DELETE",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["calendar_sync"], "deleted");
    let (status, events) = request(
        &cal_addr,
        "GET",
        &format!("/api/v1/calendars/{calendar_id}/events"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(events["events"].as_array().unwrap().len(), 0);
}
