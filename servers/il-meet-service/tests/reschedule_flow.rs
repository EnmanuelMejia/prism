//! Lane L-110 tests for the T-6 remainder: a meeting reschedule
//! (PATCH) re-syncs its mirrored calendar event.
//!
//! The PATCH surface already existed (title / scheduled window /
//! waiting_room / locked) but never touched the calendar seam;
//! L-109 recorded that remainder verbatim. These tests prove the
//! re-sync against (a) an in-process stub calendar server that
//! stores events and records every request, with switchable
//! failure modes and a stoppable listener, and (b) the REAL
//! `il-calendar-service` in-process.
//!
//! The calendar update mechanism is the calendar service's native
//! event replacement (`PUT` on the event, same event id) -- there
//! is no delete+recreate composition, so the failure tests below
//! are the native-update failure cases: a failed replacement
//! leaves the old event standing, and the meeting record says
//! `failed` + the typed reason with the event id intact.

use il_meet_core::PlanCaps;
use il_meet_service::{serve, CalendarClient, MeetConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const TOKEN: &str = "lane110-test-token";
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
// Meet server fixtures
// ---------------------------------------------------------------------------

fn store_path(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "il-meet-resched-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn start_meet_at(path: PathBuf, caps: PlanCaps, calendar: Option<CalendarClient>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let config = MeetConfig::with_calendar(ServiceAuth::new(&[TOKEN], None), caps, calendar);
    std::thread::spawn(move || serve(listener, &path, config));
    addr
}

fn start_meet(tag: &str, calendar: Option<CalendarClient>) -> String {
    start_meet_at(store_path(tag), PlanCaps::top_tier(), calendar)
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

fn patch_meeting(addr: &str, mid: &str, patch: Value) -> (u16, Value) {
    let mut body = patch;
    body["tenant"] = json!(TENANT);
    request(
        addr,
        "PATCH",
        &format!("/api/v1/meetings/{mid}"),
        Some(TOKEN),
        Some(&body),
    )
}

fn join_with_token(addr: &str, mid: &str, raw_token: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/join"),
        None,
        Some(&json!({ "display_name": "Link Guest", "token": raw_token })),
    )
}

fn raw_token_of(link: &str) -> String {
    link.rsplit("token=").next().unwrap().to_string()
}

// ---------------------------------------------------------------------------
// Stub calendar server: stores calendars + events, records every
// request, answers the real calendar API's shapes (including the
// native event PUT and single-event GET the re-sync uses), with a
// switchable update-failure mode and a stoppable listener (for
// the unreachable case).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum StubMode {
    Ok,
    RejectUpdates,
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
    shutdown: Arc<AtomicBool>,
}

fn start_stub() -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let requests: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let calendars: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let mode = Arc::new(Mutex::new(StubMode::Ok));
    let shutdown = Arc::new(AtomicBool::new(false));
    let stub = Stub {
        addr,
        requests: Arc::clone(&requests),
        events: Arc::clone(&events),
        mode: Arc::clone(&mode),
        shutdown: Arc::clone(&shutdown),
    };
    std::thread::spawn(move || loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let recorded = Arc::clone(&requests);
                let events = Arc::clone(&events);
                let calendars = Arc::clone(&calendars);
                let mode = Arc::clone(&mode);
                std::thread::spawn(move || {
                    handle_stub(&mut stream, *mode.lock().unwrap(), &recorded, &events, &calendars);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(_) => break,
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
    /// Stop listening and wait until the port refuses connections,
    /// so a later seam call is genuinely unreachable.
    fn stop(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if TcpStream::connect(&self.addr).is_err() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("stub listener did not stop");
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
        ("POST", ["api", "v1", "calendars", _cal, "events"]) => {
            let mut evs = events.lock().unwrap();
            let mut event = body.clone();
            event["id"] = json!(format!("evt-{}", evs.len() + 1));
            evs.push(event.clone());
            write_http(stream, 201, &event.to_string());
        }
        ("GET", ["api", "v1", "calendars", _cal, "events", eid]) => {
            match events.lock().unwrap().iter().find(|e| e["id"] == *eid) {
                Some(event) => write_http(stream, 200, &event.to_string()),
                None => write_http(
                    stream,
                    404,
                    &json!({ "error": "event not found", "code": "event_not_found" }).to_string(),
                ),
            }
        }
        ("PUT", ["api", "v1", "calendars", _cal, "events", eid]) => match mode {
            StubMode::RejectUpdates => write_http(
                stream,
                403,
                &json!({ "error": "viewers cannot edit events", "code": "calendar_update_refused" })
                    .to_string(),
            ),
            StubMode::Ok => {
                let mut evs = events.lock().unwrap();
                match evs.iter_mut().find(|e| e["id"] == *eid) {
                    Some(event) => {
                        let mut updated = body.clone();
                        updated["id"] = json!(*eid);
                        *event = updated.clone();
                        write_http(stream, 200, &updated.to_string());
                    }
                    None => write_http(
                        stream,
                        404,
                        &json!({ "error": "event not found", "code": "event_not_found" })
                            .to_string(),
                    ),
                }
            }
        },
        ("DELETE", ["api", "v1", "calendars", _cal, "events", eid]) => {
            events.lock().unwrap().retain(|e| e["id"] != *eid);
            write_http(stream, 200, &json!({ "id": eid, "deleted": "removed" }).to_string());
        }
        _ => write_http(
            stream,
            404,
            &json!({ "error": "not found", "code": "not_found" }).to_string(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn rescheduling_a_synced_meeting_updates_its_event_once_with_the_same_join_link() {
    let stub = start_stub();
    let meet = start_meet("resync", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "synced");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let join_link = meeting["join_link"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();
    let calls_after_create = stub.total_calls();

    // Move the meeting 30 minutes earlier and rename it. The new
    // end is still inside the creation token's TTL (which ran to
    // the original end), so the link must NOT rotate.
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({
            "title": "Rescheduled review",
            "scheduled_start": start - 1800,
            "scheduled_end": end - 1800,
        }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["title"], "Rescheduled review");
    assert_eq!(patched["scheduled_start"], start - 1800);
    assert_eq!(patched["scheduled_end"], end - 1800);
    assert_eq!(patched["calendar_sync"], "synced");
    assert_eq!(patched["calendar_event_id"], "evt-1", "native PUT keeps the event id");
    assert_eq!(patched["calendar_sync_error"], Value::Null);
    assert!(
        patched.get("join_link").is_none(),
        "no reissue happened, so no new raw link is shown"
    );

    // Exactly one event update, addressed at the same event, plus
    // the one read-back that recovered the live link.
    let puts = stub.calls("PUT", "/events/evt-1");
    assert_eq!(puts.len(), 1, "exactly one calendar update per reschedule");
    assert_eq!(puts[0].path, "/api/v1/calendars/cal-1/events/evt-1");
    assert_eq!(puts[0].body["title"], "Rescheduled review");
    assert_eq!(puts[0].body["start"], start - 1800);
    assert_eq!(puts[0].body["end"], end - 1800);
    assert_eq!(
        puts[0].body["location"], join_link,
        "the event keeps carrying the SAME join link"
    );
    assert!(puts[0].body["description"].as_str().unwrap().contains(&join_link));
    assert_eq!(stub.calls("GET", "/events/evt-1").len(), 1);
    assert_eq!(
        stub.calls("POST", "/events").len(),
        1,
        "no recreate: the only event POST is the creation one"
    );
    assert_eq!(stub.calls("DELETE", "/events/evt-1").len(), 0, "no delete in a native update");
    assert!(stub.total_calls() > calls_after_create);

    // The stub's stored event and the meeting record agree.
    let stored = stub.stored_event("evt-1").unwrap();
    assert_eq!(stored["title"], "Rescheduled review");
    assert_eq!(stored["start"], start - 1800);
    let (status, fetched) = get_meeting(&meet, &mid);
    assert_eq!(status, 200);
    assert_eq!(fetched["calendar_sync"], "synced");
    assert_eq!(fetched["calendar_event_id"], "evt-1");

    // The unchanged link still joins: the creation token was not
    // rotated or revoked by the reschedule.
    let (status, participant) = join_with_token(&meet, &mid, &raw_token_of(&join_link));
    assert_eq!(status, 201, "{participant}");
    assert_eq!(participant["state"], "Admitted");
}

#[test]
fn reschedule_past_the_token_ttl_reissues_the_link_and_revokes_the_old_token() {
    let stub = start_stub();
    let meet = start_meet("ttl-reissue", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "{meeting}");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let old_link = meeting["join_link"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();

    // A day later: the new end runs well past the creation token's
    // expiry (which covered the original end), so the link must be
    // reissued through the same issuance path.
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({ "scheduled_start": start + 86_400, "scheduled_end": end + 86_400 }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["calendar_sync"], "synced");
    assert_eq!(patched["calendar_event_id"], "evt-1");
    let new_link = patched["join_link"]
        .as_str()
        .expect("a reissue shows the new raw link exactly once, on the PATCH response")
        .to_string();
    assert_ne!(new_link, old_link);
    assert!(new_link.starts_with(&format!("/api/v1/meetings/{mid}/join?token=")));

    // The event was updated (not recreated) and now carries the
    // new link; no read-back was needed on the reissue path.
    let puts = stub.calls("PUT", "/events/evt-1");
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].body["location"], new_link);
    assert_eq!(puts[0].body["start"], start + 86_400);
    assert_eq!(puts[0].body["end"], end + 86_400);
    assert_eq!(stub.calls("GET", "/events/evt-1").len(), 0);

    // The old token is revoked (the event no longer carries it);
    // the new token joins.
    let (status, refused) = join_with_token(&meet, &mid, &raw_token_of(&old_link));
    assert_eq!(status, 401, "{refused}");
    assert_eq!(refused["code"], "token_revoked");
    let (status, participant) = join_with_token(&meet, &mid, &raw_token_of(&new_link));
    assert_eq!(status, 201, "{participant}");
    assert_eq!(participant["state"], "Admitted");
}

#[test]
fn update_without_a_mirrored_change_makes_no_calendar_call() {
    let stub = start_stub();
    let meet = start_meet("no-mirror-change", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201);
    assert_eq!(meeting["calendar_sync"], "synced");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let calls_after_create = stub.total_calls();

    // waiting_room is not carried by the event.
    let (status, patched) = patch_meeting(&meet, &mid, json!({ "waiting_room": true }));
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["waiting_room"], true);
    assert_eq!(patched["calendar_sync"], "synced");
    // Re-sending the same title/window changes nothing mirrored.
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({
            "title": meeting["title"],
            "scheduled_start": meeting["scheduled_start"],
            "scheduled_end": meeting["scheduled_end"],
        }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["calendar_sync"], "synced");
    assert_eq!(patched["calendar_event_id"], "evt-1");
    assert_eq!(
        stub.total_calls(),
        calls_after_create,
        "no calendar call at all for non-mirrored updates"
    );
}

#[test]
fn reschedule_of_a_not_wired_meeting_makes_no_call_and_keeps_its_state() {
    let stub = start_stub();
    // The stub is live and would record any call -- but this meet
    // service has NO calendar seam, so its meetings are not wired.
    let meet = start_meet("not-wired", None);
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201);
    assert_eq!(meeting["calendar_sync"], "not_wired_calendar_seam_only");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({
            "title": "Moved",
            "scheduled_start": start + 1800,
            "scheduled_end": end + 1800,
        }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["title"], "Moved");
    assert_eq!(patched["scheduled_start"], start + 1800);
    assert_eq!(patched["calendar_sync"], "not_wired_calendar_seam_only");
    assert_eq!(patched["calendar_event_id"], Value::Null);
    assert_eq!(stub.total_calls(), 0, "no HTTP call is attempted when unwired");
}

#[test]
fn synced_meeting_patched_while_the_seam_is_unwired_keeps_its_event_id_and_marks_not_wired() {
    // One store file, two service instances: the first wires the
    // seam and syncs the meeting; the second (a restart without
    // the seam configured) serves the same records unwired.
    let path = store_path("unwired-update");
    let stub = start_stub();
    let wired = start_meet_at(path.clone(), PlanCaps::top_tier(), CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&wired);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "synced");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();
    let calls_after_create = stub.total_calls();

    let unwired = start_meet_at(path, PlanCaps::top_tier(), None);
    let (status, patched) = patch_meeting(
        &unwired,
        &mid,
        json!({
            "title": "Moved while unwired",
            "scheduled_start": start - 1800,
            "scheduled_end": end - 1800,
        }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["title"], "Moved while unwired");
    assert_eq!(patched["scheduled_start"], start - 1800);
    // The ids stay (the event may still exist, with the old
    // window) but no sync is claimed for the new window.
    assert_eq!(patched["calendar_id"], "cal-1");
    assert_eq!(patched["calendar_event_id"], "evt-1");
    assert_eq!(patched["calendar_sync"], "not_wired_calendar_seam_only");
    assert_eq!(patched["calendar_sync_error"], Value::Null);
    assert_eq!(stub.total_calls(), calls_after_create, "an unwired seam attempts no call");
    let (status, fetched) = get_meeting(&unwired, &mid);
    assert_eq!(status, 200);
    assert_eq!(fetched["calendar_sync"], "not_wired_calendar_seam_only");
    assert_eq!(fetched["calendar_event_id"], "evt-1");
}

#[test]
fn calendar_update_rejection_records_typed_failure_and_the_meeting_stands() {
    // The native-update failure case (this lane uses the calendar
    // service's PUT, not a delete+recreate composition, so there
    // is no delete-ok/recreate-fail missing-event case to test:
    // a rejected replacement leaves the old event standing).
    let stub = start_stub();
    let meet = start_meet("update-rejected", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201);
    assert_eq!(meeting["calendar_sync"], "synced");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();

    stub.set_mode(StubMode::RejectUpdates);
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({
            "title": "Moved anyway",
            "scheduled_start": start - 1800,
            "scheduled_end": end - 1800,
        }),
    );
    assert_eq!(status, 200, "a calendar failure never fails the update: {patched}");
    assert_eq!(patched["title"], "Moved anyway");
    assert_eq!(patched["scheduled_start"], start - 1800);
    assert_eq!(patched["calendar_sync"], "failed");
    assert_eq!(
        patched["calendar_sync_error"], "calendar_update_refused",
        "the calendar service's own typed code is preserved"
    );
    assert_eq!(patched["calendar_event_id"], "evt-1", "the event id stays intact");
    // The calendar still holds the OLD event, untouched.
    let stored = stub.stored_event("evt-1").unwrap();
    assert_eq!(stored["title"], "Calendar sync review");
    assert_eq!(stored["start"], start);
    let (status, fetched) = get_meeting(&meet, &mid);
    assert_eq!(status, 200);
    assert_eq!(fetched["calendar_sync"], "failed");
    assert_eq!(fetched["calendar_sync_error"], "calendar_update_refused");
}

#[test]
fn calendar_unreachable_at_reschedule_records_typed_failure_and_the_meeting_stands() {
    let stub = start_stub();
    let meet = start_meet("update-unreachable", CalendarClient::new(&stub.addr));
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201);
    assert_eq!(meeting["calendar_sync"], "synced");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();

    stub.stop();
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({ "scheduled_start": start - 1800, "scheduled_end": end - 1800 }),
    );
    assert_eq!(status, 200, "the meeting update stands: {patched}");
    assert_eq!(patched["scheduled_start"], start - 1800);
    assert_eq!(patched["calendar_sync"], "failed");
    assert_eq!(patched["calendar_sync_error"], "calendar_unreachable");
    assert_eq!(patched["calendar_event_id"], "evt-1");
}

#[test]
fn duration_cap_violating_reschedule_is_rejected_with_no_calendar_call() {
    let stub = start_stub();
    let meet = start_meet_at(
        store_path("cap-reschedule"),
        PlanCaps::free(),
        CalendarClient::new(&stub.addr),
    );
    // Free tier: 60-minute duration cap. The created meeting is
    // exactly at the cap and syncs normally.
    let (status, meeting) = create_meeting(&meet);
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "synced");
    let mid = meeting["id"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let calls_after_create = stub.total_calls();

    // Doubling the window violates the cap: rejected by the same
    // validation creation runs, before any calendar call, and the
    // stored meeting is unchanged.
    let (status, refused) =
        patch_meeting(&meet, &mid, json!({ "scheduled_end": start + 7200 }));
    assert_eq!(status, 400, "{refused}");
    assert_eq!(refused["code"], "validation");
    assert_eq!(stub.total_calls(), calls_after_create, "no calendar call was made");
    assert_eq!(stub.calls("PUT", "/events/evt-1").len(), 0);
    let (status, fetched) = get_meeting(&meet, &mid);
    assert_eq!(status, 200);
    assert_eq!(fetched["scheduled_start"], start);
    assert_eq!(fetched["scheduled_end"], start + 3600);
    assert_eq!(fetched["calendar_sync"], "synced");
}

// ---------------------------------------------------------------------------
// Against the REAL il-calendar-service: create -> reschedule ->
// the calendar holds exactly one event, with the new window.
// ---------------------------------------------------------------------------

#[test]
fn real_calendar_service_reschedule_end_to_end() {
    use il_calendar_service::{
        serve as calendar_serve, CalendarConfig, ServiceAuth as CalendarAuth,
    };
    let cal_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cal_addr = cal_listener.local_addr().unwrap().to_string();
    let cal_store: PathBuf = std::env::temp_dir().join(format!(
        "il-meet-resched-real-{}-{}.json",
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
    let mid = meeting["id"].as_str().unwrap().to_string();
    let calendar_id = meeting["calendar_id"].as_str().unwrap().to_string();
    let event_id = meeting["calendar_event_id"].as_str().unwrap().to_string();
    let join_link = meeting["join_link"].as_str().unwrap().to_string();
    let start = meeting["scheduled_start"].as_i64().unwrap();
    let end = meeting["scheduled_end"].as_i64().unwrap();

    // Reschedule 30 minutes earlier (inside the token TTL, so the
    // link is preserved) and rename.
    let (status, patched) = patch_meeting(
        &meet,
        &mid,
        json!({
            "title": "Rescheduled on the real calendar",
            "scheduled_start": start - 1800,
            "scheduled_end": end - 1800,
        }),
    );
    assert_eq!(status, 200, "{patched}");
    assert_eq!(patched["calendar_sync"], "synced");
    assert_eq!(patched["calendar_event_id"], event_id);

    // The real calendar holds exactly ONE event: the same event,
    // with the new window/title and the same join link.
    let (status, events) = request(
        &cal_addr,
        "GET",
        &format!("/api/v1/calendars/{calendar_id}/events"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let events = events["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "exactly one event after a reschedule: {events:?}");
    assert_eq!(events[0]["id"], event_id);
    assert_eq!(events[0]["title"], "Rescheduled on the real calendar");
    assert_eq!(events[0]["start"], start - 1800);
    assert_eq!(events[0]["end"], end - 1800);
    assert_eq!(events[0]["location"], join_link);
    assert!(events[0]["description"].as_str().unwrap().contains(&join_link));
}
