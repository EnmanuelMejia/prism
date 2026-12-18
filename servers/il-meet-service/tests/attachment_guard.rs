//! L-134 Meet guard for C-9 calendar attachments: against the
//! REAL `il-calendar-service`, a meeting's mirrored calendar
//! event round-trips with attachments intact when a client adds
//! one through the calendar JSON API, and Meet's own flows are
//! unaffected by the additive field.
//!
//! Why Meet is unaffected, from its code: the calendar seam reads
//! event views as untyped `serde_json::Value` and indexes only
//! the fields it knows (`id`, `rrule`, `location`), so an
//! `attachments` field in the view is simply not read — there is
//! no strict event struct anywhere in the seam to reject it.
//! Meet's own event body carries no attachments, exactly as it
//! carries no reminders: fields outside Meet's body follow the
//! calendar service's whole-event replace idiom, which is the
//! calendar lane's stated semantics, not a Meet break.

use il_calendar_service::{
    serve as calendar_serve, CalendarConfig, ServiceAuth as CalendarAuth,
};
use il_meet_core::PlanCaps;
use il_meet_service::{serve, CalendarClient, MeetConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane134-test-token";
const TENANT: &str = "interstitium-labs";
const HOST: &str = "host@example.com";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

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

#[test]
fn meeting_event_keeps_client_added_attachments_and_meet_flows_are_unaffected() {
    // The real calendar service, with the meet token resolving
    // to the organizer's identity (the seam's account model).
    let cal_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cal_addr = cal_listener.local_addr().unwrap().to_string();
    let cal_store: PathBuf = std::env::temp_dir().join(format!(
        "il-meet-attach-guard-{}-{}.json",
        std::process::id(),
        "calendar"
    ));
    let _ = std::fs::remove_file(&cal_store);
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(CalendarAuth::new(&[(TOKEN, HOST)], None));
        calendar_serve(cal_listener, &cal_store, config);
    });

    // The real meet service wired to it.
    let meet_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let meet_addr = meet_listener.local_addr().unwrap().to_string();
    let meet_store: PathBuf = std::env::temp_dir().join(format!(
        "il-meet-attach-guard-{}-{}.json",
        std::process::id(),
        "meet"
    ));
    let _ = std::fs::remove_file(&meet_store);
    let config = MeetConfig::with_calendar(
        ServiceAuth::new(&[TOKEN], None),
        PlanCaps::top_tier(),
        CalendarClient::new(&cal_addr),
    );
    std::thread::spawn(move || serve(meet_listener, &meet_store, config));

    // Scheduling mirrors the meeting as usual: synced, with the
    // join link in location + description (the L-109 pattern).
    let start = now() + 3600;
    let (status, meeting) = request(
        &meet_addr,
        "POST",
        "/api/v1/meetings",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "organizer": HOST,
            "title": "Attachment guard review",
            "scheduled_start": start,
            "scheduled_end": start + 3600,
        })),
    );
    assert_eq!(status, 201, "{meeting}");
    assert_eq!(meeting["calendar_sync"], "synced");
    let calendar_id = meeting["calendar_id"].as_str().unwrap().to_string();
    let event_id = meeting["calendar_event_id"].as_str().unwrap().to_string();
    let join_link = meeting["join_link"].as_str().unwrap().to_string();
    let event_path = format!("/api/v1/calendars/{calendar_id}/events/{event_id}");

    // The mirrored event starts with no attachments.
    let (status, view) = request(&cal_addr, "GET", &event_path, Some(TOKEN), None);
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["attachments"], json!([]));
    assert_eq!(view["location"], join_link);

    // A client adds attachments to the meeting's event through
    // the calendar JSON API (the whole-event replace idiom: the
    // event's own fields are carried back, attachments added).
    let attachments = json!([
        { "filename": "agenda.pdf", "content_type": "application/pdf",
          "reference": "https://example.com/files/agenda.pdf", "size_bytes": 1234 },
        { "filename": "notes.txt", "content_type": null,
          "reference": "drive:node-42", "size_bytes": null }
    ]);
    let (status, updated) = request(
        &cal_addr,
        "PUT",
        &event_path,
        Some(TOKEN),
        Some(&json!({
            "title": view["title"],
            "start": view["start"],
            "end": view["end"],
            "timezone": view["timezone"],
            "location": view["location"],
            "description": view["description"],
            "attendees": view["attendees"],
            "attachments": attachments,
        })),
    );
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["attachments"], attachments);

    // The round-trip: a fresh read of the meeting's event keeps
    // the attachments intact AND keeps Meet's conferencing data
    // (join link in location, repeated in description) intact.
    let (status, view) = request(&cal_addr, "GET", &event_path, Some(TOKEN), None);
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["attachments"], attachments);
    assert_eq!(view["location"], join_link);
    assert!(view["description"].as_str().unwrap().contains(&join_link));

    // Meet's own flows are unaffected by the additive field on
    // its event: the meeting still reads back synced with the
    // same mirrored event, and deleting the meeting still
    // deletes the (attachment-carrying) calendar event.
    let mid = meeting["id"].as_str().unwrap().to_string();
    let (status, fetched) = request(
        &meet_addr,
        "GET",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{fetched}");
    assert_eq!(fetched["calendar_sync"], "synced");
    assert_eq!(fetched["calendar_event_id"], event_id);
    let (status, deleted) = request(
        &meet_addr,
        "DELETE",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["calendar_sync"], "deleted");
    let (status, _) = request(&cal_addr, "GET", &event_path, Some(TOKEN), None);
    assert_eq!(status, 404, "the mirrored event is gone with the meeting");
}
