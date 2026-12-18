//! C-6 CalDAV scheduling via DAV POST (RFC 6638, lane L-137),
//! end to end over real HTTP: POST to the caller's scheduling
//! outbox (`/principals/{identity}/outbox/`) with Originator /
//! Recipient headers and a single iTIP message. REQUEST and
//! CANCEL deliver per recipient — LOCAL users into their
//! persisted scheduling inbox (recorded `delivered_local`),
//! everyone else through the C-3 mail seam (the unconfigured
//! default records `not_wired`, never `sent`) — and the
//! schedule-response tells the truth per recipient. REPLY is
//! applied through the JSON itip-reply endpoint's own path
//! (same PARTSTAT field, same audit, same stale refusal). No
//! real email is sent anywhere: the only adapters here are the
//! unconfigured default and an in-memory fake.

use il_calendar_service::{
    CalendarConfig, CalendarMailAdapter, CalendarMailSeamResult, InvitationPayload, ServiceAuth,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const OWNER: &str = "tok-owner";
const CAROL: &str = "tok-carol";

/// 2027-01-01T00:00:00Z.
const JAN1: i64 = 1_798_761_600;
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

const ORGANIZER: &str = "organizer@example.com";
const CAROL_ADDR: &str = "carol@example.com";
/// An attendee with no account on this service: reachable, if
/// at all, by mail only.
const BOB_ADDR: &str = "bob@external.example";

#[derive(Default)]
struct FakeMail {
    sent: Mutex<Vec<InvitationPayload>>,
}

impl CalendarMailAdapter for FakeMail {
    fn name(&self) -> &str {
        "test-mail-adapter"
    }
    fn send_invitation(&self, payload: &InvitationPayload) -> CalendarMailSeamResult<()> {
        self.sent.lock().unwrap().push(payload.clone());
        Ok(())
    }
}

fn auth() -> ServiceAuth {
    ServiceAuth::new(&[(OWNER, ORGANIZER), (CAROL, CAROL_ADDR)], None)
}

fn start_server(config: CalendarConfig) -> (String, PathBuf) {
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-dav-sched-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let addr = start_server_on_path(config, &store_path);
    (addr, store_path)
}

fn start_server_on_path(config: CalendarConfig, store_path: &PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        il_calendar_service::serve(listener, &path_clone, config);
    });
    addr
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

/// A calendar + one event (attendees Carol and Bob) created by
/// the organizer through the JSON API. The create already
/// generated the L-135 REQUEST records (both `not_wired` under
/// the default adapter — the JSON flow has no local branch).
fn setup_event(addr: &str) -> (String, String) {
    let (status, resp) = jrequest(
        addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Team" })),
    );
    assert_eq!(status, 201, "create calendar: {resp}");
    let cal = resp["id"].as_str().unwrap().to_string();
    let (status, created) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal}/events"),
        Some(OWNER),
        Some(&json!({
            "title": "Planning",
            "start": START,
            "end": END,
            "attendees": [{ "email": CAROL_ADDR }, { "email": BOB_ADDR }],
        })),
    );
    assert_eq!(status, 201, "create event: {created}");
    let eid = created["id"].as_str().unwrap().to_string();
    (cal, eid)
}

fn list_invitations(addr: &str, cal_id: &str, event_id: &str) -> Vec<Value> {
    let (status, resp) = jrequest(
        addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/events/{event_id}/invitations"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "list invitations: {resp}");
    resp["invitations"].as_array().unwrap().clone()
}

/// One iTIP scheduling message for `uid`, as a scheduling
/// client would POST it to the outbox.
fn sched_ics(method: &str, uid: &str, sequence: Option<u64>, attendee_lines: &[String]) -> String {
    let mut lines = vec![
        "BEGIN:VCALENDAR".to_string(),
        "VERSION:2.0".to_string(),
        "PRODID:-//Test Client//EN".to_string(),
        format!("METHOD:{method}"),
        "BEGIN:VEVENT".to_string(),
        format!("UID:{uid}"),
        "DTSTAMP:20270101T000000Z".to_string(),
        "DTSTART:20270101T120000Z".to_string(),
        "DTEND:20270101T130000Z".to_string(),
        "SUMMARY:Planning".to_string(),
    ];
    if let Some(seq) = sequence {
        lines.push(format!("SEQUENCE:{seq}"));
    }
    lines.push(format!("ORGANIZER:mailto:{ORGANIZER}"));
    lines.extend(attendee_lines.iter().cloned());
    lines.push("END:VEVENT".to_string());
    lines.push("END:VCALENDAR".to_string());
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}

fn attendee_line(email: &str) -> String {
    format!("ATTENDEE:mailto:{email}")
}

fn outbox_path(identity: &str) -> String {
    format!("/principals/{identity}/outbox/")
}

fn inbox_path(identity: &str) -> String {
    format!("/principals/{identity}/inbox/")
}

/// POST a scheduling message to `identity`'s outbox as `token`,
/// with the given Originator and Recipients.
fn sched_post(
    addr: &str,
    token: &str,
    identity: &str,
    originator: Option<&str>,
    recipients: &[&str],
    body: &str,
) -> (u16, String) {
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(o) = originator {
        headers.push(("Originator", o));
    }
    for r in recipients {
        headers.push(("Recipient", r));
    }
    raw_request(addr, "POST", &outbox_path(identity), Some(token), &headers, Some(body))
}

/// The schedule-response block for one recipient: the response
/// element naming their href, so a per-recipient status is
/// asserted against THAT recipient, never the whole document.
fn response_block<'a>(doc: &'a str, recipient: &str) -> &'a str {
    let href = format!("mailto:{recipient}");
    let start = doc
        .split(" <C:response>")
        .find(|block| block.contains(&href))
        .unwrap_or_else(|| panic!("no response block for {recipient} in: {doc}"));
    start
}

/// The item ids listed in an inbox PROPFIND Depth 1 body.
fn inbox_item_ids(propfind_body: &str, identity: &str) -> Vec<String> {
    let marker = format!("/principals/{identity}/inbox/");
    let mut ids = Vec::new();
    let mut rest = propfind_body;
    while let Some(pos) = rest.find(&marker) {
        let tail = &rest[pos + marker.len()..];
        if let Some(end) = tail.find(".ics") {
            let id = &tail[..end];
            if !id.is_empty() && !id.contains('/') && !id.contains('<') {
                ids.push(id.to_string());
            }
        }
        rest = &rest[pos + marker.len()..];
    }
    ids
}

fn propfind(addr: &str, path: &str, token: &str, depth: &str) -> (u16, String) {
    raw_request(addr, "PROPFIND", path, Some(token), &[("Depth", depth)], Some(""))
}

#[test]
fn dav_post_request_mixed_recipients_report_truthful_per_recipient_statuses() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let (cal, eid) = setup_event(&addr);
    // The JSON create's records: both attendees not_wired (the
    // JSON flow delivers through the mail seam only).
    let before = list_invitations(&addr, &cal, &eid);
    assert_eq!(before.len(), 2, "{before:?}");
    assert!(before.iter().all(|d| d["outcome"] == "not_wired"));

    let body = sched_ics(
        "REQUEST",
        &eid,
        Some(0),
        &[attendee_line(CAROL_ADDR), attendee_line(BOB_ADDR)],
    );
    let (status, resp) = sched_post(
        &addr,
        OWNER,
        ORGANIZER,
        Some(&format!("mailto:{ORGANIZER}")),
        &[&format!("mailto:{CAROL_ADDR}"), &format!("mailto:{BOB_ADDR}")],
        &body,
    );
    assert_eq!(status, 200, "{resp}");
    assert!(resp.contains("<C:schedule-response"), "{resp}");
    // THE pinned mix: Carol is a local user -> delivered, 2.0.
    // Bob is not local and the mail seam is unwired -> 5.2,
    // never a blanket 2.0.
    let carol = response_block(&resp, CAROL_ADDR);
    assert!(carol.contains("<C:request-status>2.0;Success</C:request-status>"), "{carol}");
    assert!(carol.contains("scheduling inbox"), "{carol}");
    let bob = response_block(&resp, BOB_ADDR);
    assert!(bob.contains("<C:request-status>5.2;Not delivered</C:request-status>"), "{bob}");
    assert!(!bob.contains("2.0;Success"), "{bob}");

    // The delivery records are the L-135 family: Carol's DAV
    // record is delivered_local (no email claimed), Bob's is
    // not_wired, both at the event's current sequence 0.
    let all = list_invitations(&addr, &cal, &eid);
    assert_eq!(all.len(), 4, "{all:?}");
    let dav_records = &all[2..];
    assert_eq!(dav_records[0]["attendee"], CAROL_ADDR);
    assert_eq!(dav_records[0]["method"], "REQUEST");
    assert_eq!(dav_records[0]["sequence"], 0);
    assert_eq!(dav_records[0]["outcome"], "delivered_local");
    assert_eq!(dav_records[1]["attendee"], BOB_ADDR);
    assert_eq!(dav_records[1]["outcome"], "not_wired");

    // Carol's inbox holds the delivered message, readable as
    // the iTIP document itself.
    let (status, inbox) = propfind(&addr, &inbox_path(CAROL_ADDR), CAROL, "1");
    assert_eq!(status, 207, "{inbox}");
    let ids = inbox_item_ids(&inbox, CAROL_ADDR);
    assert_eq!(ids.len(), 1, "{inbox}");
    let (status, item) = raw_request(
        &addr,
        "GET",
        &format!("{}{}.ics", inbox_path(CAROL_ADDR), ids[0]),
        Some(CAROL),
        &[],
        None,
    );
    assert_eq!(status, 200, "{item}");
    assert!(item.contains("METHOD:REQUEST\r\n"), "{item}");
    assert!(item.contains(&format!("UID:{eid}\r\n")), "{item}");
    // Bob has no inbox here (he is not a user), and Carol cannot
    // read anyone else's inbox.
    let (status, _) = propfind(&addr, &inbox_path(ORGANIZER), CAROL, "1");
    assert_eq!(status, 404);
}

#[test]
fn dav_post_originator_mismatch_is_refused_403_and_processes_nothing() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let (cal, eid) = setup_event(&addr);
    let body = sched_ics("REQUEST", &eid, Some(0), &[attendee_line(CAROL_ADDR)]);

    // Originator naming someone else: typed 403, never processed.
    let (status, resp) = sched_post(
        &addr,
        OWNER,
        ORGANIZER,
        Some("mailto:mallory@external.example"),
        &[&format!("mailto:{CAROL_ADDR}")],
        &body,
    );
    assert_eq!(status, 403, "{resp}");
    let resp_json: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(resp_json["code"], "originator_mismatch");
    // No Originator header at all: typed 400.
    let (status, resp) = sched_post(&addr, OWNER, ORGANIZER, None, &[CAROL_ADDR], &body);
    assert_eq!(status, 400, "{resp}");
    assert_eq!(serde_json::from_str::<Value>(&resp).unwrap()["code"], "missing_originator");
    // No Recipient header: typed 400.
    let (status, resp) = sched_post(
        &addr,
        OWNER,
        ORGANIZER,
        Some(&format!("mailto:{ORGANIZER}")),
        &[],
        &body,
    );
    assert_eq!(status, 400, "{resp}");
    assert_eq!(serde_json::from_str::<Value>(&resp).unwrap()["code"], "missing_recipient");
    // An outbox path naming another principal: 404 (the
    // principal rule), even with a matching Originator.
    let (status, _) = sched_post(
        &addr,
        CAROL,
        ORGANIZER,
        Some(&format!("mailto:{CAROL_ADDR}")),
        &[&format!("mailto:{CAROL_ADDR}")],
        &body,
    );
    assert_eq!(status, 404);
    // Unauthenticated: 401.
    let (status, _) = raw_request(
        &addr,
        "POST",
        &outbox_path(ORGANIZER),
        None,
        &[("Originator", &format!("mailto:{ORGANIZER}"))],
        Some(&body),
    );
    assert_eq!(status, 401);
    // Nothing was processed by any of the refusals: still only
    // the create's two records, and Carol's inbox is empty.
    assert_eq!(list_invitations(&addr, &cal, &eid).len(), 2);
    let (_, inbox) = propfind(&addr, &inbox_path(CAROL_ADDR), CAROL, "1");
    assert!(inbox_item_ids(&inbox, CAROL_ADDR).is_empty(), "{inbox}");
}

#[test]
fn dav_post_reply_applies_through_the_json_reply_path() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let (cal, eid) = setup_event(&addr);
    // Carol may see the calendar (the reply path's access rule).
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": CAROL_ADDR, "role": "viewer" })),
    );
    assert_eq!(status, 201, "{resp}");

    let reply = sched_ics(
        "REPLY",
        &eid,
        Some(0),
        &[format!("ATTENDEE;PARTSTAT=ACCEPTED:mailto:{CAROL_ADDR}")],
    );
    let (status, resp) = sched_post(
        &addr,
        CAROL,
        CAROL_ADDR,
        Some(&format!("mailto:{CAROL_ADDR}")),
        &[&format!("mailto:{ORGANIZER}")],
        &reply,
    );
    assert_eq!(status, 200, "{resp}");
    let org = response_block(&resp, ORGANIZER);
    assert!(org.contains("<C:request-status>2.0;Success</C:request-status>"), "{org}");
    // The PARTSTAT landed in the same field the RSVP endpoint
    // writes, and the audit is the JSON path's audit list.
    let (_, event) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(event["attendees"][0]["status"], "accepted");
    let (_, audit) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/itip-replies"),
        Some(OWNER),
        None,
    );
    assert_eq!(audit["replies"].as_array().unwrap().len(), 1);
    assert_eq!(audit["replies"][0]["outcome"], "applied");
    assert_eq!(audit["replies"][0]["attendee"], CAROL_ADDR);

    // A reply submitted for ANOTHER attendee is refused at the
    // DAV surface: the originator must be the responder.
    let forgery = sched_ics(
        "REPLY",
        &eid,
        Some(0),
        &[format!("ATTENDEE;PARTSTAT=DECLINED:mailto:{BOB_ADDR}")],
    );
    let (status, resp) = sched_post(
        &addr,
        CAROL,
        CAROL_ADDR,
        Some(&format!("mailto:{CAROL_ADDR}")),
        &[&format!("mailto:{ORGANIZER}")],
        &forgery,
    );
    assert_eq!(status, 403, "{resp}");
    assert_eq!(serde_json::from_str::<Value>(&resp).unwrap()["code"], "originator_mismatch");

    // A REPLY addressed to a non-organizer only is not applied
    // at all: per-recipient 5.3, no audit record, no PARTSTAT
    // change.
    let misaddressed = sched_ics(
        "REPLY",
        &eid,
        Some(0),
        &[format!("ATTENDEE;PARTSTAT=DECLINED:mailto:{CAROL_ADDR}")],
    );
    let (status, resp) = sched_post(
        &addr,
        CAROL,
        CAROL_ADDR,
        Some(&format!("mailto:{CAROL_ADDR}")),
        &[&format!("mailto:{CAROL_ADDR}")],
        &misaddressed,
    );
    assert_eq!(status, 200, "{resp}");
    let block = response_block(&resp, CAROL_ADDR);
    assert!(block.contains("5.3;Not delivered"), "{block}");
    let (_, audit) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/itip-replies"),
        Some(OWNER),
        None,
    );
    assert_eq!(audit["replies"].as_array().unwrap().len(), 1, "no new audit record: {audit}");
    let (_, event) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(event["attendees"][0]["status"], "accepted", "PARTSTAT unchanged: {event}");

    // Staleness, same rule as the JSON endpoint: an update moves
    // the event to sequence 1; Carol's sequence-0 reply is
    // refused, audited, and reported per-recipient as a failure
    // naming the typed reason.
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        Some(&json!({
            "title": "Planning v2",
            "start": START,
            "end": END,
            "attendees": [{ "email": CAROL_ADDR }, { "email": BOB_ADDR }],
        })),
    );
    assert_eq!(status, 200);
    let stale = sched_ics(
        "REPLY",
        &eid,
        Some(0),
        &[format!("ATTENDEE;PARTSTAT=DECLINED:mailto:{CAROL_ADDR}")],
    );
    let (status, resp) = sched_post(
        &addr,
        CAROL,
        CAROL_ADDR,
        Some(&format!("mailto:{CAROL_ADDR}")),
        &[&format!("mailto:{ORGANIZER}")],
        &stale,
    );
    assert_eq!(status, 200, "{resp}");
    let org = response_block(&resp, ORGANIZER);
    assert!(org.contains("5.3;Not delivered"), "{org}");
    assert!(org.contains("stale_itip_sequence"), "{org}");
    let (_, audit) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/itip-replies"),
        Some(OWNER),
        None,
    );
    let replies = audit["replies"].as_array().unwrap();
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[1]["outcome"], "refused");
    assert_eq!(replies[1]["reason"], "stale_sequence");
}

#[test]
fn dav_post_cancel_delivers_and_removes_the_event_like_json_delete() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let (cal, eid) = setup_event(&addr);
    let body = sched_ics(
        "CANCEL",
        &eid,
        Some(0),
        &[attendee_line(CAROL_ADDR), attendee_line(BOB_ADDR)],
    );
    let (status, resp) = sched_post(
        &addr,
        OWNER,
        ORGANIZER,
        Some(&format!("mailto:{ORGANIZER}")),
        &[&format!("mailto:{CAROL_ADDR}"), &format!("mailto:{BOB_ADDR}")],
        &body,
    );
    assert_eq!(status, 200, "{resp}");
    assert!(response_block(&resp, CAROL_ADDR).contains("2.0;Success"), "{resp}");
    assert!(response_block(&resp, BOB_ADDR).contains("5.2;Not delivered"), "{resp}");
    // The event is gone (the JSON delete's end state), and the
    // CANCEL records outlive it at the NEXT sequence.
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    let all = list_invitations(&addr, &cal, &eid);
    assert_eq!(all.len(), 4, "{all:?}");
    let cancels = &all[2..];
    assert_eq!(cancels[0]["method"], "CANCEL");
    assert_eq!(cancels[0]["sequence"], 1);
    assert_eq!(cancels[0]["outcome"], "delivered_local");
    assert_eq!(cancels[1]["method"], "CANCEL");
    assert_eq!(cancels[1]["outcome"], "not_wired");
    // Carol's inbox holds the CANCEL message.
    let (_, inbox) = propfind(&addr, &inbox_path(CAROL_ADDR), CAROL, "1");
    let ids = inbox_item_ids(&inbox, CAROL_ADDR);
    assert_eq!(ids.len(), 1, "{inbox}");
    let (_, item) = raw_request(
        &addr,
        "GET",
        &format!("{}{}.ics", inbox_path(CAROL_ADDR), ids[0]),
        Some(CAROL),
        &[],
        None,
    );
    assert!(item.contains("METHOD:CANCEL\r\n"), "{item}");
    // A second CANCEL for the now-unknown UID is a typed 404.
    let (status, resp) = sched_post(
        &addr,
        OWNER,
        ORGANIZER,
        Some(&format!("mailto:{ORGANIZER}")),
        &[&format!("mailto:{CAROL_ADDR}")],
        &body,
    );
    assert_eq!(status, 404, "{resp}");
    assert_eq!(serde_json::from_str::<Value>(&resp).unwrap()["code"], "event_not_found");
}

#[test]
fn dav_post_refusals_for_unsupported_methods_and_malformed_bodies() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let (cal, eid) = setup_event(&addr);
    let post = |body: &str| {
        sched_post(
            &addr,
            OWNER,
            ORGANIZER,
            Some(&format!("mailto:{ORGANIZER}")),
            &[&format!("mailto:{CAROL_ADDR}")],
            body,
        )
    };
    let code = |resp: &str| serde_json::from_str::<Value>(resp).unwrap()["code"].clone();

    // Unsupported METHODs: whole-request typed refusal (the
    // stated rule for this surface).
    for method in ["PUBLISH", "REFRESH", "COUNTER"] {
        let body = sched_ics(method, &eid, Some(0), &[attendee_line(CAROL_ADDR)]);
        let (status, resp) = post(&body);
        assert_eq!(status, 400, "{method}: {resp}");
        assert_eq!(code(&resp), "unsupported_itip_method", "{method}");
    }
    // Not ICS at all.
    let (status, resp) = post("this is not an iCalendar document");
    assert_eq!(status, 400, "{resp}");
    assert_eq!(code(&resp), "invalid_ics");
    // Two VEVENTs.
    let one = sched_ics("REQUEST", &eid, Some(0), &[attendee_line(CAROL_ADDR)]);
    let two = one.replace("END:VCALENDAR", "BEGIN:VEVENT\r\nUID:other\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Second\r\nEND:VEVENT\r\nEND:VCALENDAR");
    let (status, resp) = post(&two);
    assert_eq!(status, 400, "{resp}");
    assert_eq!(code(&resp), "expected_single_event");
    // A free-busy scheduling message (VFREEBUSY, no VEVENT):
    // free-busy via scheduling POST is not built.
    let freebusy = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb-1\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270101T000000Z\r\nDTEND:20270102T000000Z\r\nORGANIZER:mailto:organizer@example.com\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let (status, resp) = post(freebusy);
    assert_eq!(status, 400, "{resp}");
    assert_eq!(code(&resp), "expected_single_event");
    // No METHOD.
    let no_method = one.replace("METHOD:REQUEST\r\n", "");
    let (status, resp) = post(&no_method);
    assert_eq!(status, 400, "{resp}");
    assert_eq!(code(&resp), "missing_itip_method");
    // A UID naming no stored event.
    let unknown = sched_ics("REQUEST", "no-such-event", Some(0), &[attendee_line(CAROL_ADDR)]);
    let (status, resp) = post(&unknown);
    assert_eq!(status, 404, "{resp}");
    assert_eq!(code(&resp), "event_not_found");
    // A REQUEST carrying an older SEQUENCE than the event's
    // current invitation sequence: whole-request 409, the
    // reply path's staleness rule.
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        Some(&json!({
            "title": "Planning v2",
            "start": START,
            "end": END,
            "attendees": [{ "email": CAROL_ADDR }, { "email": BOB_ADDR }],
        })),
    );
    assert_eq!(status, 200);
    let stale = sched_ics("REQUEST", &eid, Some(0), &[attendee_line(CAROL_ADDR)]);
    let (status, resp) = post(&stale);
    assert_eq!(status, 409, "{resp}");
    assert_eq!(code(&resp), "stale_itip_sequence");
    // None of the refusals delivered anything: the records are
    // the create's two plus the update's two, and the inbox is
    // empty.
    assert_eq!(list_invitations(&addr, &cal, &eid).len(), 4);
    let (_, inbox) = propfind(&addr, &inbox_path(CAROL_ADDR), CAROL, "1");
    assert!(inbox_item_ids(&inbox, CAROL_ADDR).is_empty(), "{inbox}");
}

#[test]
fn dav_post_with_wired_adapter_sends_non_local_and_still_delivers_local_internally() {
    let fake = Arc::new(FakeMail::default());
    let config = CalendarConfig::with_mail_adapter(auth(), fake.clone());
    let (addr, _store) = start_server(config);
    let (cal, eid) = setup_event(&addr);
    let body = sched_ics(
        "REQUEST",
        &eid,
        Some(0),
        &[attendee_line(CAROL_ADDR), attendee_line(BOB_ADDR)],
    );
    let (status, resp) = sched_post(
        &addr,
        OWNER,
        ORGANIZER,
        Some(&format!("mailto:{ORGANIZER}")),
        &[&format!("mailto:{CAROL_ADDR}"), &format!("mailto:{BOB_ADDR}")],
        &body,
    );
    assert_eq!(status, 200, "{resp}");
    // With a wired adapter Bob's delivery is a real send: 2.0,
    // and the record says sent. Carol's stays the internal
    // delivery — the adapter never sees her payload.
    assert!(response_block(&resp, BOB_ADDR).contains("2.0;Success"), "{resp}");
    assert!(response_block(&resp, CAROL_ADDR).contains("2.0;Success"), "{resp}");
    let all = list_invitations(&addr, &cal, &eid);
    let dav_records = &all[all.len() - 2..];
    assert_eq!(dav_records[0]["outcome"], "delivered_local");
    assert_eq!(dav_records[1]["outcome"], "sent");
    assert_eq!(dav_records[1]["mail_adapter"], "test-mail-adapter");
    let sent = fake.sent.lock().unwrap();
    // The adapter saw the JSON create's two payloads plus Bob's
    // DAV payload — never a DAV payload for the local user.
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert_eq!(sent[2].to, BOB_ADDR);
    assert_eq!(sent[2].method, "REQUEST");
}

#[test]
fn dav_post_scheduling_state_survives_restart() {
    let (addr, store) = start_server(CalendarConfig::with_auth(auth()));
    let (cal, eid) = setup_event(&addr);
    let body = sched_ics(
        "REQUEST",
        &eid,
        Some(0),
        &[attendee_line(CAROL_ADDR), attendee_line(BOB_ADDR)],
    );
    let (status, _) = sched_post(
        &addr,
        OWNER,
        ORGANIZER,
        Some(&format!("mailto:{ORGANIZER}")),
        &[&format!("mailto:{CAROL_ADDR}"), &format!("mailto:{BOB_ADDR}")],
        &body,
    );
    assert_eq!(status, 200);
    let (_, inbox) = propfind(&addr, &inbox_path(CAROL_ADDR), CAROL, "1");
    let ids = inbox_item_ids(&inbox, CAROL_ADDR);
    assert_eq!(ids.len(), 1);

    // A fresh serve over the same store file: the delivery
    // records and the inbox deposit are all still there.
    let addr2 = start_server_on_path(CalendarConfig::with_auth(auth()), &store);
    let all = list_invitations(&addr2, &cal, &eid);
    assert_eq!(all.len(), 4, "{all:?}");
    assert_eq!(all[2]["outcome"], "delivered_local");
    let (status, item) = raw_request(
        &addr2,
        "GET",
        &format!("{}{}.ics", inbox_path(CAROL_ADDR), ids[0]),
        Some(CAROL),
        &[],
        None,
    );
    assert_eq!(status, 200, "{item}");
    assert!(item.contains("METHOD:REQUEST\r\n"), "{item}");
    assert!(item.contains(&format!("UID:{eid}\r\n")), "{item}");
}

#[test]
fn dav_put_generates_no_scheduling_and_advertisements_stay_truthful() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let (status, resp) = jrequest(
        &addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Team" })),
    );
    assert_eq!(status, 201, "{resp}");
    let cal = resp["id"].as_str().unwrap().to_string();
    // A DAV PUT carrying an attendee creates the resource and
    // generates NO scheduling messages (the L-135 rule,
    // unchanged): no delivery records, no inbox deposit.
    let put_body = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VEVENT\r\nUID:dav-ev-1\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Via DAV\r\nATTENDEE:mailto:{CAROL_ADDR}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let (status, _) = raw_request(
        &addr,
        "PUT",
        &format!("/caldav/{cal}/dav-ev-1.ics"),
        Some(OWNER),
        &[],
        Some(&put_body),
    );
    assert_eq!(status, 201);
    assert_eq!(list_invitations(&addr, &cal, "dav-ev-1").len(), 0);
    let (_, inbox) = propfind(&addr, &inbox_path(CAROL_ADDR), CAROL, "1");
    assert!(inbox_item_ids(&inbox, CAROL_ADDR).is_empty(), "{inbox}");

    // Advertisements: the principal names the outbox/inbox
    // URLs (the DAV model's place for them); the calendar
    // collection's supported-report-set still names exactly the
    // four REPORTs and nothing about scheduling; the outbox
    // collection itself advertises no REPORT set.
    let (status, principal) = propfind(&addr, &format!("/principals/{ORGANIZER}/"), OWNER, "0");
    assert_eq!(status, 207, "{principal}");
    assert!(
        principal.contains(&format!(
            "<C:schedule-outbox-URL><D:href>/principals/{ORGANIZER}/outbox/</D:href></C:schedule-outbox-URL>"
        )),
        "{principal}"
    );
    assert!(
        principal.contains(&format!(
            "<C:schedule-inbox-URL><D:href>/principals/{ORGANIZER}/inbox/</D:href></C:schedule-inbox-URL>"
        )),
        "{principal}"
    );
    let (status, collection) = propfind(&addr, &format!("/caldav/{cal}/"), OWNER, "0");
    assert_eq!(status, 207, "{collection}");
    assert!(collection.contains("<D:supported-report-set>"), "{collection}");
    assert!(!collection.contains("schedule-outbox"), "{collection}");
    assert!(!collection.contains("schedule-response"), "{collection}");
    let (status, outbox) = propfind(&addr, &outbox_path(ORGANIZER), OWNER, "0");
    assert_eq!(status, 207, "{outbox}");
    assert!(outbox.contains("<C:schedule-outbox/>"), "{outbox}");
    assert!(!outbox.contains("supported-report-set"), "{outbox}");
    // The inbox is deposit-only: a client POST there is a 405.
    let (status, _) = raw_request(
        &addr,
        "POST",
        &inbox_path(CAROL_ADDR),
        Some(CAROL),
        &[],
        Some("x"),
    );
    assert_eq!(status, 405);
}
