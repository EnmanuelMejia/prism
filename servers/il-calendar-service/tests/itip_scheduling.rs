//! C-3 invitations + iTIP scheduling (lane L-135), end to end over
//! real HTTP: outbound REQUEST/CANCEL generation behind the mail
//! seam (unconfigured default = `not_wired` records and
//! `email_sent: false`, pinned; an in-memory fake adapter proves
//! the `sent` path and the SEQUENCE progression), inbound REPLY
//! processing with its typed refusals and audit, and restart
//! persistence of delivery records + reply audit. No real email
//! is sent anywhere: the only adapters here are the unconfigured
//! default, an in-memory fake, and a failing fake.

use il_calendar_service::{
    CalendarConfig, CalendarMailAdapter, CalendarMailSeamResult, CalendarSeamError,
    InvitationPayload, ServiceAuth,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";

/// 2027-01-01T00:00:00Z.
const JAN1: i64 = 1_798_761_600;
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

/// The calendar owner's identity is email-shaped in this suite,
/// so the ORGANIZER rendering is the mailto form.
const ORGANIZER: &str = "organizer@example.com";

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

struct FailingMail;

impl CalendarMailAdapter for FailingMail {
    fn name(&self) -> &str {
        "test-failing-adapter"
    }
    fn send_invitation(&self, _payload: &InvitationPayload) -> CalendarMailSeamResult<()> {
        Err(CalendarSeamError::Failed {
            operation: "send_invitation",
            reason: "test adapter failure".to_string(),
        })
    }
}

fn auth() -> ServiceAuth {
    ServiceAuth::new(&[(OWNER, ORGANIZER), (ALICE, "alice")], None)
}

fn start_server(config: CalendarConfig) -> (String, PathBuf) {
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-itip-test-{}-{}.json",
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
    let (status, raw) = raw_request(addr, method, path, token, text.as_deref());
    (status, serde_json::from_str(&raw).unwrap_or(Value::Null))
}

fn create_calendar(addr: &str) -> String {
    let (status, resp) = jrequest(
        addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Team" })),
    );
    assert_eq!(status, 201, "create calendar: {resp}");
    resp["id"].as_str().unwrap().to_string()
}

fn event_payload(title: &str) -> Value {
    json!({
        "title": title,
        "start": START,
        "end": END,
        "attendees": [{ "email": "alice@example.com" }, { "email": "bob@example.com" }],
    })
}

fn create_event(addr: &str, cal_id: &str) -> (u16, Value) {
    jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&event_payload("Planning")),
    )
}

fn list_invitations(addr: &str, cal_id: &str, event_id: &str) -> Value {
    let (status, resp) = jrequest(
        addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/events/{event_id}/invitations"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "list invitations: {resp}");
    resp["invitations"].clone()
}

/// One iTIP message for `uid`, as a mail client would send it.
fn itip_ics(method: &str, uid: &str, sequence: Option<u64>, attendee: &str, partstat: &str) -> String {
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
    lines.push(format!("ATTENDEE;PARTSTAT={partstat}:mailto:{attendee}"));
    lines.push("END:VEVENT".to_string());
    lines.push("END:VCALENDAR".to_string());
    let mut out = lines.join("\r\n");
    out.push_str("\r\n");
    out
}

fn post_reply(addr: &str, cal_id: &str, event_id: &str, ics: &str) -> (u16, Value) {
    let (status, raw) = raw_request(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events/{event_id}/itip-reply"),
        Some(OWNER),
        Some(ics),
    );
    (status, serde_json::from_str(&raw).unwrap_or(Value::Null))
}

#[test]
fn unconfigured_default_generates_not_wired_records_and_email_sent_stays_false() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let cal = create_calendar(&addr);
    let (status, created) = create_event(&addr, &cal);
    assert_eq!(status, 201, "{created}");
    let eid = created["id"].as_str().unwrap().to_string();
    // The pinned default behavior: payloads generated, records
    // not_wired, email_sent false.
    assert_eq!(created["email_sent"], false);
    let invitations = created["invitations"].as_array().unwrap();
    assert_eq!(invitations.len(), 2, "{created}");
    for (i, attendee) in ["alice@example.com", "bob@example.com"].iter().enumerate() {
        let d = &invitations[i];
        assert_eq!(d["attendee"], *attendee);
        assert_eq!(d["method"], "REQUEST");
        assert_eq!(d["sequence"], 0);
        assert_eq!(d["outcome"], "not_wired");
        assert_eq!(d["organizer"], ORGANIZER);
        let ics = d["ics"].as_str().unwrap();
        assert!(ics.contains("METHOD:REQUEST\r\n"), "{ics}");
        assert!(ics.contains("SEQUENCE:0\r\n"), "{ics}");
        assert!(ics.contains(&format!("UID:{eid}\r\n")), "{ics}");
        assert!(ics.contains(&format!("ORGANIZER:mailto:{ORGANIZER}\r\n")), "{ics}");
    }
    // Update: next sequence, still not_wired.
    let (status, updated) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        Some(&event_payload("Planning v2")),
    );
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["email_sent"], false);
    assert_eq!(updated["invitations"][0]["method"], "REQUEST");
    assert_eq!(updated["invitations"][0]["sequence"], 1);
    assert_eq!(updated["invitations"][0]["outcome"], "not_wired");
    // Delete: CANCEL at the next sequence; the records outlive
    // the event and stay listable.
    let (status, deleted) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{deleted}");
    assert_eq!(deleted["email_sent"], false);
    assert_eq!(deleted["invitations"][0]["method"], "CANCEL");
    assert_eq!(deleted["invitations"][0]["sequence"], 2);
    assert!(deleted["invitations"][0]["ics"].as_str().unwrap().contains("METHOD:CANCEL\r\n"));
    let all = list_invitations(&addr, &cal, &eid);
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 6, "{all:?}");
    let methods: Vec<&str> = all.iter().map(|d| d["method"].as_str().unwrap()).collect();
    assert_eq!(methods, vec!["REQUEST", "REQUEST", "REQUEST", "REQUEST", "CANCEL", "CANCEL"]);
    // A caller with no access cannot read the records (404 isolation).
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/invitations"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn fake_adapter_proves_the_sent_path_and_sequence_progression() {
    let fake = Arc::new(FakeMail::default());
    let config = CalendarConfig::with_mail_adapter(auth(), fake.clone());
    let (addr, _store) = start_server(config);
    let cal = create_calendar(&addr);
    let (status, created) = create_event(&addr, &cal);
    assert_eq!(status, 201, "{created}");
    let eid = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["email_sent"], true);
    assert_eq!(created["invitations"][0]["outcome"], "sent");
    assert_eq!(created["invitations"][0]["mail_adapter"], "test-mail-adapter");
    // Update then delete through the same seam.
    let (status, updated) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        Some(&event_payload("Planning v2")),
    );
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["email_sent"], true);
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    // The adapter saw exactly one payload per attendee per
    // generation, in order, with the pinned progression.
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent.len(), 6, "{sent:?}");
    let progression: Vec<(&str, u64)> =
        sent.iter().map(|p| (p.method.as_str(), p.sequence)).collect();
    assert_eq!(
        progression,
        vec![
            ("REQUEST", 0),
            ("REQUEST", 0),
            ("REQUEST", 1),
            ("REQUEST", 1),
            ("CANCEL", 2),
            ("CANCEL", 2),
        ]
    );
    let first = &sent[0];
    assert_eq!(first.to, "alice@example.com");
    assert_eq!(first.organizer, ORGANIZER);
    assert_eq!(first.event_id, eid);
    // The payload UID is the exporter's UID form: the event id.
    assert!(first.ics.contains(&format!("UID:{eid}\r\n")), "{}", first.ics);
    assert!(first.ics.contains("METHOD:REQUEST\r\n"), "{}", first.ics);
    assert!(first.ics.contains("SEQUENCE:0\r\n"), "{}", first.ics);
    let cancel = &sent[4];
    assert!(cancel.ics.contains("METHOD:CANCEL\r\n"), "{}", cancel.ics);
    assert!(cancel.ics.contains("SEQUENCE:2\r\n"), "{}", cancel.ics);
}

#[test]
fn adapter_error_is_recorded_and_email_sent_stays_false() {
    let config = CalendarConfig::with_mail_adapter(auth(), Arc::new(FailingMail));
    let (addr, _store) = start_server(config);
    let cal = create_calendar(&addr);
    let (status, created) = create_event(&addr, &cal);
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["email_sent"], false);
    assert_eq!(created["invitations"][0]["outcome"], "adapter_error");
    assert!(
        created["invitations"][0]["last_error"].as_str().unwrap().contains("test adapter failure"),
        "{created}"
    );
}

#[test]
fn itip_reply_applies_partstat_to_the_rsvp_field_and_audits() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let cal = create_calendar(&addr);
    let (_, created) = create_event(&addr, &cal);
    let eid = created["id"].as_str().unwrap().to_string();
    // Alice accepts at the current sequence (0).
    let reply = itip_ics("REPLY", &eid, Some(0), "alice@example.com", "ACCEPTED");
    let (status, resp) = post_reply(&addr, &cal, &eid, &reply);
    assert_eq!(status, 200, "{resp}");
    assert_eq!(resp["applied"], true);
    assert_eq!(resp["email_sent"], false);
    assert_eq!(resp["attendee"]["email"], "alice@example.com");
    assert_eq!(resp["attendee"]["status"], "accepted");
    assert_eq!(resp["audit"]["outcome"], "applied");
    assert_eq!(resp["audit"]["partstat"], "accepted");
    assert_eq!(resp["audit"]["sequence"], 0);
    // The stored event shows the same field the RSVP endpoint
    // writes — and the RSVP endpoint can overwrite it (one
    // source of truth, both directions).
    let (status, event) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(event["attendees"][0]["status"], "accepted");
    let (status, rsvp_resp) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal}/events/{eid}/rsvp"),
        Some(OWNER),
        Some(&json!({ "email": "alice@example.com", "status": "tentative" })),
    );
    assert_eq!(status, 200, "{rsvp_resp}");
    assert_eq!(rsvp_resp["email_sent"], false);
    assert_eq!(rsvp_resp["attendee"]["status"], "tentative");
    // A REPLY with no SEQUENCE cannot be proven stale: applied,
    // with the absence on the audit record.
    let reply = itip_ics("REPLY", &eid, None, "alice@example.com", "DECLINED");
    let (status, resp) = post_reply(&addr, &cal, &eid, &reply);
    assert_eq!(status, 200, "{resp}");
    assert_eq!(resp["attendee"]["status"], "declined");
    assert_eq!(resp["audit"]["sequence"], Value::Null);
    // The audit list carries both replies.
    let (status, audit) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/itip-replies"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{audit}");
    assert_eq!(audit["replies"].as_array().unwrap().len(), 2);
}

#[test]
fn itip_reply_refusals_are_typed_audited_and_never_resurrect() {
    let (addr, _store) = start_server(CalendarConfig::with_auth(auth()));
    let cal = create_calendar(&addr);
    let (_, created) = create_event(&addr, &cal);
    let eid = created["id"].as_str().unwrap().to_string();

    // METHOD other than REPLY -> typed refusal.
    let req = itip_ics("REQUEST", &eid, Some(0), "alice@example.com", "ACCEPTED");
    let (status, resp) = post_reply(&addr, &cal, &eid, &req);
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["code"], "unsupported_itip_method");
    assert_eq!(resp["audit"]["outcome"], "refused");
    assert_eq!(resp["audit"]["reason"], "unsupported_method");

    // A replying attendee who is not on the event -> 404 refusal.
    let stranger = itip_ics("REPLY", &eid, Some(0), "mallory@example.com", "ACCEPTED");
    let (status, resp) = post_reply(&addr, &cal, &eid, &stranger);
    assert_eq!(status, 404, "{resp}");
    assert_eq!(resp["code"], "attendee_not_found");
    assert_eq!(resp["audit"]["reason"], "attendee_not_found");

    // UID naming a different event -> uid_mismatch.
    let wrong = itip_ics("REPLY", "some-other-event", Some(0), "alice@example.com", "ACCEPTED");
    let (status, resp) = post_reply(&addr, &cal, &eid, &wrong);
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["code"], "uid_mismatch");

    // Staleness: an update moves the event to sequence 1; a reply
    // at sequence 0 is refused and changes nothing.
    let (status, _) = jrequest(
        &addr,
        "PUT",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        Some(&event_payload("Planning v2")),
    );
    assert_eq!(status, 200);
    let stale = itip_ics("REPLY", &eid, Some(0), "alice@example.com", "ACCEPTED");
    let (status, resp) = post_reply(&addr, &cal, &eid, &stale);
    assert_eq!(status, 409, "{resp}");
    assert_eq!(resp["code"], "stale_itip_sequence");
    assert_eq!(resp["audit"]["reason"], "stale_sequence");
    let (_, event) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(event["attendees"][0]["status"], "needs_action");

    // A REPLY for a deleted event: typed 404, no resurrection.
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let reply = itip_ics("REPLY", &eid, Some(2), "alice@example.com", "ACCEPTED");
    let (status, resp) = post_reply(&addr, &cal, &eid, &reply);
    assert_eq!(status, 404, "{resp}");
    assert_eq!(resp["code"], "event_not_found");
    assert_eq!(resp["audit"]["reason"], "event_not_found");
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404, "the reply must not resurrect the event");
    // Every parsed refusal above is on the audit list.
    let (_, audit) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/itip-replies"),
        Some(OWNER),
        None,
    );
    let reasons: Vec<&str> = audit["replies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        vec![
            "unsupported_method",
            "attendee_not_found",
            "uid_mismatch",
            "stale_sequence",
            "event_not_found",
        ]
    );
}

#[test]
fn delivery_records_and_reply_audit_survive_restart() {
    let (addr, store) = start_server(CalendarConfig::with_auth(auth()));
    let cal = create_calendar(&addr);
    let (_, created) = create_event(&addr, &cal);
    let eid = created["id"].as_str().unwrap().to_string();
    let reply = itip_ics("REPLY", &eid, Some(0), "bob@example.com", "TENTATIVE");
    let (status, _) = post_reply(&addr, &cal, &eid, &reply);
    assert_eq!(status, 200);

    // A fresh serve over the same store file: records, audit and
    // the applied PARTSTAT are all still there.
    let addr2 = start_server_on_path(CalendarConfig::with_auth(auth()), &store);
    let invitations = list_invitations(&addr2, &cal, &eid);
    assert_eq!(invitations.as_array().unwrap().len(), 2);
    assert_eq!(invitations[0]["outcome"], "not_wired");
    let (_, audit) = jrequest(
        &addr2,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}/itip-replies"),
        Some(OWNER),
        None,
    );
    assert_eq!(audit["replies"].as_array().unwrap().len(), 1);
    assert_eq!(audit["replies"][0]["attendee"], "bob@example.com");
    assert_eq!(audit["replies"][0]["partstat"], "tentative");
    let (_, event) = jrequest(
        &addr2,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{eid}"),
        Some(OWNER),
        None,
    );
    assert_eq!(event["attendees"][1]["status"], "tentative");
}
