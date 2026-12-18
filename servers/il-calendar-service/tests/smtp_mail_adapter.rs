//! C-3 live mail binding (lane L-148): the plain-SMTP submission
//! adapter against an in-process fake SMTP server, plus the
//! service-level proof that a wired adapter flips invitation
//! delivery records from `not_wired` to `sent` with
//! `email_sent: true`. No real mail leaves the process: the
//! fake server is a `TcpListener` on 127.0.0.1 with an ephemeral
//! port, scripted per test, and it records the full transcript.

use il_calendar_service::{
    CalendarConfig, CalendarMailAdapter, CalendarSeamError, InvitationPayload, ServiceAuth,
    SmtpCalendarMailAdapter,
};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ORGANIZER: &str = "organizer@example.com";
const GUEST: &str = "guest@example.net";

// ---------------------------------------------------------------------------
// Fake SMTP server
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SmtpTranscript {
    /// Command lines received outside DATA (EHLO, MAIL FROM, …).
    commands: Vec<String>,
    /// Raw lines received inside DATA (after the 354), excluding
    /// the terminating `.` line — dot-stuffing is asserted on
    /// these raw lines.
    data_lines: Vec<String>,
}

struct FakeSmtp {
    port: u16,
    transcript: Arc<Mutex<SmtpTranscript>>,
}

/// Start a one-connection fake SMTP server. `rcpt_reply` is the
/// full reply line for RCPT TO (e.g. "250 OK" or "550 No such
/// user"); `greeting` is the banner code line.
fn start_fake_smtp(greeting: &'static str, rcpt_reply: &'static str) -> FakeSmtp {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let transcript = Arc::new(Mutex::new(SmtpTranscript::default()));
    let log = Arc::clone(&transcript);
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut send = |line: &str| {
            writer.write_all(format!("{line}\r\n").as_bytes()).unwrap();
        };
        send(greeting);
        if !greeting.starts_with("220") {
            return;
        }
        let mut in_data = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                return;
            }
            let line = line.trim_end_matches(['\r', '\n']).to_string();
            if in_data {
                if line == "." {
                    send("250 OK queued");
                    in_data = false;
                } else {
                    log.lock().unwrap().data_lines.push(line);
                }
                continue;
            }
            log.lock().unwrap().commands.push(line.clone());
            if line.starts_with("EHLO") {
                // Multi-line reply: exercises the client's
                // continuation handling.
                send("250-fake-smtp greets");
                send("250 OK");
            } else if line.starts_with("HELO") {
                send("250 OK");
            } else if line.starts_with("MAIL FROM:") {
                send("250 OK");
            } else if line.starts_with("RCPT TO:") {
                send(rcpt_reply);
                if !rcpt_reply.starts_with("25") {
                    return;
                }
            } else if line == "DATA" {
                send("354 End data with <CR><LF>.<CR><LF>");
                in_data = true;
            } else if line == "QUIT" {
                send("221 Bye");
                return;
            } else {
                send("502 Command not implemented");
            }
        }
    });
    FakeSmtp { port, transcript }
}

fn adapter_for(fake: &FakeSmtp) -> SmtpCalendarMailAdapter {
    SmtpCalendarMailAdapter::new(
        "127.0.0.1".to_string(),
        fake.port,
        "prism.test".to_string(),
        Duration::from_secs(5),
    )
}

fn payload() -> InvitationPayload {
    InvitationPayload {
        to: GUEST.to_string(),
        organizer: ORGANIZER.to_string(),
        calendar_id: "cal-1".to_string(),
        event_id: "evt-1".to_string(),
        method: "REQUEST".to_string(),
        sequence: 0,
        subject: "Invitation: Planning".to_string(),
        ics: concat!(
            "BEGIN:VCALENDAR\r\n",
            "VERSION:2.0\r\n",
            "METHOD:REQUEST\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:evt-1\r\n",
            "SEQUENCE:0\r\n",
            "ORGANIZER:mailto:organizer@example.com\r\n",
            "SUMMARY:Planning\r\n",
            ".dot-starts-this-description-line\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n",
        )
        .to_string(),
    }
}

// ---------------------------------------------------------------------------
// Adapter-level tests
// ---------------------------------------------------------------------------

#[test]
fn smtp_adapter_delivers_the_invitation_to_the_fake_server() {
    let fake = start_fake_smtp("220 fake-smtp ready", "250 OK");
    let adapter = adapter_for(&fake);
    assert_eq!(adapter.name(), "smtp-submission");
    adapter
        .send_invitation(&payload())
        .expect("the fake server accepts");

    // The adapter returns once the message is accepted; the
    // trailing best-effort QUIT is recorded by the server thread
    // asynchronously, so wait for it instead of racing it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while fake.transcript.lock().unwrap().commands.len() < 5 && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let t = fake.transcript.lock().unwrap();
    assert_eq!(
        t.commands,
        vec![
            "EHLO prism.test".to_string(),
            format!("MAIL FROM:<{ORGANIZER}>"),
            format!("RCPT TO:<{GUEST}>"),
            "DATA".to_string(),
            "QUIT".to_string(),
        ],
        "the SMTP conversation, in order"
    );
    let data = t.data_lines.join("\r\n");
    assert!(data.contains(&format!("From: {ORGANIZER}")), "{data}");
    assert!(data.contains(&format!("To: {GUEST}")), "{data}");
    assert!(data.contains("Subject: Invitation: Planning"), "{data}");
    assert!(
        data.contains("Content-Type: text/calendar; method=REQUEST;"),
        "{data}"
    );
    assert!(data.contains("METHOD:REQUEST"), "{data}");
    assert!(data.contains("UID:evt-1"), "{data}");
    // The ICS line that begins with a dot arrives stuffed.
    assert!(
        t.data_lines
            .iter()
            .any(|l| l == "..dot-starts-this-description-line"),
        "dot-stuffing: {:?}",
        t.data_lines
    );
}

#[test]
fn smtp_adapter_reports_a_recipient_rejection_as_a_typed_failure() {
    let fake = start_fake_smtp("220 fake-smtp ready", "550 No such user here");
    let adapter = adapter_for(&fake);
    let err = adapter.send_invitation(&payload()).unwrap_err();
    match err {
        CalendarSeamError::Failed { operation, reason } => {
            assert_eq!(operation, "send_invitation");
            assert!(reason.contains("RCPT TO"), "{reason}");
            assert!(reason.contains("550"), "{reason}");
        }
        other => panic!("expected a typed Failed, got {other:?}"),
    }
}

#[test]
fn smtp_adapter_reports_a_refused_greeting() {
    let fake = start_fake_smtp("554 Service unavailable", "250 OK");
    let adapter = adapter_for(&fake);
    let err = adapter.send_invitation(&payload()).unwrap_err();
    assert!(matches!(err, CalendarSeamError::Failed { .. }), "{err:?}");
    assert!(err.to_string().contains("554"), "{err}");
}

#[test]
fn smtp_adapter_reports_a_connect_failure() {
    // Bind then drop a listener so the port is (almost surely)
    // closed, then connect.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let adapter = SmtpCalendarMailAdapter::new(
        "127.0.0.1".to_string(),
        port,
        "prism.test".to_string(),
        Duration::from_secs(2),
    );
    let err = adapter.send_invitation(&payload()).unwrap_err();
    assert!(matches!(err, CalendarSeamError::Failed { .. }), "{err:?}");
}

#[test]
fn smtp_adapter_refuses_header_breakout_before_any_connection() {
    // Port 1 is unroutable for this purpose: if the adapter
    // connected first, the error would be a connect failure,
    // not the rendering refusal.
    let adapter = SmtpCalendarMailAdapter::new(
        "127.0.0.1".to_string(),
        1,
        "prism.test".to_string(),
        Duration::from_millis(200),
    );
    let mut p = payload();
    p.subject = "Hi\r\nBcc: victim@example.org".to_string();
    let err = adapter.send_invitation(&p).unwrap_err();
    assert!(err.to_string().contains("line break"), "{err}");
}

// ---------------------------------------------------------------------------
// Service-level test: a wired SMTP adapter flips outcomes to `sent`
// ---------------------------------------------------------------------------

const OWNER: &str = "tok-owner";
/// 2027-01-01T00:00:00Z.
const JAN1: i64 = 1_798_761_600;
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

fn raw_request(
    addr: &str,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.as_bytes()).unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = auth {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_text = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_text)
}

fn jrequest(
    addr: &str,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let text = body.map(|b| b.to_string());
    let (status, raw) = raw_request(addr, method, path, auth, text.as_deref());
    (status, serde_json::from_str(&raw).unwrap_or(Value::Null))
}

#[test]
fn service_records_sent_and_email_sent_true_with_the_smtp_adapter() {
    let fake = start_fake_smtp("220 fake-smtp ready", "250 OK");
    let auth = ServiceAuth::new(&[(OWNER, ORGANIZER)], None);
    let config = CalendarConfig::with_mail_adapter(auth, Arc::new(adapter_for(&fake)));
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-calendar-smtp-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        il_calendar_service::serve(listener, &path_clone, config);
    });

    let (status, cal) = jrequest(
        &addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Team" })),
    );
    assert_eq!(status, 201, "{cal}");
    let cal_id = cal["id"].as_str().unwrap().to_string();

    // One external attendee ⇒ exactly one invitation, delivered
    // through the SMTP adapter.
    let (status, created) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&json!({
            "title": "Planning",
            "start": START,
            "end": END,
            "attendees": [{ "email": GUEST }],
        })),
    );
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["email_sent"], true, "{created}");
    let invitations = created["invitations"].as_array().unwrap();
    assert_eq!(invitations.len(), 1, "{created}");
    let d = &invitations[0];
    assert_eq!(d["attendee"], GUEST);
    assert_eq!(d["method"], "REQUEST");
    assert_eq!(d["outcome"], "sent");
    assert_eq!(d["mail_adapter"], "smtp-submission");

    // The fake server really received this event's invitation.
    let t = fake.transcript.lock().unwrap();
    assert!(
        t.commands
            .iter()
            .any(|c| c == &format!("RCPT TO:<{GUEST}>")),
        "{:?}",
        t.commands
    );
    let data = t.data_lines.join("\r\n");
    let eid = created["id"].as_str().unwrap();
    assert!(data.contains(&format!("UID:{eid}")), "{data}");
    let _ = std::fs::remove_file(&store_path);
}
