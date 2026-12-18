//! C-8 live provider account import (lane L-149): the provider
//! seam ([`CalendarProviderAdapter`]) and its first real binding
//! ([`CalDavProviderAdapter`]) against an in-process fake CalDAV
//! provider — a real `TcpListener` speaking scripted HTTP, so the
//! wire protocol itself is what is tested (REPORT request line,
//! Basic Authorization header, 207 multistatus parsing) — plus
//! the typed-failure discipline: a provider failure is a 502 at
//! the API and imports nothing, an unconfigured seam makes no
//! network call, and `https://` / CR-LF credentials are refused
//! before any socket opens. No external server is contacted
//! anywhere in this file.

use il_calendar_service::{
    CalDavProviderAdapter, CalendarConfig, CalendarProviderAdapter, ProviderSeamError, ServiceAuth,
    UnconfiguredCalendarProviderAdapter,
};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// 2027-01-01T12:00:00Z (the first provider event's start).
const START1: i64 = 1_798_761_600 + 12 * 3600;
/// 2027-01-02T12:00:00Z (the second provider event's start).
const START2: i64 = START1 + 86_400;

const PROVIDER_USER: &str = "caluser";
const PROVIDER_PASSWORD: &str = "calpass";
/// base64("caluser:calpass") — the RFC 7617 Basic credential the
/// adapter must put on the wire.
const EXPECTED_BASIC: &str = "Basic Y2FsdXNlcjpjYWxwYXNz";

// ---------------------------------------------------------------------------
// Fake CalDAV provider
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum FakeMode {
    /// 207 Multi-Status carrying two full VCALENDAR documents,
    /// one VEVENT each (the second event's SUMMARY carries an
    /// XML-escaped `&amp;`).
    Good,
    /// 401 Unauthorized.
    Unauthorized,
    /// 207 whose calendar-data element is never closed.
    Malformed,
}

struct FakeCalDav {
    port: u16,
    /// Raw request heads received, one per connection.
    requests: Arc<Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
}

const GOOD_MULTISTATUS: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\r\n",
    "<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\r\n",
    "  <D:response>\r\n",
    "    <D:href>/dav/cal/prov-1.ics</D:href>\r\n",
    "    <D:propstat>\r\n",
    "      <D:prop>\r\n",
    "        <D:getetag>\"etag-1\"</D:getetag>\r\n",
    "        <C:calendar-data>BEGIN:VCALENDAR\r\n",
    "VERSION:2.0\r\n",
    "PRODID:-//Fake Provider//CalDAV//EN\r\n",
    "X-WR-CALNAME:Provider Cal\r\n",
    "BEGIN:VEVENT\r\n",
    "UID:prov-1\r\n",
    "DTSTAMP:20270101T000000Z\r\n",
    "DTSTART:20270101T120000Z\r\n",
    "DTEND:20270101T130000Z\r\n",
    "SUMMARY:Provider One\r\n",
    "END:VEVENT\r\n",
    "END:VCALENDAR</C:calendar-data>\r\n",
    "      </D:prop>\r\n",
    "      <D:status>HTTP/1.1 200 OK</D:status>\r\n",
    "    </D:propstat>\r\n",
    "  </D:response>\r\n",
    "  <D:response>\r\n",
    "    <D:href>/dav/cal/prov-2.ics</D:href>\r\n",
    "    <D:propstat>\r\n",
    "      <D:prop>\r\n",
    "        <D:getetag>\"etag-2\"</D:getetag>\r\n",
    "        <C:calendar-data>BEGIN:VCALENDAR\r\n",
    "VERSION:2.0\r\n",
    "PRODID:-//Fake Provider//CalDAV//EN\r\n",
    "BEGIN:VEVENT\r\n",
    "UID:prov-2\r\n",
    "DTSTAMP:20270101T000000Z\r\n",
    "DTSTART:20270102T120000Z\r\n",
    "DTEND:20270102T130000Z\r\n",
    "SUMMARY:Alpha &amp; Omega\r\n",
    "END:VEVENT\r\n",
    "END:VCALENDAR</C:calendar-data>\r\n",
    "      </D:prop>\r\n",
    "      <D:status>HTTP/1.1 200 OK</D:status>\r\n",
    "    </D:propstat>\r\n",
    "  </D:response>\r\n",
    "</D:multistatus>\r\n",
);

const MALFORMED_MULTISTATUS: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\r\n",
    "<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\r\n",
    "  <D:response>\r\n",
    "    <D:href>/dav/cal/broken.ics</D:href>\r\n",
    "    <D:propstat><D:prop>\r\n",
    "        <C:calendar-data>BEGIN:VCALENDAR\r\n",
    "VERSION:2.0\r\n",
    "BEGIN:VEVENT\r\n",
    "UID:broken-1\r\n",
    // The calendar-data element is never closed: malformed XML.
    "END:VEVENT\r\n",
    "END:VCALENDAR\r\n",
    "    </D:prop></D:propstat>\r\n",
    "  </D:response>\r\n",
    "</D:multistatus>\r\n",
);

fn start_fake_caldav(mode: FakeMode) -> FakeCalDav {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let sink = requests.clone();
    let counter = connections.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            counter.fetch_add(1, Ordering::SeqCst);
            handle_caldav_connection(stream, &sink, mode);
        }
    });
    FakeCalDav { port, requests, connections }
}

fn handle_caldav_connection(stream: TcpStream, captured: &Arc<Mutex<Vec<String>>>, mode: FakeMode) {
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    // Read the request head (request line + headers).
    let mut head = String::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.to_ascii_lowercase().starts_with("content-length:") {
            content_length =
                line.split(':').nth(1).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        }
        head.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    // Drain the request body so the client's write completes.
    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
    }
    captured.lock().unwrap().push(head);
    let (status_line, body) = match mode {
        FakeMode::Good => ("HTTP/1.1 207 Multi-Status", GOOD_MULTISTATUS),
        FakeMode::Unauthorized => ("HTTP/1.1 401 Unauthorized", "auth required"),
        FakeMode::Malformed => ("HTTP/1.1 207 Multi-Status", MALFORMED_MULTISTATUS),
    };
    let response = format!(
        "{status_line}\r\nContent-Type: application/xml; charset=\"utf-8\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = writer.write_all(response.as_bytes());
}

// ---------------------------------------------------------------------------
// Service harness (the ics_import.rs pattern)
// ---------------------------------------------------------------------------

fn auth() -> ServiceAuth {
    ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None)
}

fn start_service(config: CalendarConfig) -> (String, PathBuf) {
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-provider-test-{}-{}.json",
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
    (addr, store_path)
}

fn start_service_with_provider(url: &str, user: &str, password: &str) -> (String, PathBuf) {
    let adapter = CalDavProviderAdapter::new(url, user, password);
    let config = CalendarConfig::with_provider_adapter(auth(), Arc::new(adapter));
    start_service(config)
}

fn raw_request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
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
    let (status, text) = raw_request(addr, method, path, token, &bytes);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn create_calendar(addr: &str, token: &str, name: &str) -> String {
    let (status, resp) =
        jrequest(addr, "POST", "/api/v1/calendars", Some(token), Some(&json!({ "name": name })));
    assert_eq!(status, 201, "create calendar: {resp}");
    resp["id"].as_str().unwrap().to_string()
}

fn import_from_provider(addr: &str, token: &str, cal_id: &str) -> (u16, Value) {
    jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/import-from-provider"),
        Some(token),
        None,
    )
}

fn list_events(addr: &str, token: &str, cal_id: &str) -> Vec<Value> {
    let (status, body) =
        jrequest(addr, "GET", &format!("/api/v1/calendars/{cal_id}/events"), Some(token), None);
    assert_eq!(status, 200, "{body}");
    body["events"].as_array().unwrap().clone()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn provider_import_stores_both_events_end_to_end() {
    let fake = start_fake_caldav(FakeMode::Good);
    let url = format!("http://127.0.0.1:{}/dav/cal/", fake.port);
    let (addr, _store) = start_service_with_provider(&url, PROVIDER_USER, PROVIDER_PASSWORD);
    let cal = create_calendar(&addr, OWNER, "Imported");

    let (status, report) = import_from_provider(&addr, OWNER, &cal);
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["calendar_id"], cal);
    assert_eq!(report["source"], "provider");
    assert_eq!(report["provider"], "caldav");
    // The first document's wrapper was reused verbatim: its
    // X-WR-CALNAME is the report's calendar name.
    assert_eq!(report["calendar_name"], "Provider Cal");
    assert_eq!(report["imported_count"], 2);
    assert_eq!(report["rejected_count"], 0);
    let foreign_uids: Vec<&str> = report["imported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["foreign_uid"].as_str().unwrap())
        .collect();
    assert!(foreign_uids.contains(&"prov-1"), "{foreign_uids:?}");
    assert!(foreign_uids.contains(&"prov-2"), "{foreign_uids:?}");

    // Both events are stored and readable back through the JSON
    // API — including the XML-unescaped summary of the second.
    let events = list_events(&addr, OWNER, &cal);
    assert_eq!(events.len(), 2);
    let one = events.iter().find(|e| e["title"] == "Provider One").unwrap();
    assert_eq!(one["start"], START1);
    assert_eq!(one["end"], START1 + 3600);
    let two = events.iter().find(|e| e["title"] == "Alpha & Omega").unwrap();
    assert_eq!(two["start"], START2);
    let two_id = two["id"].as_str().unwrap().to_string();
    let (status, got) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal}/events/{two_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["title"], "Alpha & Omega");

    // The wire request itself: a REPORT against the collection
    // path, with the Basic credential and an XML content type.
    let requests = fake.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let head = &requests[0];
    assert!(head.starts_with("REPORT /dav/cal/ HTTP/1.1"), "{head}");
    assert!(head.contains(&format!("Authorization: {EXPECTED_BASIC}")), "{head}");
    assert!(head.contains("Content-Type: application/xml"), "{head}");
}

#[test]
fn provider_401_is_a_typed_502_and_imports_nothing() {
    let fake = start_fake_caldav(FakeMode::Unauthorized);
    let url = format!("http://127.0.0.1:{}/dav/cal/", fake.port);
    let (addr, _store) = start_service_with_provider(&url, PROVIDER_USER, PROVIDER_PASSWORD);
    let cal = create_calendar(&addr, OWNER, "Unauthorized");

    let (status, body) = import_from_provider(&addr, OWNER, &cal);
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["code"], "provider_fetch_failed");
    assert!(body["error"].as_str().unwrap().contains("401"), "{body}");
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 0);
    // The fetch really was attempted (exactly one connection).
    assert_eq!(fake.connections.load(Ordering::SeqCst), 1);
}

#[test]
fn unconfigured_adapter_is_typed_and_opens_no_socket() {
    // Adapter level: the default adapter refuses typed, by name.
    let adapter = UnconfiguredCalendarProviderAdapter;
    assert_eq!(adapter.name(), "unconfigured-provider");
    let err = adapter.fetch_calendar_ics("any").unwrap_err();
    assert!(
        matches!(err, ProviderSeamError::NotConfigured { operation: "fetch_calendar_ics" }),
        "{err:?}"
    );

    // API level: the default config (with_auth) answers a typed
    // not-configured 502 and imports nothing. The unconfigured
    // adapter holds no URL, so no socket can be opened — the
    // outcome is produced entirely at the seam.
    let (addr, _store) = start_service(CalendarConfig::with_auth(auth()));
    let cal = create_calendar(&addr, OWNER, "NoProvider");
    let (status, body) = import_from_provider(&addr, OWNER, &cal);
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["code"], "provider_not_configured");
    assert!(body["error"].as_str().unwrap().contains("unconfigured-provider"), "{body}");
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 0);
}

#[test]
fn malformed_multistatus_is_a_typed_failure_and_imports_nothing() {
    let fake = start_fake_caldav(FakeMode::Malformed);
    let url = format!("http://127.0.0.1:{}/dav/cal/", fake.port);
    let (addr, _store) = start_service_with_provider(&url, PROVIDER_USER, PROVIDER_PASSWORD);
    let cal = create_calendar(&addr, OWNER, "Malformed");

    let (status, body) = import_from_provider(&addr, OWNER, &cal);
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["code"], "provider_fetch_failed");
    assert!(body["error"].as_str().unwrap().contains("calendar-data"), "{body}");
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 0);
}

#[test]
fn https_provider_url_is_refused_naming_tls_pre_socket() {
    let fake = start_fake_caldav(FakeMode::Good);
    // The https URL points AT the running fake: any downgrade or
    // plain-HTTP attempt would land a connection on it.
    let url = format!("https://127.0.0.1:{}/dav/cal/", fake.port);
    let (addr, _store) = start_service_with_provider(&url, PROVIDER_USER, PROVIDER_PASSWORD);
    let cal = create_calendar(&addr, OWNER, "TlsRefused");

    let (status, body) = import_from_provider(&addr, OWNER, &cal);
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["code"], "provider_fetch_failed");
    assert!(body["error"].as_str().unwrap().contains("TLS"), "{body}");
    // Pre-socket: the fake never saw a connection.
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 0);
}

#[test]
fn crlf_in_provider_password_is_refused_pre_socket() {
    let fake = start_fake_caldav(FakeMode::Good);
    let url = format!("http://127.0.0.1:{}/dav/cal/", fake.port);
    let (addr, _store) =
        start_service_with_provider(&url, PROVIDER_USER, "cal\r\npass");
    let cal = create_calendar(&addr, OWNER, "CrlfRefused");

    let (status, body) = import_from_provider(&addr, OWNER, &cal);
    assert_eq!(status, 502, "{body}");
    assert_eq!(body["code"], "provider_fetch_failed");
    assert!(body["error"].as_str().unwrap().contains("CR/LF"), "{body}");
    // Refused before the socket: no connection, nothing imported.
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 0);
}

#[test]
fn viewer_cannot_import_from_provider() {
    let fake = start_fake_caldav(FakeMode::Good);
    let url = format!("http://127.0.0.1:{}/dav/cal/", fake.port);
    let (addr, _store) = start_service_with_provider(&url, PROVIDER_USER, PROVIDER_PASSWORD);
    let cal = create_calendar(&addr, OWNER, "AclProvider");
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": "alice", "role": "view" })),
    );
    assert_eq!(status, 201, "{resp}");

    // Viewer: 403, exactly the file-import rule — and the access
    // check runs before any provider fetch.
    let (status, body) = import_from_provider(&addr, ALICE, &cal);
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden");
    // No access at all: the usual 404 isolation.
    let (status, body) = import_from_provider(&addr, BOB, &cal);
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["code"], "not_found");
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
    assert_eq!(list_events(&addr, OWNER, &cal).len(), 0);

    // The owner CAN import from the same calendar afterwards.
    let (status, report) = import_from_provider(&addr, OWNER, &cal);
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["imported_count"], 2);
    assert_eq!(fake.connections.load(Ordering::SeqCst), 1);
}

#[test]
fn caldav_env_gate_requires_a_url() {
    std::env::remove_var("IL_CALENDAR_PROVIDER_URL");
    assert!(CalDavProviderAdapter::from_env().is_none());
    std::env::set_var("IL_CALENDAR_PROVIDER_URL", "  ");
    assert!(CalDavProviderAdapter::from_env().is_none(), "blank URL is unset");
    std::env::set_var("IL_CALENDAR_PROVIDER_URL", "http://127.0.0.1:9/dav/");
    std::env::set_var("IL_CALENDAR_PROVIDER_USER", PROVIDER_USER);
    std::env::set_var("IL_CALENDAR_PROVIDER_PASSWORD", PROVIDER_PASSWORD);
    let adapter = CalDavProviderAdapter::from_env().expect("URL set = adapter");
    assert_eq!(adapter.name(), "caldav");
    drop(adapter);
    std::env::remove_var("IL_CALENDAR_PROVIDER_URL");
    std::env::remove_var("IL_CALENDAR_PROVIDER_USER");
    std::env::remove_var("IL_CALENDAR_PROVIDER_PASSWORD");
}
