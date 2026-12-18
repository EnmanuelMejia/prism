//! C-9 client half (lane L-150): the web client's attachment
//! experience against the REAL `il-calendar-service` and the REAL
//! `il-drive-service`, both in-process: upload bytes through
//! [`DriveModuleClient`], attach the file to an event through
//! [`CalendarModuleClient`], open it back through Drive, detach
//! it. Agreement pins throughout: the client's answers are checked
//! against the services' own answers fetched independently over
//! raw HTTP, and a reference Drive does not know is a typed error
//! — never fabricated bytes.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_calendar_service::{CalendarConfig, ServiceAuth as CalendarAuth};
use il_drive_service::{DriveConfig, ServiceAuth as DriveAuth};
use il_web_client::{
    attachment_for_file, CalendarAttachment, CalendarEventDraft, CalendarModuleClient,
    DriveFileSummary, DriveModuleClient, WebClientError,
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
/// The event slot used by the fixtures: Wed Jun 10 2026, 14:00 UTC.
const START: i64 = JUN1 + 9 * DAY + 14 * 3600;
const END: i64 = START + 3600;

/// The uploaded payload: every byte value, so byte-exactness of
/// the Drive round trip is proven on non-UTF8 content too.
fn payload() -> Vec<u8> {
    (0u8..=255).collect()
}

fn store_path(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "il-web-c9-{tag}-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn start_calendar() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = store_path("calendar");
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(CalendarAuth::new(
            &[(OWNER, "owner-1"), (BOB, "bob")],
            None,
        ));
        il_calendar_service::serve(listener, &store_path, config);
    });
    addr
}

fn start_drive() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = store_path("drive");
    std::thread::spawn(move || {
        let config = DriveConfig {
            auth: DriveAuth::new(&[(OWNER, "owner-1"), (BOB, "bob")], None),
        };
        il_drive_service::serve(listener, &store_path, config);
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

/// A calendar on the calendar service, created over raw HTTP;
/// returns (calendar addr, drive addr, calendar id).
fn seed_calendar() -> (String, String, String) {
    let cal_addr = start_calendar();
    let drive_addr = start_drive();
    let (status, cal) = raw_request(
        &cal_addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Work", "timezone": "UTC" })),
    );
    assert_eq!(status, 201, "create calendar: {cal}");
    (cal_addr, drive_addr, cal["id"].as_str().unwrap().to_string())
}

fn clients(cal_addr: &str, drive_addr: &str) -> (CalendarModuleClient, DriveModuleClient) {
    (
        CalendarModuleClient::new(format!("http://{cal_addr}")),
        DriveModuleClient::new(format!("http://{drive_addr}")),
    )
}

/// Upload the standard payload through the client under test.
fn upload(drive: &DriveModuleClient) -> DriveFileSummary {
    drive
        .upload_file(OWNER, "field-notes.pdf", None, Some("application/pdf"), &payload())
        .unwrap()
}

/// Create an event carrying `attachment` through the client.
fn create_with(
    cal: &CalendarModuleClient,
    cal_id: &str,
    attachment: CalendarAttachment,
) -> il_web_client::CalendarEvent {
    let mut draft = CalendarEventDraft::new("Site Visit", START, END);
    draft.attachments = vec![attachment];
    cal.create_event(OWNER, cal_id, &draft).unwrap()
}

// ---------------------------------------------------------------------------
// 1. Pick/upload: the returned reference + metadata match the
//    drive service's own report (agreement pin, raw fetches).
// ---------------------------------------------------------------------------
#[test]
fn pick_upload_reference_and_metadata_agree_with_drive_service() {
    let (_cal_addr, drive_addr, _cal_id) = seed_calendar();
    let drive = DriveModuleClient::new(format!("http://{drive_addr}"));
    assert_eq!(drive.health().unwrap()["service"], "il-drive-service");

    let summary = upload(&drive);
    assert!(summary.reference.starts_with("att-"), "client-minted blob ref: {}", summary.reference);
    assert_eq!(summary.filename, "field-notes.pdf");
    assert_eq!(summary.size_bytes, payload().len() as u64);
    assert_eq!(summary.content_type.as_deref(), Some("application/pdf"));

    // AGREEMENT PIN — the drive service's own node view, fetched
    // raw, registers exactly the reference the client returned.
    let (status, node) = raw_request(
        &drive_addr,
        "GET",
        &format!("/api/v1/nodes/{}", summary.node_id),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "raw node fetch: {node}");
    assert_eq!(node["name"], "field-notes.pdf");
    assert_eq!(node["kind"]["type"], "file");
    assert_eq!(node["kind"]["blob_ref"], summary.reference);
    assert_eq!(node["kind"]["size_bytes"], payload().len());

    // The pick list (client) and the raw children listing agree.
    let listed = drive.list_nodes(OWNER, None).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, summary.node_id);
    assert_eq!(listed[0].file_summary().unwrap().reference, summary.reference);
    let (status, children) = raw_request(&drive_addr, "GET", "/api/v1/children", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(children.as_array().unwrap().len(), 1);
    assert_eq!(children[0]["id"], summary.node_id);

    // The bytes are really there, byte-identical, per the service
    // itself (raw blob GET + base64 envelope decode).
    let (status, blob) = raw_request(
        &drive_addr,
        "GET",
        &format!("/api/v1/blobs/{}", summary.reference),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "raw blob fetch: {blob}");
    assert_eq!(blob["size_bytes"], payload().len());
    let raw_bytes = B64.decode(blob["data_base64"].as_str().unwrap()).unwrap();
    assert_eq!(raw_bytes, payload());
}

// ---------------------------------------------------------------------------
// 2. Attach: create an event with the attachment; read back the
//    exact filename / content_type / reference / size_bytes. Plus
//    the attach_file helper flow on an event created bare.
// ---------------------------------------------------------------------------
#[test]
fn attach_create_read_back_exact_and_attach_file_helper() {
    let (cal_addr, drive_addr, cal_id) = seed_calendar();
    let (cal, drive) = clients(&cal_addr, &drive_addr);
    let summary = upload(&drive);
    let attachment = attachment_for_file(&summary);

    let created = create_with(&cal, &cal_id, attachment.clone());
    assert_eq!(created.attachments, vec![attachment.clone()]);

    // Read back through the client: get + list both surface it.
    let fetched = cal.get_event(OWNER, &cal_id, &created.id).unwrap();
    assert_eq!(fetched.attachments.len(), 1);
    let att = &fetched.attachments[0];
    assert_eq!(att.filename, "field-notes.pdf");
    assert_eq!(att.content_type.as_deref(), Some("application/pdf"));
    assert_eq!(att.reference, summary.reference);
    assert_eq!(att.size_bytes, Some(payload().len() as u64));
    let listed = cal.list_events(OWNER, &cal_id).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].attachments, vec![attachment.clone()]);

    // AGREEMENT PIN — the calendar service's own event view, raw.
    let (status, raw_event) = raw_request(
        &cal_addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/events/{}", created.id),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "raw event fetch: {raw_event}");
    assert_eq!(raw_event["attachments"][0]["filename"], "field-notes.pdf");
    assert_eq!(raw_event["attachments"][0]["content_type"], "application/pdf");
    assert_eq!(raw_event["attachments"][0]["reference"], summary.reference);
    assert_eq!(raw_event["attachments"][0]["size_bytes"], payload().len());

    // The attach_file helper: an event created bare gains the
    // attachment through read → modify → replace.
    let bare = cal
        .create_event(OWNER, &cal_id, &CalendarEventDraft::new("Bare", START, END))
        .unwrap();
    assert!(bare.attachments.is_empty());
    let attached = cal.attach_file(OWNER, &bare, &summary).unwrap();
    assert_eq!(attached.attachments, vec![attachment]);
    assert_eq!(cal.get_event(OWNER, &cal_id, &bare.id).unwrap().attachments.len(), 1);
}

// ---------------------------------------------------------------------------
// 3. Open: resolve the attachment through Drive — exact bytes
//    back + the content type.
// ---------------------------------------------------------------------------
#[test]
fn open_attachment_returns_exact_bytes_and_content_type() {
    let (cal_addr, drive_addr, cal_id) = seed_calendar();
    let (cal, drive) = clients(&cal_addr, &drive_addr);
    let summary = upload(&drive);
    let event = create_with(&cal, &cal_id, attachment_for_file(&summary));

    let opened = drive.open_event_attachment(OWNER, &event, 0).unwrap();
    assert_eq!(opened.bytes, payload(), "the exact uploaded bytes come back");
    assert_eq!(opened.content_type.as_deref(), Some("application/pdf"));
    assert_eq!(opened.filename, "field-notes.pdf");
    assert_eq!(opened.size_bytes, payload().len() as u64);
    assert_eq!(opened.reference, summary.reference);
    assert_eq!(opened.node_id, summary.node_id);

    // The by-reference shape resolves identically.
    let by_ref = drive.open_attachment(OWNER, &event.attachments[0]).unwrap();
    assert_eq!(by_ref, opened);

    // An out-of-range index is a typed client error, not a panic.
    let err = drive.open_event_attachment(OWNER, &event, 7).unwrap_err();
    assert!(matches!(err, WebClientError::State(_)), "got {err:?}");
}

// ---------------------------------------------------------------------------
// 4. Detach: the reference leaves the event; the Drive blob
//    itself still exists (detach is not delete — pinned).
// ---------------------------------------------------------------------------
#[test]
fn detach_removes_reference_but_drive_blob_survives() {
    let (cal_addr, drive_addr, cal_id) = seed_calendar();
    let (cal, drive) = clients(&cal_addr, &drive_addr);
    let summary = upload(&drive);
    let event = create_with(&cal, &cal_id, attachment_for_file(&summary));

    let detached = cal.detach_attachment(OWNER, &event, &summary.reference).unwrap();
    assert!(detached.attachments.is_empty());
    assert!(cal.get_event(OWNER, &cal_id, &event.id).unwrap().attachments.is_empty());

    // PIN: detach is not delete — the node and its blob survive.
    let node = drive.get_node(OWNER, &summary.node_id).unwrap();
    assert_eq!(node.blob_ref.as_deref(), Some(summary.reference.as_str()));
    assert_eq!(drive.download_blob(OWNER, &summary.reference).unwrap(), payload());
    let (status, blob) = raw_request(
        &drive_addr,
        "GET",
        &format!("/api/v1/blobs/{}", summary.reference),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "blob must survive detach: {blob}");
    assert_eq!(blob["size_bytes"], payload().len());

    // Detaching an absent reference is a documented no-op.
    let again = cal.detach_attachment(OWNER, &event, &summary.reference).unwrap();
    assert!(again.attachments.is_empty());
}

// ---------------------------------------------------------------------------
// 5. Unresolved reference: an event carrying a reference Drive
//    does not know → typed error, no fabricated content.
// ---------------------------------------------------------------------------
#[test]
fn unresolved_reference_is_typed_error_never_fabricated() {
    let (cal_addr, drive_addr, cal_id) = seed_calendar();
    let (cal, drive) = clients(&cal_addr, &drive_addr);

    // The calendar service stores references verbatim (it never
    // resolves them), so this event exists and reads back fine…
    let ghost = CalendarAttachment {
        filename: "ghost.bin".to_string(),
        content_type: Some("application/octet-stream".to_string()),
        reference: "att-00000000000000000000000000000000".to_string(),
        size_bytes: Some(3),
    };
    let event = create_with(&cal, &cal_id, ghost.clone());
    assert_eq!(event.attachments, vec![ghost]);

    // …but opening it through Drive is a typed UnresolvedReference.
    let err = drive.open_event_attachment(OWNER, &event, 0).unwrap_err();
    assert!(
        matches!(err, WebClientError::UnresolvedReference(ref r) if r == "att-00000000000000000000000000000000"),
        "got {err:?}"
    );
    let err = drive.open_attachment(OWNER, &event.attachments[0]).unwrap_err();
    assert!(matches!(err, WebClientError::UnresolvedReference(_)), "got {err:?}");
    // And a direct blob download of the unknown ref is the
    // service's 404, surfaced typed — not empty bytes.
    let err = drive.download_blob(OWNER, "att-00000000000000000000000000000000").unwrap_err();
    assert!(matches!(err, WebClientError::Http(404, _)), "got {err:?}");
}

// ---------------------------------------------------------------------------
// 6. Access discipline: a viewer (read-only grant) attempting
//    the replace gets the service's refusal as Http — never a
//    silent success — and the event is unchanged afterwards.
// ---------------------------------------------------------------------------
#[test]
fn viewer_replace_attempt_is_service_refusal_not_silent_success() {
    let (cal_addr, drive_addr, cal_id) = seed_calendar();
    let (cal, drive) = clients(&cal_addr, &drive_addr);
    let summary = upload(&drive);
    let event = create_with(&cal, &cal_id, attachment_for_file(&summary));

    // Grant Bob a read-only (view) share, the service's own shape.
    let (status, grant) = raw_request(
        &cal_addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": "bob", "role": "view" })),
    );
    assert_eq!(status, 201, "share grant: {grant}");
    assert_eq!(grant["role"], "viewer");

    // Bob CAN read (the grant is real)…
    let seen = cal.get_event(BOB, &cal_id, &event.id).unwrap();
    assert_eq!(seen.attachments.len(), 1);

    // …but every write shape is refused, surfaced as Http(403):
    // a whole-event replace, the attach flow built on it, and a
    // create.
    let err = cal
        .replace_event(BOB, &cal_id, &event.id, &seen.to_draft(), seen.etag.as_deref())
        .unwrap_err();
    assert!(matches!(err, WebClientError::Http(403, _)), "replace: got {err:?}");
    let err = cal.attach_file(BOB, &seen, &summary).unwrap_err();
    assert!(matches!(err, WebClientError::Http(403, _)), "attach: got {err:?}");
    let err = cal
        .create_event(BOB, &cal_id, &CalendarEventDraft::new("Nope", START, END))
        .unwrap_err();
    assert!(matches!(err, WebClientError::Http(403, _)), "create: got {err:?}");

    // Nothing changed: the owner's read-back is the original event.
    let after = cal.get_event(OWNER, &cal_id, &event.id).unwrap();
    assert_eq!(after.attachments, event.attachments);
    assert_eq!(after.title, "Site Visit");
    assert_eq!(after.etag, event.etag);
}

// ---------------------------------------------------------------------------
// ETag discipline (the replace idiom's other half): a stale
// If-Match is a typed 412 and changes nothing; the current etag
// replaces and rotates.
// ---------------------------------------------------------------------------
#[test]
fn stale_etag_replace_is_412_and_current_etag_rotates() {
    let (cal_addr, _drive_addr, cal_id) = seed_calendar();
    let cal = CalendarModuleClient::new(format!("http://{cal_addr}"));
    let event = cal
        .create_event(OWNER, &cal_id, &CalendarEventDraft::new("Original", START, END))
        .unwrap();
    let etag = event.etag.clone().expect("service assigns an etag");

    let mut renamed = event.to_draft();
    renamed.title = "Renamed".to_string();
    let err = cal
        .replace_event(OWNER, &cal_id, &event.id, &renamed, Some("\"stale-etag\""))
        .unwrap_err();
    assert!(matches!(err, WebClientError::Http(412, _)), "got {err:?}");
    assert_eq!(cal.get_event(OWNER, &cal_id, &event.id).unwrap().title, "Original");

    let replaced = cal.replace_event(OWNER, &cal_id, &event.id, &renamed, Some(&etag)).unwrap();
    assert_eq!(replaced.title, "Renamed");
    assert_ne!(replaced.etag.as_deref(), Some(etag.as_str()), "etag rotates on write");
}
