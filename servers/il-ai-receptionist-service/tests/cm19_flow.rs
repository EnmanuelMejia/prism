//! CM-19 actions exercise (lane L-79): bookings that never
//! self-confirm, decision-ingest confirm/decline, intake capture as
//! reported, SMS follow-up record honesty, after-hours action set
//! from the CM-18 function, overflow decision records, warm-transfer
//! context verbatim, tenant isolation + auth, restart persistence.

use il_ai_receptionist_service::{AiReceptionistConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-ai-receptionist-cm19-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let pc = store_path.clone();
    std::thread::spawn(move || {
        let config = AiReceptionistConfig { auth: ServiceAuth::new(&[(OWNER, "owner-1")], None) };
        il_ai_receptionist_service::serve(listener, &pc, config);
    });
    (addr, store_path)
}

fn start_server_on(store_path: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let config = AiReceptionistConfig { auth: ServiceAuth::new(&[(OWNER, "owner-1")], None) };
        il_ai_receptionist_service::serve(listener, &store_path, config);
    });
    addr
}

fn request(addr: &str, method: &str, path: &str, token: Option<&str>, body: Option<&Value>) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n", bytes.len());
    if let Some(t) = token { req.push_str(&format!("Authorization: Bearer {t}\r\n")); }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, serde_json::from_str(&body_text).unwrap_or(Value::Null))
}

fn session(addr: &str, tenant: &str) -> String {
    let (st, r) = request(addr, "POST", "/api/v1/sessions", Some(OWNER), Some(&json!({"tenant": tenant, "caller": "+14075550100"})));
    assert_eq!(st, 201, "session: {r}");
    r["id"].as_str().unwrap().to_string()
}

fn booking(addr: &str, tenant: &str, session_id: &str) -> Value {
    let (st, r) = request(addr, "POST", "/api/v1/bookings", Some(OWNER), Some(&json!({
        "tenant": tenant, "session_id": session_id,
        "requested_slot": "2026-11-20T14:00:00-05:00", "requester": "Ada Caller",
        "calendar_ref": "cal-main"
    })));
    assert_eq!(st, 201, "booking: {r}");
    r
}

#[test]
fn actions_capabilities_and_auth() {
    let (addr, _p) = start_server();
    let (st, r) = request(&addr, "GET", "/api/v1/actions/capabilities", Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["spec_row"], "CM-19");
    assert_eq!(r["seams"]["calendar_seam"], "not_wired");
    assert_eq!(r["seams"]["sms_seam"], "not_wired");
    assert_eq!(r["seams"]["media_seam"], "not_wired");
    let not_in: Vec<&str> = r["not_in_scope"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(not_in, vec!["CM-20", "CM-21"]);
    for path in ["/api/v1/bookings", "/api/v1/intakes", "/api/v1/follow-ups", "/api/v1/transfers", "/api/v1/overflow/decisions", "/api/v1/after-hours/actions", "/api/v1/actions/capabilities"] {
        let (st, r) = request(&addr, "GET", path, None, None);
        assert_eq!(st, 401, "no token {path}: {r}");
        let (st, _) = request(&addr, "GET", path, Some("tok-wrong"), None);
        assert_eq!(st, 401, "bad token {path}");
    }
}

#[test]
fn booking_request_never_self_confirms_and_decision_ingest_confirms() {
    let (addr, _p) = start_server();
    let sid = session(&addr, "tenant-a");
    let b = booking(&addr, "tenant-a", &sid);
    assert_eq!(b["status"], "requested");
    assert_eq!(b["booked"], false);
    assert_eq!(b["booking_claim"], "not_booked_until_external_decision_record");
    assert_eq!(b["calendar_seam"], "not_wired");
    let bid = b["id"].as_str().unwrap().to_string();

    // Re-reading never changes the status: no self-confirmation.
    let (st, r) = request(&addr, "GET", &format!("/api/v1/bookings/{bid}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["status"], "requested");

    // An invalid decision value is a typed 400 and changes nothing.
    let (st, r) = request(&addr, "POST", &format!("/api/v1/bookings/{bid}/decisions"), Some(OWNER), Some(&json!({"tenant": "tenant-a", "decision": "booked"})));
    assert_eq!(st, 400, "{r}");
    assert_eq!(r["code"], "invalid_decision");

    // Explicit decision ingest confirms, with the calendar event ref as data.
    let (st, r) = request(&addr, "POST", &format!("/api/v1/bookings/{bid}/decisions"), Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "decision": "confirmed", "decided_by": "calendar-adapter",
        "calendar_event_ref": "evt-123", "note": "slot held"
    })));
    assert_eq!(st, 201, "decision: {r}");
    assert_eq!(r["booking"]["status"], "confirmed");
    assert_eq!(r["booking"]["booked"], true);
    assert_eq!(r["booking"]["booking_claim"], "confirmed_by_external_decision_record");
    assert_eq!(r["booking"]["calendar_ref"], "evt-123");
    assert_eq!(r["decision_record"]["decision_origin"], "explicit_adapter_or_calendar_ingest");
    assert_eq!(r["decision_record"]["calendar_seam"], "not_wired");

    // A second decision is a 409: a decided booking cannot re-decide.
    let (st, r) = request(&addr, "POST", &format!("/api/v1/bookings/{bid}/decisions"), Some(OWNER), Some(&json!({"tenant": "tenant-a", "decision": "declined"})));
    assert_eq!(st, 409, "{r}");
    assert_eq!(r["code"], "booking_already_decided");

    // Decision records are listed for the tenant.
    let (st, r) = request(&addr, "GET", "/api/v1/booking-decisions?tenant=tenant-a", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["booking_decisions"].as_array().unwrap().len(), 1);
}

#[test]
fn booking_decline_and_tenant_isolation() {
    let (addr, _p) = start_server();
    let sid = session(&addr, "tenant-a");
    let b = booking(&addr, "tenant-a", &sid);
    let bid = b["id"].as_str().unwrap().to_string();
    // Cross-tenant get / decision are 404.
    let (st, _) = request(&addr, "GET", &format!("/api/v1/bookings/{bid}?tenant=tenant-b"), Some(OWNER), None);
    assert_eq!(st, 404);
    let (st, _) = request(&addr, "POST", &format!("/api/v1/bookings/{bid}/decisions"), Some(OWNER), Some(&json!({"tenant": "tenant-b", "decision": "confirmed"})));
    assert_eq!(st, 404);
    // Booking against another tenant's session is rejected typed.
    let (st, r) = request(&addr, "POST", "/api/v1/bookings", Some(OWNER), Some(&json!({"tenant": "tenant-b", "session_id": sid, "requested_slot": "x", "requester": "y"})));
    assert_eq!(st, 400, "{r}");
    assert_eq!(r["code"], "invalid_session");
    // Decline path.
    let (st, r) = request(&addr, "POST", &format!("/api/v1/bookings/{bid}/decisions"), Some(OWNER), Some(&json!({"tenant": "tenant-a", "decision": "declined", "decided_by": "calendar-adapter"})));
    assert_eq!(st, 201, "{r}");
    assert_eq!(r["booking"]["status"], "declined");
    assert_eq!(r["booking"]["booked"], false);
}

#[test]
fn intake_capture_is_as_reported_and_follow_up_is_not_delivered() {
    let (addr, _p) = start_server();
    let sid = session(&addr, "tenant-a");
    let (st, intake) = request(&addr, "POST", "/api/v1/intakes", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "session_id": sid, "caller": "+14075550100",
        "caller_name": "Ada Caller", "contact": "ada@example.invalid", "reason": "Needs a quote",
        "additional_fields": [{"name": "property", "value": "12 Oak St"}, {"name": "urgency", "value": "this week"}]
    })));
    assert_eq!(st, 201, "intake: {intake}");
    assert_eq!(intake["caller_name"], "Ada Caller");
    assert_eq!(intake["additional_fields"][0]["value"], "12 Oak St");
    assert_eq!(intake["fields_origin"], "caller_supplied_as_reported");
    assert_eq!(intake["enrichment"], "none");
    let iid = intake["id"].as_str().unwrap().to_string();

    let (st, fu) = request(&addr, "POST", "/api/v1/follow-ups", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "session_id": sid, "intake_id": iid,
        "recipient": "+14075550100", "template_ref": "tmpl-followup-1"
    })));
    assert_eq!(st, 201, "follow-up: {fu}");
    assert_eq!(fu["delivery_state"], "not_delivered");
    assert_eq!(fu["sms_seam"], "not_wired");
    assert_eq!(fu["messaging_seam"], "not_wired");
    assert_eq!(fu["recipient"], "+14075550100");

    // Literal-text follow-up also works; neither template nor text is a typed 400.
    let (st, fu) = request(&addr, "POST", "/api/v1/follow-ups", Some(OWNER), Some(&json!({"tenant": "tenant-a", "recipient": "+14075550100", "text": "Thanks for calling."})));
    assert_eq!(st, 201, "{fu}");
    assert_eq!(fu["delivery_state"], "not_delivered");
    let (st, r) = request(&addr, "POST", "/api/v1/follow-ups", Some(OWNER), Some(&json!({"tenant": "tenant-a", "recipient": "+14075550100"})));
    assert_eq!(st, 400);
    assert_eq!(r["code"], "invalid_follow_up");

    // Tenant isolation on both record kinds.
    let (st, _) = request(&addr, "GET", &format!("/api/v1/intakes/{iid}?tenant=tenant-b"), Some(OWNER), None);
    assert_eq!(st, 404);
    let (st, r) = request(&addr, "GET", "/api/v1/intakes?tenant=tenant-b", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["intakes"].as_array().unwrap().len(), 0);
}

#[test]
fn after_hours_actions_come_from_cm18_coverage() {
    let (addr, _p) = start_server();
    // Empty windows: the CM-18 function says always after hours.
    let (st, r) = request(&addr, "PUT", "/api/v1/coverage", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "always_on": true, "hours": {"utc_offset_minutes": 0, "windows": []}
    })));
    assert_eq!(st, 200, "{r}");
    let sid = session(&addr, "tenant-a");
    let (st, a) = request(&addr, "POST", "/api/v1/after-hours/evaluate", Some(OWNER), Some(&json!({"tenant": "tenant-a", "session_id": sid})));
    assert_eq!(st, 201, "after-hours: {a}");
    assert_eq!(a["after_hours"], true);
    assert_eq!(a["actions"], json!(["intake_capture", "sms_follow_up_record"]));
    assert_eq!(a["outcome"], "after_hours_actions_decided");
    assert_eq!(a["decision_state"], "decision_record_only");
    assert_eq!(a["after_hours_basis"], "cm18_is_after_hours_pure_function");
    assert_eq!(a["caller"], "+14075550100");

    // No hours record (tenant-b): within hours, empty action set.
    let (st, a) = request(&addr, "POST", "/api/v1/after-hours/evaluate", Some(OWNER), Some(&json!({"tenant": "tenant-b", "caller": "+14075550101", "at_unix": 1794837600})));
    assert_eq!(st, 201, "{a}");
    assert_eq!(a["after_hours"], false);
    assert_eq!(a["actions"].as_array().unwrap().len(), 0);
    assert_eq!(a["outcome"], "within_hours_no_after_hours_actions");
}

#[test]
fn overflow_produces_session_shaped_decision_and_no_call_moves() {
    let (addr, _p) = start_server();
    let (st, r) = request(&addr, "POST", "/api/v1/routing-rules", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "kind": "intent", "match_value": "billing",
        "destination_kind": "queue", "destination_ref": "queue-billing", "priority": 0
    })));
    assert_eq!(st, 201, "{r}");
    let (st, o) = request(&addr, "POST", "/api/v1/overflow/decisions", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "queue_ref": "queue-support", "caller": "+14075550109",
        "wait_seconds_reported": 240, "queue_position_reported": 3,
        "reported_intent": "billing", "reported_confidence": 0.7
    })));
    assert_eq!(st, 201, "overflow: {o}");
    assert_eq!(o["destination"], "ai_receptionist");
    assert_eq!(o["call_moved"], false);
    assert_eq!(o["decision_state"], "decision_record_only");
    assert_eq!(o["wait_seconds_reported"], 240);
    assert_eq!(o["wait_data_origin"], "as_reported");
    // Session shape: the embedded session is a CM-18 session view.
    assert_eq!(o["session"]["caller"], "+14075550109");
    assert_eq!(o["session"]["outcome"], "routed");
    assert_eq!(o["session"]["seams"]["answering"], "decision_records_only");
    assert_eq!(o["decision"]["destination_ref"], "queue-billing");
    // The produced session exists in the CM-18 sessions list.
    let sid = o["session_id"].as_str().unwrap().to_string();
    let (st, r) = request(&addr, "GET", &format!("/api/v1/sessions/{sid}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    // Cross-tenant overflow list is empty.
    let (st, r) = request(&addr, "GET", "/api/v1/overflow/decisions?tenant=tenant-b", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["overflow_decisions"].as_array().unwrap().len(), 0);
}

#[test]
fn warm_transfer_context_is_verbatim_and_not_executed() {
    let (addr, _p) = start_server();
    let sid = session(&addr, "tenant-a");
    let summary = "Caller asked about billing twice.  Mentioned invoice #42 — wants a human. [operator note, exact]";
    let (st, t) = request(&addr, "POST", "/api/v1/transfers", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "session_id": sid, "caller_name": "Ada Caller",
        "reason": "billing dispute", "running_summary": summary, "destination_ref": "ext-204"
    })));
    assert_eq!(st, 201, "transfer: {t}");
    assert_eq!(t["running_summary"], summary);
    assert_eq!(t["context"]["running_summary"], summary);
    assert_eq!(t["context"]["caller_name"], "Ada Caller");
    assert_eq!(t["context"]["reason"], "billing dispute");
    assert_eq!(t["context"]["summary_origin"], "adapter_or_operator_reported_verbatim");
    assert_eq!(t["transfer_state"], "requested_not_executed");
    assert_eq!(t["media_seam"], "not_wired");
    let tid = t["id"].as_str().unwrap().to_string();
    let (st, _) = request(&addr, "GET", &format!("/api/v1/transfers/{tid}?tenant=tenant-b"), Some(OWNER), None);
    assert_eq!(st, 404);
}

#[test]
fn cm19_state_survives_restart() {
    let (addr, store) = start_server();
    let sid = session(&addr, "tenant-a");
    let b = booking(&addr, "tenant-a", &sid);
    let bid = b["id"].as_str().unwrap().to_string();
    let (st, _) = request(&addr, "POST", "/api/v1/intakes", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "caller": "+14075550100", "caller_name": "Ada", "contact": "c", "reason": "r"
    })));
    assert_eq!(st, 201);
    let addr2 = start_server_on(store);
    let (st, r) = request(&addr2, "GET", &format!("/api/v1/bookings/{bid}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["status"], "requested");
    let (st, r) = request(&addr2, "GET", "/api/v1/intakes?tenant=tenant-a", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["intakes"].as_array().unwrap().len(), 1);
}
