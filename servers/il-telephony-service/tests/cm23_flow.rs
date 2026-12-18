//! Lane L-86 integration tests for `il-telephony-service`: CM-23
//! number porting over in-process HTTP, in the `cm21_flow` style.
//! Spec row CM-23 as written: "**Number porting**: port existing
//! numbers in (and out) with status tracking" — "Number registry
//! workflow over the carrier process — LOA/CSR data capture,
//! rejection/resubmission states, scheduled cutover. The
//! timeline is the carriers' (Q-42)". Q-42: porting "cannot
//! promise a port date, and its UI must not" — every assertion
//! checks the honesty stamps: `carrier_seam` is "not_wired",
//! `date_guarantee` is "none_carrier_timeline", and a cutover is
//! `carrier_confirmed` only after a carrier confirmation is
//! ingested. CSR / PIN values below are obviously synthetic.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane86-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-telephony-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = TelephonyConfig { auth: ServiceAuth::new(&[TOKEN], None) };
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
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
    let value: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);
    (status, value)
}

fn create_order(addr: &str, tenant: &str, direction: &str, loa_signed: bool) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/port-orders",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant,
            "direction": direction,
            "numbers": ["+14075550100"],
            "registry_ref": "+14075550100",
            "losing_carrier": "Synthetic Losing Carrier",
            "csr": {
                "account_name": "Synthetic Test Account",
                "account_address": "1 Synthetic Way, Testville",
                "account_ref": "SYNTH-ACCT-0001",
                "pin": "0000-synthetic"
            },
            "loa": { "signed": loa_signed, "signer_name": "Synthetic Signer", "document_ref": "loa-synthetic-1" },
            "cutover": { "requested_date": "2026-12-01", "requested_window": "08:00-12:00" }
        })),
    )
}

fn action(addr: &str, tenant: &str, id: &str, act: &str) -> (u16, Value) {
    request(addr, "POST", &format!("/api/v1/port-orders/{id}/{act}"), Some(TOKEN), Some(&json!({ "tenant": tenant })))
}

fn ingest(addr: &str, tenant: &str, id: &str, body: Value) -> (u16, Value) {
    let mut b = body;
    b["tenant"] = json!(tenant);
    request(addr, "POST", &format!("/api/v1/port-orders/{id}/status-ingest"), Some(TOKEN), Some(&b))
}

fn get_order(addr: &str, tenant: &str, id: &str) -> (u16, Value) {
    request(addr, "GET", &format!("/api/v1/port-orders/{id}?tenant={tenant}"), Some(TOKEN), None)
}

#[test]
fn happy_path_port_in_via_ingested_events() {
    let (addr, _store) = start("cm23happy");
    let (status, order) = create_order(&addr, TENANT_A, "port_in", true);
    assert_eq!(status, 201);
    assert_eq!(order["status"], "draft");
    assert_eq!(order["direction"], "port_in");
    assert_eq!(order["attempt"], 1);
    assert_eq!(order["numbers"], json!(["+14075550100"]));
    assert_eq!(order["registry_ref"], "+14075550100");
    assert_eq!(order["csr"]["account_ref"], "SYNTH-ACCT-0001");
    assert_eq!(order["csr"]["pin"], "0000-synthetic");
    assert_eq!(order["loa"]["signed"], true);
    assert_eq!(order["carrier_seam"], "not_wired");
    assert_eq!(order["date_guarantee"], "none_carrier_timeline");
    assert_eq!(order["cutover_status"], "requested");
    let id = order["id"].as_str().unwrap().to_string();

    let (status, o) = action(&addr, TENANT_A, &id, "submit");
    assert_eq!(status, 200);
    assert_eq!(o["status"], "submitted");

    let (status, o) = ingest(&addr, TENANT_A, &id, json!({ "status": "accepted", "source": "synthetic-carrier-adapter", "detail": "CSR matched" }));
    assert_eq!(status, 200);
    assert_eq!(o["status"], "accepted");

    let (status, o) = ingest(&addr, TENANT_A, &id, json!({
        "status": "scheduled", "source": "synthetic-carrier-adapter",
        "carrier_confirmed_date": "2026-12-03", "carrier_confirmed_window": "09:00-11:00"
    }));
    assert_eq!(status, 200);
    assert_eq!(o["status"], "scheduled");
    assert_eq!(o["cutover_status"], "carrier_confirmed");
    assert_eq!(o["cutover"]["carrier_confirmed_date"], "2026-12-03");
    assert_eq!(o["cutover"]["confirmation_source"], "synthetic-carrier-adapter");

    let (status, o) = ingest(&addr, TENANT_A, &id, json!({ "status": "completed", "source": "synthetic-carrier-adapter" }));
    assert_eq!(status, 200);
    assert_eq!(o["status"], "completed");
    // Full status history: created, submitted, 3 ingests.
    let hist = o["status_history"].as_array().unwrap();
    assert_eq!(hist.len(), 5);
    assert_eq!(hist[0]["event"], "created");
    assert_eq!(hist[1]["event"], "submitted");
    assert_eq!(hist[2]["reported_status"], "accepted");
    assert_eq!(hist[4]["to_status"], "completed");
    // List surface carries the same tracking.
    let (status, list) = request(&addr, "GET", &format!("/api/v1/port-orders?tenant={TENANT_A}&status=completed"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["id"], id);
}

#[test]
fn loa_gate_blocks_submission_without_signed_loa() {
    let (addr, _store) = start("cm23loa");
    let (status, order) = create_order(&addr, TENANT_A, "port_in", false);
    assert_eq!(status, 201);
    let id = order["id"].as_str().unwrap().to_string();
    let (status, err) = action(&addr, TENANT_A, &id, "submit");
    assert_eq!(status, 409);
    assert_eq!(err["code"], "loa_required");
    let (_, after) = get_order(&addr, TENANT_A, &id);
    assert_eq!(after["status"], "draft");
    assert_eq!(after["status_history"].as_array().unwrap().len(), 1);
}

#[test]
fn rejection_resubmission_loop_counts_attempts() {
    let (addr, _store) = start("cm23reject");
    let (_, order) = create_order(&addr, TENANT_A, "port_in", true);
    let id = order["id"].as_str().unwrap().to_string();
    assert_eq!(action(&addr, TENANT_A, &id, "submit").0, 200);
    let reason = "CSR mismatch: account name differs - synthetic reason verbatim";
    let (status, o) = ingest(&addr, TENANT_A, &id, json!({ "status": "rejected", "reason": reason, "source": "synthetic-carrier-adapter" }));
    assert_eq!(status, 200);
    assert_eq!(o["status"], "rejected");
    assert_eq!(o["rejection_reason"], reason);
    assert_eq!(o["attempt"], 1);
    // A plain submit from rejected is refused; resubmit is the loop.
    let (status, err) = action(&addr, TENANT_A, &id, "submit");
    assert_eq!(status, 409);
    assert_eq!(err["code"], "illegal_port_transition");
    let (status, o) = action(&addr, TENANT_A, &id, "resubmit");
    assert_eq!(status, 200);
    assert_eq!(o["status"], "submitted");
    assert_eq!(o["attempt"], 2);
    // Second cycle increments again.
    assert_eq!(ingest(&addr, TENANT_A, &id, json!({ "status": "rejected", "reason": reason, "source": "synthetic-carrier-adapter" })).0, 200);
    let (status, o) = action(&addr, TENANT_A, &id, "resubmit");
    assert_eq!(status, 200);
    assert_eq!(o["attempt"], 3);
    // Resubmit from a non-rejected state is illegal.
    let (status, err) = action(&addr, TENANT_A, &id, "resubmit");
    assert_eq!(status, 409);
    assert_eq!(err["code"], "illegal_port_transition");
}

#[test]
fn port_out_lifecycle_is_mirrored() {
    let (addr, _store) = start("cm23out");
    let (status, order) = create_order(&addr, TENANT_A, "port_out", true);
    assert_eq!(status, 201);
    assert_eq!(order["direction"], "port_out");
    let id = order["id"].as_str().unwrap().to_string();
    assert_eq!(action(&addr, TENANT_A, &id, "submit").0, 200);
    assert_eq!(ingest(&addr, TENANT_A, &id, json!({ "status": "accepted", "source": "synthetic-gaining-adapter" })).0, 200);
    assert_eq!(ingest(&addr, TENANT_A, &id, json!({ "status": "scheduled", "source": "synthetic-gaining-adapter", "carrier_confirmed_date": "2026-12-05" })).0, 200);
    let (status, o) = ingest(&addr, TENANT_A, &id, json!({ "status": "completed", "source": "synthetic-gaining-adapter" }));
    assert_eq!(status, 200);
    assert_eq!(o["status"], "completed");
    assert_eq!(o["direction"], "port_out");
    // Direction filter works.
    let (status, list) = request(&addr, "GET", &format!("/api/v1/port-orders?tenant={TENANT_A}&direction=port_out"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/port-orders?tenant={TENANT_A}&direction=port_in"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
}

#[test]
fn cutover_requested_vs_confirmed_and_no_guarantee_stamp() {
    let (addr, _store) = start("cm23cutover");
    // A confirmation smuggled into creation is dropped.
    let (status, order) = request(&addr, "POST", "/api/v1/port-orders", Some(TOKEN), Some(&json!({
        "tenant": TENANT_A, "direction": "port_in", "numbers": ["+14075550199"],
        "loa": { "signed": true },
        "cutover": { "requested_date": "2026-12-01", "carrier_confirmed_date": "2026-12-02" }
    })));
    assert_eq!(status, 201);
    assert_eq!(order["cutover_status"], "requested");
    assert!(order["cutover"]["carrier_confirmed_date"].is_null());
    assert_eq!(order["cutover"]["date_guarantee"], "none_carrier_timeline");
    assert_eq!(order["date_guarantee"], "none_carrier_timeline");
    let id = order["id"].as_str().unwrap().to_string();
    // Cutover endpoint records requested data only.
    let (status, o) = request(&addr, "POST", &format!("/api/v1/port-orders/{id}/cutover"), Some(TOKEN), Some(&json!({
        "tenant": TENANT_A, "requested_date": "2026-12-10", "requested_window": "13:00-17:00"
    })));
    assert_eq!(status, 200);
    assert_eq!(o["cutover"]["requested_date"], "2026-12-10");
    assert_eq!(o["cutover_status"], "requested");
}

#[test]
fn illegal_transitions_are_typed_409s_and_cancellation_works() {
    let (addr, _store) = start("cm23illegal");
    let (_, order) = create_order(&addr, TENANT_A, "port_in", true);
    let id = order["id"].as_str().unwrap().to_string();
    // Draft cannot be ingested straight to completed / accepted.
    let (status, err) = ingest(&addr, TENANT_A, &id, json!({ "status": "completed", "source": "synthetic-adapter" }));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "illegal_port_transition");
    let (status, err) = ingest(&addr, TENANT_A, &id, json!({ "status": "accepted", "source": "synthetic-adapter" }));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "illegal_port_transition");
    // Tenant-side states cannot be ingested; unknown status is 400.
    let (status, err) = ingest(&addr, TENANT_A, &id, json!({ "status": "submitted", "source": "synthetic-adapter" }));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_port_status");
    let (status, err) = ingest(&addr, TENANT_A, &id, json!({ "status": "bogus", "source": "synthetic-adapter" }));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_port_status");
    // Cancel from draft works; terminal orders refuse everything.
    let (status, o) = action(&addr, TENANT_A, &id, "cancel");
    assert_eq!(status, 200);
    assert_eq!(o["status"], "cancelled");
    let (status, err) = action(&addr, TENANT_A, &id, "cancel");
    assert_eq!(status, 409);
    assert_eq!(err["code"], "illegal_port_transition");
    let (status, _) = action(&addr, TENANT_A, &id, "submit");
    assert_eq!(status, 409);
    // Bad creation payloads are typed 400s.
    let (status, err) = request(&addr, "POST", "/api/v1/port-orders", Some(TOKEN), Some(&json!({
        "tenant": TENANT_A, "direction": "sideways", "numbers": ["+14075550100"]
    })));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_port_order");
    let (status, err) = request(&addr, "POST", "/api/v1/port-orders", Some(TOKEN), Some(&json!({
        "tenant": TENANT_A, "direction": "port_in", "numbers": []
    })));
    assert_eq!(status, 400);
    assert!(err["details"].as_array().unwrap().iter().any(|d| d == "empty_numbers"));
}

#[test]
fn status_ingest_history_is_verbatim() {
    let (addr, _store) = start("cm23verbatim");
    let (_, order) = create_order(&addr, TENANT_A, "port_in", true);
    let id = order["id"].as_str().unwrap().to_string();
    assert_eq!(action(&addr, TENANT_A, &id, "submit").0, 200);
    let detail = "Carrier note: FOC slipped - exact synthetic wording 12345";
    let (status, o) = ingest(&addr, TENANT_A, &id, json!({
        "status": "rejected", "reason": "LSR reject 07 - synthetic", "detail": detail, "source": "synthetic-adapter-v2"
    }));
    assert_eq!(status, 200);
    let hist = o["status_history"].as_array().unwrap();
    let last = hist.last().unwrap();
    assert_eq!(last["event"], "status_ingested");
    assert_eq!(last["reported_status"], "rejected");
    assert_eq!(last["reason"], "LSR reject 07 - synthetic");
    assert_eq!(last["detail"], detail);
    assert_eq!(last["source"], "synthetic-adapter-v2");
    assert_eq!(last["from_status"], "submitted");
    assert_eq!(last["to_status"], "rejected");
    assert_eq!(last["carrier_seam"], "not_wired");
    // Re-reading returns the identical history (the row's tracking).
    let (_, again) = get_order(&addr, TENANT_A, &id);
    assert_eq!(again["status_history"], o["status_history"]);
}

#[test]
fn tenant_isolation_and_auth() {
    let (addr, _store) = start("cm23iso");
    let (_, order) = create_order(&addr, TENANT_A, "port_in", true);
    let id = order["id"].as_str().unwrap().to_string();
    // Tenant B cannot see, list, submit, ingest, or cancel A's order.
    let (status, _) = get_order(&addr, TENANT_B, &id);
    assert_eq!(status, 404);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/port-orders?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (status, _) = action(&addr, TENANT_B, &id, "submit");
    assert_eq!(status, 404);
    let (status, _) = ingest(&addr, TENANT_B, &id, json!({ "status": "accepted", "source": "x" }));
    assert_eq!(status, 404);
    let (status, _) = action(&addr, TENANT_B, &id, "cancel");
    assert_eq!(status, 404);
    // A's order is untouched.
    let (_, after) = get_order(&addr, TENANT_A, &id);
    assert_eq!(after["status"], "draft");
    // No token / bad token are refused.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/port-orders/{id}?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "POST", "/api/v1/port-orders", Some("wrong-token"), Some(&json!({
        "tenant": TENANT_A, "direction": "port_in", "numbers": ["+14075550100"]
    })));
    assert_eq!(status, 401);
}
