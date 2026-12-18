//! Lane L-113 integration tests for `il-telephony-service`:
//! CM-27 device-status alert derivation identity. The CM-27
//! named remainder was that alert identity was
//! second-resolution (tenant + extension + alert kind +
//! reported-state instant), so an offline -> recover ->
//! offline flap within one second collapsed to one alert.
//! Identity now also carries the per-device offline-episode
//! index (`source_occurrence`) derived from the ordered
//! CM-10 reported-state history, so each distinct transition
//! into Unavailable materializes its own alert while
//! re-derivation over the same records stays idempotent.
//! The fully deterministic same-second construction (every
//! report stamped with the same explicit instant) lives in
//! the lib unit test
//! `cm27_l113_same_second_flap_yields_two_distinct_candidates`;
//! these tests pin the end-to-end HTTP behavior: materialized
//! counts, distinct identities, idempotent re-derivation,
//! per-alert acknowledgement, and tenant isolation.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane113-test-token";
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

fn set_extension(addr: &str, tenant: &str, ext: &str, state: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/extension-states",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "extension": ext, "state": state })),
    )
}

fn derive(addr: &str, tenant: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/device-alerts/derive",
        Some(TOKEN),
        Some(&json!({ "tenant": tenant })),
    )
}

fn list_alerts(addr: &str, tenant: &str) -> Vec<Value> {
    let (status, alerts) = request(
        addr,
        "GET",
        &format!("/api/v1/device-alerts?tenant={tenant}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    alerts.as_array().unwrap().clone()
}

/// Report the flap pattern for one device: offline, recovered
/// (Idle is the CM-10 recovery state), offline again — back
/// to back, so the reports land within the same second in
/// practice; identity must not depend on that (the episode
/// index, not the clock, distinguishes the two transitions).
fn flap(addr: &str, tenant: &str, ext: &str) {
    assert_eq!(set_extension(addr, tenant, ext, "offline").0, 200);
    assert_eq!(set_extension(addr, tenant, ext, "Idle").0, 200);
    assert_eq!(set_extension(addr, tenant, ext, "offline").0, 200);
}

#[test]
fn flap_materializes_two_alerts_and_rederive_is_idempotent() {
    let (addr, _store) = start("cm27flap");
    flap(&addr, TENANT_A, "1009");

    // ONE derive run over the stored history materializes
    // BOTH transitions as separate alerts with distinct
    // identities (distinct ids and episode indices).
    let (status, derived) = derive(&addr, TENANT_A);
    assert_eq!(status, 200);
    assert_eq!(derived["created_count"], 2);
    assert_eq!(derived["delivery_seam"], "not_wired");
    let created = derived["created"].as_array().unwrap();
    assert_eq!(created.len(), 2);
    assert_ne!(created[0]["id"], created[1]["id"]);
    let occ: Vec<i64> = created
        .iter()
        .map(|a| a["source_occurrence"].as_i64().unwrap())
        .collect();
    assert!(occ.contains(&1) && occ.contains(&2), "occurrences: {occ:?}");
    assert!(created.iter().all(|a| a["extension"] == "1009"));
    assert!(created.iter().all(|a| a["state"] == "Open"));
    assert!(created.iter().all(|a| a["delivery_state"] == "not_delivered"));

    // Idempotency preserved: re-deriving over the SAME
    // stored records creates nothing, and re-reading the
    // feed surface shows the count stays at two.
    let (status, again) = derive(&addr, TENANT_A);
    assert_eq!(status, 200);
    assert_eq!(again["created_count"], 0);
    assert_eq!(again["existing_count"], 2);
    assert_eq!(list_alerts(&addr, TENANT_A).len(), 2);
    let (status, feed) = request(
        &addr,
        "GET",
        &format!("/api/v1/live-feed?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(feed["device_alerts"].as_array().unwrap().len(), 2);
    let (status, again) = derive(&addr, TENANT_A);
    assert_eq!(status, 200);
    assert_eq!(again["created_count"], 0);
    assert_eq!(list_alerts(&addr, TENANT_A).len(), 2);
}

#[test]
fn flap_alerts_acknowledge_independently() {
    let (addr, _store) = start("cm27flapack");
    flap(&addr, TENANT_A, "1009");
    let (status, derived) = derive(&addr, TENANT_A);
    assert_eq!(status, 200);
    assert_eq!(derived["created_count"], 2);
    let alerts = list_alerts(&addr, TENANT_A);
    assert_eq!(alerts.len(), 2);
    // Order by episode: acking episode 1 must not ack 2.
    let mut by_occ = alerts.clone();
    by_occ.sort_by_key(|a| a["source_occurrence"].as_i64().unwrap());
    let first_id = by_occ[0]["id"].as_str().unwrap().to_string();
    let second_id = by_occ[1]["id"].as_str().unwrap().to_string();

    let (status, acked) = request(
        &addr,
        "POST",
        &format!("/api/v1/device-alerts/{first_id}/acknowledge"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "acknowledged_by": "sup-1" })),
    );
    assert_eq!(status, 200);
    assert_eq!(acked["state"], "Acknowledged");

    // The second alert remains unacknowledged.
    let (status, second) = request(
        &addr,
        "GET",
        &format!("/api/v1/device-alerts/{second_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(second["state"], "Open");
    assert!(second["acknowledged_at"].is_null());
    let (status, open) = request(
        &addr,
        "GET",
        &format!("/api/v1/device-alerts?tenant={TENANT_A}&state=Open"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(open.as_array().unwrap().len(), 1);
    assert_eq!(open[0]["id"], second_id);

    // Double-ack of the first alert is still the typed 409.
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/device-alerts/{first_id}/acknowledge"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 409);
    assert_eq!(err["code"], "alert_already_acknowledged");

    // The second alert acknowledges on its own.
    let (status, acked) = request(
        &addr,
        "POST",
        &format!("/api/v1/device-alerts/{second_id}/acknowledge"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A })),
    );
    assert_eq!(status, 200);
    assert_eq!(acked["state"], "Acknowledged");
}

#[test]
fn single_report_one_alert_and_tenant_isolation() {
    let (addr, _store) = start("cm27flapiso");
    // A single Unavailable report still produces exactly
    // one alert (existing behavior).
    assert_eq!(set_extension(&addr, TENANT_A, "1009", "offline").0, 200);
    let (status, derived) = derive(&addr, TENANT_A);
    assert_eq!(status, 200);
    assert_eq!(derived["created_count"], 1);
    assert_eq!(derived["created"][0]["source_occurrence"], 1);
    assert_eq!(list_alerts(&addr, TENANT_A).len(), 1);

    // Another tenant's device with the same extension id
    // running the same flap pattern derives its OWN two
    // alerts; tenant A's count is untouched, and deriving
    // for A again still creates nothing.
    flap(&addr, TENANT_B, "1009");
    let (status, derived_b) = derive(&addr, TENANT_B);
    assert_eq!(status, 200);
    assert_eq!(derived_b["created_count"], 2);
    let b_alerts = list_alerts(&addr, TENANT_B);
    assert_eq!(b_alerts.len(), 2);
    assert!(b_alerts.iter().all(|a| a["tenant_id"] == TENANT_B));
    assert_eq!(list_alerts(&addr, TENANT_A).len(), 1);
    let (status, again_a) = derive(&addr, TENANT_A);
    assert_eq!(status, 200);
    assert_eq!(again_a["created_count"], 0);
    assert_eq!(list_alerts(&addr, TENANT_A).len(), 1);
}
