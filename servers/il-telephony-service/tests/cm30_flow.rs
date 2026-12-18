//! Lane L-97 integration tests for `il-telephony-service`: CM-30
//! per-user / per-device E911 service-location registry,
//! location-update prompt records, and the emergency-location
//! READ model, over in-process HTTP in the `cm29_flow` style.
//! Spec row CM-30 as written: "**E911**: a registered service
//! location per user/device, location-update prompts when a
//! device moves, emergency calls routed with the registered
//! location" — "Location registry in the comms core + the
//! carrier leg's emergency routing. **Access class:
//! PARTNER-GATED leg, our registry** — the suite owns the data
//! and the nagging; the carrier owns the route (Q-41)." Q-41:
//! "E911 runs on registered locations: VoIP emergency calling
//! routes by the *registered service address* on file for the
//! user/device, not by where the device physically is. A
//! softphone that travels with a stale registration misroutes
//! help. The carrier leg owns the route; the suite owns the
//! registry, the move-detection prompts, and never treats the
//! address as set-and-forget data."
//!
//! SAFETY: this build is the registry and the nagging only.
//! Every assertion checks the honesty stamps: no emergency
//! call is placed/routed/simulated, the routing seam is
//! `not_wired`, `routed` is false, and no ALI verification is
//! performed. All fixtures are synthetic (fictitious addresses
//! and person/device labels only).

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane97-test-token";
const TENANT_A: &str = "tenant-alpha";
const TENANT_B: &str = "tenant-beta";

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

fn svc_loc(tenant: &str, kind: &str, subject: &str) -> Value {
    json!({
        "tenant": tenant, "subject_kind": kind, "subject_id": subject,
        "street_address": "100 Example Plaza", "city": "Springfield",
        "state": "IL", "postal_code": "62701", "country": "US",
        "reported_location_context": "site-alpha"
    })
}

#[test]
fn service_location_crud_tenant_isolation_and_auth() {
    let (addr, _store) = start("cm30crud");
    // Auth: no / bad token is 401 on create and read.
    let (status, _) = request(&addr, "POST", "/api/v1/e911-service-locations", None, Some(&svc_loc(TENANT_A, "user", "user-a")));
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/e911-service-locations?tenant={TENANT_A}"), Some("wrong"), None);
    assert_eq!(status, 401);

    let (status, loc) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc_loc(TENANT_A, "user", "user-a")));
    assert_eq!(status, 201);
    assert_eq!(loc["dispatchable_address"], "100 Example Plaza, Springfield, IL 62701, US");
    assert_eq!(loc["verification_state"], "self_reported");
    assert_eq!(loc["verification_is_recorded_state_only"], true);
    assert_eq!(loc["ali_verification_performed"], false);
    assert_eq!(loc["emergency_routing_seam"], "not_wired");
    assert_eq!(loc["routed"], false);
    let id = loc["id"].as_str().unwrap().to_string();

    // One registered location per subject: a second create is 409.
    let (status, err) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc_loc(TENANT_A, "user", "user-a")));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "subject_already_registered");

    // Tenant isolation: B cannot see, get, update, or delete A's record.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/e911-service-locations?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/e911-service-locations/{id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let mut upd = svc_loc(TENANT_B, "user", "user-a");
    upd["street_address"] = json!("200 Example Plaza");
    let (status, _) = request(&addr, "PUT", &format!("/api/v1/e911-service-locations/{id}"), Some(TOKEN), Some(&upd));
    assert_eq!(status, 404);

    // Update in-tenant changes the address data; delete removes it.
    let mut upd = svc_loc(TENANT_A, "user", "user-a");
    upd["street_address"] = json!("200 Example Plaza");
    upd["unit"] = json!("Suite 9");
    let (status, loc) = request(&addr, "PUT", &format!("/api/v1/e911-service-locations/{id}"), Some(TOKEN), Some(&upd));
    assert_eq!(status, 200);
    assert_eq!(loc["dispatchable_address"], "200 Example Plaza Suite 9, Springfield, IL 62701, US");
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/e911-service-locations/{id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/e911-service-locations/{id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
}

#[test]
fn service_location_linkage_to_sites_extensions_and_users() {
    let (addr, _store) = start("cm30link");
    // Seed a CM-24 site, a CM-10 reported extension, and a CM-3
    // answering-rule user so the references exist in-tenant.
    let (status, site) = request(&addr, "POST", "/api/v1/sites", Some(TOKEN), Some(&json!({ "tenant": TENANT_A, "name": "Example HQ", "code": "EX1" })));
    assert_eq!(status, 201);
    let site_id = site["id"].as_str().unwrap().to_string();
    let (status, _) = request(&addr, "POST", "/api/v1/extension-states", Some(TOKEN), Some(&json!({ "tenant": TENANT_A, "extension": "2001", "state": "idle" })));
    assert_eq!(status, 200);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/answering-rules",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "user_id": "user-a", "name": "default", "priority": 1,
            "caller_match": { "type": "Any" },
            "action": { "type": "Reject" }
        })),
    );
    assert_eq!(status, 201);

    let mut body = svc_loc(TENANT_A, "device", "device-desk-1");
    body["site_id"] = json!(site_id);
    body["extension"] = json!("2001");
    body["device_id"] = json!("device-desk-1");
    let (status, loc) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&body));
    assert_eq!(status, 201, "{loc}");
    assert_eq!(loc["site_id"], site_id);
    assert_eq!(loc["extension"], "2001");
    assert_eq!(loc["device_linkage"], "by_reference_no_device_registry_in_this_service");

    let mut body = svc_loc(TENANT_A, "user", "user-a");
    body["user_id"] = json!("user-a");
    let (status, _) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&body));
    assert_eq!(status, 201);

    // Dangling local references are typed 404s, never stored.
    let mut bad = svc_loc(TENANT_A, "device", "device-x");
    bad["site_id"] = json!("site-nope");
    let (status, err) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&bad));
    assert_eq!(status, 404);
    assert_eq!(err["code"], "site_not_found");
    let mut bad = svc_loc(TENANT_A, "device", "device-x");
    bad["extension"] = json!("2999");
    let (status, err) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&bad));
    assert_eq!(status, 404);
    assert_eq!(err["code"], "extension_not_found");
    let mut bad = svc_loc(TENANT_A, "user", "user-z");
    bad["user_id"] = json!("user-ghost");
    let (status, err) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&bad));
    assert_eq!(status, 404);
    assert_eq!(err["code"], "user_not_found");
}

#[test]
fn unregistered_subject_surfaces_explicit_unregistered_state() {
    let (addr, _store) = start("cm30unreg");
    let (status, view) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-registration-status?tenant={TENANT_A}&subject_kind=device&subject_id=device-none"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "unregistered is a named state, not an error or an absence");
    assert_eq!(view["registration_state"], "unregistered");
    assert_eq!(view["registered"], false);
    assert!(view["location"].is_null());
    assert_eq!(view["routed"], false);

    let (status, _) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc_loc(TENANT_A, "device", "device-none")));
    assert_eq!(status, 201);
    let (status, view) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-registration-status?tenant={TENANT_A}&subject_kind=device&subject_id=device-none"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["registration_state"], "registered");
    assert_eq!(view["location"]["street_address"], "100 Example Plaza");
    // Bad subject kind / missing params are typed 400s.
    let (status, err) = request(&addr, "GET", &format!("/api/v1/e911-registration-status?tenant={TENANT_A}&subject_kind=did&subject_id=x"), Some(TOKEN), None);
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_subject_kind");
}

#[test]
fn prompt_derivation_and_acknowledgement_lifecycle() {
    let (addr, _store) = start("cm30prompt");
    let derive = |observations: Value| {
        request(&addr, "POST", "/api/v1/e911-location-prompts/derive", Some(TOKEN), Some(&json!({ "tenant": TENANT_A, "observations": observations })))
    };
    // A device with no registered location derives a prompt.
    let (status, out) = derive(json!([{ "subject_kind": "device", "subject_id": "device-rover-1" }]));
    assert_eq!(status, 200);
    assert_eq!(out["created_count"], 1);
    assert_eq!(out["delivery_seam"], "not_wired");
    let prompt = out["created"][0].clone();
    assert_eq!(prompt["reason"], "no_registered_location");
    assert_eq!(prompt["state"], "pending");
    assert_eq!(prompt["delivery_state"], "not_delivered_record_only");
    let pid = prompt["id"].as_str().unwrap().to_string();
    // Idempotent: re-deriving the same observation creates nothing.
    let (status, out) = derive(json!([{ "subject_kind": "device", "subject_id": "device-rover-1" }]));
    assert_eq!(status, 200);
    assert_eq!(out["created_count"], 0);

    // Register the device, then resolve the prompt against it.
    let (status, loc) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc_loc(TENANT_A, "device", "device-rover-1")));
    assert_eq!(status, 201);
    let loc_id = loc["id"].as_str().unwrap().to_string();
    let (status, p) = request(&addr, "POST", &format!("/api/v1/e911-location-prompts/{pid}/acknowledge"), Some(TOKEN), Some(&json!({ "tenant": TENANT_A })));
    assert_eq!(status, 200);
    assert_eq!(p["state"], "acknowledged");
    assert!(p["acknowledged_at"].is_number());
    let (status, err) = request(&addr, "POST", &format!("/api/v1/e911-location-prompts/{pid}/acknowledge"), Some(TOKEN), Some(&json!({ "tenant": TENANT_A })));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "prompt_already_acknowledged");
    // Resolving against another subject's location is refused.
    let (status, _) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc_loc(TENANT_A, "device", "device-other")));
    assert_eq!(status, 201);
    let (status, other) = request(&addr, "GET", &format!("/api/v1/e911-service-locations?tenant={TENANT_A}&subject_id=device-other"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let other_id = other[0]["id"].as_str().unwrap().to_string();
    let (status, err) = request(&addr, "POST", &format!("/api/v1/e911-location-prompts/{pid}/resolve"), Some(TOKEN), Some(&json!({ "tenant": TENANT_A, "location_id": other_id })));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "location_subject_mismatch");
    let (status, p) = request(&addr, "POST", &format!("/api/v1/e911-location-prompts/{pid}/resolve"), Some(TOKEN), Some(&json!({ "tenant": TENANT_A, "location_id": loc_id })));
    assert_eq!(status, 200);
    assert_eq!(p["state"], "resolved");
    assert_eq!(p["resolved_location_id"], loc_id);
    let (status, err) = request(&addr, "POST", &format!("/api/v1/e911-location-prompts/{pid}/resolve"), Some(TOKEN), Some(&json!({ "tenant": TENANT_A })));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "prompt_already_resolved");

    // A reported context change for the now-registered device
    // derives a fresh prompt; tenant B sees none of A's prompts.
    let (status, out) = derive(json!([{ "subject_kind": "device", "subject_id": "device-rover-1", "reported_location_context": "site-beta" }]));
    assert_eq!(status, 200);
    assert_eq!(out["created_count"], 1);
    assert_eq!(out["created"][0]["reason"], "reported_context_changed");
    let (status, items) = request(&addr, "GET", &format!("/api/v1/e911-location-prompts?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, items) = request(&addr, "GET", &format!("/api/v1/e911-location-prompts?tenant={TENANT_A}&state=pending"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
}

#[test]
fn emergency_read_model_carries_location_and_not_routed_stamps() {
    let (addr, _store) = start("cm30emerg");
    // Unregistered: explicit state, still no routing stamps lie.
    let (status, view) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-emergency-location?tenant={TENANT_A}&subject_kind=user&subject_id=user-a"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["registration_state"], "unregistered");
    assert!(view["dispatchable_address"].is_null());
    assert_eq!(view["routing_seam"], "not_wired");
    assert_eq!(view["emergency_routing_seam"], "not_wired");
    assert_eq!(view["carrier_leg"], "partner_gated_not_wired");
    assert_eq!(view["routed"], false);
    assert_eq!(view["emergency_call_placed"], false);
    assert_eq!(view["ali_submitted"], false);

    let (status, _) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc_loc(TENANT_A, "user", "user-a")));
    assert_eq!(status, 201);
    let (status, view) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-emergency-location?tenant={TENANT_A}&subject_kind=user&subject_id=user-a"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["registration_state"], "registered");
    assert_eq!(view["dispatchable_address"], "100 Example Plaza, Springfield, IL 62701, US");
    assert_eq!(view["location"]["verification_state"], "self_reported");
    // HONESTY PIN: the read model dispatches nothing.
    assert_eq!(view["routed"], false);
    assert_eq!(view["emergency_call_placed"], false);
    assert_eq!(view["ali_submitted"], false);
    assert!(view["note"].as_str().unwrap().contains("no emergency routing is performed"));
    // The read is tenant-scoped: B sees user-a as unregistered.
    let (status, view) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-emergency-location?tenant={TENANT_B}&subject_kind=user&subject_id=user-a"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["registration_state"], "unregistered");
}

#[test]
fn verification_state_is_recorded_only_and_address_is_validated() {
    let (addr, _store) = start("cm30verif");
    // "verified" is accepted as a RECORDED state — and the
    // payload still states no ALI verification was performed.
    let mut body = svc_loc(TENANT_A, "user", "user-a");
    body["verification_state"] = json!("verified");
    let (status, loc) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&body));
    assert_eq!(status, 201);
    assert_eq!(loc["verification_state"], "verified");
    assert_eq!(loc["ali_verification_performed"], false);
    assert_eq!(loc["verification_is_recorded_state_only"], true);
    // An invented verification vocabulary is refused.
    let mut bad = svc_loc(TENANT_A, "user", "user-b");
    bad["verification_state"] = json!("ali_checked");
    let (status, err) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&bad));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_verification_state");
    // Incomplete civic addresses reuse the registry validator.
    let mut bad = svc_loc(TENANT_A, "user", "user-b");
    bad["street_address"] = json!("");
    bad["postal_code"] = json!("6270");
    let (status, err) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&bad));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_e911_address");
    // Bad subject kind is a typed refusal.
    let (status, err) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc_loc(TENANT_A, "did", "+15550100")));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_subject_kind");
}
