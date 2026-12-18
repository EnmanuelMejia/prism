//! Lane L-129 integration tests for `il-telephony-service`:
//! CM-30 E911 store unification — a legacy-shape persisted
//! store (both pre-unification sections populated) loads into
//! the ONE unified registry with record-for-record accounting,
//! the dispatchable resolution rule (explicit per-DID record
//! wins; the DID's assigned user's registered location is the
//! fallback) is pinned over HTTP including the conflict case,
//! and both layers' write semantics are re-pinned over the
//! unified store. All fixtures are synthetic (fictitious
//! addresses, DIDs and person/device labels only).
//!
//! SAFETY: the emergency-side honesty stamps are asserted
//! byte-identical in meaning on every read: routing seam
//! `not_wired` / `partner_gated_not_wired`, `routed: false`,
//! `emergency_call_placed: false`, `ali_submitted: false`,
//! `ali_verification_performed: false`. No emergency call is
//! placed, routed, or simulated as placed.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane129-test-token";
const TENANT: &str = "tenant-alpha";
const DID_A: &str = "+15550100";
const DID_A_Q: &str = "%2B15550100";
const DID_B: &str = "+15550101";
const DID_B_Q: &str = "%2B15550101";
const DID_C: &str = "+15550102";
const DID_C_Q: &str = "%2B15550102";

fn start_with_store(tag: &str, store_json: Option<String>) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-telephony-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    if let Some(contents) = store_json {
        std::fs::write(&store_path, contents).unwrap();
    }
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

fn number_json(did: &str, assignee: &str) -> Value {
    json!({
        "did": did, "tenant_id": TENANT, "assignee_user_id": assignee,
        "carrier": "Telnyx", "kind": "Voice", "rate_center": null,
        "e911_status": "Missing", "e911_address": null, "cnam": null,
        "attestation_profile": "FullA", "fax_capable": false, "resp_org_id": null
    })
}

fn did_loc_json(id: &str, did: &str, street: &str, status: &str, version: u32, created: i64, superseded: Option<i64>) -> Value {
    json!({
        "id": id, "tenant_id": TENANT, "did": did,
        "user_id": null, "device_id": null,
        "street_address": street, "unit": null, "city": "Springfield",
        "state": "IL", "postal_code": "62701", "country": "US",
        "location_detail": null, "status": status, "version": version,
        "created_at": created, "superseded_at": superseded
    })
}

fn svc_loc_json(id: &str, kind: &str, subject: &str, street: &str) -> Value {
    json!({
        "id": id, "tenant_id": TENANT, "subject_kind": kind, "subject_id": subject,
        "user_id": null, "device_id": null, "extension": null, "site_id": null,
        "street_address": street, "unit": null, "city": "Springfield",
        "state": "IL", "postal_code": "62701", "country": "US",
        "location_detail": null, "verification_state": "self_reported",
        "reported_location_context": "site-alpha", "created_at": 500, "updated_at": 500
    })
}

/// The legacy-shape fixture: both pre-unification sections
/// populated, including superseded per-DID history, the shared
/// audit trail, a prompt record, and the assignment chain the
/// resolution rule derives from (DID A -> user-a, DID B ->
/// user-b, DID C -> user-c in the CM-22 number registry).
/// Conflict case: DID A has a current per-DID location AND
/// user-a has her own registered location, at different
/// addresses. DID C has only superseded per-DID history.
fn legacy_store_json() -> String {
    json!({
        "numbers": [
            number_json(DID_A, "user-a"),
            number_json(DID_B, "user-b"),
            number_json(DID_C, "user-c")
        ],
        "e911_locations": [
            did_loc_json("loc-did-a1", DID_A, "100 Old Did Street", "Superseded", 1, 100, Some(200)),
            did_loc_json("loc-did-a2", DID_A, "200 Current Did Street", "Current", 2, 200, None),
            did_loc_json("loc-did-c1", DID_C, "150 Superseded Only Street", "Superseded", 1, 100, Some(200))
        ],
        "e911_audit": [
            { "id": "audit-1", "tenant_id": TENANT, "did": DID_A, "location_id": "loc-did-a1", "action": "registered", "actor": "fixture", "at_unix": 100 },
            { "id": "audit-2", "tenant_id": TENANT, "did": DID_A, "location_id": "loc-did-a1", "action": "superseded", "actor": null, "at_unix": 200 },
            { "id": "audit-3", "tenant_id": TENANT, "did": DID_A, "location_id": "loc-did-a2", "action": "registered", "actor": "fixture", "at_unix": 200 }
        ],
        "e911_service_locations": [
            svc_loc_json("loc-user-a", "user", "user-a", "900 Subject Street"),
            svc_loc_json("loc-user-b", "user", "user-b", "300 Fallback Street"),
            svc_loc_json("loc-user-c", "user", "user-c", "350 Fallback Street")
        ],
        "e911_location_prompts": [
            {
                "id": "prompt-1", "tenant_id": TENANT, "subject_kind": "user", "subject_id": "user-b",
                "reason": "reported_context_changed", "reported_context": "site-beta",
                "registered_location_id": "loc-user-b", "state": "pending",
                "created_at": 600, "updated_at": 600, "acknowledged_at": null, "resolved_location_id": null
            }
        ],
        "seq": 42
    })
    .to_string()
}

#[test]
fn legacy_store_migrates_into_one_registry_with_full_accounting() {
    let (addr, store_path) = start_with_store("cm30unified-migration", Some(legacy_store_json()));

    // Per-DID layer accounting: 3 records, history retained,
    // exactly one Current (for DID A), versions preserved.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/e911-locations?tenant={TENANT}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let items = items.as_array().unwrap();
    assert_eq!(items.len(), 3, "every legacy per-DID record migrated");
    let ids: Vec<&str> = items.iter().map(|l| l["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["loc-did-a1", "loc-did-a2", "loc-did-c1"]);
    let currents: Vec<&Value> = items.iter().filter(|l| l["status"] == "Current").collect();
    assert_eq!(currents.len(), 1);
    assert_eq!(currents[0]["id"], "loc-did-a2");
    assert_eq!(currents[0]["version"], 2);
    let old = items.iter().find(|l| l["id"] == "loc-did-a1").unwrap();
    assert_eq!(old["status"], "Superseded");
    assert_eq!(old["superseded_at"], 200);

    // Per-subject layer accounting: 3 records, shapes preserved
    // including the recorded-state-only verification stamps.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/e911-service-locations?tenant={TENANT}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let items = items.as_array().unwrap();
    assert_eq!(items.len(), 3, "every legacy per-subject record migrated");
    let ids: Vec<&str> = items.iter().map(|l| l["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["loc-user-a", "loc-user-b", "loc-user-c"]);
    assert_eq!(items[0]["ali_verification_performed"], false);
    assert_eq!(items[0]["verification_state"], "self_reported");
    assert_eq!(items[0]["routed"], false);

    // Audit + prompts: separate sections, carried untouched.
    let (status, audit) = request(&addr, "GET", &format!("/api/v1/e911-audit?tenant={TENANT}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let actions: Vec<&str> = audit.as_array().unwrap().iter().map(|a| a["action"].as_str().unwrap()).collect();
    assert_eq!(actions, vec!["registered", "superseded", "registered"]);
    let (status, prompts) = request(&addr, "GET", &format!("/api/v1/e911-location-prompts?tenant={TENANT}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(prompts.as_array().unwrap().len(), 1);
    assert_eq!(prompts[0]["id"], "prompt-1");
    assert_eq!(prompts[0]["state"], "pending");

    // The persisted store re-persisted in unified shape: one
    // registry section holding all 6 location records, and the
    // legacy sections are gone (load-time inputs only).
    let raw = std::fs::read_to_string(&store_path).unwrap();
    let persisted: Value = serde_json::from_str(&raw).unwrap();
    let registry = persisted["e911_registry"].as_array().unwrap();
    assert_eq!(registry.len(), 6, "one store, both layers: 3 per-DID + 3 per-subject");
    let did_count = registry.iter().filter(|r| r["subject_kind"] == "did").count();
    let user_count = registry.iter().filter(|r| r["subject_kind"] == "user").count();
    assert_eq!((did_count, user_count), (3, 3));
    assert!(persisted.get("e911_locations").is_none(), "the legacy per-DID section is never re-serialized");
    assert!(persisted.get("e911_service_locations").is_none(), "the legacy per-subject section is never re-serialized");
    // Other stores are untouched by the migration.
    assert_eq!(persisted["numbers"].as_array().unwrap().len(), 3);
    assert_eq!(persisted["seq"], 42);
    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn dispatchable_resolution_conflict_and_fallback_over_http() {
    let (addr, store_path) = start_with_store("cm30unified-resolution", Some(legacy_store_json()));

    // CONFLICT: DID A has a current per-DID record ("200
    // Current Did Street") and its assigned user-a has her own
    // record ("900 Subject Street"). The per-DID record wins.
    let (status, disp) = request(&addr, "GET", &format!("/api/v1/e911-dispatchable?tenant={TENANT}&did={DID_A_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(disp["dispatchable_address"], "200 Current Did Street, Springfield, IL 62701, US");
    assert_eq!(disp["location_id"], "loc-did-a2");
    assert_eq!(disp["resolution_source"], "per_did_record");
    assert_eq!(disp["assigned_user_id"], "user-a");
    assert_eq!(disp["emergency_routing_seam"], "partner_gated_not_wired");
    assert_eq!(disp["emergency_call_placed"], false);

    // FALLBACK: DID B has no per-DID record at all; its
    // assigned user-b's registered location answers.
    let (status, disp) = request(&addr, "GET", &format!("/api/v1/e911-dispatchable?tenant={TENANT}&did={DID_B_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(disp["dispatchable_address"], "300 Fallback Street, Springfield, IL 62701, US");
    assert_eq!(disp["location_id"], "loc-user-b");
    assert_eq!(disp["resolution_source"], "assigned_subject_record");
    assert_eq!(disp["assigned_user_id"], "user-b");
    assert_eq!(disp["user_id"], "user-b");
    assert_eq!(disp["emergency_call_placed"], false);
    // The shared Q-41 staleness derivation applies to the
    // fallback record too (registered at 500 in the fixture).
    let (status, disp) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-dispatchable?tenant={TENANT}&did={DID_B_Q}&at_unix={}", 500 + 91 * 86_400),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(disp["location_update_prompt"], true);

    // FALLBACK OVER HISTORY: DID C has only a superseded
    // per-DID record — history is not a current registration,
    // so user-c's record answers instead of the stale address.
    let (status, disp) = request(&addr, "GET", &format!("/api/v1/e911-dispatchable?tenant={TENANT}&did={DID_C_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(disp["dispatchable_address"], "350 Fallback Street, Springfield, IL 62701, US");
    assert_eq!(disp["resolution_source"], "assigned_subject_record");

    // An unknown DID with no assignment is still the typed 404.
    let (status, err) = request(&addr, "GET", &format!("/api/v1/e911-dispatchable?tenant={TENANT}&did=%2B19995550100"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(err["code"], "e911_location_not_found");

    // The per-subject emergency read model stays subject-exact
    // over the unified store: user-a's view is her own record,
    // with every honesty stamp intact.
    let (status, view) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-emergency-location?tenant={TENANT}&subject_kind=user&subject_id=user-a"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["registration_state"], "registered");
    assert_eq!(view["dispatchable_address"], "900 Subject Street, Springfield, IL 62701, US");
    assert_eq!(view["routing_seam"], "not_wired");
    assert_eq!(view["routed"], false);
    assert_eq!(view["emergency_call_placed"], false);
    assert_eq!(view["ali_submitted"], false);
    assert_eq!(view["location"]["ali_verification_performed"], false);
    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn unified_write_semantics_repinned_over_http() {
    let (addr, store_path) = start_with_store("cm30unified-writes", None);

    // Assignment chain for the fallback: DID B -> user-b.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({ "did": DID_B, "tenant": TENANT, "carrier": "Telnyx", "kind": "Voice", "assignee": "user-b" })),
    );
    assert_eq!(status, 201);

    // Per-subject write semantics: one location per subject,
    // a second create is the typed 409.
    let svc = json!({
        "tenant": TENANT, "subject_kind": "user", "subject_id": "user-b",
        "street_address": "300 Fallback Street", "city": "Springfield",
        "state": "IL", "postal_code": "62701", "country": "US"
    });
    let (status, loc) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc));
    assert_eq!(status, 201);
    assert_eq!(loc["ali_verification_performed"], false);
    let (status, err) = request(&addr, "POST", "/api/v1/e911-service-locations", Some(TOKEN), Some(&svc));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "subject_already_registered");

    // Before any per-DID record exists, the dispatchable read
    // for DID B resolves through the assignment fallback.
    let (status, disp) = request(&addr, "GET", &format!("/api/v1/e911-dispatchable?tenant={TENANT}&did={DID_B_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(disp["resolution_source"], "assigned_subject_record");

    // Per-DID write semantics over the same store: registering
    // supersedes, exactly one current, version increments,
    // and from then on the per-DID record wins the read.
    let did_body = json!({
        "tenant": TENANT, "did": DID_B, "user_id": "user-b",
        "street_address": "100 Did Street", "city": "Springfield",
        "state": "IL", "postal_code": "62701", "country": "US"
    });
    let (status, loc1) = request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&did_body));
    assert_eq!(status, 201);
    assert_eq!(loc1["version"], 1);
    let mut did_body2 = did_body.clone();
    did_body2["street_address"] = json!("200 Did Street");
    let (status, loc2) = request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&did_body2));
    assert_eq!(status, 201);
    assert_eq!(loc2["version"], 2);
    let (status, items) = request(&addr, "GET", &format!("/api/v1/e911-locations?tenant={TENANT}&did={DID_B_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 2, "superseded history retained in the unified store");
    let (status, disp) = request(&addr, "GET", &format!("/api/v1/e911-dispatchable?tenant={TENANT}&did={DID_B_Q}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(disp["dispatchable_address"], "200 Did Street, Springfield, IL 62701, US");
    assert_eq!(disp["resolution_source"], "per_did_record");

    // Subject-kind disjointness in the one store: a per-DID
    // record does not register its user as a subject. Register
    // a DID whose user_id is user-did-only, with no
    // per-subject record for that user.
    let did_only = json!({
        "tenant": TENANT, "did": DID_A, "user_id": "user-did-only",
        "street_address": "400 Did Only Street", "city": "Springfield",
        "state": "IL", "postal_code": "62701", "country": "US"
    });
    let (status, _) = request(&addr, "POST", "/api/v1/e911-locations", Some(TOKEN), Some(&did_only));
    assert_eq!(status, 201);
    // The emergency read model still surfaces user-did-only as
    // explicitly unregistered (subject-exact), and prompt
    // derivation still nags for a registered location.
    let (status, view) = request(
        &addr,
        "GET",
        &format!("/api/v1/e911-emergency-location?tenant={TENANT}&subject_kind=user&subject_id=user-did-only"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["registration_state"], "unregistered");
    assert_eq!(view["routed"], false);
    assert_eq!(view["emergency_call_placed"], false);
    assert_eq!(view["ali_submitted"], false);
    let (status, out) = request(
        &addr,
        "POST",
        "/api/v1/e911-location-prompts/derive",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "observations": [{ "subject_kind": "user", "subject_id": "user-did-only" }] })),
    );
    assert_eq!(status, 200);
    assert_eq!(out["created_count"], 1);
    assert_eq!(out["created"][0]["reason"], "no_registered_location");

    // No dual writes: everything above lives in the one
    // registry section of the persisted store.
    let raw = std::fs::read_to_string(&store_path).unwrap();
    let persisted: Value = serde_json::from_str(&raw).unwrap();
    assert!(persisted.get("e911_locations").is_none());
    assert!(persisted.get("e911_service_locations").is_none());
    let registry = persisted["e911_registry"].as_array().unwrap();
    assert_eq!(registry.len(), 4, "1 per-subject + 3 per-DID records (incl. superseded history), one store");
    let _ = std::fs::remove_file(&store_path);
}
