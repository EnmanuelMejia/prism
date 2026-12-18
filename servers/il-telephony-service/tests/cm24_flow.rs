//! Lane L-89 integration tests for `il-telephony-service`: CM-24
//! multi-site over in-process HTTP, in the `cm23_flow` style.
//! Spec row CM-24 as written: "**Multi-site**: multiple locations
//! with per-site attendants, queues, hours, and location-based
//! routing" — "Tenant model in the comms core: sites as a
//! scoping layer over CM-2/CM-5 configuration". The L-89 brief
//! widened assignment to CM-22 numbers and CM-23 port orders as
//! well (flagged in the lib header docs, not silently chosen).
//! Every assertion checks the honesty stamps:
//! `pbx_provisioning_seam` / `carrier_seam` / `routing_seam` are
//! "not_wired", attendant assignments carry
//! `existence: "not_verified_external_registry"`, and deleting a
//! site never deletes a resource.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane89-test-token";
const TENANT_A: &str = "interstitium-labs";
const TENANT_B: &str = "personal-family";
// Monday 2026-11-16 10:00 UTC (inside a Mon 09:00-17:00 window)
// and 22:00 UTC (outside it).
const MON_10AM: i64 = 1_794_823_200;
const MON_10PM: i64 = 1_794_866_400;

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

fn create_site(addr: &str, tenant: &str, name: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/sites",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant,
            "name": name,
            "code": "ORL",
            "address_line": "1 Synthetic Way",
            "city": "Testville",
            "region": "FL",
            "postal_code": "00000",
            "country": "US",
            "attendant_ref": "attendant-hq",
            "utc_offset_minutes": 0,
            "windows": [{ "weekday": 0, "start_min": 540, "end_min": 1020 }],
            "holidays": []
        })),
    )
}

fn create_queue(addr: &str, tenant: &str, name: &str, member: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/call-queues",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant,
            "name": name,
            "members": [{ "member_id": member, "address": "1001" }],
            "ring_strategy": "Simultaneous",
            "overflow": { "type": "Reject" }
        })),
    )
}

fn create_number(addr: &str, tenant: &str, did: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/numbers",
        Some(TOKEN),
        Some(&json!({
            "did": did,
            "tenant": tenant,
            "carrier": "Telnyx",
            "kind": "Voice"
        })),
    )
}

fn create_port_order(addr: &str, tenant: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/port-orders",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant,
            "direction": "port_in",
            "numbers": ["+14075550100"],
            "loa": { "signed": true }
        })),
    )
}

fn assign(addr: &str, tenant: &str, site_id: &str, kind: &str, r: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/sites/{site_id}/assignments"),
        Some(TOKEN),
        Some(&json!({ "tenant": tenant, "resource_kind": kind, "resource_ref": r })),
    )
}

fn get_site(addr: &str, tenant: &str, id: &str) -> (u16, Value) {
    request(addr, "GET", &format!("/api/v1/sites/{id}?tenant={tenant}"), Some(TOKEN), None)
}

fn site_view(addr: &str, tenant: &str, id: &str) -> (u16, Value) {
    request(addr, "GET", &format!("/api/v1/sites/{id}/view?tenant={tenant}"), Some(TOKEN), None)
}

#[test]
fn site_crud_and_hours_shape() {
    let (addr, _store) = start("cm24crud");
    let (status, site) = create_site(&addr, TENANT_A, "Orlando HQ");
    assert_eq!(status, 201);
    assert_eq!(site["name"], "Orlando HQ");
    assert_eq!(site["code"], "ORL");
    assert_eq!(site["city"], "Testville");
    assert_eq!(site["attendant_ref"], "attendant-hq");
    assert_eq!(site["attendant_registry"], "external_il_receptionist_service_ref_only");
    assert_eq!(site["pbx_provisioning_seam"], "not_wired");
    assert_eq!(site["carrier_seam"], "not_wired");
    assert_eq!(site["routing_seam"], "not_wired");
    let id = site["id"].as_str().unwrap().to_string();

    let (status, got) = get_site(&addr, TENANT_A, &id);
    assert_eq!(status, 200);
    assert_eq!(got["id"], id);

    let (status, list) = request(&addr, "GET", &format!("/api/v1/sites?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Update renames the site and changes its hours.
    let (status, updated) = request(
        &addr,
        "PUT",
        &format!("/api/v1/sites/{id}"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "name": "Orlando HQ West",
            "attendant_ref": "attendant-west",
            "utc_offset_minutes": -300, "windows": [], "holidays": ["2026-12-25"]
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(updated["name"], "Orlando HQ West");
    assert_eq!(updated["attendant_ref"], "attendant-west");
    assert_eq!(updated["holidays"], json!(["2026-12-25"]));
    assert_eq!(updated["id"], id);

    // Invalid sites are typed 400s.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/sites",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "  ", "windows": [{ "weekday": 9, "start_min": 10, "end_min": 5 }] })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_site");
    let details = err["details"].as_array().unwrap();
    assert!(details.iter().any(|d| d == "empty_name"));
    assert!(details.iter().any(|d| d == "bad_weekday"));
    assert!(details.iter().any(|d| d == "bad_window"));
}

#[test]
fn tenant_isolation_and_auth() {
    let (addr, _store) = start("cm24iso");
    let (_, site) = create_site(&addr, TENANT_A, "Orlando HQ");
    let id = site["id"].as_str().unwrap().to_string();
    // Tenant B cannot see, list, update, delete, or assign on A's site.
    let (status, _) = get_site(&addr, TENANT_B, &id);
    assert_eq!(status, 404);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/sites?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/sites/{id}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_B, "name": "Hijacked" })),
    );
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/sites/{id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, _) = site_view(&addr, TENANT_B, &id);
    assert_eq!(status, 404);
    let (status, err) = assign(&addr, TENANT_B, &id, "queue", "queue-1");
    assert_eq!(status, 404);
    assert_eq!(err["code"], "site_not_found");
    // A's site is untouched.
    let (_, after) = get_site(&addr, TENANT_A, &id);
    assert_eq!(after["name"], "Orlando HQ");
    // No token / bad token are refused.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/sites/{id}?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "POST", "/api/v1/sites", Some("wrong-token"), Some(&json!({
        "tenant": TENANT_A, "name": "Nope"
    })));
    assert_eq!(status, 401);
}

#[test]
fn assignment_by_reference_and_typed_errors() {
    let (addr, _store) = start("cm24assign");
    let (_, site) = create_site(&addr, TENANT_A, "Orlando HQ");
    let site_id = site["id"].as_str().unwrap().to_string();
    // Existing resources in their home stores.
    let (status, queue) = create_queue(&addr, TENANT_A, "Support", "user-enmanuel");
    assert_eq!(status, 201);
    let queue_id = queue["id"].as_str().unwrap().to_string();
    let (status, _) = create_number(&addr, TENANT_A, "+14075550111");
    assert_eq!(status, 201);
    let (status, order) = create_port_order(&addr, TENANT_A);
    assert_eq!(status, 201);
    let order_id = order["id"].as_str().unwrap().to_string();
    // A user known via a CM-3 answering rule.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/answering-rules",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "user_id": "user-lahiri", "name": "Lahiri rule",
            "caller_match": { "type": "Any" },
            "action": { "type": "Reject" }
        })),
    );
    assert_eq!(status, 201);
    // An extension known via CM-10 reported state.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/extension-states",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "extension": "1007", "state": "Idle" })),
    );
    assert_eq!(status, 200); // CM-10 reported-state upsert returns 200.

    // Each kind assigns by reference, verified in the tenant store.
    for (kind, r) in [
        ("queue", queue_id.as_str()),
        ("number", "+14075550111"),
        ("port_order", order_id.as_str()),
        ("user", "user-lahiri"),
        ("user", "user-enmanuel"), // queue member is also a known user
        ("extension", "1007"),
    ] {
        let (status, a) = assign(&addr, TENANT_A, &site_id, kind, r);
        assert_eq!(status, 201, "{kind} {r}: {a}");
        assert_eq!(a["resource_kind"], kind);
        assert_eq!(a["resource_ref"], r);
        assert_eq!(a["site_id"], site_id);
        assert_eq!(a["existence"], "verified_in_tenant_store");
        assert_eq!(a["carrier_seam"], "not_wired");
    }
    // Attendants are CM-2 records in another service: by reference
    // only, existence honestly NOT verified here.
    let (status, a) = assign(&addr, TENANT_A, &site_id, "attendant", "attendant-hq");
    assert_eq!(status, 201);
    assert_eq!(a["existence"], "not_verified_external_registry");

    // Duplicate assignment is a typed 409.
    let (status, err) = assign(&addr, TENANT_A, &site_id, "queue", &queue_id);
    assert_eq!(status, 409);
    assert_eq!(err["code"], "already_assigned");
    // Nonexistent resources are typed 404s, per kind.
    for (kind, r) in [
        ("queue", "queue-999"),
        ("number", "+19999999999"),
        ("port_order", "port-999"),
        ("user", "user-ghost"),
        ("extension", "9999"),
    ] {
        let (status, err) = assign(&addr, TENANT_A, &site_id, kind, r);
        assert_eq!(status, 404, "{kind}");
        assert_eq!(err["code"], "resource_not_found", "{kind}");
    }
    // Another tenant's queue is nonexistent as far as A is told.
    let (status, bqueue) = create_queue(&addr, TENANT_B, "B queue", "user-b");
    assert_eq!(status, 201);
    let b_queue_id = bqueue["id"].as_str().unwrap().to_string();
    let (status, err) = assign(&addr, TENANT_A, &site_id, "queue", &b_queue_id);
    assert_eq!(status, 404);
    assert_eq!(err["code"], "resource_not_found");
    // Unknown kind / missing site are typed too.
    let (status, err) = assign(&addr, TENANT_A, &site_id, "carrier-pigeon", "x");
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_resource_kind");
    let (status, err) = assign(&addr, TENANT_A, "site-999", "queue", &queue_id);
    assert_eq!(status, 404);
    assert_eq!(err["code"], "site_not_found");
}

#[test]
fn site_scoped_listing_correctness() {
    let (addr, _store) = start("cm24scope");
    let (_, s1) = create_site(&addr, TENANT_A, "Site One");
    let s1 = s1["id"].as_str().unwrap().to_string();
    let (_, s2) = create_site(&addr, TENANT_A, "Site Two");
    let s2 = s2["id"].as_str().unwrap().to_string();
    let (_, q1) = create_queue(&addr, TENANT_A, "Q1", "user-a");
    let q1 = q1["id"].as_str().unwrap().to_string();
    let (_, q2) = create_queue(&addr, TENANT_A, "Q2", "user-b");
    let q2 = q2["id"].as_str().unwrap().to_string();
    assert_eq!(create_number(&addr, TENANT_A, "+14075550222").0, 201);
    assert_eq!(assign(&addr, TENANT_A, &s1, "queue", &q1).0, 201);
    assert_eq!(assign(&addr, TENANT_A, &s1, "number", "+14075550222").0, 201);
    assert_eq!(assign(&addr, TENANT_A, &s2, "queue", &q2).0, 201);

    // Site One's view holds only its own resources, resolved.
    let (status, view) = site_view(&addr, TENANT_A, &s1);
    assert_eq!(status, 200);
    assert_eq!(view["assignment_count"], 2);
    assert_eq!(view["resources"]["queues"].as_array().unwrap().len(), 1);
    assert_eq!(view["resources"]["queues"][0]["id"], q1);
    assert_eq!(view["resources"]["numbers"].as_array().unwrap().len(), 1);
    assert_eq!(view["resources"]["numbers"][0]["did"], "+14075550222");
    assert_eq!(view["resources"]["port_orders"].as_array().unwrap().len(), 0);
    // Site Two's view does not leak Site One's.
    let (_, view2) = site_view(&addr, TENANT_A, &s2);
    assert_eq!(view2["assignment_count"], 1);
    assert_eq!(view2["resources"]["queues"][0]["id"], q2);
    assert_eq!(view2["resources"]["numbers"].as_array().unwrap().len(), 0);

    // Assignment listing, with kind filter.
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/sites/{s1}/assignments?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 2);
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/sites/{s1}/assignments?tenant={TENANT_A}&resource_kind=queue"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert_eq!(items[0]["resource_ref"], q1);

    // Reverse query: which sites is q1 scoped to?
    let (status, rev) = request(
        &addr,
        "GET",
        &format!("/api/v1/site-assignments?tenant={TENANT_A}&resource_kind=queue&resource_ref={q1}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rev["site_ids"], json!([s1]));
    assert_eq!(rev["assignments"].as_array().unwrap().len(), 1);
    // And q2 only to Site Two — no cross-contamination.
    let (_, rev) = request(
        &addr,
        "GET",
        &format!("/api/v1/site-assignments?tenant={TENANT_A}&resource_kind=queue&resource_ref={q2}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(rev["site_ids"], json!([s2]));
}

#[test]
fn unassignment_removes_only_the_link() {
    let (addr, _store) = start("cm24unassign");
    let (_, site) = create_site(&addr, TENANT_A, "Orlando HQ");
    let site_id = site["id"].as_str().unwrap().to_string();
    let (_, queue) = create_queue(&addr, TENANT_A, "Support", "user-a");
    let queue_id = queue["id"].as_str().unwrap().to_string();
    let (_, a) = assign(&addr, TENANT_A, &site_id, "queue", &queue_id);
    let assignment_id = a["id"].as_str().unwrap().to_string();

    let (status, del) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/sites/{site_id}/assignments/{assignment_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(del["resources_deleted"], 0);
    // The link is gone from the view; the queue is untouched.
    let (_, view) = site_view(&addr, TENANT_A, &site_id);
    assert_eq!(view["assignment_count"], 0);
    let (status, q) = request(
        &addr,
        "GET",
        &format!("/api/v1/call-queues/{queue_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(q["name"], "Support");
    // Unassigning again is a typed 404; re-assignment works.
    let (status, err) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/sites/{site_id}/assignments/{assignment_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(err["code"], "assignment_not_found");
    assert_eq!(assign(&addr, TENANT_A, &site_id, "queue", &queue_id).0, 201);
}

#[test]
fn deleting_a_site_never_deletes_resources() {
    let (addr, _store) = start("cm24delete");
    let (_, site) = create_site(&addr, TENANT_A, "Orlando HQ");
    let site_id = site["id"].as_str().unwrap().to_string();
    let (_, queue) = create_queue(&addr, TENANT_A, "Support", "user-a");
    let queue_id = queue["id"].as_str().unwrap().to_string();
    assert_eq!(create_number(&addr, TENANT_A, "+14075550333").0, 201);
    let (_, order) = create_port_order(&addr, TENANT_A);
    let order_id = order["id"].as_str().unwrap().to_string();
    assert_eq!(assign(&addr, TENANT_A, &site_id, "queue", &queue_id).0, 201);
    assert_eq!(assign(&addr, TENANT_A, &site_id, "number", "+14075550333").0, 201);
    assert_eq!(assign(&addr, TENANT_A, &site_id, "port_order", &order_id).0, 201);

    let (status, del) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/sites/{site_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(del["removed_assignments"], 3);
    assert_eq!(del["resources_deleted"], 0);
    // The site is gone...
    let (status, _) = get_site(&addr, TENANT_A, &site_id);
    assert_eq!(status, 404);
    // ...and every resource survives, readable in its home store.
    let (status, q) = request(
        &addr,
        "GET",
        &format!("/api/v1/call-queues/{queue_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(q["id"], queue_id);
    let (status, numbers) = request(
        &addr,
        "GET",
        &format!("/api/v1/numbers?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert!(numbers.as_array().unwrap().iter().any(|n| n["did"] == "+14075550333"));
    let (status, o) = request(
        &addr,
        "GET",
        &format!("/api/v1/port-orders/{order_id}?tenant={TENANT_A}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(o["id"], order_id);
    // Reverse query confirms no dangling assignments remain.
    let (_, rev) = request(
        &addr,
        "GET",
        &format!("/api/v1/site-assignments?tenant={TENANT_A}&resource_kind=queue&resource_ref={queue_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(rev["site_ids"], json!([]));
}

#[test]
fn route_lookup_is_a_decision_not_routing() {
    let (addr, _store) = start("cm24route");
    let (_, site) = create_site(&addr, TENANT_A, "Orlando HQ");
    let site_id = site["id"].as_str().unwrap().to_string();
    assert_eq!(create_number(&addr, TENANT_A, "+14075550444").0, 201);
    assert_eq!(assign(&addr, TENANT_A, &site_id, "number", "+14075550444").0, 201);

    // Inside the site's Mon 09:00-17:00 UTC window: open.
    let (status, look) = request(
        &addr,
        "GET",
        &format!("/api/v1/sites/route-lookup?tenant={TENANT_A}&number=%2B14075550444&at={MON_10AM}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(look["found"], true);
    assert_eq!(look["site_id"], site_id);
    assert_eq!(look["attendant_ref"], "attendant-hq");
    assert_eq!(look["site_open"], true);
    assert_eq!(look["decision"], "data_only_no_routing_executed");
    assert_eq!(look["routing_seam"], "not_wired");
    // Outside the window: closed, same site.
    let (status, look) = request(
        &addr,
        "GET",
        &format!("/api/v1/sites/route-lookup?tenant={TENANT_A}&number=%2B14075550444&at={MON_10PM}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(look["site_open"], false);
    // An unassigned number and another tenant's view are typed 404s.
    let (status, err) = request(
        &addr,
        "GET",
        &format!("/api/v1/sites/route-lookup?tenant={TENANT_A}&number=%2B19999999999&at={MON_10AM}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(err["code"], "site_not_found_for_number");
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/sites/route-lookup?tenant={TENANT_B}&number=%2B14075550444&at={MON_10AM}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
}
