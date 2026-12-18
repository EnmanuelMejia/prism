//! Lane L-95 integration tests for `il-telephony-service`: CM-28
//! integrations model over in-process HTTP, in the `cm27_flow`
//! style. Spec row CM-28 as written: "**Integrations model**:
//! public developer platform (REST APIs, webhooks, embeddable
//! widgets) + an app-directory model over it — the gallery
//! structure (500+ integrations in the reference) applied to
//! the suite; CRM-class connectors (Salesforce/HubSpot class)
//! built on it" — "Suite platform APIs from the comms services;
//! connector claims follow Q-37 (built + verified, never
//! listed-as-integrated)." Q-37 as written: "a connector counts
//! as integrated only when it is built and verified against
//! the third party's sandbox/production API." Every assertion
//! checks the honesty core: an entry reaches `verified` ONLY
//! from `built` + recorded verification evidence, webhook
//! events are stamped not-delivered, and credential payloads
//! never carry the supplied reference value.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane95-test-token";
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

fn create_app(addr: &str, tenant: &str, name: &str, kind: &str, category: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/integration-apps",
        Some(TOKEN),
        Some(&json!({
            "tenant": tenant, "name": name, "kind": kind, "category": category,
            "capabilities": ["sync_contacts", "log_calls"]
        })),
    )
}

fn transition(addr: &str, tenant: &str, id: &str, target: &str, evidence: Option<&str>) -> (u16, Value) {
    let mut body = json!({ "tenant": tenant, "target_state": target });
    if let Some(e) = evidence {
        body["verification_evidence"] = json!(e);
    }
    request(addr, "POST", &format!("/api/v1/integration-apps/{id}/transition"), Some(TOKEN), Some(&body))
}

#[test]
fn directory_crud_and_q37_gate() {
    let (addr, _store) = start("cm28gate");
    // Creation is draft-only, and never listed as integrated.
    let (status, app) = create_app(&addr, TENANT_A, "CRM Connector", "connector", "crm");
    assert_eq!(status, 201);
    assert_eq!(app["verification_state"], "draft");
    assert_eq!(app["listed_as_integrated"], false);
    assert_eq!(app["claims_rule"], "Q-37");
    assert_eq!(app["category"], "crm");
    let app_id = app["id"].as_str().unwrap().to_string();

    // Creating directly in verified is a typed refusal.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/integration-apps",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "name": "Sneaky", "kind": "connector", "category": "crm",
            "capabilities": ["x"], "verification_state": "verified",
            "verification_evidence": "trust me"
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_initial_state");

    // Q-37 PIN: a draft cannot be verified, even WITH evidence
    // (built AND verified — draft is not built).
    let (status, err) = transition(&addr, TENANT_A, &app_id, "verified", Some("sandbox run 1"));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "integration_not_built");

    // Draft -> built.
    let (status, app) = transition(&addr, TENANT_A, &app_id, "built", None);
    assert_eq!(status, 200);
    assert_eq!(app["verification_state"], "built");
    assert_eq!(app["listed_as_integrated"], false);

    // Q-37 PIN: built without recorded evidence cannot verify.
    let (status, err) = transition(&addr, TENANT_A, &app_id, "verified", None);
    assert_eq!(status, 409);
    assert_eq!(err["code"], "verification_evidence_required");
    let (status, err) = transition(&addr, TENANT_A, &app_id, "verified", Some("   "));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "verification_evidence_required");

    // Built + recorded evidence -> verified, listed.
    let (status, app) = transition(
        &addr,
        TENANT_A,
        &app_id,
        "verified",
        Some("sandbox + production API verification, run 42"),
    );
    assert_eq!(status, 200);
    assert_eq!(app["verification_state"], "verified");
    assert_eq!(app["listed_as_integrated"], true);
    assert_eq!(app["verification_evidence"], "sandbox + production API verification, run 42");
    assert!(app["verified_at"].is_number());

    // The directory read shows the honest state + counts.
    let (status, dir) = request(&addr, "GET", &format!("/api/v1/app-directory?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(dir["claims_rule"], "Q-37");
    assert_eq!(dir["counts"]["total"], 1);
    assert_eq!(dir["counts"]["verified"], 1);
    assert_eq!(dir["counts"]["listed_as_integrated"], 1);
    assert_eq!(dir["entries"][0]["verification_state"], "verified");

    // An update edits listing data but cannot move the state.
    let (status, updated) = request(
        &addr,
        "PUT",
        &format!("/api/v1/integration-apps/{app_id}"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "name": "CRM Connector v2", "kind": "connector",
            "category": "crm", "capabilities": ["sync_contacts"]
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(updated["name"], "CRM Connector v2");
    assert_eq!(updated["verification_state"], "verified");
    assert_eq!(updated["listed_as_integrated"], true);

    // Downgrade drops the listing flag immediately.
    let (status, app) = transition(&addr, TENANT_A, &app_id, "built", None);
    assert_eq!(status, 200);
    assert_eq!(app["listed_as_integrated"], false);
    assert!(app["verified_at"].is_null());

    // Delete removes the entry.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/integration-apps/{app_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/integration-apps/{app_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
}

#[test]
fn tenant_isolation_and_auth() {
    let (addr, _store) = start("cm28iso");
    let (_, app) = create_app(&addr, TENANT_A, "A App", "connector", "crm");
    let app_id = app["id"].as_str().unwrap().to_string();
    // Tenant B sees an empty directory/list and 404s on A's id.
    let (status, dir) = request(&addr, "GET", &format!("/api/v1/app-directory?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(dir["counts"]["total"], 0);
    let (status, items) = request(&addr, "GET", &format!("/api/v1/integration-apps?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/integration-apps/{app_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, err) = transition(&addr, TENANT_B, &app_id, "built", None);
    assert_eq!(status, 404);
    assert_eq!(err["code"], "integration_app_not_found");
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/integration-apps/{app_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    // Missing tenant is a typed 400; no/bad token is 401.
    let (status, err) = request(&addr, "GET", "/api/v1/app-directory", Some(TOKEN), None);
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_request");
    let (status, _) = request(&addr, "GET", &format!("/api/v1/integration-apps?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "POST", "/api/v1/integration-apps", Some("wrong"), Some(&json!({
        "tenant": TENANT_A, "name": "x", "kind": "connector", "category": "crm", "capabilities": ["x"]
    })));
    assert_eq!(status, 401);
}

#[test]
fn vocabulary_enforcement() {
    let (addr, _store) = start("cm28vocab");
    // Unknown kind / category / empty capabilities are refused.
    let (status, err) = create_app(&addr, TENANT_A, "Bad", "carrier", "crm");
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_integration_app");
    assert!(err["details"].as_array().unwrap().iter().any(|d| d == "bad_kind"));
    let (status, err) = create_app(&addr, TENANT_A, "Bad", "connector", "carrier-pigeons");
    assert_eq!(status, 400);
    assert!(err["details"].as_array().unwrap().iter().any(|d| d == "bad_category"));
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/integration-apps",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Bad", "kind": "connector", "category": "crm", "capabilities": [] })),
    );
    assert_eq!(status, 400);
    assert!(err["details"].as_array().unwrap().iter().any(|d| d == "empty_capabilities"));
    // Aliases normalize: api-client kind, e-commerce category.
    let (status, app) = create_app(&addr, TENANT_A, "Shop", "api-client", "e-commerce");
    assert_eq!(status, 201);
    assert_eq!(app["kind"], "api_client");
    assert_eq!(app["category"], "ecommerce");
    // Unknown transition target is a typed 400.
    let app_id = app["id"].as_str().unwrap().to_string();
    let (status, err) = transition(&addr, TENANT_A, &app_id, "live", None);
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_verification_state");
    // State filter on the list works.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/integration-apps?tenant={TENANT_A}&state=draft"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
    let (status, items) = request(&addr, "GET", &format!("/api/v1/integration-apps?tenant={TENANT_A}&state=verified"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
}

#[test]
fn credential_records_never_return_secret_material() {
    let (addr, _store) = start("cm28cred");
    let (_, app) = create_app(&addr, TENANT_A, "CRM Connector", "connector", "crm");
    let app_id = app["id"].as_str().unwrap().to_string();
    let reference = "vault-handle-do-not-leak-987";
    let (status, cred) = request(
        &addr,
        "POST",
        &format!("/api/v1/integration-apps/{app_id}/credentials"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "label": "primary",
            "credential_ref": reference,
            "scopes": ["calls.read", "queues.read"],
            "rate_limit_per_minute": 120
        })),
    );
    assert_eq!(status, 201);
    // The supplied reference value appears NOWHERE in the payload.
    assert!(!cred.to_string().contains(reference));
    assert!(cred["credential_ref_hash"].as_str().unwrap().len() > 20);
    assert_eq!(cred["credential_storage"], "sha256_hash_of_reference_only");
    assert_eq!(cred["secret_material"], "never_generated_never_stored_never_returned");
    assert_eq!(cred["scopes"], json!(["calls.read", "queues.read"]));
    assert_eq!(cred["rate_limit"]["per_minute"], 120);
    assert_eq!(cred["rate_limit"]["enforcement_seam"], "not_wired");
    let cred_id = cred["id"].as_str().unwrap().to_string();

    // List + get agree, still leak-free; tenant B sees nothing.
    let (status, items) = request(&addr, "GET", &format!("/api/v1/integration-credentials?tenant={TENANT_A}&app_id={app_id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert!(!items.to_string().contains(reference));
    let (status, _) = request(&addr, "GET", &format!("/api/v1/integration-credentials/{cred_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);

    // Scope vocabulary is closed; bad rate limit is refused;
    // a credential for a nonexistent app is a 404.
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/integration-apps/{app_id}/credentials"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "label": "x", "credential_ref": "r", "scopes": ["admin.everything"] })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_scope");
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/integration-apps/{app_id}/credentials"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "label": "x", "credential_ref": "r", "rate_limit_per_minute": 0 })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_rate_limit");
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/integration-apps/app-999/credentials",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "label": "x", "credential_ref": "r" })),
    );
    assert_eq!(status, 404);
    assert_eq!(err["code"], "integration_app_not_found");

    // Deleting the app cascades to its credential records.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/integration-apps/{app_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, items) = request(&addr, "GET", &format!("/api/v1/integration-credentials?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
}

#[test]
fn webhook_subscriptions_and_event_generation_not_delivered() {
    let (addr, _store) = start("cm28hook");
    // Seed real stored state: an anchored call + a queue entry.
    let (status, call) = request(
        &addr,
        "POST",
        "/api/v1/anchored-calls",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "caller": "+14075550100", "callee": "1001",
            "endpoint": "1001", "address": "1001", "state": "active"
        })),
    );
    assert_eq!(status, 201);
    let call_id = call["id"].as_str().unwrap().to_string();
    let (status, queue) = request(
        &addr,
        "POST",
        "/api/v1/call-queues",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "name": "Support",
            "members": [{ "member_id": "user-a", "address": "1001" }],
            "ring_strategy": "Simultaneous", "average_handle_time_secs": 120,
            "overflow": { "type": "Reject" }
        })),
    );
    assert_eq!(status, 201);
    let qid = queue["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/call-queues/{qid}/entries"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "caller": "caller-1" })),
    );
    assert_eq!(status, 201);

    // Subscription CRUD with the closed event vocabulary.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/webhook-subscriptions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "target_url": "https://example.invalid/h", "event_kinds": ["sms.delivered"] })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_event_kind");
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/webhook-subscriptions",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "target_url": "ftp://example.invalid/h", "event_kinds": ["call.recorded"] })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_target_url");
    let (status, sub) = request(
        &addr,
        "POST",
        "/api/v1/webhook-subscriptions",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "target_url": "https://example.invalid/hook",
            "event_kinds": ["call.recorded", "queue.entry_recorded"]
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(sub["delivery_seam"], "not_wired");
    assert_eq!(sub["delivery_state"], "not_delivered");
    let sub_id = sub["id"].as_str().unwrap().to_string();

    // Generation derives events from the stored call + entry,
    // each stamped not-delivered; no outbound HTTP happens.
    let (status, gen) = request(&addr, "POST", "/api/v1/webhook-events/generate", Some(TOKEN), Some(&json!({ "tenant": TENANT_A })));
    assert_eq!(status, 200);
    assert_eq!(gen["created_count"], 2);
    assert_eq!(gen["delivery_state"], "not_delivered");
    let kinds: Vec<&str> = gen["created"].as_array().unwrap().iter().map(|e| e["event_kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"call.recorded"));
    assert!(kinds.contains(&"queue.entry_recorded"));
    let call_ev = gen["created"].as_array().unwrap().iter().find(|e| e["event_kind"] == "call.recorded").unwrap();
    assert_eq!(call_ev["source_id"], call_id);
    assert_eq!(call_ev["delivery_seam"], "not_wired");
    assert_eq!(call_ev["delivery_state"], "not_delivered");
    assert_eq!(call_ev["target_url"], "https://example.invalid/hook");
    // Re-generation is idempotent.
    let (status, gen) = request(&addr, "POST", "/api/v1/webhook-events/generate", Some(TOKEN), Some(&json!({ "tenant": TENANT_A })));
    assert_eq!(status, 200);
    assert_eq!(gen["created_count"], 0);
    assert_eq!(gen["existing_count"], 2);

    // List/get are tenant-scoped.
    let (status, events) = request(&addr, "GET", &format!("/api/v1/webhook-events?tenant={TENANT_A}&subscription_id={sub_id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(events.as_array().unwrap().len(), 2);
    let (status, events) = request(&addr, "GET", &format!("/api/v1/webhook-events?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(events.as_array().unwrap().len(), 0);
    let (status, gen) = request(&addr, "POST", "/api/v1/webhook-events/generate", Some(TOKEN), Some(&json!({ "tenant": TENANT_B })));
    assert_eq!(status, 200);
    assert_eq!(gen["created_count"], 0);

    // Subscription update + delete.
    let (status, sub) = request(
        &addr,
        "PUT",
        &format!("/api/v1/webhook-subscriptions/{sub_id}"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "target_url": "https://example.invalid/hook2",
            "event_kinds": ["call.recorded"], "active": false
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(sub["active"], false);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/webhook-subscriptions/{sub_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/webhook-subscriptions/{sub_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
}

#[test]
fn widget_configs_require_a_widget_app_and_emit_nothing() {
    let (addr, _store) = start("cm28widget");
    let (_, connector) = create_app(&addr, TENANT_A, "CRM Connector", "connector", "crm");
    let connector_id = connector["id"].as_str().unwrap().to_string();
    // A config on a non-widget entry is a typed 409.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/widget-configs",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "app_id": connector_id, "placement": "call_popover", "config": {} })),
    );
    assert_eq!(status, 409);
    assert_eq!(err["code"], "widget_app_required");

    let (_, widget) = create_app(&addr, TENANT_A, "Call Widget", "widget", "communications");
    let widget_id = widget["id"].as_str().unwrap().to_string();
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/widget-configs",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "app_id": widget_id, "placement": "popup", "config": {} })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_placement");
    let (status, cfg) = request(
        &addr,
        "POST",
        "/api/v1/widget-configs",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "app_id": widget_id, "placement": "call-popover",
            "config": { "show_caller_crm": true, "height_px": 320 }
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(cfg["placement"], "call_popover");
    assert_eq!(cfg["config"]["height_px"], 320);
    // Configuration records only: no UI, no JS, rendering seam open.
    assert_eq!(cfg["js_emitted"], false);
    assert_eq!(cfg["ui_emitted"], false);
    assert_eq!(cfg["rendering_seam"], "not_wired");
    let cfg_id = cfg["id"].as_str().unwrap().to_string();

    let (status, items) = request(&addr, "GET", &format!("/api/v1/widget-configs?tenant={TENANT_A}&app_id={widget_id}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/widget-configs/{cfg_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, cfg) = request(
        &addr,
        "PUT",
        &format!("/api/v1/widget-configs/{cfg_id}"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "app_id": widget_id, "placement": "queue_wallboard",
            "config": { "refresh_secs": 30 }, "enabled": false
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(cfg["placement"], "queue_wallboard");
    assert_eq!(cfg["enabled"], false);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/widget-configs/{cfg_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
}
