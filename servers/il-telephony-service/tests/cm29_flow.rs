//! Lane L-96 integration tests for `il-telephony-service`: CM-29
//! security + compliance posture over in-process HTTP, in the
//! `cm28_flow` style. Spec row CM-29 as written: "**Security +
//! compliance posture**: SSO/MFA sign-in, TLS/SRTP encrypted
//! call transport between endpoints and core, audit logs on
//! admin + call-flow changes, retention policies over
//! recordings/messages/transcripts" — "Suite identity (G-O1
//! E-6 SSO) + comms-core transport security; audit into the
//! org activity log (E-9); retention per E-14." Every assertion
//! checks the honesty bounds: audit records are appended by
//! real mutations and cannot be mutated through the API,
//! retention evaluation is a dry run that deletes nothing,
//! and posture records never claim a call was encrypted or
//! that SSO/MFA is implemented in this service.

use il_telephony_service::{serve, ServiceAuth, TelephonyConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane96-test-token";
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

fn audit_entries(addr: &str, tenant: &str) -> Vec<Value> {
    let (status, body) = request(addr, "GET", &format!("/api/v1/audit-log?tenant={tenant}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    body["entries"].as_array().unwrap().clone()
}

fn queue_body(tenant: &str, name: &str, max_wait: u64) -> Value {
    json!({
        "tenant": tenant, "name": name,
        "members": [{ "member_id": "user-a", "address": "1001" }],
        "ring_strategy": "Simultaneous", "average_handle_time_secs": 120,
        "max_wait_secs": max_wait,
        "overflow": { "type": "Reject" }
    })
}

#[test]
fn audit_appended_on_queue_create_update_delete() {
    let (addr, _store) = start("cm29queue");
    let (status, queue) = request(&addr, "POST", "/api/v1/call-queues", Some(TOKEN), Some(&queue_body(TENANT_A, "Support", 60)));
    assert_eq!(status, 201);
    let qid = queue["id"].as_str().unwrap().to_string();

    let entries = audit_entries(&addr, TENANT_A);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e["action"], "created");
    assert_eq!(e["resource_kind"], "call_queue");
    assert_eq!(e["resource_id"], qid);
    assert_eq!(e["actor"], "service-token");
    assert_eq!(e["tenant_id"], TENANT_A);
    assert_eq!(e["immutable"], true);
    assert_eq!(e["org_activity_log_seam"], "not_wired");
    assert_eq!(e["org_activity_log_ref"], "E-9");
    assert!(e["after"]["name"] == "Support");
    assert!(e["before"].is_null());
    assert!(e["created_at"].is_number());
    assert!(e["summary"].as_str().unwrap().contains("created call_queue"));

    // Update appends a second entry with before/after + the
    // changed field derived from the pair.
    let (status, _) = request(&addr, "PUT", &format!("/api/v1/call-queues/{qid}"), Some(TOKEN), Some(&queue_body(TENANT_A, "Support", 90)));
    assert_eq!(status, 200);
    let entries = audit_entries(&addr, TENANT_A);
    assert_eq!(entries.len(), 2);
    let e = &entries[1];
    assert_eq!(e["action"], "updated");
    assert_eq!(e["before"]["max_wait_secs"], 60);
    assert_eq!(e["after"]["max_wait_secs"], 90);
    assert!(e["changed_fields"].as_array().unwrap().iter().any(|f| f == "max_wait_secs"));

    // Delete appends a third; the resource filter narrows reads.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/call-queues/{qid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/audit-log?tenant={TENANT_A}&resource_kind=call_queue&action=deleted"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["entries"].as_array().unwrap().len(), 1);
    assert_eq!(body["entries"][0]["action"], "deleted");
    assert!(body["entries"][0]["after"].is_null());
    assert_eq!(audit_entries(&addr, TENANT_A).len(), 3);
}

#[test]
fn audit_covers_policies_sites_ports_monitoring_integrations() {
    let (addr, _store) = start("cm29cover");
    // Recording policy (CM-8 family).
    let (status, policy) = request(
        &addr,
        "POST",
        "/api/v1/recording-policies",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "scope_kind": "did", "scope_id": "+14075550100",
            "did": "+14075550100", "mode": "always", "consent_announcement": true,
            "retention_days": 90, "storage_class": "garage-standard"
        })),
    );
    assert_eq!(status, 201);
    let pid = policy["id"].as_str().unwrap().to_string();
    // Site (CM-24).
    let (status, site) = request(
        &addr,
        "POST",
        "/api/v1/sites",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "HQ", "code": "ORL" })),
    );
    assert_eq!(status, 201);
    let sid = site["id"].as_str().unwrap().to_string();
    // Port order (CM-23).
    let (status, order) = request(
        &addr,
        "POST",
        "/api/v1/port-orders",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "direction": "port_in", "numbers": ["+14075550100"] })),
    );
    assert_eq!(status, 201);
    let oid = order["id"].as_str().unwrap().to_string();
    // Monitoring policy (CM-27).
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/monitoring-policies",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "monitor_enabled": true, "allowed_supervisors": ["sup-1"] })),
    );
    assert_eq!(status, 201);
    // Integration app (CM-28).
    let (status, app) = request(
        &addr,
        "POST",
        "/api/v1/integration-apps",
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT_A, "name": "CRM Connector", "kind": "connector",
            "category": "crm", "capabilities": ["sync_contacts"]
        })),
    );
    assert_eq!(status, 201);
    let aid = app["id"].as_str().unwrap().to_string();

    let entries = audit_entries(&addr, TENANT_A);
    let kinds: Vec<(&str, &str, &str)> = entries
        .iter()
        .map(|e| (
            e["resource_kind"].as_str().unwrap(),
            e["resource_id"].as_str().unwrap(),
            e["action"].as_str().unwrap(),
        ))
        .collect();
    assert!(kinds.contains(&("recording_policy", pid.as_str(), "created")), "{kinds:?}");
    assert!(kinds.contains(&("site", sid.as_str(), "created")), "{kinds:?}");
    assert!(kinds.contains(&("port_order", oid.as_str(), "created")), "{kinds:?}");
    assert!(kinds.contains(&("monitoring_policy", TENANT_A, "upserted")), "{kinds:?}");
    assert!(kinds.contains(&("integration_app", aid.as_str(), "created")), "{kinds:?}");
}

#[test]
fn audit_log_is_immutable_through_the_api() {
    let (addr, _store) = start("cm29immut");
    let (status, _queue) = request(&addr, "POST", "/api/v1/call-queues", Some(TOKEN), Some(&queue_body(TENANT_A, "Support", 60)));
    assert_eq!(status, 201);
    let entries = audit_entries(&addr, TENANT_A);
    let audit_id = entries[0]["id"].as_str().unwrap().to_string();

    // No mutation endpoints exist for audit records: every
    // write verb on the audit surface is a typed 404.
    for (method, path) in [
        ("PUT", format!("/api/v1/audit-log/{audit_id}")),
        ("DELETE", format!("/api/v1/audit-log/{audit_id}?tenant={TENANT_A}")),
        ("POST", "/api/v1/audit-log".to_string()),
    ] {
        let (status, err) = request(&addr, method, &path, Some(TOKEN), Some(&json!({ "tenant": TENANT_A })));
        assert_eq!(status, 404, "{method} {path}");
        assert_eq!(err["code"], "not_found");
    }
    // The record is still there, unchanged, via the read surface.
    let (status, rec) = request(&addr, "GET", &format!("/api/v1/audit-log/{audit_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(rec["action"], "created");
    assert_eq!(rec["immutable"], true);
    assert_eq!(audit_entries(&addr, TENANT_A).len(), 1);
}

#[test]
fn audit_tenant_isolation_and_auth() {
    let (addr, _store) = start("cm29iso");
    let (status, _) = request(&addr, "POST", "/api/v1/call-queues", Some(TOKEN), Some(&queue_body(TENANT_A, "Support", 60)));
    assert_eq!(status, 201);
    let entries = audit_entries(&addr, TENANT_A);
    let audit_id = entries[0]["id"].as_str().unwrap().to_string();
    // Tenant B sees an empty log and 404s on A's record id.
    assert_eq!(audit_entries(&addr, TENANT_B).len(), 0);
    let (status, err) = request(&addr, "GET", &format!("/api/v1/audit-log/{audit_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(err["code"], "audit_record_not_found");
    // Missing tenant is a typed 400; no/bad token is 401.
    let (status, err) = request(&addr, "GET", "/api/v1/audit-log", Some(TOKEN), None);
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_request");
    let (status, _) = request(&addr, "GET", &format!("/api/v1/audit-log?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/audit-log?tenant={TENANT_A}"), Some("wrong"), None);
    assert_eq!(status, 401);
}

#[test]
fn retention_policy_crud_and_dry_run_evaluation() {
    let (addr, _store) = start("cm29ret");
    // Bad data class / zero window are typed refusals.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/retention-policies",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "data_class": "faxes", "retention_days": 30 })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_data_class");
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/retention-policies",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "data_class": "recordings", "retention_days": 0 })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_retention_days");

    // One policy per class; aliases normalize (voicemail -> messages).
    let (status, pol) = request(
        &addr,
        "POST",
        "/api/v1/retention-policies",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "data_class": "voicemail", "retention_days": 30 })),
    );
    assert_eq!(status, 201);
    assert_eq!(pol["data_class"], "messages");
    assert_eq!(pol["enforcement_seam"], "not_wired");
    assert_eq!(pol["deletion_executed"], false);
    assert_eq!(pol["retention_ref"], "E-14");
    let pol_id = pol["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/retention-policies",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "data_class": "transcripts", "retention_days": 7 })),
    );
    assert_eq!(status, 201);

    // Seed real stored records: a voicemail message + a transcript.
    let (status, bx) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 201);
    let box_id = bx["id"].as_str().unwrap().to_string();
    let (status, msg) = request(
        &addr,
        "POST",
        &format!("/api/v1/voicemail-boxes/{box_id}/messages"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "caller": "+16175550199", "duration_secs": 30 })),
    );
    assert_eq!(status, 201);
    let msg_id = msg["id"].as_str().unwrap().to_string();
    let (status, tr) = request(
        &addr,
        "POST",
        "/api/v1/transcripts",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "subject_kind": "voicemail_message", "subject_id": msg_id })),
    );
    assert_eq!(status, 201);
    let tr_id = tr["id"].as_str().unwrap().to_string();
    let created = msg["created_at"].as_i64().unwrap();

    // Dry run at creation time: nothing is past retention.
    let (status, report) = request(
        &addr,
        "POST",
        "/api/v1/retention/evaluate",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "at": created })),
    );
    assert_eq!(status, 200);
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["deletion_executed"], false);
    assert_eq!(report["enforcement_seam"], "not_wired");
    assert_eq!(report["eligible_count"], 0);

    // Dry run 31 days later: the message (30d) and the
    // transcript (7d) are both eligible — and NOTHING was
    // deleted: both records still read back afterwards.
    let later = created + 31 * 86_400;
    let (status, report) = request(
        &addr,
        "POST",
        "/api/v1/retention/evaluate",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "at": later })),
    );
    assert_eq!(status, 200);
    assert_eq!(report["eligible_count"], 2);
    let classes = report["classes"].as_array().unwrap();
    let messages = classes.iter().find(|c| c["data_class"] == "messages").unwrap();
    assert_eq!(messages["items"][0]["record_id"], msg_id);
    assert_eq!(messages["items"][0]["past_retention"], true);
    let transcripts = classes.iter().find(|c| c["data_class"] == "transcripts").unwrap();
    assert_eq!(transcripts["items"][0]["record_id"], tr_id);
    assert_eq!(transcripts["items"][0]["past_retention"], true);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/voicemail-messages/{msg_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/transcripts/{tr_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);

    // Update + tenant isolation + delete.
    let (status, pol) = request(
        &addr,
        "PUT",
        &format!("/api/v1/retention-policies/{pol_id}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "data_class": "messages", "retention_days": 90, "enabled": false })),
    );
    assert_eq!(status, 200);
    assert_eq!(pol["retention_days"], 90);
    assert_eq!(pol["enabled"], false);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/retention-policies/{pol_id}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, items) = request(&addr, "GET", &format!("/api/v1/retention-policies?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 0);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/retention-policies/{pol_id}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    // The retention mutations themselves were audited.
    let audit = audit_entries(&addr, TENANT_A);
    let kinds: Vec<&str> = audit
        .iter()
        .filter(|e| e["resource_kind"] == "retention_policy")
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vec!["created", "created", "updated", "deleted"]);
}

#[test]
fn transport_posture_never_claims_encryption() {
    let (addr, _store) = start("cm29tls");
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/transport-postures",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "tls_mode": "mandatory", "srtp_mode": "required" })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_transport_mode");

    let (status, posture) = request(
        &addr,
        "POST",
        "/api/v1/transport-postures",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "tls_mode": "required", "srtp_mode": "required" })),
    );
    assert_eq!(status, 201);
    assert_eq!(posture["tls_mode"], "required");
    assert_eq!(posture["srtp_mode"], "required");
    // HONESTY PIN: posture data only — no encryption is
    // terminated, negotiated, or claimed by this service.
    assert_eq!(posture["encryption_claim"], "none_posture_data_only");
    assert_eq!(posture["call_encrypted"], false);
    assert_eq!(posture["tls_terminated_here"], false);
    assert_eq!(posture["srtp_negotiated_here"], false);
    assert_eq!(posture["transport_seam"], "not_wired");
    assert_eq!(posture["media_seam"], "not_wired");
    let pid = posture["id"].as_str().unwrap().to_string();

    // Upsert on the same tenant + site scope replaces in place.
    let (status, posture) = request(
        &addr,
        "POST",
        "/api/v1/transport-postures",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "tls_mode": "preferred", "srtp_mode": "preferred" })),
    );
    assert_eq!(status, 200);
    assert_eq!(posture["id"], pid);
    assert_eq!(posture["tls_mode"], "preferred");
    // A site-scoped posture is a distinct record.
    let (status, site_posture) = request(
        &addr,
        "POST",
        "/api/v1/transport-postures",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "site_ref": "site-1", "tls_mode": "required", "srtp_mode": "disabled" })),
    );
    assert_eq!(status, 201);
    assert_eq!(site_posture["site_ref"], "site-1");
    let (status, items) = request(&addr, "GET", &format!("/api/v1/transport-postures?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 2);
    // Tenant isolation + delete.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/transport-postures/{pid}?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/transport-postures?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/transport-postures/{pid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/transport-postures/{pid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
}

#[test]
fn identity_posture_is_data_naming_the_suite_seam() {
    let (addr, _store) = start("cm29sso");
    // No stored posture: the default claims nothing.
    let (status, posture) = request(&addr, "GET", &format!("/api/v1/identity-postures?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(posture["is_default"], true);
    assert_eq!(posture["sso_required"], false);
    assert_eq!(posture["mfa_required"], false);

    let (status, posture) = request(
        &addr,
        "POST",
        "/api/v1/identity-postures",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "sso_required": true, "mfa_required": true })),
    );
    assert_eq!(status, 201);
    assert_eq!(posture["sso_required"], true);
    assert_eq!(posture["mfa_required"], true);
    // HONESTY PIN: posture data naming the suite identity
    // seam — SSO/MFA are NOT implemented in this service.
    assert_eq!(posture["identity_seam"], "suite_identity_not_wired_here");
    assert_eq!(posture["identity_ref"], "G-O1_E-6");
    assert_eq!(posture["sso_implemented_here"], false);
    assert_eq!(posture["mfa_implemented_here"], false);
    assert_eq!(posture["is_default"], false);

    // Upsert replaces the singleton; tenant B keeps its default.
    let (status, posture) = request(
        &addr,
        "POST",
        "/api/v1/identity-postures",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "sso_required": true, "mfa_required": false })),
    );
    assert_eq!(status, 200);
    assert_eq!(posture["mfa_required"], false);
    let (status, posture) = request(&addr, "GET", &format!("/api/v1/identity-postures?tenant={TENANT_B}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(posture["is_default"], true);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/identity-postures?tenant={TENANT_A}"), None, None);
    assert_eq!(status, 401);
    // The identity mutations were audited as posture changes.
    let audit = audit_entries(&addr, TENANT_A);
    let actions: Vec<&str> = audit
        .iter()
        .filter(|e| e["resource_kind"] == "identity_posture")
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, vec!["created", "upserted"]);
}

// ---------------------------------------------------------------------------
// Lane L-108: CM-29 audit coverage completion — answering rules
// (CM-3), conferences (CM-9), voicemail boxes (CM-6). These were
// the named remainder in the CM-29 row: their CRUD mutations did
// not append audit records. The wired endpoint set asserted
// below is exactly:
//   POST   /api/v1/answering-rules        PUT    /api/v1/answering-rules/{id}
//   DELETE /api/v1/answering-rules/{id}
//   POST   /api/v1/conferences            PUT    /api/v1/conferences/{id}
//   DELETE /api/v1/conferences/{id}
//   POST   /api/v1/voicemail-boxes        PUT    /api/v1/voicemail-boxes/{id}
//   DELETE /api/v1/voicemail-boxes/{id}
// (Sub-action endpoints — conference join/control, voicemail
// message deposit — are not CRUD on these resource records and,
// exactly like the already-wired families' sub-actions (queue
// member-state, port-order submit, site assignments), append no
// audit record.)
// ---------------------------------------------------------------------------

fn audit_kind(addr: &str, tenant: &str, kind: &str) -> Vec<Value> {
    let (status, body) = request(
        addr,
        "GET",
        &format!("/api/v1/audit-log?tenant={tenant}&resource_kind={kind}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    body["entries"].as_array().unwrap().clone()
}

fn changed_of(e: &Value) -> Vec<String> {
    e["changed_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap().to_string())
        .collect()
}

/// Changed fields other than the server-stamped `updated_at`
/// timestamp (which may tick between the create and the update
/// request): the business fields the caller actually changed.
fn business_changed_of(e: &Value) -> Vec<String> {
    changed_of(e).into_iter().filter(|f| f != "updated_at").collect()
}

fn rule_body(tenant: &str, name: &str) -> Value {
    json!({
        "tenant": tenant, "user_id": "enmanuel", "name": name, "priority": 10,
        "caller_match": { "type": "Any" },
        "action": {
            "type": "Ring", "mode": "Sequential", "ring_timeout_secs": 15,
            "targets": [{ "endpoint": "desk", "address": "101" }]
        }
    })
}

fn conf_body_l108(tenant: &str, name: &str) -> Value {
    json!({
        "tenant": tenant, "name": name, "bridge_did": "+14075550100",
        "host_pin": "2468", "participant_pin": "1357",
        "max_participants": 10, "kind": "ad_hoc", "host_required": false,
        "pin_lockout_threshold": 5
    })
}

#[test]
fn audit_appended_on_answering_rule_create_update_delete() {
    let (addr, _store) = start("cm29rule108");
    let (status, rule) = request(&addr, "POST", "/api/v1/answering-rules", Some(TOKEN), Some(&rule_body(TENANT_A, "follow-me")));
    assert_eq!(status, 201);
    let rid = rule["id"].as_str().unwrap().to_string();

    let entries = audit_kind(&addr, TENANT_A, "answering_rule");
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e["action"], "created");
    assert_eq!(e["resource_kind"], "answering_rule");
    assert_eq!(e["resource_id"], rid);
    assert_eq!(e["actor"], "service-token");
    assert_eq!(e["tenant_id"], TENANT_A);
    assert_eq!(e["immutable"], true);
    assert_eq!(e["after"]["name"], "follow-me");
    assert!(e["before"].is_null());
    assert!(e["summary"].as_str().unwrap().contains("created answering_rule"));

    // Update changing ONLY the name: the derived changed-fields
    // list is exactly ["name"] (rule records carry no
    // server-updated timestamp in their JSON).
    let (status, _) = request(&addr, "PUT", &format!("/api/v1/answering-rules/{rid}"), Some(TOKEN), Some(&rule_body(TENANT_A, "follow-me-v2")));
    assert_eq!(status, 200);
    let entries = audit_kind(&addr, TENANT_A, "answering_rule");
    assert_eq!(entries.len(), 2);
    let e = &entries[1];
    assert_eq!(e["action"], "updated");
    assert_eq!(e["before"]["name"], "follow-me");
    assert_eq!(e["after"]["name"], "follow-me-v2");
    assert_eq!(changed_of(e), vec!["name".to_string()]);

    // Delete appends a third with the before-state.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/answering-rules/{rid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let entries = audit_kind(&addr, TENANT_A, "answering_rule");
    assert_eq!(entries.len(), 3);
    let e = &entries[2];
    assert_eq!(e["action"], "deleted");
    assert_eq!(e["before"]["name"], "follow-me-v2");
    assert!(e["after"].is_null());
    assert_eq!(audit_entries(&addr, TENANT_A).len(), 3);
}

#[test]
fn audit_appended_on_conference_create_update_delete() {
    let (addr, _store) = start("cm29conf108");
    let (status, conf) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&conf_body_l108(TENANT_A, "weekly-standup")));
    assert_eq!(status, 201);
    let cid = conf["id"].as_str().unwrap().to_string();

    let entries = audit_kind(&addr, TENANT_A, "conference");
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e["action"], "created");
    assert_eq!(e["resource_kind"], "conference");
    assert_eq!(e["resource_id"], cid);
    assert_eq!(e["actor"], "service-token");
    assert_eq!(e["tenant_id"], TENANT_A);
    assert_eq!(e["after"]["name"], "weekly-standup");
    assert!(e["before"].is_null());
    // The audit after-state is the public record JSON: no PIN
    // plaintext or hash ever lands in the audit log either.
    assert!(!e["after"].to_string().contains("2468"));
    assert!(!e["after"].to_string().contains("1357"));

    // Update changing only the name (PINs omitted = unchanged).
    let mut upd = conf_body_l108(TENANT_A, "weekly-standup-v2");
    upd.as_object_mut().unwrap().remove("host_pin");
    upd.as_object_mut().unwrap().remove("participant_pin");
    let (status, _) = request(&addr, "PUT", &format!("/api/v1/conferences/{cid}"), Some(TOKEN), Some(&upd));
    assert_eq!(status, 200);
    let entries = audit_kind(&addr, TENANT_A, "conference");
    assert_eq!(entries.len(), 2);
    let e = &entries[1];
    assert_eq!(e["action"], "updated");
    assert_eq!(e["before"]["name"], "weekly-standup");
    assert_eq!(e["after"]["name"], "weekly-standup-v2");
    assert_eq!(business_changed_of(e), vec!["name".to_string()]);

    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/conferences/{cid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let entries = audit_kind(&addr, TENANT_A, "conference");
    assert_eq!(entries.len(), 3);
    let e = &entries[2];
    assert_eq!(e["action"], "deleted");
    assert_eq!(e["before"]["name"], "weekly-standup-v2");
    assert!(e["after"].is_null());
    assert_eq!(audit_entries(&addr, TENANT_A).len(), 3);
}

#[test]
fn audit_appended_on_voicemail_box_create_update_delete() {
    let (addr, _store) = start("cm29vmbox108");
    let (status, bx) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 201);
    let bid = bx["id"].as_str().unwrap().to_string();

    let entries = audit_kind(&addr, TENANT_A, "voicemail_box");
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e["action"], "created");
    assert_eq!(e["resource_kind"], "voicemail_box");
    assert_eq!(e["resource_id"], bid);
    assert_eq!(e["actor"], "service-token");
    assert_eq!(e["tenant_id"], TENANT_A);
    assert_eq!(e["after"]["name"], "Enmanuel");
    assert!(e["before"].is_null());

    // Update changing only the name.
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/voicemail-boxes/{bid}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Enmanuel M", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 200);
    let entries = audit_kind(&addr, TENANT_A, "voicemail_box");
    assert_eq!(entries.len(), 2);
    let e = &entries[1];
    assert_eq!(e["action"], "updated");
    assert_eq!(e["before"]["name"], "Enmanuel");
    assert_eq!(e["after"]["name"], "Enmanuel M");
    assert_eq!(business_changed_of(e), vec!["name".to_string()]);

    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/voicemail-boxes/{bid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let entries = audit_kind(&addr, TENANT_A, "voicemail_box");
    assert_eq!(entries.len(), 3);
    let e = &entries[2];
    assert_eq!(e["action"], "deleted");
    assert_eq!(e["before"]["name"], "Enmanuel M");
    assert!(e["after"].is_null());
    assert_eq!(audit_entries(&addr, TENANT_A).len(), 3);
}

#[test]
fn audit_rejected_mutations_append_nothing_for_new_families() {
    let (addr, _store) = start("cm29reject108");
    // Answering rules: validation failure, then not-found
    // update + delete — none appends.
    let mut bad = rule_body(TENANT_A, "bad");
    bad["action"]["targets"] = json!([]);
    let (status, err) = request(&addr, "POST", "/api/v1/answering-rules", Some(TOKEN), Some(&bad));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_rule");
    let (status, _) = request(&addr, "PUT", "/api/v1/answering-rules/rule-missing", Some(TOKEN), Some(&rule_body(TENANT_A, "x")));
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/answering-rules/rule-missing?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(audit_kind(&addr, TENANT_A, "answering_rule").len(), 0);

    // Conferences: identical PINs refused; a duplicate id is a
    // 409 conflict and appends nothing beyond the first create.
    let mut same = conf_body_l108(TENANT_A, "standup");
    same["participant_pin"] = json!("2468");
    let (status, err) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&same));
    assert_eq!(status, 400);
    assert_eq!(err["code"], "pins_must_differ");
    assert_eq!(audit_kind(&addr, TENANT_A, "conference").len(), 0);
    let mut fixed = conf_body_l108(TENANT_A, "standup");
    fixed["id"] = json!("conf-fixed-108");
    let (status, _) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&fixed));
    assert_eq!(status, 201);
    let (status, err) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&fixed));
    assert_eq!(status, 409);
    assert_eq!(err["code"], "duplicate_conference_id");
    let (status, _) = request(&addr, "PUT", "/api/v1/conferences/conf-missing", Some(TOKEN), Some(&conf_body_l108(TENANT_A, "x")));
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/conferences/conf-missing?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(audit_kind(&addr, TENANT_A, "conference").len(), 1);

    // Voicemail boxes: validation failure, duplicate conflict,
    // invalid update, and not-found update + delete.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "x", "kind": "personal" })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_voicemail_box");
    assert_eq!(audit_kind(&addr, TENANT_A, "voicemail_box").len(), 0);
    let (status, bx) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some(TOKEN),
        Some(&json!({ "id": "vmbox-fixed-108", "tenant": TENANT_A, "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 201);
    let bid = bx["id"].as_str().unwrap().to_string();
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some(TOKEN),
        Some(&json!({ "id": "vmbox-fixed-108", "tenant": TENANT_A, "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 409);
    assert_eq!(err["code"], "duplicate_voicemail_box_id");
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/voicemail-boxes/{bid}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Enmanuel", "kind": "personal" })),
    );
    assert_eq!(status, 400);
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/voicemail-boxes/vmbox-missing",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "x", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/voicemail-boxes/vmbox-missing?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    assert_eq!(audit_kind(&addr, TENANT_A, "voicemail_box").len(), 1);
}

#[test]
fn audit_tenant_isolation_for_new_families() {
    let (addr, _store) = start("cm29iso108");
    let (status, _) = request(&addr, "POST", "/api/v1/answering-rules", Some(TOKEN), Some(&rule_body(TENANT_A, "follow-me")));
    assert_eq!(status, 201);
    let (status, _) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&conf_body_l108(TENANT_A, "standup")));
    assert_eq!(status, 201);
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 201);

    let entries = audit_entries(&addr, TENANT_A);
    assert_eq!(entries.len(), 3);
    let kinds: Vec<&str> = entries.iter().map(|e| e["resource_kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"answering_rule"), "{kinds:?}");
    assert!(kinds.contains(&"conference"), "{kinds:?}");
    assert!(kinds.contains(&"voicemail_box"), "{kinds:?}");

    // Tenant B sees an empty log, and every one of A's new
    // records 404s under B's tenant scope.
    assert_eq!(audit_entries(&addr, TENANT_B).len(), 0);
    for e in &entries {
        let aid = e["id"].as_str().unwrap();
        let (status, err) = request(&addr, "GET", &format!("/api/v1/audit-log/{aid}?tenant={TENANT_B}"), Some(TOKEN), None);
        assert_eq!(status, 404);
        assert_eq!(err["code"], "audit_record_not_found");
    }
}

#[test]
fn audit_sweep_covers_every_crud_endpoint_of_the_three_families() {
    // Coverage sweep over the enumerated CRUD endpoint set for
    // the three families (see the L-108 block comment above):
    // each of the 9 endpoints must append exactly one record,
    // so the tenant log ends with exactly the 9 (kind, action)
    // pairs — no endpoint missing, no endpoint double-appending,
    // and no read appending.
    let (addr, _store) = start("cm29sweep108");
    let (status, rule) = request(&addr, "POST", "/api/v1/answering-rules", Some(TOKEN), Some(&rule_body(TENANT_A, "follow-me")));
    assert_eq!(status, 201);
    let rid = rule["id"].as_str().unwrap().to_string();
    let (status, _) = request(&addr, "PUT", &format!("/api/v1/answering-rules/{rid}"), Some(TOKEN), Some(&rule_body(TENANT_A, "follow-me-v2")));
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/answering-rules/{rid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200, "reads append nothing (count asserted below)");
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/answering-rules/{rid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);

    let (status, conf) = request(&addr, "POST", "/api/v1/conferences", Some(TOKEN), Some(&conf_body_l108(TENANT_A, "standup")));
    assert_eq!(status, 201);
    let cid = conf["id"].as_str().unwrap().to_string();
    let mut upd = conf_body_l108(TENANT_A, "standup-v2");
    upd.as_object_mut().unwrap().remove("host_pin");
    upd.as_object_mut().unwrap().remove("participant_pin");
    let (status, _) = request(&addr, "PUT", &format!("/api/v1/conferences/{cid}"), Some(TOKEN), Some(&upd));
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/conferences/{cid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);

    let (status, bx) = request(
        &addr,
        "POST",
        "/api/v1/voicemail-boxes",
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Enmanuel", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 201);
    let bid = bx["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/voicemail-boxes/{bid}"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT_A, "name": "Enmanuel M", "kind": "personal", "owner_extension": "1002" })),
    );
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/voicemail-boxes/{bid}?tenant={TENANT_A}"), Some(TOKEN), None);
    assert_eq!(status, 200);

    let entries = audit_entries(&addr, TENANT_A);
    assert_eq!(entries.len(), 9);
    let mut pairs: Vec<(&str, &str)> = entries
        .iter()
        .map(|e| (e["resource_kind"].as_str().unwrap(), e["action"].as_str().unwrap()))
        .collect();
    pairs.sort();
    let mut expected: Vec<(&str, &str)> = vec![
        ("answering_rule", "created"), ("answering_rule", "updated"), ("answering_rule", "deleted"),
        ("conference", "created"), ("conference", "updated"), ("conference", "deleted"),
        ("voicemail_box", "created"), ("voicemail_box", "updated"), ("voicemail_box", "deleted"),
    ];
    expected.sort();
    assert_eq!(pairs, expected);
}
