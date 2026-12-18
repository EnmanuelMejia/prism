//! End-to-end exercise of the Interstitium AI Receptionist API over
//! real HTTP (spec §2.12 row CM-18, lane L-76): the real service on a
//! real TCP socket with the store on disk. Covers every behavior the
//! lane brief names, including the honesty rules: FAQ answers are the
//! tenant's stored text verbatim, intent arrives only as
//! adapter-reported data, a session with no reported intent stays
//! unrouted with the typed `no_intent_reported` outcome, confidence
//! is never invented, and every decision payload names the unwired
//! seams (llm / asr / tts `not_wired`, dialog_engine `none`).

use il_ai_receptionist_service::{AiReceptionistConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const OTHER: &str = "tok-other";

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-ai-receptionist-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = AiReceptionistConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (OTHER, "other-1")], None),
        };
        il_ai_receptionist_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

fn start_server_on(store_path: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let config = AiReceptionistConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (OTHER, "other-1")], None),
        };
        il_ai_receptionist_service::serve(listener, &store_path, config);
    });
    addr
}

fn request(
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
    let status: u16 =
        raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text =
        raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, serde_json::from_str(&body_text).unwrap_or(Value::Null))
}

fn create_source(addr: &str, tenant: &str) -> Value {
    let (status, resp) = request(
        addr,
        "POST",
        "/api/v1/kb/sources",
        Some(OWNER),
        Some(&json!({
            "tenant": tenant,
            "kind": "uploaded_document",
            "title": "Services handbook",
            "pointer": "garage://kb/handbook.pdf"
        })),
    );
    assert_eq!(status, 201, "create source: {resp}");
    resp
}

fn create_faq(addr: &str, tenant: &str, source_id: Option<&str>) -> Value {
    let (status, resp) = request(
        addr,
        "POST",
        "/api/v1/faq",
        Some(OWNER),
        Some(&json!({
            "tenant": tenant,
            "question": "What are your opening hours?",
            "answer": "We are open Monday to Friday, 9am to 5pm Eastern.",
            "tags": ["hours", "opening"],
            "source_id": source_id
        })),
    );
    assert_eq!(status, 201, "create faq: {resp}");
    resp
}

fn create_rule(addr: &str, tenant: &str, kind: &str, value: &str, dest: &str) -> Value {
    let (status, resp) = request(
        addr,
        "POST",
        "/api/v1/routing-rules",
        Some(OWNER),
        Some(&json!({
            "tenant": tenant,
            "kind": kind,
            "match_value": value,
            "destination_kind": if kind == "intent" { "queue" } else { "person_extension" },
            "destination_ref": dest,
            "priority": 0
        })),
    );
    assert_eq!(status, 201, "create rule: {resp}");
    resp
}

#[test]
fn health_and_capabilities_name_the_honesty_seams() {
    let (addr, _path) = start_server();
    let (status, resp) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(resp["service"], "il-ai-receptionist-service");
    assert_eq!(resp["status"], "ok");

    let (status, resp) = request(&addr, "GET", "/api/v1/capabilities", Some(OWNER), None);
    assert_eq!(status, 200, "capabilities: {resp}");
    assert_eq!(resp["spec_row"], "CM-18");
    assert_eq!(resp["seams"]["llm_seam"], "not_wired");
    assert_eq!(resp["seams"]["asr_seam"], "not_wired");
    assert_eq!(resp["seams"]["tts_seam"], "not_wired");
    assert_eq!(resp["seams"]["dialog_engine"], "none");
    assert_eq!(resp["seams"]["media_seam"], "not_wired");
    assert_eq!(resp["seams"]["answering"], "decision_records_only");
    // CM-19/20/21 are separate rows and are named out of scope.
    let not_in: Vec<&str> =
        resp["not_in_scope"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(not_in, vec!["CM-19", "CM-20", "CM-21"]);
}

#[test]
fn api_routes_require_auth() {
    let (addr, _path) = start_server();
    for path in [
        "/api/v1/capabilities",
        "/api/v1/faq",
        "/api/v1/kb/sources",
        "/api/v1/routing-rules",
        "/api/v1/sessions",
        "/api/v1/coverage",
    ] {
        let (status, resp) = request(&addr, "GET", path, None, None);
        assert_eq!(status, 401, "no token {path}: {resp}");
        assert_eq!(resp["code"], "unauthorized");
        let (status, _) = request(&addr, "GET", path, Some("tok-wrong"), None);
        assert_eq!(status, 401, "bad token {path}");
    }
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/sessions",
        None,
        Some(&json!({ "caller": "+14075550100" })),
    );
    assert_eq!(status, 401);
}

#[test]
fn kb_sources_crud_and_tenant_isolation() {
    let (addr, _path) = start_server();
    let source = create_source(&addr, "tenant-a");
    let id = source["id"].as_str().unwrap().to_string();
    assert_eq!(source["kind"], "uploaded_document");
    assert_eq!(source["content_handling"], "pointer_only_never_fetched");

    // Visible to its tenant, invisible (404) to another tenant.
    let (status, resp) =
        request(&addr, "GET", &format!("/api/v1/kb/sources/{id}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(status, 200, "get own source: {resp}");
    let (status, _) =
        request(&addr, "GET", &format!("/api/v1/kb/sources/{id}?tenant=tenant-b"), Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, resp) = request(&addr, "GET", "/api/v1/kb/sources?tenant=tenant-b", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(resp["sources"].as_array().unwrap().len(), 0);

    // Update + invalid kind + delete.
    let (status, resp) = request(
        &addr,
        "PUT",
        &format!("/api/v1/kb/sources/{id}"),
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-a", "kind": "site_content",
            "title": "Site FAQ page", "pointer": "https://example.invalid/faq"
        })),
    );
    assert_eq!(status, 200, "update source: {resp}");
    assert_eq!(resp["kind"], "site_content");
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/kb/sources",
        Some(OWNER),
        Some(&json!({ "tenant": "tenant-a", "kind": "scraped_web", "title": "x", "pointer": "y" })),
    );
    assert_eq!(status, 400);
    assert_eq!(resp["code"], "invalid_source_kind");
    let (status, _) =
        request(&addr, "DELETE", &format!("/api/v1/kb/sources/{id}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(status, 200);
    let (status, _) =
        request(&addr, "GET", &format!("/api/v1/kb/sources/{id}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(status, 404);
}

#[test]
fn faq_crud_lookup_serves_stored_text_verbatim_and_isolates_tenants() {
    let (addr, _path) = start_server();
    let source = create_source(&addr, "tenant-a");
    let source_id = source["id"].as_str().unwrap().to_string();
    let faq = create_faq(&addr, "tenant-a", Some(&source_id));
    let id = faq["id"].as_str().unwrap().to_string();
    assert_eq!(faq["answer"], "We are open Monday to Friday, 9am to 5pm Eastern.");
    assert_eq!(faq["answer_origin"], "tenant_stored_text_verbatim");

    // Lookup by question substring and by tag: stored text verbatim.
    for q in ["opening", "HOURS"] {
        let (status, resp) = request(
            &addr,
            "GET",
            &format!("/api/v1/faq/lookup?tenant=tenant-a&q={q}"),
            Some(OWNER),
            None,
        );
        assert_eq!(status, 200, "lookup {q}: {resp}");
        let matches = resp["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["answer"], "We are open Monday to Friday, 9am to 5pm Eastern.");
    }
    // No match is an empty list, never an invented answer.
    let (status, resp) = request(
        &addr,
        "GET",
        "/api/v1/faq/lookup?tenant=tenant-a&q=pricing",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(resp["matches"].as_array().unwrap().len(), 0);
    // Another tenant's lookup sees nothing.
    let (status, resp) = request(
        &addr,
        "GET",
        "/api/v1/faq/lookup?tenant=tenant-b&q=opening",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(resp["matches"].as_array().unwrap().len(), 0);
    let (status, _) =
        request(&addr, "GET", &format!("/api/v1/faq/{id}?tenant=tenant-b"), Some(OWNER), None);
    assert_eq!(status, 404);

    // A FAQ citing another tenant's source is rejected typed.
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/faq",
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-b", "question": "Q?", "answer": "A.", "source_id": source_id
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(resp["code"], "invalid_source_id");

    // Update changes the stored text; lookup then serves the new text.
    let (status, resp) = request(
        &addr,
        "PUT",
        &format!("/api/v1/faq/{id}"),
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-a",
            "question": "What are your opening hours?",
            "answer": "We are open every day, 8am to 8pm Eastern.",
            "tags": ["hours"],
            "source_id": source_id
        })),
    );
    assert_eq!(status, 200, "update faq: {resp}");
    let (status, resp) = request(
        &addr,
        "GET",
        "/api/v1/faq/lookup?tenant=tenant-a&q=opening",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(resp["matches"][0]["answer"], "We are open every day, 8am to 8pm Eastern.");

    // Delete removes it from lookup.
    let (status, _) =
        request(&addr, "DELETE", &format!("/api/v1/faq/{id}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(status, 200);
    let (status, resp) = request(
        &addr,
        "GET",
        "/api/v1/faq/lookup?tenant=tenant-a&q=opening",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(resp["matches"].as_array().unwrap().len(), 0);
}

#[test]
fn routing_rules_crud_and_evaluate_endpoint() {
    let (addr, _path) = start_server();
    let rule = create_rule(&addr, "tenant-a", "intent", "billing", "queue-billing");
    let rule_id = rule["id"].as_str().unwrap().to_string();
    create_rule(&addr, "tenant-a", "caller_name", "Ada Lovelace", "ext-204");

    // Intent match: decision names the rule and passes the
    // adapter-reported confidence through.
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/routing/evaluate",
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-a", "reported_intent": "Billing", "reported_confidence": 0.87
        })),
    );
    assert_eq!(status, 200, "evaluate: {resp}");
    assert_eq!(resp["decision"]["outcome"], "routed");
    assert_eq!(resp["decision"]["rule_id"], rule_id);
    assert_eq!(resp["decision"]["destination_ref"], "queue-billing");
    assert_eq!(resp["decision"]["confidence"], 0.87);
    assert_eq!(resp["decision"]["confidence_origin"], "adapter_reported");
    assert_eq!(resp["seams"]["dialog_engine"], "none");

    // Name match routes to the person extension.
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/routing/evaluate",
        Some(OWNER),
        Some(&json!({ "tenant": "tenant-a", "reported_name": "ada lovelace" })),
    );
    assert_eq!(status, 200);
    assert_eq!(resp["decision"]["destination_ref"], "ext-204");
    assert_eq!(resp["decision"]["matched_by"], "caller_name");
    // No confidence was reported, so none is claimed.
    assert_eq!(resp["decision"]["confidence"], Value::Null);
    assert_eq!(resp["decision"]["confidence_origin"], "not_reported");

    // No reported intent/name: typed unrouted outcome, never a guess.
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/routing/evaluate",
        Some(OWNER),
        Some(&json!({ "tenant": "tenant-a" })),
    );
    assert_eq!(status, 200);
    assert_eq!(resp["decision"]["outcome"], "no_intent_reported");
    assert_eq!(resp["decision"]["destination_ref"], Value::Null);

    // Another tenant's rules do not route this tenant.
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/routing/evaluate",
        Some(OWNER),
        Some(&json!({ "tenant": "tenant-b", "reported_intent": "billing" })),
    );
    assert_eq!(status, 200);
    assert_eq!(resp["decision"]["outcome"], "no_rule_matched");

    // Rule CRUD: cross-tenant get is 404; invalid kind is a typed 400.
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/routing-rules/{rule_id}?tenant=tenant-b"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/routing-rules",
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-a", "kind": "mood", "match_value": "happy",
            "destination_kind": "queue", "destination_ref": "queue-x"
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(resp["code"], "invalid_rule_kind");
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/routing-rules/{rule_id}?tenant=tenant-a"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
}

#[test]
fn sessions_record_decisions_seams_and_after_hours() {
    let (addr, _path) = start_server();
    let faq = create_faq(&addr, "tenant-a", None);
    let faq_id = faq["id"].as_str().unwrap().to_string();
    create_rule(&addr, "tenant-a", "intent", "billing", "queue-billing");

    // Default coverage: declared 24/7, no hours record.
    let (status, resp) = request(&addr, "GET", "/api/v1/coverage?tenant=tenant-a", Some(OWNER), None);
    assert_eq!(status, 200, "coverage: {resp}");
    assert_eq!(resp["always_on"], true);
    assert_eq!(resp["coverage"], "24/7");
    assert_eq!(resp["after_hours_basis"], "no_hours_record_declared_always_on");

    // A routed session: KB consulted + adapter-reported intent.
    let (status, session) = request(
        &addr,
        "POST",
        "/api/v1/sessions",
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-a",
            "caller": "+14075550100",
            "called_number": "+14075550199",
            "kb_entry_ids_consulted": [faq_id],
            "reported_intent": "billing",
            "reported_confidence": 0.5
        })),
    );
    assert_eq!(status, 201, "create session: {session}");
    assert_eq!(session["outcome"], "routed");
    assert_eq!(session["decision"]["destination_ref"], "queue-billing");
    assert_eq!(session["kb_entry_ids_consulted"][0], faq_id);
    assert_eq!(session["after_hours"], false);
    assert_eq!(session["seams"]["llm_seam"], "not_wired");
    assert_eq!(session["seams"]["asr_seam"], "not_wired");
    assert_eq!(session["seams"]["tts_seam"], "not_wired");
    assert_eq!(session["seams"]["answering"], "decision_records_only");
    let session_id = session["id"].as_str().unwrap().to_string();

    // A session with no reported intent stays unrouted, typed.
    let (status, session) = request(
        &addr,
        "POST",
        "/api/v1/sessions",
        Some(OWNER),
        Some(&json!({ "tenant": "tenant-a", "caller": "+14075550101" })),
    );
    assert_eq!(status, 201, "no-intent session: {session}");
    assert_eq!(session["outcome"], "no_intent_reported");
    assert_eq!(session["decision"]["destination_ref"], Value::Null);

    // A session citing another tenant's KB entry is rejected typed.
    let (status, resp) = request(
        &addr,
        "POST",
        "/api/v1/sessions",
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-b", "caller": "+14075550102",
            "kb_entry_ids_consulted": [faq_id]
        })),
    );
    assert_eq!(status, 400);
    assert_eq!(resp["code"], "invalid_kb_entry");

    // Sessions list/get are tenant-scoped.
    let (status, resp) = request(&addr, "GET", "/api/v1/sessions?tenant=tenant-a", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(resp["sessions"].as_array().unwrap().len(), 2);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/sessions/{session_id}?tenant=tenant-b"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);

    // With an hours record whose windows are empty, the computed
    // after-hours flag flips to true for new sessions.
    let (status, resp) = request(
        &addr,
        "PUT",
        "/api/v1/coverage",
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-a", "always_on": true,
            "hours": { "utc_offset_minutes": 0, "windows": [] }
        })),
    );
    assert_eq!(status, 200, "put coverage: {resp}");
    assert_eq!(resp["after_hours_basis"], "computed_from_tenant_hours_record");
    let (status, session) = request(
        &addr,
        "POST",
        "/api/v1/sessions",
        Some(OWNER),
        Some(&json!({ "tenant": "tenant-a", "caller": "+14075550103" })),
    );
    assert_eq!(status, 201);
    assert_eq!(session["after_hours"], true);
}

#[test]
fn state_survives_restart_rebuild() {
    let (addr, store_path) = start_server();
    let faq = create_faq(&addr, "tenant-a", None);
    let faq_id = faq["id"].as_str().unwrap().to_string();
    create_rule(&addr, "tenant-a", "intent", "billing", "queue-billing");
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/sessions",
        Some(OWNER),
        Some(&json!({
            "tenant": "tenant-a", "caller": "+14075550100", "reported_intent": "billing"
        })),
    );
    assert_eq!(status, 201);

    // Rebuild the service over the same store file: exact state back.
    let addr2 = start_server_on(store_path);
    let (status, resp) =
        request(&addr2, "GET", &format!("/api/v1/faq/{faq_id}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(status, 200, "faq after restart: {resp}");
    assert_eq!(resp["answer"], "We are open Monday to Friday, 9am to 5pm Eastern.");
    let (status, resp) = request(&addr2, "GET", "/api/v1/sessions?tenant=tenant-a", Some(OWNER), None);
    assert_eq!(status, 200);
    let sessions = resp["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["outcome"], "routed");
    let (status, resp) = request(
        &addr2,
        "POST",
        "/api/v1/routing/evaluate",
        Some(OWNER),
        Some(&json!({ "tenant": "tenant-a", "reported_intent": "billing" })),
    );
    assert_eq!(status, 200);
    assert_eq!(resp["decision"]["destination_ref"], "queue-billing");
}
