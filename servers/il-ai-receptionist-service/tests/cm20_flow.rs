//! CM-20 language + front-door hygiene exercise (lane L-81):
//! adapter-reported session language with ordered switch history,
//! the no-language typed state, tenant language-coverage outcomes
//! with and without a configured fallback, KB answer availability
//! by language tag, spam verdicts from reported signals including
//! missing-signal handling, tenant isolation + auth, restart
//! persistence. No detection, no translation, no enforcement.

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
        "il-ai-receptionist-cm20-{}-{}.json",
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

#[test]
fn hygiene_capabilities_and_auth() {
    let (addr, _p) = start_server();
    let (st, r) = request(&addr, "GET", "/api/v1/hygiene/capabilities", Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["spec_row"], "CM-20");
    assert_eq!(r["seams"]["language_detection_seam"], "not_wired");
    assert_eq!(r["seams"]["detection_engine"], "none");
    assert_eq!(r["seams"]["enforcement_seam"], "not_wired");
    assert_eq!(r["seams"]["translation_seam"], "not_wired");
    let not_in: Vec<&str> = r["not_in_scope"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(not_in, vec!["CM-21"]);
    for path in ["/api/v1/language-config", "/api/v1/spam-config", "/api/v1/session-languages", "/api/v1/spam/verdicts", "/api/v1/hygiene/capabilities"] {
        let (st, _) = request(&addr, "GET", path, None, None);
        assert_eq!(st, 401, "no token {path}");
        let (st, _) = request(&addr, "GET", path, Some("tok-wrong"), None);
        assert_eq!(st, 401, "bad token {path}");
    }
}

#[test]
fn no_language_typed_state_never_a_guessed_default() {
    let (addr, _p) = start_server();
    let sid = session(&addr, "tenant-a");
    let (st, r) = request(&addr, "GET", &format!("/api/v1/sessions/{sid}/language?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["language"], Value::Null);
    assert_eq!(r["state"], "no_language_reported");
    assert_eq!(r["language_origin"], "adapter_reported_only");
    assert_eq!(r["language_detection_seam"], "not_wired");
    assert_eq!(r["detection_engine"], "none");
    assert_eq!(r["switch_history"].as_array().unwrap().len(), 0);
    // Cross-tenant session: the language view is a typed 400 (session
    // is not a session of that tenant), never another tenant's data.
    let (st, r) = request(&addr, "GET", &format!("/api/v1/sessions/{sid}/language?tenant=tenant-b"), Some(OWNER), None);
    assert_eq!(st, 400, "{r}");
    assert_eq!(r["code"], "invalid_session");
}

#[test]
fn language_reported_and_switch_history_in_order() {
    let (addr, _p) = start_server();
    let (st, r) = request(&addr, "PUT", "/api/v1/language-config", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "supported_languages": ["en", "es"], "fallback_language": "en"
    })));
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["config_origin"], "tenant_declared");
    let sid = session(&addr, "tenant-a");
    let (st, r) = request(&addr, "POST", &format!("/api/v1/sessions/{sid}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "reported_language": "en", "reported_source": "carrier-language-adapter"
    })));
    assert_eq!(st, 201, "report1: {r}");
    assert_eq!(r["language"], "en");
    assert_eq!(r["state"], "language_reported");
    assert_eq!(r["coverage_outcome"], "language_covered");
    assert_eq!(r["effective_language"], "en");
    // Switch to Spanish, then back to English: history keeps order.
    let (st, r) = request(&addr, "POST", &format!("/api/v1/sessions/{sid}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "reported_language": "es", "reported_source": "carrier-language-adapter"
    })));
    assert_eq!(st, 201, "{r}");
    assert_eq!(r["language"], "es");
    let (st, r) = request(&addr, "POST", &format!("/api/v1/sessions/{sid}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "reported_language": "en", "reported_source": "ivr-selection"
    })));
    assert_eq!(st, 201, "{r}");
    let hist = r["switch_history"].as_array().unwrap();
    assert_eq!(hist.len(), 3);
    assert_eq!(hist[0]["language"], "en");
    assert_eq!(hist[1]["language"], "es");
    assert_eq!(hist[1]["source"], "carrier-language-adapter");
    assert_eq!(hist[2]["language"], "en");
    assert_eq!(hist[2]["source"], "ivr-selection");
    // The list endpoint sees exactly this tenant's record.
    let (st, r) = request(&addr, "GET", "/api/v1/session-languages?tenant=tenant-a", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["session_languages"].as_array().unwrap().len(), 1);
    let (st, r) = request(&addr, "GET", "/api/v1/session-languages?tenant=tenant-b", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["session_languages"].as_array().unwrap().len(), 0);
    // Reporting against another tenant's session is a typed 400.
    let (st, r) = request(&addr, "POST", &format!("/api/v1/sessions/{sid}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-b", "reported_language": "en", "reported_source": "x"
    })));
    assert_eq!(st, 400, "{r}");
    assert_eq!(r["code"], "invalid_session");
    // An empty reported language is a typed 400, never stored.
    let (st, r) = request(&addr, "POST", &format!("/api/v1/sessions/{sid}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "reported_language": "  ", "reported_source": "x"
    })));
    assert_eq!(st, 400);
    assert_eq!(r["code"], "invalid_reported_language");
}

#[test]
fn language_not_covered_with_and_without_configured_fallback() {
    let (addr, _p) = start_server();
    // Tenant A: fallback configured.
    let (st, _) = request(&addr, "PUT", "/api/v1/language-config", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "supported_languages": ["en"], "fallback_language": "en"
    })));
    assert_eq!(st, 200);
    let sid_a = session(&addr, "tenant-a");
    let (st, r) = request(&addr, "POST", &format!("/api/v1/sessions/{sid_a}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "reported_language": "fr", "reported_source": "carrier-language-adapter"
    })));
    assert_eq!(st, 201, "{r}");
    assert_eq!(r["language"], "fr");
    assert_eq!(r["coverage_outcome"], "language_not_covered");
    assert_eq!(r["effective_language"], "en");
    assert_eq!(r["fallback_applied"], true);
    // Tenant B: no fallback configured.
    let (st, _) = request(&addr, "PUT", "/api/v1/language-config", Some(OWNER), Some(&json!({
        "tenant": "tenant-b", "supported_languages": ["en"]
    })));
    assert_eq!(st, 200);
    let sid_b = session(&addr, "tenant-b");
    let (st, r) = request(&addr, "POST", &format!("/api/v1/sessions/{sid_b}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-b", "reported_language": "fr", "reported_source": "carrier-language-adapter"
    })));
    assert_eq!(st, 201, "{r}");
    assert_eq!(r["coverage_outcome"], "language_not_covered");
    assert_eq!(r["effective_language"], Value::Null);
    assert_eq!(r["fallback_applied"], false);
    // Tenant C: no language config at all.
    let sid_c = session(&addr, "tenant-c");
    let (st, r) = request(&addr, "POST", &format!("/api/v1/sessions/{sid_c}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-c", "reported_language": "pt", "reported_source": "carrier-language-adapter"
    })));
    assert_eq!(st, 201, "{r}");
    assert_eq!(r["coverage_outcome"], "language_coverage_not_configured");
    assert_eq!(r["effective_language"], "pt");
    // Unconfigured config read-back says so honestly.
    let (st, r) = request(&addr, "GET", "/api/v1/language-config?tenant=tenant-c", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["config_origin"], "not_configured");
}

#[test]
fn kb_answer_availability_by_language_tag() {
    let (addr, _p) = start_server();
    let (st, faq) = request(&addr, "POST", "/api/v1/faq", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "question": "What are your hours?", "answer": "Open 9 to 5.",
        "tags": ["hours"], "languages": ["en", "es"]
    })));
    assert_eq!(st, 201, "faq: {faq}");
    assert_eq!(faq["languages"], json!(["en", "es"]));
    let fid = faq["id"].as_str().unwrap().to_string();
    let (st, r) = request(&addr, "GET", &format!("/api/v1/faq/{fid}/language-availability?tenant=tenant-a&language=es"), Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["answer_available_in_language"], true);
    assert_eq!(r["translation_seam"], "not_wired");
    // A missing translation is reported missing, never translated.
    let (st, r) = request(&addr, "GET", &format!("/api/v1/faq/{fid}/language-availability?tenant=tenant-a&language=fr"), Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["answer_available_in_language"], false);
    assert_eq!(r["missing_translation_handling"], "reported_as_missing_never_machine_translated");
    // An entry with no language tags is available in no language.
    let (st, faq2) = request(&addr, "POST", "/api/v1/faq", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "question": "Where are you?", "answer": "12 Oak St."
    })));
    assert_eq!(st, 201);
    let fid2 = faq2["id"].as_str().unwrap().to_string();
    let (st, r) = request(&addr, "GET", &format!("/api/v1/faq/{fid2}/language-availability?tenant=tenant-a&language=en"), Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["answer_available_in_language"], false);
    // Tenant isolation + missing language param.
    let (st, _) = request(&addr, "GET", &format!("/api/v1/faq/{fid}/language-availability?tenant=tenant-b&language=es"), Some(OWNER), None);
    assert_eq!(st, 404);
    let (st, r) = request(&addr, "GET", &format!("/api/v1/faq/{fid}/language-availability?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(st, 400);
    assert_eq!(r["code"], "missing_language");
}

#[test]
fn spam_verdicts_from_reported_signals_and_missing_signal_handling() {
    let (addr, _p) = start_server();
    let (st, r) = request(&addr, "PUT", "/api/v1/spam-config", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "flag_threshold": 0.4, "block_threshold": 0.7
    })));
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["config_origin"], "tenant_configured");
    assert_eq!(r["enforcement_seam"], "not_wired");
    let sid = session(&addr, "tenant-a");
    // Worst-case reported signals -> block_recommended, never blocked.
    let (st, v) = request(&addr, "POST", "/api/v1/spam/evaluate", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "session_id": sid, "caller": "+14075550999",
        "signals": {"stir_shaken_attestation": "C", "caller_id_reputation_score": 0.1,
                    "call_pattern_flags": ["high_call_volume", "invalid_number_format"]},
        "attendant_queue_ref": "queue-front-door", "attendant_extension_ref": "ext-100"
    })));
    assert_eq!(st, 201, "verdict: {v}");
    assert_eq!(v["verdict"], "block_recommended");
    assert!((v["score"].as_f64().unwrap() - 0.76).abs() < 1e-9);
    assert_eq!(v["call_blocked"], false);
    assert_eq!(v["enforcement_seam"], "not_wired");
    assert_eq!(v["attendant_layer"], "cm2_il_receptionist_service");
    assert_eq!(v["attendant_queue_ref"], "queue-front-door");
    assert_eq!(v["attendant_extension_ref"], "ext-100");
    assert_eq!(v["attendant_refs_origin"], "carried_as_data_no_cross_service_call");
    assert_eq!(v["thresholds_origin"], "tenant_configured");
    assert_eq!(v["signals"]["signals_origin"], "adapter_reported_only");
    assert_eq!(v["not_reported"].as_array().unwrap().len(), 0);
    let vid = v["id"].as_str().unwrap().to_string();
    // Clean reported signals -> allow.
    let (st, v) = request(&addr, "POST", "/api/v1/spam/evaluate", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "caller": "+14075550100",
        "signals": {"stir_shaken_attestation": "A", "caller_id_reputation_score": 0.95, "call_pattern_flags": []}
    })));
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["verdict"], "allow");
    assert_eq!(v["not_reported"], json!(["call_pattern_flags"]));
    // Only attestation reported -> score is that component alone (0.5 -> flag);
    // missing components are listed and contribute nothing.
    let (st, v) = request(&addr, "POST", "/api/v1/spam/evaluate", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "caller": "+14075550200",
        "signals": {"stir_shaken_attestation": "C"}
    })));
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["verdict"], "flag");
    assert_eq!(v["score"], 0.5);
    assert_eq!(v["not_reported"], json!(["caller_id_reputation", "call_pattern_flags"]));
    let comps = v["components"].as_array().unwrap();
    assert_eq!(comps[0]["status"], "scored");
    assert_eq!(comps[0]["reported_input"], "C");
    assert_eq!(comps[1]["status"], "not_reported");
    assert_eq!(comps[1]["reported_input"], Value::Null);
    // No signals at all -> unscored typed verdict, no invented score.
    let (st, v) = request(&addr, "POST", "/api/v1/spam/evaluate", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "caller": "+14075550300", "signals": {}
    })));
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["verdict"], "unscored_no_signals_reported");
    assert_eq!(v["score"], Value::Null);
    assert_eq!(v["not_reported"].as_array().unwrap().len(), 3);
    // Out-of-range reputation is a typed 400.
    let (st, r) = request(&addr, "POST", "/api/v1/spam/evaluate", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "caller": "+14075550400", "signals": {"caller_id_reputation_score": 1.5}
    })));
    assert_eq!(st, 400);
    assert_eq!(r["code"], "invalid_reputation_score");
    // Tenant isolation on verdict records.
    let (st, _) = request(&addr, "GET", &format!("/api/v1/spam/verdicts/{vid}?tenant=tenant-b"), Some(OWNER), None);
    assert_eq!(st, 404);
    let (st, r) = request(&addr, "GET", "/api/v1/spam/verdicts?tenant=tenant-a", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["spam_verdicts"].as_array().unwrap().len(), 4);
    // Unconfigured tenant reads service defaults honestly.
    let (st, r) = request(&addr, "GET", "/api/v1/spam-config?tenant=tenant-b", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["config_origin"], "not_configured_service_defaults_apply");
    // Invalid thresholds are a typed 400.
    let (st, r) = request(&addr, "PUT", "/api/v1/spam-config", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "flag_threshold": 0.9, "block_threshold": 0.2
    })));
    assert_eq!(st, 400);
    assert_eq!(r["code"], "invalid_spam_thresholds");
}

#[test]
fn cm20_state_survives_restart() {
    let (addr, store) = start_server();
    let (st, _) = request(&addr, "PUT", "/api/v1/language-config", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "supported_languages": ["en", "es"], "fallback_language": "en"
    })));
    assert_eq!(st, 200);
    let sid = session(&addr, "tenant-a");
    let (st, _) = request(&addr, "POST", &format!("/api/v1/sessions/{sid}/language"), Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "reported_language": "es", "reported_source": "carrier-language-adapter"
    })));
    assert_eq!(st, 201);
    let (st, v) = request(&addr, "POST", "/api/v1/spam/evaluate", Some(OWNER), Some(&json!({
        "tenant": "tenant-a", "caller": "+14075550100", "signals": {"stir_shaken_attestation": "A"}
    })));
    assert_eq!(st, 201);
    let vid = v["id"].as_str().unwrap().to_string();
    let addr2 = start_server_on(store);
    let (st, r) = request(&addr2, "GET", &format!("/api/v1/sessions/{sid}/language?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["language"], "es");
    assert_eq!(r["switch_history"].as_array().unwrap().len(), 1);
    let (st, r) = request(&addr2, "GET", &format!("/api/v1/spam/verdicts/{vid}?tenant=tenant-a"), Some(OWNER), None);
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["verdict"], "allow");
    let (st, r) = request(&addr2, "GET", "/api/v1/language-config?tenant=tenant-a", Some(OWNER), None);
    assert_eq!(st, 200);
    assert_eq!(r["supported_languages"], json!(["en", "es"]));
}
