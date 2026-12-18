//! Lane L-30 integration tests for the Scribe writing-assistant
//! surface of `il-writer-service`: in-process HTTP in the
//! `suite_flow` style, mirroring Lane L-27's `api_flow.rs`. The
//! production writing engine is NotWired: a Scribe request run
//! through it must stop at `BlockedOnEngine` and never complete.
//! Completion is exercised ONLY through the test-double writing
//! engine defined here, and its outputs must carry the double's
//! name as engine provenance.

use il_writer_service::scribe::{
    EngineCall, NotWiredWritingEngine, RewriteOp, ScribeRequest, WritingEngine, WritingEngineError,
};
use il_writer_service::{serve, NotWiredEngine, ServiceAuth, WriterConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const TOKEN: &str = "lane30-test-token";
const OWNER: &str = "user-enmanuel";
const OTHER_OWNER: &str = "user-other";
const DOUBLE_NAME: &str = "test-double-writing-engine";

/// Test-double writing engine (test harness only): deterministic
/// echo/transform outputs, honestly named. It also asserts the
/// seam's no-retention property: a server-mode call arriving
/// without the `no_retention` flag is refused.
struct DoubleWritingEngine;

impl WritingEngine for DoubleWritingEngine {
    fn name(&self) -> &str {
        DOUBLE_NAME
    }

    fn generate(&self, req: &ScribeRequest, call: &EngineCall) -> Result<String, WritingEngineError> {
        if call.mode == il_writer_service::scribe::ScribeMode::Server && !call.no_retention {
            return Err(WritingEngineError::Failed(
                "server-mode call without the no_retention flag".to_string(),
            ));
        }
        match &req.op {
            il_writer_service::scribe::ScribeOp::GenerateDraft { prompt, .. } => {
                Ok(format!("Draft from prompt: {prompt}"))
            }
            _ => Err(WritingEngineError::Failed("generate called on a rewrite request".to_string())),
        }
    }

    fn rewrite(
        &self,
        op: RewriteOp,
        text: &str,
        _language: &str,
        call: &EngineCall,
    ) -> Result<String, WritingEngineError> {
        if call.mode == il_writer_service::scribe::ScribeMode::Server && !call.no_retention {
            return Err(WritingEngineError::Failed(
                "server-mode call without the no_retention flag".to_string(),
            ));
        }
        Ok(match op {
            // Keep the first half of the words (rounding up).
            RewriteOp::Shorten => {
                let words: Vec<&str> = text.split_whitespace().collect();
                let keep = words.len().div_ceil(2).max(1);
                words[..keep.min(words.len())].join(" ")
            }
            // Trim, capitalise the first letter, end with a period.
            RewriteOp::Proofread => {
                let t = text.trim();
                let mut chars = t.chars();
                let mut out = match chars.next() {
                    Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
                    None => String::new(),
                };
                if !out.ends_with('.') {
                    out.push('.');
                }
                out
            }
            RewriteOp::Formalize => format!("Dear recipient, {}", text.trim()),
        })
    }
}

fn start(writing: Arc<dyn WritingEngine>, tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path =
        std::env::temp_dir().join(format!("il-writer-scribe-test-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    let config = WriterConfig::with_both_engines(
        ServiceAuth::new(&[TOKEN], None),
        Arc::new(NotWiredEngine),
        writing,
    );
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn start_not_wired(tag: &str) -> (String, PathBuf) {
    start(Arc::new(NotWiredWritingEngine), tag)
}

fn start_double(tag: &str) -> (String, PathBuf) {
    start(Arc::new(DoubleWritingEngine), tag)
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
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    let value: Value = serde_json::from_str(&body_text).unwrap_or(Value::Null);
    (status, value)
}

fn create_generate(addr: &str, owner: &str, mode: &str, language: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/scribe/requests",
        Some(TOKEN),
        Some(&json!({
            "owner": owner,
            "mode": mode,
            "language": language,
            "op": { "kind": "GenerateDraft", "prompt": "Write to Ana about Friday",
                    "context": { "subject": "Friday plan", "thread_excerpt": "Ana: see you Friday?" } }
        })),
    )
}

fn create_rewrite(addr: &str, owner: &str, op: &str, text: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/scribe/requests",
        Some(TOKEN),
        Some(&json!({
            "owner": owner,
            "mode": "Server",
            "language": "en",
            "op": { "kind": "Rewrite", "op": op, "text": text }
        })),
    )
}

fn run_scribe(addr: &str, id: &str, owner: &str) -> (u16, Value) {
    request(addr, "POST", &format!("/api/v1/scribe/requests/{id}/run?owner={owner}"), Some(TOKEN), None)
}

#[test]
fn generate_stops_blocked_on_engine_in_production() {
    let (addr, store) = start_not_wired("gen-blocked");
    let (status, req) = create_generate(&addr, OWNER, "Server", "en");
    assert_eq!(status, 201);
    assert_eq!(req["state"], "Queued");
    assert_eq!(req["owner"], OWNER);
    assert_eq!(req["mode"], "Server");
    assert_eq!(req["language"], "en");
    assert_eq!(req["op"]["kind"], "GenerateDraft");
    assert_eq!(req["op"]["prompt"], "Write to Ana about Friday");
    assert_eq!(req["op"]["context"]["subject"], "Friday plan");
    assert_eq!(req["output"], Value::Null);
    assert_eq!(req["engine"], Value::Null);
    assert_eq!(req["no_retention"], true, "server mode carries the no-retention instruction");
    let id = req["id"].as_str().unwrap().to_string();

    // One run attempt through the production seam: blocked, reason
    // recorded, never completed, output stays null.
    let (status, run) = run_scribe(&addr, &id, OWNER);
    assert_eq!(status, 200);
    assert_eq!(run["state"], "BlockedOnEngine");
    let reason = run["blocked_reason"].as_str().unwrap();
    assert!(reason.contains("not-wired-writing"), "blocked reason names the seam: {reason}");
    assert!(reason.contains("no server writing engine is wired"), "reason: {reason}");
    assert_eq!(run["output"], Value::Null, "a blocked request has no output");
    assert_eq!(run["engine"], Value::Null, "a blocked request claims no engine provenance");

    // A retry is legal and blocks again the same way.
    let (status, run2) = run_scribe(&addr, &id, OWNER);
    assert_eq!(status, 200);
    assert_eq!(run2["state"], "BlockedOnEngine");

    // Unauthenticated calls are 401 on every Scribe route.
    for (method, path) in [
        ("POST", "/api/v1/scribe/requests".to_string()),
        ("GET", "/api/v1/scribe/requests".to_string()),
        ("GET", format!("/api/v1/scribe/requests/{id}")),
        ("POST", format!("/api/v1/scribe/requests/{id}/run")),
    ] {
        let (status, _) = request(&addr, method, &path, None, None);
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
    }
    let _ = std::fs::remove_file(&store);
}

#[test]
fn rewrite_ops_complete_only_via_test_double_with_provenance() {
    let (addr, store) = start_double("rewrite-double");
    // All three SC-2 operations complete through the double, with
    // its name stamped as provenance and deterministic outputs.
    for (op, text, expected) in [
        ("Shorten", "one two three four", "one two"),
        ("Proofread", "hello there", "Hello there."),
        ("Formalize", "see you friday", "Dear recipient, see you friday"),
    ] {
        let (status, req) = create_rewrite(&addr, OWNER, op, text);
        assert_eq!(status, 201, "{op} create");
        assert_eq!(req["op"]["kind"], "Rewrite");
        assert_eq!(req["op"]["op"], op);
        let id = req["id"].as_str().unwrap().to_string();
        let (status, run) = run_scribe(&addr, &id, OWNER);
        assert_eq!(status, 200, "{op} run");
        assert_eq!(run["state"], "Completed", "{op} completes only via the double");
        assert_eq!(run["engine"], DOUBLE_NAME, "{op} output carries the double's provenance");
        assert_eq!(run["output"], expected, "{op} deterministic double output");
        // Running a Completed request is an illegal transition, typed.
        let (status, body) = run_scribe(&addr, &id, OWNER);
        assert_eq!(status, 409, "{op} re-run");
        assert_eq!(body["code"], "illegal_transition");
    }

    // Generate also completes via the double, with provenance.
    let (status, req) = create_generate(&addr, OWNER, "Server", "en");
    assert_eq!(status, 201);
    let id = req["id"].as_str().unwrap().to_string();
    let (status, run) = run_scribe(&addr, &id, OWNER);
    assert_eq!(status, 200);
    assert_eq!(run["state"], "Completed");
    assert_eq!(run["engine"], DOUBLE_NAME);
    assert_eq!(run["output"], "Draft from prompt: Write to Ana about Friday");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn local_mode_rejects_non_english() {
    let (addr, store) = start_not_wired("local-lang");
    // Non-English in Local mode: typed 400 at creation.
    let (status, body) = create_generate(&addr, OWNER, "Local", "es");
    assert_eq!(status, 400);
    assert_eq!(body["code"], "local_mode_english_only");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/scribe/requests",
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "mode": "Local", "language": "fr-CA",
                      "op": { "kind": "Rewrite", "op": "Shorten", "text": "bonjour le monde" } })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "local_mode_english_only");

    // English in Local mode is accepted — and then stops at the
    // engine seam, because no local model is wired either.
    let (status, req) = create_generate(&addr, OWNER, "Local", "en");
    assert_eq!(status, 201);
    assert_eq!(req["no_retention"], false, "local calls send nothing anywhere; no recipient to instruct");
    let id = req["id"].as_str().unwrap().to_string();
    let (status, run) = run_scribe(&addr, &id, OWNER);
    assert_eq!(status, 200);
    assert_eq!(run["state"], "BlockedOnEngine");
    let reason = run["blocked_reason"].as_str().unwrap();
    assert!(reason.contains("no local model is wired"), "local blocked reason names the missing local model: {reason}");
    assert_eq!(run["output"], Value::Null);
    let _ = std::fs::remove_file(&store);
}

#[test]
fn server_mode_language_set_enforced() {
    let (addr, store) = start_double("server-lang");
    // Every language in the 9-set is accepted in Server mode.
    for lang in ["de", "en", "es", "fr", "it", "ja", "nl", "pt", "zh"] {
        let (status, req) = create_generate(&addr, OWNER, "Server", lang);
        assert_eq!(status, 201, "server language {lang} must be accepted");
        assert_eq!(req["language"], lang);
    }
    // A regional variant matches on its primary subtag.
    let (status, req) = create_generate(&addr, OWNER, "Server", "pt-BR");
    assert_eq!(status, 201);
    assert_eq!(req["language"], "pt-BR");

    // Outside the set: typed 400.
    for lang in ["ko", "ru", "ar"] {
        let (status, body) = create_generate(&addr, OWNER, "Server", lang);
        assert_eq!(status, 400, "server language {lang} must be rejected");
        assert_eq!(body["code"], "unsupported_language");
    }
    // Misshapen codes are a distinct typed 400.
    for lang in ["e", "en_US", "english"] {
        let (status, body) = create_generate(&addr, OWNER, "Server", lang);
        assert_eq!(status, 400, "language {lang} must fail shape validation");
        assert_eq!(body["code"], "bad_language");
    }
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cross_owner_scribe_request_is_404() {
    let (addr, store) = start_double("isolation");
    let (_, req) = create_generate(&addr, OWNER, "Server", "en");
    let id = req["id"].as_str().unwrap().to_string();
    let (status, _) = run_scribe(&addr, &id, OWNER);
    assert_eq!(status, 200);

    // Get / run as the other owner: 404, existence not leaked.
    for (method, path) in [
        ("GET", format!("/api/v1/scribe/requests/{id}?owner={OTHER_OWNER}")),
        ("POST", format!("/api/v1/scribe/requests/{id}/run?owner={OTHER_OWNER}")),
    ] {
        let (status, body) = request(&addr, method, &path, Some(TOKEN), None);
        assert_eq!(status, 404, "{method} {path} as another owner must be 404");
        assert_eq!(body["code"], "scribe_request_not_found");
    }

    // The other owner's list is empty; the real owner's has it.
    let (status, list) =
        request(&addr, "GET", &format!("/api/v1/scribe/requests?owner={OTHER_OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(list.as_array().unwrap().is_empty());
    let (status, list) =
        request(&addr, "GET", &format!("/api/v1/scribe/requests?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);

    // And the request itself is untouched by the foreign attempts.
    let (status, fetched) =
        request(&addr, "GET", &format!("/api/v1/scribe/requests/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(fetched["state"], "Completed");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn transcription_surface_unaffected() {
    // One L-27 flow, still green on a server that also carries the
    // Scribe surface: create a transcription job and run it through
    // the (NotWired) production transcription engine.
    let (addr, store) = start_double("transcription-still-works");
    let (status, job) = request(
        &addr,
        "POST",
        "/api/v1/jobs",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "source": { "kind": "UploadRef", "blob_ref": "garage://audio/meeting.wav",
                        "duration_secs": 4, "mime": "audio/wav" },
            "language": "auto",
            "diarization": true
        })),
    );
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Queued");
    let job_id = job["id"].as_str().unwrap().to_string();
    let (status, run) = request(
        &addr,
        "POST",
        &format!("/api/v1/jobs/{job_id}/run?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(run["state"], "BlockedOnEngine");
    assert!(run["blocked_reason"].as_str().unwrap().contains("no transcription engine is wired"));

    // And a Scribe request on the same server is independent of it.
    let (status, req) = create_generate(&addr, OWNER, "Server", "en");
    assert_eq!(status, 201);
    assert_eq!(req["state"], "Queued");
    let (status, jobs) = request(&addr, "GET", &format!("/api/v1/jobs?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(jobs.as_array().unwrap().len(), 1, "the jobs list holds only transcription jobs");
    let (status, reqs) =
        request(&addr, "GET", &format!("/api/v1/scribe/requests?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(reqs.as_array().unwrap().len(), 1, "the scribe list holds only scribe requests");
    let _ = std::fs::remove_file(&store);
}
