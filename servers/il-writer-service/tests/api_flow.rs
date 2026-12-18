//! Lane L-27 integration tests for `il-writer-service`: in-process
//! HTTP in the `suite_flow` style. The production engine is
//! NotWired: a job run through it must stop at `BlockedOnEngine`
//! and never complete. Completion is exercised ONLY through the
//! test-double engine defined here, and its transcripts must carry
//! the double's name as engine provenance.

use il_writer_service::{
    serve, EngineError, NotWiredEngine, Segment, ServiceAuth, TranscriptDraft, TranscriptionEngine,
    TranscriptionJob, WriterConfig,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const TOKEN: &str = "lane27-test-token";
const OWNER: &str = "user-enmanuel";
const OTHER_OWNER: &str = "user-other";
const DOUBLE_NAME: &str = "test-double-engine";

/// Test-double engine (test harness only): returns a fixed
/// two-segment draft. Its name is stamped as provenance on every
/// transcript it produces, so its output is never mistaken for a
/// real engine's.
struct DoubleEngine;

impl TranscriptionEngine for DoubleEngine {
    fn name(&self) -> &str {
        DOUBLE_NAME
    }

    fn transcribe(&self, _job: &TranscriptionJob) -> Result<TranscriptDraft, EngineError> {
        Ok(TranscriptDraft {
            segments: vec![
                Segment {
                    start_ms: 0,
                    end_ms: 1_500,
                    speaker: Some(0),
                    text: "Hello world.".to_string(),
                },
                Segment {
                    start_ms: 1_500,
                    end_ms: 3_250,
                    speaker: Some(1),
                    text: "Hi there friend.".to_string(),
                },
            ],
            language_detected: Some("en".to_string()),
        })
    }
}

/// A wired-but-failing engine (test harness only): drives the
/// `Failed` arm of the seam.
struct FailingEngine;

impl TranscriptionEngine for FailingEngine {
    fn name(&self) -> &str {
        "failing-engine"
    }

    fn transcribe(&self, _job: &TranscriptionJob) -> Result<TranscriptDraft, EngineError> {
        Err(EngineError::Failed("synthetic engine failure".to_string()))
    }
}

fn start(engine: Arc<dyn TranscriptionEngine>, tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path =
        std::env::temp_dir().join(format!("il-writer-test-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    let config = WriterConfig::with_engine(ServiceAuth::new(&[TOKEN], None), engine);
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn start_not_wired(tag: &str) -> (String, PathBuf) {
    start(Arc::new(NotWiredEngine), tag)
}

fn start_double(tag: &str) -> (String, PathBuf) {
    start(Arc::new(DoubleEngine), tag)
}

fn request_raw(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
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
    (status, body_text)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let (status, text) = request_raw(addr, method, path, token, body);
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value)
}

fn create_job(addr: &str, owner: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/jobs",
        Some(TOKEN),
        Some(&json!({
            "owner": owner,
            "source": { "kind": "UploadRef", "blob_ref": "garage://audio/meeting.wav",
                        "duration_secs": 4, "mime": "audio/wav" },
            "language": "auto",
            "diarization": true
        })),
    )
}

fn run_job(addr: &str, id: &str, owner: &str) -> (u16, Value) {
    request(addr, "POST", &format!("/api/v1/jobs/{id}/run?owner={owner}"), Some(TOKEN), None)
}

#[test]
fn create_then_run_with_not_wired_blocks_and_transcript_stays_404() {
    let (addr, store) = start_not_wired("blocked");
    let (status, job) = create_job(&addr, OWNER);
    assert_eq!(status, 201);
    assert_eq!(job["state"], "Queued");
    assert_eq!(job["owner"], OWNER);
    assert_eq!(job["source"]["kind"], "UploadRef");
    assert_eq!(job["source"]["blob_ref"], "garage://audio/meeting.wav");
    assert_eq!(job["source"]["duration_secs"], 4);
    assert_eq!(job["language"], "auto");
    assert_eq!(job["diarization"], true);
    assert_eq!(job["engine"], Value::Null);
    let id = job["id"].as_str().unwrap().to_string();

    // Transcript before any run: 404.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{id}/transcript?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "transcript_not_found");

    // One processing attempt through the production seam: blocked,
    // reason recorded, never completed, no provenance claimed.
    let (status, run) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 200);
    assert_eq!(run["state"], "BlockedOnEngine");
    let reason = run["blocked_reason"].as_str().unwrap();
    assert!(reason.contains("not-wired"), "blocked reason names the seam: {reason}");
    assert!(reason.contains("no transcription engine is wired"), "reason: {reason}");
    assert_eq!(run["engine"], Value::Null, "a blocked job claims no engine provenance");

    // A retry is legal and blocks again the same way.
    let (status, run2) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 200);
    assert_eq!(run2["state"], "BlockedOnEngine");

    // Still no transcript.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{id}/transcript?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "transcript_not_found");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn run_with_test_double_completes_with_provenance_and_exact_exports() {
    let (addr, store) = start_double("double");
    let (status, job) = create_job(&addr, OWNER);
    assert_eq!(status, 201);
    let id = job["id"].as_str().unwrap().to_string();

    let (status, run) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 200);
    assert_eq!(run["state"], "Completed");
    assert_eq!(run["engine"], DOUBLE_NAME, "job carries the double's provenance");

    let (status, t) = request(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{id}/transcript?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(t["job_id"], id);
    assert_eq!(t["engine"], DOUBLE_NAME, "transcript provenance is the double, never a real engine");
    assert_eq!(t["language_detected"], "en");
    assert_eq!(t["revision"], 0);
    assert_eq!(t["edited"], false);
    assert_eq!(t["segments"].as_array().unwrap().len(), 2);
    assert_eq!(t["segments"][0]["speaker"], 0);
    assert_eq!(t["segments"][0]["text"], "Hello world.");
    assert_eq!(t["stats"]["word_count"], 5);
    assert_eq!(t["stats"]["segment_count"], 2);
    assert_eq!(t["stats"]["duration_ms"], 3_250);

    // Exact-format exports.
    let (status, txt) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{id}/transcript?owner={OWNER}&format=txt"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(txt, "Speaker 0: Hello world.\nSpeaker 1: Hi there friend.\n");

    let (status, srt) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{id}/transcript?owner={OWNER}&format=srt"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        srt,
        "1\n00:00:00,000 --> 00:00:01,500\nSpeaker 0: Hello world.\n\n\
         2\n00:00:01,500 --> 00:00:03,250\nSpeaker 1: Hi there friend.\n"
    );

    let (status, vtt) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{id}/transcript/export?owner={OWNER}&format=vtt"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(
        vtt,
        "WEBVTT\n\n\
         00:00:00.000 --> 00:00:01.500\nSpeaker 0: Hello world.\n\n\
         00:00:01.500 --> 00:00:03.250\nSpeaker 1: Hi there friend.\n"
    );

    // An unknown export format is a typed 400.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{id}/transcript?owner={OWNER}&format=docx"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_format");

    // Running a Completed job is an illegal transition, typed.
    let (status, body) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn segment_edit_bumps_revision_sets_edited_and_keeps_provenance() {
    let (addr, store) = start_double("edit");
    let (_, job) = create_job(&addr, OWNER);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, _) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 200);

    let (status, t) = request(
        &addr,
        "POST",
        &format!("/api/v1/jobs/{id}/segments/0/edit?owner={OWNER}"),
        Some(TOKEN),
        Some(&json!({ "text": "Hello world, edited.", "speaker": 3 })),
    );
    assert_eq!(status, 200);
    assert_eq!(t["revision"], 1);
    assert_eq!(t["edited"], true);
    assert_eq!(t["engine"], DOUBLE_NAME, "an edit never rewrites engine provenance");
    assert_eq!(t["segments"][0]["text"], "Hello world, edited.");
    assert_eq!(t["segments"][0]["speaker"], 3);
    assert_eq!(t["segments"][1]["text"], "Hi there friend.", "other segments untouched");
    assert_eq!(t["stats"]["word_count"], 6);

    // The edit is visible through the transcript endpoint and exports.
    let (status, txt) = request_raw(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{id}/transcript?owner={OWNER}&format=txt"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(txt, "Speaker 3: Hello world, edited.\nSpeaker 1: Hi there friend.\n");

    // Out-of-range segment: typed 404.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/jobs/{id}/segments/9/edit?owner={OWNER}"),
        Some(TOKEN),
        Some(&json!({ "text": "nope" })),
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "segment_not_found");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn segment_edit_on_uncompleted_job_is_409() {
    let (addr, store) = start_not_wired("edit-blocked");
    let (_, job) = create_job(&addr, OWNER);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, _) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 200);
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/jobs/{id}/segments/0/edit?owner={OWNER}"),
        Some(TOKEN),
        Some(&json!({ "text": "nope" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "transcript_not_ready");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn failing_engine_lands_failed_and_failed_is_terminal() {
    let (addr, store) = start(Arc::new(FailingEngine), "failing");
    let (_, job) = create_job(&addr, OWNER);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, run) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 200);
    assert_eq!(run["state"], "Failed");
    assert!(run["last_error"].as_str().unwrap().contains("failing-engine"));
    assert_eq!(run["engine"], Value::Null);
    // Failed is terminal: another run is an illegal transition.
    let (status, body) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 409);
    assert_eq!(body["code"], "illegal_transition");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn cross_owner_is_404_everywhere() {
    let (addr, store) = start_double("isolation");
    let (_, job) = create_job(&addr, OWNER);
    let id = job["id"].as_str().unwrap().to_string();
    let (status, _) = run_job(&addr, &id, OWNER);
    assert_eq!(status, 200);

    // Get / transcript / run / edit / delete as the other owner: 404.
    for (method, path, body) in [
        ("GET", format!("/api/v1/jobs/{id}?owner={OTHER_OWNER}"), None),
        ("GET", format!("/api/v1/jobs/{id}/transcript?owner={OTHER_OWNER}"), None),
        ("POST", format!("/api/v1/jobs/{id}/run?owner={OTHER_OWNER}"), None),
        (
            "POST",
            format!("/api/v1/jobs/{id}/segments/0/edit?owner={OTHER_OWNER}"),
            Some(json!({ "text": "hijack" })),
        ),
        ("DELETE", format!("/api/v1/jobs/{id}?owner={OTHER_OWNER}"), None),
    ] {
        let (status, resp) = request(&addr, method, &path, Some(TOKEN), body.as_ref());
        assert_eq!(status, 404, "{method} {path} as another owner must be 404");
        assert_eq!(resp["code"], "job_not_found");
    }

    // The other owner's list is empty; the real owner's list has it.
    let (status, jobs) =
        request(&addr, "GET", &format!("/api/v1/jobs?owner={OTHER_OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert!(jobs.as_array().unwrap().is_empty());
    let (status, jobs) =
        request(&addr, "GET", &format!("/api/v1/jobs?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(jobs.as_array().unwrap().len(), 1);

    // And the job itself is untouched by the foreign attempts.
    let (status, fetched) =
        request(&addr, "GET", &format!("/api/v1/jobs/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(fetched["state"], "Completed");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn delete_cancels_non_terminal_and_record_deletes_completed() {
    let (addr, store) = start_double("delete");
    // Non-terminal (Queued): delete cancels it.
    let (_, job) = create_job(&addr, OWNER);
    let queued_id = job["id"].as_str().unwrap().to_string();
    let (status, del) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/jobs/{queued_id}?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(del["deleted"], true);
    assert_eq!(del["cancelled"], true);
    assert_eq!(del["record_delete"], false);
    assert_eq!(del["state_before"], "Queued");
    let (status, _) =
        request(&addr, "GET", &format!("/api/v1/jobs/{queued_id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 404, "a cancelled job is gone and can never run");

    // Completed: delete is a record delete, transcript included.
    let (_, job) = create_job(&addr, OWNER);
    let done_id = job["id"].as_str().unwrap().to_string();
    let (status, _) = run_job(&addr, &done_id, OWNER);
    assert_eq!(status, 200);
    let (status, del) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/jobs/{done_id}?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(del["deleted"], true);
    assert_eq!(del["cancelled"], false);
    assert_eq!(del["record_delete"], true);
    assert_eq!(del["state_before"], "Completed");
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/jobs/{done_id}/transcript?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 404, "the transcript is deleted with the record");
    let _ = std::fs::remove_file(&store);
}

#[test]
fn create_validation_is_typed() {
    let (addr, store) = start_not_wired("validation");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/jobs",
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "source": { "kind": "UploadRef", "blob_ref": "  " } })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_request");
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/jobs",
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "source": { "kind": "CarrierPigeon", "blob_ref": "x" } })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "bad_source_kind");

    // The other source kinds and a language code are accepted.
    for kind in ["MeetRecordingRef", "VoiceMemoRef"] {
        let (status, job) = request(
            &addr,
            "POST",
            "/api/v1/jobs",
            Some(TOKEN),
            Some(&json!({ "owner": OWNER,
                          "source": { "kind": kind, "blob_ref": "garage://audio/x.m4a" },
                          "language": "es" })),
        );
        assert_eq!(status, 201, "{kind} must be accepted");
        assert_eq!(job["source"]["kind"], kind);
        assert_eq!(job["language"], "es");
        assert_eq!(job["diarization"], false);
    }
    let _ = std::fs::remove_file(&store);
}

#[test]
fn unauthenticated_is_401() {
    let (addr, store) = start_not_wired("unauth");
    let (_, job) = create_job(&addr, OWNER);
    let id = job["id"].as_str().unwrap().to_string();
    for (method, path, body) in [
        ("POST", "/api/v1/jobs".to_string(), Some(json!({ "source": { "kind": "UploadRef", "blob_ref": "x" } }))),
        ("GET", "/api/v1/jobs".to_string(), None),
        ("GET", format!("/api/v1/jobs/{id}"), None),
        ("POST", format!("/api/v1/jobs/{id}/run"), None),
        ("GET", format!("/api/v1/jobs/{id}/transcript"), None),
        ("DELETE", format!("/api/v1/jobs/{id}"), None),
        ("POST", format!("/api/v1/jobs/{id}/segments/0/edit"), Some(json!({ "text": "x" }))),
    ] {
        let (status, _) = request(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "{method} {path} without a token must be 401");
        let (status, _) = request(&addr, method, &path, Some("wrong-token"), body.as_ref());
        assert_eq!(status, 401, "{method} {path} with a bad token must be 401");
    }
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-writer-service");
    let _ = std::fs::remove_file(&store);
}
