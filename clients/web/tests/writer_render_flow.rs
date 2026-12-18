//! Writer transcription job list renderer (W6 slice, driver run
//! 2026-12-09): pure fixtures over `WriterJobView`
//! (the renderer is a pure function of the job list).
//! Pins: hostile source kinds escaped, the language and state
//! rendered, the diarization marker only when set, the created
//! date rendered, empty list renders its named empty state, and
//! the JSON export behind the wasm export delegates
//! byte-identically (the job id, owner, and source blob
//! reference are ignored by serde and never rendered) and
//! errors honestly.

use il_web_client::render;
use il_web_client::{json_render, WriterJobView};

fn job(kind: &str, diarization: bool) -> WriterJobView {
    WriterJobView {
        source_kind: kind.to_string(),
        language: "en".to_string(),
        diarization,
        state: "Queued".to_string(),
        created_at: 1796083200,
    }
}

#[test]
fn writer_list_renders_fields_and_escapes_values() {
    let jobs = vec![job("Upload<Ref>", true), job("VoiceMemoRef", false)];
    let html = render::render_writer_job_list(&jobs);
    assert!(html.contains("Upload&lt;Ref&gt;"), "{html}");
    assert!(html.contains("VoiceMemoRef"), "{html}");
    assert!(html.contains("en"), "{html}");
    assert!(html.contains("Queued"), "{html}");
    assert!(html.contains("Diarization"), "{html}");
    assert_eq!(html.matches("Diarization").count(), 1, "{html}");
    assert!(html.contains("2026-12-01"), "{html}");
    assert!(!html.contains("<Ref>"), "{html}");
}

#[test]
fn writer_list_empty_state() {
    let empty = render::render_writer_job_list(&[]);
    assert!(
        empty.contains("data-empty-state=\"writer-jobs\""),
        "{empty}"
    );
    assert!(!empty.contains("writer-job-list"), "{empty}");
}

#[test]
fn writer_json_export_delegates_and_errors_honestly() {
    let direct = render::render_writer_job_list(&[job("Upload<Ref>", true)]);
    let via_json = json_render::render_writer_job_list_json(
        r#"[{"id":"job-secret-1","owner":"acct-secret-1","source":{"kind":"Upload<Ref>","blob_ref":"blob-secret-1","duration_secs":42,"mime":"audio/wav"},"language":"en","diarization":true,"state":"Queued","engine":null,"blocked_reason":null,"last_error":null,"created_at":1796083200,"updated_at":1796083200}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("acct-secret-1"), "{via_json}");
    assert!(!via_json.contains("blob-secret-1"), "{via_json}");
    assert!(!via_json.contains("job-secret-1"), "{via_json}");
    let bad = json_render::render_writer_job_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("writer-job-list"), "{bad}");
}
