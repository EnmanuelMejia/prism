//! Fax job list renderer (W6 slice, driver run 2026-12-06):
//! pure fixtures over `FaxJobView` (the renderer is a pure
//! function of the job list). Pins: hostile ids and numbers
//! escaped, direction / sender / recipient / pages / state and
//! created time rendered, the contact label present only when
//! set, empty list renders its named empty state, and the JSON
//! export behind the wasm export delegates byte-identically
//! (ignoring the service view's tenant, cover, document, and
//! error fields) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, FaxJobView};

fn job(id: &str) -> FaxJobView {
    FaxJobView {
        id: id.to_string(),
        direction: "outbound".to_string(),
        from: "+15551234567".to_string(),
        to: "+15557654321".to_string(),
        pages: 3,
        state: "Delivered".to_string(),
        // 2026-06-08T09:30:00Z.
        created_at: 1_780_911_000,
        contact: Some("Acme Legal".to_string()),
    }
}

#[test]
fn fax_job_list_renders_fields_and_escapes_values() {
    let jobs = vec![job("f <1>"), job("f2")];
    let html = render::render_fax_job_list(&jobs);
    assert!(html.contains("data-fax-id=\"f &lt;1&gt;\""), "{html}");
    assert!(html.contains("outbound"), "{html}");
    assert!(html.contains("+15551234567"), "{html}");
    assert!(html.contains("+15557654321"), "{html}");
    assert!(html.contains("3 pages"), "{html}");
    assert!(html.contains("Delivered"), "{html}");
    assert!(html.contains("2026-06-08"), "{html}");
    assert!(html.contains("09:30"), "{html}");
    assert!(html.contains("Acme Legal"), "{html}");
    assert!(!html.contains("<1>"), "{html}");
}

#[test]
fn fax_job_list_empty_and_contactless_states() {
    let empty = render::render_fax_job_list(&[]);
    assert!(empty.contains("data-empty-state=\"fax-jobs\""), "{empty}");
    let mut plain = job("plain");
    plain.contact = None;
    let html = render::render_fax_job_list(&[plain]);
    assert!(!html.contains("fax-job-contact"), "{html}");
}

#[test]
fn fax_json_export_delegates_and_errors_honestly() {
    let direct = render::render_fax_job_list(&[job("f <1>")]);
    let via_json = json_render::render_fax_job_list_json(
        r#"[{"id":"f <1>","tenant_id":"TENANT-NEVER-RENDERED","direction":"outbound","from":"+15551234567","to":"+15557654321","pages":3,"state":"Delivered","core_state":"Delivered","transport":"carrier","carrier":null,"attempts":1,"cover_page_text":"COVER-NEVER-RENDERED","last_error":"ERROR-NEVER-RENDERED","created_at":1780911000,"source":"api","email_from":null,"contact":"Acme Legal","attachments":[],"documents":[],"document_count":0}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("TENANT-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("COVER-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("ERROR-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_fax_job_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("fax-job-list"), "{bad}");
}
