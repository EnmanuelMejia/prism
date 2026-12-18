//! Breach finding list renderer (W6 slice, driver run
//! 2026-12-08): pure fixtures over `BreachFindingView`
//! (the renderer is a pure function of the finding list).
//! Pins: hostile breach names escaped, severity and data
//! classes rendered, the acknowledged marker only when
//! the finding was acknowledged, empty list renders its
//! named empty state, and the JSON export behind the wasm
//! export delegates byte-identically (the feed source,
//! breach record id, reference URL, and matching watch
//! ids are ignored by serde and never rendered) and
//! errors honestly.

use il_web_client::render;
use il_web_client::{json_render, BreachFindingView};

fn finding(name: &str) -> BreachFindingView {
    BreachFindingView {
        breach_name: name.to_string(),
        identifier: "alice@example.com".to_string(),
        breach_date: "2024-03-15".to_string(),
        severity: Some("high".to_string()),
        data_classes: vec!["Email addresses".to_string(), "Passwords".to_string()],
        acked: true,
    }
}

#[test]
fn breach_list_renders_fields_and_escapes_values() {
    let findings = vec![finding("Mega<Leak>"), finding("Other Breach")];
    let html = render::render_breach_finding_list(&findings);
    assert!(html.contains("Mega&lt;Leak&gt;"), "{html}");
    assert!(html.contains("alice@example.com"), "{html}");
    assert!(html.contains("2024-03-15"), "{html}");
    assert!(html.contains("high"), "{html}");
    assert!(html.contains("Email addresses, Passwords"), "{html}");
    assert!(html.contains("Acknowledged"), "{html}");
    assert!(!html.contains("<Leak>"), "{html}");
}

#[test]
fn breach_list_optional_fields_and_empty_state() {
    let mut plain = finding("Plain Breach");
    plain.severity = None;
    plain.data_classes = Vec::new();
    plain.acked = false;
    let html = render::render_breach_finding_list(&[plain]);
    assert!(!html.contains("breach-finding-severity"), "{html}");
    assert!(!html.contains("breach-finding-data-classes"), "{html}");
    assert!(!html.contains("breach-finding-acked"), "{html}");
    let empty = render::render_breach_finding_list(&[]);
    assert!(
        empty.contains("data-empty-state=\"breach-findings\""),
        "{empty}"
    );
    assert!(!empty.contains("breach-finding-list"), "{empty}");
}

#[test]
fn breach_json_export_delegates_and_errors_honestly() {
    let direct = render::render_breach_finding_list(&[finding("Mega<Leak>")]);
    let via_json = json_render::render_breach_finding_list_json(
        r#"{"findings":[{"breach_id":"b-1","source":"test-double-feed","breach_name":"Mega<Leak>","breach_date":"2024-03-15","data_classes":["Email addresses","Passwords"],"severity":"high","reference":"https://example.invalid/ref","identifier":"alice@example.com","watch_ids":["w-1"],"acked":true,"acked_at":1796083200}],"count":1,"unacked_count":0}"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("test-double-feed"), "{via_json}");
    assert!(!via_json.contains("example.invalid"), "{via_json}");
    assert!(!via_json.contains("w-1"), "{via_json}");
    let bad = json_render::render_breach_finding_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("breach-finding-list"), "{bad}");
}
