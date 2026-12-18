//! Sheets workbook list renderer (W6 slice, driver run
//! 2026-12-05): pure fixtures over `WorkbookView` (the renderer is a
//! pure function of the workbook list). Pins: hostile titles and
//! sheet names escaped, sheet count + names + access rendered, the
//! last-modified date rendered, cell values never carried (the view
//! has no cell data at all), workbooks without a reported access
//! render no access marker, empty list renders its named empty
//! state, and the JSON export behind the wasm export delegates
//! byte-identically (deriving the count from the service view's
//! sheet names) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, WorkbookView};

fn book(id: &str, title: &str) -> WorkbookView {
    WorkbookView {
        id: id.to_string(),
        owner: "owner-1".to_string(),
        title: title.to_string(),
        sheet_names: vec!["Budget".to_string(), "Q1 <actuals>".to_string()],
        created_at: 1_700_000_000,
        updated_at: 1_700_100_000,
        access: Some("owner".to_string()),
    }
}

#[test]
fn workbook_list_renders_fields_and_escapes_values() {
    let books = vec![
        book("w1", "<script>alert(1)</script> finances"),
        book("w2", "Roadmap"),
    ];
    let html = render::render_workbook_list(&books);
    assert!(html.contains("data-workbook-id=\"w1\""), "{html}");
    assert!(html.contains("2 sheets"), "{html}");
    assert!(html.contains("Budget"), "{html}");
    assert!(html.contains("Q1 &lt;actuals&gt;"), "{html}");
    assert!(html.contains("owner"), "{html}");
    // updated_at (2023-11-16) is the rendered date.
    assert!(html.contains("datetime=\"2023-11-16T02:00:00Z\""), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt; finances"),
        "{html}"
    );
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
}

#[test]
fn workbook_list_empty_and_accessless_states() {
    let empty = render::render_workbook_list(&[]);
    assert!(empty.contains("data-empty-state=\"sheets\""), "{empty}");
    let mut shared = book("w9", "Shared plan");
    shared.access = None;
    shared.sheet_names = vec![];
    let html = render::render_workbook_list(&[shared]);
    assert!(!html.contains("workbook-access"), "{html}");
    assert!(!html.contains("workbook-sheet-names"), "{html}");
    assert!(html.contains("0 sheets"), "{html}");
}

#[test]
fn workbook_json_export_delegates_and_errors_honestly() {
    let books = vec![book("w1", "Ada budget")];
    let direct = render::render_workbook_list(&books);
    let via_json = json_render::render_workbook_list_json(
        r#"{"workbooks":[{"id":"w1","owner":"owner-1","title":"Ada budget","sheets":["Budget","Q1 <actuals>"],"sheet_count":2,"grants":[],"created_at":1700000000,"updated_at":1700100000,"access":"owner"}]}"#,
    );
    assert_eq!(direct, via_json);
    let bad = json_render::render_workbook_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("workbook-list"), "{bad}");
}
