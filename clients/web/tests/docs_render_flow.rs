//! Docs document list renderer (W6 slice, driver run
//! 2026-12-04): pure fixtures over `DocView` (the renderer is a
//! pure function of the document list). Pins: hostile titles
//! escaped, block count + revision + access rendered, the
//! last-modified date rendered, Drive node references never
//! rendered, documents without a reported access render no
//! access marker, empty list renders its named empty state, and
//! the JSON export behind the wasm export delegates
//! byte-identically (counting the service view's blocks) and
//! errors honestly.

use il_web_client::render;
use il_web_client::{json_render, DocView};

fn doc(id: &str, title: &str) -> DocView {
    DocView {
        id: id.to_string(),
        owner: "owner-1".to_string(),
        drive_node_id: Some("secret-drive-node-1".to_string()),
        title: title.to_string(),
        block_count: 3,
        created_at: 1_700_000_000,
        updated_at: 1_700_100_000,
        revision: 7,
        access: Some("owner".to_string()),
    }
}

#[test]
fn doc_list_renders_fields_and_escapes_values() {
    let docs = vec![
        doc("d1", "<script>alert(1)</script> notes"),
        doc("d2", "Roadmap"),
    ];
    let html = render::render_doc_list(&docs);
    assert!(html.contains("data-doc-id=\"d1\""), "{html}");
    assert!(html.contains("3 blocks"), "{html}");
    assert!(html.contains("r7"), "{html}");
    assert!(html.contains("owner"), "{html}");
    // updated_at (2023-11-16) is the rendered date.
    assert!(html.contains("datetime=\"2023-11-16T02:00:00Z\""), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt; notes"),
        "{html}"
    );
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        !html.contains("secret-drive-node-1"),
        "drive node ref must never render: {html}"
    );
}

#[test]
fn doc_list_empty_and_accessless_states() {
    let empty = render::render_doc_list(&[]);
    assert!(empty.contains("data-empty-state=\"docs\""), "{empty}");
    let mut shared = doc("d9", "Shared brief");
    shared.access = None;
    shared.drive_node_id = None;
    shared.block_count = 0;
    let html = render::render_doc_list(&[shared]);
    assert!(!html.contains("doc-access"), "{html}");
    assert!(html.contains("0 blocks"), "{html}");
}

#[test]
fn doc_json_export_delegates_and_errors_honestly() {
    let docs = vec![doc("d1", "Ada notes")];
    let direct = render::render_doc_list(&docs);
    let via_json = json_render::render_doc_list_json(
        r#"{"documents":[{"id":"d1","owner":"owner-1","drive_node_id":"secret-drive-node-1","title":"Ada notes","blocks":[{},{},{}],"created_at":1700000000,"updated_at":1700100000,"version":7,"revision":7,"access":"owner"}]}"#,
    );
    assert_eq!(direct, via_json);
    let bad = json_render::render_doc_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("doc-list"), "{bad}");
}
