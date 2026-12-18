//! Drive file list renderer (W6 slice, driver run 2026-12-03):
//! pure fixtures over `DriveNode` (the renderer is a pure function
//! of the node list). Pins: hostile names escaped, folder/file
//! kinds + registered sizes rendered, blob references never
//! rendered, trashed nodes marked, empty list renders its named
//! empty state, and the JSON export behind the wasm export
//! delegates byte-identically and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, DriveNode};

fn node(id: &str, name: &str, is_folder: bool, size: Option<u64>) -> DriveNode {
    DriveNode {
        id: id.to_string(),
        owner_id: "owner-1".to_string(),
        parent_id: None,
        name: name.to_string(),
        is_folder,
        size_bytes: size,
        blob_ref: if is_folder { None } else { Some("secret-blob-ref-1".to_string()) },
        trashed: false,
        effective_role: Some("owner".to_string()),
        created_at: 1_767_225_600,
        modified_at: 1_767_225_600,
    }
}

#[test]
fn drive_list_renders_kinds_sizes_and_escapes_names() {
    let nodes = vec![
        node("n1", "<script>alert(1)</script>", false, Some(2048)),
        node("n2", "Documents", true, None),
    ];
    let html = render::render_drive_node_list(&nodes);
    assert!(html.contains("data-kind=\"file\""), "{html}");
    assert!(html.contains("data-kind=\"folder\""), "{html}");
    assert!(html.contains("2048 byte(s)"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "{html}");
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(!html.contains("secret-blob-ref-1"), "blob ref must never render: {html}");
}

#[test]
fn drive_list_empty_and_trashed_states_are_named() {
    let empty = render::render_drive_node_list(&[]);
    assert!(empty.contains("data-empty-state=\"drive-files\""), "{empty}");
    let mut trashed = node("n9", "old.txt", false, Some(3));
    trashed.trashed = true;
    let html = render::render_drive_node_list(&[trashed]);
    assert!(html.contains("data-trashed=\"true\""), "{html}");
}

#[test]
fn drive_json_export_delegates_and_errors_honestly() {
    let nodes = vec![node("n1", "a.txt", false, Some(7))];
    let direct = render::render_drive_node_list(&nodes);
    // The bridge's input shape is the Drive service's true
    // shape (corrected 2026-12-16): the bare array of
    // `node_json` views — core `Node` serialization (nested
    // `NodeKind` kind, `parent` field) plus `effective_role`.
    let via_json = json_render::render_drive_node_list_json(
        r#"[{"id":"n1","owner_id":"owner-1","parent":null,"kind":{"type":"file","size_bytes":7,"blob_ref":"secret-blob-ref-1"},"name":"a.txt","trashed":false,"effective_role":"owner","created_at":1767225600,"modified_at":1767225600}]"#,
    );
    assert_eq!(direct, via_json);
    let bad = json_render::render_drive_node_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("drive-node-list"), "{bad}");
}
