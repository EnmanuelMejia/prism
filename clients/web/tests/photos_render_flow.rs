//! Photos timeline list renderer (W6 slice, driver run
//! 2026-12-04): pure fixtures over `PhotoView` (the renderer is a
//! pure function of the photo list). Pins: hostile filenames
//! escaped, mime + dimensions rendered, the effective date is the
//! capture time when known and the import time otherwise, Drive
//! blob references never rendered, favorite/archived photos
//! marked, empty list renders its named empty state, and the JSON
//! export behind the wasm export delegates byte-identically and
//! errors honestly.

use il_web_client::render;
use il_web_client::{json_render, PhotoView};

fn photo(id: &str, filename: &str) -> PhotoView {
    PhotoView {
        id: id.to_string(),
        owner: "owner-1".to_string(),
        drive_blob_id: "secret-blob-ref-1".to_string(),
        filename: filename.to_string(),
        mime: "image/jpeg".to_string(),
        width: Some(4032),
        height: Some(3024),
        taken_at: Some(1_700_000_000),
        imported_at: 1_700_100_000,
        favorite: false,
        archived: false,
    }
}

#[test]
fn photo_list_renders_fields_and_escapes_values() {
    let photos = vec![
        photo("p1", "<script>alert(1)</script>.jpg"),
        photo("p2", "beach.png"),
    ];
    let html = render::render_photo_list(&photos);
    assert!(html.contains("data-photo-id=\"p1\""), "{html}");
    assert!(html.contains("image/jpeg"), "{html}");
    assert!(html.contains("4032×3024"), "{html}");
    // taken_at (2023-11-14) wins over imported_at as the date.
    assert!(html.contains("datetime=\"2023-11-14T22:13:20Z\""), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.jpg"),
        "{html}"
    );
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        !html.contains("secret-blob-ref-1"),
        "blob ref must never render: {html}"
    );
}

#[test]
fn photo_list_empty_favorite_archived_and_dateless_states() {
    let empty = render::render_photo_list(&[]);
    assert!(empty.contains("data-empty-state=\"photos\""), "{empty}");
    let mut marked = photo("p9", "old.tiff");
    marked.favorite = true;
    marked.archived = true;
    marked.width = None;
    marked.height = None;
    marked.taken_at = None;
    let html = render::render_photo_list(&[marked]);
    assert!(html.contains("data-favorite=\"true\""), "{html}");
    assert!(html.contains("data-archived=\"true\""), "{html}");
    assert!(!html.contains("photo-dimensions"), "{html}");
    // No capture time: the import time (2023-11-16) is the date.
    assert!(html.contains("datetime=\"2023-11-16T02:00:00Z\""), "{html}");
}

#[test]
fn photo_json_export_delegates_and_errors_honestly() {
    let photos = vec![photo("p1", "ada.jpg")];
    let direct = render::render_photo_list(&photos);
    let via_json = json_render::render_photo_list_json(
        r#"{"photos":[{"id":"p1","owner":"owner-1","drive_blob_id":"secret-blob-ref-1","filename":"ada.jpg","mime":"image/jpeg","width":4032,"height":3024,"taken_at":1700000000,"imported_at":1700100000,"favorite":false,"archived":false}]}"#,
    );
    assert_eq!(direct, via_json);
    let bad = json_render::render_photo_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("photo-list"), "{bad}");
}
