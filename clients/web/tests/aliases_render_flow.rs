//! Aliases list renderer (W6 slice, driver run 2026-12-05):
//! pure fixtures over `AliasView` (the renderer is a pure
//! function of the alias list). Pins: hostile addresses, labels
//! and targets escaped, kind + state + label + target +
//! forward count rendered, the last-modified date rendered,
//! aliases without a label render no label marker, empty list
//! renders its named empty state, and the JSON export behind
//! the wasm export delegates byte-identically (ignoring the
//! service view's reply/send counters) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, AliasView};

fn alias(id: &str, address: &str) -> AliasView {
    AliasView {
        id: id.to_string(),
        account_id: "owner-1".to_string(),
        address: address.to_string(),
        kind: "hide_my_email".to_string(),
        target: "real@example.com".to_string(),
        state: "active".to_string(),
        label: Some("Shopping <sites>".to_string()),
        forward_count: 7,
        created_at: 1_700_000_000,
        updated_at: 1_700_100_000,
    }
}

#[test]
fn alias_list_renders_fields_and_escapes_values() {
    let aliases = vec![
        alias("a1", "<script>alert(1)</script>@alias.example.com"),
        alias("a2", "news@alias.example.com"),
    ];
    let html = render::render_alias_list(&aliases);
    assert!(html.contains("data-alias-id=\"a1\""), "{html}");
    assert!(html.contains("hide_my_email"), "{html}");
    assert!(html.contains("active"), "{html}");
    assert!(html.contains("Shopping &lt;sites&gt;"), "{html}");
    assert!(html.contains("real@example.com"), "{html}");
    assert!(html.contains("7 forwards"), "{html}");
    // updated_at (2023-11-16) is the rendered date.
    assert!(html.contains("datetime=\"2023-11-16T02:00:00Z\""), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;@alias.example.com"),
        "{html}"
    );
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
}

#[test]
fn alias_list_empty_and_labelless_states() {
    let empty = render::render_alias_list(&[]);
    assert!(empty.contains("data-empty-state=\"aliases\""), "{empty}");
    let mut plain = alias("a9", "plain@alias.example.com");
    plain.label = None;
    let html = render::render_alias_list(&[plain]);
    assert!(!html.contains("alias-label"), "{html}");
}

#[test]
fn alias_json_export_delegates_and_errors_honestly() {
    let aliases = vec![alias("a1", "shop@alias.example.com")];
    let direct = render::render_alias_list(&aliases);
    let via_json = json_render::render_alias_list_json(
        r#"{"aliases":[{"id":"a1","account_id":"owner-1","address":"shop@alias.example.com","kind":"hide_my_email","target":"real@example.com","state":"active","label":"Shopping <sites>","forward_count":7,"reply_count":2,"send_count":1,"created_at":1700000000,"updated_at":1700100000}]}"#,
    );
    assert_eq!(direct, via_json);
    let bad = json_render::render_alias_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("alias-list"), "{bad}");
}
