//! Org list renderer (W6 slice, driver run 2026-12-07):
//! pure fixtures over `OrgView` (the renderer is a pure
//! function of the org list). Pins: hostile ids and names
//! escaped, member count and created date rendered, empty
//! list renders its named empty state, and the JSON export
//! behind the wasm export delegates byte-identically
//! (ignoring the owner account) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, OrgView};

fn org(id: &str) -> OrgView {
    OrgView {
        id: id.to_string(),
        name: "Acme <Corp>".to_string(),
        member_count: 4,
        // 2026-12-01T00:00:00Z
        created_at: 1_796_083_200,
    }
}

#[test]
fn org_list_renders_fields_and_escapes_values() {
    let orgs = vec![org("o <1>"), org("o2")];
    let html = render::render_org_list(&orgs);
    assert!(html.contains("data-org-id=\"o &lt;1&gt;\""), "{html}");
    assert!(html.contains("Acme &lt;Corp&gt;"), "{html}");
    assert!(html.contains("4 members"), "{html}");
    assert!(html.contains("2026-12-01"), "{html}");
    assert!(!html.contains("<Corp>"), "{html}");
    assert!(!html.contains("<1>"), "{html}");
}

#[test]
fn org_list_empty_state() {
    let empty = render::render_org_list(&[]);
    assert!(empty.contains("data-empty-state=\"orgs\""), "{empty}");
    assert!(!empty.contains("org-list"), "{empty}");
}

#[test]
fn org_json_export_delegates_and_errors_honestly() {
    let direct = render::render_org_list(&[org("o <1>")]);
    let via_json = json_render::render_org_list_json(
        r#"{"orgs":[{"id":"o <1>","name":"Acme <Corp>","owner_account":"OWNER-NEVER-RENDERED","member_count":4,"created_at":1796083200}]}"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("OWNER-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_org_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("org-list"), "{bad}");
}
