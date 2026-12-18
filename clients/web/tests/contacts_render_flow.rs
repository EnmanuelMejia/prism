//! Contacts list renderer (W6 slice, driver run 2026-12-04):
//! pure fixtures over `ContactView` (the renderer is a pure
//! function of the contact list). Pins: hostile names/values
//! escaped, org/title + typed email/phone values + group labels
//! rendered, photo references never rendered, favorite/trashed
//! contacts marked, empty list renders its named empty state,
//! and the JSON export behind the wasm export delegates
//! byte-identically and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, ContactTypedValue, ContactView};

fn contact(id: &str, fn_name: &str) -> ContactView {
    ContactView {
        id: id.to_string(),
        book_id: "book-1".to_string(),
        fn_name: fn_name.to_string(),
        org: Some("Interstitium Labs".to_string()),
        title: None,
        emails: vec![ContactTypedValue {
            kind: "work".to_string(),
            value: "ada@example.com".to_string(),
        }],
        phones: vec![],
        groups: vec!["team".to_string()],
        photo_ref: Some("secret-photo-ref-1".to_string()),
        favorite: false,
        trashed: false,
    }
}

#[test]
fn contact_list_renders_fields_and_escapes_values() {
    let contacts = vec![
        contact("c1", "<script>alert(1)</script>"),
        contact("c2", "Grace Hopper"),
    ];
    let html = render::render_contact_list(&contacts);
    assert!(html.contains("data-contact-id=\"c1\""), "{html}");
    assert!(html.contains("data-book-id=\"book-1\""), "{html}");
    assert!(html.contains("Interstitium Labs"), "{html}");
    assert!(html.contains("data-kind=\"work\""), "{html}");
    assert!(html.contains("ada@example.com"), "{html}");
    assert!(html.contains("team"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        !html.contains("secret-photo-ref-1"),
        "photo ref must never render: {html}"
    );
}

#[test]
fn contact_list_empty_favorite_and_trashed_states_are_named() {
    let empty = render::render_contact_list(&[]);
    assert!(empty.contains("data-empty-state=\"contacts\""), "{empty}");
    let mut marked = contact("c9", "Old Contact");
    marked.favorite = true;
    marked.trashed = true;
    let html = render::render_contact_list(&[marked]);
    assert!(html.contains("data-favorite=\"true\""), "{html}");
    assert!(html.contains("data-trashed=\"true\""), "{html}");
}

#[test]
fn contact_json_export_delegates_and_errors_honestly() {
    let contacts = vec![contact("c1", "Ada Lovelace")];
    let direct = render::render_contact_list(&contacts);
    let via_json = json_render::render_contact_list_json(
        r#"{"contacts":[{"id":"c1","book_id":"book-1","fn_name":"Ada Lovelace","org":"Interstitium Labs","title":null,"emails":[{"kind":"work","value":"ada@example.com"}],"phones":[],"groups":["team"],"photo_ref":"secret-photo-ref-1","favorite":false,"trashed":false,"etag":"\"abc\""}]}"#,
    );
    assert_eq!(direct, via_json);
    let bad = json_render::render_contact_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("contact-list"), "{bad}");
}
