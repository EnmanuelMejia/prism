//! Mail message list renderer (W6 slice, driver run 2026-12-06):
//! pure fixtures over `MailMessageView` (the renderer is a pure
//! function of the message list). Pins: hostile ids, senders, and
//! subjects escaped, recipients and date rendered, the unread /
//! starred / attachment markers present only when set, empty
//! list renders its named empty state, and the JSON export
//! behind the wasm export delegates byte-identically (ignoring
//! body, bcc, and attachment-record fields) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, MailMessageView};

fn message(id: &str) -> MailMessageView {
    MailMessageView {
        id: id.to_string(),
        from: "Alice <alice@example.org>".to_string(),
        to: vec!["bob@example.org".to_string()],
        subject: "Quarterly report".to_string(),
        // 2026-06-08T09:30:00Z.
        date: 1_780_911_000,
        read: true,
        starred: false,
        attachment_count: 0,
    }
}

#[test]
fn mail_message_list_renders_fields_and_escapes_values() {
    let messages = vec![message("m <1>"), message("m2")];
    let html = render::render_mail_message_list(&messages);
    assert!(html.contains("data-message-id=\"m &lt;1&gt;\""), "{html}");
    assert!(html.contains("Alice &lt;alice@example.org&gt;"), "{html}");
    assert!(html.contains("bob@example.org"), "{html}");
    assert!(html.contains("Quarterly report"), "{html}");
    assert!(html.contains("2026-06-08"), "{html}");
    assert!(html.contains("09:30"), "{html}");
    assert!(!html.contains("<alice@example.org>"), "{html}");
    assert!(!html.contains("<1>"), "{html}");
}

#[test]
fn mail_message_list_empty_and_optional_states() {
    let empty = render::render_mail_message_list(&[]);
    assert!(empty.contains("data-empty-state=\"mail-messages\""), "{empty}");
    let plain = message("plain");
    let html = render::render_mail_message_list(&[plain]);
    assert!(!html.contains("mail-message-unread"), "{html}");
    assert!(!html.contains("mail-message-starred"), "{html}");
    assert!(!html.contains("mail-message-attachments"), "{html}");
    let mut flagged = message("flagged");
    flagged.read = false;
    flagged.starred = true;
    flagged.attachment_count = 2;
    let html = render::render_mail_message_list(&[flagged]);
    assert!(html.contains("Unread"), "{html}");
    assert!(html.contains("Starred"), "{html}");
    assert!(html.contains("2 attachments"), "{html}");
}

#[test]
fn mail_json_export_delegates_and_errors_honestly() {
    let direct = render::render_mail_message_list(&[message("m <1>")]);
    let via_json = json_render::render_mail_message_list_json(
        r#"{"messages":[{"id":"m <1>","folder_id":"inbox","from":"Alice <alice@example.org>","to":["bob@example.org"],"bcc":["SECRET-BCC@example.org"],"subject":"Quarterly report","date":1780911000,"flags":{"read":true,"starred":false,"answered":false},"body_text":"BODY-NEVER-RENDERED","attachments":[],"etag":"x"}],"total":1,"limit":50,"offset":0}"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("BODY-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("SECRET-BCC"), "{via_json}");
    let with_att = json_render::render_mail_message_list_json(
        r#"{"messages":[{"id":"a1","from":"a@example.org","to":[],"subject":"Files","date":1780911000,"flags":{"read":false},"attachments":[{"name":"f.pdf","blob_ref":"BLOB-NEVER-RENDERED"}]}]}"#,
    );
    assert!(with_att.contains("1 attachments"), "{with_att}");
    assert!(with_att.contains("Unread"), "{with_att}");
    assert!(!with_att.contains("BLOB-NEVER-RENDERED"), "{with_att}");
    let bad = json_render::render_mail_message_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("mail-message-list"), "{bad}");
}
