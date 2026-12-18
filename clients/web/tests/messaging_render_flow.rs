//! Messaging conversation list renderer (W6 slice, driver run 2026-12-07):
//! pure fixtures over `MessagingConversationView` (the renderer is a pure
//! function of the conversation list). Pins: hostile ids, DIDs, and
//! remote parties escaped, message count rendered, empty list renders
//! its named empty state, and the JSON export behind the wasm export
//! delegates byte-identically (ignoring tenant identity) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, MessagingConversationView};

fn conversation(id: &str) -> MessagingConversationView {
    MessagingConversationView {
        id: id.to_string(),
        local_did: "+15085550101".to_string(),
        remote_party: "+19785550199".to_string(),
        message_count: 3,
    }
}

#[test]
fn messaging_conversation_list_renders_fields_and_escapes_values() {
    let conversations = vec![conversation("c <1>"), conversation("c2")];
    let html = render::render_messaging_conversation_list(&conversations);
    assert!(html.contains("data-conversation-id=\"c &lt;1&gt;\""), "{html}");
    assert!(html.contains("+15085550101"), "{html}");
    assert!(html.contains("+19785550199"), "{html}");
    assert!(html.contains("3 messages"), "{html}");
    assert!(!html.contains("<1>"), "{html}");
}

#[test]
fn messaging_conversation_list_empty_state() {
    let empty = render::render_messaging_conversation_list(&[]);
    assert!(empty.contains("data-empty-state=\"messaging-conversations\""), "{empty}");
    assert!(!empty.contains("messaging-conversation-list"), "{empty}");
}

#[test]
fn messaging_json_export_delegates_and_errors_honestly() {
    let direct = render::render_messaging_conversation_list(&[conversation("c <1>")]);
    let via_json = json_render::render_messaging_conversation_list_json(
        r#"[{"id":"c <1>","tenant_id":"TENANT-NEVER-RENDERED","local_did":"+15085550101","remote_party":"+19785550199","message_count":3}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("TENANT-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_messaging_conversation_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("messaging-conversation-list"), "{bad}");
}
