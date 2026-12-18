//! Assistant conversation list renderer (W6 slice, driver run 2026-12-07):
//! pure fixtures over `AssistantConversationView` (the renderer is a pure
//! function of the conversation list). Pins: hostile ids and titles
//! escaped, session mode / message count / updated date rendered,
//! untitled conversations render the untitled marker, empty
//! list renders its named empty state, and the JSON export
//! behind the wasm export delegates byte-identically
//! (ignoring the owner account) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, AssistantConversationView};

fn conversation(id: &str) -> AssistantConversationView {
    AssistantConversationView {
        id: id.to_string(),
        title: Some("Plan <Trip>".to_string()),
        session_mode: "signed_in".to_string(),
        message_count: 3,
        // 2026-12-01T00:00:00Z
        updated_at: 1_796_083_200,
    }
}

#[test]
fn assistant_list_renders_fields_and_escapes_values() {
    let conversations = vec![conversation("c <1>"), conversation("c2")];
    let html = render::render_assistant_conversation_list(&conversations);
    assert!(html.contains("data-conversation-id=\"c &lt;1&gt;\""), "{html}");
    assert!(html.contains("Plan &lt;Trip&gt;"), "{html}");
    assert!(html.contains("signed_in"), "{html}");
    assert!(html.contains("3 messages"), "{html}");
    assert!(html.contains("2026-12-01"), "{html}");
    assert!(!html.contains("<Trip>"), "{html}");
    assert!(!html.contains("<1>"), "{html}");
}

#[test]
fn assistant_list_untitled_and_empty_state() {
    let mut untitled = conversation("c9");
    untitled.title = None;
    let html = render::render_assistant_conversation_list(&[untitled]);
    assert!(html.contains("(untitled)"), "{html}");
    let empty = render::render_assistant_conversation_list(&[]);
    assert!(empty.contains("data-empty-state=\"assistant-conversations\""), "{empty}");
    assert!(!empty.contains("assistant-conversation-list"), "{empty}");
}

#[test]
fn assistant_json_export_delegates_and_errors_honestly() {
    let direct = render::render_assistant_conversation_list(&[conversation("c <1>")]);
    let via_json = json_render::render_assistant_conversation_list_json(
        r#"{"conversations":[{"id":"c <1>","owner":"OWNER-NEVER-RENDERED","title":"Plan <Trip>","created_at":1796083200,"updated_at":1796083200,"session_mode":"signed_in","message_count":3}]}"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("OWNER-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_assistant_conversation_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("assistant-conversation-list"), "{bad}");
}
