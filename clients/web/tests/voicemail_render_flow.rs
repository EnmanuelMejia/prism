//! Voicemail message list renderer (W6 slice, driver run
//! 2026-12-08): pure fixtures over `VoicemailMessageView` (the
//! renderer is a pure function of the message list). Pins:
//! hostile callers escaped, callee extension / state / duration
//! rendered, the duration only when an adapter reported it,
//! empty list renders its named empty state, and the JSON
//! export behind the wasm export delegates byte-identically
//! (ignoring the tenant identity, box identity, audio
//! reference, and transcript reference) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, VoicemailMessageView};

fn message(caller: &str) -> VoicemailMessageView {
    VoicemailMessageView {
        id: "vm-1".to_string(),
        caller: caller.to_string(),
        callee_extension: Some("101".to_string()),
        state: "New".to_string(),
        duration_secs: Some(42),
        created_at: 1_796_083_200,
    }
}

#[test]
fn voicemail_list_renders_fields_and_escapes_values() {
    let messages = vec![message("+1 <555>"), message("+15550002")];
    let html = render::render_voicemail_message_list(&messages);
    assert!(html.contains("data-message-id=\"vm-1\""), "{html}");
    assert!(html.contains("+1 &lt;555&gt;"), "{html}");
    assert!(html.contains("101"), "{html}");
    assert!(html.contains("New"), "{html}");
    assert!(html.contains("42s"), "{html}");
    assert!(!html.contains("<555>"), "{html}");
}

#[test]
fn voicemail_list_optional_fields_and_empty_state() {
    let mut plain = message("+15550003");
    plain.callee_extension = None;
    plain.duration_secs = None;
    let html = render::render_voicemail_message_list(&[plain]);
    assert!(!html.contains("voicemail-message-callee"), "{html}");
    assert!(!html.contains("voicemail-message-duration"), "{html}");
    let empty = render::render_voicemail_message_list(&[]);
    assert!(
        empty.contains("data-empty-state=\"voicemail-messages\""),
        "{empty}"
    );
    assert!(!empty.contains("voicemail-message-list"), "{empty}");
}

#[test]
fn voicemail_json_export_delegates_and_errors_honestly() {
    let direct = render::render_voicemail_message_list(&[message("+1 <555>")]);
    let via_json = json_render::render_voicemail_message_list_json(
        r#"[{"id":"vm-1","tenant_id":"TENANT-NEVER-RENDERED","box_id":"BOX-NEVER-RENDERED","caller":"+1 <555>","callee_extension":"101","state":"New","duration_secs":42,"audio_ref":"AUDIOREF-NEVER-RENDERED","audio_available":false,"transcript_ref":"TRANSCRIPTREF-NEVER-RENDERED","created_at":1796083200,"updated_at":1796083200,"trashed_at":null}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("TENANT-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("BOX-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("AUDIOREF-NEVER-RENDERED"), "{via_json}");
    assert!(
        !via_json.contains("TRANSCRIPTREF-NEVER-RENDERED"),
        "{via_json}"
    );
    let bad = json_render::render_voicemail_message_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("voicemail-message-list"), "{bad}");
}
