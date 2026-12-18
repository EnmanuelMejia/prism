//! Authenticator device list renderer (W6 slice, driver run 2026-12-06):
//! pure fixtures over `AuthenticatorDeviceView` (the renderer is a pure
//! function of the device list). Pins: hostile ids and names escaped,
//! enrolled and last-sync times rendered, the last-sync and revoked
//! markers present only when set, empty list renders its named empty
//! state, and the JSON export behind the wasm export delegates
//! byte-identically (ignoring extra fields) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, AuthenticatorDeviceView};

fn device(id: &str) -> AuthenticatorDeviceView {
    AuthenticatorDeviceView {
        id: id.to_string(),
        name: "Pixel".to_string(),
        // 2026-06-08T09:30:00Z.
        enrolled_at: 1_780_911_000,
        last_sync_at: Some(1_780_911_000),
        revoked: false,
    }
}

#[test]
fn authenticator_device_list_renders_fields_and_escapes_values() {
    let devices = vec![device("d <1>"), device("d2")];
    let html = render::render_authenticator_device_list(&devices);
    assert!(html.contains("data-device-id=\"d &lt;1&gt;\""), "{html}");
    assert!(html.contains("Pixel"), "{html}");
    assert!(html.contains("2026-06-08"), "{html}");
    assert!(html.contains("09:30"), "{html}");
    assert!(html.contains("Last sync"), "{html}");
    assert!(!html.contains("<1>"), "{html}");
}

#[test]
fn authenticator_device_list_empty_and_optional_states() {
    let empty = render::render_authenticator_device_list(&[]);
    assert!(
        empty.contains("data-empty-state=\"authenticator-devices\""),
        "{empty}"
    );
    let mut plain = device("plain");
    plain.last_sync_at = None;
    let html = render::render_authenticator_device_list(&[plain]);
    assert!(!html.contains("authenticator-device-last-sync"), "{html}");
    assert!(!html.contains("authenticator-device-revoked"), "{html}");
    let mut revoked = device("revoked");
    revoked.revoked = true;
    let html = render::render_authenticator_device_list(&[revoked]);
    assert!(html.contains("Revoked"), "{html}");
}

#[test]
fn authenticator_json_export_delegates_and_errors_honestly() {
    let direct = render::render_authenticator_device_list(&[device("d <1>")]);
    let via_json = json_render::render_authenticator_device_list_json(
        r#"[{"id":"d <1>","account_id":"ACCOUNT-NEVER-RENDERED","name":"Pixel","enrolled_at":1780911000,"last_sync_at":1780911000,"revoked":false}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("ACCOUNT-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_authenticator_device_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("authenticator-device-list"), "{bad}");
}
