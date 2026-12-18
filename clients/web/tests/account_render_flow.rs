//! Account security event list renderer (W6 slice, driver run
//! 2026-12-08): pure fixtures over `AccountSecurityEventView`
//! (the renderer is a pure function of the event list).
//! Pins: hostile device ids escaped, event kind rendered, the
//! location-observed marker only when a location was
//! observed, empty list renders its named empty state, and
//! the JSON export behind the wasm export delegates
//! byte-identically (reducing the raw IP coordinates to
//! their presence, never rendering them) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, AccountSecurityEventView};

fn event(kind: &str) -> AccountSecurityEventView {
    AccountSecurityEventView {
        kind: kind.to_string(),
        device_id: Some("lap<top>".to_string()),
        has_geo: true,
        at: 1_796_083_200,
    }
}

#[test]
fn account_list_renders_fields_and_escapes_values() {
    let events = vec![event("new_device"), event("login_success")];
    let html = render::render_account_security_event_list(&events);
    assert!(html.contains("new_device"), "{html}");
    assert!(html.contains("lap&lt;top&gt;"), "{html}");
    assert!(html.contains("Location observed"), "{html}");
    assert!(!html.contains("<top>"), "{html}");
}

#[test]
fn account_list_optional_fields_and_empty_state() {
    let mut plain = event("login_success");
    plain.device_id = None;
    plain.has_geo = false;
    let html = render::render_account_security_event_list(&[plain]);
    assert!(!html.contains("account-security-event-device"), "{html}");
    assert!(!html.contains("account-security-event-geo"), "{html}");
    let empty = render::render_account_security_event_list(&[]);
    assert!(
        empty.contains("data-empty-state=\"account-security-events\""),
        "{empty}"
    );
    assert!(!empty.contains("account-security-event-list"), "{empty}");
}

#[test]
fn account_json_export_delegates_and_errors_honestly() {
    let direct = render::render_account_security_event_list(&[event("new_device")]);
    let via_json = json_render::render_account_security_event_list_json(
        r#"[{"kind":"new_device","at":1796083200,"ip_geo":[40.7128,-74.006],"device_id":"lap<top>"}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("40.7128"), "{via_json}");
    assert!(!via_json.contains("-74.006"), "{via_json}");
    let bad = json_render::render_account_security_event_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("account-security-event-list"), "{bad}");
}
