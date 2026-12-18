//! Phone number list renderer (W6 slice, driver run 2026-12-07):
//! pure fixtures over `PhoneNumberView` (the renderer is a pure
//! function of the number list). Pins: hostile DIDs and CNAMs
//! escaped, kind / carrier / rate center / E911 status rendered,
//! the fax-capable marker only when set, empty list renders its
//! named empty state, and the JSON export behind the wasm export
//! delegates byte-identically (ignoring the tenant identity,
//! assignee, and attestation profile) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, PhoneNumberView};

fn number(did: &str) -> PhoneNumberView {
    PhoneNumberView {
        did: did.to_string(),
        kind: "local".to_string(),
        carrier: "bandwidth".to_string(),
        cnam: Some("Acme <Corp>".to_string()),
        rate_center: Some("SALEM".to_string()),
        fax_capable: true,
        e911_status: "registered".to_string(),
    }
}

#[test]
fn phone_list_renders_fields_and_escapes_values() {
    let numbers = vec![number("+1 <555>"), number("+15550002")];
    let html = render::render_phone_number_list(&numbers);
    assert!(html.contains("data-phone-did=\"+1 &lt;555&gt;\""), "{html}");
    assert!(html.contains("Acme &lt;Corp&gt;"), "{html}");
    assert!(html.contains("local"), "{html}");
    assert!(html.contains("bandwidth"), "{html}");
    assert!(html.contains("SALEM"), "{html}");
    assert!(html.contains("Fax capable"), "{html}");
    assert!(html.contains("registered"), "{html}");
    assert!(!html.contains("<Corp>"), "{html}");
    assert!(!html.contains("<555>"), "{html}");
}

#[test]
fn phone_list_optional_fields_and_empty_state() {
    let mut plain = number("+15550003");
    plain.cnam = None;
    plain.rate_center = None;
    plain.fax_capable = false;
    let html = render::render_phone_number_list(&[plain]);
    assert!(!html.contains("phone-number-cnam"), "{html}");
    assert!(!html.contains("phone-number-rate-center"), "{html}");
    assert!(!html.contains("Fax capable"), "{html}");
    let empty = render::render_phone_number_list(&[]);
    assert!(empty.contains("data-empty-state=\"phone-numbers\""), "{empty}");
    assert!(!empty.contains("phone-number-list"), "{empty}");
}

#[test]
fn phone_json_export_delegates_and_errors_honestly() {
    let direct = render::render_phone_number_list(&[number("+1 <555>")]);
    let via_json = json_render::render_phone_number_list_json(
        r#"[{"did":"+1 <555>","tenant_id":"TENANT-NEVER-RENDERED","assignee_user_id":"ASSIGNEE-NEVER-RENDERED","carrier":"bandwidth","kind":"local","fax_capable":true,"cnam":"Acme <Corp>","rate_center":"SALEM","e911_status":"registered","attestation_profile":"ATTESTATION-NEVER-RENDERED"}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("TENANT-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("ASSIGNEE-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("ATTESTATION-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_phone_number_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("phone-number-list"), "{bad}");
}
