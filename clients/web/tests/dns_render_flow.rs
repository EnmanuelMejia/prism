//! DNS filter profile list renderer (W6 slice, driver run
//! 2026-12-09): pure fixtures over `DnsProfileView`
//! (the renderer is a pure function of the profile list).
//! Pins: hostile profile names escaped, the filter mode
//! rendered, the created date rendered, empty list renders
//! its named empty state, and the JSON export behind the
//! wasm export delegates byte-identically (the profile id
//! and owning account id are ignored by serde and never
//! rendered) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, DnsProfileView};

fn profile(name: &str) -> DnsProfileView {
    DnsProfileView {
        name: name.to_string(),
        mode: "blocklists_and_custom".to_string(),
        created_at: 1796083200,
    }
}

#[test]
fn dns_list_renders_fields_and_escapes_values() {
    let profiles = vec![profile("Home<Net>"), profile("Kids")];
    let html = render::render_dns_profile_list(&profiles);
    assert!(html.contains("Home&lt;Net&gt;"), "{html}");
    assert!(html.contains("Kids"), "{html}");
    assert!(html.contains("blocklists_and_custom"), "{html}");
    assert!(html.contains("2026-12-01"), "{html}");
    assert!(!html.contains("<Net>"), "{html}");
}

#[test]
fn dns_list_empty_state() {
    let empty = render::render_dns_profile_list(&[]);
    assert!(
        empty.contains("data-empty-state=\"dns-profiles\""),
        "{empty}"
    );
    assert!(!empty.contains("dns-profile-list"), "{empty}");
}

#[test]
fn dns_json_export_delegates_and_errors_honestly() {
    let direct = render::render_dns_profile_list(&[profile("Home<Net>")]);
    let via_json = json_render::render_dns_profile_list_json(
        r#"{"profiles":[{"id":"p-1","account_id":"acct-secret-1","name":"Home<Net>","mode":"blocklists_and_custom","created_at":1796083200}]}"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("acct-secret-1"), "{via_json}");
    assert!(!via_json.contains("p-1"), "{via_json}");
    let bad = json_render::render_dns_profile_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("dns-profile-list"), "{bad}");
}
