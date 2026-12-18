//! Receptionist attendant list renderer (W6 slice, driver run
//! 2026-12-08): pure fixtures over `ReceptionistAttendantView`
//! (the renderer is a pure function of the attendant list).
//! Pins: hostile names escaped, entry DID rendered, the
//! scheduled-hours marker only when bound to a schedule,
//! empty list renders its named empty state, and the JSON
//! export behind the wasm export delegates byte-identically
//! (ignoring the tenant identity, root menu id, fallback
//! action, and the hours schedule id itself) and errors
//! honestly.

use il_web_client::render;
use il_web_client::{json_render, ReceptionistAttendantView};

fn attendant(name: &str) -> ReceptionistAttendantView {
    ReceptionistAttendantView {
        id: "att-1".to_string(),
        name: name.to_string(),
        entry_did: "+15550001".to_string(),
        has_hours_schedule: true,
        created_at: 1_796_083_200,
    }
}

#[test]
fn receptionist_list_renders_fields_and_escapes_values() {
    let attendants = vec![attendant("Front <Desk>"), attendant("Night")];
    let html = render::render_receptionist_attendant_list(&attendants);
    assert!(html.contains("data-attendant-id=\"att-1\""), "{html}");
    assert!(html.contains("Front &lt;Desk&gt;"), "{html}");
    assert!(html.contains("+15550001"), "{html}");
    assert!(html.contains("Scheduled hours"), "{html}");
    assert!(!html.contains("<Desk>"), "{html}");
}

#[test]
fn receptionist_list_optional_fields_and_empty_state() {
    let mut plain = attendant("Plain");
    plain.has_hours_schedule = false;
    let html = render::render_receptionist_attendant_list(&[plain]);
    assert!(!html.contains("receptionist-attendant-hours"), "{html}");
    let empty = render::render_receptionist_attendant_list(&[]);
    assert!(
        empty.contains("data-empty-state=\"receptionist-attendants\""),
        "{empty}"
    );
    assert!(!empty.contains("receptionist-attendant-list"), "{empty}");
}

#[test]
fn receptionist_json_export_delegates_and_errors_honestly() {
    let direct = render::render_receptionist_attendant_list(&[attendant("Front <Desk>")]);
    let via_json = json_render::render_receptionist_attendant_list_json(
        r#"[{"id":"att-1","tenant_id":"TENANT-NEVER-RENDERED","name":"Front <Desk>","entry_did":"+15550001","root_menu_id":"MENU-NEVER-RENDERED","hours_schedule_id":"SCHED-NEVER-RENDERED","fallback_action":{"kind":"HangUp"},"created_at":1796083200}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("TENANT-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("MENU-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("SCHED-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_receptionist_attendant_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("receptionist-attendant-list"), "{bad}");
}
