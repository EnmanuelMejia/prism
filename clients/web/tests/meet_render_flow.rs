//! Meet meeting list renderer (W6 slice, driver run 2026-12-06):
//! pure fixtures over `MeetMeetingView` (the renderer is a pure
//! function of the meeting list). Pins: hostile titles and room
//! ids escaped, state and scheduled times rendered, the
//! waiting-room / locked / password-protected markers present
//! only when their flags are set, meetings without a room render
//! no room marker, empty list renders its named empty state, and
//! the JSON export behind the wasm export delegates
//! byte-identically (ignoring the service view's identity,
//! calendar-sync, recurrence, and settings fields) and errors
//! honestly.

use il_web_client::render;
use il_web_client::{json_render, MeetMeetingView};

fn meeting(id: &str) -> MeetMeetingView {
    MeetMeetingView {
        id: id.to_string(),
        title: "Weekly sync".to_string(),
        state: "Scheduled".to_string(),
        // 2026-06-08T09:30:00Z / 2026-06-08T10:30:00Z.
        scheduled_start: 1_780_911_000,
        scheduled_end: 1_780_914_600,
        room_id: Some("room-1".to_string()),
        waiting_room: true,
        locked: false,
        has_password: true,
    }
}

#[test]
fn meet_meeting_list_renders_fields_and_escapes_values() {
    let meetings = vec![meeting("m <1>"), meeting("m2")];
    let html = render::render_meet_meeting_list(&meetings);
    assert!(html.contains("data-meeting-id=\"m &lt;1&gt;\""), "{html}");
    assert!(html.contains("Weekly sync"), "{html}");
    assert!(html.contains("Scheduled"), "{html}");
    assert!(html.contains("2026-06-08"), "{html}");
    assert!(html.contains("09:30"), "{html}");
    assert!(html.contains("10:30"), "{html}");
    assert!(html.contains("room-1"), "{html}");
    assert!(html.contains("Waiting room"), "{html}");
    assert!(html.contains("Password protected"), "{html}");
    assert!(!html.contains("Locked"), "{html}");
    assert!(!html.contains("<1>"), "{html}");
}

#[test]
fn meet_meeting_list_empty_and_flagless_states() {
    let empty = render::render_meet_meeting_list(&[]);
    assert!(empty.contains("data-empty-state=\"meet-meetings\""), "{empty}");
    let mut plain = meeting("plain");
    plain.room_id = None;
    plain.waiting_room = false;
    plain.has_password = false;
    let html = render::render_meet_meeting_list(&[plain]);
    assert!(!html.contains("meet-meeting-room"), "{html}");
    assert!(!html.contains("Waiting room"), "{html}");
    assert!(!html.contains("Password protected"), "{html}");
}

#[test]
fn meet_json_export_delegates_and_errors_honestly() {
    let direct = render::render_meet_meeting_list(&[meeting("m <1>")]);
    let via_json = json_render::render_meet_meeting_list_json(
        r#"[{"id":"m <1>","tenant_id":"TENANT-NEVER-RENDERED","organizer":"ORGANIZER-NEVER-RENDERED","title":"Weekly sync","scheduled_start":1780911000,"scheduled_end":1780914600,"room_id":"room-1","series_id":null,"recurrence_note":null,"recurrence":null,"calendar_id":null,"calendar_event_id":null,"calendar_sync":"NotWired","calendar_sync_error":null,"calendar_occurrences_expected":null,"calendar_occurrences_mirrored":null,"has_password":true,"membership_epoch":3,"waiting_room":true,"locked":false,"state":"Scheduled","started_at":null,"ended_at":null,"settings":{"mute_on_entry":false,"recording_mode":"Off"},"created_at":1780900000}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("TENANT-NEVER-RENDERED"), "{via_json}");
    assert!(!via_json.contains("ORGANIZER-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_meet_meeting_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("meet-meeting-list"), "{bad}");
}
