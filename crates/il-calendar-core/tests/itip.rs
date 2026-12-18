//! C-3 iTIP rendering (lane L-135): `event_to_itip_ics` is the
//! additive scheduling entry point over the L-115 serializer —
//! `METHOD` at the VCALENDAR level, `SEQUENCE` + `ORGANIZER`
//! inside the VEVENT, and the event body byte-identical to the
//! plain export's VEVENT apart from those two inserted lines.
//! The plain export itself gains none of the iTIP properties.

use il_calendar_core::{
    calendar_to_ics, event_to_itip_ics, Attendee, AttendeeStatus, Calendar, CalendarId, Event,
    EventId, EventStatus,
};

fn fixture(owner: &str) -> (Calendar, Event) {
    let calendar = Calendar {
        id: CalendarId("cal-1".to_string()),
        owner: owner.to_string(),
        name: "Team".to_string(),
        color: None,
        timezone: "UTC".to_string(),
    };
    let event = Event {
        id: EventId("e-42".to_string()),
        calendar_id: calendar.id.clone(),
        title: "Planning".to_string(),
        start: 1_803_895_200,
        end: 1_803_898_800,
        all_day: false,
        timezone: "UTC".to_string(),
        location: None,
        description: None,
        recurrence: None,
        exdates: Vec::new(),
        reminders: Vec::new(),
        attendees: vec![Attendee {
            email: "alice@example.com".to_string(),
            status: AttendeeStatus::NeedsAction,
        }],
        attachments: Vec::new(),
        status: EventStatus::Confirmed,
        overrides: Vec::new(),
        created_at: 1_798_761_600,
        updated_at: 1_798_761_600,
    };
    (calendar, event)
}

#[test]
fn itip_message_carries_method_sequence_and_organizer() {
    let (calendar, event) = fixture("organizer@example.com");
    let ics = event_to_itip_ics(&calendar, &event, "REQUEST", 0, &calendar.owner);
    assert!(ics.starts_with("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"), "{ics}");
    assert!(ics.contains("METHOD:REQUEST\r\n"), "{ics}");
    assert!(ics.contains("UID:e-42\r\n"), "{ics}");
    assert!(ics.contains("SEQUENCE:0\r\n"), "{ics}");
    // An email-shaped owner renders as a mailto cal-address.
    assert!(ics.contains("ORGANIZER:mailto:organizer@example.com\r\n"), "{ics}");
    assert!(ics.contains("ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@example.com\r\n"), "{ics}");
    assert_eq!(ics.matches("BEGIN:VEVENT").count(), 1, "{ics}");
    assert!(ics.ends_with("END:VEVENT\r\nEND:VCALENDAR\r\n"), "{ics}");
    // A CANCEL at a later sequence renders its own method/sequence.
    let cancel = event_to_itip_ics(&calendar, &event, "CANCEL", 3, &calendar.owner);
    assert!(cancel.contains("METHOD:CANCEL\r\n"), "{cancel}");
    assert!(cancel.contains("SEQUENCE:3\r\n"), "{cancel}");
}

#[test]
fn itip_organizer_never_invents_an_address_for_a_non_email_identity() {
    let (calendar, event) = fixture("owner-1");
    let ics = event_to_itip_ics(&calendar, &event, "REQUEST", 1, &calendar.owner);
    // The suite identity renders verbatim — no fabricated mailto,
    // no invented domain.
    assert!(ics.contains("ORGANIZER:owner-1\r\n"), "{ics}");
    assert!(!ics.contains("mailto:owner-1"), "{ics}");
}

#[test]
fn plain_export_has_no_itip_properties_and_itip_body_matches_it() {
    let (calendar, event) = fixture("organizer@example.com");
    let plain = calendar_to_ics(&calendar, std::slice::from_ref(&event));
    assert!(!plain.contains("METHOD:"), "{plain}");
    assert!(!plain.contains("SEQUENCE:"), "{plain}");
    assert!(!plain.contains("ORGANIZER"), "{plain}");
    // The iTIP VEVENT is the export's VEVENT plus exactly the
    // SEQUENCE and ORGANIZER lines, in that order, after CREATED.
    let itip = event_to_itip_ics(&calendar, &event, "REQUEST", 2, &calendar.owner);
    let vevent_of = |doc: &str| {
        let start = doc.find("BEGIN:VEVENT").unwrap();
        let end = doc.find("END:VEVENT").unwrap() + "END:VEVENT".len();
        doc[start..end].to_string()
    };
    let expected = vevent_of(&plain).replace(
        "CREATED:20270101T000000Z\r\n",
        "CREATED:20270101T000000Z\r\nSEQUENCE:2\r\nORGANIZER:mailto:organizer@example.com\r\n",
    );
    assert_eq!(vevent_of(&itip), expected);
}
