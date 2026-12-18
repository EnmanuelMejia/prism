//! RFC 5545 iCalendar serialization (C-8): byte-exact fixture,
//! TEXT escaping, 75-octet UTF-8-aware folding, the core's canonical
//! RRULE rendered verbatim, attendees / reminders, all-day DATE
//! forms, the documented timezone handling, and determinism.

use il_calendar_core::{
    calendar_to_expanded_ics, calendar_to_ics, expand, Attachment, Attendee, AttendeeStatus,
    Calendar, CalendarId, Event, EventId, EventStatus, Recurrence, Reminder,
};

/// 2027-01-01T00:00:00Z.
const JAN1: i64 = 1_798_761_600;
const DAY: i64 = 86_400;
/// 2027-01-01 12:00 UTC, one hour.
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

fn fixture_calendar() -> Calendar {
    Calendar {
        id: CalendarId("cal-fixture".to_string()),
        owner: "owner-1".to_string(),
        name: "Personal".to_string(),
        color: Some("#3366ff".to_string()),
        timezone: "America/New_York".to_string(),
    }
}

fn bare_event(title: &str, start: i64, end: i64) -> Event {
    Event {
        id: EventId("evt-fixture".to_string()),
        calendar_id: CalendarId("cal-fixture".to_string()),
        title: title.to_string(),
        start,
        end,
        all_day: false,
        timezone: "UTC".to_string(),
        location: None,
        description: None,
        recurrence: None,
        exdates: Vec::new(),
        reminders: Vec::new(),
        attendees: Vec::new(),
        attachments: Vec::new(),
        status: EventStatus::Confirmed,
        overrides: Vec::new(),
        created_at: 1_000,
        updated_at: 2_000,
    }
}

#[test]
fn plain_event_serializes_byte_for_byte() {
    let cal = fixture_calendar();
    let ev = bare_event("Dentist", START, END);
    let ics = calendar_to_ics(&cal, &[ev]);
    let expected = concat!(
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "PRODID:-//Interstitium Labs//il-calendar-core//EN\r\n",
        "CALSCALE:GREGORIAN\r\n",
        "X-WR-CALNAME:Personal\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:evt-fixture\r\n",
        "DTSTAMP:19700101T003320Z\r\n",
        "CREATED:19700101T001640Z\r\n",
        "DTSTART:20270101T120000Z\r\n",
        "DTEND:20270101T130000Z\r\n",
        "SUMMARY:Dentist\r\n",
        "STATUS:CONFIRMED\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    assert_eq!(ics, expected);
}

#[test]
fn text_values_are_escaped_per_rfc() {
    let cal = fixture_calendar();
    let mut ev = bare_event("Plan, review; draft \\ final\nsecond line", START, END);
    ev.description = Some("a,b;c\\d\ne".to_string());
    ev.location = Some("Room 1, Building; A".to_string());
    let ics = calendar_to_ics(&cal, &[ev]);
    assert!(
        ics.contains("SUMMARY:Plan\\, review\\; draft \\\\ final\\nsecond line\r\n"),
        "{ics}"
    );
    assert!(ics.contains("DESCRIPTION:a\\,b\\;c\\\\d\\ne\r\n"), "{ics}");
    assert!(ics.contains("LOCATION:Room 1\\, Building\\; A\r\n"), "{ics}");
    // No bare LF anywhere: every line ending is CRLF.
    assert!(!ics.replace("\r\n", "").contains('\n'), "{ics:?}");
}

#[test]
fn long_lines_fold_at_75_octets_without_splitting_utf8() {
    let cal = fixture_calendar();
    // 40 x 'é' (2 octets each) after the 8-octet "SUMMARY:" prefix:
    // 33 fit (8 + 66 = 74 octets); the 34th would reach 76, so the
    // fold lands before it and the continuation carries the rest.
    let title = "é".repeat(40);
    let ev = bare_event(&title, START, END);
    let ics = calendar_to_ics(&cal, &[ev]);
    for line in ics.split("\r\n") {
        assert!(line.len() <= 75, "physical line is {} octets: {line:?}", line.len());
    }
    let summary_first = ics
        .split("\r\n")
        .find(|l| l.starts_with("SUMMARY:"))
        .expect("summary line present");
    assert_eq!(summary_first.len(), 74, "{summary_first:?}");
    assert!(summary_first.ends_with('é'));
    // Unfolding (removing CRLF + the single leading space) restores
    // the exact logical line — no character was split or lost.
    let unfolded = ics.replace("\r\n ", "");
    assert!(unfolded.contains(&format!("SUMMARY:{title}\r\n")), "{unfolded:?}");

    // A 3-octet character straddling the boundary folds whole: the
    // first line stops at 74 octets rather than splitting '€'.
    let title2 = format!("{}€{}", "a".repeat(66), "b".repeat(10));
    let ev2 = bare_event(&title2, START, END);
    let ics2 = calendar_to_ics(&cal, &[ev2]);
    let first = ics2
        .split("\r\n")
        .find(|l| l.starts_with("SUMMARY:"))
        .expect("summary line present");
    assert_eq!(first.len(), 74, "{first:?}");
    assert!(!first.contains('€'));
    assert!(ics2.replace("\r\n ", "").contains(&format!("SUMMARY:{title2}\r\n")));
}

#[test]
fn recurring_event_renders_canonical_rrule_and_exdate() {
    let cal = fixture_calendar();
    let mut ev = bare_event("Standup", START, END);
    let rec = Recurrence::parse_rrule("FREQ=DAILY;COUNT=5").unwrap();
    ev.recurrence = Some(rec.clone());
    ev.exdates = vec![START + DAY];
    ev.status = EventStatus::Tentative;
    let ics = calendar_to_ics(&cal, &[ev]);
    // The RRULE is the core's OWN canonical string, verbatim — the
    // same string the calendar service echoes in its event views.
    assert!(ics.contains(&format!("RRULE:{}\r\n", rec.to_rrule_string())), "{ics}");
    assert!(ics.contains("RRULE:FREQ=DAILY;COUNT=5\r\n"), "{ics}");
    assert!(ics.contains("EXDATE:20270102T120000Z\r\n"), "{ics}");
    assert!(ics.contains("STATUS:TENTATIVE\r\n"), "{ics}");
}

#[test]
fn attendees_and_reminders_render_from_core_data() {
    let cal = fixture_calendar();
    let mut ev = bare_event("Review", START, END);
    ev.attendees = vec![
        Attendee { email: "alice@example.com".to_string(), status: AttendeeStatus::Accepted },
        Attendee { email: "bob@example.com".to_string(), status: AttendeeStatus::NeedsAction },
        Attendee { email: "carol@example.com".to_string(), status: AttendeeStatus::Declined },
    ];
    ev.reminders = vec![
        Reminder { offset_seconds: 3600 },
        Reminder { offset_seconds: 600 },
        Reminder { offset_seconds: 90_000 },
        Reminder { offset_seconds: -60 },
        Reminder { offset_seconds: 0 },
    ];
    let ics = calendar_to_ics(&cal, &[ev]);
    assert!(
        ics.contains("ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n"),
        "{ics}"
    );
    assert!(
        ics.contains("ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.com\r\n"),
        "{ics}"
    );
    assert!(
        ics.contains("ATTENDEE;PARTSTAT=DECLINED:mailto:carol@example.com\r\n"),
        "{ics}"
    );
    // Only the parameters the core data carries: no invented CN/ROLE.
    assert!(!ics.contains("CN="), "{ics}");
    assert!(!ics.contains("ROLE="), "{ics}");
    // TRIGGER is the offset relative to start: before-start offsets
    // are negative durations; a negative (fire-after) offset flips.
    assert!(ics.contains("BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT1H\r\n"), "{ics}");
    assert!(ics.contains("TRIGGER:-PT10M\r\n"), "{ics}");
    assert!(ics.contains("TRIGGER:-P1DT1H\r\n"), "{ics}");
    assert!(ics.contains("TRIGGER:PT1M\r\n"), "{ics}");
    assert!(ics.contains("TRIGGER:PT0S\r\n"), "{ics}");
    assert_eq!(ics.matches("BEGIN:VALARM").count(), 5);
}

#[test]
fn all_day_event_renders_date_forms() {
    let cal = fixture_calendar();
    let mut ev = bare_event("Holiday", JAN1, JAN1 + DAY);
    ev.all_day = true;
    let rec = Recurrence::parse_rrule("FREQ=YEARLY;COUNT=2").unwrap();
    ev.recurrence = Some(rec);
    ev.exdates = vec![JAN1 + 365 * DAY];
    let ics = calendar_to_ics(&cal, &[ev]);
    assert!(ics.contains("DTSTART;VALUE=DATE:20270101\r\n"), "{ics}");
    // The core's exclusive end boundary is the RFC's DATE DTEND as-is.
    assert!(ics.contains("DTEND;VALUE=DATE:20270102\r\n"), "{ics}");
    assert!(ics.contains("EXDATE;VALUE=DATE:20280101\r\n"), "{ics}");
    // DTSTAMP stays a UTC date-time even for all-day events.
    assert!(ics.contains("DTSTAMP:19700101T003320Z\r\n"), "{ics}");
}

#[test]
fn timezone_names_are_not_emitted_and_instants_stay_utc() {
    // The documented drop: the core's timestamps are UTC instants and
    // it has no tz database, so the serializer renders the UTC form
    // and emits no TZID / VTIMEZONE — attaching the stored name to
    // the UTC clock reading would shift the instant.
    let cal = fixture_calendar(); // timezone: America/New_York
    let mut ev = bare_event("Call", START, END);
    ev.timezone = "America/New_York".to_string();
    let ics = calendar_to_ics(&cal, &[ev]);
    assert!(ics.contains("DTSTART:20270101T120000Z\r\n"), "{ics}");
    assert!(!ics.contains("TZID"), "{ics}");
    assert!(!ics.contains("VTIMEZONE"), "{ics}");
    assert!(!ics.contains("America/New_York"), "{ics}");
    // Calendar color and owner are likewise not emitted (no honest
    // RFC 5545 VCALENDAR property for them in this core).
    assert!(!ics.contains("#3366ff"), "{ics}");
    assert!(!ics.contains("owner-1"), "{ics}");
}

#[test]
fn serialization_is_deterministic_and_order_canonical() {
    let cal = fixture_calendar();
    let mut later = bare_event("Later", START + DAY, END + DAY);
    later.id = EventId("evt-b".to_string());
    let mut earlier = bare_event("Earlier", START, END);
    earlier.id = EventId("evt-a".to_string());
    let first = calendar_to_ics(&cal, &[later.clone(), earlier.clone()]);
    let second = calendar_to_ics(&cal, &[later, earlier]);
    assert_eq!(first, second);
    // Input order does not matter: events sort by start, then id.
    let reordered = calendar_to_ics(
        &cal,
        &[
            bare_event("Earlier", START, END),
            {
                let mut e = bare_event("Later", START + DAY, END + DAY);
                e.id = EventId("evt-b".to_string());
                e
            },
        ],
    );
    // The reordered fixture differs only in the first event's id
    // (evt-fixture vs evt-a), so compare the SUMMARY ordering instead.
    let pos_earlier = first.find("SUMMARY:Earlier").unwrap();
    let pos_later = first.find("SUMMARY:Later").unwrap();
    assert!(pos_earlier < pos_later, "{first}");
    assert!(reordered.contains("SUMMARY:Earlier"));
    // An empty calendar is exactly the wrapper.
    let empty = calendar_to_ics(&cal, &[]);
    assert_eq!(
        empty,
        concat!(
            "BEGIN:VCALENDAR\r\n",
            "VERSION:2.0\r\n",
            "PRODID:-//Interstitium Labs//il-calendar-core//EN\r\n",
            "CALSCALE:GREGORIAN\r\n",
            "X-WR-CALNAME:Personal\r\n",
            "END:VCALENDAR\r\n",
        )
    );
}

#[test]
fn attachments_render_attach_uri_form() {
    let cal = fixture_calendar();
    let mut ev = bare_event("Review", START, END);
    ev.attachments = vec![
        Attachment {
            filename: "agenda.pdf".to_string(),
            content_type: Some("application/pdf".to_string()),
            reference: "https://example.com/files/agenda.pdf".to_string(),
            size_bytes: Some(1234),
        },
        // No content type, no declared size, and a reference that
        // is not URI-shaped at all (an opaque Drive reference):
        // it is still emitted verbatim as the ATTACH value.
        Attachment {
            filename: "notes.txt".to_string(),
            content_type: None,
            reference: "drive:node-42".to_string(),
            size_bytes: None,
        },
    ];
    let ics = calendar_to_ics(&cal, &[ev]);
    // The fully populated line exceeds 75 octets, so it folds;
    // the assertion runs on the unfolded document.
    let unfolded = ics.replace("\r\n ", "");
    assert!(
        unfolded.contains(
            "ATTACH;VALUE=URI;FMTTYPE=application/pdf;X-FILENAME=agenda.pdf;X-SIZE=1234:https://example.com/files/agenda.pdf\r\n"
        ),
        "{ics}"
    );
    assert!(
        ics.contains("ATTACH;VALUE=URI;X-FILENAME=notes.txt:drive:node-42\r\n"),
        "{ics}"
    );
    // An event with no attachments emits no ATTACH at all (the
    // byte-exact plain fixture above pins the same for its event).
    let plain = calendar_to_ics(&cal, &[bare_event("Plain", START, END)]);
    assert!(!plain.contains("ATTACH"), "{plain}");
}

#[test]
fn expanded_form_renders_one_instance_per_occurrence() {
    // Lane L-136: the RFC 4791 §9.6.5 expanded form. A daily
    // master (COUNT=3) with the middle occurrence EXDATEd,
    // carrying per-master data (attendee, attachment, reminder)
    // that every instance must inherit.
    let cal = fixture_calendar();
    let mut ev = bare_event("Standup", START, END);
    ev.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=3").unwrap());
    ev.exdates = vec![START + DAY];
    ev.attendees = vec![Attendee {
        email: "alice@example.com".to_string(),
        status: AttendeeStatus::Accepted,
    }];
    ev.attachments = vec![Attachment {
        filename: "agenda.pdf".to_string(),
        content_type: Some("application/pdf".to_string()),
        reference: "https://example.com/files/agenda.pdf".to_string(),
        size_bytes: Some(1234),
    }];
    ev.reminders = vec![Reminder { offset_seconds: 600 }];

    // expand() itself is the occurrence source: the EXDATEd
    // middle occurrence is already absent from its output.
    let occs = expand(&ev, START - DAY, START + 3 * DAY);
    assert_eq!(occs.len(), 2);
    assert_eq!(occs[0].start, START);
    assert_eq!(occs[1].start, START + 2 * DAY);

    let ics = calendar_to_expanded_ics(&cal, &ev, &occs);
    // Two instances, in the (chronological) order given, and NO
    // master VEVENT: no RRULE, no EXDATE anywhere (RFC 4791
    // §9.6.5 forbids recurrence properties in expanded output).
    assert_eq!(ics.matches("BEGIN:VEVENT").count(), 2, "{ics}");
    assert!(!ics.contains("RRULE"), "{ics}");
    assert!(!ics.contains("EXDATE"), "{ics}");
    // Every instance shares the master's UID and DTSTAMP, and
    // carries a RECURRENCE-ID naming its generated start (the
    // EXDATEd start appears nowhere — it was never rendered).
    assert_eq!(ics.matches("UID:evt-fixture\r\n").count(), 2, "{ics}");
    assert_eq!(ics.matches("DTSTAMP:19700101T003320Z\r\n").count(), 2, "{ics}");
    assert!(ics.contains("RECURRENCE-ID:20270101T120000Z\r\n"), "{ics}");
    assert!(ics.contains("RECURRENCE-ID:20270103T120000Z\r\n"), "{ics}");
    assert!(!ics.contains("20270102T120000Z"), "{ics}");
    // DTSTART/DTEND are each occurrence's own window (the
    // generated start plus the master's one-hour duration).
    assert!(ics.contains("DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n"), "{ics}");
    assert!(ics.contains("DTSTART:20270103T120000Z\r\nDTEND:20270103T130000Z\r\n"), "{ics}");
    // Instances render in occurrence order.
    let first = ics.find("RECURRENCE-ID:20270101T120000Z").unwrap();
    let second = ics.find("RECURRENCE-ID:20270103T120000Z").unwrap();
    assert!(first < second, "{ics}");
    // Per-master data rides on EVERY instance: summary,
    // attendee, attachment, and the reminder VALARM.
    assert_eq!(ics.matches("SUMMARY:Standup\r\n").count(), 2, "{ics}");
    assert_eq!(
        ics.matches("ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n").count(),
        2,
        "{ics}"
    );
    assert_eq!(ics.matches("BEGIN:VALARM\r\n").count(), 2, "{ics}");
    let unfolded = ics.replace("\r\n ", "");
    assert_eq!(
        unfolded.matches("ATTACH;VALUE=URI;FMTTYPE=application/pdf").count(),
        2,
        "{ics}"
    );
    // Determinism: the same inputs render byte-identically.
    assert_eq!(ics, calendar_to_expanded_ics(&cal, &ev, &occs));
    // The master form is untouched by the new entry point: it
    // still renders ONE VEVENT with the RRULE and EXDATE.
    let master = calendar_to_ics(&cal, &[ev]);
    assert_eq!(master.matches("BEGIN:VEVENT").count(), 1, "{master}");
    assert!(master.contains("RRULE:FREQ=DAILY;COUNT=3\r\n"), "{master}");
    assert!(master.contains("EXDATE:20270102T120000Z\r\n"), "{master}");
    assert!(!master.contains("RECURRENCE-ID"), "{master}");
}

#[test]
fn expanded_form_all_day_instances_use_date_forms() {
    // An all-day weekly master: DTSTART/DTEND and RECURRENCE-ID
    // all render in DATE form, matching the master form's own
    // all-day convention.
    let cal = fixture_calendar();
    let mut ev = bare_event("Retreat Day", JAN1, JAN1 + DAY);
    ev.all_day = true;
    ev.recurrence = Some(Recurrence::parse_rrule("FREQ=WEEKLY;COUNT=2").unwrap());
    let occs = expand(&ev, JAN1 - DAY, JAN1 + 14 * DAY);
    assert_eq!(occs.len(), 2);
    let ics = calendar_to_expanded_ics(&cal, &ev, &occs);
    assert!(ics.contains("DTSTART;VALUE=DATE:20270101\r\n"), "{ics}");
    assert!(ics.contains("DTEND;VALUE=DATE:20270102\r\n"), "{ics}");
    assert!(ics.contains("RECURRENCE-ID;VALUE=DATE:20270101\r\n"), "{ics}");
    assert!(ics.contains("DTSTART;VALUE=DATE:20270108\r\n"), "{ics}");
    assert!(ics.contains("RECURRENCE-ID;VALUE=DATE:20270108\r\n"), "{ics}");
    assert!(!ics.contains("RRULE"), "{ics}");
}
