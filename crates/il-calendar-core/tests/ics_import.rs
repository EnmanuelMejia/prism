//! RFC 5545 iCalendar import (C-8, the parser half): the
//! round-trip proof against the exporter's full vocabulary, plus
//! the honesty table — every unrepresentable construct is a typed
//! per-event rejection or a named warning, never a silent drop or
//! a degraded import.

use il_calendar_core::{
    calendar_to_ics, parse_ics, split_series, Attachment, Attendee, AttendeeStatus, Calendar,
    CalendarId, Event, EventDraft, EventId, EventStatus, IcsImportError, IcsImportWarning,
    IcsRejectReason, Recurrence, Reminder,
};

/// 2027-01-01T00:00:00Z — a Friday. 2027 is not a leap year.
const JAN1: i64 = 1_798_761_600;
const DAY: i64 = 86_400;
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

fn bare_event(id: &str, title: &str, start: i64, end: i64) -> Event {
    Event {
        id: EventId(id.to_string()),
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

/// The draft an imported copy of `ev` must equal, in a target
/// calendar: every field the exporter claims to carry, with the
/// exporter's canonicalizations applied (exdates sorted/deduped —
/// the corpus below is built canonical already). The fields the
/// exporter does NOT carry are pinned separately in the test:
/// timezone (dropped by design, re-imported as "UTC"), and the id /
/// stamps (reported on the ImportedEvent, not applied).
fn expected_draft(ev: &Event, target: &CalendarId) -> EventDraft {
    let mut exdates = ev.exdates.clone();
    exdates.sort_unstable();
    exdates.dedup();
    EventDraft {
        calendar_id: target.clone(),
        title: ev.title.clone(),
        start: ev.start,
        end: ev.end,
        all_day: ev.all_day,
        timezone: "UTC".to_string(),
        location: ev.location.clone(),
        description: ev.description.clone(),
        recurrence: ev.recurrence.clone(),
        exdates,
        reminders: ev.reminders.clone(),
        attendees: ev.attendees.clone(),
        attachments: ev.attachments.clone(),
        status: ev.status,
        // L-147: the importer's drafts carry the master's
        // overrides (attached from the document's detached
        // components, sorted by recurrence_id — the corpus is
        // built in that order).
        overrides: ev.overrides.clone(),
    }
}

#[test]
fn round_trip_corpus_export_import_equals_originals() {
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());

    // 1. Plain timed event, escaped TEXT in every text field.
    let mut plain = bare_event("evt-plain", "Plan, review; draft \\ final\nsecond line", START, END);
    plain.description = Some("a,b;c\\d\ne".to_string());
    plain.location = Some("Room 1, Building; A".to_string());

    // 2. Recurring COUNT with EXDATEs, attendees + PARTSTAT, VALARMs
    // (incl. multi-day, zero and fire-after-start offsets), TENTATIVE.
    let mut recurring = bare_event("evt-rec", "Standup", START, END);
    recurring.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=5").unwrap());
    recurring.exdates = vec![START + DAY, START + 3 * DAY];
    recurring.status = EventStatus::Tentative;
    recurring.attendees = vec![
        Attendee { email: "alice@example.com".to_string(), status: AttendeeStatus::Accepted },
        Attendee { email: "bob@example.com".to_string(), status: AttendeeStatus::NeedsAction },
        Attendee { email: "carol@example.com".to_string(), status: AttendeeStatus::Declined },
        Attendee { email: "dan@example.com".to_string(), status: AttendeeStatus::Tentative },
    ];
    recurring.reminders = vec![
        Reminder { offset_seconds: 3600 },
        Reminder { offset_seconds: 600 },
        Reminder { offset_seconds: 90_000 },
        Reminder { offset_seconds: -60 },
        Reminder { offset_seconds: 0 },
    ];

    // 3. Recurring UNTIL, WEEKLY BYDAY with INTERVAL.
    let mut until = bare_event("evt-until", "Gym", START + 2 * DAY, END + 2 * DAY);
    until.recurrence =
        Some(Recurrence::parse_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;UNTIL=20270331T120000Z").unwrap());

    // 4. Open-ended MONTHLY, CANCELLED.
    let mut open = bare_event("evt-open", "Review", START + 4 * DAY, END + 4 * DAY);
    open.recurrence = Some(Recurrence::parse_rrule("FREQ=MONTHLY").unwrap());
    open.status = EventStatus::Cancelled;

    // 5. All-day with a DATE exdate and a yearly COUNT rule.
    let mut allday = bare_event("evt-allday", "Holiday", JAN1, JAN1 + DAY);
    allday.all_day = true;
    allday.recurrence = Some(Recurrence::parse_rrule("FREQ=YEARLY;COUNT=2").unwrap());
    allday.exdates = vec![JAN1 + 365 * DAY];

    // 6. All-day multi-day with an UNTIL rule (the exporter's
    // documented quirk: the canonical UNTIL is a date-time even
    // for all-day events — it must still round-trip).
    let mut allday_until = bare_event("evt-allday-until", "Festival", JAN1 + 10 * DAY, JAN1 + 12 * DAY);
    allday_until.all_day = true;
    allday_until.recurrence =
        Some(Recurrence::parse_rrule("FREQ=YEARLY;UNTIL=20300101T000000Z").unwrap());

    // 7. A long UTF-8 title that the exporter folds at 75 octets:
    // import must unfold it back to the exact title.
    let mut folded = bare_event("evt-folded", &"é".repeat(40), START + 6 * DAY, END + 6 * DAY);
    folded.description = Some("€".repeat(50));

    // 8 + 9. The two halves of an L-122 series split.
    let mut series = bare_event("evt-series", "Split me", START + 8 * DAY, END + 8 * DAY);
    series.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=6").unwrap());
    series.exdates = vec![START + 10 * DAY];
    let split_at = START + 10 * DAY + DAY; // Jan 12 occurrence (Jan 11 is the exdate... see below)
    // Jan 11 (START+10d) is excluded, so split at Jan 12 instead:
    let changes = EventDraft {
        calendar_id: series.calendar_id.clone(),
        title: "Split me (tail)".to_string(),
        start: split_at,
        end: split_at + 5400,
        all_day: false,
        timezone: "UTC".to_string(),
        location: Some("Tail room".to_string()),
        description: None,
        recurrence: None,
        exdates: Vec::new(),
        reminders: vec![Reminder { offset_seconds: 900 }],
        attendees: Vec::new(),
        attachments: Vec::new(),
        status: EventStatus::Confirmed,
        overrides: Vec::new(),
    };
    let (head, tail) = split_series(&series, split_at, &changes, 5_000).unwrap();

    // One event whose stored timezone name is non-UTC: the exporter
    // drops the name by design, so its draft re-imports as "UTC"
    // (expected_draft pins exactly that) while every instant and
    // every other carried field round-trips.
    let mut zoned = bare_event("evt-zoned", "Call", START + 14 * DAY, END + 14 * DAY);
    zoned.timezone = "America/New_York".to_string();

    let corpus: Vec<Event> = vec![
        plain, recurring, until, open, allday, allday_until, folded, head, tail, zoned,
    ];

    let ics = calendar_to_ics(&cal, &corpus);
    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.calendar_name.as_deref(), Some("Personal"));
    assert_eq!(report.imported.len(), corpus.len(), "ics:\n{ics}");

    for original in &corpus {
        let imported = report
            .imported
            .iter()
            .find(|i| i.foreign_uid.as_deref() == Some(original.id.as_str()))
            .unwrap_or_else(|| panic!("{} missing from import", original.id.0));
        assert_eq!(imported.draft, expected_draft(original, &target), "{}", original.id.0);
        // The fields the exporter carries outside the draft: the
        // UID and both stamps are reported, verbatim.
        assert_eq!(imported.source_created_at, Some(original.created_at));
        assert_eq!(imported.source_dtstamp, Some(original.updated_at));
        // And the one documented loss is named, per event.
        assert!(
            imported.warnings.contains(&IcsImportWarning::ForeignUidNotPreserved {
                uid: original.id.0.clone(),
            }),
            "{} warnings: {:?}",
            original.id.0,
            imported.warnings
        );
    }

    // Re-exporting the imported drafts (as stored events) yields
    // the same document modulo UID/stamps: the serializer's own
    // determinism, exercised through the parser.
    let mut re_events: Vec<Event> = report
        .imported
        .iter()
        .map(|i| {
            let orig = corpus
                .iter()
                .find(|e| Some(e.id.as_str()) == i.foreign_uid.as_deref())
                .unwrap();
            Event {
                id: orig.id.clone(),
                calendar_id: target.clone(),
                title: i.draft.title.clone(),
                start: i.draft.start,
                end: i.draft.end,
                all_day: i.draft.all_day,
                timezone: orig.timezone.clone(),
                location: i.draft.location.clone(),
                description: i.draft.description.clone(),
                recurrence: i.draft.recurrence.clone(),
                exdates: i.draft.exdates.clone(),
                reminders: i.draft.reminders.clone(),
                attendees: i.draft.attendees.clone(),
                attachments: i.draft.attachments.clone(),
                status: i.draft.status,
                overrides: Vec::new(),
                created_at: orig.created_at,
                updated_at: orig.updated_at,
            }
        })
        .collect();
    re_events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let target_cal = Calendar { id: target.clone(), ..fixture_calendar() };
    // The re-export differs from the original only in the calendar
    // id's (invisible) — the document itself must be byte-equal
    // once events carry their original ids/stamps/timezone names.
    let mut orig_sorted = corpus.clone();
    orig_sorted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let orig_by_id: Vec<Event> = orig_sorted;
    let re_ics = calendar_to_ics(&target_cal, &re_events);
    let orig_ics = calendar_to_ics(&cal, &orig_by_id);
    assert_eq!(re_ics, orig_ics);
}

#[test]
fn byday_widening_imports_new_forms_and_still_refuses_the_rest() {
    // L-140: the newly-supported BYDAY forms import through the
    // core parser instead of rejecting — plain BYDAY for MONTHLY,
    // ordinal BYDAY for MONTHLY, ordinal BYDAY for YEARLY.
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:m-plain\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Monthly Mondays\r\n",
        "RRULE:FREQ=MONTHLY;BYDAY=MO;COUNT=4\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:m-ord\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Second Tuesdays\r\n",
        "RRULE:FREQ=MONTHLY;BYDAY=2TU;COUNT=3\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:y-ord\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Last Friday of year\r\n",
        "RRULE:FREQ=YEARLY;BYDAY=-1FR;COUNT=1\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    assert_eq!(report.imported.len(), 3);
    let by_uid = |uid: &str| {
        report.imported.iter().find(|i| i.foreign_uid.as_deref() == Some(uid)).unwrap()
    };
    assert_eq!(
        by_uid("m-plain").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=MONTHLY;COUNT=4;BYDAY=MO"
    );
    assert_eq!(
        by_uid("m-ord").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=MONTHLY;COUNT=3;BYDAY=2TU"
    );
    assert_eq!(
        by_uid("y-ord").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=YEARLY;COUNT=1;BYDAY=-1FR"
    );

    // Still-unsupported forms refuse exactly as before, through the
    // same UnsupportedRrule reason carrying the parser's message:
    // ordinal BYDAY with WEEKLY, plain BYDAY with DAILY, and an
    // invalid WKST token.
    // L-141 conversion: this test previously also asserted
    // FREQ=MONTHLY;BYMONTHDAY=15 refuses with a BYMONTHDAY message;
    // BYMONTHDAY is inside the subset since L-141 — its positive
    // import coverage lives in the L-141 tests below, and the
    // still-refused sibling here is BYMONTH.
    // L-142 conversion: BYMONTH is inside the subset since L-142 —
    // its positive import coverage lives in the L-142 tests below,
    // and the still-refused sibling in its place here is BYSETPOS.
    // L-145 conversion: BYSETPOS is inside the subset since
    // L-145 — its positive import coverage lives in the L-145
    // tests below, and the still-refused sibling in its place
    // here is WKST.
    // L-146 conversion: a VALID WKST (WKST=SU) imports since
    // L-146 — its positive import coverage lives in the L-146
    // tests below; what still refuses for WKST is an INVALID
    // token, refused through the parser's InvalidValue message,
    // carried the same way — that entry takes its place here.
    let base = "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n";
    match &assert_rejected_reason(&vevent(&format!("{base}RRULE:FREQ=WEEKLY;BYDAY=1MO\r\n"))) {
        IcsRejectReason::UnsupportedRrule { message } => {
            assert!(message.contains("ordinal BYDAY"), "{message}")
        }
        other => panic!("expected UnsupportedRrule, got {other:?}"),
    }
    match &assert_rejected_reason(&vevent(&format!("{base}RRULE:FREQ=DAILY;BYDAY=MO\r\n"))) {
        IcsRejectReason::UnsupportedRrule { message } => {
            assert!(message.contains("FREQ=DAILY"), "{message}")
        }
        other => panic!("expected UnsupportedRrule, got {other:?}"),
    }
    match &assert_rejected_reason(&vevent(&format!(
        "{base}RRULE:FREQ=MONTHLY;WKST=XX\r\n"
    ))) {
        IcsRejectReason::UnsupportedRrule { message } => {
            assert!(message.contains("WKST"), "{message}")
        }
        other => panic!("expected UnsupportedRrule, got {other:?}"),
    }
    assert_eq!(
        IcsRejectReason::UnsupportedRrule { message: "x".to_string() }.code(),
        "unsupported_rrule"
    );
}

#[test]
fn ordinal_byday_round_trip_export_import_byte_equal() {
    // L-140: extending the L-123 round-trip family — events
    // carrying the new BYDAY forms export, import with drafts
    // equal to the originals, and re-export byte-equal.
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());

    let mut mixed = bare_event("evt-ord-mixed", "First Mondays, last Fridays", START, END);
    mixed.recurrence =
        Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=1MO,-1FR;COUNT=4").unwrap());
    let mut second_tue = bare_event("evt-ord-2tu", "Second Tuesdays", START + DAY, END + DAY);
    second_tue.recurrence =
        Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=2TU;COUNT=3").unwrap());
    let mut yearly_mo = bare_event("evt-yearly-mo", "Yearly Mondays", START + 2 * DAY, END + 2 * DAY);
    yearly_mo.recurrence = Some(Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=MO;COUNT=3").unwrap());

    let corpus: Vec<Event> = vec![mixed, second_tue, yearly_mo];
    let ics = calendar_to_ics(&cal, &corpus);
    assert!(ics.contains("RRULE:FREQ=MONTHLY;COUNT=4;BYDAY=1MO,-1FR\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=MONTHLY;COUNT=3;BYDAY=2TU\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=YEARLY;COUNT=3;BYDAY=MO\r\n"), "{ics}");

    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.imported.len(), corpus.len());
    for original in &corpus {
        let imported = report
            .imported
            .iter()
            .find(|i| i.foreign_uid.as_deref() == Some(original.id.as_str()))
            .unwrap_or_else(|| panic!("{} missing from import", original.id.0));
        assert_eq!(imported.draft, expected_draft(original, &target), "{}", original.id.0);
    }

    // Byte-equal re-export, by the same construction as the main
    // round-trip corpus test.
    let mut re_events: Vec<Event> = report
        .imported
        .iter()
        .map(|i| {
            let orig = corpus
                .iter()
                .find(|e| Some(e.id.as_str()) == i.foreign_uid.as_deref())
                .unwrap();
            Event {
                id: orig.id.clone(),
                calendar_id: target.clone(),
                title: i.draft.title.clone(),
                start: i.draft.start,
                end: i.draft.end,
                all_day: i.draft.all_day,
                timezone: orig.timezone.clone(),
                location: i.draft.location.clone(),
                description: i.draft.description.clone(),
                recurrence: i.draft.recurrence.clone(),
                exdates: i.draft.exdates.clone(),
                reminders: i.draft.reminders.clone(),
                attendees: i.draft.attendees.clone(),
                attachments: i.draft.attachments.clone(),
                status: i.draft.status,
                overrides: Vec::new(),
                created_at: orig.created_at,
                updated_at: orig.updated_at,
            }
        })
        .collect();
    re_events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let target_cal = Calendar { id: target.clone(), ..fixture_calendar() };
    let mut orig_sorted = corpus.clone();
    orig_sorted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    assert_eq!(calendar_to_ics(&target_cal, &re_events), calendar_to_ics(&cal, &orig_sorted));
}

#[test]
fn bymonthday_imports_and_still_refuses_siblings() {
    // L-141: BYMONTHDAY forms import through the core parser —
    // a plain monthly day, a negative (month-end) value, and a
    // BYDAY×BYMONTHDAY union event.
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:md-15\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Monthly 15th\r\n",
        "RRULE:FREQ=MONTHLY;BYMONTHDAY=15;COUNT=3\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:md-neg\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Month ends\r\n",
        "RRULE:FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:md-union\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:First Monday + 15th\r\n",
        "RRULE:FREQ=MONTHLY;BYDAY=1MO;BYMONTHDAY=15;COUNT=4\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    assert_eq!(report.imported.len(), 3);
    let by_uid = |uid: &str| {
        report.imported.iter().find(|i| i.foreign_uid.as_deref() == Some(uid)).unwrap()
    };
    assert_eq!(
        by_uid("md-15").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=MONTHLY;COUNT=3;BYMONTHDAY=15"
    );
    assert_eq!(
        by_uid("md-neg").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=MONTHLY;COUNT=3;BYMONTHDAY=-1"
    );
    assert_eq!(
        by_uid("md-union").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=MONTHLY;COUNT=4;BYDAY=1MO;BYMONTHDAY=15"
    );

    // Still-unsupported siblings refuse with the same
    // UnsupportedRrule reason family as today: an invalid WKST
    // token, and an out-of-range BYMONTHDAY value
    // (the parser's InvalidValue message, carried the same way).
    // L-142 conversion: this list previously carried
    // ("RRULE:FREQ=MONTHLY;BYMONTH=1", "BYMONTH") — BYMONTH is
    // inside the subset since L-142 (positive coverage in the
    // L-142 tests below); the still-refused sibling in its place
    // is BYWEEKNO.
    // L-144 conversion: the BYWEEKNO entry is removed for the
    // same reason — BYWEEKNO is inside the subset since L-144
    // (positive coverage in the L-144 tests below); WKST takes
    // its place as the still-refused sibling.
    // L-145 conversion: ("RRULE:FREQ=MONTHLY;BYSETPOS=1") imports
    // since L-145 (positive coverage in the L-145 tests below);
    // what still refuses for BYSETPOS is an out-of-range value,
    // refused through the parser's InvalidValue message, carried
    // the same way — that entry takes its place here.
    // L-146 conversion: ("RRULE:FREQ=WEEKLY;WKST=SU") imports
    // since L-146 (positive coverage in the L-146 tests below);
    // in its place an INVALID WKST token still refuses, through
    // the parser's InvalidValue message, carried the same way.
    let base = "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n";
    for (rrule, needle) in [
        ("RRULE:FREQ=WEEKLY;WKST=XX\r\n", "WKST"),
        ("RRULE:FREQ=MONTHLY;BYSETPOS=0\r\n", "BYSETPOS"),
        // L-143 conversion: ("RRULE:FREQ=HOURLY;BYMONTHDAY=15",
        // "HOURLY") was refused here before the sub-daily
        // widening; HOURLY is inside the subset since L-143
        // (BYMONTHDAY LIMITs it). The still-refused sibling in
        // its place is BYYEARDAY.
        // L-144 conversion: ("RRULE:FREQ=YEARLY;BYYEARDAY=100")
        // imports since L-144; what still refuses for BYYEARDAY
        // is an out-of-range value, refused through the parser's
        // InvalidValue message, carried the same way.
        ("RRULE:FREQ=YEARLY;BYYEARDAY=0\r\n", "BYYEARDAY"),
        ("RRULE:FREQ=MONTHLY;BYMONTHDAY=0\r\n", "BYMONTHDAY"),
    ] {
        match &assert_rejected_reason(&vevent(&format!("{base}{rrule}"))) {
            IcsRejectReason::UnsupportedRrule { message } => {
                assert!(message.contains(needle), "{message}")
            }
            other => panic!("expected UnsupportedRrule for {rrule}, got {other:?}"),
        }
    }
}

#[test]
fn bymonthday_round_trip_export_import_byte_equal() {
    // L-141: extending the L-123 round-trip family — events
    // carrying BYMONTHDAY (incl. a negative value and a
    // BYDAY×BYMONTHDAY union) export, import with drafts equal
    // to the originals, and re-export byte-equal.
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());

    let mut neg = bare_event("evt-md-neg", "Month ends", START, END);
    neg.recurrence =
        Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3").unwrap());
    let mut union = bare_event("evt-md-union", "First Monday + 15th", START + DAY, END + DAY);
    union.recurrence = Some(
        Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=1MO;BYMONTHDAY=15;COUNT=4").unwrap(),
    );
    let mut weekly_limit = bare_event("evt-md-wlimit", "Weekly 15ths", START + 2 * DAY, END + 2 * DAY);
    weekly_limit.recurrence =
        Some(Recurrence::parse_rrule("FREQ=WEEKLY;BYMONTHDAY=15;COUNT=2").unwrap());

    let corpus: Vec<Event> = vec![neg, union, weekly_limit];
    let ics = calendar_to_ics(&cal, &corpus);
    assert!(ics.contains("RRULE:FREQ=MONTHLY;COUNT=3;BYMONTHDAY=-1\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=MONTHLY;COUNT=4;BYDAY=1MO;BYMONTHDAY=15\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=WEEKLY;COUNT=2;BYMONTHDAY=15\r\n"), "{ics}");

    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.imported.len(), corpus.len());
    for original in &corpus {
        let imported = report
            .imported
            .iter()
            .find(|i| i.foreign_uid.as_deref() == Some(original.id.as_str()))
            .unwrap_or_else(|| panic!("{} missing from import", original.id.0));
        assert_eq!(imported.draft, expected_draft(original, &target), "{}", original.id.0);
    }

    // Byte-equal re-export, by the same construction as the main
    // round-trip corpus test.
    let mut re_events: Vec<Event> = report
        .imported
        .iter()
        .map(|i| {
            let orig = corpus
                .iter()
                .find(|e| Some(e.id.as_str()) == i.foreign_uid.as_deref())
                .unwrap();
            Event {
                id: orig.id.clone(),
                calendar_id: target.clone(),
                title: i.draft.title.clone(),
                start: i.draft.start,
                end: i.draft.end,
                all_day: i.draft.all_day,
                timezone: orig.timezone.clone(),
                location: i.draft.location.clone(),
                description: i.draft.description.clone(),
                recurrence: i.draft.recurrence.clone(),
                exdates: i.draft.exdates.clone(),
                reminders: i.draft.reminders.clone(),
                attendees: i.draft.attendees.clone(),
                attachments: i.draft.attachments.clone(),
                status: i.draft.status,
                overrides: Vec::new(),
                created_at: orig.created_at,
                updated_at: orig.updated_at,
            }
        })
        .collect();
    re_events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let target_cal = Calendar { id: target.clone(), ..fixture_calendar() };
    let mut orig_sorted = corpus.clone();
    orig_sorted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    assert_eq!(calendar_to_ics(&target_cal, &re_events), calendar_to_ics(&cal, &orig_sorted));
}

#[test]
fn bymonth_imports_and_still_refuses_siblings() {
    // L-142: BYMONTH forms import through the core parser — a
    // MONTHLY limit, the YEARLY ordinal interaction event, and a
    // DAILY limit spanning two months.
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:bm-monthly\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Januaries\r\n",
        "RRULE:FREQ=MONTHLY;BYMONTH=1;COUNT=3\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:bm-ordinal\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Second Tuesday of March\r\n",
        "RRULE:FREQ=YEARLY;BYDAY=2TU;BYMONTH=3;COUNT=2\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:bm-daily\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Jan and Mar days\r\n",
        "RRULE:FREQ=DAILY;BYMONTH=3,1;COUNT=4\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    assert_eq!(report.imported.len(), 3);
    let by_uid = |uid: &str| {
        report.imported.iter().find(|i| i.foreign_uid.as_deref() == Some(uid)).unwrap()
    };
    assert_eq!(
        by_uid("bm-monthly").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=MONTHLY;COUNT=3;BYMONTH=1"
    );
    assert_eq!(
        by_uid("bm-ordinal").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=YEARLY;COUNT=2;BYDAY=2TU;BYMONTH=3"
    );
    // Input order 3,1 canonicalizes to ascending 1,3 on import.
    assert_eq!(
        by_uid("bm-daily").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=DAILY;COUNT=4;BYMONTH=1,3"
    );
    assert_eq!(by_uid("bm-daily").draft.recurrence.as_ref().unwrap().bymonth, vec![1, 3]);

    // Still-unsupported siblings refuse with the same
    // UnsupportedRrule reason family: an invalid WKST token —
    // and out-of-range BYMONTH / BYWEEKNO / BYYEARDAY / BYSETPOS
    // values refuse through the parser's InvalidValue message,
    // carried the same way.
    // L-144 conversion: the ("RRULE:FREQ=YEARLY;BYWEEKNO=20")
    // and ("RRULE:FREQ=YEARLY;BYYEARDAY=100") entries imported
    // since L-144 (positive coverage in the L-144 tests below);
    // in their place, BYWEEKNO with a non-YEARLY frequency (the
    // typed ByweeknoNotYearly refusal) and an out-of-range
    // BYYEARDAY value still refuse.
    // L-145 conversion: ("RRULE:FREQ=MONTHLY;BYSETPOS=1")
    // imports since L-145 (positive coverage in the L-145 tests
    // below); in its place an out-of-range BYSETPOS value still
    // refuses.
    // L-146 conversion: ("RRULE:FREQ=WEEKLY;WKST=SU") imports
    // since L-146 (positive coverage in the L-146 tests below);
    // in its place an INVALID WKST token still refuses.
    let base = "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n";
    for (rrule, needle) in [
        ("RRULE:FREQ=DAILY;BYWEEKNO=20\r\n", "BYWEEKNO"),
        ("RRULE:FREQ=YEARLY;BYYEARDAY=367\r\n", "BYYEARDAY"),
        ("RRULE:FREQ=MONTHLY;BYSETPOS=0\r\n", "BYSETPOS"),
        ("RRULE:FREQ=WEEKLY;WKST=XX\r\n", "WKST"),
        // L-143 conversion: the ("RRULE:FREQ=HOURLY;BYMONTH=1",
        // "HOURLY") and ("RRULE:FREQ=DAILY;BYHOUR=3", "BYHOUR")
        // entries were refused here before the L-143 widening;
        // both forms are inside the subset now (positive coverage
        // in the L-143 tests below), so they are removed — the
        // remaining entries are the still-refused siblings.
        ("RRULE:FREQ=MONTHLY;BYMONTH=13\r\n", "BYMONTH"),
        ("RRULE:FREQ=MONTHLY;BYMONTH=0\r\n", "BYMONTH"),
    ] {
        match &assert_rejected_reason(&vevent(&format!("{base}{rrule}"))) {
            IcsRejectReason::UnsupportedRrule { message } => {
                assert!(message.contains(needle), "{message}")
            }
            other => panic!("expected UnsupportedRrule for {rrule}, got {other:?}"),
        }
    }
}

#[test]
fn bymonth_round_trip_export_import_byte_equal() {
    // L-142: extending the L-123 round-trip family — events
    // carrying BYMONTH (a MONTHLY limit with BYMONTHDAY, the
    // YEARLY ordinal interaction event, and a WEEKLY limit)
    // export, import with drafts equal to the originals, and
    // re-export byte-equal.
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());

    let mut monthly = bare_event("evt-bm-monthly", "January 15ths", START, END);
    monthly.recurrence = Some(
        Recurrence::parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;BYMONTH=1;COUNT=3").unwrap(),
    );
    let mut ordinal = bare_event("evt-bm-ordinal", "Second Tuesday of March", START + DAY, END + DAY);
    ordinal.recurrence = Some(
        Recurrence::parse_rrule("FREQ=YEARLY;BYDAY=2TU;BYMONTH=3;COUNT=2").unwrap(),
    );
    let mut weekly = bare_event("evt-bm-weekly", "Jan/Mar Mondays", START + 2 * DAY, END + 2 * DAY);
    weekly.recurrence = Some(
        Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=MO;BYMONTH=1,3;COUNT=5").unwrap(),
    );

    let corpus: Vec<Event> = vec![monthly, ordinal, weekly];
    let ics = calendar_to_ics(&cal, &corpus);
    assert!(ics.contains("RRULE:FREQ=MONTHLY;COUNT=3;BYMONTHDAY=15;BYMONTH=1\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=YEARLY;COUNT=2;BYDAY=2TU;BYMONTH=3\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=WEEKLY;COUNT=5;BYDAY=MO;BYMONTH=1,3\r\n"), "{ics}");

    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.imported.len(), corpus.len());
    for original in &corpus {
        let imported = report
            .imported
            .iter()
            .find(|i| i.foreign_uid.as_deref() == Some(original.id.as_str()))
            .unwrap_or_else(|| panic!("{} missing from import", original.id.0));
        assert_eq!(imported.draft, expected_draft(original, &target), "{}", original.id.0);
    }

    // Byte-equal re-export, by the same construction as the main
    // round-trip corpus test.
    let mut re_events: Vec<Event> = report
        .imported
        .iter()
        .map(|i| {
            let orig = corpus
                .iter()
                .find(|e| Some(e.id.as_str()) == i.foreign_uid.as_deref())
                .unwrap();
            Event {
                id: orig.id.clone(),
                calendar_id: target.clone(),
                title: i.draft.title.clone(),
                start: i.draft.start,
                end: i.draft.end,
                all_day: i.draft.all_day,
                timezone: orig.timezone.clone(),
                location: i.draft.location.clone(),
                description: i.draft.description.clone(),
                recurrence: i.draft.recurrence.clone(),
                exdates: i.draft.exdates.clone(),
                reminders: i.draft.reminders.clone(),
                attendees: i.draft.attendees.clone(),
                attachments: i.draft.attachments.clone(),
                status: i.draft.status,
                overrides: Vec::new(),
                created_at: orig.created_at,
                updated_at: orig.updated_at,
            }
        })
        .collect();
    re_events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let target_cal = Calendar { id: target.clone(), ..fixture_calendar() };
    let mut orig_sorted = corpus.clone();
    orig_sorted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    assert_eq!(calendar_to_ics(&target_cal, &re_events), calendar_to_ics(&cal, &orig_sorted));
}

#[test]
fn subdaily_and_bytime_import_and_round_trip_byte_equal() {
    // L-143: extending the L-123 round-trip family — a HOURLY
    // rule and a DAILY+BYHOUR rule import (both refused with
    // UnsupportedRrule before this slice), export with the
    // canonical RRULE string, and re-export byte-equal. The
    // still-unsupported sibling (an invalid WKST token, since
    // L-146) keeps refusing in the L-140–L-142 tests above and
    // in bytime_still_refuses_siblings below.
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());

    let mut hourly = bare_event("evt-sd-hourly", "Hourly sync", START, END);
    hourly.recurrence = Some(Recurrence::parse_rrule("FREQ=HOURLY;COUNT=5").unwrap());
    let mut twice = bare_event("evt-sd-twice", "Twice daily", START + DAY, END + DAY);
    twice.recurrence =
        Some(Recurrence::parse_rrule("FREQ=DAILY;BYHOUR=9,17;COUNT=4").unwrap());

    let corpus: Vec<Event> = vec![hourly, twice];
    let ics = calendar_to_ics(&cal, &corpus);
    assert!(ics.contains("RRULE:FREQ=HOURLY;COUNT=5\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=DAILY;COUNT=4;BYHOUR=9,17\r\n"), "{ics}");

    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.imported.len(), corpus.len());
    for original in &corpus {
        let imported = report
            .imported
            .iter()
            .find(|i| i.foreign_uid.as_deref() == Some(original.id.as_str()))
            .unwrap_or_else(|| panic!("{} missing from import", original.id.0));
        assert_eq!(imported.draft, expected_draft(original, &target), "{}", original.id.0);
    }

    // Byte-equal re-export, by the same construction as the main
    // round-trip corpus test.
    let mut re_events: Vec<Event> = report
        .imported
        .iter()
        .map(|i| {
            let orig = corpus
                .iter()
                .find(|e| Some(e.id.as_str()) == i.foreign_uid.as_deref())
                .unwrap();
            Event {
                id: orig.id.clone(),
                calendar_id: target.clone(),
                title: i.draft.title.clone(),
                start: i.draft.start,
                end: i.draft.end,
                all_day: i.draft.all_day,
                timezone: orig.timezone.clone(),
                location: i.draft.location.clone(),
                description: i.draft.description.clone(),
                recurrence: i.draft.recurrence.clone(),
                exdates: i.draft.exdates.clone(),
                reminders: i.draft.reminders.clone(),
                attendees: i.draft.attendees.clone(),
                attachments: i.draft.attachments.clone(),
                status: i.draft.status,
                overrides: Vec::new(),
                created_at: orig.created_at,
                updated_at: orig.updated_at,
            }
        })
        .collect();
    re_events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let target_cal = Calendar { id: target.clone(), ..fixture_calendar() };
    let mut orig_sorted = corpus.clone();
    orig_sorted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    assert_eq!(calendar_to_ics(&target_cal, &re_events), calendar_to_ics(&cal, &orig_sorted));
}

#[test]
fn bytime_still_refuses_siblings() {
    // L-143: both directions pinned in one place — the new forms
    // import (positive coverage in the round-trip test above and
    // the parse assertions here), and an invalid WKST token
    // still refuses via UnsupportedRrule, as does
    // an out-of-range BYSECOND (60, the leap-second value).
    // L-144 conversion: the BYWEEKNO / BYYEARDAY entries are
    // removed — both parts import since L-144 (positive coverage
    // in the L-144 tests below); what still refuses for them is
    // pinned there and in the L-141/L-142 tests above.
    // L-145 conversion: ("RRULE:FREQ=MONTHLY;BYSETPOS=1")
    // imports since L-145 (positive coverage in the L-145 tests
    // below); in its place an out-of-range BYSETPOS value still
    // refuses.
    // L-146 conversion: ("RRULE:FREQ=WEEKLY;WKST=SU") imports
    // since L-146 (positive coverage in the L-146 tests below);
    // in its place an INVALID WKST token still refuses.
    let base = "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n";
    for (rrule, needle) in [
        ("RRULE:FREQ=MONTHLY;BYSETPOS=367\r\n", "BYSETPOS"),
        ("RRULE:FREQ=WEEKLY;WKST=XX\r\n", "WKST"),
        ("RRULE:FREQ=DAILY;BYSECOND=60\r\n", "BYSECOND"),
    ] {
        match &assert_rejected_reason(&vevent(&format!("{base}{rrule}"))) {
            IcsRejectReason::UnsupportedRrule { message } => {
                assert!(message.contains(needle), "{message}")
            }
            other => panic!("expected UnsupportedRrule for {rrule}, got {other:?}"),
        }
    }
}

#[test]
fn byyearday_byweekno_import_and_still_refuses_siblings() {
    // L-144: BYYEARDAY and BYWEEKNO forms import through the
    // core parser — a YEARLY yearday expansion, a DAILY yearday
    // limit, and a BYWEEKNO+BYDAY week selection.
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:yd-yearly\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Yearday 100\r\n",
        "RRULE:FREQ=YEARLY;BYYEARDAY=100;COUNT=2\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:yd-daily\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Year ends\r\n",
        "RRULE:FREQ=DAILY;BYYEARDAY=-1;COUNT=2\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:wn-byday\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Mondays of week 20\r\n",
        "RRULE:FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO;COUNT=2\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    assert_eq!(report.imported.len(), 3);
    let by_uid = |uid: &str| {
        report.imported.iter().find(|i| i.foreign_uid.as_deref() == Some(uid)).unwrap()
    };
    assert_eq!(
        by_uid("yd-yearly").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=YEARLY;COUNT=2;BYYEARDAY=100"
    );
    assert_eq!(by_uid("yd-yearly").draft.recurrence.as_ref().unwrap().byyearday, vec![100]);
    assert_eq!(
        by_uid("yd-daily").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=DAILY;COUNT=2;BYYEARDAY=-1"
    );
    assert_eq!(
        by_uid("wn-byday").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=YEARLY;COUNT=2;BYDAY=MO;BYWEEKNO=20"
    );
    assert_eq!(by_uid("wn-byday").draft.recurrence.as_ref().unwrap().byweekno, vec![20]);

    // Both directions pinned: an invalid WKST token still
    // refuses (a valid WKST=SU on a BYWEEKNO rule imports since
    // L-146 — positive coverage in the L-146 tests below), and
    // the new parts' own typed refusals (BYWEEKNO with a
    // non-YEARLY frequency; out-of-range values) refuse the
    // same way.
    // L-145 conversion: ("RRULE:FREQ=MONTHLY;BYSETPOS=1")
    // imports since L-145 (positive coverage in the L-145 tests
    // below); in its place an out-of-range BYSETPOS value still
    // refuses.
    // L-146 conversion: the BYWEEKNO+WKST entry below carried
    // WKST=SU; in its place the same rule with an INVALID WKST
    // token still refuses.
    let base = "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n";
    for (rrule, needle) in [
        ("RRULE:FREQ=MONTHLY;BYSETPOS=0\r\n", "BYSETPOS"),
        ("RRULE:FREQ=YEARLY;BYWEEKNO=20;WKST=XX\r\n", "WKST"),
        ("RRULE:FREQ=DAILY;BYWEEKNO=20\r\n", "BYWEEKNO"),
        ("RRULE:FREQ=YEARLY;BYWEEKNO=54\r\n", "BYWEEKNO"),
        ("RRULE:FREQ=YEARLY;BYYEARDAY=0\r\n", "BYYEARDAY"),
    ] {
        match &assert_rejected_reason(&vevent(&format!("{base}{rrule}"))) {
            IcsRejectReason::UnsupportedRrule { message } => {
                assert!(message.contains(needle), "{message}")
            }
            other => panic!("expected UnsupportedRrule for {rrule}, got {other:?}"),
        }
    }
}

#[test]
fn byyearday_byweekno_round_trip_export_import_byte_equal() {
    // L-144: extending the L-123 round-trip family — events
    // carrying BYYEARDAY (incl. a negative value) and a
    // BYWEEKNO+BYDAY event export, import with drafts equal to
    // the originals, and re-export byte-equal.
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());

    let mut yearday = bare_event("evt-yd-100", "Yearday 100", START, END);
    yearday.recurrence =
        Some(Recurrence::parse_rrule("FREQ=YEARLY;BYYEARDAY=100,-1;COUNT=3").unwrap());
    let mut weekno = bare_event("evt-wn-mo", "Monday of week 20", START + DAY, END + DAY);
    weekno.recurrence =
        Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO;COUNT=2").unwrap());
    let mut daily_limit = bare_event("evt-yd-limit", "Year ends", START + 2 * DAY, END + 2 * DAY);
    daily_limit.recurrence =
        Some(Recurrence::parse_rrule("FREQ=DAILY;BYYEARDAY=-1;COUNT=2").unwrap());

    let corpus: Vec<Event> = vec![yearday, weekno, daily_limit];
    let ics = calendar_to_ics(&cal, &corpus);
    assert!(ics.contains("RRULE:FREQ=YEARLY;COUNT=3;BYYEARDAY=-1,100\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=YEARLY;COUNT=2;BYDAY=MO;BYWEEKNO=20\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=DAILY;COUNT=2;BYYEARDAY=-1\r\n"), "{ics}");

    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.imported.len(), corpus.len());
    for original in &corpus {
        let imported = report
            .imported
            .iter()
            .find(|i| i.foreign_uid.as_deref() == Some(original.id.as_str()))
            .unwrap_or_else(|| panic!("{} missing from import", original.id.0));
        assert_eq!(imported.draft, expected_draft(original, &target), "{}", original.id.0);
    }

    // Byte-equal re-export, by the same construction as the main
    // round-trip corpus test.
    let mut re_events: Vec<Event> = report
        .imported
        .iter()
        .map(|i| {
            let orig = corpus
                .iter()
                .find(|e| Some(e.id.as_str()) == i.foreign_uid.as_deref())
                .unwrap();
            Event {
                id: orig.id.clone(),
                calendar_id: target.clone(),
                title: i.draft.title.clone(),
                start: i.draft.start,
                end: i.draft.end,
                all_day: i.draft.all_day,
                timezone: orig.timezone.clone(),
                location: i.draft.location.clone(),
                description: i.draft.description.clone(),
                recurrence: i.draft.recurrence.clone(),
                exdates: i.draft.exdates.clone(),
                reminders: i.draft.reminders.clone(),
                attendees: i.draft.attendees.clone(),
                attachments: i.draft.attachments.clone(),
                status: i.draft.status,
                overrides: Vec::new(),
                created_at: orig.created_at,
                updated_at: orig.updated_at,
            }
        })
        .collect();
    re_events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let target_cal = Calendar { id: target.clone(), ..fixture_calendar() };
    let mut orig_sorted = corpus.clone();
    orig_sorted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    assert_eq!(calendar_to_ics(&target_cal, &re_events), calendar_to_ics(&cal, &orig_sorted));
}

#[test]
fn bysetpos_imports_and_invalid_wkst_still_refuses() {
    // L-145: BYSETPOS forms import through the core parser — the
    // classic last-weekday-of-month rule, and a first-and-last
    // rule whose input position order canonicalizes on import.
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:sp-last\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Last weekday\r\n",
        "RRULE:FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:sp-firstlast\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:First and last Monday\r\n",
        "RRULE:FREQ=MONTHLY;BYDAY=MO;BYSETPOS=1,-1;COUNT=2\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    assert_eq!(report.imported.len(), 2);
    let by_uid = |uid: &str| {
        report.imported.iter().find(|i| i.foreign_uid.as_deref() == Some(uid)).unwrap()
    };
    assert_eq!(
        by_uid("sp-last").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=MONTHLY;COUNT=3;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1"
    );
    assert_eq!(by_uid("sp-last").draft.recurrence.as_ref().unwrap().bysetpos, vec![-1]);
    // Input order 1,-1 canonicalizes to signed-ascending -1,1.
    assert_eq!(
        by_uid("sp-firstlast").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=MONTHLY;COUNT=2;BYDAY=MO;BYSETPOS=-1,1"
    );
    assert_eq!(by_uid("sp-firstlast").draft.recurrence.as_ref().unwrap().bysetpos, vec![-1, 1]);

    // Both directions pinned: an invalid WKST token still
    // refuses, even on a rule that also carries a valid
    // BYSETPOS — and out-of-range BYSETPOS values refuse
    // through the parser's InvalidValue message, carried the
    // same way.
    // L-146 conversion (and rename): this test was
    // bysetpos_imports_and_wkst_still_refuses — a valid WKST=SU
    // alongside BYSETPOS imports since L-146 (positive coverage
    // in the L-146 tests below); in its place the same rule
    // with an INVALID WKST token still refuses.
    let base = "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n";
    for (rrule, needle) in [
        ("RRULE:FREQ=MONTHLY;BYSETPOS=-1;WKST=XX\r\n", "WKST"),
        ("RRULE:FREQ=MONTHLY;BYSETPOS=0\r\n", "BYSETPOS"),
        ("RRULE:FREQ=MONTHLY;BYSETPOS=367\r\n", "BYSETPOS"),
    ] {
        match &assert_rejected_reason(&vevent(&format!("{base}{rrule}"))) {
            IcsRejectReason::UnsupportedRrule { message } => {
                assert!(message.contains(needle), "{message}")
            }
            other => panic!("expected UnsupportedRrule for {rrule}, got {other:?}"),
        }
    }
}

#[test]
fn bysetpos_round_trip_export_import_byte_equal() {
    // L-145: extending the L-123 round-trip family — events
    // carrying BYSETPOS (the last-weekday rule, a first-and-last
    // rule, and a DAILY rule selecting over its BYHOUR time
    // expansion) export, import with drafts equal to the
    // originals, and re-export byte-equal.
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());

    let mut last_weekday = bare_event("evt-sp-last", "Last weekday", START, END);
    last_weekday.recurrence = Some(
        Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=3").unwrap(),
    );
    let mut first_last = bare_event("evt-sp-fl", "First and last Monday", START + DAY, END + DAY);
    first_last.recurrence =
        Some(Recurrence::parse_rrule("FREQ=MONTHLY;BYDAY=MO;BYSETPOS=1,-1;COUNT=4").unwrap());
    let mut daily_time = bare_event("evt-sp-daily", "Second time of day", START + 2 * DAY, END + 2 * DAY);
    daily_time.recurrence =
        Some(Recurrence::parse_rrule("FREQ=DAILY;BYHOUR=9,17;BYSETPOS=-1;COUNT=3").unwrap());

    let corpus: Vec<Event> = vec![last_weekday, first_last, daily_time];
    let ics = calendar_to_ics(&cal, &corpus);
    assert!(ics.contains("RRULE:FREQ=MONTHLY;COUNT=3;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=MONTHLY;COUNT=4;BYDAY=MO;BYSETPOS=-1,1\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=DAILY;COUNT=3;BYHOUR=9,17;BYSETPOS=-1\r\n"), "{ics}");

    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.imported.len(), corpus.len());
    for original in &corpus {
        let imported = report
            .imported
            .iter()
            .find(|i| i.foreign_uid.as_deref() == Some(original.id.as_str()))
            .unwrap_or_else(|| panic!("{} missing from import", original.id.0));
        assert_eq!(imported.draft, expected_draft(original, &target), "{}", original.id.0);
    }

    // Byte-equal re-export, by the same construction as the main
    // round-trip corpus test.
    let mut re_events: Vec<Event> = report
        .imported
        .iter()
        .map(|i| {
            let orig = corpus
                .iter()
                .find(|e| Some(e.id.as_str()) == i.foreign_uid.as_deref())
                .unwrap();
            Event {
                id: orig.id.clone(),
                calendar_id: target.clone(),
                title: i.draft.title.clone(),
                start: i.draft.start,
                end: i.draft.end,
                all_day: i.draft.all_day,
                timezone: orig.timezone.clone(),
                location: i.draft.location.clone(),
                description: i.draft.description.clone(),
                recurrence: i.draft.recurrence.clone(),
                exdates: i.draft.exdates.clone(),
                reminders: i.draft.reminders.clone(),
                attendees: i.draft.attendees.clone(),
                attachments: i.draft.attachments.clone(),
                status: i.draft.status,
                overrides: Vec::new(),
                created_at: orig.created_at,
                updated_at: orig.updated_at,
            }
        })
        .collect();
    re_events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let target_cal = Calendar { id: target.clone(), ..fixture_calendar() };
    let mut orig_sorted = corpus.clone();
    orig_sorted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    assert_eq!(calendar_to_ics(&target_cal, &re_events), calendar_to_ics(&cal, &orig_sorted));
}

#[test]
fn wkst_imports_and_round_trip_byte_equal() {
    // L-146: WKST forms import through the core parser — a
    // non-Monday WKST on a WEEKLY rule and on a BYWEEKNO rule —
    // and a WKST=MO form imports as the default (rendering back
    // without the WKST part). The importer's other refusals are
    // unchanged (the converted sibling lists above).
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:wkst-weekly\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270103T120000Z\r\nDTEND:20270103T130000Z\r\nSUMMARY:Sunday weeks\r\n",
        "RRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=MO;WKST=SU;COUNT=3\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:wkst-weekno\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270103T120000Z\r\nDTEND:20270103T130000Z\r\nSUMMARY:Week one\r\n",
        "RRULE:FREQ=YEARLY;BYWEEKNO=1;WKST=SU;COUNT=2\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:wkst-mo\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Default weeks\r\n",
        "RRULE:FREQ=WEEKLY;WKST=MO;COUNT=2\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    assert_eq!(report.imported.len(), 3);
    let by_uid = |uid: &str| {
        report.imported.iter().find(|i| i.foreign_uid.as_deref() == Some(uid)).unwrap()
    };
    assert_eq!(
        by_uid("wkst-weekly").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=WEEKLY;INTERVAL=2;COUNT=3;BYDAY=MO;WKST=SU"
    );
    assert_eq!(
        by_uid("wkst-weekno").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=YEARLY;COUNT=2;BYWEEKNO=1;WKST=SU"
    );
    // WKST=MO canonicalizes away on import, exactly as in the
    // parser: the imported rule is the default-WKST rule.
    assert_eq!(
        by_uid("wkst-mo").draft.recurrence.as_ref().unwrap().to_rrule_string(),
        "FREQ=WEEKLY;COUNT=2"
    );

    // Export → import → byte-equal re-export over a corpus
    // including WKST=SU (extending the L-123 round-trip family).
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());
    let mut weekly = bare_event("evt-wkst-weekly", "Sunday weeks", START + 2 * DAY, END + 2 * DAY);
    weekly.recurrence = Some(
        Recurrence::parse_rrule("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO;WKST=SU;COUNT=3").unwrap(),
    );
    let mut weekno = bare_event("evt-wkst-weekno", "Week one", START + 2 * DAY, END + 2 * DAY);
    weekno.recurrence =
        Some(Recurrence::parse_rrule("FREQ=YEARLY;BYWEEKNO=1;WKST=SU;COUNT=2").unwrap());
    let mut bysetpos = bare_event("evt-wkst-sp", "Last of week", START + 2 * DAY, END + 2 * DAY);
    bysetpos.recurrence = Some(
        Recurrence::parse_rrule("FREQ=WEEKLY;BYDAY=SU,MO;BYSETPOS=-1;WKST=SU;COUNT=3").unwrap(),
    );
    let corpus: Vec<Event> = vec![weekly, weekno, bysetpos];
    let ics = calendar_to_ics(&cal, &corpus);
    assert!(ics.contains("RRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=3;BYDAY=MO;WKST=SU\r\n"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=YEARLY;COUNT=2;BYWEEKNO=1;WKST=SU\r\n"), "{ics}");
    assert!(
        ics.contains("RRULE:FREQ=WEEKLY;COUNT=3;BYDAY=MO,SU;BYSETPOS=-1;WKST=SU\r\n"),
        "{ics}"
    );
    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.imported.len(), corpus.len());
    for original in &corpus {
        let imported = report
            .imported
            .iter()
            .find(|i| i.foreign_uid.as_deref() == Some(original.id.as_str()))
            .unwrap_or_else(|| panic!("{} missing from import", original.id.0));
        assert_eq!(imported.draft, expected_draft(original, &target), "{}", original.id.0);
    }
    let mut re_events: Vec<Event> = report
        .imported
        .iter()
        .map(|i| {
            let orig = corpus
                .iter()
                .find(|e| Some(e.id.as_str()) == i.foreign_uid.as_deref())
                .unwrap();
            Event {
                id: orig.id.clone(),
                calendar_id: target.clone(),
                title: i.draft.title.clone(),
                start: i.draft.start,
                end: i.draft.end,
                all_day: i.draft.all_day,
                timezone: orig.timezone.clone(),
                location: i.draft.location.clone(),
                description: i.draft.description.clone(),
                recurrence: i.draft.recurrence.clone(),
                exdates: i.draft.exdates.clone(),
                reminders: i.draft.reminders.clone(),
                attendees: i.draft.attendees.clone(),
                attachments: i.draft.attachments.clone(),
                status: i.draft.status,
                overrides: Vec::new(),
                created_at: orig.created_at,
                updated_at: orig.updated_at,
            }
        })
        .collect();
    re_events.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    let target_cal = Calendar { id: target.clone(), ..fixture_calendar() };
    let mut orig_sorted = corpus.clone();
    orig_sorted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.0.cmp(&b.id.0)));
    assert_eq!(calendar_to_ics(&target_cal, &re_events), calendar_to_ics(&cal, &orig_sorted));
}

#[test]
fn lf_endings_unfolding_and_escapes_in_foreign_text() {
    // Hand-written, LF-only, with a folded SUMMARY and a quoted
    // parameter containing a colon.
    let text = concat!(
        "BEGIN:VCALENDAR\n",
        "VERSION:2.0\n",
        "PRODID:-//Example//EN\n",
        "X-WR-CALNAME:Foreign\\, Cal\n",
        "BEGIN:VEVENT\n",
        "UID:foreign-1\n",
        "DTSTAMP:20270101T000000Z\n",
        "DTSTART:20270101T120000Z\n",
        "DURATION:PT1H30M\n",
        "SUMMARY:A very long title that was fold\n",
        " ed by the sender\n",
        "DESCRIPTION:line one\\nline two\\; with\\, escapes\\\\\n",
        "ATTENDEE;CN=\"Doe: John\";PARTSTAT=ACCEPTED:mailto:john@example.com\n",
        "END:VEVENT\n",
        "END:VCALENDAR\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.calendar_name.as_deref(), Some("Foreign, Cal"));
    assert_eq!(report.rejected.len(), 0);
    assert_eq!(report.imported.len(), 1);
    let imp = &report.imported[0];
    assert_eq!(imp.draft.title, "A very long title that was folded by the sender");
    assert_eq!(imp.draft.description.as_deref(), Some("line one\nline two; with, escapes\\"));
    // DURATION stands in for DTEND: 12:00 + 1h30m.
    assert_eq!(imp.draft.start, START);
    assert_eq!(imp.draft.end, START + 5400);
    // CN is dropped with a named warning; PARTSTAT is carried.
    assert_eq!(imp.draft.attendees.len(), 1);
    assert_eq!(imp.draft.attendees[0].email, "john@example.com");
    assert_eq!(imp.draft.attendees[0].status, AttendeeStatus::Accepted);
    assert!(imp
        .warnings
        .contains(&IcsImportWarning::AttendeeParameterDropped { parameter: "CN".to_string() }));
    assert_eq!(imp.foreign_uid.as_deref(), Some("foreign-1"));
    assert_eq!(imp.source_dtstamp, Some(JAN1));
    assert_eq!(imp.source_created_at, None);
}

#[test]
fn date_forms_duration_and_rfc_defaults() {
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        // DATE with explicit DTEND (exclusive boundary, as exported).
        "BEGIN:VEVENT\r\nUID:d1\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART;VALUE=DATE:20270101\r\nDTEND;VALUE=DATE:20270103\r\nSUMMARY:Two days\r\nEND:VEVENT\r\n",
        // DATE with neither DTEND nor DURATION: RFC default, one day.
        "BEGIN:VEVENT\r\nUID:d2\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART;VALUE=DATE:20270205\r\nSUMMARY:One day\r\nEND:VEVENT\r\n",
        // DATE-TIME with neither: RFC default, zero duration.
        "BEGIN:VEVENT\r\nUID:d3\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270301T090000Z\r\nSUMMARY:Instant\r\nEND:VEVENT\r\n",
        // Weeks-form duration.
        "BEGIN:VEVENT\r\nUID:d4\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270301T090000Z\r\nDURATION:P1W\r\nSUMMARY:Week\r\nEND:VEVENT\r\n",
        // TZID that names UTC itself is resolvable — accepted.
        "BEGIN:VEVENT\r\nUID:d5\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART;TZID=UTC:20270302T090000Z\r\nDTEND;TZID=UTC:20270302T100000Z\r\nSUMMARY:Zoned UTC\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    let by_uid = |uid: &str| {
        report.imported.iter().find(|i| i.foreign_uid.as_deref() == Some(uid)).unwrap()
    };
    let d1 = &by_uid("d1").draft;
    assert!(d1.all_day);
    assert_eq!((d1.start, d1.end), (JAN1, JAN1 + 2 * DAY));
    let d2 = &by_uid("d2").draft;
    assert!(d2.all_day);
    assert_eq!(d2.end - d2.start, DAY);
    let d3 = &by_uid("d3").draft;
    assert!(!d3.all_day);
    assert_eq!(d3.end, d3.start);
    let d4 = &by_uid("d4").draft;
    assert_eq!(d4.end - d4.start, 7 * DAY);
    let d5 = &by_uid("d5").draft;
    assert_eq!(d5.end - d5.start, 3600);
}

#[test]
fn end_relative_alarm_trigger_converts_to_start_offset() {
    // TRIGGER;RELATED=END:-PT10M on a one-hour event fires 10
    // minutes before the END = 50 minutes after the start, i.e. a
    // core offset of -3000 (fire-after-start by 3000s before end).
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n",
        "UID:a1\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n",
        "SUMMARY:Alarmed\r\n",
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=END:-PT10M\r\nDESCRIPTION:x\r\nEND:VALARM\r\n",
        "END:VEVENT\r\nEND:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    assert_eq!(report.imported[0].draft.reminders, vec![Reminder { offset_seconds: -3000 }]);
}

/// One good VEVENT plus one carrying the construct under test: the
/// good one must import and the bad one must be rejected with
/// exactly the expected reason — per-event atomicity at core level.
fn assert_rejected(bad_vevent: &str, expected: &IcsRejectReason) {
    let text = format!(
        concat!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
            "BEGIN:VEVENT\r\nUID:good\r\nDTSTAMP:20270101T000000Z\r\n",
            "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Good\r\nEND:VEVENT\r\n",
            "{bad}",
            "END:VCALENDAR\r\n",
        ),
        bad = bad_vevent
    );
    let report = parse_ics(&text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.imported.len(), 1, "report: {report:?}");
    assert_eq!(report.imported[0].foreign_uid.as_deref(), Some("good"));
    assert_eq!(report.rejected.len(), 1, "report: {report:?}");
    assert_eq!(&report.rejected[0].reason, expected, "report: {report:?}");
    assert_eq!(report.rejected[0].foreign_uid.as_deref(), Some("bad"));
}

fn vevent(extra: &str) -> String {
    format!(
        "BEGIN:VEVENT\r\nUID:bad\r\nDTSTAMP:20270101T000000Z\r\n{extra}END:VEVENT\r\n"
    )
}

#[test]
fn honesty_rejections_are_typed_and_per_event() {
    let base = "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n";
    // Non-UTC TZID: never silently read as UTC.
    assert_rejected(
        &vevent("DTSTART;TZID=America/New_York:20270101T120000\r\nDTEND;TZID=America/New_York:20270101T130000\r\nSUMMARY:Bad\r\n"),
        &IcsRejectReason::NonUtcTimezone { property: "DTSTART".to_string(), tzid: "America/New_York".to_string() },
    );
    // Floating time: no zone at all.
    assert_rejected(
        &vevent("DTSTART:20270101T120000\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n"),
        &IcsRejectReason::FloatingDateTime { property: "DTSTART".to_string() },
    );
    // Detached instance. L-147 conversion: RECURRENCE-ID is
    // modeled now (it attaches to a same-UID master in the same
    // document); this fixture's document has NO master for UID
    // "bad", so the typed refusal is DetachedWithoutMaster —
    // never a standalone import, never a silent drop.
    assert_rejected(
        &vevent(&format!("{base}RECURRENCE-ID:20270101T120000Z\r\n")),
        &IcsRejectReason::DetachedWithoutMaster,
    );
    // RRULE outside the core subset surfaces the core parser's error.
    // L-143 conversion: this case previously used
    // RRULE:FREQ=DAILY;BYHOUR=3 — BYHOUR is inside the subset
    // since L-143; the still-refused sibling in its place is
    // BYSETPOS.
    // L-145 conversion: BYSETPOS is inside the subset since
    // L-145; the still-refused sibling in its place is WKST.
    // L-146 conversion: WKST=SU is inside the subset since
    // L-146; the still-refused sibling in its place is an
    // INVALID WKST token.
    match &assert_rejected_reason(&vevent(&format!("{base}RRULE:FREQ=DAILY;WKST=XX\r\n"))) {
        IcsRejectReason::UnsupportedRrule { message } => {
            assert!(message.contains("WKST"), "{message}")
        }
        other => panic!("expected UnsupportedRrule, got {other:?}"),
    }
    // STATUS outside the model.
    assert_rejected(
        &vevent(&format!("{base}STATUS:IN-PROCESS\r\n")),
        &IcsRejectReason::UnsupportedStatus { value: "IN-PROCESS".to_string() },
    );
    // PARTSTAT outside the model.
    assert_rejected(
        &vevent(&format!("{base}ATTENDEE;PARTSTAT=IN-PROCESS:mailto:a@example.com\r\n")),
        &IcsRejectReason::UnsupportedPartStat { value: "IN-PROCESS".to_string() },
    );
    // Non-mailto attendee.
    assert_rejected(
        &vevent(&format!("{base}ATTENDEE:urn:uuid:1234\r\n")),
        &IcsRejectReason::InvalidAttendee { value: "urn:uuid:1234".to_string() },
    );
    // AUDIO alarm: the reminder model renders DISPLAY only.
    assert_rejected(
        &vevent(&format!(
            "{base}BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n"
        )),
        &IcsRejectReason::UnsupportedAlarmAction { action: "AUDIO".to_string() },
    );
    // Absolute trigger: not an offset.
    match &assert_rejected_reason(&vevent(&format!(
        "{base}BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;VALUE=DATE-TIME:20270101T110000Z\r\nEND:VALARM\r\n"
    ))) {
        IcsRejectReason::UnsupportedTrigger { .. } => {}
        other => panic!("expected UnsupportedTrigger, got {other:?}"),
    }
    // TRANSPARENT would change free/busy meaning.
    match &assert_rejected_reason(&vevent(&format!("{base}TRANSP:TRANSPARENT\r\n"))) {
        IcsRejectReason::UnsupportedProperty { property, .. } => assert_eq!(property, "TRANSP"),
        other => panic!("expected UnsupportedProperty, got {other:?}"),
    }
    // RDATE adds occurrences the model cannot carry.
    match &assert_rejected_reason(&vevent(&format!("{base}RDATE:20270102T120000Z\r\n"))) {
        IcsRejectReason::UnsupportedProperty { property, .. } => assert_eq!(property, "RDATE"),
        other => panic!("expected UnsupportedProperty, got {other:?}"),
    }
    // End before start, both DTEND and DURATION, duplicated SUMMARY,
    // DATE/TIME kind mismatch, missing DTSTART / SUMMARY.
    assert_rejected(
        &vevent("DTSTART:20270101T130000Z\r\nDTEND:20270101T120000Z\r\nSUMMARY:Bad\r\n"),
        &IcsRejectReason::EndBeforeStart,
    );
    assert_rejected(
        &vevent(&format!("{base}DURATION:PT1H\r\n")),
        &IcsRejectReason::BothDtEndAndDuration,
    );
    assert_rejected(
        &vevent(&format!("{base}SUMMARY:Again\r\n")),
        &IcsRejectReason::DuplicateProperty { property: "SUMMARY".to_string() },
    );
    assert_rejected(
        &vevent("DTSTART;VALUE=DATE:20270101\r\nDTEND:20270102T000000Z\r\nSUMMARY:Bad\r\n"),
        &IcsRejectReason::MismatchedDateTimeKind { property: "DTEND".to_string() },
    );
    assert_rejected(
        &vevent("DTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n"),
        &IcsRejectReason::MissingDtStart,
    );
    assert_rejected(
        &vevent("DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n"),
        &IcsRejectReason::MissingSummary,
    );
}

/// Like `assert_rejected` but returns the reason for pattern checks.
fn assert_rejected_reason(bad_vevent: &str) -> IcsRejectReason {
    let text = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{bad}END:VCALENDAR\r\n",
        bad = bad_vevent
    );
    let report = parse_ics(&text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.imported.len(), 0, "report: {report:?}");
    assert_eq!(report.rejected.len(), 1, "report: {report:?}");
    report.rejected[0].reason.clone()
}

#[test]
fn non_vevent_components_are_rejected_and_vtimezone_is_a_warning() {
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\nBEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n",
        "BEGIN:VTODO\r\nUID:task-1\r\nSUMMARY:Do it\r\nEND:VTODO\r\n",
        "BEGIN:VJOURNAL\r\nUID:j-1\r\nDTSTAMP:20270101T000000Z\r\nEND:VJOURNAL\r\n",
        "BEGIN:VEVENT\r\nUID:ok\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Ok\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.imported.len(), 1);
    assert_eq!(report.imported[0].index, 3);
    assert_eq!(report.rejected.len(), 2);
    assert_eq!(report.rejected[0].component, "VTODO");
    assert_eq!(report.rejected[0].foreign_uid.as_deref(), Some("task-1"));
    assert_eq!(
        report.rejected[0].reason,
        IcsRejectReason::UnsupportedComponent { component: "VTODO".to_string() }
    );
    assert_eq!(report.rejected[1].component, "VJOURNAL");
    assert!(report.warnings.contains(&IcsImportWarning::TimezoneDefinitionDropped));
}

#[test]
fn warnings_name_every_model_external_loss() {
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:PUBLISH\r\nX-WR-TIMEZONE:America/New_York\r\n",
        "BEGIN:VEVENT\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n",
        "SUMMARY:No uid no stamp\r\nORGANIZER:mailto:boss@example.com\r\nSEQUENCE:3\r\n",
        "X-CUSTOM-THING:zzz\r\nPRIORITY:5\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    assert_eq!(report.imported.len(), 1);
    let w = &report.imported[0].warnings;
    assert!(w.contains(&IcsImportWarning::MissingUid), "{w:?}");
    assert!(w.contains(&IcsImportWarning::MissingDtstamp), "{w:?}");
    assert!(
        w.contains(&IcsImportWarning::DroppedProperty { property: "ORGANIZER".to_string() }),
        "{w:?}"
    );
    assert!(
        w.contains(&IcsImportWarning::DroppedProperty { property: "SEQUENCE".to_string() }),
        "{w:?}"
    );
    assert!(
        w.contains(&IcsImportWarning::DroppedProperty { property: "PRIORITY".to_string() }),
        "{w:?}"
    );
    assert!(
        w.contains(&IcsImportWarning::UnknownPropertyIgnored {
            property: "X-CUSTOM-THING".to_string()
        }),
        "{w:?}"
    );
    assert!(report
        .warnings
        .contains(&IcsImportWarning::MethodNotApplied { method: "PUBLISH".to_string() }));
    assert!(report.warnings.contains(&IcsImportWarning::CalendarTimezoneNotApplied {
        timezone: "America/New_York".to_string()
    }));
    // Every warning and rejection reason carries a stable code.
    assert_eq!(IcsImportWarning::MissingUid.code(), "missing_uid");
    assert_eq!(IcsRejectReason::MissingDtStart.code(), "missing_dtstart");
    assert_eq!(
        IcsRejectReason::NonUtcTimezone { property: "DTSTART".into(), tzid: "X".into() }.code(),
        "non_utc_timezone"
    );
}

#[test]
fn whole_file_failures_import_nothing() {
    let cal = CalendarId("cal-t".to_string());
    assert_eq!(parse_ics("", &cal), Err(IcsImportError::Empty));
    assert_eq!(parse_ics("   \n", &cal), Err(IcsImportError::Empty));
    assert_eq!(parse_ics("hello world", &cal), Err(IcsImportError::NotCalendar));
    assert_eq!(
        parse_ics("{\"calendar\": true}", &cal),
        Err(IcsImportError::NotCalendar)
    );
    assert_eq!(
        parse_ics("BEGIN:VEVENT\r\nEND:VEVENT\r\n", &cal),
        Err(IcsImportError::NotCalendar)
    );
    // Unterminated VCALENDAR and VEVENT.
    assert_eq!(
        parse_ics("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n", &cal),
        Err(IcsImportError::UnterminatedComponent("VCALENDAR".to_string()))
    );
    assert_eq!(
        parse_ics(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nEND:VCALENDAR\r\n",
            &cal
        ),
        Err(IcsImportError::UnterminatedComponent("VEVENT".to_string()))
    );
    // vCalendar 1.0 is a different format — refused whole.
    assert_eq!(
        parse_ics("BEGIN:VCALENDAR\r\nVERSION:1.0\r\nEND:VCALENDAR\r\n", &cal),
        Err(IcsImportError::UnsupportedVersion("1.0".to_string()))
    );
    // A continuation line with nothing to continue.
    assert_eq!(
        parse_ics(" orphan\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", &cal),
        Err(IcsImportError::MalformedFolding)
    );
    // An empty but well-formed calendar is a valid, empty report.
    let report =
        parse_ics("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n", &cal).unwrap();
    assert_eq!(report.imported.len(), 0);
    assert_eq!(report.rejected.len(), 0);
    assert_eq!(report.calendar_name, None);
}

#[test]
fn attachments_round_trip_multiple_forms() {
    // C-9 round-trip: multiple attachments on one event — one
    // fully populated (content type + declared size), one with
    // no content type and an opaque non-URI Drive reference, and
    // one whose filename needs parameter quoting — export, import
    // and compare equal, field for field.
    let cal = fixture_calendar();
    let target = CalendarId("cal-target".to_string());
    let mut ev = bare_event("evt-attach", "With files", START, END);
    ev.attachments = vec![
        Attachment {
            filename: "agenda.pdf".to_string(),
            content_type: Some("application/pdf".to_string()),
            reference: "https://example.com/files/agenda.pdf".to_string(),
            size_bytes: Some(1234),
        },
        Attachment {
            filename: "notes.txt".to_string(),
            content_type: None,
            reference: "drive:node-42".to_string(),
            size_bytes: None,
        },
        Attachment {
            filename: "plan, v2.pdf".to_string(),
            content_type: Some("application/pdf".to_string()),
            reference: "drive:node-7".to_string(),
            size_bytes: Some(0),
        },
    ];
    let ics = calendar_to_ics(&cal, &[ev.clone()]);
    let report = parse_ics(&ics, &target).unwrap();
    assert_eq!(report.rejected, Vec::new(), "ics:\n{ics}");
    assert_eq!(report.imported.len(), 1);
    assert_eq!(report.imported[0].draft, expected_draft(&ev, &target));
    assert_eq!(report.imported[0].draft.attachments, ev.attachments);
}

#[test]
fn foreign_attach_forms_import_as_references() {
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n",
        "UID:f1\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n",
        "SUMMARY:Foreign files\r\n",
        // No VALUE (the RFC default is URI) and no filename
        // parameter: the filename derives from the reference's
        // final path segment.
        "ATTACH:https://example.com/files/report.pdf\r\n",
        // The unprefixed FILENAME / SIZE spellings are the same
        // data as the exporter's X- forms.
        "ATTACH;FMTTYPE=image/png;FILENAME=pic.png;SIZE=77:https://example.com/pic.png\r\n",
        // An unknown ATTACH parameter is dropped with a named
        // warning; the attachment itself still imports.
        "ATTACH;VALUE=URI;FMTTYPE=text/plain;X-WHATEVER=1:drive:node-9\r\n",
        "END:VEVENT\r\nEND:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{:?}", report.rejected);
    let draft = &report.imported[0].draft;
    assert_eq!(
        draft.attachments,
        vec![
            Attachment {
                filename: "report.pdf".to_string(),
                content_type: None,
                reference: "https://example.com/files/report.pdf".to_string(),
                size_bytes: None,
            },
            Attachment {
                filename: "pic.png".to_string(),
                content_type: Some("image/png".to_string()),
                reference: "https://example.com/pic.png".to_string(),
                size_bytes: Some(77),
            },
            Attachment {
                filename: "drive:node-9".to_string(),
                content_type: Some("text/plain".to_string()),
                reference: "drive:node-9".to_string(),
                size_bytes: None,
            },
        ]
    );
    assert!(report.imported[0].warnings.contains(
        &IcsImportWarning::PropertyParameterDropped {
            property: "ATTACH".to_string(),
            parameter: "X-WHATEVER".to_string(),
        }
    ));
}

#[test]
fn binary_attach_is_a_typed_rejection_never_a_fake_reference() {
    let base = "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\nSUMMARY:Bad\r\n";
    // Inline base64 bytes: rejected whole, with the typed reason —
    // the bytes are never stored as a reference string anywhere.
    assert_rejected(
        &vevent(&format!(
            "{base}ATTACH;VALUE=BINARY;ENCODING=BASE64;FMTTYPE=application/pdf:aGVsbG8gd29ybGQ=\r\n"
        )),
        &IcsRejectReason::UnsupportedAttachment {
            detail: "VALUE=BINARY carries inline attachment bytes; the model carries references only".to_string(),
        },
    );
    assert_eq!(
        IcsRejectReason::UnsupportedAttachment { detail: "x".to_string() }.code(),
        "unsupported_attachment"
    );
    // An ENCODING parameter on a URI form is the same inline-data
    // claim and is rejected the same way.
    match &assert_rejected_reason(&vevent(&format!(
        "{base}ATTACH;VALUE=URI;ENCODING=BASE64:aGVsbG8=\r\n"
    ))) {
        IcsRejectReason::UnsupportedAttachment { detail } => {
            assert!(detail.contains("ENCODING=BASE64"), "{detail}")
        }
        other => panic!("expected UnsupportedAttachment, got {other:?}"),
    }
    // A VALUE type that is neither URI nor BINARY names its type.
    assert_rejected(
        &vevent(&format!("{base}ATTACH;VALUE=TEXT:hello\r\n")),
        &IcsRejectReason::UnsupportedValueType {
            property: "ATTACH".to_string(),
            value_type: "TEXT".to_string(),
        },
    );
    // Malformed URI attachments: empty reference, unparsable size.
    match &assert_rejected_reason(&vevent(&format!("{base}ATTACH;VALUE=URI:\r\n"))) {
        IcsRejectReason::InvalidAttachment { .. } => {}
        other => panic!("expected InvalidAttachment, got {other:?}"),
    }
    match &assert_rejected_reason(&vevent(&format!(
        "{base}ATTACH;X-SIZE=abc:https://example.com/f.pdf\r\n"
    ))) {
        IcsRejectReason::InvalidAttachment { detail } => {
            assert!(detail.contains("abc"), "{detail}")
        }
        other => panic!("expected InvalidAttachment, got {other:?}"),
    }
    assert_eq!(
        IcsRejectReason::InvalidAttachment { detail: "x".to_string() }.code(),
        "invalid_attachment"
    );
}
