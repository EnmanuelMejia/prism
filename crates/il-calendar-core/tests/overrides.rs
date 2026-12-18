//! RECURRENCE-ID detached single-occurrence edits (L-147):
//! overrides stored on the master, expansion replacement,
//! free/busy + reminder agreement, the EXDATE conflict rule,
//! membership validation, serializer + expanded renderer,
//! importer attachment, series-split partition, and the ETag.

use il_calendar_core::{
    calendar_to_expanded_ics, calendar_to_ics, due_reminders, event_etag, expand, free_busy,
    is_generated_occurrence, parse_ics, split_series, Calendar, CalendarError, CalendarId,
    CalendarStore, Event, EventDraft, EventId, EventOverride, EventStatus, IcsRejectReason,
    Recurrence, Reminder,
};

/// 2027-01-01T00:00:00Z — a Friday (verified: 2027-01-01 was a
/// Friday). 2027 is not a leap year.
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
        color: None,
        timezone: "UTC".to_string(),
    }
}

/// A daily series: `count` occurrences from Jan 1 12:00, 1h each.
fn daily_series(count: u32) -> Event {
    Event {
        id: EventId("evt-series".to_string()),
        calendar_id: CalendarId("cal-fixture".to_string()),
        title: "Standup".to_string(),
        start: START,
        end: END,
        all_day: false,
        timezone: "UTC".to_string(),
        location: None,
        description: None,
        recurrence: Some(
            Recurrence::parse_rrule(&format!("FREQ=DAILY;COUNT={count}")).unwrap(),
        ),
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

/// An override of the occurrence at `rid`, moved to `new_start`
/// (one hour), retitled.
fn moved(rid: i64, new_start: i64, title: &str) -> EventOverride {
    EventOverride {
        recurrence_id: rid,
        title: title.to_string(),
        start: new_start,
        end: new_start + 3600,
        all_day: false,
        timezone: "UTC".to_string(),
        location: None,
        description: None,
        attendees: Vec::new(),
        reminders: Vec::new(),
        attachments: Vec::new(),
        status: EventStatus::Confirmed,
    }
}

fn cancelled(rid: i64) -> EventOverride {
    let mut ov = moved(rid, rid, "Standup (cancelled instance)");
    ov.status = EventStatus::Cancelled;
    ov
}

fn starts(ev: &Event, ws: i64, we: i64) -> Vec<i64> {
    expand(ev, ws, we).iter().map(|o| o.start).collect()
}

#[test]
fn expand_override_replaces_occurrence_and_sorts_by_new_start() {
    let mut ev = daily_series(5);
    // Jan 3's instance moves to Jan 2 18:00 with a new title.
    ev.set_override(moved(START + 2 * DAY, START + DAY + 6 * 3600, "Standup (moved)"))
        .unwrap();
    let occs = expand(&ev, JAN1, JAN1 + 10 * DAY);
    assert_eq!(
        occs.iter().map(|o| o.start).collect::<Vec<i64>>(),
        vec![START, START + DAY, START + DAY + 6 * 3600, START + 3 * DAY, START + 4 * DAY],
        "chronological by the NEW start"
    );
    let moved_occ = &occs[2];
    assert_eq!(moved_occ.recurrence_id, Some(START + 2 * DAY));
    let payload = moved_occ.detached.as_ref().unwrap();
    assert_eq!(payload.title, "Standup (moved)");
    // Unmodified instances carry their generated start and no payload.
    assert_eq!(occs[0].recurrence_id, Some(START));
    assert!(occs[0].detached.is_none());
}

#[test]
fn expand_override_cancelled_instance_absent_but_consumes_count() {
    let mut ev = daily_series(3);
    ev.set_override(cancelled(START + DAY)).unwrap();
    // COUNT=3 generated Jan 1..3; the cancelled instance is gone
    // and NO Jan 4 occurrence appears in its place — the original
    // occurrence was generated and counted, exactly as an EXDATEd
    // one is.
    assert_eq!(starts(&ev, JAN1, JAN1 + 10 * DAY), vec![START, START + 2 * DAY]);
}

#[test]
fn expand_override_moved_out_of_window_disappears() {
    let mut ev = daily_series(5);
    ev.set_override(moved(START + DAY, START + 9 * DAY, "Far away")).unwrap();
    // Window = Jan 2 only: the Jan 2 instance moved to Jan 10.
    assert!(expand(&ev, JAN1 + DAY, JAN1 + 2 * DAY).is_empty());
}

#[test]
fn expand_override_beyond_generation_end_moved_into_window_appears() {
    let mut ev = daily_series(10);
    // Jan 5's instance (START+4d) moves INTO the Jan 2 window.
    // Generation for that window stops at Jan 3 00:00 (the first
    // candidate at/after the window end), so only the
    // post-generation override pass can serve it.
    ev.set_override(moved(START + 4 * DAY, START + DAY + 3 * 3600, "Moved in"))
        .unwrap();
    let occs = expand(&ev, JAN1 + DAY, JAN1 + 2 * DAY);
    assert_eq!(
        occs.iter().map(|o| o.start).collect::<Vec<i64>>(),
        vec![START + DAY, START + DAY + 3 * 3600]
    );
    assert_eq!(occs[1].recurrence_id, Some(START + 4 * DAY));
    // And it does not ALSO appear at its original time.
    assert_eq!(
        starts(&ev, JAN1 + 4 * DAY, JAN1 + 5 * DAY),
        Vec::<i64>::new()
    );
}

#[test]
fn override_etag_covers_overrides() {
    // The serde-default load pin (pre-L-147 JSON with no
    // `overrides` key loads with an empty set) lives at the
    // service layer, where serde_json is available:
    // `override_pre_l147_event_json_loads_without_overrides`.
    let mut ev = daily_series(5);
    let etag0 = event_etag(&ev);
    // Adding an override changes the ETag; editing the override
    // changes it again; reordering the set does not.
    ev.set_override(moved(START + DAY, START + DAY, "Retitled instance")).unwrap();
    let etag1 = event_etag(&ev);
    assert_ne!(etag1, etag0);
    ev.set_override(moved(START + DAY, START + DAY, "Retitled again")).unwrap();
    assert_ne!(event_etag(&ev), etag1);
    ev.set_override(moved(START + 2 * DAY, START + 2 * DAY, "Third")).unwrap();
    let etag3 = event_etag(&ev);
    ev.overrides.reverse();
    assert_eq!(event_etag(&ev), etag3);
}

#[test]
fn override_on_exdated_occurrence_refused_at_core_api_and_draft_paths() {
    let mut ev = daily_series(5);
    ev.exdates = vec![START + DAY];
    // Core API path.
    assert_eq!(
        ev.set_override(moved(START + DAY, START + DAY, "Nope")),
        Err(CalendarError::ExdateOverrideConflict)
    );
    // Draft paths (create + replace go through the same core
    // validation): a draft carrying the occurrence as BOTH exdate
    // and override is refused — and so is the mirror write, an
    // exdate added over an existing override.
    let mut store = CalendarStore::new();
    let cal = store.create_calendar("owner-1", "Personal", None, "UTC", 0).unwrap();
    let mut draft = EventDraft::new(cal.clone(), "Standup", START, END);
    draft.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=5").unwrap());
    draft.exdates = vec![START + DAY];
    draft.overrides = vec![moved(START + DAY, START + DAY, "Nope")];
    assert_eq!(
        store.create_event(draft.clone(), 0),
        Err(CalendarError::ExdateOverrideConflict)
    );
    draft.exdates = Vec::new();
    let id = store.create_event(draft, 0).unwrap();
    let mut replace = EventDraft::new(cal.clone(), "Standup", START, END);
    replace.recurrence = Some(Recurrence::parse_rrule("FREQ=DAILY;COUNT=5").unwrap());
    replace.overrides = vec![moved(START + DAY, START + DAY, "Kept")];
    replace.exdates = vec![START + DAY];
    assert_eq!(
        store.replace_event(&id, None, replace, 0),
        Err(CalendarError::ExdateOverrideConflict)
    );
}

#[test]
fn override_for_non_generated_recurrence_id_refused() {
    let mut ev = daily_series(3);
    // Half an hour off an occurrence start: not generated.
    assert_eq!(
        ev.set_override(moved(START + 1800, START + 1800, "Nope")),
        Err(CalendarError::OverrideNotAnOccurrence)
    );
    // Past the COUNT end: not generated either.
    assert_eq!(
        ev.set_override(moved(START + 9 * DAY, START + 9 * DAY, "Nope")),
        Err(CalendarError::OverrideNotAnOccurrence)
    );
    // A non-recurring event generates nothing.
    let mut single = daily_series(1);
    single.recurrence = None;
    assert_eq!(
        single.set_override(moved(START, START, "Nope")),
        Err(CalendarError::OverrideNotAnOccurrence)
    );
    assert!(is_generated_occurrence(&ev, START + DAY));
    assert!(!is_generated_occurrence(&ev, START + 1800));
}

#[test]
fn override_replace_and_delete_return_instance_to_master_form() {
    let mut ev = daily_series(3);
    ev.set_override(moved(START + DAY, START + DAY + 7200, "First edit")).unwrap();
    assert_eq!(
        expand(&ev, JAN1, JAN1 + 5 * DAY)[1]
            .detached
            .as_ref()
            .unwrap()
            .title,
        "First edit"
    );
    // Replacing the same recurrence_id is the normal edit path.
    ev.set_override(moved(START + DAY, START + DAY + 7200, "Second edit")).unwrap();
    assert_eq!(ev.overrides.len(), 1);
    assert_eq!(ev.override_for(START + DAY).unwrap().title, "Second edit");
    // Deleting returns the instance to its master form.
    assert!(ev.remove_override(START + DAY).is_some());
    assert!(ev.remove_override(START + DAY).is_none());
    let occs = expand(&ev, JAN1, JAN1 + 5 * DAY);
    assert_eq!(occs[1].start, START + DAY);
    assert!(occs[1].detached.is_none());
}

#[test]
fn free_busy_reflects_moved_and_cancelled_overrides() {
    let mut ev = daily_series(4);
    ev.set_override(moved(START + DAY, START + DAY + 8 * 3600, "Evening")).unwrap();
    ev.set_override(cancelled(START + 2 * DAY)).unwrap();
    // Window covers Jan 2 + Jan 3: Jan 2's busy interval is its
    // NEW 20:00-21:00 interval (not the master's 12:00-13:00),
    // and Jan 3 is freed by the cancellation.
    let busy = free_busy(std::slice::from_ref(&ev), JAN1 + DAY, JAN1 + 3 * DAY);
    assert_eq!(busy.len(), 1);
    assert_eq!(busy[0].start, START + DAY + 8 * 3600);
    assert_eq!(busy[0].end, START + DAY + 9 * 3600);
}

#[test]
fn due_reminders_follow_moved_override_and_skip_cancelled() {
    let mut ev = daily_series(3);
    ev.reminders = vec![Reminder { offset_seconds: 3600 }];
    // Jan 2 moves to 20:00 and carries its OWN reminder set
    // (30 minutes before) — the master's 1-hour offset is not
    // inherited by the detached instance.
    let mut ov = moved(START + DAY, START + DAY + 8 * 3600, "Evening");
    ov.reminders = vec![Reminder { offset_seconds: 1800 }];
    ev.set_override(ov).unwrap();
    ev.set_override(cancelled(START + 2 * DAY)).unwrap();

    // The moved instance fires at 19:30 with occurrence_start =
    // the NEW start.
    let due = due_reminders(
        std::slice::from_ref(&ev),
        START + DAY + 8 * 3600 - 1800,
        START + DAY + 8 * 3600 - 1800 + 60,
    );
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].occurrence_start, START + DAY + 8 * 3600);
    assert_eq!(due[0].offset_seconds, 1800);
    // The master's offset does NOT fire for the moved instance.
    assert!(due_reminders(
        std::slice::from_ref(&ev),
        START + DAY + 8 * 3600 - 3600,
        START + DAY + 8 * 3600 - 3600 + 60,
    )
    .is_empty());
    // The cancelled instance never reminds (its master-form fire
    // time was Jan 3 11:00).
    assert!(due_reminders(
        std::slice::from_ref(&ev),
        START + 2 * DAY - 3600,
        START + 2 * DAY - 3600 + 60,
    )
    .is_empty());
    // The unmodified Jan 1 instance still fires on the master's
    // reminder.
    let due = due_reminders(std::slice::from_ref(&ev), START - 3600, START - 3600 + 60);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].occurrence_start, START);
}

#[test]
fn split_partitions_overrides_and_union_of_expansions_holds() {
    let mut ev = daily_series(6);
    // Head instance (Jan 2) moved INTO the tail's range (Jan 5
    // 18:00); tail instance (Jan 5) retimed to 15:00.
    ev.set_override(moved(START + DAY, START + 4 * DAY + 6 * 3600, "Head moved late"))
        .unwrap();
    ev.set_override(moved(START + 4 * DAY, START + 4 * DAY + 3 * 3600, "Tail retimed"))
        .unwrap();
    let pre: Vec<(i64, i64, Option<i64>)> = expand(&ev, JAN1, JAN1 + 30 * DAY)
        .iter()
        .map(|o| (o.start, o.end, o.recurrence_id))
        .collect();

    let changes = EventDraft {
        calendar_id: ev.calendar_id.clone(),
        title: "Standup (tail)".to_string(),
        start: START + 3 * DAY,
        end: START + 3 * DAY + 3600,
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
    };
    let (head, tail) = split_series(&ev, START + 3 * DAY, &changes, 5_000).unwrap();
    // Partition key is the recurrence_id: Jan 2's override stays
    // with the head even though its new time is in the tail's
    // range; Jan 5's goes to the tail.
    assert_eq!(head.overrides.len(), 1);
    assert_eq!(head.overrides[0].recurrence_id, START + DAY);
    assert_eq!(tail.overrides.len(), 1);
    assert_eq!(tail.overrides[0].recurrence_id, START + 4 * DAY);
    // The head's expansion serves the moved instance at its new
    // (tail-range) time.
    let head_occs = expand(&head, JAN1, JAN1 + 30 * DAY);
    assert!(head_occs
        .iter()
        .any(|o| o.start == START + 4 * DAY + 6 * 3600 && o.recurrence_id == Some(START + DAY)));
    // Union of the halves' expansions == the original expansion,
    // overridden instances included.
    let mut union: Vec<(i64, i64, Option<i64>)> = head_occs
        .iter()
        .map(|o| (o.start, o.end, o.recurrence_id))
        .collect();
    union.extend(
        expand(&tail, JAN1, JAN1 + 30 * DAY)
            .iter()
            .map(|o| (o.start, o.end, o.recurrence_id)),
    );
    union.sort();
    let mut pre_sorted = pre.clone();
    pre_sorted.sort();
    assert_eq!(union, pre_sorted);
}

#[test]
fn split_at_cancelled_override_point_is_excluded_and_at_live_override_works() {
    let mut ev = daily_series(5);
    ev.set_override(cancelled(START + 2 * DAY)).unwrap();
    ev.set_override(moved(START + 3 * DAY, START + 3 * DAY, "Live edit")).unwrap();
    let changes = |split_at: i64| EventDraft {
        calendar_id: ev.calendar_id.clone(),
        title: "Tail".to_string(),
        start: split_at,
        end: split_at + 3600,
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
    };
    // Cancelled-by-override split point: no live occurrence there.
    assert_eq!(
        split_series(&ev, START + 2 * DAY, &changes(START + 2 * DAY), 0),
        Err(CalendarError::SplitPointExcluded)
    );
    // A live override at the split point splits normally and the
    // override partitions to the tail.
    let (_head, tail) =
        split_series(&ev, START + 3 * DAY, &changes(START + 3 * DAY), 0).unwrap();
    assert_eq!(tail.overrides.len(), 1);
    assert_eq!(tail.overrides[0].title, "Live edit");
}

#[test]
fn export_renders_master_then_detached_with_recurrence_id() {
    let cal = fixture_calendar();
    let mut ev = daily_series(5);
    let mut ov = moved(START + 2 * DAY, START + 2 * DAY + 6 * 3600, "Standup (moved)");
    ov.location = Some("Room 9".to_string());
    ev.set_override(ov).unwrap();
    ev.set_override(cancelled(START + 3 * DAY)).unwrap();
    let ics = calendar_to_ics(&cal, std::slice::from_ref(&ev));
    assert_eq!(ics.matches("BEGIN:VEVENT").count(), 3, "{ics}");
    // The master comes first, detached components follow in
    // recurrence_id order.
    let master_at = ics.find("SUMMARY:Standup\r\n").unwrap();
    let moved_at = ics.find("SUMMARY:Standup (moved)\r\n").unwrap();
    let cancelled_at = ics.find("SUMMARY:Standup (cancelled instance)\r\n").unwrap();
    assert!(master_at < moved_at && moved_at < cancelled_at, "{ics}");
    // The moved detached component: RECURRENCE-ID = the ORIGINAL
    // start, DTSTART = the new start.
    assert!(ics.contains("RECURRENCE-ID:20270103T120000Z\r\n"), "{ics}");
    assert!(ics.contains("DTSTART:20270103T180000Z\r\n"), "{ics}");
    assert!(ics.contains("LOCATION:Room 9\r\n"), "{ics}");
    // The cancelled detached component carries STATUS:CANCELLED.
    let cancelled_block = &ics[cancelled_at..];
    assert!(cancelled_block.contains("STATUS:CANCELLED\r\n"), "{ics}");
    assert!(ics.contains("RECURRENCE-ID:20270104T120000Z\r\n"), "{ics}");
    // Detached components carry no recurrence properties.
    let detached_block = &ics[moved_at..];
    assert!(!detached_block.contains("RRULE"), "{ics}");
}

#[test]
fn export_all_day_detached_uses_date_forms() {
    let cal = fixture_calendar();
    let mut ev = Event {
        id: EventId("evt-allday".to_string()),
        calendar_id: CalendarId("cal-fixture".to_string()),
        title: "Holiday".to_string(),
        start: JAN1,
        end: JAN1 + DAY,
        all_day: true,
        timezone: "UTC".to_string(),
        location: None,
        description: None,
        recurrence: Some(Recurrence::parse_rrule("FREQ=WEEKLY;COUNT=3").unwrap()),
        exdates: Vec::new(),
        reminders: Vec::new(),
        attendees: Vec::new(),
        attachments: Vec::new(),
        status: EventStatus::Confirmed,
        overrides: Vec::new(),
        created_at: 1_000,
        updated_at: 2_000,
    };
    let mut ov = moved(JAN1 + 7 * DAY, JAN1 + 8 * DAY, "Holiday (shifted)");
    ov.all_day = true;
    ov.end = JAN1 + 9 * DAY;
    ev.set_override(ov).unwrap();
    let ics = calendar_to_ics(&cal, std::slice::from_ref(&ev));
    assert!(ics.contains("RECURRENCE-ID;VALUE=DATE:20270108\r\n"), "{ics}");
    assert!(ics.contains("DTSTART;VALUE=DATE:20270109\r\n"), "{ics}");
}

#[test]
fn expanded_renderer_uses_override_payload() {
    let cal = fixture_calendar();
    let mut ev = daily_series(5);
    ev.set_override(moved(START + DAY, START + DAY + 6 * 3600, "Standup (moved)")).unwrap();
    ev.set_override(cancelled(START + 2 * DAY)).unwrap();
    let occs = expand(&ev, JAN1, JAN1 + 10 * DAY);
    let ics = calendar_to_expanded_ics(&cal, &ev, &occs);
    // The moved instance renders FROM THE OVERRIDE: new time,
    // original RECURRENCE-ID, override title.
    assert!(ics.contains("DTSTART:20270102T180000Z\r\n"), "{ics}");
    assert!(ics.contains("RECURRENCE-ID:20270102T120000Z\r\n"), "{ics}");
    assert!(ics.contains("SUMMARY:Standup (moved)\r\n"), "{ics}");
    // The cancelled instance is absent from the expanded form.
    assert!(!ics.contains("20270103"), "{ics}");
    assert_eq!(ics.matches("BEGIN:VEVENT").count(), 4, "{ics}");
}

#[test]
fn import_detached_attaches_order_independent() {
    // The detached component PRECEDES its master in the file.
    let text = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:evt-x\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270103T180000Z\r\nDTEND:20270103T190000Z\r\n",
        "RECURRENCE-ID:20270103T120000Z\r\nSUMMARY:Standup (moved)\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:evt-x\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n",
        "RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:Standup\r\nEND:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );
    let report = parse_ics(text, &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{report:?}");
    assert_eq!(report.imported.len(), 1, "{report:?}");
    let draft = &report.imported[0].draft;
    assert_eq!(draft.overrides.len(), 1);
    assert_eq!(draft.overrides[0].recurrence_id, START + 2 * DAY);
    assert_eq!(draft.overrides[0].start, START + 2 * DAY + 6 * 3600);
    assert_eq!(draft.overrides[0].title, "Standup (moved)");
}

#[test]
fn import_detached_rejections_are_typed() {
    let master = concat!(
        "BEGIN:VEVENT\r\nUID:evt-x\r\nDTSTAMP:20270101T000000Z\r\n",
        "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n",
        "RRULE:FREQ=DAILY;COUNT=5\r\nEXDATE:20270104T120000Z\r\nSUMMARY:Standup\r\nEND:VEVENT\r\n",
    );
    let doc = |extra: &str| {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{master}{extra}END:VCALENDAR\r\n")
    };
    let detached = |uid: &str, rid: &str| {
        format!(
            "BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270102T120000Z\r\nDTEND:20270102T130000Z\r\nRECURRENCE-ID:{rid}\r\nSUMMARY:Detached\r\nEND:VEVENT\r\n"
        )
    };
    // Not a generated occurrence (12:30 is not a daily start).
    let report = parse_ics(&doc(&detached("evt-x", "20270102T123000Z")), &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.imported.len(), 1);
    assert_eq!(report.imported[0].draft.overrides.len(), 0);
    assert_eq!(
        report.rejected[0].reason,
        IcsRejectReason::DetachedNotAnOccurrence { recurrence_id: START + DAY + 1800 }
    );
    // On an EXDATE-excluded occurrence.
    let report = parse_ics(&doc(&detached("evt-x", "20270104T120000Z")), &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(
        report.rejected[0].reason,
        IcsRejectReason::DetachedOnExcludedOccurrence { recurrence_id: START + 3 * DAY }
    );
    // No master with that UID in the document.
    let report = parse_ics(&doc(&detached("evt-other", "20270102T120000Z")), &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.rejected[0].reason, IcsRejectReason::DetachedWithoutMaster);
    // A second detached component for the same occurrence.
    let two = format!("{}{}", detached("evt-x", "20270102T120000Z"), detached("evt-x", "20270102T120000Z"));
    let report = parse_ics(&doc(&two), &CalendarId("cal-t".to_string())).unwrap();
    assert_eq!(report.imported[0].draft.overrides.len(), 1);
    assert_eq!(
        report.rejected[0].reason,
        IcsRejectReason::DuplicateDetached { recurrence_id: START + DAY }
    );
}

#[test]
fn export_import_reexport_byte_equal_with_moved_and_cancelled() {
    let cal = fixture_calendar();
    let mut ev = daily_series(5);
    let mut ov = moved(START + DAY, START + DAY + 6 * 3600, "Standup (moved)");
    ov.reminders = vec![Reminder { offset_seconds: 900 }];
    ov.location = Some("Room 9".to_string());
    ev.set_override(ov).unwrap();
    ev.set_override(cancelled(START + 3 * DAY)).unwrap();

    let original = calendar_to_ics(&cal, std::slice::from_ref(&ev));
    let report = parse_ics(&original, &CalendarId("cal-fixture".to_string())).unwrap();
    assert_eq!(report.rejected.len(), 0, "{report:?}");
    assert_eq!(report.imported.len(), 1, "{report:?}");
    let imported = &report.imported[0];
    assert_eq!(imported.foreign_uid.as_deref(), Some("evt-series"));
    let draft = imported.draft.clone();
    assert_eq!(draft.overrides, ev.overrides);
    // Rebuild the stored event the way a store does (fresh stamps
    // come from the source stamps for this comparison) and
    // re-export: byte-equal.
    let rebuilt = Event {
        id: EventId("evt-series".to_string()),
        calendar_id: draft.calendar_id.clone(),
        title: draft.title.clone(),
        start: draft.start,
        end: draft.end,
        all_day: draft.all_day,
        timezone: draft.timezone.clone(),
        location: draft.location.clone(),
        description: draft.description.clone(),
        recurrence: draft.recurrence.clone(),
        exdates: draft.exdates.clone(),
        reminders: draft.reminders.clone(),
        attendees: draft.attendees.clone(),
        attachments: draft.attachments.clone(),
        status: draft.status,
        overrides: draft.overrides.clone(),
        created_at: imported.source_created_at.unwrap(),
        updated_at: imported.source_dtstamp.unwrap(),
    };
    assert_eq!(calendar_to_ics(&cal, std::slice::from_ref(&rebuilt)), original);
}
