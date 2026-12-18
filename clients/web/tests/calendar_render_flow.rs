//! C-11 rendering layer (lane L-151) exercise of the web app's HTML
//! renderers against the REAL `il-calendar-service`: the fixture is
//! seeded through the service's own JSON API and every view model is
//! built through the real [`CalendarModuleClient`] (the L-139/L-150
//! harness pattern), then rendered by `il_web_client::render`.
//!
//! Fixture (all UTC, June 2026; Jun 1 2026 is a Monday):
//! - a DAILY recurring "Team Standup" (COUNT=2 from Mon Jun 8 09:00),
//! - a hostile single event on Wed Jun 10 14:00 whose title is a
//!   `<script>` payload and whose location/description carry
//!   `"&<>'` — the escaping pin for every view.
//!
//! Snapshot note: event/calendar ids are service-minted UUIDs
//! (random per run), so the agenda full-string pin replaces the
//! fixture's actual ids with fixed tokens before comparing;
//! byte-determinism proper is pinned separately by rendering the
//! same view model twice and comparing byte-for-byte.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use il_web_client::render;
use il_web_client::{CalendarModuleClient, WebShell};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const BOB: &str = "tok-bob";

const DAY: i64 = 86_400;
/// 2026-06-01T00:00:00Z (a Monday).
const JUN1: i64 = 1_780_272_000;
/// 2026-07-01T00:00:00Z.
const JUL1: i64 = JUN1 + 30 * DAY;
/// 2026-08-01T00:00:00Z (a Saturday) — outside the fixture entirely.
const AUG1: i64 = JUL1 + 31 * DAY;

const HOSTILE_TITLE: &str = "<script>alert(1)</script>";
const HOSTILE_LOCATION: &str = "Room \"A\" & <B>'";
const HOSTILE_DESCRIPTION: &str = "Desc <b>& \"quoted\"</b>";
const ESCAPED_TITLE: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";
const ESCAPED_LOCATION: &str = "Room &quot;A&quot; &amp; &lt;B&gt;&#39;";
const ESCAPED_DESCRIPTION: &str = "Desc &lt;b&gt;&amp; &quot;quoted&quot;&lt;/b&gt;";

fn start_calendar() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-calendar-render-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(
            &[(OWNER, "owner-1"), (BOB, "bob")],
            None,
        ));
        il_calendar_service::serve(listener, &store_path, config);
    });
    addr
}

fn raw_request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let text = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Seed the fixture calendar through the service's own API and
/// return (service addr, calendar id, standup event id, hostile
/// event id).
fn seed() -> (String, String, String, String) {
    let addr = start_calendar();
    let (status, cal) = raw_request(
        &addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Work", "timezone": "UTC" })),
    );
    assert_eq!(status, 201, "create calendar: {cal}");
    let cal_id = cal["id"].as_str().unwrap().to_string();

    let create = |payload: Value| {
        let (status, resp) = raw_request(
            &addr,
            "POST",
            &format!("/api/v1/calendars/{cal_id}/events"),
            Some(OWNER),
            Some(&payload),
        );
        assert_eq!(status, 201, "create event: {resp}");
        resp["id"].as_str().unwrap().to_string()
    };

    // Recurring: daily standup, Mon Jun 8 + Tue Jun 9, 09:00-09:30.
    let standup_id = create(json!({
        "title": "Team Standup",
        "start": JUN1 + 7 * DAY + 9 * 3600,
        "end": JUN1 + 7 * DAY + 9 * 3600 + 1800,
        "rrule": "FREQ=DAILY;COUNT=2",
    }));
    // Hostile single event: Wed Jun 10 14:00-15:00.
    let hostile_id = create(json!({
        "title": HOSTILE_TITLE,
        "start": JUN1 + 9 * DAY + 14 * 3600,
        "end": JUN1 + 9 * DAY + 15 * 3600,
        "location": HOSTILE_LOCATION,
        "description": HOSTILE_DESCRIPTION,
    }));
    (addr, cal_id, standup_id, hostile_id)
}

fn client(addr: &str) -> CalendarModuleClient {
    CalendarModuleClient::new(format!("http://{addr}"))
}

#[test]
fn escape_html_covers_all_five_characters() {
    assert_eq!(render::escape_html("&<>\"'"), "&amp;&lt;&gt;&quot;&#39;");
    assert_eq!(render::escape_html("plain text 123"), "plain text 123");
    // Already-escaped input is escaped again (no raw passthrough).
    assert_eq!(render::escape_html("&lt;"), "&amp;lt;");
}

#[test]
fn navigation_renders_the_registry_escaped_and_deterministic() {
    let nav = WebShell::navigation();
    let html = render::render_navigation(&nav);
    assert_eq!(html, render::render_navigation(&nav), "navigation render must be deterministic");
    assert!(html.starts_with("<nav class=\"shell-navigation\""));
    // One item per registry module, in registry order.
    assert_eq!(html.matches("<li class=\"shell-navigation-item\"").count(), nav.len());
    let cal_pos = html.find("data-module-id=\"calendar\"").unwrap();
    let pass_pos = html.find("data-module-id=\"pass\"").unwrap();
    assert!(cal_pos < pass_pos, "registry order: calendar precedes pass");
    assert!(html.contains("<a href=\"#/calendar\">Calendar</a>"));
    assert!(html.contains("<a href=\"#/pass\">Pass</a>"));
}

#[test]
fn agenda_snapshot_pin_and_month_fragments() {
    let (addr, cal_id, standup_id, hostile_id) = seed();
    let client = client(&addr);

    // Agenda over [Mon Jun 8, Thu Jun 11): standup x2 + hostile.
    let agenda = client.agenda_view(OWNER, &cal_id, JUN1 + 7 * DAY, JUN1 + 10 * DAY).unwrap();
    let html = render::render_agenda(&agenda);
    // Byte-determinism: same view model, byte-identical output.
    assert_eq!(html, render::render_agenda(&agenda));

    // Key structural fragments.
    assert!(html.contains("<h2>Agenda</h2>"));
    assert!(html.contains("data-date=\"2026-06-08\""));
    assert!(html.contains("data-date=\"2026-06-09\""));
    assert!(html.contains("data-date=\"2026-06-10\""));
    assert!(html.contains(ESCAPED_TITLE));

    // Full-string equality, with the service-minted UUIDs replaced
    // by fixed tokens (see the module note).
    let normalized = html
        .replace(&standup_id, "EVT-STANDUP")
        .replace(&hostile_id, "EVT-HOSTILE")
        .replace(&cal_id, "CAL");
    let range_start = JUN1 + 7 * DAY;
    let range_end = JUN1 + 10 * DAY;
    let expected = format!(
        "<section class=\"calendar-agenda\" data-range-start=\"{range_start}\" data-range-end=\"{range_end}\"><h2>Agenda</h2>\
<section class=\"agenda-day\" data-date=\"2026-06-08\"><h3>2026-06-08</h3><ul class=\"occurrences\">\
<li class=\"occurrence\" data-event-id=\"EVT-STANDUP\" data-calendar-id=\"CAL\"><span class=\"occurrence-title\">Team Standup</span> \
<time class=\"occurrence-start\" datetime=\"2026-06-08T09:00:00Z\">09:00</time>\u{2013}<time class=\"occurrence-end\" datetime=\"2026-06-08T09:30:00Z\">09:30</time></li></ul></section>\
<section class=\"agenda-day\" data-date=\"2026-06-09\"><h3>2026-06-09</h3><ul class=\"occurrences\">\
<li class=\"occurrence\" data-event-id=\"EVT-STANDUP\" data-calendar-id=\"CAL\"><span class=\"occurrence-title\">Team Standup</span> \
<time class=\"occurrence-start\" datetime=\"2026-06-09T09:00:00Z\">09:00</time>\u{2013}<time class=\"occurrence-end\" datetime=\"2026-06-09T09:30:00Z\">09:30</time></li></ul></section>\
<section class=\"agenda-day\" data-date=\"2026-06-10\"><h3>2026-06-10</h3><ul class=\"occurrences\">\
<li class=\"occurrence\" data-event-id=\"EVT-HOSTILE\" data-calendar-id=\"CAL\"><span class=\"occurrence-title\">{ESCAPED_TITLE}</span> \
<time class=\"occurrence-start\" datetime=\"2026-06-10T14:00:00Z\">14:00</time>\u{2013}<time class=\"occurrence-end\" datetime=\"2026-06-10T15:00:00Z\">15:00</time> \
<span class=\"occurrence-location\">{ESCAPED_LOCATION}</span> <span class=\"occurrence-description\">{ESCAPED_DESCRIPTION}</span></li></ul></section>\
</section>"
    );
    assert_eq!(normalized, expected);

    // Month snapshot fragments over the same fixture.
    let month = client.month_view(OWNER, &cal_id, JUN1 + 14 * DAY).unwrap();
    let month_html = render::render_month(&month);
    assert_eq!(month_html, render::render_month(&month), "month render must be deterministic");
    assert!(month_html.contains("<h2>June 2026</h2>"));
    assert!(month_html.contains("<table class=\"month-grid\">"));
    assert!(month_html.contains(ESCAPED_TITLE));
    assert!(month_html.contains("data-date=\"2026-06-10\""));
    assert!(month_html.contains("data-in-month=\"false\""), "borrowed July days are marked");
}

#[test]
fn escaping_holds_in_every_view() {
    let (addr, cal_id, _, _) = seed();
    let client = client(&addr);

    let agenda = client.agenda_view(OWNER, &cal_id, JUN1, JUL1).unwrap();
    let day = client.day_view(OWNER, &cal_id, JUN1 + 9 * DAY).unwrap();
    let week = client.week_view(OWNER, &cal_id, JUN1 + 9 * DAY).unwrap();
    let month = client.month_view(OWNER, &cal_id, JUN1 + 9 * DAY).unwrap();
    let hits = client.search_occurrences(OWNER, &cal_id, "alert", JUN1, JUL1).unwrap();
    assert_eq!(hits.len(), 1, "the hostile event is found via its title");

    let outputs: Vec<(&str, String)> = vec![
        ("agenda", render::render_agenda(&agenda)),
        ("day", render::render_day(&day)),
        ("week", render::render_week(&week)),
        ("month", render::render_month(&month)),
        ("search", render::render_search_results("alert", &hits)),
    ];
    for (name, html) in &outputs {
        assert!(html.contains(ESCAPED_TITLE), "{name}: title not escaped: {html}");
        assert!(html.contains(ESCAPED_LOCATION), "{name}: location not escaped: {html}");
        assert!(html.contains(ESCAPED_DESCRIPTION), "{name}: description not escaped: {html}");
        assert!(!html.contains(HOSTILE_TITLE), "{name}: raw title leaked: {html}");
        assert!(!html.contains("<script>"), "{name}: raw <script> leaked: {html}");
        assert!(!html.contains(HOSTILE_LOCATION), "{name}: raw location leaked: {html}");
    }
    // The search query itself is interpolated — and escaped.
    let query_html = render::render_search_results(HOSTILE_TITLE, &hits);
    assert!(query_html.contains(&format!("Results for &quot;{ESCAPED_TITLE}&quot;")));
    assert!(!query_html.contains("<script>"));
}

#[test]
fn month_grid_iso_weeks_agree_with_view_model_and_rows_have_seven_columns() {
    let (addr, cal_id, _, _) = seed();
    let client = client(&addr);
    let month = client.month_view(OWNER, &cal_id, JUN1 + 14 * DAY).unwrap();
    let html = render::render_month(&month);

    // Parse the rendered rows back out: one <tr data-iso-week...>
    // per view-model week, 7 <td> per row, week numbers equal.
    let body = html.split("<tbody>").nth(1).unwrap();
    let rows: Vec<&str> = body.split("<tr ").skip(1).collect();
    assert_eq!(rows.len(), month.weeks.len());
    for (i, row) in rows.iter().enumerate() {
        let row_html = row.split("</tr>").next().unwrap();
        assert_eq!(row_html.matches("<td ").count(), 7, "row {i} must have 7 columns");
        let want = &month.weeks[i][0].day;
        let year_attr = format!("data-iso-week-year=\"{}\"", want.iso_week_year);
        let week_attr = format!("data-iso-week=\"{}\"", want.iso_week);
        assert!(row_html.contains(&year_attr), "row {i}: {year_attr} missing in {row_html}");
        assert!(row_html.contains(&week_attr), "row {i}: {week_attr} missing in {row_html}");
        // Every cell of the row shares the row's ISO week (the view
        // model's own invariant), and the rendered cell dates are
        // the view model's dates in order.
        for (j, cell) in month.weeks[i].iter().enumerate() {
            assert_eq!(cell.day.iso_week, want.iso_week);
            let (y, m, d) = (cell.day.year, cell.day.month, cell.day.day);
            let date_attr = format!("data-date=\"{y:04}-{m:02}-{d:02}\"");
            assert!(row_html.contains(&date_attr), "row {i} cell {j}: {date_attr} missing");
        }
    }
    // Total cells = the whole grid.
    assert_eq!(html.matches("<td ").count(), month.weeks.len() * 7);
}

#[test]
fn search_results_render_only_the_matched_events() {
    let (addr, cal_id, _, _) = seed();
    let client = client(&addr);

    // Agreement: the rendered search output contains exactly the
    // occurrences the client's own search returned for the fixture.
    let hits = client.search_occurrences(OWNER, &cal_id, "standup", JUN1, JUL1).unwrap();
    assert_eq!(hits.len(), 2);
    let html = render::render_search_results("standup", &hits);
    assert_eq!(html.matches("<li class=\"occurrence\"").count(), hits.len());
    for hit in &hits {
        let id_attr = format!("data-event-id=\"{}\"", hit.event_id);
        assert!(html.contains(&id_attr), "hit {} missing from render", hit.event_id);
    }
    assert!(html.contains("<p class=\"result-count\">2 result(s)</p>"));
    // The non-matching hostile event is absent — by title and by id.
    assert!(!html.contains(ESCAPED_TITLE));
    let all = client.occurrences(OWNER, &cal_id, JUN1, JUL1).unwrap();
    let hostile = all.iter().find(|o| o.title == HOSTILE_TITLE).unwrap();
    assert!(!html.contains(&hostile.event_id));
}

#[test]
fn empty_views_render_named_empty_states() {
    let (addr, cal_id, _, _) = seed();
    let client = client(&addr);

    // August 2026 holds no fixture events at all.
    let agenda = client.agenda_view(OWNER, &cal_id, AUG1, AUG1 + 7 * DAY).unwrap();
    let html = render::render_agenda(&agenda);
    assert!(!html.is_empty());
    assert!(html.contains("data-empty-state=\"agenda\""), "agenda: {html}");
    assert!(html.contains("No events in this range."));

    let day = client.day_view(OWNER, &cal_id, AUG1 + 2 * DAY).unwrap();
    let html = render::render_day(&day);
    assert!(html.contains("data-empty-state=\"day\""), "day: {html}");
    assert!(html.contains("No events on this day."));

    let week = client.week_view(OWNER, &cal_id, AUG1 + 2 * DAY).unwrap();
    let html = render::render_week(&week);
    assert!(html.contains("data-empty-state=\"week\""), "week: {html}");
    assert!(html.contains("No events this week."));

    let month = client.month_view(OWNER, &cal_id, AUG1 + 10 * DAY).unwrap();
    let html = render::render_month(&month);
    assert!(html.contains("data-empty-state=\"month\""), "month: {html}");
    assert!(html.contains("No events this month."));
    // The grid itself still renders in full for an empty month.
    assert_eq!(html.matches("<td ").count(), month.weeks.len() * 7);

    let hits = client.search_occurrences(OWNER, &cal_id, "no-such-thing", JUN1, JUL1).unwrap();
    assert!(hits.is_empty());
    let html = render::render_search_results("no-such-thing", &hits);
    assert!(html.contains("data-empty-state=\"search\""), "search: {html}");
    assert!(html.contains("No events match your search."));
}
