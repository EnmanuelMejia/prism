//! `il-calendar-service` binary — Interstitium Calendar: account-scoped
//! calendar service over `il-calendar-core`. Spec §2.3 (rows C-1..C-11;
//! see the library docs for the strict scope accounting).
//! Configuration via environment: `IL_CALENDAR_SERVICE_ADDR` (default
//! `127.0.0.1:8754`), `IL_CALENDAR_SERVICE_DB` (default `il-calendar.json`),
//! `IL_CALENDAR_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL`, and the C-3
//! SMTP binding gate `IL_CALENDAR_SMTP_HOST` (+ `IL_CALENDAR_SMTP_PORT`,
//! `IL_CALENDAR_SMTP_HELO`, `IL_CALENDAR_SMTP_TIMEOUT_SECS`) — see
//! `SmtpCalendarMailAdapter` in il-calendar-service.

use il_calendar_service::{banner, serve, CalendarConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_CALENDAR_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8754".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_CALENDAR_SERVICE_DB").unwrap_or_else(|_| "il-calendar.json".to_string()),
    );
    let config = CalendarConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
