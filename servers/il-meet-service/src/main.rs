//! `il-meet-service` binary -- Interstitium Meet: scheduling, rooms,
//! join capability tokens, participant lifecycle and recording
//! records over `il-meet-core`. Spec section 2.10, register G-T1.
//! Real-time media transport is not part of this service.
//! Configuration via environment: `IL_MEET_SERVICE_ADDR` (default
//! `127.0.0.1:8738`), `IL_MEET_SERVICE_DB` (default `il-meet.json`),
//! `IL_MEET_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL`, and -- for the
//! T-6 calendar seam -- `IL_CALENDAR_SERVICE_ADDR` (the calendar
//! service's address on its own registered port per servers/PORTS.md;
//! see il-meet-service lib docs).

use il_meet_service::{banner, serve, MeetConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_MEET_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8738".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_MEET_SERVICE_DB").unwrap_or_else(|_| "il-meet.json".to_string()),
    );
    let config = MeetConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
