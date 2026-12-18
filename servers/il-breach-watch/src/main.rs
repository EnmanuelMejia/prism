//! `il-breach-watch` binary -- Interstitium Breach Watch: Dark Web
//! Monitoring over watched identifiers, with a breach corpus
//! imported through a feed seam (production feed not wired).
//! Spec G-S2, P-10.
//! Configuration via environment: `IL_BREACH_WATCH_ADDR` (default
//! `127.0.0.1:8746`), `IL_BREACH_WATCH_DB` (default
//! `il-breach-watch.json`), `IL_BREACH_WATCH_TOKENS`,
//! `IL_AUTH_INTROSPECT_URL` (see il-breach-watch lib docs).

use il_breach_watch::{banner, serve, BreachConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_BREACH_WATCH_ADDR").unwrap_or_else(|_| "127.0.0.1:8746".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_BREACH_WATCH_DB").unwrap_or_else(|_| "il-breach-watch.json".to_string()),
    );
    let config = BreachConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
