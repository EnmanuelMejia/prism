//! `il-mail-jobs` binary — Interstitium Mail jobs: the mail
//! queue/scheduling worker (scheduled send, undo-send window,
//! snooze return). Spec G-M3, M-13/M-14/M-15; see the library docs
//! for the strict scope accounting and the transport seam.
//! Configuration via environment: `IL_MAIL_JOBS_ADDR` (default
//! `127.0.0.1:8742`), `IL_MAIL_JOBS_DB` (default `il-mail-jobs.json`),
//! `IL_MAIL_JOBS_TOKENS`, `IL_AUTH_INTROSPECT_URL` (see il-mail-jobs).
//!
//! The production binary wires the `NotWiredTransport`: no SMTP
//! submission exists in this build, so due jobs become Ready and
//! stay Ready with `last_error = transport_not_wired` — a message
//! is marked Sent only when a real transport confirms it.

use il_mail_jobs::{banner, serve, JobsConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_MAIL_JOBS_ADDR").unwrap_or_else(|_| "127.0.0.1:8742".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_MAIL_JOBS_DB").unwrap_or_else(|_| "il-mail-jobs.json".to_string()),
    );
    let config = JobsConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
