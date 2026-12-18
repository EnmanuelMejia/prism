//! `il-writer-service` binary — Interstitium Writer: transcription
//! job lifecycle over the engine seam (production engine: NotWired —
//! jobs stop at BlockedOnEngine; see il-writer-service lib docs).
//! Spec §2.10 (SC-1..SC-4 accounting in the lib docs), register G-A2.
//! Configuration via environment: `IL_WRITER_SERVICE_ADDR` (default
//! `127.0.0.1:8748`), `IL_WRITER_SERVICE_DB` (default
//! `il-writer.json`), `IL_WRITER_SERVICE_TOKENS`,
//! `IL_AUTH_INTROSPECT_URL` (see il-writer-service).

use il_writer_service::{banner, serve, WriterConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_WRITER_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8748".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_WRITER_SERVICE_DB").unwrap_or_else(|_| "il-writer.json".to_string()),
    );
    let config = WriterConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
