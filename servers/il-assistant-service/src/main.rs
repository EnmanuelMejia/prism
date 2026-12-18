//! `il-assistant-service` binary — Interstitium Assistant:
//! account-scoped conversation service over `il-assistant-core`.
//! Spec §2.10, G-A1 (rows A-1..A-7; see the library docs for the
//! strict scope accounting, including the NotWired production
//! provider). Configuration via environment:
//! `IL_ASSISTANT_SERVICE_ADDR` (default `127.0.0.1:8737`),
//! `IL_ASSISTANT_SERVICE_DB` (default `il-assistant.json`),
//! `IL_ASSISTANT_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL`
//! (see il-assistant-service).

use il_assistant_service::{banner, serve, AssistantConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_ASSISTANT_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8737".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_ASSISTANT_SERVICE_DB")
            .unwrap_or_else(|_| "il-assistant.json".to_string()),
    );
    let config = AssistantConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
