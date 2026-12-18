//! `il-ai-receptionist-service` binary — Interstitium AI Receptionist:
//! the CM-18 answering-decision service (see the library docs for the
//! strict scope accounting and the honesty seams).
//! Configuration via environment: `IL_AI_RECEPTIONIST_SERVICE_ADDR`
//! (default `127.0.0.1:8756`), `IL_AI_RECEPTIONIST_SERVICE_DB` (default
//! `il-ai-receptionist.json`), `IL_AI_RECEPTIONIST_SERVICE_TOKENS`,
//! `IL_AUTH_INTROSPECT_URL` (see il-ai-receptionist-service).

use il_ai_receptionist_service::{banner, serve, AiReceptionistConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_AI_RECEPTIONIST_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8756".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_AI_RECEPTIONIST_SERVICE_DB")
            .unwrap_or_else(|_| "il-ai-receptionist.json".to_string()),
    );
    let config = AiReceptionistConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
