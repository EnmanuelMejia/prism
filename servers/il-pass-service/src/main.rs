//! `il-pass-service` binary — Interstitium Pass zero-knowledge vault server.
//! Spec §2.5, register G-P1. Configuration via environment:
//! `IL_PASS_ADDR` (default `127.0.0.1:8731`), `IL_PASS_DB` (default `il-pass.json`),
//! `IL_PASS_ALIAS_SERVICE_URL` (base URL of `il-alias-service` on
//! its own registered port; when unset, the P-11 in-Pass alias flow
//! refuses with `409 alias_service_not_configured`),
//! `IL_PASS_DRIVE_URL` + `IL_PASS_DRIVE_TOKEN` (base URL and service
//! token for `il-drive-service`; when unset, the P-8 attachment
//! upload/download flow refuses with `503 drive_not_configured`).

use il_pass_service::{banner, serve};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_PASS_ADDR").unwrap_or_else(|_| "127.0.0.1:8731".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_PASS_DB").unwrap_or_else(|_| "il-pass.json".to_string()),
    );
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path);
}
