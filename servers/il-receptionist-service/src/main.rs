//! `il-receptionist-service` binary — Interstitium Receptionist:
//! the deterministic auto-attendant / IVR service layer over
//! `il-carrier-core`. Spec §2.12 (CM-2, CM-5, CM-6 slices), register
//! G-CM1. Configuration via environment:
//! `IL_RECEPTIONIST_SERVICE_ADDR` (default `127.0.0.1:8735`),
//! `IL_RECEPTIONIST_SERVICE_DB` (default `il-receptionist.json`),
//! `IL_RECEPTIONIST_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL`
//! (see il-receptionist-service).

use il_receptionist_service::{banner, serve, ReceptionistConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_RECEPTIONIST_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8735".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_RECEPTIONIST_SERVICE_DB")
            .unwrap_or_else(|_| "il-receptionist.json".to_string()),
    );
    let config = ReceptionistConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
