//! `il-drive-service` binary — Interstitium Drive: service layer over
//! `il-drive-core`. Spec §2.2 (D-1/D-5/D-6/D-8/D-13/D-14), register G-D1.
//! Configuration via environment: `IL_DRIVE_SERVICE_ADDR` (default
//! `127.0.0.1:8734`), `IL_DRIVE_SERVICE_DB` (default `il-drive.json`),
//! `IL_DRIVE_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL`, and the
//! version-retention settings `IL_DRIVE_RETENTION_PROFILE`
//! (`free` / `paid` / `business`, default `paid`),
//! `IL_DRIVE_MAX_VERSIONS_PER_NODE` (D-7 count cap per file, default
//! 200) and `IL_DRIVE_RETENTION_WINDOW` (Q-16 time window: `7d` /
//! `30d` / `180d` / `365d` / `10y` / `off`; see il-drive-service).

use il_drive_service::{banner, serve, DriveConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_DRIVE_SERVICE_ADDR").unwrap_or_else(|_| "127.0.0.1:8734".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_DRIVE_SERVICE_DB").unwrap_or_else(|_| "il-drive.json".to_string()),
    );
    let config = DriveConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
