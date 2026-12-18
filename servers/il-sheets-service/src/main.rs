//! `il-sheets-service` binary — Interstitium Sheets: workbook
//! lifecycle, cell editing through il-sheets-core, computed ranges,
//! CSV export and service-level sharing grants (Lane L-33).
//! Spec G-X2, X-6 (service layer; per-row accounting in the lib
//! docs). Configuration via environment: `IL_SHEETS_SERVICE_ADDR`
//! (default `127.0.0.1:8751`), `IL_SHEETS_SERVICE_DB` (default
//! `il-sheets.json`), `IL_SHEETS_SERVICE_TOKENS`,
//! `IL_AUTH_INTROSPECT_URL` (see il-sheets-service).

use il_sheets_service::{banner, serve, SheetsConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_SHEETS_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8751".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_SHEETS_SERVICE_DB").unwrap_or_else(|_| "il-sheets.json".to_string()),
    );
    let config = SheetsConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
