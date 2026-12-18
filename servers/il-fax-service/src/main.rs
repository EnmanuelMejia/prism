//! `il-fax-service` binary — Interstitium Fax: digital fax service layer
//! over `il-carrier-core`. Spec §2.11 (F-1..F-8), register G-F1.
//! Configuration via environment: `IL_FAX_SERVICE_ADDR` (default
//! `127.0.0.1:8733`), `IL_FAX_SERVICE_DB` (default `il-fax.json`),
//! `IL_FAX_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL` (see il-fax-service).

use il_fax_service::{banner, serve, FaxConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_FAX_SERVICE_ADDR").unwrap_or_else(|_| "127.0.0.1:8733".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_FAX_SERVICE_DB").unwrap_or_else(|_| "il-fax.json".to_string()),
    );
    let config = FaxConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
