//! `il-messaging-service` binary — Interstitium Messaging: business
//! SMS/MMS + team messaging service layer over `il-carrier-core`.
//! Spec §2.12 (CM-11, CM-13 slice; CM-14 presence + CM-15 shared
//! inbox, Lane L-42), register G-CM2.
//! Configuration via environment: `IL_MESSAGING_SERVICE_ADDR` (default
//! `127.0.0.1:8739`), `IL_MESSAGING_SERVICE_DB` (default
//! `il-messaging.json`), `IL_MESSAGING_SERVICE_TOKENS`,
//! `IL_AUTH_INTROSPECT_URL` (see il-messaging-service).

use il_messaging_service::{banner, serve, MessagingConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_MESSAGING_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8739".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_MESSAGING_SERVICE_DB")
            .unwrap_or_else(|_| "il-messaging.json".to_string()),
    );
    let config = MessagingConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
