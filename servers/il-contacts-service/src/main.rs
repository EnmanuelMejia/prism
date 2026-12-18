//! `il-contacts-service` binary — Interstitium Contacts: account-scoped
//! contacts service over `il-contacts-core`. Spec §2.4 (rows K-1..K-8;
//! see the library docs for the strict scope accounting).
//! Configuration via environment: `IL_CONTACTS_SERVICE_ADDR` (default
//! `127.0.0.1:8755`), `IL_CONTACTS_SERVICE_DB` (default `il-contacts.json`),
//! `IL_CONTACTS_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL` (see il-contacts-service).

use il_contacts_service::{banner, serve, ContactsConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_CONTACTS_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8755".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_CONTACTS_SERVICE_DB").unwrap_or_else(|_| "il-contacts.json".to_string()),
    );
    let config = ContactsConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
