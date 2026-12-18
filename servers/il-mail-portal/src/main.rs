//! `il-mail-portal` binary — Interstitium Mail: account-scoped
//! mailbox service over `il-mail-core`. Spec §2.1 (portal rows
//! M-21/M-22 in the program record; see the library docs for the
//! strict scope accounting).
//! Configuration via environment: `IL_MAIL_PORTAL_ADDR` (default
//! `127.0.0.1:8741`), `IL_MAIL_PORTAL_DB` (default `il-mail.json`),
//! `IL_MAIL_PORTAL_TOKENS`, `IL_AUTH_INTROSPECT_URL` (see il-mail-portal).

use il_mail_portal::{banner, serve, MailConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_MAIL_PORTAL_ADDR").unwrap_or_else(|_| "127.0.0.1:8741".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_MAIL_PORTAL_DB").unwrap_or_else(|_| "il-mail.json".to_string()),
    );
    let config = MailConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
