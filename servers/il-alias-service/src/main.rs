//! `il-alias-service` binary — Interstitium Aliases: hide-my-email
//! generation, custom-domain aliases, and the routing decision core
//! a mail-delivery layer calls. Spec G-M2, M-4/M-23.
//! Configuration via environment: `IL_ALIAS_SERVICE_ADDR` (default
//! `127.0.0.1:8744`), `IL_ALIAS_SERVICE_DB` (default `il-alias.json`),
//! `IL_ALIAS_SERVICE_TOKENS`, `IL_ALIAS_SERVICE_DOMAIN`,
//! `IL_AUTH_INTROSPECT_URL` (see il-alias-service).

use il_alias_service::{banner, serve, AliasConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_ALIAS_SERVICE_ADDR").unwrap_or_else(|_| "127.0.0.1:8744".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_ALIAS_SERVICE_DB").unwrap_or_else(|_| "il-alias.json".to_string()),
    );
    let config = AliasConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
