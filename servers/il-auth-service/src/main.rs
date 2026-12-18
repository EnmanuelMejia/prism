//! `il-auth-service` binary — Interstitium Identity: the suite's single
//! sign-in / OIDC broker service. Spec §2.0.
//! Configuration via environment: `IL_AUTH_SERVICE_ADDR` (default
//! `127.0.0.1:8732`), `IL_AUTH_SERVICE_DB` (default `il-auth.json`),
//! `IL_AUTH_ISSUER`, `IL_AUTH_JWT_SECRET` (see il-platform / il-auth-service).

use il_auth_service::{banner, serve, AuthConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_AUTH_SERVICE_ADDR").unwrap_or_else(|_| "127.0.0.1:8732".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_AUTH_SERVICE_DB").unwrap_or_else(|_| "il-auth.json".to_string()),
    );
    let config = AuthConfig::from_env(&addr);
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
