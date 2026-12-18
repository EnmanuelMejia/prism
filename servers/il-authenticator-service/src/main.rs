//! `il-authenticator-service` binary — Interstitium Authenticator:
//! encrypted sync store over `il-authenticator-core`. Spec §2.10
//! (AU-2/AU-5), register G-S3. Configuration via environment:
//! `IL_AUTHENTICATOR_SERVICE_ADDR` (default `127.0.0.1:8736`),
//! `IL_AUTHENTICATOR_SERVICE_DB` (default `il-authenticator.json`),
//! `IL_AUTHENTICATOR_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL`
//! (see il-authenticator-service).

use il_authenticator_service::{banner, serve, AuthenticatorConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_AUTHENTICATOR_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8736".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_AUTHENTICATOR_SERVICE_DB")
            .unwrap_or_else(|_| "il-authenticator.json".to_string()),
    );
    let config = AuthenticatorConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
