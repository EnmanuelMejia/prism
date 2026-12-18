//! `il-docs-service` binary — Interstitium Docs: account-scoped
//! document service over `il-docs-core`. Spec §2.7, G-X1 (rows
//! X-1..X-9; see the library docs for the strict scope accounting).
//! Configuration via environment: `IL_DOCS_SERVICE_ADDR` (default
//! `127.0.0.1:8745`), `IL_DOCS_SERVICE_DB` (default `il-docs.json`),
//! `IL_DOCS_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL` (see il-docs-service).

use il_docs_service::{banner, serve, DocsConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_DOCS_SERVICE_ADDR").unwrap_or_else(|_| "127.0.0.1:8745".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_DOCS_SERVICE_DB").unwrap_or_else(|_| "il-docs.json".to_string()),
    );
    let config = DocsConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
