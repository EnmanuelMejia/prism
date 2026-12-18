//! `il-wallet-service` binary — Interstitium Wallet: account-scoped
//! wallet service over `il-wallet-core` + `il-iso20022`. Spec §2.10,
//! G-W1 (see the library docs for the strict scope accounting).
//! Configuration via environment: `IL_WALLET_SERVICE_ADDR` (default
//! `127.0.0.1:8753` — registered in `servers/PORTS.md`; uniqueness
//! across all services is enforced by the il-platform port-registry
//! guard test), `IL_WALLET_SERVICE_DB` (default
//! `il-wallet.json`), `IL_WALLET_SERVICE_TOKENS`,
//! `IL_AUTH_INTROSPECT_URL` (see il-wallet-service).

use il_wallet_service::{banner, serve, WalletConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_WALLET_SERVICE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8753".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_WALLET_SERVICE_DB").unwrap_or_else(|_| "il-wallet.json".to_string()),
    );
    let config = WalletConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
