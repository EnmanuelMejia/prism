//! `il-account-protection` binary — Interstitium Account Protection
//! (Sentinel-style risk rules, spec §2.0 G-S1 / §2.5 P-16).
//!
//! Configuration via environment: `IL_ACCOUNT_PROTECTION_ADDR`
//! (default `127.0.0.1:8740`).
//!
//! Exposure note: this service holds per-account risk signals and must
//! be reached **tailnet-only** (loopback by default, or a Tailscale
//! address) — never bound to a public interface. The store is in-memory
//! in this slice; persistence and production token issuance by
//! `il-auth-service` (G-S1 shared infra) are the remaining wiring, and
//! neither changes the rules core or the API contract in `lib.rs`.

use il_account_protection::{banner, serve};
use std::net::TcpListener;

fn main() {
    let addr = std::env::var("IL_ACCOUNT_PROTECTION_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8740".to_string());
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener);
}
