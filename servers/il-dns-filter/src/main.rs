//! `il-dns-filter` binary -- Interstitium DNS Filter: NetShield-class
//! filtering decision core over filter profiles, blocklist
//! subscriptions, custom rules and list membership imported through
//! a feed seam (production feed not wired). This binary does NOT
//! intercept or answer real DNS traffic. Spec V-7, G-V2.
//! Configuration via environment: `IL_DNS_FILTER_ADDR` (default
//! `127.0.0.1:8749`), `IL_DNS_FILTER_DB` (default
//! `il-dns-filter.json`), `IL_DNS_FILTER_TOKENS`,
//! `IL_AUTH_INTROSPECT_URL` (see il-dns-filter lib docs).

use il_dns_filter::{banner, serve, DnsConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_DNS_FILTER_ADDR").unwrap_or_else(|_| "127.0.0.1:8749".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_DNS_FILTER_DB").unwrap_or_else(|_| "il-dns-filter.json".to_string()),
    );
    let config = DnsConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
