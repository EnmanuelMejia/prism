//! `il-org-service` binary — Interstitium Org: organization /
//! enterprise plane service. Spec §2.9 E-1..E-17, G-O1 (see the
//! library docs for the strict scope accounting: org/domain/member/
//! group/role/policy records, SSO + provisioning config records, and
//! the append-only audit log; no credentials, no live IdP or SCIM).
//! Configuration via environment: `IL_ORG_SERVICE_ADDR` (default
//! `127.0.0.1:8743`), `IL_ORG_SERVICE_DB` (default `il-org.json`),
//! `IL_ORG_SERVICE_TOKENS`, `IL_AUTH_INTROSPECT_URL` (see il-org-service).

use il_org_service::{banner, serve, OrgConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr =
        std::env::var("IL_ORG_SERVICE_ADDR").unwrap_or_else(|_| "127.0.0.1:8743".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_ORG_SERVICE_DB").unwrap_or_else(|_| "il-org.json".to_string()),
    );
    let config = OrgConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
