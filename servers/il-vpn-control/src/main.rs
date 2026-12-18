//! `il-vpn-control` binary — Interstitium VPN Control: the G-V1
//! control plane over `il-vpn-core` (network/peer enrollment,
//! address allocation, client-config distribution). Spec §2.6.
//! CONFIGURATION ONLY: this binary never starts a tunnel, runs
//! wg/wg-quick, touches an interface, or alters host network state.
//! Configuration via environment: `IL_VPN_CONTROL_ADDR` (default
//! `127.0.0.1:8747`), `IL_VPN_CONTROL_DB` (default
//! `il-vpn-control.json`), `IL_VPN_CONTROL_TOKENS`,
//! `IL_VPN_CONTROL_TOKEN_IDENTITIES`, `IL_AUTH_INTROSPECT_URL`
//! (see il-vpn-control).

use il_vpn_control::{banner, serve, VpnControlConfig};
use std::net::TcpListener;
use std::path::PathBuf;

fn main() {
    let addr = std::env::var("IL_VPN_CONTROL_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8747".to_string());
    let db_path = PathBuf::from(
        std::env::var("IL_VPN_CONTROL_DB").unwrap_or_else(|_| "il-vpn-control.json".to_string()),
    );
    let config = VpnControlConfig::from_env();
    let listener = TcpListener::bind(&addr).expect("failed to bind the listen address");
    println!("{}", banner(&addr));
    serve(listener, &db_path, config);
}
