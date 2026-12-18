//! VPN network list renderer (W6 slice, driver run 2026-12-05):
//! pure fixtures over `VpnNetworkView` (the renderer is a pure
//! function of the network list). Pins: hostile names escaped,
//! address + subnet + listen port + DNS + peer count rendered,
//! the created date rendered, the server public key never
//! rendered, networks without optional fields render no
//! optional markers, empty list renders its named empty state,
//! and the JSON export behind the wasm export delegates
//! byte-identically (ignoring the service view's public key
//! and addresses) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, VpnNetworkView};

fn network(id: &str, name: &str) -> VpnNetworkView {
    VpnNetworkView {
        id: id.to_string(),
        owner: "owner-1".to_string(),
        name: name.to_string(),
        address: Some("10.0.0.1".to_string()),
        subnet: Some("10.0.0.0/24".to_string()),
        listen_port: Some(51820),
        dns: vec!["10.0.0.1".to_string()],
        peer_count: 2,
        created_at: 1_700_000_000,
        server_public_key: "PUBKEY-NEVER-RENDERED".to_string(),
    }
}

#[test]
fn vpn_network_list_renders_fields_and_escapes_values() {
    let networks = vec![
        network("n1", "Home <VPN>"),
        network("n2", "Office"),
    ];
    let html = render::render_vpn_network_list(&networks);
    assert!(html.contains("data-network-id=\"n1\""), "{html}");
    assert!(html.contains("Home &lt;VPN&gt;"), "{html}");
    assert!(html.contains("10.0.0.1"), "{html}");
    assert!(html.contains("10.0.0.0/24"), "{html}");
    assert!(html.contains("Port 51820"), "{html}");
    assert!(html.contains("2 peers"), "{html}");
    // created_at (2023-11-14) is the rendered date.
    assert!(html.contains("datetime=\"2023-11-14T22:13:20Z\""), "{html}");
    assert!(!html.contains("PUBKEY-NEVER-RENDERED"), "{html}");
    assert!(!html.contains("<VPN>"), "{html}");
}

#[test]
fn vpn_network_list_empty_and_optional_states() {
    let empty = render::render_vpn_network_list(&[]);
    assert!(empty.contains("data-empty-state=\"vpn-networks\""), "{empty}");
    let mut plain = network("n9", "Plain");
    plain.address = None;
    plain.subnet = None;
    plain.listen_port = None;
    plain.dns = Vec::new();
    let html = render::render_vpn_network_list(&[plain]);
    assert!(!html.contains("vpn-network-address"), "{html}");
    assert!(!html.contains("vpn-network-subnet"), "{html}");
    assert!(!html.contains("vpn-network-port"), "{html}");
    assert!(!html.contains("vpn-network-dns"), "{html}");
}

#[test]
fn vpn_json_export_delegates_and_errors_honestly() {
    let networks = vec![network("n1", "Home <VPN>")];
    let direct = render::render_vpn_network_list(&networks);
    let via_json = json_render::render_vpn_network_list_json(
        r#"[{"id":"n1","owner":"owner-1","name":"Home <VPN>","server_public_key":"PUBKEY-NEVER-RENDERED","address":"10.0.0.1","subnet":"10.0.0.0/24","addresses":["10.0.0.1/24"],"listen_port":51820,"dns":["10.0.0.1"],"peer_count":2,"created_at":1700000000}]"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("PUBKEY-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_vpn_network_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("vpn-network-list"), "{bad}");
}
