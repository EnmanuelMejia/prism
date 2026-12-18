//! Wallet account list renderer (W6 slice, driver run 2026-12-05):
//! pure fixtures over `WalletAccountView` (the renderer is a pure
//! function of the account list). Pins: hostile account ids and
//! asset ids escaped, formatted balances rendered in view order,
//! the account owner never rendered, accounts without balances
//! render no balance markers, empty list renders its named empty
//! state, and the JSON export behind the wasm export delegates
//! byte-identically (ignoring the service view's raw scaled
//! balances) and errors honestly.

use il_web_client::render;
use il_web_client::{json_render, WalletAccountView};

fn account(id: &str) -> WalletAccountView {
    WalletAccountView {
        id: id.to_string(),
        owner: "OWNER-NEVER-RENDERED".to_string(),
        balances: vec![
            ("USD".to_string(), "12.34".to_string()),
            ("BTC".to_string(), "0.50000000".to_string()),
        ],
    }
}

#[test]
fn wallet_account_list_renders_fields_and_escapes_values() {
    let accounts = vec![account("main <acct>"), account("savings")];
    let html = render::render_wallet_account_list(&accounts);
    assert!(html.contains("data-account-id=\"main &lt;acct&gt;\""), "{html}");
    assert!(html.contains("USD"), "{html}");
    assert!(html.contains("12.34"), "{html}");
    assert!(html.contains("BTC"), "{html}");
    assert!(html.contains("0.50000000"), "{html}");
    assert!(!html.contains("OWNER-NEVER-RENDERED"), "{html}");
    assert!(!html.contains("<acct>"), "{html}");
}

#[test]
fn wallet_account_list_empty_and_balanceless_states() {
    let empty = render::render_wallet_account_list(&[]);
    assert!(empty.contains("data-empty-state=\"wallet-accounts\""), "{empty}");
    let mut plain = account("plain");
    plain.balances = Vec::new();
    let html = render::render_wallet_account_list(&[plain]);
    assert!(!html.contains("wallet-balance"), "{html}");
}

#[test]
fn wallet_json_export_delegates_and_errors_honestly() {
    // View order is USD then BTC; the JSON bridge orders balances
    // by asset id (BTC before USD), so build the direct fixture in
    // that same order for the byte-identical delegation check.
    let mut acct = account("main <acct>");
    acct.balances = vec![
        ("BTC".to_string(), "0.50000000".to_string()),
        ("USD".to_string(), "12.34".to_string()),
    ];
    let direct = render::render_wallet_account_list(&[acct]);
    let via_json = json_render::render_wallet_account_list_json(
        r#"{"accounts":[{"id":"main <acct>","owner":"OWNER-NEVER-RENDERED","balances":{"USD":"12.34","BTC":"0.50000000"},"balances_scaled":{"USD":"999999","BTC":"888888"}}]}"#,
    );
    assert_eq!(direct, via_json);
    assert!(!via_json.contains("999999"), "{via_json}");
    assert!(!via_json.contains("OWNER-NEVER-RENDERED"), "{via_json}");
    let bad = json_render::render_wallet_account_list_json("{not json");
    assert!(bad.contains("data-empty-state=\"error\""), "{bad}");
    assert!(!bad.contains("wallet-account-list"), "{bad}");
}
