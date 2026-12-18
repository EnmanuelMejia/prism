//! End-to-end exercise of the Interstitium Wallet API over real HTTP:
//! the real `il-wallet-core` ledger behind the real service on a real
//! TCP socket, with the store on disk. Covers every behavior the lane
//! brief names, including the honesty rules: deposits move nothing
//! until the confirm step drives the core's seam, and withdrawals
//! stop at `SeamBlocked` with no confirmation endpoint at all.

use il_wallet_service::{ServiceAuth, WalletConfig};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";
const BTC_ADDR: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-wallet-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = WalletConfig {
            auth: ServiceAuth::new(&[(ALICE, "alice"), (BOB, "bob")], None),
        };
        il_wallet_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body_text)
}

fn jrequest(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let (status, text) = request(addr, method, path, token, body);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn open_account(addr: &str, token: &str, id: &str) -> Value {
    let (status, resp) =
        jrequest(addr, "POST", "/api/v1/accounts", Some(token), Some(&json!({ "id": id })));
    assert_eq!(status, 201, "open account: {resp}");
    resp
}

fn balance(addr: &str, token: &str, account: &str, asset: &str) -> String {
    let (status, resp) =
        jrequest(addr, "GET", &format!("/api/v1/accounts/{account}"), Some(token), None);
    assert_eq!(status, 200, "balance: {resp}");
    resp["balances"][asset].as_str().unwrap().to_string()
}

/// Fund an account through the honest two-step deposit flow.
fn fund(addr: &str, token: &str, account: &str, asset: &str, amount: &str) -> Value {
    let (status, dep) = jrequest(
        addr,
        "POST",
        "/api/v1/deposits",
        Some(token),
        Some(&json!({ "account": account, "asset": asset, "amount": amount })),
    );
    assert_eq!(status, 201, "deposit record: {dep}");
    let dep_id = dep["id"].as_str().unwrap().to_string();
    let (status, confirmed) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/deposits/{dep_id}/confirm"),
        Some(token),
        Some(&json!({ "confirmer_ref": "test-rail-ref-1" })),
    );
    assert_eq!(status, 200, "deposit confirm: {confirmed}");
    confirmed
}

fn do_transfer(
    addr: &str,
    token: &str,
    from: &str,
    to: &str,
    asset: &str,
    amount: &str,
    key: &str,
) -> (u16, Value) {
    jrequest(
        addr,
        "POST",
        "/api/v1/transfers",
        Some(token),
        Some(&json!({
            "from": from, "to": to, "asset": asset,
            "amount": amount, "idempotency_key": key,
        })),
    )
}

#[test]
fn account_open_balances_zero() {
    let (addr, _store) = start_server();
    let (status, health) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-wallet-service");
    assert_eq!(health["product"], "Interstitium Wallet");

    let acct = open_account(&addr, ALICE, "alice-main");
    assert_eq!(acct["id"], "alice-main");
    assert_eq!(acct["owner"], "alice");
    // Every registered asset is reported at exactly zero, in the
    // core's own formatting (BTC 8dp, USD fiat rails 2dp, ETH 18dp).
    assert_eq!(acct["balances"]["BTC"], "0.00000000");
    assert_eq!(acct["balances"]["USD-FEDNOW"], "0.00");
    assert_eq!(acct["balances"]["USD-SWIFT"], "0.00");
    assert_eq!(acct["balances"]["ETH"], "0.000000000000000000");
    assert_eq!(acct["balances_scaled"]["BTC"], "0");
    assert_eq!(acct["balances"].as_object().unwrap().len(), 13);

    // Duplicate open is the core's typed error.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/accounts",
        Some(ALICE),
        Some(&json!({ "id": "alice-main" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "duplicate_account");

    // The list shows exactly the caller's accounts.
    let (status, list) = jrequest(&addr, "GET", "/api/v1/accounts", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(list["accounts"].as_array().unwrap().len(), 1);
    let (status, list) = jrequest(&addr, "GET", "/api/v1/accounts", Some(BOB), None);
    assert_eq!(status, 200);
    assert_eq!(list["accounts"].as_array().unwrap().len(), 0);
}

#[test]
fn deposit_two_step_confirm() {
    let (addr, _store) = start_server();
    open_account(&addr, ALICE, "alice-main");

    // Step 1: record a PENDING deposit. No funds move.
    let (status, dep) = jrequest(
        &addr,
        "POST",
        "/api/v1/deposits",
        Some(ALICE),
        Some(&json!({ "account": "alice-main", "asset": "USD-FEDNOW", "amount": "42.50" })),
    );
    assert_eq!(status, 201, "{dep}");
    assert_eq!(dep["state"], "pending");
    assert_eq!(dep["amount"], "42.50");
    assert_eq!(dep["amount_scaled"], "4250");
    assert_eq!(dep["entry_id"], Value::Null);
    let dep_id = dep["id"].as_str().unwrap().to_string();
    assert_eq!(balance(&addr, ALICE, "alice-main", "USD-FEDNOW"), "0.00");

    // An empty confirmer reference is refused and changes nothing.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/deposits/{dep_id}/confirm"),
        Some(ALICE),
        Some(&json!({ "confirmer_ref": "  " })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_confirmer_ref");
    assert_eq!(balance(&addr, ALICE, "alice-main", "USD-FEDNOW"), "0.00");

    // Step 2: confirmation drives the core's confirm_deposit seam.
    let (status, confirmed) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/deposits/{dep_id}/confirm"),
        Some(ALICE),
        Some(&json!({ "confirmer_ref": "fednow-ref-99" })),
    );
    assert_eq!(status, 200, "{confirmed}");
    assert_eq!(confirmed["state"], "confirmed");
    assert_eq!(confirmed["confirmer_ref"], "fednow-ref-99");
    assert!(confirmed["entry_id"].as_u64().unwrap() >= 1);
    assert_eq!(balance(&addr, ALICE, "alice-main", "USD-FEDNOW"), "42.50");

    // The deposit reads back confirmed, and a second confirm is 409.
    let (status, got) = jrequest(&addr, "GET", &format!("/api/v1/deposits/{dep_id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(got["state"], "confirmed");
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/deposits/{dep_id}/confirm"),
        Some(ALICE),
        Some(&json!({ "confirmer_ref": "again" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "deposit_already_confirmed");
    assert_eq!(balance(&addr, ALICE, "alice-main", "USD-FEDNOW"), "42.50");
}

#[test]
fn transfer_moves_and_idempotent_replay() {
    let (addr, _store) = start_server();
    open_account(&addr, ALICE, "alice-main");
    open_account(&addr, BOB, "bob-main");
    fund(&addr, ALICE, "alice-main", "USD-FEDNOW", "100.00");

    let (status, entry) =
        do_transfer(&addr, ALICE, "alice-main", "bob-main", "USD-FEDNOW", "25.00", "pay-2026-001");
    assert_eq!(status, 201, "{entry}");
    assert_eq!(entry["kind"], "Transfer");
    assert_eq!(entry["funds_moved"], "yes");
    let entry_id = entry["journal_entry_id"].as_u64().unwrap();
    assert_eq!(balance(&addr, ALICE, "alice-main", "USD-FEDNOW"), "75.00");
    assert_eq!(balance(&addr, BOB, "bob-main", "USD-FEDNOW"), "25.00");

    // Replay with the same idempotency key: same entry, no double post.
    let (status, replay) =
        do_transfer(&addr, ALICE, "alice-main", "bob-main", "USD-FEDNOW", "25.00", "pay-2026-001");
    assert_eq!(status, 201, "{replay}");
    assert_eq!(replay["journal_entry_id"], entry_id);
    assert_eq!(balance(&addr, ALICE, "alice-main", "USD-FEDNOW"), "75.00");
    assert_eq!(balance(&addr, BOB, "bob-main", "USD-FEDNOW"), "25.00");

    // A different key is a different transfer.
    let (status, second) =
        do_transfer(&addr, ALICE, "alice-main", "bob-main", "USD-FEDNOW", "5.00", "pay-2026-002");
    assert_eq!(status, 201);
    assert_ne!(second["journal_entry_id"].as_u64().unwrap(), entry_id);
    assert_eq!(balance(&addr, BOB, "bob-main", "USD-FEDNOW"), "30.00");
}

#[test]
fn insufficient_funds_error_carries_funds_moved_no() {
    let (addr, _store) = start_server();
    open_account(&addr, ALICE, "alice-main");
    open_account(&addr, BOB, "bob-main");
    fund(&addr, ALICE, "alice-main", "BTC", "1.00000000");

    let (status, body) =
        do_transfer(&addr, ALICE, "alice-main", "bob-main", "BTC", "1.00000001", "too-much-1");
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["code"], "insufficient_funds");
    // The core's funds_moved field, verbatim, at top level and inside
    // the core's Display text.
    assert_eq!(body["funds_moved"], "no");
    assert!(body["error"].as_str().unwrap().contains("funds moved: no"), "{body}");
    assert!(body["error"].as_str().unwrap().contains("insufficient funds"), "{body}");

    // Atomic: nothing moved.
    assert_eq!(balance(&addr, ALICE, "alice-main", "BTC"), "1.00000000");
    assert_eq!(balance(&addr, BOB, "bob-main", "BTC"), "0.00000000");
}

#[test]
fn withdrawal_stops_at_seam_blocked() {
    let (addr, _store) = start_server();
    open_account(&addr, ALICE, "alice-main");
    fund(&addr, ALICE, "alice-main", "BTC", "1.00000000");

    // A malformed destination is the core's typed address error.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/withdrawals",
        Some(ALICE),
        Some(&json!({ "account": "alice-main", "asset": "BTC", "amount": "0.10", "address": "not-an-address" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_address");
    assert_eq!(body["funds_moved"], "no");
    assert_eq!(balance(&addr, ALICE, "alice-main", "BTC"), "1.00000000");

    let (status, w) = jrequest(
        &addr,
        "POST",
        "/api/v1/withdrawals",
        Some(ALICE),
        Some(&json!({ "account": "alice-main", "asset": "BTC", "amount": "0.25", "address": BTC_ADDR })),
    );
    assert_eq!(status, 201, "{w}");
    assert_eq!(w["state"], "SeamBlocked");
    assert!(w["seam_reason"].as_str().unwrap().contains("no BTC rail client"), "{w}");
    assert_eq!(w["destination"], BTC_ADDR);
    assert_eq!(w["rail_reference"], Value::Null);
    let wd_id = w["id"].as_str().unwrap().to_string();
    // Funds left the account into escrow (balance drops), but no
    // external settlement happened or can happen via this service.
    assert_eq!(balance(&addr, ALICE, "alice-main", "BTC"), "0.75000000");

    // There is NO confirmation endpoint in this service.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/withdrawals/{wd_id}/confirm"),
        Some(ALICE),
        Some(&json!({ "confirmer_ref": "anything" })),
    );
    assert_eq!(status, 404);

    // The blocked state is what a read shows, forever.
    let (status, got) = jrequest(&addr, "GET", &format!("/api/v1/withdrawals/{wd_id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(got["state"], "SeamBlocked");
    assert_eq!(got["seam_reason"], w["seam_reason"]);
}

#[test]
fn iso_view_maps_fednow_and_refuses_btc() {
    let (addr, _store) = start_server();
    open_account(&addr, ALICE, "alice-main");
    open_account(&addr, BOB, "bob-main");
    fund(&addr, ALICE, "alice-main", "USD-FEDNOW", "100.00");
    fund(&addr, ALICE, "alice-main", "BTC", "2.00000000");

    let (status, entry) =
        do_transfer(&addr, ALICE, "alice-main", "bob-main", "USD-FEDNOW", "25.00", "iso-fednow-1");
    assert_eq!(status, 201);
    let fed_id = entry["journal_entry_id"].as_u64().unwrap();

    let (status, iso) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/transfers/{fed_id}/iso20022"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200, "{iso}");
    assert_eq!(iso["message_id"], format!("wallet-entry-{fed_id}"));
    assert_eq!(iso["end_to_end_id"], format!("wallet-entry-{fed_id}"));
    assert_eq!(iso["amount"]["currency_code"], "USD");
    assert_eq!(iso["amount"]["scaled_value"], 2500);
    assert_eq!(iso["amount"]["decimals"], 2);
    assert_eq!(iso["rail_hint"], "FedNow");
    assert_eq!(iso["debtor"]["name"], "alice");
    assert_eq!(iso["creditor"]["name"], "bob");
    assert_eq!(iso["debtor_account"]["Other"]["id"], "alice-main");
    assert_eq!(iso["debtor_account"]["Other"]["scheme"], "WALLET");
    assert_eq!(iso["creditor_account"]["Other"]["id"], "bob-main");
    // created_at is an ISO 8601 timestamp derived from the entry.
    assert!(iso["created_at"].as_str().unwrap().ends_with('Z'), "{iso}");

    // BTC has no ISO fiat correspondence: typed 422, error verbatim.
    let (status, entry) =
        do_transfer(&addr, ALICE, "alice-main", "bob-main", "BTC", "0.50000000", "iso-btc-1");
    assert_eq!(status, 201);
    let btc_id = entry["journal_entry_id"].as_u64().unwrap();
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/transfers/{btc_id}/iso20022"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["code"], "unsupported_rail_for_iso");
    assert_eq!(
        body["error"],
        "rail BTC / asset BTC has no ISO 20022 fiat correspondence; mapping refused"
    );
}

#[test]
fn over_precision_amount_rejected() {
    let (addr, _store) = start_server();
    open_account(&addr, ALICE, "alice-main");
    open_account(&addr, BOB, "bob-main");

    // USD-FEDNOW has 2 decimals: 1.001 is over-precision, never rounded.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/deposits",
        Some(ALICE),
        Some(&json!({ "account": "alice-main", "asset": "USD-FEDNOW", "amount": "1.001" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "over_precision");
    assert_eq!(body["funds_moved"], "no");
    // No pending deposit was recorded for the rejected amount.
    let (status, list) = jrequest(&addr, "GET", "/api/v1/deposits", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(list["deposits"].as_array().unwrap().len(), 0);

    // Same on the transfer path (BTC: 9 fractional digits > 8).
    fund(&addr, ALICE, "alice-main", "BTC", "1.00000000");
    let (status, body) =
        do_transfer(&addr, ALICE, "alice-main", "bob-main", "BTC", "0.000000001", "prec-1");
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "over_precision");
    assert_eq!(body["funds_moved"], "no");
    assert_eq!(balance(&addr, ALICE, "alice-main", "BTC"), "1.00000000");
}

#[test]
fn cross_owner_isolation_404() {
    let (addr, _store) = start_server();
    open_account(&addr, ALICE, "alice-main");
    open_account(&addr, BOB, "bob-main");
    let confirmed = fund(&addr, ALICE, "alice-main", "USD-FEDNOW", "50.00");
    let dep_id = confirmed["id"].as_str().unwrap().to_string();
    let (status, entry) =
        do_transfer(&addr, ALICE, "alice-main", "bob-main", "USD-FEDNOW", "10.00", "iso-x-1");
    assert_eq!(status, 201);
    let entry_id = entry["journal_entry_id"].as_u64().unwrap();
    let (status, w) = jrequest(
        &addr,
        "POST",
        "/api/v1/withdrawals",
        Some(ALICE),
        Some(&json!({ "account": "alice-main", "asset": "USD-FEDNOW", "amount": "5.00", "address": "021000021:123456789" })),
    );
    assert_eq!(status, 201, "{w}");
    let wd_id = w["id"].as_str().unwrap().to_string();

    // Bob (and an unauthenticated caller) cannot see or touch any of
    // Alice's wallet state: every route is 404 (401 without a token).
    for (method, path, body) in [
        ("GET", format!("/api/v1/accounts/alice-main"), None),
        ("GET", format!("/api/v1/deposits/{dep_id}"), None),
        ("POST", "/api/v1/deposits".to_string(), Some(json!({ "account": "alice-main", "asset": "USD-FEDNOW", "amount": "1.00" }))),
        ("POST", format!("/api/v1/deposits/{dep_id}/confirm"), Some(json!({ "confirmer_ref": "x" }))),
        ("POST", "/api/v1/transfers".to_string(), Some(json!({ "from": "alice-main", "to": "bob-main", "asset": "USD-FEDNOW", "amount": "1.00", "idempotency_key": "steal-1" }))),
        ("POST", "/api/v1/withdrawals".to_string(), Some(json!({ "account": "alice-main", "asset": "USD-FEDNOW", "amount": "1.00", "address": "021000021:123456789" }))),
        ("GET", format!("/api/v1/withdrawals/{wd_id}"), None),
    ] {
        let (status, resp) = jrequest(&addr, method, &path, Some(BOB), body.as_ref());
        assert_eq!(status, 404, "bob {method} {path}: {resp}");
        let (status, _) = jrequest(&addr, method, &path, None, body.as_ref());
        assert_eq!(status, 401, "anon {method} {path}");
    }
    // The transfer's ISO view: Bob IS the creditor on this entry, so
    // he is a party and may read it; a transfer he is not a party to
    // would be 404. Alice's second transfer to her own second account
    // is invisible to Bob.
    open_account(&addr, ALICE, "alice-savings");
    let (status, entry2) =
        do_transfer(&addr, ALICE, "alice-main", "alice-savings", "USD-FEDNOW", "1.00", "iso-x-2");
    assert_eq!(status, 201);
    let entry2_id = entry2["journal_entry_id"].as_u64().unwrap();
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/transfers/{entry2_id}/iso20022"),
        Some(BOB),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) =
        jrequest(&addr, "GET", &format!("/api/v1/transfers/{entry_id}"), Some(BOB), None);
    assert_eq!(status, 200, "creditor is a party to the first transfer");

    // Alice's balances are exactly as her own operations left them.
    assert_eq!(balance(&addr, ALICE, "alice-main", "USD-FEDNOW"), "34.00");
}
