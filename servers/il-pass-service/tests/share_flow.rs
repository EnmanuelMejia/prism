//! P-7 single-item sharing (Send-style) over real HTTP, in the api_flow
//! style: a real account + vault + encrypted item on the real service,
//! then the share lifecycle — create (Bearer) → fetch (token only, no
//! auth) → exhaustion / expiry / revocation all collapsing to 404. The
//! wrapped blob is opaque to the service; the test asserts it round-trips
//! verbatim and that the raw token never lands in the on-disk store.

use il_crypto::KdfParams;
use il_pass_core::{now_unix, AccountKeys, ItemData, LoginData};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

fn start_server(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-pass-share-test-{}-{}.json",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || il_pass_service::serve(listener, &path_clone));
    (addr, store_path)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_str.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body_str);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    let value: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);
    (status, value)
}

/// Register + log in one account and store one encrypted login item;
/// returns (session token, item id).
fn account_with_item(addr: &str, email: &str) -> (String, String) {
    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "email": email, "enrollment": enrollment })),
    );
    assert_eq!(status, 201);
    let (status, login) = request(
        addr,
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({ "email": email, "auth_token": keys.auth_token_b64() })),
    );
    assert_eq!(status, 200);
    let session = login["session_token"].as_str().unwrap().to_string();

    let (record, vault) = keys.create_vault("Personal").unwrap();
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/vaults",
        Some(&session),
        Some(&serde_json::to_value(&record).unwrap()),
    );
    assert_eq!(status, 201);
    let data = ItemData::Login(LoginData {
        name: "Shared login".into(),
        username: Some("user@example.invalid".into()),
        password: Some("shared-secret-value".into()),
        uris: vec!["https://example.invalid".into()],
        totp_secret: None,
        notes: None,
        custom_fields: vec![],
    });
    let item = vault.encrypt_item(&data).unwrap();
    let item_id = item.id.clone();
    let (status, _) = request(
        addr,
        "POST",
        &format!("/api/v1/vaults/{}/items", record.id),
        Some(&session),
        Some(&serde_json::to_value(&item).unwrap()),
    );
    assert_eq!(status, 201);
    (session, item_id)
}

const WRAPPED: &str = "opaque-recipient-wrapped-key-material";

fn create_share(addr: &str, session: &str, item_id: &str, expires_at: i64, max_views: u32) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/shares",
        Some(session),
        Some(&json!({
            "item_id": item_id,
            "wrapped_blob": WRAPPED,
            "expires_at": expires_at,
            "max_views": max_views,
        })),
    )
}

#[test]
fn share_create_fetch_exhaust_and_revoke() {
    let (addr, store_path) = start_server("lifecycle");
    let (session, item_id) = account_with_item(&addr, "sharer@example.invalid");
    let future = now_unix() + 3600;

    // Unauthenticated create is refused.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/shares",
        None,
        Some(&json!({
            "item_id": item_id, "wrapped_blob": WRAPPED,
            "expires_at": future, "max_views": 2,
        })),
    );
    assert_eq!(status, 401);

    // Sharing an item the account does not own is a 404.
    let (status, _) = create_share(&addr, &session, "no-such-item", future, 2);
    assert_eq!(status, 404);

    // Create: 201 + a capability token.
    let (status, share) = create_share(&addr, &session, &item_id, future, 2);
    assert_eq!(status, 201);
    let token = share["token"].as_str().unwrap().to_string();
    assert_eq!(share["views_remaining"], 2);
    // The raw token is a capability: only its hash may be on disk.
    let disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!disk.contains(&token), "raw share token must never be stored");
    assert!(!disk.contains("shared-secret-value"));

    // Fetch is unauthenticated (the token is the capability) and the
    // wrapped blob comes back verbatim; each fetch consumes a view.
    let (status, got) = request(&addr, "GET", &format!("/api/v1/shares/{token}"), None, None);
    assert_eq!(status, 200);
    assert_eq!(got["item_id"], item_id);
    assert_eq!(got["wrapped_blob"], WRAPPED);
    assert_eq!(got["expires_at"], future);
    assert_eq!(got["views_remaining"], 1);
    let (status, got) = request(&addr, "GET", &format!("/api/v1/shares/{token}"), None, None);
    assert_eq!(status, 200);
    assert_eq!(got["views_remaining"], 0);
    // Exhausted: the third fetch is a 404.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/shares/{token}"), None, None);
    assert_eq!(status, 404);
    // Unknown tokens are the same 404.
    let (status, _) = request(&addr, "GET", "/api/v1/shares/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", None, None);
    assert_eq!(status, 404);

    // Revocation: owner only.
    let (status, share2) = create_share(&addr, &session, &item_id, future, 5);
    assert_eq!(status, 201);
    let token2 = share2["token"].as_str().unwrap().to_string();
    // No session at all → 401.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/shares/{token2}"), None, None);
    assert_eq!(status, 401);
    // A different account's session → 404, and the share still works.
    let (other_session, _other_item) = account_with_item(&addr, "other@example.invalid");
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/shares/{token2}"), Some(&other_session), None);
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/shares/{token2}"), None, None);
    assert_eq!(status, 200);
    // The owner revokes; subsequent fetches are 404.
    let (status, body) = request(&addr, "DELETE", &format!("/api/v1/shares/{token2}"), Some(&session), None);
    assert_eq!(status, 200);
    assert_eq!(body["revoked"], true);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/shares/{token2}"), None, None);
    assert_eq!(status, 404);

    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn expired_share_is_404() {
    let (addr, store_path) = start_server("expired");
    let (session, item_id) = account_with_item(&addr, "expiry@example.invalid");
    // Inject a share whose expiry is already in the past.
    let (status, share) = create_share(&addr, &session, &item_id, now_unix() - 60, 5);
    assert_eq!(status, 201);
    let token = share["token"].as_str().unwrap().to_string();
    let (status, _) = request(&addr, "GET", &format!("/api/v1/shares/{token}"), None, None);
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store_path);
}
