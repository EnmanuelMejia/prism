//! P-11 end-to-end: hide-my-email aliases inside Pass, over real
//! HTTP against BOTH real services. The Pass service delegates
//! generation to the real `il-alias-service` (started in-process,
//! called over its HTTP API — no alias logic is re-implemented in
//! Pass), stores only the binding on the login item's record, and
//! propagates the alias service's typed errors.
//!
//! Auth mirrors the production suite pattern: both services honor
//! suite sessions through auth introspection, so the tests run a
//! minimal introspection double (token -> identity) and present
//! the same suite token to both services; the Pass service forwards
//! it verbatim when it delegates. A Pass-native session is NOT an
//! alias-service credential — that seam is tested as such.
//!
//! No mail is sent, received or forwarded anywhere in this file:
//! aliases are data records, and every binding carries the
//! `mail_forwarding: "not_wired_resolver_seam_only"` stamp.

use il_alias_service::{AliasConfig, ServiceAuth};
use il_crypto::KdfParams;
use il_pass_core::{AccountKeys, ItemData, LoginData, NoteData};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::OnceLock;

const SUITE_ALICE: &str = "suite-alice";
const SUITE_BOB: &str = "suite-bob";
const ALICE_EMAIL: &str = "alice@example.com";
const BOB_EMAIL: &str = "bob@example.com";

// ---------------------------------------------------------------------------
// Suite introspection double: the seam both services already speak.
// ---------------------------------------------------------------------------

fn introspect_url() -> String {
    static URL: OnceLock<String> = OnceLock::new();
    URL.get_or_init(|| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if let Ok(mut stream) = stream {
                    std::thread::spawn(move || {
                        let mut buf: Vec<u8> = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let header_end = loop {
                            if let Some(pos) = buf
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                            {
                                break pos + 4;
                            }
                            match stream.read(&mut chunk) {
                                Ok(0) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                Err(_) => return,
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                        let content_length: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse().ok())
                            })
                            .unwrap_or(0);
                        let mut body = buf[header_end..].to_vec();
                        while body.len() < content_length {
                            match stream.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => body.extend_from_slice(&chunk[..n]),
                                Err(_) => break,
                            }
                        }
                        body.truncate(content_length);
                        let body_text = String::from_utf8_lossy(&body).into_owned();
                        let token = body_text
                            .split("\"token\"")
                            .nth(1)
                            .and_then(|rest| rest.split('"').nth(1))
                            .unwrap_or("")
                            .to_string();
                        let identity = match token.as_str() {
                            SUITE_ALICE => Some(ALICE_EMAIL),
                            SUITE_BOB => Some(BOB_EMAIL),
                            _ => None,
                        };
                        let payload = match identity {
                            Some(id) => json!({ "active": true, "identity_id": id }),
                            None => json!({ "active": false }),
                        }
                        .to_string();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                            payload.len()
                        );
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                    });
                }
            }
        });
        let url = format!("http://{addr}/api/v1/introspect");
        std::env::set_var("IL_AUTH_INTROSPECT_URL", &url);
        url
    })
    .clone()
}

// ---------------------------------------------------------------------------
// Server fixtures
// ---------------------------------------------------------------------------

fn fresh_store(tag: &str) -> PathBuf {
    let store_path = std::env::temp_dir().join(format!(
        "il-pass-alias-{tag}-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    store_path
}

fn start_alias_service() -> String {
    let url = introspect_url();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = fresh_store("alias");
    let config = AliasConfig {
        auth: ServiceAuth::new(&[], Some(url)),
        alias_domain: "alias.interstitiumlabs.dev".to_string(),
    };
    std::thread::spawn(move || il_alias_service::serve(listener, &store_path, config));
    addr
}

fn start_pass_service(alias_addr: Option<&str>) -> String {
    let _ = introspect_url();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = fresh_store("pass");
    let alias_url = alias_addr.map(|a| format!("http://{a}"));
    std::thread::spawn(move || {
        il_pass_service::serve_with_alias_service(listener, &store_path, alias_url)
    });
    addr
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
    (status, serde_json::from_str(body_text).unwrap_or(Value::Null))
}

/// Register a Pass account linked to the suite identity of the same
/// email, create a vault, and store one encrypted login item (plus,
/// on request, one note item). Returns (auth_token_b64, item_id,
/// note_item_id).
fn account_with_login(addr: &str, email: &str, suite_token: &str) -> (String, String, String) {
    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({
            "email": email,
            "enrollment": enrollment,
            "identity_id": email,
        })),
    );
    assert_eq!(status, 201, "register: {body}");
    let (record, vault) = keys.create_vault("Personal").unwrap();
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/vaults",
        Some(suite_token),
        Some(&serde_json::to_value(&record).unwrap()),
    );
    assert_eq!(status, 201, "create vault: {body}");
    let login = ItemData::Login(LoginData {
        name: "Example".into(),
        username: Some(email.into()),
        password: Some("s3cret-test-value".into()),
        uris: vec!["https://example.invalid".into()],
        totp_secret: None,
        notes: None,
        custom_fields: vec![],
    });
    let item = vault.encrypt_item(&login).unwrap();
    let item_id = item.id.clone();
    let (status, body) = request(
        addr,
        "POST",
        &format!("/api/v1/vaults/{}/items", record.id),
        Some(suite_token),
        Some(&serde_json::to_value(&item).unwrap()),
    );
    assert_eq!(status, 201, "create login item: {body}");
    let note = ItemData::SecureNote(NoteData {
        name: "A note".into(),
        text: "not a login".into(),
    });
    let note_item = vault.encrypt_item(&note).unwrap();
    let note_id = note_item.id.clone();
    let (status, body) = request(
        addr,
        "POST",
        &format!("/api/v1/vaults/{}/items", record.id),
        Some(suite_token),
        Some(&serde_json::to_value(&note_item).unwrap()),
    );
    assert_eq!(status, 201, "create note item: {body}");
    (keys.auth_token_b64(), item_id, note_id)
}

fn create_alias_via_pass(pass: &str, item_id: &str, body: Value) -> (u16, Value) {
    request(
        pass,
        "POST",
        &format!("/api/v1/items/{item_id}/aliases"),
        Some(SUITE_ALICE),
        Some(&body),
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn alias_created_through_pass_is_bound_and_delegated() {
    let alias_addr = start_alias_service();
    let pass = start_pass_service(Some(&alias_addr));
    let (_auth, item_id, _note) = account_with_login(&pass, ALICE_EMAIL, SUITE_ALICE);

    // Create while creating/editing the login: no target supplied,
    // so the alias forwards to the account's own email.
    let (status, binding) = create_alias_via_pass(&pass, &item_id, json!({}));
    assert_eq!(status, 201, "create alias via pass: {binding}");
    assert_eq!(binding["item_id"], item_id);
    assert_eq!(binding["kind"], "hide_my_email");
    assert_eq!(binding["alias_state"], "active");
    assert_eq!(binding["bound"], true);
    assert_eq!(binding["target"], ALICE_EMAIL);
    assert_eq!(
        binding["mail_forwarding"], "not_wired_resolver_seam_only",
        "the honest seam stamp rides every binding"
    );
    let address = binding["alias_address"].as_str().unwrap().to_string();
    let alias_id = binding["alias_id"].as_str().unwrap().to_string();

    // Generation was delegated: the address follows the alias
    // core's rules — a 12-char lowercase-hex local part (the alias
    // service's generated form) on the alias service's domain.
    let (local, domain) = address.split_once('@').unwrap();
    assert_eq!(domain, "alias.interstitiumlabs.dev");
    assert_eq!(local.len(), 12, "generated local part: {local}");
    assert!(local.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // The alias really lives in the alias service's registry, under
    // the same id/address — Pass did not mint a local copy.
    let (status, list) = request(&alias_addr, "GET", "/api/v1/aliases", Some(SUITE_ALICE), None);
    assert_eq!(status, 200);
    let aliases = list["aliases"].as_array().unwrap();
    assert_eq!(aliases.len(), 1);
    assert_eq!(aliases[0]["id"], alias_id);
    assert_eq!(aliases[0]["address"], address);
    assert_eq!(aliases[0]["target"], ALICE_EMAIL);
    assert_eq!(aliases[0]["forward_count"], 0);

    // Listing the login's aliases returns the binding, and sync
    // carries it with the account's items.
    let (status, rows) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{item_id}/aliases"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["alias_id"], alias_id);
    let (status, sync) = request(&pass, "GET", "/api/v1/sync", Some(SUITE_ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(sync["item_aliases"].as_array().unwrap().len(), 1);
    assert_eq!(sync["item_aliases"][0]["alias_address"], address);
}

#[test]
fn listing_is_user_scoped_and_auth_required() {
    let alias_addr = start_alias_service();
    let pass = start_pass_service(Some(&alias_addr));
    let (_a, alice_item, _n) = account_with_login(&pass, ALICE_EMAIL, SUITE_ALICE);
    let (_b, bob_item, _n2) = account_with_login(&pass, BOB_EMAIL, SUITE_BOB);

    let (status, _) = create_alias_via_pass(&pass, &alice_item, json!({}));
    assert_eq!(status, 201);
    let (status, _) = create_alias_via_pass(&pass, &alice_item, json!({}));
    assert_eq!(status, 201);

    let (status, rows) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{alice_item}/aliases"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rows.as_array().unwrap().len(), 2);

    // Bob cannot see Alice's item's aliases: the item is a 404 to
    // him, exactly as on the other item endpoints.
    let (status, body) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{alice_item}/aliases"),
        Some(SUITE_BOB),
        None,
    );
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["code"], "not_found");
    // Nor create one on it.
    let (status, body) = request(
        &pass,
        "POST",
        &format!("/api/v1/items/{alice_item}/aliases"),
        Some(SUITE_BOB),
        Some(&json!({})),
    );
    assert_eq!(status, 404, "{body}");
    // Bob's own login has none.
    let (status, rows) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{bob_item}/aliases"),
        Some(SUITE_BOB),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rows.as_array().unwrap().len(), 0);
    // Unauthenticated is refused.
    let (status, _) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{alice_item}/aliases"),
        None,
        None,
    );
    assert_eq!(status, 401);
}

#[test]
fn alias_service_rules_are_propagated_not_reimplemented() {
    let alias_addr = start_alias_service();
    let pass = start_pass_service(Some(&alias_addr));
    let (_a, item_id, note_id) = account_with_login(&pass, ALICE_EMAIL, SUITE_ALICE);

    // Explicit local part lands verbatim on the alias domain.
    let (status, binding) = create_alias_via_pass(
        &pass,
        &item_id,
        json!({ "local_part": "receipts", "label": "shopping" }),
    );
    assert_eq!(status, 201, "{binding}");
    assert_eq!(binding["alias_address"], "receipts@alias.interstitiumlabs.dev");
    assert_eq!(binding["label"], "shopping");

    // The alias service's collision rule fires (409 address_in_use),
    // propagated unchanged — and no second binding is stored.
    let (status, body) = create_alias_via_pass(
        &pass,
        &item_id,
        json!({ "local_part": "receipts" }),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "address_in_use");
    let (status, rows) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{item_id}/aliases"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rows.as_array().unwrap().len(), 1);

    // Target rules are the alias service's too: an address owned by
    // nobody is 400 target_not_owned; another account's address is
    // 403 cross_account_target. Neither stores a binding.
    let (status, body) = create_alias_via_pass(
        &pass,
        &item_id,
        json!({ "target": "ghost@nowhere.example.com" }),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "target_not_owned");
    // Once Bob's address is on record in the alias service (he
    // registers it as one of his own addresses), Alice targeting it
    // is the cross-account case: 403 cross_account_target.
    let (status, body) = request(
        &alias_addr,
        "POST",
        "/api/v1/addresses",
        Some(SUITE_BOB),
        Some(&json!({ "address": BOB_EMAIL })),
    );
    assert_eq!(status, 201, "{body}");
    let (status, body) =
        create_alias_via_pass(&pass, &item_id, json!({ "target": BOB_EMAIL }));
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "cross_account_target");

    // Aliases bind to LOGIN items only: the note item is refused
    // before any delegation happens (the alias registry still holds
    // exactly the one alias).
    let (status, body) = create_alias_via_pass(&pass, &note_id, json!({}));
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "item_not_login");
    let (status, list) = request(&alias_addr, "GET", "/api/v1/aliases", Some(SUITE_ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(list["aliases"].as_array().unwrap().len(), 1);
}

#[test]
fn unbind_is_pass_side_only_and_revoke_tombstones_in_alias_service() {
    let alias_addr = start_alias_service();
    let pass = start_pass_service(Some(&alias_addr));
    let (_a, item_id, _n) = account_with_login(&pass, ALICE_EMAIL, SUITE_ALICE);
    let (status, binding) = create_alias_via_pass(&pass, &item_id, json!({}));
    assert_eq!(status, 201);
    let alias_id = binding["alias_id"].as_str().unwrap().to_string();
    let address = binding["alias_address"].as_str().unwrap().to_string();

    // Unbind: the binding detaches; the alias itself is untouched.
    let (status, row) = request(
        &pass,
        "POST",
        &format!("/api/v1/items/{item_id}/aliases/{alias_id}/unbind"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200, "{row}");
    assert_eq!(row["bound"], false);
    assert_eq!(row["alias_state"], "active");
    let (status, rows) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{item_id}/aliases"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rows.as_array().unwrap().len(), 0);
    let (status, rows) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{item_id}/aliases?include_unbound=true"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rows.as_array().unwrap().len(), 1);
    let (status, got) = request(
        &alias_addr,
        "GET",
        &format!("/api/v1/aliases/{alias_id}"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(got["state"], "active", "unbind must not touch the alias record");

    // Revoke: the alias is tombstoned in the alias service and the
    // binding lands deleted + unbound.
    let (status, row) = request(
        &pass,
        "DELETE",
        &format!("/api/v1/items/{item_id}/aliases/{alias_id}"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200, "{row}");
    assert_eq!(row["bound"], false);
    assert_eq!(row["alias_state"], "deleted");
    let (status, got) = request(
        &alias_addr,
        "GET",
        &format!("/api/v1/aliases/{alias_id}"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(got["state"], "deleted");
    // The alias service's resolver now answers alias_deleted for the
    // address (its decision seam — still no mail anywhere).
    let encoded = address.replace('@', "%40");
    let (status, res) = request(
        &alias_addr,
        "GET",
        &format!("/api/v1/resolve?address={encoded}"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(res["reason"], "alias_deleted");
    // A second revoke finds no live binding.
    let (status, _) = request(
        &pass,
        "DELETE",
        &format!("/api/v1/items/{item_id}/aliases/{alias_id}"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn unconfigured_alias_service_refuses_honestly() {
    let pass = start_pass_service(None);
    let (_a, item_id, _n) = account_with_login(&pass, ALICE_EMAIL, SUITE_ALICE);
    let (status, body) = create_alias_via_pass(&pass, &item_id, json!({}));
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "alias_service_not_configured");
    // Nothing was stored locally in place of a real alias.
    let (status, rows) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{item_id}/aliases?include_unbound=true"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rows.as_array().unwrap().len(), 0);
}

#[test]
fn pass_native_session_is_not_an_alias_service_credential() {
    let alias_addr = start_alias_service();
    let pass = start_pass_service(Some(&alias_addr));
    let (auth_token, item_id, _n) = account_with_login(&pass, ALICE_EMAIL, SUITE_ALICE);
    // A Pass-native login works fine against Pass itself…
    let (status, login) = request(
        &pass,
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({ "email": ALICE_EMAIL, "auth_token": auth_token })),
    );
    assert_eq!(status, 200, "{login}");
    let session = login["session_token"].as_str().unwrap().to_string();
    // …but the alias service does not know that token, so delegation
    // is refused there (401, propagated) and nothing is bound. The
    // P-11 flow rides suite sessions; it never invents a local alias.
    let (status, body) = request(
        &pass,
        "POST",
        &format!("/api/v1/items/{item_id}/aliases"),
        Some(&session),
        Some(&json!({})),
    );
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["code"], "unauthorized");
    let (status, rows) = request(
        &pass,
        "GET",
        &format!("/api/v1/items/{item_id}/aliases?include_unbound=true"),
        Some(SUITE_ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rows.as_array().unwrap().len(), 0);
}
