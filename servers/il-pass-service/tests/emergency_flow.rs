//! P-12 emergency access over real HTTP: designation → request →
//! pending (403) → approve (immediate, scoped token) → scoped read →
//! revoke (dead); deny permanence; wait-period auto-activation with a
//! zero-day wait; takeover vs view-only scope on the read path; and
//! isolation for a third account. The wrap blob is opaque to the
//! service and must round-trip verbatim; everything the grant reads is
//! ciphertext.

use il_crypto::KdfParams;
use il_pass_core::{AccountKeys, ItemData, LoginData};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

fn start_server(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-pass-emergency-test-{}-{}.json",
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

/// Register + log in; returns (account_id, session token).
fn account(addr: &str, email: &str) -> (String, String) {
    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "email": email, "enrollment": enrollment })),
    );
    assert_eq!(status, 201);
    let account_id = body["account_id"].as_str().unwrap().to_string();
    let (status, login) = request(
        addr,
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({ "email": email, "auth_token": keys.auth_token_b64() })),
    );
    assert_eq!(status, 200);
    (
        account_id,
        login["session_token"].as_str().unwrap().to_string(),
    )
}

/// An owner account with one vault holding one encrypted login item.
fn owner_with_vault(addr: &str, email: &str) -> (String, String) {
    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "email": email, "enrollment": enrollment })),
    );
    assert_eq!(status, 201);
    let account_id = body["account_id"].as_str().unwrap().to_string();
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
    let item = vault
        .encrypt_item(&ItemData::Login(LoginData {
            name: "Example".into(),
            username: Some("owner@example.invalid".into()),
            password: Some("emergency-secret-value".into()),
            uris: vec!["https://example.invalid".into()],
            totp_secret: None,
            notes: None,
            custom_fields: vec![],
        }))
        .unwrap();
    let (status, _) = request(
        addr,
        "POST",
        &format!("/api/v1/vaults/{}/items", record.id),
        Some(&session),
        Some(&serde_json::to_value(&item).unwrap()),
    );
    assert_eq!(status, 201);
    (account_id, session)
}

const WRAP: &str = "opaque-owner-wrapped-vault-key-for-contact";

fn designate(
    addr: &str,
    owner_session: &str,
    contact_id: &str,
    wait_days: u32,
    scope: &str,
) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/emergency/contacts",
        Some(owner_session),
        Some(&json!({
            "contact_account_id": contact_id,
            "wait_days": wait_days,
            "scope": scope,
            "wrap_blob": WRAP,
        })),
    )
}

fn create_request(addr: &str, contact_session: &str, owner_id: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        "/api/v1/emergency/requests",
        Some(contact_session),
        Some(&json!({ "owner_account_id": owner_id })),
    )
}

fn read_grant(addr: &str, token: &str, request_id: &str) -> (u16, Value) {
    request(
        addr,
        "GET",
        &format!("/api/v1/emergency/grants/{request_id}/vaults"),
        Some(token),
        None,
    )
}

fn audit_events(addr: &str, owner_session: &str) -> Vec<String> {
    let (status, audit) = request(
        addr,
        "GET",
        "/api/v1/emergency/audit",
        Some(owner_session),
        None,
    );
    assert_eq!(status, 200);
    audit
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn emergency_full_lifecycle() {
    let (addr, store_path) = start_server("lifecycle");
    let (owner_id, owner) = owner_with_vault(&addr, "owner@example.invalid");
    let (contact_id, contact) = account(&addr, "contact@example.invalid");
    let (_stranger_id, stranger) = account(&addr, "stranger@example.invalid");

    // Designation: 7-day wait, view-only.
    let (status, body) = designate(&addr, &owner, &contact_id, 7, "view_only");
    assert_eq!(status, 201);
    assert_eq!(body["scope"], "view_only");
    // Designating a nonexistent contact is a 404; self-designation a 400.
    let (status, _) = designate(&addr, &owner, "no-such-account", 7, "view_only");
    assert_eq!(status, 404);
    let (status, _) = designate(&addr, &owner, &owner_id, 7, "view_only");
    assert_eq!(status, 400);

    // Isolation: a third account can neither request nor (later) read.
    let (status, _) = create_request(&addr, &stranger, &owner_id);
    assert_eq!(status, 403);

    // The designated contact requests; the grant is pending.
    let (status, req) = create_request(&addr, &contact, &owner_id);
    assert_eq!(status, 201);
    assert_eq!(req["status"], "pending");
    let request_id = req["id"].as_str().unwrap().to_string();
    // A duplicate live request conflicts.
    let (status, _) = create_request(&addr, &contact, &owner_id);
    assert_eq!(status, 409);

    // Before activation the read path is 403/pending — for the contact,
    // and a fortiori for the stranger.
    let (status, body) = read_grant(&addr, &contact, &request_id);
    assert_eq!(status, 403);
    assert_eq!(body["status"], "pending");
    let (status, _) = read_grant(&addr, &stranger, &request_id);
    assert_eq!(status, 403);
    // The contact cannot mint an access token while pending either.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/emergency/requests/{request_id}/access-token"),
        Some(&contact),
        None,
    );
    assert_eq!(status, 403);
    assert_eq!(body["status"], "pending");

    // Only the owner can approve: contact and stranger get 404.
    for session in [&contact, &stranger] {
        let (status, _) = request(
            &addr,
            "POST",
            &format!("/api/v1/emergency/requests/{request_id}/approve"),
            Some(session),
            None,
        );
        assert_eq!(status, 404);
    }

    // Owner approval activates immediately (no 7-day wait) and returns
    // the scoped grant access token.
    let (status, approved) = request(
        &addr,
        "POST",
        &format!("/api/v1/emergency/requests/{request_id}/approve"),
        Some(&owner),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(approved["status"], "active");
    let grant_token = approved["access_token"].as_str().unwrap().to_string();
    // Neither token (grant or session) is stored raw on disk.
    let disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!disk.contains(&grant_token));
    assert!(!disk.contains("emergency-secret-value"));

    // Read with the grant token: view-only scope → vault records + the
    // wrap slot verbatim, and NO item ciphertexts.
    let (status, grant) = read_grant(&addr, &grant_token, &request_id);
    assert_eq!(status, 200);
    assert_eq!(grant["scope"], "view_only");
    assert_eq!(grant["wrap_blob"], WRAP);
    assert_eq!(grant["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(grant["items"].as_array().unwrap().len(), 0);
    // The contact's own session also reads; the stranger still cannot.
    let (status, _) = read_grant(&addr, &contact, &request_id);
    assert_eq!(status, 200);
    let (status, _) = read_grant(&addr, &stranger, &request_id);
    assert_eq!(status, 403);

    // Revoke mid-grant: the grant dies immediately for both token and
    // session.
    let (status, revoked) = request(
        &addr,
        "POST",
        &format!("/api/v1/emergency/requests/{request_id}/revoke"),
        Some(&owner),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(revoked["status"], "revoked");
    let (status, _) = read_grant(&addr, &grant_token, &request_id);
    assert_eq!(status, 403);
    let (status, _) = read_grant(&addr, &contact, &request_id);
    assert_eq!(status, 403);

    // The audit list records the whole lifecycle in order.
    let events = audit_events(&addr, &owner);
    assert_eq!(
        events,
        vec![
            "contact_designated",
            "access_requested",
            "approved",
            "revoked"
        ]
    );

    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn deny_is_permanent_and_zero_wait_takeover_reads_items() {
    let (addr, store_path) = start_server("deny-takeover");
    let (owner_id, owner) = owner_with_vault(&addr, "owner2@example.invalid");
    let (contact_id, contact) = account(&addr, "contact2@example.invalid");

    // Deny path: request → owner denies → the request can never
    // activate, be approved, or be read.
    let (status, _) = designate(&addr, &owner, &contact_id, 0, "takeover");
    assert_eq!(status, 201);
    let (status, req) = create_request(&addr, &contact, &owner_id);
    assert_eq!(status, 201);
    // A zero-day wait auto-activates at request time (also proving the
    // wait machinery over HTTP); deny no longer applies to an active
    // grant, so revoke first, then re-request and deny while pending
    // under a fresh 7-day designation.
    let first_id = req["id"].as_str().unwrap().to_string();
    assert_eq!(req["status"], "active");
    // Takeover scope: the active grant reads item ciphertexts too.
    let (status, grant) = read_grant(&addr, &contact, &first_id);
    assert_eq!(status, 200);
    assert_eq!(grant["scope"], "takeover");
    assert_eq!(grant["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(grant["items"].as_array().unwrap().len(), 1);
    assert!(!grant["items"][0]["ciphertext"]
        .as_str()
        .unwrap()
        .contains("emergency-secret-value"));
    // The contact can mint a grant token for an auto-activated grant,
    // and that token reads as well.
    let (status, minted) = request(
        &addr,
        "POST",
        &format!("/api/v1/emergency/requests/{first_id}/access-token"),
        Some(&contact),
        None,
    );
    assert_eq!(status, 200);
    let token = minted["access_token"].as_str().unwrap().to_string();
    let (status, _) = read_grant(&addr, &token, &first_id);
    assert_eq!(status, 200);

    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/emergency/requests/{first_id}/revoke"),
        Some(&owner),
        None,
    );
    assert_eq!(status, 200);

    // Fresh designation with a real wait; the new request is pending,
    // the owner denies it, and it stays dead.
    let (status, _) = designate(&addr, &owner, &contact_id, 7, "view_only");
    assert_eq!(status, 201);
    let (status, req2) = create_request(&addr, &contact, &owner_id);
    assert_eq!(status, 201);
    assert_eq!(req2["status"], "pending");
    let second_id = req2["id"].as_str().unwrap().to_string();
    let (status, denied) = request(
        &addr,
        "POST",
        &format!("/api/v1/emergency/requests/{second_id}/deny"),
        Some(&owner),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(denied["status"], "denied");
    // Approve after deny conflicts; the read path stays 403; a token
    // can never be minted for it.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/emergency/requests/{second_id}/approve"),
        Some(&owner),
        None,
    );
    assert_eq!(status, 409);
    let (status, _) = read_grant(&addr, &contact, &second_id);
    assert_eq!(status, 403);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/emergency/requests/{second_id}/access-token"),
        Some(&contact),
        None,
    );
    assert_eq!(status, 403);

    let events = audit_events(&addr, &owner);
    assert!(
        events.contains(&"auto_activated".to_string()),
        "audit: {events:?}"
    );
    assert!(events.contains(&"denied".to_string()), "audit: {events:?}");
    assert!(
        events.contains(&"grant_token_issued".to_string()),
        "audit: {events:?}"
    );

    let _ = std::fs::remove_file(&store_path);
}
