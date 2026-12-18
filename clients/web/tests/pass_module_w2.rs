//! Wave 2 wiring exercise for the Pass screen-layer logic in
//! `il-web-client` ([`PassModule`]): Proton import (P-14), vault health
//! (P-9), single-item sharing (P-7), and passkey items (P-3).
//!
//! Harness follows `pass_module_flow.rs`: real `il-pass-service`
//! instances on ephemeral ports for the service-backed flows. The import
//! happy path instead runs against an in-test fake HTTP server that
//! captures every transported body, so the test can assert the fixture
//! password never appears in any payload that leaves the client; the
//! encrypted-export test runs against a counting listener and asserts
//! zero transport calls.

use il_crypto::KdfParams;
use il_pass_core::import::ImportError;
use il_pass_core::{
    AccountKeys, ItemData, ItemKind, LoginData,
};
use il_web_client::{PassModule, PassModuleClient, WebClientError};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static STORE_SEQ: AtomicUsize = AtomicUsize::new(0);

fn start_pass() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seq = STORE_SEQ.fetch_add(1, Ordering::SeqCst);
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-pass-w2-test-{}-{}.json",
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_file(&store_path);
    std::thread::spawn(move || il_pass_service::serve(listener, &store_path));
    addr
}

/// Register + Pass-native login + one "Personal" vault, and return a
/// synced [`PassModule`] plus the vault id.
fn setup_module() -> (String, PassModule, String) {
    let pass_addr = start_pass();
    let base = format!("http://{pass_addr}");
    let client = PassModuleClient::new(base.clone());

    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    client
        .register("owner@example.invalid", &enrollment, None)
        .unwrap();
    let login = client.login("owner@example.invalid", &keys).unwrap();
    let session = login["session_token"].as_str().unwrap().to_string();
    let unlocked = AccountKeys::unlock(
        "correct horse battery staple",
        login["kdf_salt"].as_str().unwrap(),
        serde_json::from_value(login["kdf_params"].clone()).unwrap(),
        login["protected_account_key"].as_str().unwrap(),
    )
    .unwrap();

    // Create the vault through the account keys and a raw client handle
    // (PassModuleClient is a cheap base-URL handle; the session is the
    // credential), then let the module pick it up via sync — the screen
    // flow.
    let (record, _vault) = keys.create_vault("Personal").unwrap();
    let vault_id = record.id.clone();
    PassModuleClient::new(base.clone())
        .create_vault(&session, &record)
        .unwrap();

    let mut module = PassModule::new(client, session, unlocked);
    module.sync().unwrap();
    assert_eq!(module.vaults().len(), 1);
    (base, module, vault_id)
}

fn login_data(name: &str, password: Option<&str>, totp: bool) -> ItemData {
    ItemData::Login(LoginData {
        name: name.into(),
        username: Some("owner@example.invalid".into()),
        password: password.map(|p| p.to_string()),
        uris: vec!["https://example.invalid".into()],
        totp_secret: if totp {
            Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into())
        } else {
            None
        },
        notes: None,
        custom_fields: vec![],
    })
}

// ---------------------------------------------------------------------------
// P-9 health view
// ---------------------------------------------------------------------------

#[test]
fn health_view_matches_core_rules_on_fixture_vault() {
    let (_base, mut module, vault_id) = setup_module();
    module.add_item(&vault_id, &login_data("weak", Some("short"), true)).unwrap();
    module
        .add_item(&vault_id, &login_data("reuse-a", Some("Str0ngPassword!x"), true))
        .unwrap();
    module
        .add_item(&vault_id, &login_data("reuse-b", Some("Str0ngPassword!x"), true))
        .unwrap();
    module
        .add_item(&vault_id, &login_data("no-totp", Some("An0therStrongPw"), false))
        .unwrap();

    let now = il_pass_core::now_unix();
    let report = module.health(now).unwrap();
    assert_eq!(report.total_items, 4);
    assert_eq!(report.login_items, 4);
    assert_eq!(report.weak_passwords, 1);
    assert_eq!(report.reused_passwords, 2);
    assert_eq!(report.missing_totp, 1);
    assert_eq!(report.old_passwords, 0);
    assert_eq!(report.total_issues(), 4);
    assert!(!report.breach_check_performed);

    // The view is exactly the core report over the module's decrypted
    // items — and carries no password material.
    let expected = il_pass_core::health_report(&module.decrypt_items().unwrap(), now);
    assert_eq!(report, expected);
    let debug = format!("{report:?}");
    for pw in ["short", "Str0ngPassword!x", "An0therStrongPw"] {
        assert!(!debug.contains(pw), "health report leaked a password: {debug}");
    }
}

// ---------------------------------------------------------------------------
// P-3 passkey items
// ---------------------------------------------------------------------------

#[test]
fn passkey_add_then_list_shows_item_kind() {
    let (base, mut module, vault_id) = setup_module();
    let stored = module
        .add_passkey(
            &vault_id,
            "Example passkey",
            "example.invalid",
            b"user-handle-1",
            b"credential-id-1",
            &[0xa5, 0x01, 0x02, 0x03, 0x26],
            &[7u8; 32],
            3,
        )
        .unwrap();
    assert_eq!(stored.kind, ItemKind::Passkey);

    // List (the module cache) shows the item with the Passkey kind, and
    // the stored ciphertext leaks nothing readable.
    let listed = module
        .items()
        .iter()
        .find(|i| i.id == stored.id)
        .expect("passkey item listed");
    assert_eq!(listed.kind, ItemKind::Passkey);
    assert!(!listed.ciphertext.contains("credential-id-1"));

    // Decryption through the module shows the full passkey payload.
    let items = module.decrypt_items().unwrap();
    let passkey = items
        .iter()
        .find_map(|i| il_pass_core::passkey::data(&i.data))
        .expect("a passkey payload decrypts");
    assert_eq!(passkey.rp_id, "example.invalid");
    assert_eq!(passkey.credential_id, b"credential-id-1");
    assert_eq!(passkey.sign_count, 3);

    // And it survives a fresh sync from the server.
    let _ = base;
    module.sync().unwrap();
    assert!(module.items().iter().any(|i| i.id == stored.id && i.kind == ItemKind::Passkey));
}

// ---------------------------------------------------------------------------
// P-7 sharing: create -> open round trip, wrong key fails
// ---------------------------------------------------------------------------

#[test]
fn share_create_open_round_trip_and_wrong_key_fails() {
    let (base, mut module, vault_id) = setup_module();
    let original = login_data("Shared login", Some("Sh4redStrongPw!"), true);
    let stored = module.add_item(&vault_id, &original).unwrap();

    let now = il_pass_core::now_unix();
    let share = module.create_share(&stored.id, 3600, 3, now).unwrap();
    assert_eq!(share.item_id, stored.id);
    assert_eq!(share.expires_at, now + 3600);
    assert!(!share.token.is_empty());
    assert!(!share.share_key_b64.is_empty());

    // Recipient path: a bare client with NO session opens the share with
    // token + out-of-band share key alone. (View 1 of 3.)
    let recipient = PassModuleClient::new(base);
    let opened = recipient.open_share(&share.token, &share.share_key_b64).unwrap();
    assert_eq!(opened, original);

    // Wrong key: the fetch succeeds (token is the capability) but the
    // AEAD open fails. (View 2 of 3.)
    let wrong_key = il_crypto::generate_key();
    let wrong_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        &*wrong_key,
    );
    assert!(recipient.open_share(&share.token, &wrong_b64).is_err());

    // The module's own open_share agrees. (View 3 of 3.)
    let opened2 = module.open_share(&share.token, &share.share_key_b64).unwrap();
    assert_eq!(opened2, original);

    // Views exhausted: a fourth fetch is a 404 from the service.
    assert!(recipient.open_share(&share.token, &share.share_key_b64).is_err());
}

// ---------------------------------------------------------------------------
// P-14 import — fake HTTP server capturing transported payloads
// ---------------------------------------------------------------------------

struct FakePassServer {
    addr: String,
    captured_bodies: Arc<Mutex<Vec<String>>>,
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String, String)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?.to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    Some((method, path, String::from_utf8_lossy(&body).into_owned()))
}

fn write_http_json(stream: &mut std::net::TcpStream, status: u16, body: &str) {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

/// A fake of the two pass-service endpoints the import flow touches:
/// `GET /api/v1/sync` (empty account) and `POST /api/v1/import` (echoes
/// the bundle's report back, like the real service). Every request body
/// is captured for payload assertions.
fn start_fake_pass() -> FakePassServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let captured_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let request_count = Arc::new(AtomicUsize::new(0));
    let captured = Arc::clone(&captured_bodies);
    let count = Arc::clone(&request_count);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            count.fetch_add(1, Ordering::SeqCst);
            let Some((method, path, body)) = read_http_request(&mut stream) else {
                continue;
            };
            if !body.is_empty() {
                captured.lock().unwrap().push(body.clone());
            }
            match (method.as_str(), path.as_str()) {
                ("GET", "/api/v1/sync") => {
                    write_http_json(&mut stream, 200, r#"{"vaults":[],"items":[]}"#);
                }
                ("POST", "/api/v1/import") => {
                    let value: serde_json::Value =
                        serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                    write_http_json(&mut stream, 200, &value["report"].to_string());
                }
                _ => write_http_json(&mut stream, 404, r#"{"error":"not found"}"#),
            }
        }
    });
    FakePassServer { addr, captured_bodies }
}

const IMPORT_FIXTURE: &str = r#"{
    "encrypted": false,
    "vaults": {
        "vault-a": {
            "name": "Personal",
            "items": [
                {
                    "itemId": "i-1",
                    "type": "login",
                    "data": {
                        "metadata": {"name": "GitHub", "note": "", "itemUuid": "u-1"},
                        "extraFields": [],
                        "content": {
                            "username": "enmanuel@example.invalid",
                            "password": "fixture-password-1",
                            "urls": ["https://github.com"]
                        }
                    }
                },
                {
                    "itemId": "i-2",
                    "type": "note",
                    "data": {
                        "metadata": {"name": "Shopping list", "note": "eggs\nmilk", "itemUuid": "u-2"},
                        "extraFields": [],
                        "content": {}
                    }
                },
                {
                    "itemId": "i-3",
                    "type": "alias",
                    "data": {
                        "metadata": {"name": "alias-1", "note": "", "itemUuid": "u-3"},
                        "extraFields": [],
                        "content": {}
                    }
                }
            ]
        }
    }
}"#;

#[test]
fn import_happy_path_sends_only_ciphertext_bundle() {
    let fake = start_fake_pass();
    let (keys, _enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let mut module = PassModule::new(
        PassModuleClient::new(format!("http://{}", fake.addr)),
        "fake-session",
        keys,
    );

    let report = module.import_proton(IMPORT_FIXTURE).unwrap();
    // The server's report surfaces through the module, reconciled.
    assert!(report.reconciles());
    assert_eq!(report.vaults_seen, 1);
    assert_eq!(report.items_seen, 3);
    assert_eq!(report.items_imported, 2);
    assert_eq!(report.items_skipped, 1);
    assert_eq!(report.logins, 1);
    assert_eq!(report.notes, 1);
    assert_eq!(report.stored_item_count(), 2);

    // Exactly one transported body (the import bundle; the sync is a
    // body-less GET), and the fixture password — indeed any plaintext
    // item content — never appears in it: only ciphertext crossed.
    let bodies = fake.captured_bodies.lock().unwrap();
    assert_eq!(bodies.len(), 1, "transported bodies: {bodies:?}");
    let bundle = &bodies[0];
    assert!(
        !bundle.contains("fixture-password-1"),
        "fixture password leaked into the transported bundle"
    );
    assert!(
        !bundle.contains("GitHub"),
        "plaintext item name leaked into the transported bundle"
    );
    assert!(bundle.contains("\"items\""), "bundle shape: {bundle}");
    drop(bodies);

    // The imported items decrypt in the module cache to the fixture data.
    let items = module.decrypt_items().unwrap();
    assert_eq!(items.len(), 2);
    let login = items
        .iter()
        .find_map(|i| match &i.data {
            ItemData::Login(l) => Some(l),
            _ => None,
        })
        .expect("imported login decrypts");
    assert_eq!(login.name, "GitHub");
    assert_eq!(login.password.as_deref(), Some("fixture-password-1"));
}

#[test]
fn import_encrypted_export_errors_before_any_transport() {
    // Counting listener: any connection at all is counted (and refused).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let (keys, _enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let mut module = PassModule::new(
        PassModuleClient::new(format!("http://{addr}")),
        "fake-session",
        keys,
    );

    match module.import_proton(r#"{"encrypted": true, "vaults": {}}"#) {
        Err(WebClientError::Import(ImportError::EncryptedExport)) => {}
        other => panic!("expected EncryptedExport before transport, got {other:?}"),
    }
    // Malformed input likewise never reaches the transport.
    match module.import_proton("not json at all") {
        Err(WebClientError::Import(ImportError::Malformed(_))) => {}
        other => panic!("expected Malformed before transport, got {other:?}"),
    }

    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "rejected imports must make zero transport calls"
    );
    assert_eq!(connections.load(Ordering::SeqCst), 0);
}
