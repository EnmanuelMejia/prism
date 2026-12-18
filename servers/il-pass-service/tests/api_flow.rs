//! End-to-end exercise of the Interstitium Pass API over real HTTP: a real
//! client key hierarchy (il-pass-core) against the real service (il-pass-service)
//! listening on a real TCP socket, with the store on disk. The server only ever
//! sees ciphertext; the test decrypts client-side to prove the round trip, then
//! proves on-disk persistence by logging in through a second server instance
//! over the same store file.

use il_crypto::KdfParams;
use il_pass_core::import::{encrypt_parsed_vault, parse_proton_export};
use il_pass_core::{AccountKeys, ItemData, LoginData, StoredItem, VaultRecord};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-pass-test-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || il_pass_service::serve(listener, &path_clone));
    (addr, store_path)
}

fn start_server_on(store_path: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || il_pass_service::serve(listener, &store_path));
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
    let value: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);
    (status, value)
}

#[test]
fn full_vault_flow_over_http() {
    let (addr, store_path) = start_server();

    // Health + identity.
    let (status, body) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["product"], "Interstitium Pass");
    assert_eq!(body["brand"], "Interstitium Labs");

    // Unauthenticated access is refused.
    let (status, _) = request(&addr, "GET", "/api/v1/vaults", None, None);
    assert_eq!(status, 401);

    // Enroll client-side; only the Enrollment crosses the wire.
    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "email": "owner@example.invalid", "enrollment": enrollment })),
    );
    assert_eq!(status, 201);
    assert!(body["account_id"].is_string());

    // Duplicate registration conflicts.
    let (_k2, enrollment2) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "email": "owner@example.invalid", "enrollment": enrollment2 })),
    );
    assert_eq!(status, 409);

    // Wrong auth token rejected; right one logs in.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "auth_token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        })),
    );
    assert_eq!(status, 401);

    let (status, login) = request(
        &addr,
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "auth_token": keys.auth_token_b64()
        })),
    );
    assert_eq!(status, 200);
    let session = login["session_token"].as_str().unwrap().to_string();

    // Unlock from the login payload, exactly as a fresh client would.
    let unlocked = AccountKeys::unlock(
        "correct horse battery staple",
        login["kdf_salt"].as_str().unwrap(),
        serde_json::from_value(login["kdf_params"].clone()).unwrap(),
        login["protected_account_key"].as_str().unwrap(),
    )
    .unwrap();

    // Create a vault and store an encrypted login item.
    let (record, vault) = unlocked.create_vault("Personal").unwrap();
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/vaults",
        Some(&session),
        Some(&serde_json::to_value(&record).unwrap()),
    );
    assert_eq!(status, 201);

    let data = ItemData::Login(LoginData {
        name: "Example".into(),
        username: Some("owner@example.invalid".into()),
        password: Some("s3cret-test-value".into()),
        uris: vec!["https://example.invalid".into()],
        totp_secret: None,
        notes: None,
        custom_fields: vec![],
    });
    let item = vault.encrypt_item(&data).unwrap();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/vaults/{}/items", record.id),
        Some(&session),
        Some(&serde_json::to_value(&item).unwrap()),
    );
    assert_eq!(status, 201);

    // The on-disk store must contain ciphertext only — no plaintext secret,
    // no plaintext vault name payload recoverable from the file.
    let disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!disk.contains("s3cret-test-value"));

    // Sync pulls back ciphertext only; decryption happens client-side.
    let (status, sync) = request(&addr, "GET", "/api/v1/sync", Some(&session), None);
    assert_eq!(status, 200);
    let vaults: Vec<VaultRecord> = serde_json::from_value(sync["vaults"].clone()).unwrap();
    let items: Vec<StoredItem> = serde_json::from_value(sync["items"].clone()).unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(items.len(), 1);
    assert!(!items[0].ciphertext.contains("s3cret"));
    let vault_key = unlocked.open_vault(&vaults[0]).unwrap();
    assert_eq!(vault_key.decrypt_name(&vaults[0]).unwrap(), "Personal");
    assert_eq!(vault_key.decrypt_item(&items[0]).unwrap(), data);

    // Trash the item: gone from the live list, present with include_trashed.
    let mut trashed = items[0].clone();
    trashed.deleted_at = Some(il_pass_core::now_unix());
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/items/{}", trashed.id),
        Some(&session),
        Some(&serde_json::to_value(&trashed).unwrap()),
    );
    assert_eq!(status, 200);
    let (status, live) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{}/items", record.id),
        Some(&session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(live.as_array().unwrap().len(), 0);
    let (status, with_trash) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{}/items?include_trashed=true", record.id),
        Some(&session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(with_trash.as_array().unwrap().len(), 1);

    // Persistence: a second server instance over the same store file can
    // authenticate the same account — the data came from disk, not memory.
    let addr2 = start_server_on(store_path.clone());
    let (status, login2) = request(
        &addr2,
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "auth_token": keys.auth_token_b64()
        })),
    );
    assert_eq!(status, 200);
    assert!(login2["session_token"].is_string());

    let _ = std::fs::remove_file(&store_path);
}

/// P-14: a Proton Pass import lands through `POST /api/v1/import`. The
/// client converts + encrypts with il-pass-core; the server stores only
/// ciphertext, enforces the report's reconciliation, and returns the
/// report. Re-running the same import is idempotent, and a second import
/// reuses the existing vault by (client-decrypted) name.
#[test]
fn proton_import_over_http() {
    let (addr, store_path) = start_server();

    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "email": "importer@example.invalid", "enrollment": enrollment })),
    );
    assert_eq!(status, 201);
    let (status, login) = request(
        &addr,
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({
            "email": "importer@example.invalid",
            "auth_token": keys.auth_token_b64()
        })),
    );
    assert_eq!(status, 200);
    let session = login["session_token"].as_str().unwrap().to_string();

    // The import endpoint requires a session, like every vault endpoint.
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/import",
        None,
        Some(&json!({ "vaults": [], "items": [], "report": {} })),
    );
    assert_eq!(status, 401);

    const EXPORT: &str = r#"{
        "encrypted": false,
        "vaults": {
            "vault-a": {
                "name": "Personal",
                "items": [
                    {
                        "itemId": "i-1",
                        "type": "login",
                        "data": {
                            "metadata": {"name": "Example", "note": "", "itemUuid": "u-1"},
                            "extraFields": [],
                            "content": {
                                "username": "importer@example.invalid",
                                "password": "imported-secret-1",
                                "urls": ["https://example.invalid"]
                            }
                        }
                    },
                    {
                        "itemId": "i-2",
                        "type": "note",
                        "data": {
                            "metadata": {"name": "Imported note", "note": "hello import", "itemUuid": "u-2"},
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

    // Client-side conversion (the raw export never leaves the client).
    let parsed = parse_proton_export(EXPORT.as_bytes()).unwrap();
    assert_eq!(parsed.report.vaults_seen, 1);
    assert_eq!(parsed.report.items_seen, 3);
    assert_eq!(parsed.report.items_imported, 2);
    assert_eq!(parsed.report.items_skipped, 1);
    assert!(parsed.report.reconciles());

    // No vaults on the server yet, so nothing to reuse: the client creates
    // the vault (name encrypted under its key, as always) and the bundle
    // carries the record for the server to store.
    let (record, vault_key) = keys.create_vault(&parsed.vaults[0].name).unwrap();
    let items = encrypt_parsed_vault(&parsed.vaults[0], &vault_key).unwrap();
    let bundle = json!({
        "vaults": [serde_json::to_value(&record).unwrap()],
        "items": serde_json::to_value(&items).unwrap(),
        "report": serde_json::to_value(&parsed.report).unwrap(),
    });

    // A bundle whose report does not reconcile is refused whole.
    let mut tampered = bundle.clone();
    tampered["report"]["items_seen"] = json!(99);
    let (status, _) = request(&addr, "POST", "/api/v1/import", Some(&session), Some(&tampered));
    assert_eq!(status, 400);
    let (status, sync) = request(&addr, "GET", "/api/v1/sync", Some(&session), None);
    assert_eq!(status, 200);
    assert_eq!(sync["items"].as_array().unwrap().len(), 0);

    // The real bundle imports; the response is the report itself.
    let (status, report_body) =
        request(&addr, "POST", "/api/v1/import", Some(&session), Some(&bundle));
    assert_eq!(status, 200);
    assert_eq!(report_body["vaults_seen"], 1);
    assert_eq!(report_body["items_seen"], 3);
    assert_eq!(report_body["items_imported"], 2);
    assert_eq!(report_body["items_skipped"], 1);
    assert_eq!(report_body["logins"], 1);
    assert_eq!(report_body["notes"], 1);

    // Sync returns ciphertext only; the client decrypts and verifies.
    let (status, sync) = request(&addr, "GET", "/api/v1/sync", Some(&session), None);
    assert_eq!(status, 200);
    let vaults: Vec<VaultRecord> = serde_json::from_value(sync["vaults"].clone()).unwrap();
    let stored: Vec<StoredItem> = serde_json::from_value(sync["items"].clone()).unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(stored.len(), 2);
    let disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!disk.contains("imported-secret-1"));
    let reopened = keys.open_vault(&vaults[0]).unwrap();
    assert_eq!(reopened.decrypt_name(&vaults[0]).unwrap(), "Personal");
    let decrypted: Vec<ItemData> =
        stored.iter().map(|s| reopened.decrypt_item(s).unwrap()).collect();
    assert!(decrypted.iter().any(|d| matches!(
        d,
        ItemData::Login(l)
            if l.username.as_deref() == Some("importer@example.invalid")
                && l.password.as_deref() == Some("imported-secret-1")
    )));
    assert!(decrypted.iter().any(|d| matches!(
        d,
        ItemData::SecureNote(n) if n.text == "hello import"
    )));

    // Re-running the identical import is idempotent: no duplicate vaults
    // or items appear.
    let (status, _) = request(&addr, "POST", "/api/v1/import", Some(&session), Some(&bundle));
    assert_eq!(status, 200);
    let (status, sync) = request(&addr, "GET", "/api/v1/sync", Some(&session), None);
    assert_eq!(status, 200);
    assert_eq!(sync["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(sync["items"].as_array().unwrap().len(), 2);

    // Second import, same vault name: the client lists its vaults, decrypts
    // the names, reuses the matching vault key, and the bundle carries no
    // new vault record at all.
    const EXPORT2: &str = r#"{
        "encrypted": false,
        "vaults": {
            "vault-a": {
                "name": "Personal",
                "items": [
                    {
                        "itemId": "i-9",
                        "type": "login",
                        "data": {
                            "metadata": {"name": "Second", "note": "", "itemUuid": "u-9"},
                            "extraFields": [],
                            "content": {"username": "second@example.invalid", "password": "second-secret", "urls": []}
                        }
                    }
                ]
            }
        }
    }"#;
    let parsed2 = parse_proton_export(EXPORT2.as_bytes()).unwrap();
    let (status, vault_list) = request(&addr, "GET", "/api/v1/vaults", Some(&session), None);
    assert_eq!(status, 200);
    let existing: Vec<VaultRecord> = serde_json::from_value(vault_list).unwrap();
    let reused = existing
        .iter()
        .find_map(|rec| {
            let key = keys.open_vault(rec).ok()?;
            (key.decrypt_name(rec).ok()? == parsed2.vaults[0].name).then_some((rec.clone(), key))
        })
        .expect("existing vault matched by decrypted name");
    let items2 = encrypt_parsed_vault(&parsed2.vaults[0], &reused.1).unwrap();
    assert_eq!(items2[0].vault_id, reused.0.id);
    let bundle2 = json!({
        "vaults": [],
        "items": serde_json::to_value(&items2).unwrap(),
        "report": serde_json::to_value(&parsed2.report).unwrap(),
    });
    let (status, _) = request(&addr, "POST", "/api/v1/import", Some(&session), Some(&bundle2));
    assert_eq!(status, 200);
    let (status, sync) = request(&addr, "GET", "/api/v1/sync", Some(&session), None);
    assert_eq!(status, 200);
    assert_eq!(sync["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(sync["items"].as_array().unwrap().len(), 3);

    let _ = std::fs::remove_file(&store_path);
}
