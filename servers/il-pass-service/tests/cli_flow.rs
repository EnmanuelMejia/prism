//! P-13: the `il-pass-cli` command layer (`il_pass_service::cli`)
//! driven against a live in-process `il-pass-service` instance on an
//! ephemeral port — the same in-process pattern as `api_flow.rs`,
//! but every service interaction after enrollment goes through the
//! CLI's own HTTP client and command functions (no process spawning,
//! no test-local HTTP helper talking to the service directly except
//! for the raw register call, which the CLI deliberately does not
//! expose — see the cli module's named remainders).
//!
//! Covered: health parses; a synthetic Proton-format fixture imports
//! through the CLI and reconciles; re-import is idempotent; an
//! encrypted export is refused client-side with nothing stored;
//! `list` reflects the imported vault's ciphertext-side metadata
//! and contains no plaintext; `show` decrypts one item locally.

use il_crypto::KdfParams;
use il_pass_core::import::ImportError;
use il_pass_core::{AccountKeys, ItemData, ItemKind};
use il_pass_service::cli::{
    format_health, format_list, format_report, login_with_keys, run_health, run_import, run_list,
    run_show, CliClient, CliError,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

fn start_server(tag: &str) -> (CliClient, String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let store_path = std::env::temp_dir().join(format!(
        "il-pass-cli-test-{}-{tag}-{nanos}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || il_pass_service::serve(listener, &path_clone));
    let client = CliClient::new(&format!("http://{addr}")).unwrap();
    (client, addr, store_path)
}

/// Raw register only: enrollment is a named CLI remainder, so the
/// test stands the account up the way the suite clients do.
fn register(addr: &str, email: &str) -> AccountKeys {
    let (fresh_keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let body = json!({ "email": email, "enrollment": enrollment }).to_string();
    let mut stream = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST /api/v1/accounts/register HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert_eq!(status, 201, "register failed: {raw}");
    fresh_keys
}

fn enroll_and_login(client: &CliClient, addr: &str, email: &str) -> (AccountKeys, String) {
    let keys = register(addr, email);
    let session = login_with_keys(client, email, &keys).unwrap();
    (keys, session)
}

/// Synthetic Proton-format export (all values are fixtures):
/// one login carrying a TOTP extra field (→ one extra item), one
/// note, one alias (unsupported type → skipped).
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
                        "extraFields": [
                            {"fieldName": "Example TOTP", "type": "totp", "data": {"totpUri": "otpauth://totp/Example:cli-user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example"}}
                        ],
                        "content": {
                            "username": "cli-user@example.invalid",
                            "password": "cli-import-secret-1",
                            "urls": ["https://example.invalid"]
                        }
                    }
                },
                {
                    "itemId": "i-2",
                    "type": "note",
                    "data": {
                        "metadata": {"name": "CLI note", "note": "hello cli import", "itemUuid": "u-2"},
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

const ENCRYPTED_EXPORT: &str = r#"{"encrypted": true, "vaults": {}}"#;

#[test]
fn cli_health_import_list_show_over_http() {
    let (client, addr, store_path) = start_server("main");

    // health parses and identifies the service.
    let health = run_health(&client).unwrap();
    assert_eq!(health["status"], "ok");
    let line = format_health(&health);
    assert!(line.contains("service=il-pass-service"), "{line}");
    assert!(line.contains("status=ok"), "{line}");

    let (keys, session) = enroll_and_login(&client, &addr, "cli@example.invalid");

    // list needs auth: a bogus session is a typed auth error.
    match run_list(&client, "not-a-session") {
        Err(CliError::AuthRequired(_)) => {}
        other => panic!("expected AuthRequired, got {other:?}"),
    }

    // Import the synthetic fixture through the CLI command layer.
    let report = run_import(&client, &session, &keys, EXPORT.as_bytes()).unwrap();
    assert_eq!(report.vaults_seen, 1);
    assert_eq!(report.items_seen, 3);
    assert_eq!(report.items_imported, 2);
    assert_eq!(report.items_skipped, 1);
    assert_eq!(report.extra_items_created, 1);
    assert_eq!(report.stored_item_count(), 3);
    assert!(report.reconciles());
    assert_eq!(report.logins, 1);
    assert_eq!(report.notes, 1);
    assert_eq!(report.totps, 1);
    let report_line = format_report(&report);
    assert!(report_line.contains("items_seen=3"), "{report_line}");
    assert!(report_line.contains("items_imported=2"), "{report_line}");
    assert!(report_line.contains("extra_items_created=1"), "{report_line}");

    // list reflects the imported vault's metadata — ciphertext-side
    // only: no plaintext name, username, or secret anywhere in it.
    let list = run_list(&client, &session).unwrap();
    assert_eq!(list.vaults.len(), 1);
    assert_eq!(list.items.len(), 3);
    let kinds: Vec<ItemKind> = list.items.iter().map(|i| i.kind).collect();
    assert!(kinds.contains(&ItemKind::Login));
    assert!(kinds.contains(&ItemKind::SecureNote));
    assert!(kinds.contains(&ItemKind::Totp));
    let list_text = format_list(&list);
    assert!(list_text.contains("kind=login"), "{list_text}");
    assert!(list_text.contains("vaults=1 items=3"), "{list_text}");
    for plaintext in ["cli-import-secret-1", "Example", "CLI note", "hello cli import"] {
        assert!(
            !list_text.contains(plaintext),
            "list leaked plaintext {plaintext:?}: {list_text}"
        );
    }

    // The on-disk store holds ciphertext only.
    let disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!disk.contains("cli-import-secret-1"));

    // show decrypts the login locally and returns its plaintext.
    let login_item = list
        .items
        .iter()
        .find(|i| i.kind == ItemKind::Login)
        .unwrap()
        .clone();
    match run_show(&client, &session, &keys, &login_item.id).unwrap() {
        ItemData::Login(l) => {
            assert_eq!(l.name, "Example");
            assert_eq!(l.username.as_deref(), Some("cli-user@example.invalid"));
            assert_eq!(l.password.as_deref(), Some("cli-import-secret-1"));
        }
        other => panic!("expected the imported login, got {other:?}"),
    }
    // show of an unknown id is a typed not-found, not a panic.
    match run_show(&client, &session, &keys, "no-such-item") {
        Err(CliError::NotFound(_)) => {}
        other => panic!("expected NotFound, got {other:?}"),
    }

    // Re-import is idempotent: same report, no new vaults or items.
    let report2 = run_import(&client, &session, &keys, EXPORT.as_bytes()).unwrap();
    assert_eq!(report2, report);
    let list2 = run_list(&client, &session).unwrap();
    assert_eq!(list2.vaults.len(), 1);
    assert_eq!(list2.items.len(), 3);
    let mut ids1: Vec<&str> = list.items.iter().map(|i| i.id.as_str()).collect();
    let mut ids2: Vec<&str> = list2.items.iter().map(|i| i.id.as_str()).collect();
    ids1.sort();
    ids2.sort();
    assert_eq!(ids1, ids2, "re-import must reuse the same item ids");

    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn cli_encrypted_export_is_refused_client_side() {
    let (client, addr, store_path) = start_server("encrypted");
    let (keys, session) = enroll_and_login(&client, &addr, "cli-enc@example.invalid");

    // The core's typed error surfaces unchanged through the CLI.
    match run_import(&client, &session, &keys, ENCRYPTED_EXPORT.as_bytes()) {
        Err(CliError::Import(ImportError::EncryptedExport)) => {}
        other => panic!("expected Import(EncryptedExport), got {other:?}"),
    }

    // Nothing was stored server-side: no vaults, no items.
    let list = run_list(&client, &session).unwrap();
    assert_eq!(list.vaults.len(), 0);
    assert_eq!(list.items.len(), 0);
    let disk = std::fs::read_to_string(&store_path).unwrap_or_default();
    let parsed_disk: Value = serde_json::from_str(&disk).unwrap_or(Value::Null);
    if parsed_disk.is_object() {
        assert_eq!(parsed_disk["items"].as_array().map(|a| a.len()), Some(0));
    }

    // A malformed export is likewise refused before anything is sent.
    match run_import(&client, &session, &keys, b"not json") {
        Err(CliError::Import(ImportError::Malformed(_))) => {}
        other => panic!("expected Import(Malformed), got {other:?}"),
    }
    let list = run_list(&client, &session).unwrap();
    assert_eq!(list.items.len(), 0);

    let _ = std::fs::remove_file(&store_path);
}
