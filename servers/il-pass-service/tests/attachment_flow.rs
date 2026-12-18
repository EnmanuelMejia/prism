//! P-8 Drive-backed attachments over real HTTP, against BOTH real
//! services in-process: Pass stores only metadata + an opaque Drive
//! blob ref; the ciphertext bytes land in il-drive-service.
//! Zero-knowledge: the test "client" encrypts (a toy XOR transform
//! standing in for real client-side encryption — the services must
//! never see plaintext) the file bytes and the file name before
//! upload, and asserts the plaintext sentinels appear nowhere in
//! the Pass service's on-disk store.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_crypto::KdfParams;
use il_drive_service::{DriveConfig, ServiceAuth};
use il_pass_core::{AccountKeys, ItemData, LoginData};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const DRIVE_TOKEN: &str = "tok-drive-service";
const PLAINTEXT: &str = "PLAINTEXT-FILE-SENTINEL-p8-do-not-store-12345";
const PLAINTEXT_NAME: &str = "PLAINTEXT-NAME-SENTINEL-quarterly-report.pdf";
const NAME_CT: &str = "opaque-name-ciphertext-p8-v1";

fn fresh_store(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "il-pass-attach-{tag}-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&p);
    p
}

fn start_drive() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = fresh_store("drive");
    std::thread::spawn(move || {
        let config = DriveConfig {
            auth: ServiceAuth::new(&[(DRIVE_TOKEN, "pass-service")], None),
        };
        il_drive_service::serve(listener, &store_path, config);
    });
    addr
}

fn start_pass(drive_addr: Option<&str>) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = fresh_store("pass");
    let path_clone = store_path.clone();
    let drive_url = drive_addr.map(|a| format!("http://{a}"));
    let drive_token = drive_addr.map(|_| DRIVE_TOKEN.to_string());
    std::thread::spawn(move || {
        il_pass_service::serve_with_drive(listener, &path_clone, drive_url, drive_token)
    });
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
    (status, serde_json::from_str(body_text).unwrap_or(Value::Null))
}

struct TestAccount {
    account_id: String,
    session: String,
    keys: AccountKeys,
}

fn make_account(addr: &str, email: &str) -> TestAccount {
    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({ "email": email, "enrollment": enrollment })),
    );
    assert_eq!(status, 201, "register {email}: {body}");
    let account_id = body["account_id"].as_str().unwrap().to_string();
    let (status, login) = request(
        addr,
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({ "email": email, "auth_token": keys.auth_token_b64() })),
    );
    assert_eq!(status, 200);
    TestAccount {
        account_id,
        session: login["session_token"].as_str().unwrap().to_string(),
        keys,
    }
}

/// Toy client-side "encryption": XOR with 0xAA. The point is only
/// that the bytes/names the services see are not the plaintext.
fn client_encrypt(plain: &[u8]) -> Vec<u8> {
    plain.iter().map(|b| b ^ 0xAA).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn setup_vault_item(owner: &TestAccount, addr: &str) -> (String, String) {
    let (record, vault) = owner.keys.create_vault("Personal").unwrap();
    let vault_id = record.id.clone();
    let (status, _) = request(
        addr,
        "POST",
        "/api/v1/vaults",
        Some(&owner.session),
        Some(&serde_json::to_value(&record).unwrap()),
    );
    assert_eq!(status, 201);
    let item_data = ItemData::Login(LoginData {
        name: "Example".into(),
        username: Some("user@example.invalid".into()),
        password: Some("item-secret".into()),
        uris: vec![],
        totp_secret: None,
        notes: None,
        custom_fields: vec![],
    });
    let item = vault.encrypt_item(&item_data).unwrap();
    let item_id = item.id.clone();
    let (status, _) = request(
        addr,
        "POST",
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(&owner.session),
        Some(&serde_json::to_value(&item).unwrap()),
    );
    assert_eq!(status, 201);
    (vault_id, item_id)
}

fn upload(addr: &str, session: &str, item_id: &str, ct: &[u8]) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(session),
        Some(&json!({ "name_ciphertext": NAME_CT, "content_base64": B64.encode(ct) })),
    )
}

#[test]
fn attachment_round_trip_access_and_delete_flow() {
    let drive = start_drive();
    let (addr, store_path) = start_pass(Some(&drive));
    let owner = make_account(&addr, "owner@example.invalid");
    let ro = make_account(&addr, "ro@example.invalid");
    let rw = make_account(&addr, "rw@example.invalid");
    let outsider = make_account(&addr, "outsider@example.invalid");
    let (vault_id, item_id) = setup_vault_item(&owner, &addr);

    let ciphertext = client_encrypt(PLAINTEXT.as_bytes());

    // (e) Unauthenticated → 401 on all attachment surfaces.
    for (method, path) in [
        ("POST", format!("/api/v1/items/{item_id}/attachments")),
        ("GET", format!("/api/v1/items/{item_id}/attachments")),
        ("GET", format!("/api/v1/items/{item_id}/attachments/x")),
        ("DELETE", format!("/api/v1/items/{item_id}/attachments/x")),
    ] {
        let (status, _) = request(&addr, method, &path, None, Some(&json!({})));
        assert_eq!(status, 401, "{method} {path}");
    }

    // (c) Cross-account (no access) → 404 everywhere.
    let (status, _) = upload(&addr, &outsider.session, &item_id, &ciphertext);
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(&outsider.session),
        None,
    );
    assert_eq!(status, 404);

    // Upload by owner → 201 + record, no content in the record.
    let (status, rec) = upload(&addr, &owner.session, &item_id, &ciphertext);
    assert_eq!(status, 201, "upload: {rec}");
    assert_eq!(rec["item_id"], item_id);
    assert_eq!(rec["vault_id"], vault_id);
    assert_eq!(rec["name_ciphertext"], NAME_CT);
    assert_eq!(rec["size_bytes"], ciphertext.len());
    assert_eq!(rec["sha256"], sha256_hex(&ciphertext));
    assert!(rec["content_base64"].is_null());
    let attachment_id = rec["attachment_id"].as_str().unwrap().to_string();
    let drive_ref = rec["drive_ref"].as_str().unwrap().to_string();
    assert_eq!(drive_ref, format!("pass-attachments-{attachment_id}"));

    // (b) The blob actually lands in Drive: fetch directly.
    let (status, blob) = request(
        &drive,
        "GET",
        &format!("/api/v1/blobs/{drive_ref}"),
        Some(DRIVE_TOKEN),
        None,
    );
    assert_eq!(status, 200, "drive blob: {blob}");
    let drive_bytes = B64.decode(blob["data_base64"].as_str().unwrap()).unwrap();
    assert_eq!(drive_bytes, ciphertext);

    // List + download round-trip byte-equal (ciphertext).
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["attachment_id"], attachment_id);
    let (status, got) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments/{attachment_id}"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200, "download: {got}");
    let round = B64.decode(got["content_base64"].as_str().unwrap()).unwrap();
    assert_eq!(round, ciphertext);
    // And decrypting client-side recovers the plaintext.
    assert_eq!(client_encrypt(&round), PLAINTEXT.as_bytes());

    // Sync carries attachment metadata (no content).
    let (status, sync) = request(&addr, "GET", "/api/v1/sync", Some(&owner.session), None);
    assert_eq!(status, 200);
    assert_eq!(sync["item_attachments"].as_array().unwrap().len(), 1);
    assert_eq!(sync["item_attachments"][0]["attachment_id"], attachment_id);
    assert!(sync["item_attachments"][0]["content_base64"].is_null());

    // (a) Pass on-disk store: no plaintext bytes, no plaintext name.
    let disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!disk.contains(PLAINTEXT), "plaintext bytes leaked to pass store");
    assert!(!disk.contains(PLAINTEXT_NAME), "plaintext name leaked");
    assert!(!disk.contains(&B64.encode(PLAINTEXT.as_bytes())));
    assert!(disk.contains(NAME_CT), "metadata record should be stored");
    assert!(disk.contains(&drive_ref));

    // (d) Vault members: add ro (read_only) and rw (read_write).
    for (member, perm) in [(&ro, "read_only"), (&rw, "read_write")] {
        let (status, _) = request(
            &addr,
            "POST",
            &format!("/api/v1/vaults/{vault_id}/members"),
            Some(&owner.session),
            Some(&json!({
                "member_account_id": member.account_id,
                "permission": perm,
                "wrapped_blob": "opaque-wrapped",
            })),
        );
        assert_eq!(status, 201);
    }
    // read_only can list + download…
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(&ro.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments/{attachment_id}"),
        Some(&ro.session),
        None,
    );
    assert_eq!(status, 200);
    // …but 403 on upload and delete.
    let (status, _) = upload(&addr, &ro.session, &item_id, &ciphertext);
    assert_eq!(status, 403);
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/items/{item_id}/attachments/{attachment_id}"),
        Some(&ro.session),
        None,
    );
    assert_eq!(status, 403);
    // read_write can upload.
    let ct2 = client_encrypt(b"second file contents");
    let (status, rec2) = upload(&addr, &rw.session, &item_id, &ct2);
    assert_eq!(status, 201, "rw upload: {rec2}");
    let attachment2 = rec2["attachment_id"].as_str().unwrap().to_string();
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 2);

    // (g) Delete → subsequent GET/list show it gone.
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/items/{item_id}/attachments/{attachment2}"),
        Some(&rw.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["deleted"], true);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments/{attachment2}"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 404);
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/items/{item_id}/attachments/{attachment_id}"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["deleted"], true);
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);

    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn unconfigured_drive_upload_503_but_list_works() {
    let (addr, store_path) = start_pass(None);
    let owner = make_account(&addr, "solo@example.invalid");
    let (_vault, item_id) = setup_vault_item(&owner, &addr);
    let ct = client_encrypt(b"anything");
    let (status, body) = upload(&addr, &owner.session, &item_id, &ct);
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["code"], "drive_not_configured");
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn oversize_upload_refused_typed() {
    let drive = start_drive();
    let (addr, store_path) = start_pass(Some(&drive));
    let owner = make_account(&addr, "big@example.invalid");
    let (_vault, item_id) = setup_vault_item(&owner, &addr);
    // (f) 10 MiB + 1 byte of ciphertext.
    let big = vec![7u8; 10 * 1024 * 1024 + 1];
    let (status, body) = upload(&addr, &owner.session, &item_id, &big);
    assert_eq!(status, 400, "code={}", body["code"]);
    assert_eq!(body["code"], "attachment_too_large");
    let (status, list) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn attachments_on_trashed_item_are_404() {
    let drive = start_drive();
    let (addr, store_path) = start_pass(Some(&drive));
    let owner = make_account(&addr, "trash@example.invalid");
    let (vault_id, item_id) = setup_vault_item(&owner, &addr);
    // Trash the item via PUT: fetch it from sync, set deleted_at.
    let (status, sync) = request(&addr, "GET", "/api/v1/sync", Some(&owner.session), None);
    assert_eq!(status, 200);
    let mut item = sync["items"][0].clone();
    assert_eq!(item["id"], item_id);
    item["deleted_at"] = json!(1_900_000_000i64);
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/items/{item_id}"),
        Some(&owner.session),
        Some(&item),
    );
    assert_eq!(status, 200, "trash put in vault {vault_id}");
    let ct = client_encrypt(b"x");
    let (status, _) = upload(&addr, &owner.session, &item_id, &ct);
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/items/{item_id}/attachments"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 404);
    let _ = std::fs::remove_file(&store_path);
}
