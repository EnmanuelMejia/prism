//! P-6 vault sharing over real HTTP, in the share_flow style: a real
//! owner account + vault + encrypted item, then the membership
//! lifecycle — add (ReadOnly) → read access + write refusals →
//! upgrade (ReadWrite) → create/update succeed → leave / revoke →
//! access gone. The wrapped blob is opaque to the service; the test
//! asserts it round-trips verbatim and that no item plaintext ever
//! lands in the on-disk store.

use il_crypto::KdfParams;
use il_pass_core::{AccountKeys, ItemData, LoginData, VaultKey};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

fn start_server(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-pass-vault-share-test-{}-{}.json",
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
    TestAccount {
        account_id,
        session,
        keys,
    }
}

fn login_item(name: &str, password: &str) -> ItemData {
    ItemData::Login(LoginData {
        name: name.into(),
        username: Some("user@example.invalid".into()),
        password: Some(password.into()),
        uris: vec!["https://example.invalid".into()],
        totp_secret: None,
        notes: None,
        custom_fields: vec![],
    })
}

const WRAPPED: &str = "opaque-member-wrapped-vault-key";
const WRAPPED_V2: &str = "opaque-member-wrapped-vault-key-v2";
const SECRET: &str = "vault-share-secret-value";

fn add_member(
    addr: &str,
    owner_session: &str,
    vault_id: &str,
    member_account_id: &str,
    permission: &str,
    wrapped: Option<&str>,
) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/vaults/{vault_id}/members"),
        Some(owner_session),
        Some(&json!({
            "member_account_id": member_account_id,
            "permission": permission,
            "wrapped_blob": wrapped,
        })),
    )
}

fn vault_list_contains(addr: &str, session: &str, vault_id: &str) -> bool {
    let (status, vaults) = request(addr, "GET", "/api/v1/vaults", Some(session), None);
    assert_eq!(status, 200);
    vaults
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["id"] == vault_id)
}

#[test]
fn vault_share_readonly_readwrite_revoke_flow() {
    let (addr, store_path) = start_server("lifecycle");
    let owner = make_account(&addr, "owner@example.invalid");
    let member = make_account(&addr, "member@example.invalid");
    let member2 = make_account(&addr, "member2@example.invalid");
    let outsider = make_account(&addr, "outsider@example.invalid");

    // Owner creates a vault with one encrypted item.
    let (record, vault) = owner.keys.create_vault("Shared").unwrap();
    let vault_id = record.id.clone();
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/vaults",
        Some(&owner.session),
        Some(&serde_json::to_value(&record).unwrap()),
    );
    assert_eq!(status, 201);
    let item = vault.encrypt_item(&login_item("Vault login", SECRET)).unwrap();
    let item_id = item.id.clone();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(&owner.session),
        Some(&serde_json::to_value(&item).unwrap()),
    );
    assert_eq!(status, 201);

    // Unauthenticated → 401 on every P-6 surface.
    for (method, path) in [
        ("GET", format!("/api/v1/vaults/{vault_id}/items")),
        ("GET", format!("/api/v1/vaults/{vault_id}/members")),
        ("GET", format!("/api/v1/vaults/{vault_id}/membership")),
        ("POST", format!("/api/v1/vaults/{vault_id}/members")),
    ] {
        let (status, _) = request(&addr, method, &path, None, Some(&json!({})));
        assert_eq!(status, 401, "{method} {path}");
    }

    // Outsider → 404 everywhere; the vault is invisible in their list.
    assert!(!vault_list_contains(&addr, &outsider.session, &vault_id));
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(&outsider.session),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/membership"),
        Some(&outsider.session),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/members"),
        Some(&outsider.session),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = add_member(
        &addr,
        &outsider.session,
        &vault_id,
        &member.account_id,
        "read_only",
        Some(WRAPPED),
    );
    assert_eq!(status, 404);

    // Owner's own standing.
    let (status, standing) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/membership"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(standing["role"], "owner");

    // Adding a nonexistent account → 404; adding yourself → 400.
    let (status, body) = add_member(
        &addr,
        &owner.session,
        &vault_id,
        "no-such-account",
        "read_only",
        Some(WRAPPED),
    );
    assert_eq!(status, 404);
    assert_eq!(body["error"], "member account not found");
    let (status, _) = add_member(
        &addr,
        &owner.session,
        &vault_id,
        &owner.account_id,
        "read_only",
        Some(WRAPPED),
    );
    assert_eq!(status, 400);

    // Owner adds the member as ReadOnly → 201, blob verbatim.
    let (status, added) = add_member(
        &addr,
        &owner.session,
        &vault_id,
        &member.account_id,
        "read_only",
        Some(WRAPPED),
    );
    assert_eq!(status, 201);
    assert_eq!(added["vault_id"], vault_id);
    assert_eq!(added["member_account_id"], member.account_id);
    assert_eq!(added["permission"], "read_only");
    assert_eq!(added["wrapped_blob"], WRAPPED);
    assert!(added["created_at"].is_number());
    assert!(added["updated_at"].is_number());

    // Owner lists members.
    let (status, members) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/members"),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(members.as_array().unwrap().len(), 1);
    assert_eq!(members[0]["member_account_id"], member.account_id);

    // Member sees the vault, reads items, syncs it, and reads back
    // their standing with permission + wrapped blob verbatim.
    assert!(vault_list_contains(&addr, &member.session, &vault_id));
    let (status, items) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(&member.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert_eq!(items[0]["id"], item_id);
    let (status, standing) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/membership"),
        Some(&member.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(standing["role"], "member");
    assert_eq!(standing["permission"], "read_only");
    assert_eq!(standing["wrapped_blob"], WRAPPED);
    let (status, sync) = request(&addr, "GET", "/api/v1/sync", Some(&member.session), None);
    assert_eq!(status, 200);
    assert!(sync["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["id"] == vault_id));
    assert!(sync["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["id"] == item_id));

    // ReadOnly member cannot create or update items → 403.
    let extra = vault
        .encrypt_item(&login_item("Member attempt", "member-attempt-secret"))
        .unwrap();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(&member.session),
        Some(&serde_json::to_value(&extra).unwrap()),
    );
    assert_eq!(status, 403);
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/items/{item_id}"),
        Some(&member.session),
        Some(&serde_json::to_value(&item).unwrap()),
    );
    assert_eq!(status, 403);

    // A member cannot add members and cannot revoke another member.
    let (status, _) = add_member(
        &addr,
        &member.session,
        &vault_id,
        &outsider.account_id,
        "read_only",
        Some(WRAPPED),
    );
    assert_eq!(status, 404);
    let (status, _) = add_member(
        &addr,
        &owner.session,
        &vault_id,
        &member2.account_id,
        "read_only",
        Some(WRAPPED),
    );
    assert_eq!(status, 201);
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/vaults/{vault_id}/members/{}", member2.account_id),
        Some(&member.session),
        None,
    );
    assert_eq!(status, 404);
    // member2 is untouched by that attempt.
    let (status, standing) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/membership"),
        Some(&member2.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(standing["role"], "member");

    // member2 leaves voluntarily via DELETE self → { "left": true }.
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/vaults/{vault_id}/members/{}", member2.account_id),
        Some(&member2.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["left"], true);
    assert!(!vault_list_contains(&addr, &member2.session, &vault_id));
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/membership"),
        Some(&member2.session),
        None,
    );
    assert_eq!(status, 404);

    // Owner upgrades the member to ReadWrite (re-POST) → 200.
    let (status, upgraded) = add_member(
        &addr,
        &owner.session,
        &vault_id,
        &member.account_id,
        "read_write",
        Some(WRAPPED_V2),
    );
    assert_eq!(status, 200);
    assert_eq!(upgraded["permission"], "read_write");
    assert_eq!(upgraded["wrapped_blob"], WRAPPED_V2);

    // ReadWrite member can create and update items.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(&member.session),
        Some(&serde_json::to_value(&extra).unwrap()),
    );
    assert_eq!(status, 201);
    let updated = vault
        .encrypt_item(&login_item("Vault login v2", "updated-secret-value"))
        .unwrap();
    let mut replacement = updated;
    replacement.id = item_id.clone();
    replacement.vault_id = vault_id.clone();
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/items/{item_id}"),
        Some(&member.session),
        Some(&serde_json::to_value(&replacement).unwrap()),
    );
    assert_eq!(status, 200);

    // Owner revokes the member → { "revoked": true }; access is gone.
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/vaults/{vault_id}/members/{}", member.account_id),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["revoked"], true);
    assert!(!vault_list_contains(&addr, &member.session, &vault_id));
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(&member.session),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/vaults/{vault_id}/membership"),
        Some(&member.session),
        None,
    );
    assert_eq!(status, 404);
    // Revoking a nonexistent membership is a 404 too.
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/vaults/{vault_id}/members/{}", member.account_id),
        Some(&owner.session),
        None,
    );
    assert_eq!(status, 404);

    // The on-disk store never contains any item plaintext secret.
    let disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!disk.contains(SECRET));
    assert!(!disk.contains("member-attempt-secret"));
    assert!(!disk.contains("updated-secret-value"));

    let _ = std::fs::remove_file(&store_path);
    // Silence an unused-field warning path: the vault handle above is
    // the owner's client-side key, kept only for encryption.
    let _: &VaultKey = &vault;
}
