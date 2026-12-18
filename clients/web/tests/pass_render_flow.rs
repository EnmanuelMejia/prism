//! Pass rendering layer (lane L-R2) exercise of the web app's HTML
//! renderers for the Pass module (P-4 vault list + item detail,
//! P-9 health dashboard), mirroring `calendar_render_flow.rs`:
//! service-backed fixtures are seeded through the real
//! `il-pass-service` and decrypted through the real [`PassModule`]
//! before rendering; the remaining item kinds are pure fixtures over
//! the core types (the renderers are pure functions of them).
//!
//! Pins: hostile item/vault names are escaped in every Pass view;
//! item detail NEVER renders a secret (password, TOTP secret, card
//! number/code, SSH private key, concealed custom fields) — masked
//! markers and card last-four only; the health dashboard's counts
//! are the fixture report's counts; empty vault / empty vault list
//! render their named empty states; the JSON export surface behind
//! the wasm exports delegates byte-identically and errors honestly;
//! and the browser host page calls only wasm exports that exist.

use il_crypto::KdfParams;
use il_pass_core::{
    AccountKeys, CardData, CustomField, Item, ItemData, LoginData, NoteData, PasskeyData,
    SshKeyData, TotpData, VaultRecord,
};
use il_web_client::render::{self, PassVaultEntry};
use il_web_client::{json_render, PassModule, PassModuleClient, WASM_EXPORTS};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static STORE_SEQ: AtomicUsize = AtomicUsize::new(0);

const HOSTILE_NAME: &str = "<script>alert(1)</script>";
const ESCAPED_NAME: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";
const HOSTILE_VAULT: &str = "Vault \"A\" & <B>'";
const ESCAPED_VAULT: &str = "Vault &quot;A&quot; &amp; &lt;B&gt;&#39;";
const FIXTURE_PASSWORD: &str = "fixture-password-1";
const FIXTURE_TOTP: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn start_pass() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seq = STORE_SEQ.fetch_add(1, Ordering::SeqCst);
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-pass-render-test-{}-{}.json",
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_file(&store_path);
    std::thread::spawn(move || il_pass_service::serve(listener, &store_path));
    addr
}

/// Register + login + one vault, and return a synced [`PassModule`]
/// plus the vault id (the `pass_module_w2.rs` harness pattern).
fn setup_module(vault_name: &str) -> (PassModule, String) {
    let pass_addr = start_pass();
    let base = format!("http://{pass_addr}");
    let client = PassModuleClient::new(base.clone());

    let (keys, enrollment) =
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
    client.register("owner@example.invalid", &enrollment, None).unwrap();
    let login = client.login("owner@example.invalid", &keys).unwrap();
    let session = login["session_token"].as_str().unwrap().to_string();
    let unlocked = AccountKeys::unlock(
        "correct horse battery staple",
        login["kdf_salt"].as_str().unwrap(),
        serde_json::from_value(login["kdf_params"].clone()).unwrap(),
        login["protected_account_key"].as_str().unwrap(),
    )
    .unwrap();

    let (record, _vault) = keys.create_vault(vault_name).unwrap();
    let vault_id = record.id.clone();
    PassModuleClient::new(base).create_vault(&session, &record).unwrap();

    let mut module = PassModule::new(client, session, unlocked);
    module.sync().unwrap();
    assert_eq!(module.vaults().len(), 1);
    (module, vault_id)
}

fn login_data(name: &str, password: Option<&str>, totp: bool) -> ItemData {
    ItemData::Login(LoginData {
        name: name.into(),
        username: Some("owner@example.invalid".into()),
        password: password.map(|p| p.to_string()),
        uris: vec!["https://example.invalid".into()],
        totp_secret: if totp { Some(FIXTURE_TOTP.into()) } else { None },
        notes: None,
        custom_fields: vec![],
    })
}

fn pure_item(id: &str, data: ItemData) -> Item {
    Item { id: id.into(), data, created_at: 1_700_000_000, updated_at: 1_700_000_000 }
}

// ---------------------------------------------------------------------------
// Vault list view (P-4)
// ---------------------------------------------------------------------------

#[test]
fn vault_list_renders_decrypted_names_items_and_escapes() {
    let (mut module, vault_id) = setup_module(HOSTILE_VAULT);
    module.add_item(&vault_id, &login_data(HOSTILE_NAME, Some(FIXTURE_PASSWORD), true)).unwrap();
    module
        .add_item(
            &vault_id,
            &ItemData::SecureNote(NoteData { name: "Shopping list".into(), text: "eggs".into() }),
        )
        .unwrap();

    let items = module.decrypt_items().unwrap();
    assert_eq!(items.len(), 2);
    let record = module.vaults()[0].clone();
    // The caller-side name: the fixture created the vault under this
    // exact name through the account keys (decrypt_name's value).
    let entries = vec![PassVaultEntry { record: &record, name: HOSTILE_VAULT, items: &items }];
    let html = render::render_pass_vault_list(&entries);
    assert_eq!(html, render::render_pass_vault_list(&entries), "render must be deterministic");

    assert!(html.contains("<h2>Vaults</h2>"));
    assert!(html.contains(&format!("data-vault-id=\"{}\"", record.id)));
    assert!(html.contains(ESCAPED_VAULT), "vault name not escaped: {html}");
    assert!(!html.contains(HOSTILE_VAULT), "raw vault name leaked: {html}");
    assert!(html.contains("<span class=\"pass-vault-count\">2 item(s)</span>"));
    assert!(html.contains(ESCAPED_NAME), "item name not escaped: {html}");
    assert!(!html.contains("<script>"), "raw <script> leaked: {html}");
    assert!(html.contains("data-kind=\"login\""));
    assert!(html.contains("data-kind=\"secure_note\""));
    // List level carries names + kinds only: no field values, no secrets.
    assert!(!html.contains(FIXTURE_PASSWORD), "password leaked at list level: {html}");
    assert!(!html.contains(FIXTURE_TOTP), "TOTP secret leaked at list level: {html}");
    assert!(!html.contains("owner@example.invalid"), "username leaked at list level: {html}");
}

#[test]
fn empty_vault_and_empty_list_render_named_empty_states() {
    // No vaults at all.
    let html = render::render_pass_vault_list(&[]);
    assert!(html.contains("data-empty-state=\"pass-vaults\""), "list: {html}");
    assert!(html.contains("No vaults yet."));

    // One vault, zero items (synthetic record: the renderer reads
    // only its id; the ciphertext fields are never rendered).
    let record = VaultRecord {
        id: "vault-empty".into(),
        name_ciphertext: "synthetic-ciphertext".into(),
        protected_key: "synthetic-wrapped-key".into(),
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    };
    let no_items: Vec<Item> = Vec::new();
    let entries = vec![PassVaultEntry { record: &record, name: "Empty Vault", items: &no_items }];
    let html = render::render_pass_vault_list(&entries);
    assert!(html.contains("data-empty-state=\"pass-vault-items\""), "vault: {html}");
    assert!(html.contains("This vault is empty."));
    assert!(html.contains("<span class=\"pass-vault-count\">0 item(s)</span>"));
    assert!(!html.contains("synthetic-ciphertext"), "ciphertext leaked: {html}");
}

// ---------------------------------------------------------------------------
// Item detail view (P-4) — escaping + secret masking
// ---------------------------------------------------------------------------

#[test]
fn item_detail_escapes_and_never_renders_login_secrets() {
    let (mut module, vault_id) = setup_module("Personal");
    module.add_item(&vault_id, &login_data(HOSTILE_NAME, Some(FIXTURE_PASSWORD), true)).unwrap();
    let items = module.decrypt_items().unwrap();
    let html = render::render_pass_item_detail(&items[0]);
    assert_eq!(html, render::render_pass_item_detail(&items[0]), "render must be deterministic");

    assert!(html.contains(ESCAPED_NAME), "item name not escaped: {html}");
    assert!(!html.contains("<script>"), "raw <script> leaked: {html}");
    assert!(html.contains("data-kind=\"login\""));
    // Non-secret fields render (escaped); secrets render masked only.
    assert!(html.contains("owner@example.invalid"), "username missing: {html}");
    assert!(html.contains("https://example.invalid"), "URI missing: {html}");
    assert!(html.contains("data-secret=\"password\""), "password mask missing: {html}");
    assert!(!html.contains(FIXTURE_PASSWORD), "password leaked: {html}");
    assert!(!html.contains(FIXTURE_TOTP), "TOTP secret leaked: {html}");
    assert!(html.contains("configured (secret never rendered)"), "TOTP state: {html}");
}

#[test]
fn item_detail_masks_every_secret_bearing_kind() {
    // Card: full number and code never render; last four do.
    let card = pure_item(
        "item-card",
        ItemData::Card(CardData {
            name: "Fixture Card".into(),
            holder: "Owner <One>".into(),
            number: "4111 1111 1111 4242".into(),
            exp_month: 12,
            exp_year: 2030,
            code: Some("987".into()),
            brand: Some("Visa".into()),
            notes: None,
        }),
    );
    let html = render::render_pass_item_detail(&card);
    assert!(html.contains("data-secret=\"card-number\""), "card mask: {html}");
    assert!(html.contains("4242"), "card last four missing: {html}");
    assert!(!html.contains("4111"), "card number leaked: {html}");
    assert!(!html.contains("987"), "card code leaked: {html}");
    assert!(html.contains("data-secret=\"card-code\""), "code mask: {html}");
    assert!(html.contains("12/2030"), "expiry missing: {html}");
    assert!(html.contains("Owner &lt;One&gt;"), "holder not escaped: {html}");

    // TOTP item: the secret never renders.
    let totp = pure_item(
        "item-totp",
        ItemData::Totp(TotpData {
            name: "Fixture TOTP".into(),
            secret: FIXTURE_TOTP.into(),
            issuer: Some("Example".into()),
            account: Some("owner@example.invalid".into()),
            digits: 6,
            period: 30,
        }),
    );
    let html = render::render_pass_item_detail(&totp);
    assert!(html.contains("data-secret=\"totp-secret\""), "totp mask: {html}");
    assert!(!html.contains(FIXTURE_TOTP), "TOTP secret leaked: {html}");

    // SSH key: private key never renders; fingerprint/public do.
    let ssh = pure_item(
        "item-ssh",
        ItemData::SshKey(SshKeyData {
            name: "Fixture Key".into(),
            private_key: "PRIVATE-KEY-MATERIAL".into(),
            public_key: Some("ssh-ed25519 AAAAFIXTURE".into()),
            fingerprint: Some("SHA256:fixture".into()),
        }),
    );
    let html = render::render_pass_item_detail(&ssh);
    assert!(html.contains("data-secret=\"ssh-private-key\""), "ssh mask: {html}");
    assert!(!html.contains("PRIVATE-KEY-MATERIAL"), "private key leaked: {html}");
    assert!(html.contains("SHA256:fixture"), "fingerprint missing: {html}");
    assert!(html.contains("ssh-ed25519 AAAAFIXTURE"), "public key missing: {html}");

    // Passkey: relying party + sign count render; key material does not.
    let passkey = pure_item(
        "item-passkey",
        ItemData::Passkey(PasskeyData {
            name: "Fixture Passkey".into(),
            rp_id: "example.invalid".into(),
            user_handle: b"user-handle".to_vec(),
            credential_id: b"credential-id".to_vec(),
            public_key: vec![0xa5, 0x01, 0x02],
            private_key: vec![7u8; 32],
            sign_count: 3,
        }),
    );
    let html = render::render_pass_item_detail(&passkey);
    assert!(html.contains("data-secret=\"passkey-material\""), "passkey mask: {html}");
    assert!(html.contains("example.invalid"), "rp id missing: {html}");
    assert!(html.contains("Sign count"), "sign count missing: {html}");

    // Concealed custom fields mask; plain ones render.
    let mut login = match login_data("Fields", Some("Str0ngPassword!x"), false) {
        ItemData::Login(d) => d,
        _ => unreachable!(),
    };
    login.custom_fields = vec![
        CustomField { name: "PIN".into(), value: "1234".into(), concealed: true },
        CustomField { name: "Hint".into(), value: "public hint".into(), concealed: false },
    ];
    let html = render::render_pass_item_detail(&pure_item("item-fields", ItemData::Login(login)));
    assert!(html.contains("data-secret=\"custom-field\""), "field mask: {html}");
    assert!(!html.contains("1234"), "concealed field leaked: {html}");
    assert!(html.contains("public hint"), "plain field missing: {html}");
}

// ---------------------------------------------------------------------------
// Health dashboard view (P-9)
// ---------------------------------------------------------------------------

#[test]
fn health_dashboard_counts_match_the_fixture_report() {
    // The pass_module_w2.rs health fixture: weak 1, reused 2,
    // missing-TOTP 1, old 0, over 4 logins.
    let (mut module, vault_id) = setup_module("Personal");
    module.add_item(&vault_id, &login_data("weak", Some("short"), true)).unwrap();
    module.add_item(&vault_id, &login_data("reuse-a", Some("Str0ngPassword!x"), true)).unwrap();
    module.add_item(&vault_id, &login_data("reuse-b", Some("Str0ngPassword!x"), true)).unwrap();
    module.add_item(&vault_id, &login_data("no-totp", Some("An0therStrongPw"), false)).unwrap();

    let now = il_pass_core::now_unix();
    let report = module.health(now).unwrap();
    assert_eq!(report.total_items, 4);
    assert_eq!(report.weak_passwords, 1);
    assert_eq!(report.reused_passwords, 2);
    assert_eq!(report.missing_totp, 1);
    assert_eq!(report.old_passwords, 0);

    let html = render::render_pass_health_dashboard(&report);
    assert_eq!(html, render::render_pass_health_dashboard(&report), "render must be deterministic");
    // Every rendered count is the report's own count.
    assert!(html.contains("data-total-items=\"4\""), "totals: {html}");
    assert!(html.contains("data-login-items=\"4\""), "totals: {html}");
    assert!(
        html.contains(&format!("data-total-issues=\"{}\"", report.total_issues())),
        "totals: {html}"
    );
    for (slug, count) in [
        ("weak", report.weak_passwords),
        ("reused", report.reused_passwords),
        ("missing-totp", report.missing_totp),
        ("old", report.old_passwords),
    ] {
        let attr = format!("data-rule=\"{slug}\" data-count=\"{count}\"");
        assert!(html.contains(&attr), "rule {slug}: {attr} missing in {html}");
    }
    // Every affected id the report carries is rendered, and no others.
    let mut affected: Vec<&String> = Vec::new();
    affected.extend(&report.weak_password_ids);
    affected.extend(&report.reused_password_ids);
    affected.extend(&report.missing_totp_ids);
    affected.extend(&report.old_password_ids);
    assert_eq!(html.matches("<li data-item-id=\"").count(), affected.len());
    for id in &affected {
        assert!(html.contains(&format!("data-item-id=\"{id}\"")), "affected id {id}: {html}");
    }
    // The breach line is honest, and no password material renders.
    assert!(html.contains("data-breach-check=\"not-performed\""), "breach line: {html}");
    for pw in ["short", "Str0ngPassword!x", "An0therStrongPw"] {
        assert!(!html.contains(pw), "password leaked into dashboard: {html}");
    }
}

// ---------------------------------------------------------------------------
// JSON export surface (behind the wasm exports)
// ---------------------------------------------------------------------------

#[test]
fn json_exports_delegate_byte_identically_and_error_honestly() {
    let (mut module, vault_id) = setup_module("Personal");
    module.add_item(&vault_id, &login_data("weak", Some("short"), true)).unwrap();
    let items = module.decrypt_items().unwrap();
    let record = module.vaults()[0].clone();
    let report = module.health(il_pass_core::now_unix()).unwrap();

    // Vault list: JSON in, the direct renderer's exact bytes out.
    let entries = vec![PassVaultEntry { record: &record, name: "Personal", items: &items }];
    let direct = render::render_pass_vault_list(&entries);
    let via_json = json_render::render_pass_vault_list_json(
        &serde_json::json!({ "vaults": [{ "record": record, "name": "Personal", "items": items }] })
            .to_string(),
    );
    assert_eq!(via_json, direct);

    // Item detail + health: same delegation property.
    let item = &module.decrypt_items().unwrap()[0];
    assert_eq!(
        json_render::render_pass_item_detail_json(&serde_json::to_string(item).unwrap()),
        render::render_pass_item_detail(item)
    );
    assert_eq!(
        json_render::render_pass_health_json(&serde_json::to_string(&report).unwrap()),
        render::render_pass_health_dashboard(&report)
    );

    // Malformed payloads yield the named error section, never a panic
    // and never fabricated Pass markup.
    for bad in ["not json", "{}", "{\"vaults\": 3}"] {
        let html = json_render::render_pass_vault_list_json(bad);
        assert!(html.contains("data-empty-state=\"error\""), "vault list {bad}: {html}");
        assert!(!html.contains("pass-vault-list"), "fabricated markup for {bad}: {html}");
    }
    let html = json_render::render_pass_health_json("{}");
    assert!(html.contains("data-empty-state=\"error\""), "health: {html}");
    let html = json_render::render_pass_item_detail_json("[]");
    assert!(html.contains("data-empty-state=\"error\""), "detail: {html}");
}

// ---------------------------------------------------------------------------
// Host page contract
// ---------------------------------------------------------------------------

#[test]
fn host_page_references_only_existing_exports() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("host/index.html")).expect("host page exists");
    let lib_rs = std::fs::read_to_string(root.join("src/lib.rs")).expect("lib.rs exists");

    // Every `wasm.<name>(` call in the page names a real export.
    let mut referenced: Vec<String> = Vec::new();
    for (idx, _) in page.match_indices("wasm.") {
        let rest = &page[idx + "wasm.".len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if rest[name.len()..].starts_with('(') && !referenced.contains(&name) {
            referenced.push(name);
        }
    }
    assert!(!referenced.is_empty(), "the host page calls no wasm exports");
    for name in &referenced {
        assert!(
            WASM_EXPORTS.contains(&name.as_str()),
            "host page calls {name}, which is not in WASM_EXPORTS"
        );
    }
    // And the page exercises the whole export set (navigation,
    // calendar, and all three Pass exports).
    for name in WASM_EXPORTS {
        assert!(referenced.iter().any(|r| r == name), "host page never calls export {name}");
        // Each export name is a real `pub fn` in the wasm module's source.
        assert!(
            lib_rs.contains(&format!("pub fn {name}")),
            "WASM_EXPORTS names {name} but lib.rs has no such function"
        );
    }

    // The mount points the page's glue writes into all exist.
    for id in ["shell-navigation", "calendar-view", "pass-vaults", "pass-item-detail", "pass-health"] {
        assert!(page.contains(&format!("id=\"{id}\"")), "host page lacks container #{id}");
    }
    // No external assets: the only module source is the local
    // wasm-bindgen output beside the page.
    assert!(!page.contains("src=\"http"), "external script asset: {page}");
    assert!(!page.contains("href=\"http"), "external link asset: {page}");
    assert!(page.contains("from './il_web_client.js'"), "local wasm module import missing");
}
