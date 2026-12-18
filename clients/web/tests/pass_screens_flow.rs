//! W2 Pass screen-layer completion (driver run 2026-11-28) exercise
//! of the web app's remaining vault screens: the item edit form, the
//! password generator screen, and the import form + report screens,
//! mirroring `pass_render_flow.rs`: the login fixture is seeded
//! through the real `il-pass-service` and decrypted through the real
//! [`PassModule`] before rendering; the remaining kinds and the
//! import report are pure fixtures over the core types (the
//! renderers are pure functions of them).
//!
//! Pins: the edit form pre-fills non-secret fields (escaped) and
//! NEVER pre-fills a secret of any kind (password, TOTP secret, card
//! number/code, SSH private key, concealed custom fields render as
//! empty password inputs carrying only a set/not-set status);
//! passkey items render no edit form; the generator screen renders
//! the caller's candidate in full (escaped — the core symbol set
//! includes `<`/`>`) and its empty state; the import report's counts
//! are the fixture report's counts, its verdict follows
//! `reconciles()`, and skip reasons are escaped; the JSON export
//! surface behind the new wasm exports delegates byte-identically
//! and errors honestly (including an unknown generator mode).

use il_crypto::KdfParams;
use il_pass_core::import::ImportReport;
use il_pass_core::{
    AccountKeys, CardData, CustomField, Item, ItemData, LoginData, PasskeyData, SshKeyData,
    TotpData,
};
use il_web_client::render::{self, GeneratorMode};
use il_web_client::{json_render, PassModule, PassModuleClient};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static STORE_SEQ: AtomicUsize = AtomicUsize::new(0);

const HOSTILE_NAME: &str = "<script>alert(1)</script>";
const ESCAPED_NAME: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";
const FIXTURE_PASSWORD: &str = "Correct-Horse-Battery-42!";
const FIXTURE_TOTP: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn start_pass() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seq = STORE_SEQ.fetch_add(1, Ordering::SeqCst);
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-pass-screens-test-{}-{}.json",
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_file(&store_path);
    std::thread::spawn(move || il_pass_service::serve(listener, &store_path));
    addr
}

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

fn login_data(name: &str) -> ItemData {
    ItemData::Login(LoginData {
        name: name.into(),
        username: Some("owner@example.invalid".into()),
        password: Some(FIXTURE_PASSWORD.to_string()),
        uris: vec!["https://example.invalid".into()],
        totp_secret: Some(FIXTURE_TOTP.to_string()),
        notes: Some("fixture notes".into()),
        custom_fields: vec![
            CustomField { name: "PIN".into(), value: "1234".into(), concealed: true },
            CustomField { name: "Hint".into(), value: "public hint".into(), concealed: false },
        ],
    })
}

fn pure_item(id: &str, data: ItemData) -> Item {
    Item { id: id.into(), data, created_at: 1_700_000_000, updated_at: 1_700_000_000 }
}

// ---------------------------------------------------------------------------
// Item edit form — pre-fill discipline
// ---------------------------------------------------------------------------

#[test]
fn edit_form_prefills_non_secrets_and_never_prefills_secrets() {
    let (mut module, vault_id) = setup_module("Personal");
    module.add_item(&vault_id, &login_data(HOSTILE_NAME)).unwrap();
    let items = module.decrypt_items().unwrap();
    let html = render::render_pass_item_edit_form(&items[0]);
    assert_eq!(html, render::render_pass_item_edit_form(&items[0]), "render must be deterministic");

    assert!(html.contains("<form class=\"pass-item-edit-form\""), "form: {html}");
    assert!(html.contains(&format!("data-item-id=\"{}\"", items[0].id)), "id: {html}");
    assert!(html.contains("data-kind=\"login\""), "kind: {html}");
    // Non-secret fields pre-fill, escaped (in attribute values too).
    assert!(html.contains(&format!("value=\"{ESCAPED_NAME}\"")), "name pre-fill: {html}");
    assert!(!html.contains("<script>"), "raw <script> leaked: {html}");
    assert!(html.contains("value=\"owner@example.invalid\""), "username pre-fill: {html}");
    assert!(html.contains("https://example.invalid"), "URI pre-fill: {html}");
    assert!(html.contains("fixture notes"), "notes pre-fill: {html}");
    assert!(html.contains("value=\"public hint\""), "plain custom field pre-fill: {html}");
    // Secrets NEVER pre-fill: no secret value appears anywhere, and
    // each secret input is an empty password input with a status.
    assert!(!html.contains(FIXTURE_PASSWORD), "password leaked into edit form: {html}");
    assert!(!html.contains(FIXTURE_TOTP), "TOTP secret leaked into edit form: {html}");
    assert!(!html.contains("1234"), "concealed custom field leaked into edit form: {html}");
    assert!(html.contains("name=\"password\" value=\"\""), "password input: {html}");
    assert!(html.contains("name=\"totp_secret\" value=\"\""), "totp input: {html}");
    assert!(html.contains("data-secret-status=\"set\""), "secret status: {html}");
    assert!(html.contains("Leave a secret field blank to keep its current value."), "note: {html}");
}

#[test]
fn edit_form_masks_card_totp_and_ssh_secrets_and_refuses_passkey_editing() {
    // Card: number + code never pre-fill; holder/expiry do.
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
    let html = render::render_pass_item_edit_form(&card);
    assert!(html.contains("value=\"Owner &lt;One&gt;\""), "holder: {html}");
    assert!(html.contains("name=\"exp_month\" value=\"12\""), "expiry month: {html}");
    assert!(html.contains("name=\"exp_year\" value=\"2030\""), "expiry year: {html}");
    assert!(!html.contains("4111"), "card number leaked: {html}");
    assert!(!html.contains("4242"), "card number leaked (last four included): {html}");
    assert!(!html.contains("987"), "card code leaked: {html}");
    assert!(html.contains("name=\"number\" value=\"\""), "number input: {html}");
    assert!(html.contains("name=\"code\" value=\"\""), "code input: {html}");

    // TOTP item: the secret never pre-fills; issuer/account/digits do.
    let totp = pure_item(
        "item-totp",
        ItemData::Totp(TotpData {
            name: "Fixture TOTP".into(),
            secret: FIXTURE_TOTP.to_string(),
            issuer: Some("Example".into()),
            account: Some("owner@example.invalid".into()),
            digits: 6,
            period: 30,
        }),
    );
    let html = render::render_pass_item_edit_form(&totp);
    assert!(html.contains("value=\"Example\""), "issuer: {html}");
    assert!(html.contains("name=\"digits\" value=\"6\""), "digits: {html}");
    assert!(!html.contains(FIXTURE_TOTP), "TOTP secret leaked: {html}");
    assert!(html.contains("name=\"secret\" value=\"\""), "secret input: {html}");

    // SSH key: private key never pre-fills; public material does.
    let ssh = pure_item(
        "item-ssh",
        ItemData::SshKey(SshKeyData {
            name: "Fixture Key".into(),
            private_key: "PRIVATE-KEY-MATERIAL".into(),
            public_key: Some("ssh-ed25519 AAAAFIXTURE".into()),
            fingerprint: Some("SHA256:fixture".into()),
        }),
    );
    let html = render::render_pass_item_edit_form(&ssh);
    assert!(html.contains("SHA256:fixture"), "fingerprint: {html}");
    assert!(html.contains("ssh-ed25519 AAAAFIXTURE"), "public key: {html}");
    assert!(!html.contains("PRIVATE-KEY-MATERIAL"), "private key leaked: {html}");
    assert!(html.contains("name=\"private_key\" value=\"\""), "private key input: {html}");

    // Passkey: no edit form at all, with the reason stated.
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
    let html = render::render_pass_item_edit_form(&passkey);
    assert!(!html.contains("<form"), "passkey must render no form: {html}");
    assert!(html.contains("data-empty-state=\"pass-edit-passkey\""), "passkey note: {html}");
    assert!(html.contains("example.invalid"), "rp id: {html}");
}

// ---------------------------------------------------------------------------
// Generator screen
// ---------------------------------------------------------------------------

#[test]
fn generator_screen_renders_the_core_candidate_and_its_empty_state() {
    // The candidate comes from the real core generator (P-5).
    let candidate = il_pass_core::generate_password(24, true);
    assert_eq!(candidate.chars().count(), 24);
    let html = render::render_pass_generator(&candidate, GeneratorMode::Password, 24, true);
    assert_eq!(
        html,
        render::render_pass_generator(&candidate, GeneratorMode::Password, 24, true),
        "render must be deterministic"
    );
    assert!(html.contains("data-mode=\"password\" data-size=\"24\" data-symbols=\"true\""), "meta: {html}");
    assert!(
        html.contains(&format!("value=\"{}\"", render::escape_html(&candidate))),
        "candidate missing or unescaped: {html}"
    );
    assert!(html.contains("24 characters"), "length line: {html}");

    // A hostile candidate (the symbol set includes <, >, &) is escaped.
    let hostile = "a<b>&\"c'";
    let html = render::render_pass_generator(hostile, GeneratorMode::Passphrase, 4, false);
    assert!(html.contains("data-mode=\"passphrase\""), "mode: {html}");
    assert!(html.contains("a&lt;b&gt;&amp;&quot;c&#39;"), "candidate not escaped: {html}");
    assert!(!html.contains(hostile), "raw candidate leaked: {html}");

    // Empty candidate renders the named empty state.
    let html = render::render_pass_generator("", GeneratorMode::Password, 20, true);
    assert!(html.contains("data-empty-state=\"pass-generator\""), "empty state: {html}");
}

// ---------------------------------------------------------------------------
// Import screens
// ---------------------------------------------------------------------------

#[test]
fn import_form_and_report_render_the_report_exactly() {
    let form = render::render_pass_import_form();
    assert_eq!(form, render::render_pass_import_form(), "form must be deterministic");
    assert!(form.contains("<form class=\"pass-import-form\""), "form: {form}");
    assert!(form.contains("name=\"export_file\""), "file input: {form}");
    assert!(form.contains("name=\"export_json\""), "paste area: {form}");
    assert!(form.contains("only ciphertext is sent"), "honesty note: {form}");

    let report = ImportReport {
        vaults_seen: 2,
        items_seen: 5,
        items_imported: 3,
        items_skipped: 2,
        extra_items_created: 1,
        logins: 2,
        notes: 1,
        cards: 0,
        identities: 0,
        totps: 1,
        skip_reasons: vec![
            "vault <A>: unsupported item type".into(),
            "vault B: duplicate".into(),
        ],
    };
    assert!(report.reconciles());
    let html = render::render_pass_import_report(&report);
    assert_eq!(html, render::render_pass_import_report(&report), "render must be deterministic");
    assert!(html.contains("data-vaults-seen=\"2\""), "counts: {html}");
    assert!(html.contains("data-items-seen=\"5\""), "counts: {html}");
    assert!(html.contains("data-items-imported=\"3\""), "counts: {html}");
    assert!(html.contains("data-items-skipped=\"2\""), "counts: {html}");
    assert!(html.contains("data-extra-items=\"1\""), "counts: {html}");
    assert!(html.contains("data-stored-items=\"4\""), "stored total: {html}");
    assert!(html.contains("data-reconciles=\"true\""), "verdict attr: {html}");
    assert!(html.contains("data-verdict=\"reconciled\""), "verdict: {html}");
    assert!(html.contains("data-kind=\"logins\" data-count=\"2\""), "kind counts: {html}");
    assert!(html.contains("data-kind=\"totps\" data-count=\"1\""), "kind counts: {html}");
    // Skip reasons render escaped.
    assert!(html.contains("vault &lt;A&gt;: unsupported item type"), "skip reason: {html}");
    assert!(!html.contains("<A>"), "raw skip reason leaked: {html}");

    // A non-reconciling report renders FAILED, never success.
    let bad = ImportReport { items_seen: 9, ..report.clone() };
    assert!(!bad.reconciles());
    let html = render::render_pass_import_report(&bad);
    assert!(html.contains("data-reconciles=\"false\""), "verdict attr: {html}");
    assert!(html.contains("data-verdict=\"failed\""), "verdict: {html}");

    // The zero report (the host page's initial state) reconciles
    // trivially and names the no-skips line.
    let html = render::render_pass_import_report(&ImportReport::default());
    assert!(html.contains("data-verdict=\"reconciled\""), "zero verdict: {html}");
    assert!(html.contains("No items were skipped."), "zero skips: {html}");
}

// ---------------------------------------------------------------------------
// JSON export surface (behind the new wasm exports)
// ---------------------------------------------------------------------------

#[test]
fn new_json_exports_delegate_byte_identically_and_error_honestly() {
    let (mut module, vault_id) = setup_module("Personal");
    module.add_item(&vault_id, &login_data("weak")).unwrap();
    let item = module.decrypt_items().unwrap().into_iter().next().unwrap();

    assert_eq!(
        json_render::render_pass_item_edit_form_json(&serde_json::to_string(&item).unwrap()),
        render::render_pass_item_edit_form(&item)
    );

    let candidate = il_pass_core::generate_passphrase(4, "-");
    let via_json = json_render::render_pass_generator_json(
        &serde_json::json!({ "candidate": candidate, "mode": "passphrase", "size": 4, "symbols": false })
            .to_string(),
    );
    assert_eq!(
        via_json,
        render::render_pass_generator(&candidate, GeneratorMode::Passphrase, 4, false)
    );

    let report = ImportReport {
        vaults_seen: 1,
        items_seen: 1,
        items_imported: 1,
        items_skipped: 0,
        extra_items_created: 0,
        logins: 1,
        notes: 0,
        cards: 0,
        identities: 0,
        totps: 0,
        skip_reasons: vec![],
    };
    assert_eq!(
        json_render::render_pass_import_report_json(&serde_json::to_string(&report).unwrap()),
        render::render_pass_import_report(&report)
    );

    // Malformed payloads and an unknown generator mode yield the
    // named error section, never a panic and never fabricated markup.
    for (label, html) in [
        ("edit form", json_render::render_pass_item_edit_form_json("[]")),
        ("generator", json_render::render_pass_generator_json("{}")),
        (
            "generator mode",
            json_render::render_pass_generator_json(
                &serde_json::json!({ "candidate": "x", "mode": "emoji", "size": 3 }).to_string(),
            ),
        ),
        ("import report", json_render::render_pass_import_report_json("{}")),
    ] {
        assert!(html.contains("data-empty-state=\"error\""), "{label}: {html}");
        assert!(!html.contains("pass-item-edit-form"), "{label} fabricated markup: {html}");
        assert!(!html.contains("pass-generator-candidate"), "{label} fabricated markup: {html}");
        assert!(!html.contains("import-summary"), "{label} fabricated markup: {html}");
    }
}
