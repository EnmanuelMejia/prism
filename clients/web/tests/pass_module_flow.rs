//! Wave 1b slice exercise, through the desktop web app's own client core:
//! the web app signs in ONCE through Interstitium Identity and then works
//! in its first module — Pass — against the running Pass service, using
//! the suite session (no second login), decrypting everything client-side.

use il_auth_service::AuthConfig;
use il_crypto::KdfParams;
use il_identity::SuiteKeys;
use il_pass_core::{AccountKeys, ItemData, LoginData};
use il_web_client::{IdentityClient, PassModuleClient, WebShell};
use std::net::TcpListener;
use std::path::PathBuf;

fn start_auth() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-auth-test-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = AuthConfig {
        issuer: format!("http://{addr}"),
        jwt_secret: "web-flow-test-secret".to_string(),
    };
    std::thread::spawn(move || il_auth_service::serve(listener, &store_path, config));
    addr
}

fn start_pass() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-pass-test-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&store_path);
    std::thread::spawn(move || il_pass_service::serve(listener, &store_path));
    addr
}

#[test]
fn web_app_signs_in_once_and_uses_pass_module() {
    let auth_addr = start_auth();
    let pass_addr = start_pass();
    std::env::set_var(
        "IL_AUTH_INTROSPECT_URL",
        format!("http://{auth_addr}/api/v1/introspect"),
    );
    let identity = IdentityClient::new(format!("http://{auth_addr}"));
    let pass = PassModuleClient::new(format!("http://{pass_addr}"));

    // The shell renders the whole suite, Pass included.
    assert!(WebShell::navigation().iter().any(|m| m.id == "pass"));
    assert_eq!(identity.health().unwrap()["product"], "Interstitium Identity");
    assert_eq!(pass.health().unwrap()["product"], "Interstitium Pass");

    // One suite enrollment, registered at both services through the
    // web app's clients.
    let (suite_keys, enrollment) =
        SuiteKeys::enroll_suite("correct horse battery staple", KdfParams::reduced()).unwrap();
    let identity_id = identity
        .register("owner@example.invalid", "Owner", &enrollment.identity)
        .unwrap();
    pass.register("owner@example.invalid", &enrollment.pass, Some(&identity_id))
        .unwrap();

    // ONE sign-in (identity), then the Pass module works on that session.
    let login = identity.login("owner@example.invalid", &suite_keys).unwrap();
    let session = login["session_token"].as_str().unwrap().to_string();
    let info = identity.session_info(&session).unwrap();
    assert_eq!(info["email"], "owner@example.invalid");

    let unlocked = SuiteKeys::unlock_identity(
        "correct horse battery staple",
        login["kdf_salt"].as_str().unwrap(),
        serde_json::from_value(login["kdf_params"].clone()).unwrap(),
        login["protected_account_key"].as_str().unwrap(),
    )
    .unwrap();
    let pass_keys = AccountKeys::from_account_key(*unlocked.account_key_bytes());
    let (record, vault) = pass_keys.create_vault("Personal").unwrap();
    pass.create_vault(&session, &record).unwrap();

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
    pass.create_item(&session, &record.id, &item).unwrap();

    let (vaults, items) = pass.sync(&session).unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(items.len(), 1);
    let vault_key = pass_keys.open_vault(&vaults[0]).unwrap();
    assert_eq!(vault_key.decrypt_name(&vaults[0]).unwrap(), "Personal");
    assert_eq!(vault_key.decrypt_item(&items[0]).unwrap(), data);

    // Signing out at the identity revokes the session everywhere.
    identity.revoke(&session).unwrap();
    assert!(pass.list_vaults(&session).is_err());
    assert!(identity.session_info(&session).is_err());

    std::env::remove_var("IL_AUTH_INTROSPECT_URL");
}
