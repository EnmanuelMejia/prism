//! Wave 2 end-to-end exercise: ONE suite account signing in ONCE and
//! working across TWO running services — `il-auth-service` (identity) and
//! `il-pass-service` (vault) — with the shared zero-knowledge account key
//! proven client-side, the TOTP 2FA step exercised, and the OIDC
//! authorization-code flow exchanged for a verifiable ID token.

use il_auth_service::AuthConfig;
use il_crypto::KdfParams;
use il_identity::SuiteKeys;
use il_pass_core::{AccountKeys, ItemData, LoginData};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

fn start_auth() -> (String, PathBuf, AuthConfig) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-auth-test-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = AuthConfig {
        issuer: format!("http://{addr}"),
        jwt_secret: "suite-flow-test-secret".to_string(),
    };
    let path_clone = store_path.clone();
    let config_clone = config.clone();
    std::thread::spawn(move || il_auth_service::serve(listener, &path_clone, config_clone));
    (addr, store_path, config)
}

fn start_pass() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-pass-suite-test-{}.json",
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

#[test]
fn one_signin_across_two_services() {
    let (auth_addr, auth_store, config) = start_auth();
    let (pass_addr, pass_store) = start_pass();
    // Point the Pass service's suite-session check at this auth service.
    std::env::set_var(
        "IL_AUTH_INTROSPECT_URL",
        format!("http://{auth_addr}/api/v1/introspect"),
    );

    // Both services answer the uniform platform health payload.
    for (addr, product) in [(&auth_addr, "Interstitium Identity"), (&pass_addr, "Interstitium Pass")] {
        let (status, body) = request(addr, "GET", "/health", None, None);
        assert_eq!(status, 200);
        assert_eq!(body["product"], product);
        assert_eq!(body["brand"], "Interstitium Labs");
        assert_eq!(body["status"], "ok");
    }

    // Enroll ONE suite account client-side: identity + pass enrollments
    // wrapping the same account key.
    let (suite_keys, enrollment) =
        SuiteKeys::enroll_suite("correct horse battery staple", KdfParams::reduced()).unwrap();

    let (status, body) = request(
        &auth_addr,
        "POST",
        "/api/v1/identities/register",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "display_name": "Owner",
            "enrollment": enrollment.identity,
        })),
    );
    assert_eq!(status, 201);
    let identity_id = body["identity_id"].as_str().unwrap().to_string();

    let (status, _) = request(
        &pass_addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "enrollment": enrollment.pass,
            "identity_id": identity_id,
        })),
    );
    assert_eq!(status, 201);

    // Wrong identity token is refused; the right one signs in — ONCE.
    let (status, _) = request(
        &auth_addr,
        "POST",
        "/api/v1/identities/login",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "auth_token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        })),
    );
    assert_eq!(status, 401);

    let (status, login) = request(
        &auth_addr,
        "POST",
        "/api/v1/identities/login",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "auth_token": suite_keys.identity_auth_token_b64(),
            "device_label": "Owner Pixel",
            "device_platform": "android",
        })),
    );
    assert_eq!(status, 200);
    let suite_token = login["session_token"].as_str().unwrap().to_string();

    // The identity unlock payload recovers the shared account key, and the
    // Pass payload unwraps to the very same key.
    let unlocked = SuiteKeys::unlock_identity(
        "correct horse battery staple",
        login["kdf_salt"].as_str().unwrap(),
        serde_json::from_value(login["kdf_params"].clone()).unwrap(),
        login["protected_account_key"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(unlocked.account_key_bytes(), suite_keys.account_key_bytes());

    // Session info + device registration are visible.
    let (status, info) = request(&auth_addr, "GET", "/api/v1/session", Some(&suite_token), None);
    assert_eq!(status, 200);
    assert_eq!(info["email"], "owner@example.invalid");
    let (status, devices) = request(&auth_addr, "GET", "/api/v1/devices", Some(&suite_token), None);
    assert_eq!(status, 200);
    assert_eq!(devices.as_array().unwrap().len(), 1);
    assert_eq!(devices[0]["platform"], "android");

    // THE headline: the suite token — issued by the auth service, never
    // seen by Pass before — opens the Pass vault API.
    let pass_keys = AccountKeys::from_account_key(*unlocked.account_key_bytes());
    let (record, vault) = pass_keys.create_vault("Personal").unwrap();
    let (status, _) = request(
        &pass_addr,
        "POST",
        "/api/v1/vaults",
        Some(&suite_token),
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
        &pass_addr,
        "POST",
        &format!("/api/v1/vaults/{}/items", record.id),
        Some(&suite_token),
        Some(&serde_json::to_value(&item).unwrap()),
    );
    assert_eq!(status, 201);

    // Sync under the suite session returns the ciphertext; the client
    // decrypts it back to the original item.
    let (status, sync) = request(&pass_addr, "GET", "/api/v1/sync", Some(&suite_token), None);
    assert_eq!(status, 200);
    assert_eq!(sync["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(sync["items"].as_array().unwrap().len(), 1);
    let stored: il_pass_core::StoredItem =
        serde_json::from_value(sync["items"][0].clone()).unwrap();
    let vault_key = pass_keys.open_vault(&record).unwrap();
    assert_eq!(vault_key.decrypt_item(&stored).unwrap(), data);

    // Introspection endpoint: the suite token reads active; garbage doesn't.
    let (status, intro) = request(
        &auth_addr,
        "POST",
        "/api/v1/introspect",
        None,
        Some(&json!({ "token": suite_token })),
    );
    assert_eq!(status, 200);
    assert_eq!(intro["active"], true);
    assert_eq!(intro["identity_id"], identity_id);
    let (_, intro) = request(
        &auth_addr,
        "POST",
        "/api/v1/introspect",
        None,
        Some(&json!({ "token": "not-a-token" })),
    );
    assert_eq!(intro["active"], false);

    // OIDC broker: discovery, authorize, token exchange, ID token verify.
    let (status, disco) =
        request(&auth_addr, "GET", "/.well-known/openid-configuration", None, None);
    assert_eq!(status, 200);
    assert_eq!(disco["issuer"], config.issuer);
    let authorize_path = format!(
        "/oauth2/authorize?response_type=code&client_id=il-web-app&redirect_uri={}&state=xyz",
        "https%3A%2F%2Fapp.interstitium.invalid%2Fcallback"
    );
    let (status, authz) = request(&auth_addr, "GET", &authorize_path, Some(&suite_token), None);
    assert_eq!(status, 200);
    let code = authz["code"].as_str().unwrap().to_string();
    let (status, tokens) = request(
        &auth_addr,
        "POST",
        "/oauth2/token",
        None,
        Some(&json!({
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "il-web-app",
            "redirect_uri": "https%3A%2F%2Fapp.interstitium.invalid%2Fcallback",
        })),
    );
    assert_eq!(status, 200);
    let id_token = tokens["id_token"].as_str().unwrap();
    let claims = il_auth_service::verify_id_token(&config, id_token).unwrap();
    assert_eq!(claims["sub"], identity_id);
    assert_eq!(claims["aud"], "il-web-app");
    assert_eq!(claims["email"], "owner@example.invalid");
    // Codes are single-use.
    let (status, _) = request(
        &auth_addr,
        "POST",
        "/oauth2/token",
        None,
        Some(&json!({
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "il-web-app",
            "redirect_uri": "https%3A%2F%2Fapp.interstitium.invalid%2Fcallback",
        })),
    );
    assert_eq!(status, 401);

    // TOTP 2FA: enable with a live code, then login demands the step.
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let now = il_pass_core::now_unix().max(0) as u64;
    let code_now = il_pass_core::totp_at(secret, now, 6, 30).unwrap();
    let (status, _) = request(
        &auth_addr,
        "POST",
        "/api/v1/identities/totp/enable",
        Some(&suite_token),
        Some(&json!({ "secret": secret, "code": code_now })),
    );
    assert_eq!(status, 200);

    let (status, _) = request(
        &auth_addr,
        "POST",
        "/api/v1/session/revoke",
        Some(&suite_token),
        None,
    );
    assert_eq!(status, 200);
    // Revoked everywhere: session info and Pass both refuse the token now.
    let (status, _) = request(&auth_addr, "GET", "/api/v1/session", Some(&suite_token), None);
    assert_eq!(status, 401);
    let (status, _) = request(&pass_addr, "GET", "/api/v1/vaults", Some(&suite_token), None);
    assert_eq!(status, 401);

    let (status, challenged) = request(
        &auth_addr,
        "POST",
        "/api/v1/identities/login",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "auth_token": suite_keys.identity_auth_token_b64(),
        })),
    );
    assert_eq!(status, 401);
    assert_eq!(challenged["error"], "totp_required");
    let challenge = challenged["totp_challenge"].as_str().unwrap().to_string();

    let (status, _) = request(
        &auth_addr,
        "POST",
        "/api/v1/identities/login/totp",
        None,
        Some(&json!({ "challenge": challenge, "code": "000000" })),
    );
    assert_eq!(status, 401);

    // The failed attempt consumed the challenge; log in again for a fresh one.
    let (status, challenged) = request(
        &auth_addr,
        "POST",
        "/api/v1/identities/login",
        None,
        Some(&json!({
            "email": "owner@example.invalid",
            "auth_token": suite_keys.identity_auth_token_b64(),
        })),
    );
    assert_eq!(status, 401);
    let challenge = challenged["totp_challenge"].as_str().unwrap().to_string();
    let now = il_pass_core::now_unix().max(0) as u64;
    let code_now = il_pass_core::totp_at(secret, now, 6, 30).unwrap();
    let (status, login2) = request(
        &auth_addr,
        "POST",
        "/api/v1/identities/login/totp",
        None,
        Some(&json!({ "challenge": challenge, "code": code_now })),
    );
    assert_eq!(status, 200);
    let token2 = login2["session_token"].as_str().unwrap().to_string();
    // The post-TOTP suite session works at Pass too.
    let (status, vaults) = request(&pass_addr, "GET", "/api/v1/vaults", Some(&token2), None);
    assert_eq!(status, 200);
    assert_eq!(vaults.as_array().unwrap().len(), 1);

    // Neither service's store holds the plaintext secret.
    let disk = std::fs::read_to_string(&pass_store).unwrap();
    assert!(!disk.contains("s3cret-test-value"));
    let disk = std::fs::read_to_string(&auth_store).unwrap();
    assert!(!disk.contains("correct horse"));

    std::env::remove_var("IL_AUTH_INTROSPECT_URL");
    let _ = std::fs::remove_file(&auth_store);
    let _ = std::fs::remove_file(&pass_store);
}
