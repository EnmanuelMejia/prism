//! P-4 autofill core — acceptance tests (driver run 2026-11-27).
//!
//! These pin the autofill decision discipline end to end over the
//! public API a shell uses: parse the page origin, list candidates,
//! release a payload. The security rules under test are the ones
//! the `autofill` module docs state: exact-host fill, subdomain
//! confirm, downgrade / broader-page refusal, IP exactness, and a
//! locked vault releasing nothing — not even candidate metadata.

use il_pass_core::{Item, ItemData, LoginData};
use il_web_client::autofill::{
    candidates, fill_payload, AutofillError, ConfirmReason, FillDecision, PageOrigin,
    RefuseReason, VaultUnlockState, EXTENSION_MANIFEST_JSON,
};

fn login_item(id: &str, name: &str, username: &str, password: &str, uris: &[&str]) -> Item {
    Item {
        id: id.to_string(),
        data: ItemData::Login(LoginData {
            name: name.to_string(),
            username: Some(username.to_string()),
            password: Some(password.to_string()),
            uris: uris.iter().map(|u| u.to_string()).collect(),
            totp_secret: None,
            notes: None,
            custom_fields: Vec::new(),
        }),
        created_at: 0,
        updated_at: 0,
    }
}

fn page(url: &str) -> PageOrigin {
    PageOrigin::parse(url).expect("test page URL parses")
}

#[test]
fn exact_https_origin_fills_and_releases_payload() {
    let items = vec![login_item(
        "i1",
        "GitHub",
        "enmanuel",
        "s3cret-value",
        &["https://github.com/login"],
    )];
    let p = page("https://github.com/login?next=/settings");
    let found = candidates(&p, &items, VaultUnlockState::Unlocked);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].decision, FillDecision::Fill);
    assert_eq!(found[0].username.as_deref(), Some("enmanuel"));
    let payload = fill_payload(&p, &items[0], VaultUnlockState::Unlocked).expect("fill releases");
    assert_eq!(payload.username.as_deref(), Some("enmanuel"));
    assert_eq!(payload.password.as_deref(), Some("s3cret-value"));
}

#[test]
fn candidate_never_carries_the_password() {
    let items = vec![login_item(
        "i1",
        "GitHub",
        "enmanuel",
        "s3cret-value",
        &["https://github.com"],
    )];
    let p = page("https://github.com/");
    let found = candidates(&p, &items, VaultUnlockState::Unlocked);
    let rendered = format!("{:?}", found);
    assert!(
        !rendered.contains("s3cret-value"),
        "candidate debug output must not contain the password: {rendered}"
    );
}

#[test]
fn subdomain_page_needs_confirmation_and_releases_nothing() {
    let items = vec![login_item(
        "i1",
        "Example",
        "u",
        "pw",
        &["https://example.com"],
    )];
    let p = page("https://login.example.com/");
    let found = candidates(&p, &items, VaultUnlockState::Unlocked);
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].decision,
        FillDecision::Confirm(ConfirmReason::SubdomainOfStoredHost)
    );
    assert_eq!(
        fill_payload(&p, &items[0], VaultUnlockState::Unlocked),
        Err(AutofillError::ConfirmationRequired(
            ConfirmReason::SubdomainOfStoredHost
        ))
    );
}

#[test]
fn broader_page_is_refused_outright() {
    // Stored for login.example.com; the page is example.com — the
    // credential's scope is narrower than the page, never offered.
    let items = vec![login_item(
        "i1",
        "Example",
        "u",
        "pw",
        &["https://login.example.com"],
    )];
    let p = page("https://example.com/");
    assert!(candidates(&p, &items, VaultUnlockState::Unlocked).is_empty());
    assert_eq!(
        fill_payload(&p, &items[0], VaultUnlockState::Unlocked),
        Err(AutofillError::Refused(
            RefuseReason::StoredMoreSpecificThanPage
        ))
    );
}

#[test]
fn https_credential_never_fills_an_http_page() {
    let items = vec![login_item(
        "i1",
        "Bank",
        "u",
        "pw",
        &["https://bank.example.com"],
    )];
    let p = page("http://bank.example.com/");
    assert!(candidates(&p, &items, VaultUnlockState::Unlocked).is_empty());
    assert_eq!(
        fill_payload(&p, &items[0], VaultUnlockState::Unlocked),
        Err(AutofillError::Refused(RefuseReason::SchemeDowngrade))
    );
}

#[test]
fn unrelated_host_is_not_a_candidate() {
    let items = vec![login_item(
        "i1",
        "GitHub",
        "u",
        "pw",
        &["https://github.com"],
    )];
    // Suffix lookalike: github.com.evil.example must not match.
    let p = page("https://github.com.evil.example/");
    assert!(candidates(&p, &items, VaultUnlockState::Unlocked).is_empty());
    assert_eq!(
        fill_payload(&p, &items[0], VaultUnlockState::Unlocked),
        Err(AutofillError::Refused(RefuseReason::NoHostRelation))
    );
}

#[test]
fn locked_vault_yields_no_candidates_and_no_payload() {
    let items = vec![login_item(
        "i1",
        "GitHub",
        "enmanuel",
        "s3cret-value",
        &["https://github.com"],
    )];
    let p = page("https://github.com/");
    assert!(candidates(&p, &items, VaultUnlockState::Locked).is_empty());
    assert_eq!(
        fill_payload(&p, &items[0], VaultUnlockState::Locked),
        Err(AutofillError::Locked)
    );
}

#[test]
fn scheme_less_stored_uri_fills_https_but_only_confirms_on_http() {
    let items = vec![login_item("i1", "Plain", "u", "pw", &["example.com"])];
    let https_page = page("https://example.com/");
    let found = candidates(&https_page, &items, VaultUnlockState::Unlocked);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].decision, FillDecision::Fill);

    let http_page = page("http://example.com/");
    let found = candidates(&http_page, &items, VaultUnlockState::Unlocked);
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].decision,
        FillDecision::Confirm(ConfirmReason::UnschemedStoredUriOnHttpPage)
    );
}

#[test]
fn http_stored_uri_on_https_page_is_a_scheme_upgrade_confirm() {
    let items = vec![login_item(
        "i1",
        "Old",
        "u",
        "pw",
        &["http://example.com"],
    )];
    let p = page("https://example.com/");
    let found = candidates(&p, &items, VaultUnlockState::Unlocked);
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].decision,
        FillDecision::Confirm(ConfirmReason::SchemeUpgrade)
    );
}

#[test]
fn explicit_port_mismatch_is_refused_default_ports_normalize() {
    let items = vec![login_item(
        "i1",
        "Dev",
        "u",
        "pw",
        &["https://dev.example.com:8443"],
    )];
    let wrong_port = page("https://dev.example.com:9443/");
    assert!(candidates(&wrong_port, &items, VaultUnlockState::Unlocked).is_empty());
    assert_eq!(
        fill_payload(&wrong_port, &items[0], VaultUnlockState::Unlocked),
        Err(AutofillError::Refused(RefuseReason::PortMismatch))
    );
    // The matching explicit port fills.
    let right_port = page("https://dev.example.com:8443/app");
    assert_eq!(
        candidates(&right_port, &items, VaultUnlockState::Unlocked).len(),
        1
    );
    // An explicitly written default port equals the default origin.
    let items2 = vec![login_item(
        "i2",
        "Web",
        "u",
        "pw",
        &["https://example.com:443"],
    )];
    let p = page("https://example.com/");
    assert_eq!(candidates(&p, &items2, VaultUnlockState::Unlocked).len(), 1);
}

#[test]
fn ip_hosts_match_exactly_only() {
    let items = vec![login_item(
        "i1",
        "Router",
        "admin",
        "pw",
        &["http://192.168.0.1"],
    )];
    let exact = page("http://192.168.0.1/status");
    assert_eq!(candidates(&exact, &items, VaultUnlockState::Unlocked).len(), 1);
    let other = page("http://192.168.0.2/");
    assert!(candidates(&other, &items, VaultUnlockState::Unlocked).is_empty());
}

#[test]
fn best_uri_wins_and_non_login_items_are_ignored() {
    let mut items = vec![login_item(
        "i1",
        "Multi",
        "u",
        "pw",
        &["https://example.com", "https://app.example.com"],
    )];
    items.push(Item {
        id: "n1".to_string(),
        data: ItemData::SecureNote(il_pass_core::NoteData {
            name: "note".to_string(),
            text: "not a login".to_string(),
        }),
        created_at: 0,
        updated_at: 0,
    });
    // On app.example.com the second URI is an exact Fill and must
    // win over the first URI's subdomain Confirm.
    let p = page("https://app.example.com/");
    let found = candidates(&p, &items, VaultUnlockState::Unlocked);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].decision, FillDecision::Fill);
    assert_eq!(found[0].matched_uri, "https://app.example.com");
    assert_eq!(
        fill_payload(&p, &items[1], VaultUnlockState::Unlocked),
        Err(AutofillError::NotALogin)
    );
}

#[test]
fn page_origin_parse_rejects_userinfo_and_non_http_schemes() {
    assert!(PageOrigin::parse("https://user:pw@example.com/").is_err());
    assert!(PageOrigin::parse("ftp://example.com/").is_err());
    assert!(PageOrigin::parse("example.com/no-scheme").is_err());
    assert!(PageOrigin::parse("https://").is_err());
    // Host case + trailing dot normalize away.
    let p = page("https://EXAMPLE.com./path");
    assert_eq!(p.host, "example.com");
    assert_eq!(p.origin_string(), "https://example.com");
}

#[test]
fn extension_manifest_is_mv3_with_minimal_permissions() {
    let manifest: serde_json::Value =
        serde_json::from_str(EXTENSION_MANIFEST_JSON).expect("manifest template parses");
    assert_eq!(manifest["manifest_version"], 3);
    let permissions: Vec<&str> = manifest["permissions"]
        .as_array()
        .expect("permissions array")
        .iter()
        .map(|v| v.as_str().expect("permission string"))
        .collect();
    assert_eq!(permissions, vec!["activeTab", "scripting"]);
    assert_eq!(
        manifest["host_permissions"].as_array().map(|a| a.len()),
        Some(0)
    );
    assert!(
        !EXTENSION_MANIFEST_JSON.contains("<all_urls>"),
        "the manifest must never request all-urls access"
    );
}
