//! End-to-end exercise of the Interstitium Org service API over real
//! HTTP: the real org model behind the real service on a real TCP
//! socket, with the store on disk. Covers every behavior the lane
//! brief names, including the honesty seams: the production domain
//! prover is NotWired (a token-correct verify leaves the domain
//! unverified), SSO/provisioning entries are config records only,
//! and admin reset/impersonation are recorded, never executed here.

use il_org_service::{
    attempt_domain_verification, Domain, DomainProver, OrgConfig, ProofResult, ServiceAuth,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";
const CAROL: &str = "tok-carol";
const DAVE: &str = "tok-dave";
const EVE: &str = "tok-eve";

/// Test double for the DomainProver seam: proves every token-correct
/// attempt (the token hash check runs before the prover is asked).
struct AlwaysProver;
impl DomainProver for AlwaysProver {
    fn prove(&self, _domain: &str, _raw_token: &str) -> ProofResult {
        ProofResult::Proved
    }
}

fn auth_config() -> OrgConfig {
    OrgConfig {
        auth: ServiceAuth::new(
            &[
                (OWNER, "owner@example.com"),
                (ALICE, "alice@example.com"),
                (BOB, "bob@example.com"),
                (CAROL, "carol@example.com"),
                (DAVE, "dave-acct-1"),
                (EVE, "eve@example.com"),
            ],
            None,
        ),
    }
}

fn fresh_store() -> PathBuf {
    let store_path = std::env::temp_dir().join(format!(
        "il-org-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    store_path
}

fn start_server_at(store_path: PathBuf, proving: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        if proving {
            il_org_service::serve_with_prover(
                listener,
                &store_path,
                auth_config(),
                Arc::new(AlwaysProver),
            );
        } else {
            il_org_service::serve(listener, &store_path, auth_config());
        }
    });
    addr
}

fn start_server() -> (String, PathBuf) {
    let store = fresh_store();
    (start_server_at(store.clone(), false), store)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(body_text).unwrap_or(Value::Null))
}

/// Create an org as OWNER; returns (org_id, owner_member_id).
fn create_org(addr: &str, name: &str, extra: Value) -> (String, String) {
    let mut payload = json!({ "name": name });
    if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    let (status, body) = request(addr, "POST", "/api/v1/orgs", Some(OWNER), Some(&payload));
    assert_eq!(status, 201, "create org: {body}");
    (
        body["id"].as_str().unwrap().to_string(),
        body["members"][0]["id"].as_str().unwrap().to_string(),
    )
}

/// Invite `email` and accept it with `token`; returns the member id.
fn invite_and_accept(addr: &str, org: &str, email: &str, token: &str, role: &str) -> String {
    let (status, invite) = request(
        addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites"),
        Some(OWNER),
        Some(&json!({ "email": email, "role": role })),
    );
    assert_eq!(status, 201, "invite {email}: {invite}");
    let member_id = invite["id"].as_str().unwrap().to_string();
    assert_eq!(invite["status"], "pending");
    let (status, accepted) = request(
        addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites/{member_id}/accept"),
        Some(token),
        None,
    );
    assert_eq!(status, 200, "accept {email}: {accepted}");
    assert_eq!(accepted["status"], "active");
    member_id
}

#[test]
fn unauthenticated_is_401_and_health_is_public() {
    let (addr, _store) = start_server();
    let (status, body) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["product"], "Interstitium Org");
    assert_eq!(body["service"], "il-org-service");

    for (method, path) in [
        ("GET", "/api/v1/orgs"),
        ("POST", "/api/v1/orgs"),
        ("GET", "/api/v1/orgs/some-org"),
        ("GET", "/api/v1/orgs/some-org/audit"),
    ] {
        let (status, body) = request(&addr, method, path, None, None);
        assert_eq!(status, 401, "{method} {path}: {body}");
        assert_eq!(body["code"], "unauthorized");
        let (status, _) = request(&addr, method, path, Some("bogus-token"), None);
        assert_eq!(status, 401, "{method} {path} with bogus token");
    }
}

#[test]
fn org_create_and_domain_token_flow_not_wired() {
    let (addr, _store) = start_server();
    let (org, _owner_member) = create_org(&addr, "Acme Org", json!({}));

    // The creator is the sole Owner member.
    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["owner_account"], "owner@example.com");
    assert_eq!(body["members"][0]["role"], "Owner");
    assert_eq!(body["members"][0]["status"], "active");

    // Add a domain: the raw token comes back exactly once.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains"),
        Some(OWNER),
        Some(&json!({ "name": "Example.COM" })),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["domain"]["name"], "example.com");
    assert_eq!(body["domain"]["verified"], false);
    // The token hash is never exposed.
    assert!(body["domain"].get("verification_token_hash").is_none());
    let token = body["verification_token"].as_str().unwrap().to_string();

    // Wrong token -> typed error.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains/example.com/verify"),
        Some(OWNER),
        Some(&json!({ "token": "wrong-token" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "domain_token_mismatch");

    // Correct token, production prover NotWired -> 409, still unverified.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains/example.com/verify"),
        Some(OWNER),
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "domain_proof_not_wired");
    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["domains"][0]["verified"], false);

    // Rotate: the old token stops matching, the new one matches (and
    // still cannot prove through the NotWired production prover).
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains/example.com/rotate-token"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let new_token = body["verification_token"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains/example.com/verify"),
        Some(OWNER),
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "domain_token_mismatch");
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains/example.com/verify"),
        Some(OWNER),
        Some(&json!({ "token": new_token })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "domain_proof_not_wired");
}

#[test]
fn domain_double_proves_verified() {
    // Pure-function level: the double proves, a wrong token faults
    // before the prover is consulted, NotWired leaves state untouched.
    let raw = "test-token-123";
    let mut domain = Domain {
        name: "example.com".to_string(),
        verified: false,
        verification_token_hash: il_platform::session_hash(raw),
        added_at: 1,
        verified_at: None,
    };
    assert_eq!(
        attempt_domain_verification(&mut domain, "nope", &AlwaysProver),
        Err(il_org_service::DomainVerifyFault::TokenMismatch)
    );
    assert!(!domain.verified);
    assert_eq!(
        attempt_domain_verification(&mut domain, raw, &il_org_service::NotWiredDomainProver),
        Ok(ProofResult::NotWired)
    );
    assert!(!domain.verified);
    assert_eq!(
        attempt_domain_verification(&mut domain, raw, &AlwaysProver),
        Ok(ProofResult::Proved)
    );
    assert!(domain.verified);
    assert!(domain.verified_at.is_some());

    // HTTP level: a server driven with the double verifies end to end.
    let store = fresh_store();
    let addr = start_server_at(store, true);
    let (org, _) = create_org(&addr, "Proving Org", json!({}));
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains"),
        Some(OWNER),
        Some(&json!({ "name": "proved.example.com" })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["verification_token"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains/proved.example.com/verify"),
        Some(OWNER),
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["domain"]["verified"], true);
}

#[test]
fn invite_accept_and_role_flows() {
    let (addr, _store) = start_server();
    let (org, _owner_member) = create_org(&addr, "People Org", json!({}));

    // Invite by email; a different account cannot accept it.
    let (status, invite) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites"),
        Some(OWNER),
        Some(&json!({ "email": "alice@example.com", "role": "Member" })),
    );
    assert_eq!(status, 201, "{invite}");
    let alice_id = invite["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites/{alice_id}/accept"),
        Some(EVE),
        None,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "invite_mismatch");
    // The invited account (Bearer identity == invite email) accepts.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites/{alice_id}/accept"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "active");
    assert_eq!(body["account_id"], "alice@example.com");

    // Invite naming the account id directly: DAVE's identity is the
    // auth-service account id, not his email.
    let (status, invite) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites"),
        Some(OWNER),
        Some(&json!({ "email": "dave@example.com", "account_id": "dave-acct-1" })),
    );
    assert_eq!(status, 201, "{invite}");
    let dave_id = invite["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites/{dave_id}/accept"),
        Some(DAVE),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["account_id"], "dave-acct-1");

    // Invites cannot grant Owner, and duplicates are conflicts.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites"),
        Some(OWNER),
        Some(&json!({ "email": "mallory@example.com", "role": "Owner" })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_role");
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites"),
        Some(OWNER),
        Some(&json!({ "email": "alice@example.com" })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "duplicate_member");

    // Custom role record, then assignment + builtin promotion.
    let (status, role) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/roles"),
        Some(OWNER),
        Some(&json!({ "name": "Vault Keeper", "permissions": ["pass:vaults:read", "org:admin"] })),
    );
    assert_eq!(status, 201, "{role}");
    let role_id = role["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/members/{alice_id}/role"),
        Some(OWNER),
        Some(&json!({ "custom_role_id": role_id })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["custom_role_id"], role_id);
    // A role in use cannot be deleted.
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/orgs/{org}/roles/{role_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "role_in_use");
    // Promote Alice to Admin.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/members/{alice_id}/role"),
        Some(OWNER),
        Some(&json!({ "role": "Admin" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["role"], "Admin");
}

#[test]
fn owner_transfer_and_last_owner_protection() {
    let (addr, _store) = start_server();
    let (org, owner_member) = create_org(&addr, "Transfer Org", json!({}));
    let alice_id = invite_and_accept(&addr, &org, "alice@example.com", ALICE, "Member");

    // The only Owner cannot be removed or suspended.
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/orgs/{org}/members/{owner_member}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "last_owner_protected");
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/members/{owner_member}/suspend"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "last_owner_protected");

    // A non-owner cannot transfer ownership.
    let bob_id = invite_and_accept(&addr, &org, "bob@example.com", BOB, "Member");
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/transfer-owner"),
        Some(BOB),
        Some(&json!({ "new_owner_member_id": bob_id })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden_not_owner");

    // Transfer to a pending member is refused.
    let (status, invite) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites"),
        Some(OWNER),
        Some(&json!({ "email": "carol@example.com" })),
    );
    assert_eq!(status, 201);
    let carol_id = invite["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/transfer-owner"),
        Some(OWNER),
        Some(&json!({ "new_owner_member_id": carol_id })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "member_not_active");

    // Transfer to active Alice: she becomes Owner, old owner -> Admin.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/transfer-owner"),
        Some(OWNER),
        Some(&json!({ "new_owner_member_id": alice_id })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["owner_account"], "alice@example.com");
    let members = body["members"].as_array().unwrap();
    let new_owner = members.iter().find(|m| m["id"] == alice_id).unwrap();
    assert_eq!(new_owner["role"], "Owner");
    let old_owner = members.iter().find(|m| m["id"] == owner_member).unwrap();
    assert_eq!(old_owner["role"], "Admin");

    // The new Owner can now remove the old owner (an Admin).
    let (status, body) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/orgs/{org}/members/{owner_member}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["removed"], true);
}

#[test]
fn group_membership_resolution() {
    let (addr, _store) = start_server();
    let (org, owner_member) = create_org(&addr, "Groups Org", json!({}));
    let alice_id = invite_and_accept(&addr, &org, "alice@example.com", ALICE, "Member");
    let bob_id = invite_and_accept(&addr, &org, "bob@example.com", BOB, "Member");
    let carol_id = invite_and_accept(&addr, &org, "carol@example.com", CAROL, "Member");
    let _ = owner_member;

    // Unknown member ids are rejected.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/groups"),
        Some(OWNER),
        Some(&json!({ "name": "Bad", "member_ids": ["no-such-member"] })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "unknown_member");

    let (status, g1) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/groups"),
        Some(OWNER),
        Some(&json!({ "name": "Eng", "member_ids": [alice_id, bob_id] })),
    );
    assert_eq!(status, 201, "{g1}");
    let g1_id = g1["id"].as_str().unwrap().to_string();
    let (status, g2) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/groups"),
        Some(OWNER),
        Some(&json!({ "name": "Ops", "member_ids": [bob_id, carol_id, bob_id] })),
    );
    assert_eq!(status, 201, "{g2}");
    let g2_id = g2["id"].as_str().unwrap().to_string();
    // Duplicate ids in a create are deduplicated.
    assert_eq!(g2["member_ids"].as_array().unwrap().len(), 2);

    // Effective members of a group resolve to member records.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/orgs/{org}/groups/{g1_id}/effective-members"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let emails: Vec<&str> = body["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["email"].as_str().unwrap())
        .collect();
    assert_eq!(emails.len(), 2);
    assert!(emails.contains(&"alice@example.com"));
    assert!(emails.contains(&"bob@example.com"));

    // Bob's effective membership spans both groups.
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/orgs/{org}/members/{bob_id}/groups"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["groups"].as_array().unwrap().len(), 2);

    // Update replaces membership; delete removes the group.
    let (status, body) = request(
        &addr,
        "PUT",
        &format!("/api/v1/orgs/{org}/groups/{g2_id}"),
        Some(OWNER),
        Some(&json!({ "member_ids": [carol_id] })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["member_ids"].as_array().unwrap().len(), 1);
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/orgs/{org}/groups/{g2_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/groups"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["groups"].as_array().unwrap().len(), 1);
}

#[test]
fn policy_evaluate_allow_and_deny() {
    let (addr, _store) = start_server();
    let (org, _) = create_org(&addr, "Policy Org", json!({}));
    let set = |key: &str, value: Value| {
        let (status, body) = request(
            &addr,
            "PUT",
            &format!("/api/v1/orgs/{org}/policies"),
            Some(OWNER),
            Some(&json!({ "key": key, "value": value })),
        );
        assert_eq!(status, 200, "set {key}: {body}");
    };
    let eval = |payload: Value| -> Value {
        let (status, body) = request(
            &addr,
            "POST",
            &format!("/api/v1/orgs/{org}/policies/evaluate"),
            Some(OWNER),
            Some(&payload),
        );
        assert_eq!(status, 200, "eval {payload}: {body}");
        body
    };

    // No policies: everything evaluated here is allowed.
    assert_eq!(eval(json!({ "context": "external_sharing", "external": true }))["decision"], "allow");

    set("external_sharing_allowed", json!(false));
    let d = eval(json!({ "context": "external_sharing", "external": true }));
    assert_eq!(d["decision"], "deny");
    assert_eq!(d["rule"], "external_sharing_allowed");
    assert_eq!(eval(json!({ "context": "external_sharing", "external": false }))["decision"], "allow");

    set("require_2fa", json!(true));
    let d = eval(json!({ "context": "authenticate", "has_2fa": false }));
    assert_eq!(d["decision"], "deny");
    assert_eq!(d["rule"], "require_2fa");
    assert_eq!(eval(json!({ "context": "authenticate", "has_2fa": true }))["decision"], "allow");

    set("password_min_length", json!(12));
    let d = eval(json!({ "context": "password_set", "password_length": 8 }));
    assert_eq!(d["decision"], "deny");
    assert_eq!(d["rule"], "password_min_length");
    assert_eq!(eval(json!({ "context": "password_set", "password_length": 16 }))["decision"], "allow");

    // Session lifetime is policy DATA (no honest deny context here).
    set("session_lifetime_seconds", json!(3600));
    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/policies"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["policies"]["session_lifetime_seconds"], 3600);

    // Auto-join: enabled but the domain is unverified -> denied by
    // the stated rule (unverified domains cannot drive auto-join).
    set("auto_join_enabled", json!(true));
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains"),
        Some(OWNER),
        Some(&json!({ "name": "policy.example.com" })),
    );
    assert_eq!(status, 201);
    let d = eval(json!({ "context": "auto_join", "domain": "policy.example.com" }));
    assert_eq!(d["decision"], "deny");
    assert_eq!(d["rule"], "domain_not_verified");

    // Invite restriction is ENFORCED on this service's invite path:
    // with restrict-to-verified on, inviting an unverified-domain
    // email is a typed policy denial.
    set("restrict_invites_to_verified_domains", json!(true));
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites"),
        Some(OWNER),
        Some(&json!({ "email": "newhire@policy.example.com" })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "policy_denied");
}

#[test]
fn sso_config_shape_validation() {
    let (addr, _store) = start_server();
    let (org, _) = create_org(&addr, "SSO Org", json!({}));
    let post = |payload: Value| request(&addr, "POST", &format!("/api/v1/orgs/{org}/sso-configs"), Some(OWNER), Some(&payload));

    // Bad issuer URL -> 400 (both non-URL and plain http).
    let (status, body) = post(json!({ "name": "Bad", "provider_kind": "oidc", "issuer": "not-a-url", "client_id": "x" }));
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_issuer_url");
    let (status, body) = post(json!({ "name": "Bad", "provider_kind": "oidc", "issuer": "http://idp.example.com", "client_id": "x" }));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_issuer_url");

    // OIDC requires a client_id; SAML requires an https metadata URL.
    let (status, body) = post(json!({ "name": "NoClient", "provider_kind": "oidc", "issuer": "https://idp.example.com" }));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "client_id_required");
    let (status, body) = post(json!({ "name": "NoMeta", "provider_kind": "saml", "issuer": "https://idp.example.com" }));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "metadata_url_required");
    let (status, body) = post(json!({ "name": "BadKind", "provider_kind": "oauth", "issuer": "https://idp.example.com" }));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_provider_kind");

    // Valid records store fine — as RECORDS (no handshake claimed).
    let (status, body) = post(json!({ "name": "Okta OIDC", "provider_kind": "oidc", "issuer": "https://idp.example.com", "client_id": "client-123", "enabled": true }));
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["provider_kind"], "oidc");
    assert_eq!(body["enabled"], true);
    let (status, body) = post(json!({ "name": "Legacy SAML", "provider_kind": "saml", "issuer": "https://saml.example.com", "metadata_url": "https://saml.example.com/metadata.xml" }));
    assert_eq!(status, 201, "{body}");
    let saml_id = body["id"].as_str().unwrap().to_string();

    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/sso-configs"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["sso_configs"].as_array().unwrap().len(), 2);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/orgs/{org}/sso-configs/{saml_id}"), Some(OWNER), None);
    assert_eq!(status, 200);
    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/sso-configs"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["sso_configs"].as_array().unwrap().len(), 1);
}

#[test]
fn audit_records_every_mutation_in_order() {
    let (addr, _store) = start_server();
    let (org, _) = create_org(&addr, "Audit Org", json!({}));
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/domains"),
        Some(OWNER),
        Some(&json!({ "name": "audit.example.com" })),
    );
    assert_eq!(status, 201);
    let alice_id = invite_and_accept(&addr, &org, "alice@example.com", ALICE, "Member");
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/groups"),
        Some(OWNER),
        Some(&json!({ "name": "G", "member_ids": [alice_id] })),
    );
    assert_eq!(status, 201);
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/orgs/{org}/policies"),
        Some(OWNER),
        Some(&json!({ "key": "require_2fa", "value": true })),
    );
    assert_eq!(status, 200);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/sso-configs"),
        Some(OWNER),
        Some(&json!({ "name": "IdP", "provider_kind": "oidc", "issuer": "https://idp.example.com", "client_id": "c1" })),
    );
    assert_eq!(status, 201);

    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/audit"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    let entries = body["audit"].as_array().unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e["action"].as_str().unwrap()).collect();
    // Every mutation above appears, in order (subsequence check).
    let expected = [
        "org_created",
        "domain_added",
        "member_invited",
        "member_joined",
        "group_created",
        "policy_set",
        "sso_config_created",
    ];
    let mut pos = 0;
    for action in &actions {
        if pos < expected.len() && action == &expected[pos] {
            pos += 1;
        }
    }
    assert_eq!(pos, expected.len(), "audit actions: {actions:?}");
    // Seq is 1-based and strictly increasing.
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(e["seq"].as_u64().unwrap(), (i + 1) as u64);
        assert!(e["actor"].as_str().is_some());
        assert!(e["at"].as_i64().is_some());
    }

    // Append-only: no delete route exists for the log.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/orgs/{org}/audit"), Some(OWNER), None);
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/orgs/{org}/audit/1"), Some(OWNER), None);
    assert_eq!(status, 404);

    // SIEM export: JSON entries + CEF lines, admin-only.
    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/audit/export"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["cef"].as_array().unwrap().len(), entries.len());
    assert!(body["cef"][0].as_str().unwrap().starts_with("CEF:0|Interstitium Labs|il-org-service|"));
}

#[test]
fn non_member_404_and_member_not_admin_403() {
    let (addr, _store) = start_server();
    let (org, _) = create_org(&addr, "Isolation Org", json!({}));
    let _alice = invite_and_accept(&addr, &org, "alice@example.com", ALICE, "Member");

    // Eve is not a member: the org is indistinguishable from absent.
    for path in [
        format!("/api/v1/orgs/{org}"),
        format!("/api/v1/orgs/{org}/members"),
        format!("/api/v1/orgs/{org}/audit"),
        format!("/api/v1/orgs/{org}/policies"),
    ] {
        let (status, body) = request(&addr, "GET", &path, Some(EVE), None);
        assert_eq!(status, 404, "GET {path}: {body}");
        assert_eq!(body["code"], "not_found");
    }
    let (status, _) = request(&addr, "GET", "/api/v1/orgs/does-not-exist", Some(EVE), None);
    assert_eq!(status, 404);

    // Alice is an active member: reads work, admin ops are 403.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/orgs/{org}"), Some(ALICE), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/audit"), Some(ALICE), None);
    assert_eq!(status, 200);
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/invites"),
        Some(ALICE),
        Some(&json!({ "email": "new@example.com" })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden_not_admin");
    let (status, body) = request(
        &addr,
        "PUT",
        &format!("/api/v1/orgs/{org}/policies"),
        Some(ALICE),
        Some(&json!({ "key": "require_2fa", "value": true })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "forbidden_not_admin");
    let (status, body) = request(
        &addr,
        "GET",
        &format!("/api/v1/orgs/{org}/audit/export"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "forbidden_not_admin");

    // Suspended members lose access entirely (404 like non-members).
    let (status, members) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/members"), Some(OWNER), None);
    assert_eq!(status, 200);
    let alice_id = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["email"] == "alice@example.com")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/members/{alice_id}/suspend"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/orgs/{org}"), Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/members/{alice_id}/reactivate"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/orgs/{org}"), Some(ALICE), None);
    assert_eq!(status, 200);
}

#[test]
fn quota_privacy_and_toggle_records() {
    let (addr, _store) = start_server();
    let (org, _) = create_org(&addr, "Quota Org", json!({ "storage_pool_bytes": 1000 }));
    let alice_id = invite_and_accept(&addr, &org, "alice@example.com", ALICE, "Member");
    let bob_id = invite_and_accept(&addr, &org, "bob@example.com", BOB, "Member");

    let put = |mid: &str, what: &str, payload: Value| {
        request(
            &addr,
            "PUT",
            &format!("/api/v1/orgs/{org}/members/{mid}/{what}"),
            Some(OWNER),
            Some(&payload),
        )
    };
    // Pool accounting: 600 + 500 > 1000 is a typed conflict.
    let (status, body) = put(&alice_id, "quota", json!({ "storage_quota_bytes": 600 }));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["storage_quota_bytes"], 600);
    let (status, body) = put(&bob_id, "quota", json!({ "storage_quota_bytes": 500 }));
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "quota_exceeds_pool");
    let (status, body) = put(&bob_id, "quota", json!({ "storage_quota_bytes": 400 }));
    assert_eq!(status, 200, "{body}");

    // E-3 privacy mode record (escrow crypto itself is not here).
    let (status, body) = put(&alice_id, "privacy", json!({ "privacy_mode": "non_private" }));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["privacy_mode"], "non_private");
    let (status, body) = put(&alice_id, "privacy", json!({ "privacy_mode": "semi" }));
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_privacy_mode");

    // E-15/E-16 per-user feature toggle records.
    let (status, body) = put(&alice_id, "toggles", json!({ "feature": "scribe", "enabled": true }));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["feature_toggles"]["scribe"], true);
    let (status, body) = put(&alice_id, "toggles", json!({ "feature": "lumo", "enabled": false }));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["feature_toggles"]["lumo"], false);
    assert_eq!(body["feature_toggles"]["scribe"], true);
}

#[test]
fn provisioning_mapping_and_admin_action_records() {
    let (addr, _store) = start_server();
    let (org, _) = create_org(&addr, "Prov Org", json!({}));
    let alice_id = invite_and_accept(&addr, &org, "alice@example.com", ALICE, "Member");

    // Bad source kind -> 400.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/provisioning-configs"),
        Some(OWNER),
        Some(&json!({ "source_kind": "ldap", "enabled": true })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_source_kind");

    let (status, prov) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/provisioning-configs"),
        Some(OWNER),
        Some(&json!({
            "source_kind": "okta",
            "enabled": true,
            "group_mappings": [
                { "external_group": "Eng", "grants": ["vpn:gateway", "pass:vaults"] },
                { "external_group": "Everyone", "grants": ["pass:vaults"] }
            ]
        })),
    );
    assert_eq!(status, 201, "{prov}");
    let prov_id = prov["id"].as_str().unwrap().to_string();

    // Mapping resolution: union, sorted, deduplicated.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/provisioning-configs/{prov_id}/resolve"),
        Some(OWNER),
        Some(&json!({ "external_groups": ["Eng", "Everyone"] })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["grants"], json!(["pass:vaults", "vpn:gateway"]));
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/provisioning-configs/{prov_id}/resolve"),
        Some(OWNER),
        Some(&json!({ "external_groups": ["Unknown"] })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["grants"], json!([]));

    // Admin actions are RECORDS: never executed by this service.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/members/{alice_id}/reset-request"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["kind"], "password_reset_request");
    assert_eq!(body["status"], "recorded_not_executed");
    assert_eq!(body["executed"], false);
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/orgs/{org}/members/{alice_id}/impersonation-request"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["kind"], "impersonation_request");
    assert_eq!(body["status"], "recorded_not_active");
    assert_eq!(body["executed"], false);

    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/admin-actions"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["admin_actions"].as_array().unwrap().len(), 2);

    // Both admin actions are in the audit log.
    let (status, body) = request(&addr, "GET", &format!("/api/v1/orgs/{org}/audit"), Some(OWNER), None);
    assert_eq!(status, 200);
    let actions: Vec<&str> = body["audit"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"password_reset_request"));
    assert!(actions.contains(&"impersonation_request"));
}

#[test]
fn state_survives_restart_via_json_store() {
    let (addr, store) = start_server();
    let (org, _) = create_org(&addr, "Persistent Org", json!({}));
    let _alice = invite_and_accept(&addr, &org, "alice@example.com", ALICE, "Admin");

    // A second server instance over the same store file sees the
    // exact org (ids stable; no re-minting).
    let addr2 = start_server_at(store, false);
    let (status, body) = request(&addr2, "GET", &format!("/api/v1/orgs/{org}"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["name"], "Persistent Org");
    let members = body["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|m| m["email"] == "alice@example.com" && m["role"] == "Admin"));
    let (status, body) = request(&addr2, "GET", &format!("/api/v1/orgs/{org}/audit"), Some(OWNER), None);
    assert_eq!(status, 200);
    assert!(body["audit"].as_array().unwrap().len() >= 3);
}
