//! `il-auth-service` — Interstitium Identity: the suite's single sign-in
//! service (spec §2.0: "one account / one sign-in across all apps", with the
//! OIDC broker the spec sizes as a small custom Rust auth service).
//!
//! Implemented (Wave 2 of the clone build, 2026-11-15):
//!
//! - **Identity accounts** — registration and login over the identity
//!   domain credential protocol in `il-identity`: the client derives an
//!   HKDF auth token from the master password; this service stores only an
//!   Argon2id verifier of it, plus the account key wrapped under a key it
//!   cannot derive. Login returns the KDF payload so the client unlocks
//!   locally — the same zero-knowledge posture as Interstitium Pass.
//! - **Suite sessions** — opaque tokens, stored hashed (SHA-256), 24 h TTL,
//!   revocable; device registration on login. Any suite service can
//!   validate a session through `POST /api/v1/introspect`; Interstitium
//!   Pass does exactly that (Wave 2), which is what makes one sign-in work
//!   across services.
//! - **2FA step** — TOTP: when enabled on the identity, password login
//!   returns a short-lived challenge instead of a session, and
//!   `login/totp` completes it (RFC 6238 via `il-identity::verify_totp`).
//!   The TOTP secret is a shared secret by protocol design and is stored
//!   server-side; it is never the vault's key material (Q-21 separation is
//!   about the *authenticator product's* domain, Wave 8). WebAuthn/FIDO2
//!   credential records are modeled in `il-identity`; since the P-3 slice
//!   the assertion *verification* core lives in [`webauthn`] (ES256,
//!   rpIdHash / UP / challenge / origin checks, sign-count monotonicity).
//!   Since the 2026-11-27 P-3 completion slice the registration ceremony
//!   (attestation-object parsing, format `none`) and the credential
//!   login routes are wired here: session-authenticated
//!   `webauthn/register/begin|complete` stores a credential on the
//!   identity, and `identities/login/webauthn/begin|complete` issues a
//!   suite session from a verified assertion, persisting the new sign
//!   count. Attestation formats other than `none` are refused, not
//!   trusted (see [`webauthn`]).
//! - **OIDC broker (first-party)** — discovery document at
//!   `/.well-known/openid-configuration`, an authorization-code flow for
//!   the suite's own clients (`il-web-app`, `il-mobile-app`), and HS256
//!   ID tokens signed with the deployment secret (`IL_AUTH_JWT_SECRET`).
//!   Codes are single-use, 5-minute TTL, stored hashed. The authorize
//!   endpoint answers JSON (our clients are API-first; the web app performs
//!   the browser redirect itself). Third-party OIDC federation and JWKS
//!   (RS256) are later-wave work, named here so nobody rounds this up.
//!
//! Persistence and HTTP ride `il-platform` (JSON document store, std::net
//! HTTP core) — this service is the first built on the shared platform, per
//! the Wave 2 roadmap.

use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use hmac::{Hmac, Mac};
use il_crypto::{derive_key, KdfParams};
use il_identity::{
    DeviceRecord, IdentityEnrollment, IdentityRecord, IdentityStatus, SecondFactor,
};
use il_platform::{constant_time_eq, health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response};
pub mod webauthn;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Cost of the server-side verifier derivation (the verified value is a
/// 256-bit HKDF output; defense-in-depth, as in il-pass-service).
const VERIFIER_PARAMS: KdfParams = KdfParams { m_cost_kib: 19 * 1024, t_cost: 2, p_cost: 1 };
const SESSION_TTL_SECS: i64 = 24 * 60 * 60;
const CHALLENGE_TTL_SECS: i64 = 5 * 60;
const CODE_TTL_SECS: i64 = 5 * 60;

/// First-party OIDC client ids (the two client surfaces + suite services).
const FIRST_PARTY_CLIENTS: &[&str] = &["il-web-app", "il-mobile-app", "il-pass-service"];

/// Deployment configuration for the broker surfaces.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Public issuer URL of this service (discovery + JWT `iss`).
    pub issuer: String,
    /// HMAC secret for ID tokens. The default is a development value; a
    /// deployment sets `IL_AUTH_JWT_SECRET`.
    pub jwt_secret: String,
}

impl AuthConfig {
    pub fn from_env(default_addr: &str) -> AuthConfig {
        AuthConfig {
            issuer: std::env::var("IL_AUTH_ISSUER")
                .unwrap_or_else(|_| format!("http://{default_addr}")),
            jwt_secret: std::env::var("IL_AUTH_JWT_SECRET")
                .unwrap_or_else(|_| "il-dev-jwt-secret-not-for-production".to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default)]
struct Store {
    identities: Vec<IdentityRow>,
    sessions: Vec<SessionRow>,
    challenges: Vec<ChallengeRow>,
    codes: Vec<CodeRow>,
    devices: Vec<DeviceRecord>,
    #[serde(default)]
    webauthn_challenges: Vec<WebAuthnChallengeRow>,
}

#[derive(Serialize, Deserialize)]
struct WebAuthnChallengeRow {
    id: String,
    identity_id: String,
    /// "register" or "login".
    purpose: String,
    challenge_b64url: String,
    expires_at: i64,
    used: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct IdentityRow {
    record: IdentityRecord,
    kdf_salt: String,
    kdf_params: KdfParams,
    auth_salt: String,
    auth_verifier: String,
    protected_account_key: String,
    /// Base32 TOTP secret when TOTP 2FA is enabled (shared secret by
    /// protocol design; see crate docs).
    totp_secret: Option<String>,
    /// WebAuthn credentials registered through the P-3 ceremony.
    #[serde(default)]
    webauthn_credentials: Vec<webauthn::StoredCredential>,
}

#[derive(Serialize, Deserialize)]
struct SessionRow {
    token_hash: String,
    identity_id: String,
    device_id: Option<String>,
    issued_at: i64,
    expires_at: i64,
    revoked: bool,
}

impl SessionRow {
    fn is_live(&self, at: i64) -> bool {
        !self.revoked && self.expires_at > at
    }
}

#[derive(Serialize, Deserialize)]
struct ChallengeRow {
    id: String,
    identity_id: String,
    expires_at: i64,
    used: bool,
}

#[derive(Serialize, Deserialize)]
struct CodeRow {
    code_hash: String,
    identity_id: String,
    client_id: String,
    redirect_uri: String,
    expires_at: i64,
    used: bool,
}

type Shared = Arc<JsonStore<Store>>;

// ---------------------------------------------------------------------------
// Verifier + session helpers
// ---------------------------------------------------------------------------

fn compute_verifier(auth_token_b64: &str, auth_salt: &[u8]) -> Result<String, PlatformError> {
    let token = B64
        .decode(auth_token_b64)
        .map_err(|_| PlatformError::bad_request("auth_token is not valid base64"))?;
    let verifier = derive_key(&token, auth_salt, &VERIFIER_PARAMS)
        .map_err(|e| PlatformError::internal(e.to_string()))?;
    Ok(B64.encode(&*verifier))
}

fn issue_session(
    store: &mut Store,
    identity_id: &str,
    device_id: Option<String>,
) -> (String, i64) {
    let token = il_platform::new_session_token();
    let expires_at = now_unix() + SESSION_TTL_SECS;
    store.sessions.push(SessionRow {
        token_hash: session_hash(&token),
        identity_id: identity_id.to_string(),
        device_id,
        issued_at: now_unix(),
        expires_at,
        revoked: false,
    });
    (token, expires_at)
}

fn authenticate(store: &Store, request: &Request) -> Result<String, PlatformError> {
    let token = request
        .bearer_token()
        .ok_or_else(|| PlatformError::unauthorized("missing or malformed session token"))?;
    let hash = session_hash(token);
    let now = now_unix();
    store
        .sessions
        .iter()
        .find(|s| s.token_hash == hash && s.is_live(now))
        .map(|s| s.identity_id.clone())
        .ok_or_else(|| PlatformError::unauthorized("invalid or expired session"))
}

fn login_payload(row: &IdentityRow, session_token: &str, expires_at: i64) -> Value {
    json!({
        "session_token": session_token,
        "identity_id": row.record.id,
        "email": row.record.primary_email,
        "kdf_salt": row.kdf_salt,
        "kdf_params": row.kdf_params,
        "protected_account_key": row.protected_account_key,
        "expires_at": expires_at,
    })
}

// ---------------------------------------------------------------------------
// ID tokens (HS256 JWT)
// ---------------------------------------------------------------------------

fn b64url_json(value: &Value) -> String {
    B64URL.encode(value.to_string().as_bytes())
}

fn sign_id_token(config: &AuthConfig, record: &IdentityRecord, client_id: &str) -> String {
    let now = now_unix();
    let header = json!({ "alg": "HS256", "typ": "JWT" });
    let claims = json!({
        "iss": config.issuer,
        "sub": record.id,
        "aud": client_id,
        "email": record.primary_email,
        "name": record.display_name,
        "iat": now,
        "exp": now + SESSION_TTL_SECS,
    });
    let signing_input = format!("{}.{}", b64url_json(&header), b64url_json(&claims));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(config.jwt_secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(signing_input.as_bytes());
    let signature = B64URL.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{signature}")
}

/// Verify an ID token issued by [`sign_id_token`]; returns its claims.
pub fn verify_id_token(config: &AuthConfig, token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (head, body, sig) = (parts.next()?, parts.next()?, parts.next()?);
    let signing_input = format!("{head}.{body}");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(config.jwt_secret.as_bytes()).ok()?;
    mac.update(signing_input.as_bytes());
    let expected = B64URL.encode(mac.finalize().into_bytes());
    if !constant_time_eq(expected.as_bytes(), sig.as_bytes()) {
        return None;
    }
    let claims_bytes = B64URL.decode(body).ok()?;
    let claims: Value = serde_json::from_slice(&claims_bytes).ok()?;
    if claims["exp"].as_i64()? <= now_unix() {
        return None;
    }
    if claims["iss"].as_str()? != config.issuer {
        return None;
    }
    Some(claims)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Identity</title></head>
<body>
<h1>Interstitium Identity</h1>
<p>One account, one sign-in for the whole Interstitium suite.
An Interstitium Labs product.</p>
</body>
</html>"#;

#[derive(Deserialize)]
struct RegisterRequest {
    email: String,
    display_name: String,
    enrollment: IdentityEnrollment,
}

fn register(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    let req: RegisterRequest = request.json_body()?;
    if req.email.trim().is_empty() || !req.email.contains('@') {
        return Err(PlatformError::bad_request("a valid email is required"));
    }
    let auth_salt = il_crypto::random_bytes::<{ il_crypto::SALT_LEN }>();
    let verifier = compute_verifier(&req.enrollment.auth_token, &auth_salt)?;
    let record = IdentityRecord::new(&req.email, &req.display_name);
    let identity_id = record.id.clone();
    store.mutate(|s| {
        if s.identities.iter().any(|i| i.record.primary_email == req.email) {
            return Err(PlatformError::conflict("an identity with this email already exists"));
        }
        s.identities.push(IdentityRow {
            record,
            kdf_salt: req.enrollment.kdf_salt,
            kdf_params: req.enrollment.kdf_params,
            auth_salt: B64.encode(auth_salt),
            auth_verifier: verifier,
            protected_account_key: req.enrollment.protected_account_key,
            totp_secret: None,
            webauthn_credentials: Vec::new(),
        });
        Ok(())
    })?;
    Ok(Response::json(201, json!({ "identity_id": identity_id })))
}

#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    auth_token: String,
    device_label: Option<String>,
    device_platform: Option<String>,
}

fn login(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    let req: LoginRequest = request.json_body()?;
    store.mutate(|s| {
        let row = s
            .identities
            .iter()
            .find(|i| i.record.primary_email == req.email)
            .ok_or_else(|| PlatformError::unauthorized("invalid credentials"))?;
        if row.record.status == IdentityStatus::Disabled {
            return Err(PlatformError::unauthorized("this identity is disabled"));
        }
        let auth_salt = B64
            .decode(&row.auth_salt)
            .map_err(|_| PlatformError::internal("corrupt auth salt"))?;
        let candidate = compute_verifier(&req.auth_token, &auth_salt)?;
        if !constant_time_eq(candidate.as_bytes(), row.auth_verifier.as_bytes()) {
            return Err(PlatformError::unauthorized("invalid credentials"));
        }
        let identity_id = row.record.id.clone();
        let totp_on = row.totp_secret.is_some() && row.record.totp_enabled();

        // Register the device, if the client named one.
        let mut device_id = None;
        if let (Some(label), Some(platform)) = (&req.device_label, &req.device_platform) {
            let now = now_unix();
            let device = DeviceRecord {
                id: Uuid::new_v4().to_string(),
                identity_id: identity_id.clone(),
                label: label.clone(),
                platform: platform.clone(),
                first_seen_at: now,
                last_seen_at: now,
                revoked: false,
            };
            device_id = Some(device.id.clone());
            s.devices.push(device);
        }

        if totp_on {
            let challenge = ChallengeRow {
                id: Uuid::new_v4().to_string(),
                identity_id,
                expires_at: now_unix() + CHALLENGE_TTL_SECS,
                used: false,
            };
            let challenge_id = challenge.id.clone();
            s.challenges.push(challenge);
            return Ok(Response::json(
                401,
                json!({ "error": "totp_required", "totp_challenge": challenge_id }),
            ));
        }
        let row = s
            .identities
            .iter()
            .find(|i| i.record.id == identity_id)
            .cloned()
            .unwrap();
        let (token, expires_at) = issue_session(s, &identity_id, device_id);
        Ok(Response::json(200, login_payload(&row, &token, expires_at)))
    })
}

#[derive(Deserialize)]
struct TotpLoginRequest {
    challenge: String,
    code: String,
}

fn login_totp(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    let req: TotpLoginRequest = request.json_body()?;
    store.mutate(|s| {
        let now = now_unix();
        let challenge = s
            .challenges
            .iter_mut()
            .find(|c| c.id == req.challenge && !c.used && c.expires_at > now)
            .ok_or_else(|| PlatformError::unauthorized("invalid or expired challenge"))?;
        let identity_id = challenge.identity_id.clone();
        challenge.used = true;
        let row = s
            .identities
            .iter()
            .find(|i| i.record.id == identity_id)
            .cloned()
            .ok_or_else(|| PlatformError::unauthorized("invalid credentials"))?;
        let secret = row
            .totp_secret
            .clone()
            .ok_or_else(|| PlatformError::unauthorized("invalid credentials"))?;
        if !il_identity::verify_totp(&secret, &req.code, now.max(0) as u64) {
            return Err(PlatformError::unauthorized("invalid TOTP code"));
        }
        let (token, expires_at) = issue_session(s, &identity_id, None);
        Ok(Response::json(200, login_payload(&row, &token, expires_at)))
    })
}

fn session_info(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    store.read(|s| {
        let identity_id = authenticate(s, request)?;
        let row = s
            .identities
            .iter()
            .find(|i| i.record.id == identity_id)
            .ok_or_else(|| PlatformError::unauthorized("invalid session"))?;
        let hash = session_hash(request.bearer_token().unwrap_or_default());
        let session = s.sessions.iter().find(|x| x.token_hash == hash);
        Ok(Response::json(
            200,
            json!({
                "identity_id": row.record.id,
                "email": row.record.primary_email,
                "display_name": row.record.display_name,
                "totp_enabled": row.record.totp_enabled(),
                "issued_at": session.map(|x| x.issued_at),
                "expires_at": session.map(|x| x.expires_at),
                "device_id": session.and_then(|x| x.device_id.clone()),
            }),
        ))
    })
}

#[derive(Deserialize)]
struct IntrospectRequest {
    token: String,
}

/// Service-to-service session validation. In deployment this endpoint sits
/// behind the suite's proxy/tailnet like every internal API; it answers
/// only whether a token is live and whose it is.
fn introspect(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    let req: IntrospectRequest = request.json_body()?;
    Ok(store.read(|s| {
        let hash = session_hash(&req.token);
        let now = now_unix();
        match s.sessions.iter().find(|x| x.token_hash == hash && x.is_live(now)) {
            Some(session) => {
                let email = s
                    .identities
                    .iter()
                    .find(|i| i.record.id == session.identity_id)
                    .map(|i| i.record.primary_email.clone());
                Response::json(
                    200,
                    json!({
                        "active": true,
                        "identity_id": session.identity_id,
                        "email": email,
                        "expires_at": session.expires_at,
                    }),
                )
            }
            None => Response::json(200, json!({ "active": false })),
        }
    }))
}

fn revoke(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    let token = request
        .bearer_token()
        .ok_or_else(|| PlatformError::unauthorized("missing session token"))?
        .to_string();
    store.mutate(|s| {
        let hash = session_hash(&token);
        match s.sessions.iter_mut().find(|x| x.token_hash == hash) {
            Some(session) => {
                session.revoked = true;
                Ok(Response::json(200, json!({ "revoked": true })))
            }
            None => Err(PlatformError::unauthorized("invalid session")),
        }
    })
}

#[derive(Deserialize)]
struct TotpEnableRequest {
    /// Base32 TOTP secret generated client-side at enrollment.
    secret: String,
    /// A current code from that secret — enrollment proves possession
    /// before the 2FA step is turned on.
    code: String,
}

fn totp_enable(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    let req: TotpEnableRequest = request.json_body()?;
    if !il_identity::verify_totp(&req.secret, &req.code, now_unix().max(0) as u64) {
        return Err(PlatformError::bad_request(
            "the supplied code does not match the supplied secret",
        ));
    }
    store.mutate(|s| {
        let identity_id = authenticate(s, request)?;
        let row = s
            .identities
            .iter_mut()
            .find(|i| i.record.id == identity_id)
            .ok_or_else(|| PlatformError::unauthorized("invalid session"))?;
        row.totp_secret = Some(req.secret.clone());
        row.record
            .second_factors
            .retain(|f| !matches!(f, SecondFactor::Totp { .. }));
        row.record.second_factors.push(SecondFactor::Totp { enabled: true });
        Ok(Response::json(200, json!({ "totp_enabled": true })))
    })
}

fn totp_disable(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    store.mutate(|s| {
        let identity_id = authenticate(s, request)?;
        let row = s
            .identities
            .iter_mut()
            .find(|i| i.record.id == identity_id)
            .ok_or_else(|| PlatformError::unauthorized("invalid session"))?;
        row.totp_secret = None;
        row.record
            .second_factors
            .retain(|f| !matches!(f, SecondFactor::Totp { .. }));
        Ok(Response::json(200, json!({ "totp_enabled": false })))
    })
}

fn devices_list(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    store.read(|s| {
        let identity_id = authenticate(s, request)?;
        let devices: Vec<&DeviceRecord> =
            s.devices.iter().filter(|d| d.identity_id == identity_id).collect();
        Ok(Response::json(200, serde_json::to_value(devices).unwrap()))
    })
}

// ---------------------------------------------------------------------------
// WebAuthn routes (P-3: registration ceremony + passkey login)
// ---------------------------------------------------------------------------

const WEBAUTHN_CHALLENGE_TTL_SECS: i64 = 5 * 60;

/// Relying-party id for this deployment: the host of the issuer URL.
fn rp_id(config: &AuthConfig) -> String {
    let after_scheme = config.issuer.split("://").nth(1).unwrap_or(&config.issuer);
    after_scheme.split([':', '/']).next().unwrap_or(after_scheme).to_string()
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, PlatformError> {
    B64URL.decode(s).map_err(|_| PlatformError::bad_request("field is not valid base64url"))
}

fn issue_webauthn_challenge(store: &mut Store, identity_id: &str, purpose: &str) -> (String, Vec<u8>) {
    let challenge = il_crypto::random_bytes::<32>().to_vec();
    let id = Uuid::new_v4().to_string();
    store.webauthn_challenges.push(WebAuthnChallengeRow {
        id: id.clone(),
        identity_id: identity_id.to_string(),
        purpose: purpose.to_string(),
        challenge_b64url: B64URL.encode(&challenge),
        expires_at: now_unix() + WEBAUTHN_CHALLENGE_TTL_SECS,
        used: false,
    });
    (id, challenge)
}

/// Find, validate (purpose + identity + live + unused) and consume a
/// WebAuthn challenge; returns its raw challenge bytes.
fn consume_webauthn_challenge(
    store: &mut Store,
    id: &str,
    identity_id: &str,
    purpose: &str,
) -> Result<Vec<u8>, PlatformError> {
    let now = now_unix();
    let row = store
        .webauthn_challenges
        .iter_mut()
        .find(|c| {
            c.id == id && c.identity_id == identity_id && c.purpose == purpose && !c.used
                && c.expires_at > now
        })
        .ok_or_else(|| PlatformError::unauthorized("invalid or expired webauthn challenge"))?;
    row.used = true;
    B64URL.decode(&row.challenge_b64url).map_err(|_| PlatformError::internal("corrupt challenge"))
}

fn webauthn_begin_authenticated(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    store.mutate(|s| {
        let identity_id = authenticate(s, request)?;
        let (id, challenge) = issue_webauthn_challenge(s, &identity_id, "register");
        Ok(Response::json(200, json!({
            "challenge_id": id,
            "challenge": B64URL.encode(&challenge),
        })))
    })
}

#[derive(Deserialize)]
struct WebAuthnRegisterComplete {
    challenge_id: String,
    attestation_object: String,
    client_data_json: String,
}

fn webauthn_register_complete(
    store: &Shared,
    config: &AuthConfig,
    request: &Request,
) -> Result<Response, PlatformError> {
    let req: WebAuthnRegisterComplete = request.json_body()?;
    let attestation_object = b64url_decode(&req.attestation_object)?;
    let client_data_json = b64url_decode(&req.client_data_json)?;
    store.mutate(|s| {
        let identity_id = authenticate(s, request)?;
        let challenge = consume_webauthn_challenge(s, &req.challenge_id, &identity_id, "register")?;
        let registered = webauthn::verify_registration(
            &rp_id(config),
            &config.issuer,
            &challenge,
            &attestation_object,
            &client_data_json,
        )
        .map_err(|e| PlatformError::bad_request(e.to_string()))?;
        let row = s
            .identities
            .iter_mut()
            .find(|i| i.record.id == identity_id)
            .ok_or_else(|| PlatformError::unauthorized("invalid session"))?;
        if row.webauthn_credentials.iter().any(|c| c.credential_id == registered.credential.credential_id) {
            return Err(PlatformError::conflict("this credential is already registered"));
        }
        let credential_id = B64URL.encode(&registered.credential.credential_id);
        row.webauthn_credentials.push(registered.credential);
        row.record.second_factors.push(SecondFactor::WebAuthn {
            credential_id: credential_id.clone(),
            label: "Passkey".to_string(),
        });
        Ok(Response::json(201, json!({ "credential_id": credential_id, "webauthn_registered": true })))
    })
}

#[derive(Deserialize)]
struct WebAuthnLoginBegin {
    email: String,
}

fn webauthn_login_begin(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    let req: WebAuthnLoginBegin = request.json_body()?;
    store.mutate(|s| {
        let row = s
            .identities
            .iter()
            .find(|i| i.record.primary_email == req.email)
            .filter(|i| !i.webauthn_credentials.is_empty())
            .ok_or_else(|| PlatformError::unauthorized("invalid credentials"))?;
        let identity_id = row.record.id.clone();
        let credential_ids: Vec<String> =
            row.webauthn_credentials.iter().map(|c| B64URL.encode(&c.credential_id)).collect();
        let (id, challenge) = issue_webauthn_challenge(s, &identity_id, "login");
        Ok(Response::json(200, json!({
            "challenge_id": id,
            "challenge": B64URL.encode(&challenge),
            "credential_ids": credential_ids,
        })))
    })
}

#[derive(Deserialize)]
struct WebAuthnLoginComplete {
    email: String,
    challenge_id: String,
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
}

fn webauthn_login_complete(
    store: &Shared,
    config: &AuthConfig,
    request: &Request,
) -> Result<Response, PlatformError> {
    let req: WebAuthnLoginComplete = request.json_body()?;
    let credential_id = b64url_decode(&req.credential_id)?;
    let authenticator_data = b64url_decode(&req.authenticator_data)?;
    let client_data_json = b64url_decode(&req.client_data_json)?;
    let signature = b64url_decode(&req.signature)?;
    store.mutate(|s| {
        let identity_id = s
            .identities
            .iter()
            .find(|i| i.record.primary_email == req.email)
            .map(|i| i.record.id.clone())
            .ok_or_else(|| PlatformError::unauthorized("invalid credentials"))?;
        let challenge = consume_webauthn_challenge(s, &req.challenge_id, &identity_id, "login")?;
        let row = s
            .identities
            .iter_mut()
            .find(|i| i.record.id == identity_id)
            .ok_or_else(|| PlatformError::unauthorized("invalid credentials"))?;
        if row.record.status == IdentityStatus::Disabled {
            return Err(PlatformError::unauthorized("this identity is disabled"));
        }
        let cred = row
            .webauthn_credentials
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
            .ok_or_else(|| PlatformError::unauthorized("unknown credential"))?;
        let new_count = webauthn::verify_assertion(
            cred,
            &rp_id(config),
            &config.issuer,
            &challenge,
            &authenticator_data,
            &client_data_json,
            &signature,
        )
        .map_err(|e| PlatformError::unauthorized(e.to_string()))?;
        cred.sign_count = new_count;
        let row = s.identities.iter().find(|i| i.record.id == identity_id).cloned().unwrap();
        let (token, expires_at) = issue_session(s, &identity_id, None);
        Ok(Response::json(200, login_payload(&row, &token, expires_at)))
    })
}

// ---------------------------------------------------------------------------
// OIDC broker surface
// ---------------------------------------------------------------------------

fn discovery(config: &AuthConfig) -> Response {
    Response::json(
        200,
        json!({
            "issuer": config.issuer,
            "authorization_endpoint": format!("{}/oauth2/authorize", config.issuer),
            "token_endpoint": format!("{}/oauth2/token", config.issuer),
            "introspection_endpoint": format!("{}/api/v1/introspect", config.issuer),
            "userinfo_endpoint": format!("{}/api/v1/session", config.issuer),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["HS256"],
            "scopes_supported": ["openid", "profile", "email"],
        }),
    )
}

fn authorize(store: &Shared, request: &Request) -> Result<Response, PlatformError> {
    let params: std::collections::HashMap<String, String> = request
        .query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let client_id = params.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
    let state = params.get("state").cloned().unwrap_or_default();
    if params.get("response_type").map(|s| s.as_str()) != Some("code") {
        return Err(PlatformError::bad_request("only response_type=code is supported"));
    }
    if !FIRST_PARTY_CLIENTS.contains(&client_id.as_str()) {
        return Err(PlatformError::bad_request("unknown client_id"));
    }
    if redirect_uri.is_empty() {
        return Err(PlatformError::bad_request("redirect_uri is required"));
    }
    store.mutate(|s| {
        let identity_id = authenticate(s, request)?;
        let code = il_platform::new_session_token();
        s.codes.push(CodeRow {
            code_hash: session_hash(&code),
            identity_id,
            client_id: client_id.clone(),
            redirect_uri: redirect_uri.clone(),
            expires_at: now_unix() + CODE_TTL_SECS,
            used: false,
        });
        Ok(Response::json(
            200,
            json!({ "code": code, "state": state, "redirect_uri": redirect_uri }),
        ))
    })
}

#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    code: String,
    client_id: String,
    redirect_uri: String,
}

fn token(
    store: &Shared,
    config: &AuthConfig,
    request: &Request,
) -> Result<Response, PlatformError> {
    let req: TokenRequest = request.json_body()?;
    if req.grant_type != "authorization_code" {
        return Err(PlatformError::bad_request("only authorization_code is supported"));
    }
    store.mutate(|s| {
        let now = now_unix();
        let hash = session_hash(&req.code);
        let row_code = s
            .codes
            .iter_mut()
            .find(|c| c.code_hash == hash && !c.used && c.expires_at > now)
            .ok_or_else(|| PlatformError::unauthorized("invalid or expired code"))?;
        if row_code.client_id != req.client_id || row_code.redirect_uri != req.redirect_uri {
            return Err(PlatformError::unauthorized("code was issued for a different client/redirect"));
        }
        row_code.used = true;
        let identity_id = row_code.identity_id.clone();
        let record = s
            .identities
            .iter()
            .find(|i| i.record.id == identity_id)
            .map(|i| i.record.clone())
            .ok_or_else(|| PlatformError::unauthorized("invalid credentials"))?;
        let (access_token, expires_at) = issue_session(s, &identity_id, None);
        let id_token = sign_id_token(config, &record, &req.client_id);
        Ok(Response::json(
            200,
            json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_at - now,
                "id_token": id_token,
            }),
        ))
    })
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

fn route(store: &Shared, config: &AuthConfig, request: &Request) -> Response {
    let result = route_inner(store, config, request);
    match result {
        Ok(r) => r,
        Err(e) => Response::from_error(&e),
    }
}

fn route_inner(
    store: &Shared,
    config: &AuthConfig,
    request: &Request,
) -> Result<Response, PlatformError> {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Ok(Response::html(200, LANDING_HTML.to_string())),
        ("GET", ["health"]) => Ok(Response::json(
            200,
            health_json("il-auth-service", "Interstitium Identity", env!("CARGO_PKG_VERSION")),
        )),
        ("GET", [".well-known", "openid-configuration"]) => Ok(discovery(config)),
        ("POST", ["api", "v1", "identities", "register"]) => register(store, request),
        ("POST", ["api", "v1", "identities", "login"]) => login(store, request),
        ("POST", ["api", "v1", "identities", "login", "totp"]) => login_totp(store, request),
        ("GET", ["api", "v1", "session"]) => session_info(store, request),
        ("POST", ["api", "v1", "introspect"]) => introspect(store, request),
        ("POST", ["api", "v1", "session", "revoke"]) => revoke(store, request),
        ("POST", ["api", "v1", "identities", "webauthn", "register", "begin"]) => {
            webauthn_begin_authenticated(store, request)
        }
        ("POST", ["api", "v1", "identities", "webauthn", "register", "complete"]) => {
            webauthn_register_complete(store, config, request)
        }
        ("POST", ["api", "v1", "identities", "login", "webauthn", "begin"]) => {
            webauthn_login_begin(store, request)
        }
        ("POST", ["api", "v1", "identities", "login", "webauthn", "complete"]) => {
            webauthn_login_complete(store, config, request)
        }
        ("POST", ["api", "v1", "identities", "totp", "enable"]) => totp_enable(store, request),
        ("POST", ["api", "v1", "identities", "totp", "disable"]) => totp_disable(store, request),
        ("GET", ["api", "v1", "devices"]) => devices_list(store, request),
        ("GET", ["oauth2", "authorize"]) => authorize(store, request),
        ("POST", ["oauth2", "token"]) => token(store, config, request),
        _ => Err(PlatformError::not_found("not found")),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: AuthConfig) {
    let store: Shared = Arc::new(JsonStore::load(store_path));
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| {
        route(&store, &config, request)
    });
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner("Interstitium Identity", "il-auth-service", addr)
}
