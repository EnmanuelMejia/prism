//! `il-authenticator-service` — Interstitium Authenticator sync server:
//! the service layer over `il-authenticator-core` (spec §2.10, register
//! G-S3, AU-2/AU-5).
//!
//! # What this server is — and is not
//!
//! This service stores, per account, exactly three things: the
//! authenticator **enrollment** (KDF salt + params + the store key wrapped
//! under a key derived from the authenticator password), the **encrypted
//! store blob** (the core's AEAD item-list ciphertext), and the account's
//! **device records**. All of it is opaque to the server.
//!
//! The service **NEVER generates codes and NEVER sees secrets**: there is
//! no TOTP/HOTP computation server-side, no OTP secret, store key, or
//! password ever reaches this process, and nothing it stores can produce
//! a code. Code generation is client/core-only by design (AU-1, and the
//! Q-21 separation: the authenticator is its own security domain, disjoint
//! from the Pass vault — this crate does not depend on `il-pass-core` or
//! `il-pass-service` at all, AU-5). The one blob check performed is the
//! core's own envelope-shape validation
//! ([`il_authenticator_core::validate_store_blob_envelope_b64`]), which
//! inspects only the AEAD framing length WITHOUT decrypting.
//!
//! # API (v1, JSON; all errors are typed `{error, code}`)
//!
//! - `GET  /` — branded landing surface
//! - `GET  /health` — service identity + status
//! - `PUT  /api/v1/enrollment` (Bearer) — store the account's core
//!   `Enrollment` verbatim (replaces any previous one)
//! - `GET  /api/v1/enrollment` (Bearer) — the stored enrollment, or 404
//! - `PUT  /api/v1/blob` (Bearer) — `{blob, device_id, expected_version?}`
//!   where `blob` is the base64 core store blob. Optimistic concurrency:
//!   `expected_version` (body field, or an `If-Match: <version>` header,
//!   which wins) must equal the current version — 0 when no blob exists
//!   yet. A stale write is a 409 `version_conflict` carrying
//!   `current_version`, so two devices cannot silently clobber each
//!   other; the loser re-reads and retries with the fresh version.
//!   Success returns the new monotonically increasing `version` and
//!   stamps the writing device's `last_sync_at`.
//! - `GET  /api/v1/blob` (Bearer) — `{blob, version, size_bytes,
//!   updated_at, updated_by_device}`; 404 `blob_not_found` when the
//!   account has no blob (another account's blob is indistinguishable —
//!   account isolation is by Bearer identity, never by client-supplied
//!   account ids).
//! - `POST   /api/v1/devices` (Bearer) — `{name}` → 201 device record
//!   `{id, name, enrolled_at, last_sync_at, revoked}`
//! - `GET    /api/v1/devices` (Bearer) — the account's device records
//! - `DELETE /api/v1/devices/{id}` (Bearer) — revoke a device (idempotent
//!   for the owner; unknown/other-account ids are 404). A revoked
//!   device's blob writes are refused with 403 `device_revoked`; an
//!   unknown device id is 404 `device_not_found`.
//!
//! Limits: a decoded blob over [`MAX_BLOB_BYTES`] is a 413
//! `blob_too_large`; a blob that is not valid base64 is a 400
//! `invalid_blob_encoding`; a decoded blob that is not the core envelope
//! shape is a 400 `invalid_blob_envelope`. Missing/invalid Bearer tokens
//! are 401 `unauthorized` on every API route.
//!
//! Auth: the suite Bearer pattern — tokens validated against the auth
//! service's introspection endpoint when `IL_AUTH_INTROSPECT_URL` is
//! configured (the identity id it returns IS the account id), and/or
//! against configured token→identity pairs
//! (`IL_AUTHENTICATOR_SERVICE_TOKENS`, comma-separated `token=identity`
//! entries; a bare token maps to the identity `service-token`).
//!
//! Persistence: `il-platform`'s JSON document store, atomically rewritten
//! per mutation (the suite's Wave 1/2 store simplification; it migrates
//! to an embedded database / Garage behind the same API in a later wave).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_authenticator_core::{validate_store_blob_envelope_b64, Enrollment};
use il_platform::{
    health_json, now_unix, session_hash, JsonStore, PlatformError, Request, Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

/// Maximum decoded size of a synced store blob (1 MiB). An authenticator
/// item list is a handful of small records; this is generous headroom,
/// and anything past it is a client bug or abuse, not a bigger vault.
pub const MAX_BLOB_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Auth (suite Bearer pattern, token -> identity)
// ---------------------------------------------------------------------------

/// Bearer-token validation mapping each accepted token to the account
/// identity it acts as. Only SHA-256 hashes of tokens are held.
#[derive(Debug, Clone, Default)]
pub struct ServiceAuth {
    token_hashes: Vec<(String, String)>, // (token hash, identity id)
    introspect_url: Option<String>,
}

impl ServiceAuth {
    pub fn new(pairs: &[(&str, &str)], introspect_url: Option<String>) -> ServiceAuth {
        ServiceAuth {
            token_hashes: pairs
                .iter()
                .map(|(t, id)| (session_hash(t), id.to_string()))
                .collect(),
            introspect_url,
        }
    }

    pub fn from_env() -> ServiceAuth {
        let mut pairs = Vec::new();
        for entry in std::env::var("IL_AUTHENTICATOR_SERVICE_TOKENS")
            .unwrap_or_default()
            .split(',')
        {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            match entry.split_once('=') {
                Some((token, identity)) => {
                    pairs.push((session_hash(token.trim()), identity.trim().to_string()))
                }
                None => pairs.push((session_hash(entry), "service-token".to_string())),
            }
        }
        ServiceAuth {
            token_hashes: pairs,
            introspect_url: std::env::var("IL_AUTH_INTROSPECT_URL").ok(),
        }
    }

    fn authenticate(&self, request: &Request) -> Result<String, PlatformError> {
        let token = request
            .bearer_token()
            .ok_or_else(|| PlatformError::unauthorized("missing or malformed session token"))?;
        let hash = session_hash(token);
        if let Some((_, identity)) = self.token_hashes.iter().find(|(h, _)| h == &hash) {
            return Ok(identity.clone());
        }
        if let Some(url) = &self.introspect_url {
            if let Some(identity_id) = introspect(url, token) {
                return Ok(identity_id);
            }
        }
        Err(PlatformError::unauthorized("invalid or expired session"))
    }
}

/// Ask the suite auth service whether `token` is a live suite session
/// (same mechanism as `il-pass-service`'s suite-session check).
fn introspect(url: &str, token: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/')?;
    let path = format!("/{path}");
    let body = json!({ "token": token }).to_string();
    let mut stream = TcpStream::connect(host).ok()?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let body_text = raw.split("\r\n\r\n").nth(1)?;
    let value: Value = serde_json::from_str(body_text).ok()?;
    if value["active"].as_bool() == Some(true) {
        value["identity_id"].as_str().map(|s| s.to_string())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

pub struct AuthenticatorConfig {
    pub auth: ServiceAuth,
}

impl AuthenticatorConfig {
    pub fn from_env() -> AuthenticatorConfig {
        AuthenticatorConfig {
            auth: ServiceAuth::from_env(),
        }
    }
}

// ---------------------------------------------------------------------------
// Persisted state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlobRow {
    account_id: String,
    /// Canonical base64 of the core store blob (opaque AEAD ciphertext).
    blob_b64: String,
    size_bytes: usize,
    /// Monotonically increasing per account; starts at 1 on first write.
    version: u64,
    updated_at: i64,
    updated_by_device: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceRow {
    account_id: String,
    id: String,
    name: String,
    enrolled_at: i64,
    last_sync_at: Option<i64>,
    revoked: bool,
}

impl DeviceRow {
    fn public_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "enrolled_at": self.enrolled_at,
            "last_sync_at": self.last_sync_at,
            "revoked": self.revoked,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnrollmentRow {
    account_id: String,
    enrollment: Enrollment,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoreData {
    #[serde(default)]
    blobs: Vec<BlobRow>,
    #[serde(default)]
    devices: Vec<DeviceRow>,
    #[serde(default)]
    enrollments: Vec<EnrollmentRow>,
}

struct Shared {
    store: JsonStore<StoreData>,
}

// ---------------------------------------------------------------------------
// Typed errors
// ---------------------------------------------------------------------------

fn typed(status: u16, code: &str, message: impl Into<String>) -> Response {
    Response::json(status, json!({ "error": message.into(), "code": code }))
}

fn unauthorized(err: &PlatformError) -> Response {
    typed(401, "unauthorized", err.message.clone())
}

fn bad_body(err: &PlatformError) -> Response {
    typed(400, "bad_request", err.message.clone())
}

fn authenticate(config: &AuthenticatorConfig, request: &Request) -> Result<String, Response> {
    config.auth.authenticate(request).map_err(|e| unauthorized(&e))
}

// ---------------------------------------------------------------------------
// Handlers: enrollment (opaque; the wrapped store key cannot be used here)
// ---------------------------------------------------------------------------

fn put_enrollment(shared: &Shared, config: &AuthenticatorConfig, request: &Request) -> Response {
    let account_id = match authenticate(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let enrollment: Enrollment = match request.json_body() {
        Ok(e) => e,
        Err(e) => return bad_body(&e),
    };
    // Shape only: both key-material fields must be base64. The service
    // cannot — and does not try to — unwrap or validate the key itself.
    if B64.decode(enrollment.kdf_salt.trim()).is_err()
        || B64.decode(enrollment.protected_store_key.trim()).is_err()
    {
        return typed(
            400,
            "invalid_enrollment",
            "enrollment kdf_salt and protected_store_key must be base64",
        );
    }
    let stored = enrollment.clone();
    let result = shared.store.mutate(|data| {
        data.enrollments.retain(|r| r.account_id != account_id);
        data.enrollments.push(EnrollmentRow {
            account_id: account_id.clone(),
            enrollment,
        });
        Ok(())
    });
    if let Err(e) = result {
        return typed(e.status, "internal", e.message.clone());
    }
    Response::json(200, json!({ "enrollment": serde_json::to_value(stored).unwrap(), "stored": true }))
}

fn get_enrollment(shared: &Shared, config: &AuthenticatorConfig, request: &Request) -> Response {
    let account_id = match authenticate(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let found = shared.store.read(|data| {
        data.enrollments
            .iter()
            .find(|r| r.account_id == account_id)
            .map(|r| r.enrollment.clone())
    });
    match found {
        Some(enrollment) => {
            Response::json(200, serde_json::to_value(enrollment).unwrap())
        }
        None => typed(404, "enrollment_not_found", "no enrollment stored for this account"),
    }
}

// ---------------------------------------------------------------------------
// Handlers: blob sync (the AU-2 core)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PutBlobRequest {
    /// Base64 core store blob (opaque AEAD ciphertext).
    blob: String,
    device_id: String,
    /// Optimistic-concurrency guard: the version the writer last read
    /// (0 / absent when no blob exists yet). An `If-Match` header, when
    /// present, overrides this field.
    #[serde(default)]
    expected_version: Option<u64>,
}

fn expected_version(request: &Request, body_expected: Option<u64>) -> Option<u64> {
    if let Some(raw) = request.header("if-match") {
        let raw = raw.trim().trim_matches('"');
        if let Ok(v) = raw.parse::<u64>() {
            return Some(v);
        }
    }
    body_expected
}

fn put_blob(shared: &Shared, config: &AuthenticatorConfig, request: &Request) -> Response {
    let account_id = match authenticate(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: PutBlobRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return bad_body(&e),
    };
    if req.device_id.trim().is_empty() {
        return typed(400, "bad_request", "device_id is required");
    }
    // Envelope validation WITHOUT decrypting (the core's own validator):
    // base64 first, then size, then AEAD framing shape.
    let blob_bytes = match B64.decode(req.blob.trim()) {
        Ok(b) => b,
        Err(_) => {
            return typed(400, "invalid_blob_encoding", "blob is not valid base64");
        }
    };
    if blob_bytes.len() > MAX_BLOB_BYTES {
        return Response::json(
            413,
            json!({
                "error": format!(
                    "blob is {} bytes, over the {MAX_BLOB_BYTES}-byte limit",
                    blob_bytes.len()
                ),
                "code": "blob_too_large",
                "max_bytes": MAX_BLOB_BYTES,
                "actual_bytes": blob_bytes.len(),
            }),
        );
    }
    if validate_store_blob_envelope_b64(&req.blob).is_err() {
        return typed(
            400,
            "invalid_blob_envelope",
            "blob is not shaped as an il-authenticator-core store blob envelope",
        );
    }
    let expected = expected_version(request, req.expected_version);
    let canonical_b64 = B64.encode(&blob_bytes);
    let size_bytes = blob_bytes.len();
    let now = now_unix();
    let outcome = shared.store.mutate(|data| {
        // Device gate: the writing device must be enrolled for THIS
        // account and not revoked.
        let device = data
            .devices
            .iter_mut()
            .find(|d| d.account_id == account_id && d.id == req.device_id);
        let device = match device {
            Some(d) => d,
            None => {
                return Ok(typed(
                    404,
                    "device_not_found",
                    "no enrolled device with this id for this account",
                ))
            }
        };
        if device.revoked {
            return Ok(typed(
                403,
                "device_revoked",
                "this device has been revoked and may not write",
            ));
        }
        // Optimistic concurrency: the writer must name the version it
        // based its write on; anything else is a conflict, never a
        // silent clobber.
        let current_version = data
            .blobs
            .iter()
            .find(|b| b.account_id == account_id)
            .map(|b| b.version)
            .unwrap_or(0);
        if expected != Some(current_version) {
            return Ok(Response::json(
                409,
                json!({
                    "error": "stale write: the blob has moved on; re-read and retry",
                    "code": "version_conflict",
                    "current_version": current_version,
                }),
            ));
        }
        let new_version = current_version + 1;
        let created = current_version == 0;
        data.blobs.retain(|b| b.account_id != account_id);
        data.blobs.push(BlobRow {
            account_id: account_id.clone(),
            blob_b64: canonical_b64,
            size_bytes,
            version: new_version,
            updated_at: now,
            updated_by_device: req.device_id.clone(),
        });
        device.last_sync_at = Some(now);
        Ok(Response::json(
            if created { 201 } else { 200 },
            json!({
                "version": new_version,
                "size_bytes": size_bytes,
                "updated_at": now,
            }),
        ))
    });
    match outcome {
        Ok(resp) => resp,
        Err(e) => typed(e.status, "internal", e.message.clone()),
    }
}

fn get_blob(shared: &Shared, config: &AuthenticatorConfig, request: &Request) -> Response {
    let account_id = match authenticate(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let found = shared
        .store
        .read(|data| data.blobs.iter().find(|b| b.account_id == account_id).cloned());
    match found {
        Some(row) => Response::json(
            200,
            json!({
                "blob": row.blob_b64,
                "version": row.version,
                "size_bytes": row.size_bytes,
                "updated_at": row.updated_at,
                "updated_by_device": row.updated_by_device,
            }),
        ),
        // Another account's blob is indistinguishable from no blob at
        // all: isolation is 404, never 403.
        None => typed(404, "blob_not_found", "no blob stored for this account"),
    }
}

// ---------------------------------------------------------------------------
// Handlers: devices
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateDeviceRequest {
    name: String,
}

fn create_device(shared: &Shared, config: &AuthenticatorConfig, request: &Request) -> Response {
    let account_id = match authenticate(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let req: CreateDeviceRequest = match request.json_body() {
        Ok(r) => r,
        Err(e) => return bad_body(&e),
    };
    if req.name.trim().is_empty() {
        return typed(400, "bad_request", "device name is required");
    }
    let row = DeviceRow {
        account_id: account_id.clone(),
        id: Uuid::new_v4().to_string(),
        name: req.name,
        enrolled_at: now_unix(),
        last_sync_at: None,
        revoked: false,
    };
    let view = row.public_json();
    let result = shared.store.mutate(|data| {
        data.devices.push(row);
        Ok(())
    });
    if let Err(e) = result {
        return typed(e.status, "internal", e.message.clone());
    }
    Response::json(201, view)
}

fn list_devices(shared: &Shared, config: &AuthenticatorConfig, request: &Request) -> Response {
    let account_id = match authenticate(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let devices = shared.store.read(|data| {
        data.devices
            .iter()
            .filter(|d| d.account_id == account_id)
            .map(|d| d.public_json())
            .collect::<Vec<Value>>()
    });
    Response::json(200, json!(devices))
}

fn revoke_device(
    shared: &Shared,
    config: &AuthenticatorConfig,
    request: &Request,
    device_id: &str,
) -> Response {
    let account_id = match authenticate(config, request) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let outcome = shared.store.mutate(|data| {
        match data
            .devices
            .iter_mut()
            .find(|d| d.account_id == account_id && d.id == device_id)
        {
            Some(device) => {
                device.revoked = true;
                Ok(Response::json(
                    200,
                    json!({ "id": device_id, "revoked": true }),
                ))
            }
            // Unknown — or another account's — device: 404 either way.
            None => Ok(typed(404, "device_not_found", "device not found")),
        }
    });
    match outcome {
        Ok(resp) => resp,
        Err(e) => typed(e.status, "internal", e.message.clone()),
    }
}

// ---------------------------------------------------------------------------
// Routing + serve
// ---------------------------------------------------------------------------

const LANDING_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Interstitium Authenticator</title></head>
<body>
<h1>Interstitium Authenticator</h1>
<p>End-to-end encrypted authenticator sync. An Interstitium Labs product.</p>
<p>Your codes are generated on your device and encrypted under your
authenticator password. This server stores only opaque ciphertext blobs
and can never generate a code or read a secret.</p>
</body>
</html>"#;

fn route(shared: &Shared, config: &AuthenticatorConfig, request: &Request) -> Response {
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("GET", []) => Response::html(200, LANDING_HTML.to_string()),
        ("GET", ["health"]) => Response::json(
            200,
            health_json(
                "il-authenticator-service",
                "Interstitium Authenticator",
                env!("CARGO_PKG_VERSION"),
            ),
        ),
        ("PUT", ["api", "v1", "enrollment"]) => put_enrollment(shared, config, request),
        ("GET", ["api", "v1", "enrollment"]) => get_enrollment(shared, config, request),
        ("PUT", ["api", "v1", "blob"]) => put_blob(shared, config, request),
        ("GET", ["api", "v1", "blob"]) => get_blob(shared, config, request),
        ("POST", ["api", "v1", "devices"]) => create_device(shared, config, request),
        ("GET", ["api", "v1", "devices"]) => list_devices(shared, config, request),
        ("DELETE", ["api", "v1", "devices", device_id]) => {
            revoke_device(shared, config, request, device_id)
        }
        _ => typed(404, "not_found", "not found"),
    }
}

/// Serve forever on `listener`, storing state at `store_path`.
pub fn serve(listener: TcpListener, store_path: &Path, config: AuthenticatorConfig) {
    let shared = Arc::new(Shared {
        store: JsonStore::load(store_path),
    });
    let config = Arc::new(config);
    il_platform::serve(listener, move |request| route(&shared, &config, request));
}

/// The branded startup banner printed by the binary.
pub fn banner(addr: &str) -> String {
    il_platform::banner(
        "Interstitium Authenticator",
        "il-authenticator-service",
        addr,
    )
}
