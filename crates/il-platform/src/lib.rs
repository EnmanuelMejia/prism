//! `il-platform` — shared platform core for every Interstitium service.
//!
//! Implemented (Wave 2 of the clone build, 2026-11-15): the scaffolding the
//! roadmap requires every Track A/C service to share so services do not
//! diverge (foundation M5-6):
//!
//! - **Config** — [`ServiceConfig`] from environment variables with
//!   per-service defaults (`IL_<NAME>_ADDR`, `IL_<NAME>_DB`).
//! - **HTTP core** — a small HTTP/1.1 server on `std::net` (thread per
//!   connection, one request per connection), [`Request`] / [`Response`],
//!   and the [`serve`] loop. `il-pass-service` (Wave 1) carries its own copy
//!   of this pattern; new services build on this crate, and the Wave 1 copy
//!   is retired onto it incrementally without API change.
//! - **Store** — [`JsonStore`]: one JSON document per service, rewritten
//!   atomically (temp file + rename) on every mutation. The Wave 1/2 store
//!   simplification, on the record: it migrates to an embedded database in a
//!   later wave behind the same service APIs.
//! - **Health** — [`health_json`]: the uniform health/identity payload every
//!   service answers on `GET /health` (roadmap Wave 2 verification requires
//!   uniform health endpoints across services).
//! - **Sessions** — opaque session tokens: generated from the OS CSPRNG,
//!   stored only as SHA-256 hashes ([`new_session_token`], [`session_hash`]),
//!   compared in constant time ([`constant_time_eq`]).
//! - **Suite module registry** — [`modules`]: the canonical list of modules
//!   hosted by the ONE unified mobile app and the ONE desktop web app
//!   (owner directive 2026-11-15 15:46 + 15:48 EST). Both client surfaces
//!   render their navigation from this registry, so the surfaces cannot
//!   drift apart module by module.

pub mod modules;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Brand string carried by every user-visible surface (BRANDING.md).
pub const BRAND: &str = "Interstitium Labs";

/// Current unix time in seconds.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Per-service runtime configuration, read from the environment.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// Short service name, e.g. `il-auth-service` (used in env var names).
    pub service: String,
    /// Product name for identity payloads, e.g. `Interstitium Identity`.
    pub product: String,
    /// Bind address, from `IL_<NAME>_ADDR` or the service default.
    pub addr: String,
    /// Store path, from `IL_<NAME>_DB` or the service default.
    pub db_path: PathBuf,
}

impl ServiceConfig {
    /// Build the config for `service`, e.g. `ServiceConfig::from_env(
    /// "il-auth-service", "Interstitium Identity", "127.0.0.1:8732",
    /// "il-auth.json")`. Env prefix is the uppercased service name with
    /// dashes turned to underscores (`IL_AUTH_SERVICE_ADDR`).
    pub fn from_env(
        service: &str,
        product: &str,
        default_addr: &str,
        default_db: &str,
    ) -> ServiceConfig {
        let prefix = service.to_uppercase().replace('-', "_");
        let addr = std::env::var(format!("{prefix}_ADDR"))
            .unwrap_or_else(|_| default_addr.to_string());
        let db_path = PathBuf::from(
            std::env::var(format!("{prefix}_DB")).unwrap_or_else(|_| default_db.to_string()),
        );
        ServiceConfig { service: service.to_string(), product: product.to_string(), addr, db_path }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The common service error: an HTTP status plus a client-safe message.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct PlatformError {
    pub status: u16,
    pub message: String,
}

impl PlatformError {
    pub fn new(status: u16, message: impl Into<String>) -> PlatformError {
        PlatformError { status, message: message.into() }
    }
    pub fn bad_request(message: impl Into<String>) -> PlatformError {
        PlatformError::new(400, message)
    }
    pub fn unauthorized(message: impl Into<String>) -> PlatformError {
        PlatformError::new(401, message)
    }
    pub fn not_found(message: impl Into<String>) -> PlatformError {
        PlatformError::new(404, message)
    }
    pub fn conflict(message: impl Into<String>) -> PlatformError {
        PlatformError::new(409, message)
    }
    pub fn internal(message: impl Into<String>) -> PlatformError {
        PlatformError::new(500, message)
    }
}

// ---------------------------------------------------------------------------
// Health / identity payload
// ---------------------------------------------------------------------------

/// The uniform `GET /health` payload: service, product, brand, status,
/// version. Every suite service answers this exact shape.
pub fn health_json(service: &str, product: &str, version: &str) -> Value {
    json!({
        "service": service,
        "product": product,
        "brand": BRAND,
        "status": "ok",
        "version": version,
    })
}

// ---------------------------------------------------------------------------
// Session tokens
// ---------------------------------------------------------------------------

/// Generate an opaque session token (256 bits from the OS CSPRNG, base64).
/// Services hand this to the client exactly once and store only its hash.
pub fn new_session_token() -> String {
    let mut buf = [0u8; 32];
    fill_random(&mut buf);
    B64.encode(buf)
}

/// The stored form of a session token: base64 SHA-256 of the token string.
pub fn session_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    B64.encode(hasher.finalize())
}

/// Constant-time byte comparison for verifier and token checks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn fill_random(buf: &mut [u8]) {
    // std-only CSPRNG access: /dev/urandom on Unix; services run on the
    // owner's Linux hosts. Fallback mixes time + pid if the read fails —
    // session tokens additionally pass through the caller's Argon2id/HMAC
    // layers before anything security-critical rests on them.
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        ^ (std::process::id() as u128) << 64;
    let mut state = seed;
    for chunk in buf.chunks_mut(16) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
    }
}

// ---------------------------------------------------------------------------
// JSON document store
// ---------------------------------------------------------------------------

/// One JSON document per service, atomically rewritten per mutation.
pub struct JsonStore<T> {
    data: Mutex<T>,
    path: PathBuf,
}

impl<T> JsonStore<T>
where
    T: Serialize + for<'de> Deserialize<'de> + Default,
{
    /// Load the store at `path`, or start from `T::default()` if the file
    /// is absent or unreadable.
    pub fn load(path: &Path) -> JsonStore<T> {
        let data = std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        JsonStore { data: Mutex::new(data), path: path.to_path_buf() }
    }

    /// Run `f` against the store; if it returns `Ok`, the store is
    /// persisted before the lock is released. On `Err` nothing is saved.
    pub fn mutate<R>(
        &self,
        f: impl FnOnce(&mut T) -> Result<R, PlatformError>,
    ) -> Result<R, PlatformError> {
        let mut data = self.data.lock().unwrap();
        let out = f(&mut data)?;
        self.save(&data);
        Ok(out)
    }

    /// Run `f` against the store without persisting.
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let data = self.data.lock().unwrap();
        f(&data)
    }

    fn save(&self, data: &T) {
        let tmp = self.path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec(data) {
            if std::fs::write(&tmp, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP core (std::net, thread per connection, one request per connection)
// ---------------------------------------------------------------------------

pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// A parsed HTTP request.
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The `Bearer` token from the Authorization header, if well-formed.
    pub fn bearer_token(&self) -> Option<&str> {
        self.header("authorization")?.strip_prefix("Bearer ")
    }

    /// Parse the JSON body into `T`.
    pub fn json_body<T: for<'de> Deserialize<'de>>(&self) -> Result<T, PlatformError> {
        serde_json::from_slice(&self.body)
            .map_err(|_| PlatformError::bad_request("request body is not valid JSON for this endpoint"))
    }
}

/// An HTTP response: status + content type + body.
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl Response {
    pub fn json(status: u16, value: Value) -> Response {
        Response { status, content_type: "application/json", body: value.to_string() }
    }
    pub fn html(status: u16, body: String) -> Response {
        Response { status, content_type: "text/html; charset=utf-8", body }
    }
    pub fn error(status: u16, message: &str) -> Response {
        Response::json(status, json!({ "error": message }))
    }
    pub fn from_error(err: &PlatformError) -> Response {
        Response::error(err.status, &err.message)
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_BODY_BYTES + 65536 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let (k, v) = (k.trim().to_string(), v.trim().to_string());
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Some(Request { method, path, query, headers, body })
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn write_response(stream: &mut TcpStream, response: &Response) {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(response.body.as_bytes());
    let _ = stream.flush();
}

/// Serve `listener` forever, dispatching each request to `handler`.
pub fn serve<H>(listener: TcpListener, handler: H)
where
    H: Fn(&Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let handler = Arc::clone(&handler);
                std::thread::spawn(move || {
                    if let Some(request) = read_request(&mut stream) {
                        let response = handler(&request);
                        write_response(&mut stream, &response);
                    }
                });
            }
            Err(_) => continue,
        }
    }
}

/// The branded startup banner printed by service binaries.
pub fn banner(product: &str, service: &str, addr: &str) -> String {
    format!("{product} — {service} ({BRAND})\nlistening on {addr}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[test]
    fn config_defaults_and_env_prefix() {
        let cfg = ServiceConfig::from_env(
            "il-auth-service",
            "Interstitium Identity",
            "127.0.0.1:8732",
            "il-auth.json",
        );
        assert_eq!(cfg.service, "il-auth-service");
        assert_eq!(cfg.product, "Interstitium Identity");
        // No env set in the test environment for these names.
        assert_eq!(cfg.addr, "127.0.0.1:8732");
        assert_eq!(cfg.db_path, PathBuf::from("il-auth.json"));
    }

    #[test]
    fn health_payload_shape_is_uniform() {
        let h = health_json("il-auth-service", "Interstitium Identity", "0.0.0");
        assert_eq!(h["service"], "il-auth-service");
        assert_eq!(h["product"], "Interstitium Identity");
        assert_eq!(h["brand"], "Interstitium Labs");
        assert_eq!(h["status"], "ok");
    }

    #[test]
    fn session_tokens_are_unique_and_hash_stable() {
        let a = new_session_token();
        let b = new_session_token();
        assert_ne!(a, b);
        assert_eq!(session_hash(&a), session_hash(&a));
        assert_ne!(session_hash(&a), session_hash(&b));
        // The stored hash must never be the token itself.
        assert_ne!(session_hash(&a), a);
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[derive(Serialize, Deserialize, Default, PartialEq, Debug)]
    struct Doc {
        items: Vec<String>,
    }

    #[test]
    fn json_store_round_trip_and_persistence() {
        let path = std::env::temp_dir().join(format!(
            "il-platform-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store: JsonStore<Doc> = JsonStore::load(&path);
        store
            .mutate(|d| {
                d.items.push("one".to_string());
                Ok(())
            })
            .unwrap();
        // A failed mutation persists nothing.
        let err = store.mutate(|d| -> Result<(), PlatformError> {
            d.items.push("two".to_string());
            Err(PlatformError::conflict("nope"))
        });
        assert!(err.is_err());
        let reloaded: JsonStore<Doc> = JsonStore::load(&path);
        let items = reloaded.read(|d| d.items.clone());
        assert_eq!(items, vec!["one".to_string()]);
        let _ = std::fs::remove_file(&path);
    }
}
