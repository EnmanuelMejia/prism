//! `il-pass-cli` command layer (spec §2.5, row P-13) — the Pass CLI's
//! logic, in the library so it is testable without process spawning.
//! The binary (`src/bin/il-pass-cli.rs`) is a thin shell over this
//! module: argument parsing, auth-material resolution, printing, and
//! exit codes live here or in the shell as documented per function.
//!
//! # Zero-knowledge guarantee (and its exact shape)
//!
//! This CLI preserves the vault's zero-knowledge property exactly as
//! the P-14 import endpoint expects: a Proton Pass export is parsed
//! and encrypted **on this side** with `il-pass-core` (see
//! [`run_import`]); the raw export and every plaintext item never
//! leave the client — the server receives only vault records, item
//! ciphertexts, and the reconciliation report. [`run_list`] takes no
//! keys at all (its signature makes decryption impossible, not just
//! unattempted) and prints ciphertext-side metadata only.
//! [`run_show`] is the one decrypting command: it decrypts a single
//! item locally, with vault keys the caller already holds, and prints
//! that item — nothing is decrypted server-side, ever.
//!
//! # Authentication — what the API actually supports
//!
//! The service's Bearer endpoints accept a session token, and a
//! Pass-native session is minted by `POST /api/v1/accounts/login`
//! from an auth token that lives inside an unlocked
//! [`AccountKeys`]. There is **no API that returns an account's KDF
//! salt/params before login**, so a bare email + password cannot log
//! in against this API — that is a property of the service, not a
//! shortcut taken here. The CLI therefore authenticates with:
//!
//! - a session token (`--session-token` / `IL_PASS_SESSION_TOKEN`),
//!   sufficient on its own for `list`; and/or
//! - unlocked account keys, obtained in-process (the test/library
//!   path) or, in the binary, by unlocking with the master password
//!   plus the enrollment's unlock material (`--kdf-salt`,
//!   `--kdf-params-json`, `--protected-account-key` — the same three
//!   values a login response carries), after which the binary logs
//!   in with those keys when no session token was supplied.
//!
//! # Remainders (named seams, not faked features)
//!
//! - No `register` command: enrollment is an account-creation
//!   ceremony the suite/web clients perform; this CLI does not
//!   invent a second enrollment path.
//! - No password-only login (see above): the API exposes no
//!   pre-login KDF-material endpoint to build one from.
//! - `https` base URLs are refused with a typed error: the tree's
//!   cross-service HTTP is hand-rolled over `std::net` with no TLS
//!   stack, and this CLI adds no dependency to fake one.
//! - Shares, emergency access, and alias commands are not exposed:
//!   the API supports them, but they are outside P-13's CLI scope
//!   (vault health/import/list/show) for this build.

use il_pass_core::import::{parse_proton_export, encrypt_parsed_vault, ImportError, ImportReport};
use il_pass_core::{AccountKeys, ItemData, StoredItem, VaultRecord};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;

/// PORTS.md default for `il-pass-service` (127.0.0.1:8731, L-60).
pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8731";

// ---------------------------------------------------------------------------
// Typed errors + exit codes
// ---------------------------------------------------------------------------

/// Every failure class the CLI can produce. The binary prints
/// `error[<kind>]`: see [`CliError::kind`]; exit codes are stable:
/// usage 2, auth 3, import/crypto 4, server 5, transport/io 6.
#[derive(Debug)]
pub enum CliError {
    Usage(String),
    AuthRequired(String),
    Transport(String),
    Http { status: u16, message: String },
    Import(ImportError),
    Pass(il_pass_core::PassError),
    Io(std::io::Error),
    Malformed(String),
    NotFound(String),
    UnsupportedScheme(String),
}

impl CliError {
    pub fn kind(&self) -> &'static str {
        match self {
            CliError::Usage(_) => "usage",
            CliError::AuthRequired(_) => "auth_required",
            CliError::Transport(_) => "transport",
            CliError::Http { .. } => "server",
            CliError::Import(_) => "import",
            CliError::Pass(_) => "crypto",
            CliError::Io(_) => "io",
            CliError::Malformed(_) => "malformed_response",
            CliError::NotFound(_) => "not_found",
            CliError::UnsupportedScheme(_) => "unsupported_scheme",
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            CliError::Usage(_) => 2,
            CliError::AuthRequired(_) => 3,
            CliError::Import(_) | CliError::Pass(_) => 4,
            CliError::Http { .. } | CliError::Malformed(_) | CliError::NotFound(_) => 5,
            CliError::Transport(_) | CliError::Io(_) | CliError::UnsupportedScheme(_) => 6,
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Usage(m) => write!(f, "{m}"),
            CliError::AuthRequired(m) => write!(f, "{m}"),
            CliError::Transport(m) => write!(f, "{m}"),
            CliError::Http { status, message } => {
                write!(f, "service returned HTTP {status}: {message}")
            }
            CliError::Import(e) => write!(f, "{e}"),
            CliError::Pass(e) => write!(f, "{e}"),
            CliError::Io(e) => write!(f, "{e}"),
            CliError::Malformed(m) => write!(f, "malformed service response: {m}"),
            CliError::NotFound(m) => write!(f, "{m}"),
            CliError::UnsupportedScheme(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<ImportError> for CliError {
    fn from(e: ImportError) -> Self {
        CliError::Import(e)
    }
}
impl From<il_pass_core::PassError> for CliError {
    fn from(e: il_pass_core::PassError) -> Self {
        CliError::Pass(e)
    }
}
impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, CliError>;

// ---------------------------------------------------------------------------
// Base URL
// ---------------------------------------------------------------------------

/// Normalize a user/env supplied address into a base URL: a bare
/// `host:port` (the PORTS.md / `IL_PASS_ADDR` shape) gains `http://`.
pub fn normalize_base_url(raw: &str) -> Result<String> {
    let raw = raw.trim().trim_end_matches('/');
    if raw.is_empty() {
        return Err(CliError::Usage("base URL must not be empty".into()));
    }
    if let Some(rest) = raw.strip_prefix("https://") {
        return Err(CliError::UnsupportedScheme(format!(
            "https base URLs are not supported by this CLI (no TLS stack in the tree's std::net HTTP pattern): https://{rest}"
        )));
    }
    if raw.starts_with("http://") {
        Ok(raw.to_string())
    } else {
        Ok(format!("http://{raw}"))
    }
}

/// The default base URL: `IL_PASS_SERVICE_ADDR` first, then the
/// service's own `IL_PASS_ADDR`, then the PORTS.md default.
pub fn default_base_url() -> String {
    for var in ["IL_PASS_SERVICE_ADDR", "IL_PASS_ADDR"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                if let Ok(u) = normalize_base_url(&v) {
                    return u;
                }
            }
        }
    }
    DEFAULT_BASE_URL.to_string()
}

// ---------------------------------------------------------------------------
// Minimal HTTP client (hand-rolled over std::net, the tree's pattern)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CliClient {
    host: String,
    prefix: String,
    pub base_url: String,
}

impl CliClient {
    pub fn new(base_url: &str) -> Result<CliClient> {
        let base_url = normalize_base_url(base_url)?;
        let rest = base_url
            .strip_prefix("http://")
            .expect("normalize_base_url only yields http://");
        let (host, prefix) = match rest.split_once('/') {
            Some((h, p)) => (h.to_string(), format!("/{p}")),
            None => (rest.to_string(), String::new()),
        };
        if host.is_empty() {
            return Err(CliError::Usage(format!("base URL has no host: {base_url}")));
        }
        Ok(CliClient {
            host,
            prefix,
            base_url,
        })
    }

    /// One HTTP/1.1 request; returns (status, parsed JSON body).
    /// A non-2xx status is NOT an error here — callers decide, so
    /// server error messages survive verbatim into typed errors.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        session_token: Option<&str>,
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let mut stream = TcpStream::connect(&self.host)
            .map_err(|e| CliError::Transport(format!("cannot reach {}: {e}", self.base_url)))?;
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
        let full_path = format!("{}{path}", self.prefix);
        let mut req = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.host,
            body_str.len()
        );
        if let Some(t) = session_token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body_str);
        stream
            .write_all(req.as_bytes())
            .map_err(|e| CliError::Transport(format!("cannot send to {}: {e}", self.base_url)))?;
        let mut raw = String::new();
        stream
            .read_to_string(&mut raw)
            .map_err(|e| CliError::Transport(format!("cannot read from {}: {e}", self.base_url)))?;
        let status: u16 = raw
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| CliError::Malformed("response has no HTTP status".into()))?;
        let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        let value: Value = if body_text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body_text)
                .map_err(|e| CliError::Malformed(format!("response body is not JSON: {e}")))?
        };
        Ok((status, value))
    }

    /// Like [`CliClient::request`], but any non-2xx becomes a typed
    /// server error carrying the service's own `error` message.
    pub fn request_ok(
        &self,
        method: &str,
        path: &str,
        session_token: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value> {
        let (status, value) = self.request(method, path, session_token, body)?;
        if (200..300).contains(&status) {
            Ok(value)
        } else {
            let message = value["error"]
                .as_str()
                .unwrap_or("request failed")
                .to_string();
            if status == 401 || status == 403 {
                Err(CliError::AuthRequired(format!(
                    "service returned HTTP {status}: {message}"
                )))
            } else {
                Err(CliError::Http { status, message })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// `health` — the service health payload, validated for identity.
pub fn run_health(client: &CliClient) -> Result<Value> {
    let body = client.request_ok("GET", "/health", None, None)?;
    if body["service"].as_str() != Some("il-pass-service") {
        return Err(CliError::Malformed(format!(
            "/health did not identify il-pass-service: {body}"
        )));
    }
    Ok(body)
}

pub fn format_health(body: &Value) -> String {
    format!(
        "service={} product={} brand={} status={} version={}",
        body["service"].as_str().unwrap_or("?"),
        body["product"].as_str().unwrap_or("?"),
        body["brand"].as_str().unwrap_or("?"),
        body["status"].as_str().unwrap_or("?"),
        body["version"].as_str().unwrap_or("?"),
    )
}

/// Pass-native login with already-unlocked keys (the web client's
/// exact flow): returns the session token.
pub fn login_with_keys(client: &CliClient, email: &str, keys: &AccountKeys) -> Result<String> {
    let body = client.request_ok(
        "POST",
        "/api/v1/accounts/login",
        None,
        Some(&json!({ "email": email, "auth_token": keys.auth_token_b64() })),
    )?;
    body["session_token"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| CliError::Malformed("login response has no session_token".into()))
}

/// Deterministic item id for an imported item: SHA-256 over the
/// target vault id, the item's canonical plaintext JSON, and its
/// occurrence index among identical items in this import. Derived
/// client-side only; it makes a re-import produce the SAME item ids,
/// so the service's skip-by-id rule makes re-import idempotent
/// (fresh random ids would duplicate every item on every re-run).
fn deterministic_item_id(vault_id: &str, data: &ItemData, occurrence: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(vault_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(serde_json::to_vec(data).unwrap_or_default());
    hasher.update(occurrence.to_be_bytes());
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x40; // UUID version 4 shape
    b[8] = (b[8] & 0x3f) | 0x80; // UUID variant shape
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

/// `import` — parse a Proton Pass export client-side, encrypt under
/// the account's vault keys, and POST the bundle to
/// `/api/v1/import`.
///
/// Order of operations is the zero-knowledge / fail-closed contract:
/// the export is parsed FIRST; an encrypted or malformed export (or
/// a non-reconciling report) fails with the core's typed error and
/// **nothing is sent** — not even a login or a vault listing. Vault
/// reuse is by decrypted name, client-side (only the client can
/// decrypt names); vaults with no name match are created and their
/// records ride in the bundle, exactly as the endpoint documents.
pub fn run_import(
    client: &CliClient,
    session_token: &str,
    keys: &AccountKeys,
    export_bytes: &[u8],
) -> Result<ImportReport> {
    // 1. Parse + reconcile client-side. Nothing has been sent yet.
    let parsed = parse_proton_export(export_bytes)?;
    if !parsed.report.reconciles() {
        return Err(CliError::Import(ImportError::Malformed(
            "import report does not reconcile: items_seen != items_imported + items_skipped"
                .into(),
        )));
    }

    // 2. Existing vaults, matched by decrypted name for reuse.
    let vaults_body = client.request_ok("GET", "/api/v1/vaults", Some(session_token), None)?;
    let existing: Vec<VaultRecord> = serde_json::from_value(vaults_body)
        .map_err(|e| CliError::Malformed(format!("vault list is not a vault array: {e}")))?;

    // 3. Per parsed vault: reuse or create, encrypt, assign
    //    deterministic ids (see deterministic_item_id).
    let mut new_vaults: Vec<VaultRecord> = Vec::new();
    let mut all_items: Vec<StoredItem> = Vec::new();
    let mut seen_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for parsed_vault in &parsed.vaults {
        let reused = existing.iter().find_map(|rec| {
            let key = keys.open_vault(rec).ok()?;
            (key.decrypt_name(rec).ok()? == parsed_vault.name).then(|| (rec.clone(), key))
        });
        let (record_id, vault_key) = match reused {
            Some((rec, key)) => (rec.id.clone(), key),
            None => {
                let (record, key) = keys.create_vault(&parsed_vault.name)?;
                let id = record.id.clone();
                new_vaults.push(record);
                (id, key)
            }
        };
        let mut items = encrypt_parsed_vault(parsed_vault, &vault_key)?;
        for (item, data) in items.iter_mut().zip(parsed_vault.items.iter()) {
            debug_assert_eq!(item.vault_id, record_id);
            let fingerprint = format!(
                "{record_id}:{}",
                serde_json::to_string(data).unwrap_or_default()
            );
            let occurrence = *seen_counts.get(&fingerprint).unwrap_or(&0);
            seen_counts.insert(fingerprint, occurrence + 1);
            item.id = deterministic_item_id(&record_id, data, occurrence);
        }
        all_items.extend(items);
    }

    // 4. POST the bundle; the raw export never crosses the wire.
    let body = client.request_ok(
        "POST",
        "/api/v1/import",
        Some(session_token),
        Some(&json!({
            "vaults": serde_json::to_value(&new_vaults)
                .map_err(|e| CliError::Malformed(e.to_string()))?,
            "items": serde_json::to_value(&all_items)
                .map_err(|e| CliError::Malformed(e.to_string()))?,
            "report": serde_json::to_value(&parsed.report)
                .map_err(|e| CliError::Malformed(e.to_string()))?,
        })),
    )?;
    let report: ImportReport = serde_json::from_value(body)
        .map_err(|e| CliError::Malformed(format!("import response is not a report: {e}")))?;
    if !report.reconciles() {
        return Err(CliError::Malformed(
            "service returned a non-reconciling import report".into(),
        ));
    }
    Ok(report)
}

pub fn format_report(report: &ImportReport) -> String {
    let mut out = format!(
        "vaults_seen={} items_seen={} items_imported={} items_skipped={} extra_items_created={} stored_items={} logins={} notes={} cards={} identities={} totps={}",
        report.vaults_seen,
        report.items_seen,
        report.items_imported,
        report.items_skipped,
        report.extra_items_created,
        report.stored_item_count(),
        report.logins,
        report.notes,
        report.cards,
        report.identities,
        report.totps,
    );
    for reason in &report.skip_reasons {
        out.push_str(&format!("\nskipped: {reason}"));
    }
    out
}

/// The ciphertext-side listing `list` prints. No plaintext field
/// exists in this struct — by construction, not by filtering.
#[derive(Debug, Clone)]
pub struct ListOutput {
    pub vaults: Vec<VaultRecord>,
    pub items: Vec<StoredItem>,
}

/// `list` — the account's vaults + items via `GET /api/v1/sync`,
/// metadata only. This function takes no keys: it cannot decrypt
/// anything, and it prints no decrypted name or secret.
pub fn run_list(client: &CliClient, session_token: &str) -> Result<ListOutput> {
    let body = client.request_ok("GET", "/api/v1/sync", Some(session_token), None)?;
    let vaults: Vec<VaultRecord> = serde_json::from_value(body["vaults"].clone())
        .map_err(|e| CliError::Malformed(format!("sync vaults: {e}")))?;
    let items: Vec<StoredItem> = serde_json::from_value(body["items"].clone())
        .map_err(|e| CliError::Malformed(format!("sync items: {e}")))?;
    Ok(ListOutput { vaults, items })
}

pub fn format_list(list: &ListOutput) -> String {
    let mut out = String::new();
    for v in &list.vaults {
        out.push_str(&format!(
            "vault id={} created_at={} updated_at={} name_ciphertext_len={}\n",
            v.id,
            v.created_at,
            v.updated_at,
            v.name_ciphertext.len()
        ));
    }
    for i in &list.items {
        let kind = serde_json::to_value(i.kind)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "?".into());
        out.push_str(&format!(
            "item id={} vault_id={} kind={} favorite={} created_at={} updated_at={} deleted_at={} ciphertext_len={}\n",
            i.id,
            i.vault_id,
            kind,
            i.favorite,
            i.created_at,
            i.updated_at,
            i.deleted_at.map(|d| d.to_string()).unwrap_or_else(|| "-".into()),
            i.ciphertext.len()
        ));
    }
    out.push_str(&format!(
        "vaults={} items={}",
        list.vaults.len(),
        list.items.len()
    ));
    out
}

/// `show` — decrypt ONE item locally with the caller's vault keys
/// and return its plaintext payload. The server is only ever asked
/// for ciphertext (via sync); decryption happens here.
pub fn run_show(
    client: &CliClient,
    session_token: &str,
    keys: &AccountKeys,
    item_id: &str,
) -> Result<ItemData> {
    let list = run_list(client, session_token)?;
    let item = list
        .items
        .iter()
        .find(|i| i.id == item_id)
        .ok_or_else(|| CliError::NotFound(format!("item not found: {item_id}")))?;
    let record = list
        .vaults
        .iter()
        .find(|v| v.id == item.vault_id)
        .ok_or_else(|| CliError::Malformed("item's vault is absent from sync".into()))?;
    let vault_key = keys.open_vault(record)?;
    Ok(vault_key.decrypt_item(item)?)
}

pub fn format_show(data: &ItemData) -> String {
    serde_json::to_string_pretty(data).unwrap_or_else(|_| "<unserializable item>".into())
}

// ---------------------------------------------------------------------------
// Argument parsing (binary shell)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Health,
    List,
    Import { export: PathBuf },
    Show { id: String },
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedArgs {
    pub base_url: String,
    /// The account's login identifier (its email). The service's
    /// `account_id` is a registration return value, never a login
    /// credential, so `--account` carries the email.
    pub account: Option<String>,
    pub password: Option<String>,
    pub session_token: Option<String>,
    pub kdf_salt: Option<String>,
    pub kdf_params_json: Option<String>,
    pub protected_account_key: Option<String>,
    pub command: Command,
}

pub const USAGE: &str = "il-pass-cli — Interstitium Pass command-line client (Interstitium Labs)\n\
USAGE:\n\
  il-pass-cli [--base-url <url>] <command> [command flags] [global flags]\n\
COMMANDS:\n\
  health                                  service health payload\n\
  list                                    vault/item ciphertext-side metadata (never decrypted)\n\
  import --export <proton-pass.json>      parse + encrypt a Proton Pass export client-side, POST /api/v1/import, print the reconciliation report\n\
  show --id <item-id>                     decrypt one item locally with your vault keys and print it\n\
GLOBAL FLAGS:\n\
  --base-url <url>          service base URL (default: $IL_PASS_SERVICE_ADDR, else $IL_PASS_ADDR, else http://127.0.0.1:8731 per PORTS.md)\n\
  --account <email>         account email (login identifier)\n\
  --password <password>     master password (or $IL_PASS_PASSWORD); unlocks keys only together with the unlock material below\n\
  --session-token <token>   Bearer session token (or $IL_PASS_SESSION_TOKEN)\n\
  --kdf-salt <b64>          enrollment KDF salt (unlock material, as carried in a login response)\n\
  --kdf-params-json <json>  enrollment KDF params as JSON (unlock material)\n\
  --protected-account-key <b64>  wrapped account key (unlock material)\n\
AUTH: list needs a session token, or --account plus unlocked keys to log in with.\n\
import/show additionally need the vault keys: --password + the three unlock-material flags\n\
(or a library caller holding AccountKeys). A bare email+password cannot log in:\n\
the API exposes no pre-login KDF-material endpoint (see cli.rs module docs).";

/// Parse argv (without the program name). Global flags may appear
/// before or after the subcommand, matching the task's invocation
/// shapes (`import --export <f> --account <id>`).
pub fn parse_args(argv: &[String]) -> Result<ParsedArgs> {
    let mut base_url: Option<String> = None;
    let mut account: Option<String> = None;
    let mut password: Option<String> = None;
    let mut session_token: Option<String> = None;
    let mut kdf_salt: Option<String> = None;
    let mut kdf_params_json: Option<String> = None;
    let mut protected_account_key: Option<String> = None;
    let mut export: Option<PathBuf> = None;
    let mut show_id: Option<String> = None;
    let mut command_name: Option<String> = None;

    let mut i = 0;
    let take = |argv: &[String], i: &mut usize, flag: &str| -> Result<String> {
        *i += 1;
        argv.get(*i)
            .cloned()
            .ok_or_else(|| CliError::Usage(format!("flag {flag} requires a value\n{USAGE}")))
    };
    while i < argv.len() {
        let arg = &argv[i];
        match arg.as_str() {
            "--help" | "-h" | "help" => {
                return Ok(ParsedArgs {
                    base_url: base_url.unwrap_or_else(default_base_url),
                    account,
                    password,
                    session_token,
                    kdf_salt,
                    kdf_params_json,
                    protected_account_key,
                    command: Command::Help,
                });
            }
            "--base-url" => base_url = Some(take(argv, &mut i, "--base-url")?),
            "--account" => account = Some(take(argv, &mut i, "--account")?),
            "--password" => password = Some(take(argv, &mut i, "--password")?),
            "--session-token" => session_token = Some(take(argv, &mut i, "--session-token")?),
            "--kdf-salt" => kdf_salt = Some(take(argv, &mut i, "--kdf-salt")?),
            "--kdf-params-json" => {
                kdf_params_json = Some(take(argv, &mut i, "--kdf-params-json")?)
            }
            "--protected-account-key" => {
                protected_account_key = Some(take(argv, &mut i, "--protected-account-key")?)
            }
            "--export" => export = Some(PathBuf::from(take(argv, &mut i, "--export")?)),
            "--id" => show_id = Some(take(argv, &mut i, "--id")?),
            other if other.starts_with("--") => {
                return Err(CliError::Usage(format!(
                    "unknown flag: {other}\n{USAGE}"
                )));
            }
            other => {
                if command_name.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected argument: {other}\n{USAGE}"
                    )));
                }
                command_name = Some(other.to_string());
            }
        }
        i += 1;
    }

    let command = match command_name.as_deref() {
        None => return Err(CliError::Usage(format!("no command given\n{USAGE}"))),
        Some("health") => Command::Health,
        Some("list") => Command::List,
        Some("import") => Command::Import {
            export: export.ok_or_else(|| {
                CliError::Usage(format!("import requires --export <file>\n{USAGE}"))
            })?,
        },
        Some("show") => Command::Show {
            id: show_id.ok_or_else(|| {
                CliError::Usage(format!("show requires --id <item-id>\n{USAGE}"))
            })?,
        },
        Some(other) => {
            return Err(CliError::Usage(format!(
                "unknown command: {other}\n{USAGE}"
            )));
        }
    };

    Ok(ParsedArgs {
        base_url: base_url.unwrap_or_else(default_base_url),
        account: account.or_else(|| std::env::var("IL_PASS_ACCOUNT").ok()),
        password: password.or_else(|| std::env::var("IL_PASS_PASSWORD").ok()),
        session_token: session_token.or_else(|| std::env::var("IL_PASS_SESSION_TOKEN").ok()),
        kdf_salt,
        kdf_params_json,
        protected_account_key,
        command,
    })
}

/// Resolve the caller's unlocked keys from password + unlock
/// material, when all of it was supplied. `Ok(None)` = not supplied;
/// a partial supply is a usage error naming what's missing.
pub fn unlock_from_args(args: &ParsedArgs) -> Result<Option<AccountKeys>> {
    let parts = [
        ("--password", args.password.as_ref()),
        ("--kdf-salt", args.kdf_salt.as_ref()),
        ("--kdf-params-json", args.kdf_params_json.as_ref()),
        ("--protected-account-key", args.protected_account_key.as_ref()),
    ];
    if parts.iter().all(|(_, v)| v.is_none()) {
        return Ok(None);
    }
    let missing: Vec<&str> = parts
        .iter()
        .filter(|(_, v)| v.is_none())
        .map(|(name, _)| *name)
        .collect();
    if !missing.is_empty() {
        return Err(CliError::Usage(format!(
            "unlocking vault keys needs all of --password, --kdf-salt, --kdf-params-json, --protected-account-key; missing: {}",
            missing.join(", ")
        )));
    }
    let params: il_crypto::KdfParams = serde_json::from_str(args.kdf_params_json.as_deref().unwrap())
        .map_err(|e| CliError::Usage(format!("--kdf-params-json is not valid KdfParams JSON: {e}")))?;
    let keys = AccountKeys::unlock(
        args.password.as_deref().unwrap(),
        args.kdf_salt.as_deref().unwrap(),
        params,
        args.protected_account_key.as_deref().unwrap(),
    )?;
    Ok(Some(keys))
}

/// Resolve a session token: the supplied one wins; otherwise log in
/// with unlocked keys + `--account`. No path = typed auth error.
pub fn resolve_session(
    client: &CliClient,
    args: &ParsedArgs,
    keys: Option<&AccountKeys>,
) -> Result<String> {
    if let Some(token) = &args.session_token {
        return Ok(token.clone());
    }
    match (keys, &args.account) {
        (Some(keys), Some(email)) => login_with_keys(client, email, keys),
        _ => Err(CliError::AuthRequired(
            "no session token supplied and cannot log in: pass --session-token (or $IL_PASS_SESSION_TOKEN), or --account plus the unlock material (--password, --kdf-salt, --kdf-params-json, --protected-account-key)".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_import_with_trailing_global_flags() {
        let args = parse_args(&argv(&[
            "import",
            "--export",
            "export.json",
            "--account",
            "owner@example.invalid",
            "--base-url",
            "127.0.0.1:9999",
        ]))
        .unwrap();
        assert_eq!(
            args.command,
            Command::Import {
                export: PathBuf::from("export.json")
            }
        );
        assert_eq!(args.account.as_deref(), Some("owner@example.invalid"));
        assert_eq!(args.base_url, "127.0.0.1:9999");
    }

    #[test]
    fn parse_rejects_unknown_and_incomplete() {
        assert!(matches!(
            parse_args(&argv(&["import"])),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            parse_args(&argv(&["show"])),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            parse_args(&argv(&["frobnicate"])),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            parse_args(&argv(&["health", "--nope"])),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn base_url_normalization() {
        assert_eq!(
            normalize_base_url("127.0.0.1:8731").unwrap(),
            "http://127.0.0.1:8731"
        );
        assert_eq!(
            normalize_base_url("http://127.0.0.1:8731/").unwrap(),
            "http://127.0.0.1:8731"
        );
        assert!(matches!(
            normalize_base_url("https://example.invalid"),
            Err(CliError::UnsupportedScheme(_))
        ));
        let client = CliClient::new("127.0.0.1:8731").unwrap();
        assert_eq!(client.base_url, "http://127.0.0.1:8731");
    }

    #[test]
    fn deterministic_ids_are_stable_and_distinct() {
        let data = ItemData::SecureNote(il_pass_core::NoteData {
            name: "n".into(),
            text: "t".into(),
        });
        let a = deterministic_item_id("vault-1", &data, 0);
        assert_eq!(a, deterministic_item_id("vault-1", &data, 0));
        assert_ne!(a, deterministic_item_id("vault-1", &data, 1));
        assert_ne!(a, deterministic_item_id("vault-2", &data, 0));
        assert_eq!(a.len(), 36);
    }
}
