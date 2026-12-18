//! AU-3 — rival authenticator importers + export (no lock-in).
//!
//! Every importer follows the discipline of the existing `otpauth://`
//! importer ([`crate::import_otpauth`]):
//!
//! * Structurally invalid files (not JSON, missing top-level container,
//!   malformed protobuf wire data) fail with a typed [`ImportError`].
//! * Semantically bad *entries* (unsupported algorithm such as MD5,
//!   invalid base32 secret, bad digits, missing counter, …) do not abort
//!   the import: the entry is skipped, [`ImportOutcome::skipped`] is
//!   incremented and a human-readable reason is recorded in
//!   [`ImportOutcome::skip_reasons`].
//! * No importer ever panics on hostile input.
//!
//! Format coverage / refusals (exactly as implemented):
//!
//! * **2FAS** — plain (unencrypted) JSON, schema v2/v3 `services[]`
//!   shape. Encrypted exports (`servicesEncrypted`, or `services` as an
//!   encrypted string) → [`ImportError::UnsupportedEncryption`].
//! * **Aegis** — plain JSON vault (`db` is an object with `entries[]`).
//!   Scrypt-encrypted vaults (`db` is a string, or `header.slots` is
//!   non-empty) → [`ImportError::UnsupportedEncryption`].
//! * **Ente Auth** — plain-text `otpauth://` lines only. Ente's JSON
//!   shape is not implemented (not stated confidently here), so a JSON
//!   document is refused with [`ImportError::UnsupportedFormat`]
//!   rather than guessed at.
//! * **Bitwarden** — JSON vault export, authenticator subset only:
//!   `items[].login.totp` holding an `otpauth://` URI or a raw base32
//!   secret. `encrypted: true` exports →
//!   [`ImportError::UnsupportedEncryption`].
//! * **Google Authenticator migration** —
//!   `otpauth-migration://offline?data=…` with a hand-rolled minimal
//!   protobuf wire reader (varint + length-delimited only; unknown
//!   fields skipped by wire type). No protobuf crate is used.
//! * **LastPass Authenticator** — **not implemented**.
//!   [`import_lastpass_authenticator_export`] always returns
//!   [`ImportError::UnsupportedFormat`]: its export shape cannot be
//!   stated with confidence, and a guessed schema is worse than an
//!   honest refusal.
//!
//! Export: [`export_otpauth_uris`] renders one `otpauth://` URI per
//! line, the inverse of [`crate::import_otpauth`].

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;

use crate::{
    base32_decode, base32_encode, parse_otpauth_uri, AuthenticatorItem, OtpAlgorithm, OtpKind,
};

// ---------------------------------------------------------------------------
// Common outcome / error types
// ---------------------------------------------------------------------------

/// Typed errors for structurally invalid or unsupported import files.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("malformed import file: {0}")]
    Malformed(String),
    #[error("unsupported encryption: {0}")]
    UnsupportedEncryption(String),
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),
    #[error("invalid base64 in migration data")]
    InvalidBase64,
    #[error("invalid protobuf wire data: {0}")]
    InvalidProtobuf(String),
}

pub type ImportResult<T> = std::result::Result<T, ImportError>;

/// The outcome of an import: entries that imported, plus a skip count
/// with a reason for every skip. Invariant: `skipped == skip_reasons.len()`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportOutcome {
    pub items: Vec<AuthenticatorItem>,
    pub skipped: usize,
    pub skip_reasons: Vec<String>,
}

impl ImportOutcome {
    pub fn new() -> Self {
        Self::default()
    }

    fn push_skip(&mut self, reason: impl Into<String>) {
        self.skipped += 1;
        self.skip_reasons.push(reason.into());
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped
    }
}

// ---------------------------------------------------------------------------
// Shared helpers (no panics: all indexing / parsing is checked)
// ---------------------------------------------------------------------------

fn normalize_secret(input: &str) -> Option<String> {
    let bytes = base32_decode(input).ok()?;
    if bytes.is_empty() {
        return None;
    }
    Some(base32_encode(&bytes))
}

/// Map an algorithm name to a supported algorithm, or return the skip
/// reason. MD5 (and anything else) is unsupported by the OTP engine.
fn map_algorithm_name(raw: &str) -> std::result::Result<OtpAlgorithm, String> {
    match raw
        .to_ascii_uppercase()
        .replace(['-', '_', ' '], "")
        .as_str()
    {
        "SHA1" => Ok(OtpAlgorithm::Sha1),
        "SHA256" => Ok(OtpAlgorithm::Sha256),
        "SHA512" => Ok(OtpAlgorithm::Sha512),
        "MD5" => Err("unsupported algorithm MD5".to_string()),
        other => Err(format!("unsupported algorithm {other:?}")),
    }
}

fn parse_json(text: &str) -> ImportResult<Value> {
    serde_json::from_str(text)
        .map_err(|e| ImportError::Malformed(format!("invalid JSON: {e}")))
}

fn as_object<'a>(v: &'a Value, what: &str) -> ImportResult<&'a serde_json::Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| ImportError::Malformed(format!("{what} is not a JSON object")))
}

fn json_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn json_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Option<u64> {
    let v = obj.get(key)?;
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok()))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

fn check_digits(digits: u64) -> std::result::Result<u32, String> {
    if (4..=10).contains(&digits) {
        Ok(digits as u32)
    } else {
        Err(format!("invalid digit count {digits} (expected 4..=10)"))
    }
}

fn make_item(
    issuer: String,
    label: String,
    secret_raw: &str,
    algorithm: OtpAlgorithm,
    digits: u32,
    period: u64,
    kind: OtpKind,
) -> std::result::Result<AuthenticatorItem, String> {
    let secret_base32 = normalize_secret(secret_raw).ok_or("invalid base32 secret")?;
    if label.trim().is_empty() {
        return Err("missing label/account".to_string());
    }
    Ok(AuthenticatorItem {
        issuer,
        label,
        secret_base32,
        algorithm,
        digits,
        period,
        kind,
    })
}

// ---------------------------------------------------------------------------
// 1. 2FAS (plain JSON, schema v2/v3)
// ---------------------------------------------------------------------------

/// Import a plain (unencrypted) 2FAS export.
///
/// Shape (v2/v3): `{ "schemaVersion": 2|3, "services": [ { "name": …,
/// "secret": …, "otp": { "account": …, "issuer": …, "digits": …,
/// "period": …, "algorithm": …, "counter": …, "tokenType": "TOTP"|"HOTP"
/// } } ] }`. Fields outside `otp` are used as fallbacks for older shapes.
pub fn import_twofas_export(text: &str) -> ImportResult<ImportOutcome> {
    let root = parse_json(text)?;
    let obj = as_object(&root, "2FAS export")?;
    if let Some(v) = obj.get("schemaVersion") {
        if let Some(n) = v.as_u64() {
            if n > 3 {
                return Err(ImportError::UnsupportedFormat(format!(
                    "2FAS schemaVersion {n} (only v2/v3 are supported)"
                )));
            }
        }
    }
    if obj
        .get("servicesEncrypted")
        .map(|v| !v.is_null() && v.as_str().map(|s| !s.is_empty()).unwrap_or(true))
        .unwrap_or(false)
    {
        return Err(ImportError::UnsupportedEncryption(
            "2FAS export is encrypted (servicesEncrypted); export an unencrypted backup"
                .to_string(),
        ));
    }
    let services = match obj.get("services") {
        Some(Value::Array(a)) => a,
        Some(Value::String(_)) => {
            return Err(ImportError::UnsupportedEncryption(
                "2FAS services field is an encrypted string".to_string(),
            ))
        }
        Some(_) => return Err(ImportError::Malformed("2FAS services is not an array".into())),
        None => return Err(ImportError::Malformed("2FAS export missing services".into())),
    };

    let mut out = ImportOutcome::new();
    for (idx, svc) in services.iter().enumerate() {
        let Some(s) = svc.as_object() else {
            out.push_skip(format!("service {idx}: not an object"));
            continue;
        };
        let empty = serde_json::Map::new();
        let otp = s.get("otp").and_then(Value::as_object).unwrap_or(&empty);
        let secret = match json_str(s, "secret") {
            Some(sec) if !sec.trim().is_empty() => sec,
            _ => {
                out.push_skip(format!("service {idx}: missing secret"));
                continue;
            }
        };
        let algo_raw = json_str(otp, "algorithm")
            .or_else(|| json_str(s, "algorithm"))
            .unwrap_or("SHA1");
        let algorithm = match map_algorithm_name(algo_raw) {
            Ok(a) => a,
            Err(r) => {
                out.push_skip(format!("service {idx}: {r}"));
                continue;
            }
        };
        let digits_raw = json_u64(otp, "digits").or_else(|| json_u64(s, "digits")).unwrap_or(6);
        let digits = match check_digits(digits_raw) {
            Ok(d) => d,
            Err(r) => {
                out.push_skip(format!("service {idx}: {r}"));
                continue;
            }
        };
        let token_type = json_str(otp, "tokenType")
            .or_else(|| json_str(otp, "token_type"))
            .or_else(|| json_str(s, "tokenType"))
            .unwrap_or("TOTP")
            .to_ascii_uppercase();
        let period = json_u64(otp, "period").or_else(|| json_u64(s, "period")).unwrap_or(30);
        let kind = match token_type.as_str() {
            "TOTP" => {
                if period == 0 {
                    out.push_skip(format!("service {idx}: period must be at least 1"));
                    continue;
                }
                OtpKind::Totp
            }
            "HOTP" => match json_u64(otp, "counter").or_else(|| json_u64(s, "counter")) {
                Some(c) => OtpKind::Hotp { counter: c },
                None => {
                    out.push_skip(format!("service {idx}: HOTP entry missing counter"));
                    continue;
                }
            },
            other => {
                out.push_skip(format!("service {idx}: unsupported token type {other:?}"));
                continue;
            }
        };
        let name = json_str(s, "name").unwrap_or("");
        let label = json_str(otp, "account")
            .or_else(|| json_str(otp, "label"))
            .filter(|v| !v.trim().is_empty())
            .unwrap_or(name)
            .to_string();
        let issuer = json_str(otp, "issuer").unwrap_or("").to_string();
        match make_item(issuer, label, secret, algorithm, digits, period, kind) {
            Ok(item) => out.items.push(item),
            Err(r) => out.push_skip(format!("service {idx}: {r}")),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2. Aegis (plain JSON vault)
// ---------------------------------------------------------------------------

/// Import a plain Aegis export: `{ "header": { "slots": [] },
/// "db": { "entries": [ { "type": "totp"|"hotp", "name": …, "issuer": …,
/// "info": { "secret": …, "algo": …, "digits": …, "period": …,
/// "counter": … } } ] } }`.
pub fn import_aegis_export(text: &str) -> ImportResult<ImportOutcome> {
    let root = parse_json(text)?;
    let obj = as_object(&root, "Aegis export")?;
    // Encrypted vaults carry the db as an encrypted string and a
    // non-empty scrypt slot list in the header.
    if let Some(db) = obj.get("db") {
        if db.is_string() {
            return Err(ImportError::UnsupportedEncryption(
                "Aegis vault is encrypted (db is an encrypted string); export a plain vault"
                    .to_string(),
            ));
        }
    }
    if let Some(slots) = obj
        .get("header")
        .and_then(Value::as_object)
        .and_then(|h| h.get("slots"))
        .and_then(Value::as_array)
    {
        if !slots.is_empty() {
            return Err(ImportError::UnsupportedEncryption(
                "Aegis vault has encryption slots (scrypt); export a plain vault".to_string(),
            ));
        }
    }
    let db = obj
        .get("db")
        .ok_or_else(|| ImportError::Malformed("Aegis export missing db".into()))?;
    let db_obj = as_object(db, "Aegis db")?;
    let entries = db_obj
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| ImportError::Malformed("Aegis db missing entries array".into()))?;

    let mut out = ImportOutcome::new();
    for (idx, entry) in entries.iter().enumerate() {
        let Some(e) = entry.as_object() else {
            out.push_skip(format!("entry {idx}: not an object"));
            continue;
        };
        let type_raw = json_str(e, "type").unwrap_or("totp").to_ascii_lowercase();
        if type_raw != "totp" && type_raw != "hotp" {
            out.push_skip(format!("entry {idx}: unsupported Aegis entry type {type_raw:?}"));
            continue;
        }
        let Some(info) = e.get("info").and_then(Value::as_object) else {
            out.push_skip(format!("entry {idx}: missing info object"));
            continue;
        };
        let Some(secret) = json_str(info, "secret").filter(|s| !s.trim().is_empty()) else {
            out.push_skip(format!("entry {idx}: missing secret"));
            continue;
        };
        let algorithm = match map_algorithm_name(json_str(info, "algo").unwrap_or("SHA1")) {
            Ok(a) => a,
            Err(r) => {
                out.push_skip(format!("entry {idx}: {r}"));
                continue;
            }
        };
        let digits = match check_digits(json_u64(info, "digits").unwrap_or(6)) {
            Ok(d) => d,
            Err(r) => {
                out.push_skip(format!("entry {idx}: {r}"));
                continue;
            }
        };
        let period = json_u64(info, "period").unwrap_or(30);
        let kind = if type_raw == "hotp" {
            match json_u64(info, "counter") {
                Some(c) => OtpKind::Hotp { counter: c },
                None => {
                    out.push_skip(format!("entry {idx}: HOTP entry missing counter"));
                    continue;
                }
            }
        } else {
            if period == 0 {
                out.push_skip(format!("entry {idx}: period must be at least 1"));
                continue;
            }
            OtpKind::Totp
        };
        let label = json_str(e, "name").unwrap_or("").to_string();
        let issuer = json_str(e, "issuer").unwrap_or("").to_string();
        match make_item(issuer, label, secret, algorithm, digits, period, kind) {
            Ok(item) => out.items.push(item),
            Err(r) => out.push_skip(format!("entry {idx}: {r}")),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 3. Ente Auth (plain-text otpauth:// lines only)
// ---------------------------------------------------------------------------

/// Import an Ente Auth plain-text export: one `otpauth://` URI per line.
/// This reuses [`parse_otpauth_uri`] per line with aggregate counting.
/// Ente JSON is **not** implemented (shape not stated confidently), so a
/// JSON document is refused typed instead of guessed at.
pub fn import_ente_auth_export(text: &str) -> ImportResult<ImportOutcome> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Err(ImportError::UnsupportedFormat(
            "Ente Auth JSON export is not supported; use the plain-text (otpauth lines) export"
                .to_string(),
        ));
    }
    let mut out = ImportOutcome::new();
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_otpauth_uri(line) {
            Ok(item) => out.items.push(item),
            Err(e) => out.push_skip(format!("line {}: {e}", lineno + 1)),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 4. Bitwarden (JSON vault export, authenticator subset)
// ---------------------------------------------------------------------------

/// Import the TOTP seeds from a Bitwarden JSON vault export:
/// `items[].login.totp`, either an `otpauth://` URI (parsed with the
/// existing parser) or a raw base32 secret (SHA1 / 6 digits / 30 s TOTP,
/// issuer = item name, label = login username or item name).
pub fn import_bitwarden_export(text: &str) -> ImportResult<ImportOutcome> {
    let root = parse_json(text)?;
    let obj = as_object(&root, "Bitwarden export")?;
    if obj.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(ImportError::UnsupportedEncryption(
            "Bitwarden export is encrypted; export an unencrypted JSON vault".to_string(),
        ));
    }
    let items = obj
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| ImportError::Malformed("Bitwarden export missing items array".into()))?;

    let mut out = ImportOutcome::new();
    for (idx, entry) in items.iter().enumerate() {
        let Some(it) = entry.as_object() else {
            out.push_skip(format!("item {idx}: not an object"));
            continue;
        };
        if let Some(t) = it.get("type").and_then(Value::as_u64) {
            if t != 1 {
                out.push_skip(format!("item {idx}: not a login item (type {t})"));
                continue;
            }
        }
        let login = it.get("login").and_then(Value::as_object);
        let totp_raw = login
            .and_then(|l| json_str(l, "totp"))
            .or_else(|| json_str(it, "totp"))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(totp_raw) = totp_raw else {
            out.push_skip(format!("item {idx}: no TOTP seed"));
            continue;
        };
        if totp_raw.to_ascii_lowercase().starts_with("otpauth://") {
            match parse_otpauth_uri(totp_raw) {
                Ok(item) => out.items.push(item),
                Err(e) => out.push_skip(format!("item {idx}: invalid otpauth URI: {e}")),
            }
            continue;
        }
        if totp_raw.contains("://") {
            out.push_skip(format!("item {idx}: unsupported TOTP URI scheme"));
            continue;
        }
        // Raw secret.
        let item_name = json_str(it, "name").unwrap_or("");
        let username = login
            .and_then(|l| json_str(l, "username"))
            .filter(|s| !s.trim().is_empty());
        let (issuer, label) = match username {
            Some(u) => (item_name.to_string(), u.to_string()),
            None => (String::new(), item_name.to_string()),
        };
        match make_item(
            issuer,
            label,
            totp_raw,
            OtpAlgorithm::Sha1,
            6,
            30,
            OtpKind::Totp,
        ) {
            Ok(item) => out.items.push(item),
            Err(r) => out.push_skip(format!("item {idx}: {r}")),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 5. Google Authenticator migration (hand-rolled protobuf)
// ---------------------------------------------------------------------------

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        WireReader { buf, pos: 0 }
    }
    fn is_done(&self) -> bool {
        self.pos >= self.buf.len()
    }
    fn read_varint(&mut self) -> ImportResult<u64> {
        let mut result: u128 = 0;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = *self
                .buf
                .get(self.pos)
                .ok_or_else(|| ImportError::InvalidProtobuf("truncated varint".into()))?;
            self.pos += 1;
            result |= u128::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                if result > u128::from(u64::MAX) {
                    return Err(ImportError::InvalidProtobuf("varint overflow".into()));
                }
                return Ok(result as u64);
            }
            shift += 7;
        }
        Err(ImportError::InvalidProtobuf("varint too long".into()))
    }
    fn read_tag(&mut self) -> ImportResult<(u64, u32)> {
        let v = self.read_varint()?;
        let field = v >> 3;
        let wire = (v & 0x07) as u32;
        if field == 0 {
            return Err(ImportError::InvalidProtobuf("field number 0".into()));
        }
        Ok((field, wire))
    }
    fn read_bytes(&mut self) -> ImportResult<&'a [u8]> {
        let len = self.read_varint()?;
        let len = usize::try_from(len)
            .map_err(|_| ImportError::InvalidProtobuf("length overflow".into()))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| ImportError::InvalidProtobuf("length overflow".into()))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| ImportError::InvalidProtobuf("truncated length-delimited field".into()))?;
        self.pos = end;
        Ok(slice)
    }
    fn skip_field(&mut self, wire: u32) -> ImportResult<()> {
        match wire {
            0 => {
                self.read_varint()?;
            }
            1 => {
                let end = self.pos.checked_add(8).ok_or_else(|| {
                    ImportError::InvalidProtobuf("overflow skipping 64-bit field".into())
                })?;
                if self.buf.get(self.pos..end).is_none() {
                    return Err(ImportError::InvalidProtobuf(
                        "truncated 64-bit field".into(),
                    ));
                }
                self.pos = end;
            }
            2 => {
                self.read_bytes()?;
            }
            5 => {
                let end = self.pos.checked_add(4).ok_or_else(|| {
                    ImportError::InvalidProtobuf("overflow skipping 32-bit field".into())
                })?;
                if self.buf.get(self.pos..end).is_none() {
                    return Err(ImportError::InvalidProtobuf(
                        "truncated 32-bit field".into(),
                    ));
                }
                self.pos = end;
            }
            other => {
                return Err(ImportError::InvalidProtobuf(format!(
                    "unsupported wire type {other}"
                )))
            }
        }
        Ok(())
    }
}

enum EntryParse {
    Item(AuthenticatorItem),
    Skip(String),
}

fn parse_otp_parameters(buf: &[u8]) -> ImportResult<EntryParse> {
    let mut r = WireReader::new(buf);
    let mut secret: Vec<u8> = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm: u64 = 0;
    let mut digits_enum: u64 = 0;
    let mut type_enum: u64 = 0;
    let mut counter: u64 = 0;
    while !r.is_done() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => secret = r.read_bytes()?.to_vec(),
            (2, 2) => {
                let b = r.read_bytes()?;
                name = String::from_utf8(b.to_vec())
                    .map_err(|_| ImportError::InvalidProtobuf("name is not valid UTF-8".into()))?;
            }
            (3, 2) => {
                let b = r.read_bytes()?;
                issuer = String::from_utf8(b.to_vec()).map_err(|_| {
                    ImportError::InvalidProtobuf("issuer is not valid UTF-8".into())
                })?;
            }
            (4, 0) => algorithm = r.read_varint()?,
            (5, 0) => digits_enum = r.read_varint()?,
            (6, 0) => type_enum = r.read_varint()?,
            (7, 0) => counter = r.read_varint()?,
            _ => r.skip_field(wire)?,
        }
    }
    if secret.is_empty() {
        return Ok(EntryParse::Skip("missing secret".into()));
    }
    let algorithm = match algorithm {
        0 | 1 => OtpAlgorithm::Sha1,
        2 => OtpAlgorithm::Sha256,
        3 => OtpAlgorithm::Sha512,
        4 => return Ok(EntryParse::Skip("unsupported algorithm MD5".into())),
        other => return Ok(EntryParse::Skip(format!("unknown algorithm enum {other}"))),
    };
    let digits: u32 = match digits_enum {
        0 | 1 => 6,
        2 => 8,
        other => return Ok(EntryParse::Skip(format!("unknown digits enum {other}"))),
    };
    let kind = match type_enum {
        0 | 2 => OtpKind::Totp,
        1 => OtpKind::Hotp { counter },
        other => return Ok(EntryParse::Skip(format!("unknown type enum {other}"))),
    };
    if name.trim().is_empty() {
        return Ok(EntryParse::Skip("missing name".into()));
    }
    // GA names are often "Issuer:account"; the issuer field wins.
    let (issuer, label) = if !issuer.is_empty() {
        let prefix = format!("{issuer}:");
        let label = name
            .strip_prefix(&prefix)
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| name.clone());
        (issuer, label)
    } else if let Some((iss, acct)) = name.split_once(':') {
        (iss.trim().to_string(), acct.trim().to_string())
    } else {
        (String::new(), name.clone())
    };
    if label.is_empty() {
        return Ok(EntryParse::Skip("missing label/account".into()));
    }
    Ok(EntryParse::Item(AuthenticatorItem {
        issuer,
        label,
        secret_base32: base32_encode(&secret),
        algorithm,
        digits,
        period: 30,
        kind,
    }))
}

fn percent_decode_no_plus(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |c: u8| -> Option<u8> {
                match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_migration_base64(s: &str) -> ImportResult<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(b) = B64_STD.decode(&cleaned) {
        return Ok(b);
    }
    if let Ok(b) = URL_SAFE.decode(&cleaned) {
        return Ok(b);
    }
    // Try padding a no-pad encoding.
    let mut padded = cleaned.clone();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    if let Ok(b) = B64_STD.decode(&padded) {
        return Ok(b);
    }
    URL_SAFE_NO_PAD
        .decode(cleaned.trim_end_matches('='))
        .map_err(|_| ImportError::InvalidBase64)
}

/// Import a Google Authenticator migration payload. Accepts the full
/// `otpauth-migration://offline?data=…` URI or a bare base64 `data`
/// value. Payload: repeated field 1 = `OtpParameters` (secret bytes,
/// name, issuer, algorithm / digits / type enums, counter); other
/// top-level fields (version, batch size/index/id) are skipped by wire
/// type, as are unknown fields inside each entry.
pub fn import_google_authenticator_migration(input: &str) -> ImportResult<ImportOutcome> {
    let trimmed = input.trim();
    let data_str: String = if trimmed.to_ascii_lowercase().starts_with("otpauth-migration://") {
        let query = trimmed
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| ImportError::Malformed("migration URI missing query".into()))?;
        let mut found: Option<String> = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("data") {
                    found = Some(percent_decode_no_plus(v));
                }
            }
        }
        found.ok_or_else(|| ImportError::Malformed("migration URI missing data parameter".into()))?
    } else {
        trimmed.to_string()
    };
    let payload = decode_migration_base64(&data_str)?;
    let mut out = ImportOutcome::new();
    let mut r = WireReader::new(&payload);
    let mut idx = 0usize;
    while !r.is_done() {
        let (field, wire) = r.read_tag()?;
        if field == 1 && wire == 2 {
            let msg = r.read_bytes()?;
            match parse_otp_parameters(msg)? {
                EntryParse::Item(item) => out.items.push(item),
                EntryParse::Skip(reason) => {
                    out.push_skip(format!("otp_parameters {idx}: {reason}"))
                }
            }
            idx += 1;
        } else {
            r.skip_field(wire)?;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 6. LastPass Authenticator — honest refusal (see module docs)
// ---------------------------------------------------------------------------

/// LastPass Authenticator import is **not implemented**: its export
/// shape cannot be stated with confidence from public documentation, so
/// this refuses typed instead of guessing a schema that could silently
/// mis-map secrets.
pub fn import_lastpass_authenticator_export(_input: &str) -> ImportResult<ImportOutcome> {
    Err(ImportError::UnsupportedFormat(
        "LastPass Authenticator export shape is not confidently documented; refusing to guess a schema"
            .to_string(),
    ))
}

// ---------------------------------------------------------------------------
// 7. Export (no lock-in)
// ---------------------------------------------------------------------------

/// Export entries as `otpauth://` URIs, one per line (trailing newline
/// when non-empty). This is the inverse of [`crate::import_otpauth`]:
/// `import_otpauth(export_otpauth_uris(x))` returns `x`.
pub fn export_otpauth_uris(entries: &[AuthenticatorItem]) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let mut s = entries
        .iter()
        .map(|e| e.to_otpauth_uri())
        .collect::<Vec<_>>()
        .join("\n");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import_otpauth;

    const SECRET_A: &str = "JBSWY3DPEHPK3PXP"; // "Hello!\xde\xad\xbe\xef"
    const SECRET_B: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"

    // -- 2FAS ---------------------------------------------------------------

    #[test]
    fn twofas_happy_path() {
        let text = format!(
            r#"{{"app":"2fas","schemaVersion":3,"services":[
              {{"name":"Example","secret":"{SECRET_B}","otp":{{"account":"alice@example.invalid","issuer":"Example Corp","digits":8,"period":60,"algorithm":"SHA256","tokenType":"TOTP"}}}},
              {{"name":"Bank","secret":"{SECRET_A}","otp":{{"account":"checking","issuer":"Bank","digits":7,"algorithm":"SHA512","counter":7,"tokenType":"HOTP"}}}}
            ]}}"#
        );
        let out = import_twofas_export(&text).unwrap();
        assert_eq!(out.skipped, 0, "{:?}", out.skip_reasons);
        assert_eq!(out.items.len(), 2);
        let a = &out.items[0];
        assert_eq!(a.issuer, "Example Corp");
        assert_eq!(a.label, "alice@example.invalid");
        assert_eq!(a.secret_base32, SECRET_B);
        assert_eq!(a.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(a.digits, 8);
        assert_eq!(a.period, 60);
        assert_eq!(a.kind, OtpKind::Totp);
        let b = &out.items[1];
        assert_eq!(b.secret_base32, SECRET_A);
        assert_eq!(b.algorithm, OtpAlgorithm::Sha512);
        assert_eq!(b.digits, 7);
        assert_eq!(b.kind, OtpKind::Hotp { counter: 7 });
    }

    #[test]
    fn twofas_encrypted_is_typed_refusal() {
        let err = import_twofas_export(r#"{"schemaVersion":3,"servicesEncrypted":"abcd1234"}"#)
            .unwrap_err();
        assert!(matches!(err, ImportError::UnsupportedEncryption(_)), "{err}");
    }

    #[test]
    fn twofas_malformed_is_typed_error() {
        assert!(matches!(
            import_twofas_export("not json").unwrap_err(),
            ImportError::Malformed(_)
        ));
        assert!(matches!(
            import_twofas_export(r#"{"schemaVersion":3}"#).unwrap_err(),
            ImportError::Malformed(_)
        ));
    }

    #[test]
    fn twofas_skip_counting() {
        let text = format!(
            r#"{{"schemaVersion":2,"services":[
              {{"name":"Good","secret":"{SECRET_A}","otp":{{"account":"g","issuer":"Good","algorithm":"SHA1","tokenType":"TOTP"}}}},
              {{"name":"Md5","secret":"{SECRET_A}","otp":{{"account":"m","algorithm":"MD5","tokenType":"TOTP"}}}},
              {{"name":"BadSecret","secret":"!!!","otp":{{"account":"b","tokenType":"TOTP"}}}}
            ]}}"#
        );
        let out = import_twofas_export(&text).unwrap();
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.skipped, 2);
        assert_eq!(out.skip_reasons.len(), 2);
        assert!(out.skip_reasons[0].contains("MD5"));
    }

    // -- Aegis ---------------------------------------------------------------

    #[test]
    fn aegis_happy_path() {
        let text = format!(
            r#"{{"version":1,"header":{{"slots":[],"params":{{}}}},"db":{{"version":1,"entries":[
              {{"type":"totp","name":"alice@example.invalid","issuer":"Example Corp","info":{{"secret":"{SECRET_B}","algo":"SHA256","digits":8,"period":60}}}},
              {{"type":"hotp","name":"checking","issuer":"Bank","info":{{"secret":"{SECRET_A}","algo":"SHA1","digits":6,"counter":42}}}}
            ]}}}}"#
        );
        let out = import_aegis_export(&text).unwrap();
        assert_eq!(out.skipped, 0, "{:?}", out.skip_reasons);
        assert_eq!(out.items.len(), 2);
        assert_eq!(out.items[0].secret_base32, SECRET_B);
        assert_eq!(out.items[0].algorithm, OtpAlgorithm::Sha256);
        assert_eq!(out.items[0].digits, 8);
        assert_eq!(out.items[0].period, 60);
        assert_eq!(out.items[0].issuer, "Example Corp");
        assert_eq!(out.items[1].kind, OtpKind::Hotp { counter: 42 });
        assert_eq!(out.items[1].secret_base32, SECRET_A);
    }

    #[test]
    fn aegis_encrypted_is_typed_refusal() {
        let text = r#"{"version":1,"header":{"slots":[{"type":1,"uuid":"x","key":"aa","key_params":{"nonce":"n","tag":"t"},"p":{"salt":"s","n":32768,"r":8,"p":1}}],"params":{"nonce":"n","tag":"t"}},"db":"encryptedblob"}"#;
        assert!(matches!(
            import_aegis_export(text).unwrap_err(),
            ImportError::UnsupportedEncryption(_)
        ));
    }

    #[test]
    fn aegis_malformed_is_typed_error() {
        assert!(matches!(
            import_aegis_export("{").unwrap_err(),
            ImportError::Malformed(_)
        ));
        assert!(matches!(
            import_aegis_export(r#"{"header":{"slots":[]}}"#).unwrap_err(),
            ImportError::Malformed(_)
        ));
    }

    #[test]
    fn aegis_skip_counting() {
        let text = format!(
            r#"{{"header":{{"slots":[]}},"db":{{"entries":[
              {{"type":"totp","name":"good","issuer":"G","info":{{"secret":"{SECRET_A}","algo":"SHA512","digits":7,"period":30}}}},
              {{"type":"steam","name":"s","issuer":"Steam","info":{{"secret":"{SECRET_A}","algo":"SHA1","digits":5,"period":30}}}},
              {{"type":"totp","name":"md5","issuer":"M","info":{{"secret":"{SECRET_A}","algo":"MD5","digits":6,"period":30}}}}
            ]}}}}"#
        );
        let out = import_aegis_export(&text).unwrap();
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.items[0].algorithm, OtpAlgorithm::Sha512);
        assert_eq!(out.skipped, 2);
        assert_eq!(out.skip_reasons.len(), 2);
    }

    // -- Ente ----------------------------------------------------------------

    #[test]
    fn ente_happy_path() {
        let text = format!(
            "otpauth://totp/Example%20Corp:alice%40example.invalid?secret={SECRET_B}&issuer=Example%20Corp&algorithm=SHA256&digits=8&period=60\n\
             otpauth://hotp/Bank:checking?secret={SECRET_A}&counter=42\n"
        );
        let out = import_ente_auth_export(&text).unwrap();
        assert_eq!(out.skipped, 0);
        assert_eq!(out.items.len(), 2);
        assert_eq!(out.items[0].algorithm, OtpAlgorithm::Sha256);
        assert_eq!(out.items[0].digits, 8);
        assert_eq!(out.items[1].kind, OtpKind::Hotp { counter: 42 });
    }

    #[test]
    fn ente_json_is_typed_refusal_and_bad_lines_skip() {
        assert!(matches!(
            import_ente_auth_export(r#"{"accounts":[]}"#).unwrap_err(),
            ImportError::UnsupportedFormat(_)
        ));
        let out = import_ente_auth_export(
            "otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP\nnot a uri\notpauth://totp/NoSecret:z\n\n",
        )
        .unwrap();
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.skipped, 2);
    }

    // -- Bitwarden -----------------------------------------------------------

    #[test]
    fn bitwarden_happy_path() {
        let text = format!(
            r#"{{"encrypted":false,"folders":[],"items":[
              {{"id":"1","type":1,"name":"Example Corp","login":{{"username":"alice@example.invalid","password":"x","totp":"otpauth://totp/Example%20Corp:alice%40example.invalid?secret={SECRET_B}&issuer=Example%20Corp&algorithm=SHA512&digits=8&period=45"}}}},
              {{"id":"2","type":1,"name":"Bank","login":{{"username":"checking","totp":"{SECRET_A}"}}}}
            ]}}"#
        );
        let out = import_bitwarden_export(&text).unwrap();
        assert_eq!(out.skipped, 0, "{:?}", out.skip_reasons);
        assert_eq!(out.items.len(), 2);
        assert_eq!(out.items[0].algorithm, OtpAlgorithm::Sha512);
        assert_eq!(out.items[0].digits, 8);
        assert_eq!(out.items[0].period, 45);
        assert_eq!(out.items[0].secret_base32, SECRET_B);
        // Raw-secret mapping: issuer = item name, label = username.
        assert_eq!(out.items[1].issuer, "Bank");
        assert_eq!(out.items[1].label, "checking");
        assert_eq!(out.items[1].secret_base32, SECRET_A);
        assert_eq!(out.items[1].algorithm, OtpAlgorithm::Sha1);
        assert_eq!(out.items[1].digits, 6);
        assert_eq!(out.items[1].period, 30);
        assert_eq!(out.items[1].kind, OtpKind::Totp);
    }

    #[test]
    fn bitwarden_encrypted_and_malformed_are_typed() {
        assert!(matches!(
            import_bitwarden_export(r#"{"encrypted":true,"items":[]}"#).unwrap_err(),
            ImportError::UnsupportedEncryption(_)
        ));
        assert!(matches!(
            import_bitwarden_export("[]").unwrap_err(),
            ImportError::Malformed(_)
        ));
    }

    #[test]
    fn bitwarden_skip_counting() {
        let text = format!(
            r#"{{"encrypted":false,"items":[
              {{"id":"1","type":1,"name":"Good","login":{{"username":"g","totp":"{SECRET_A}"}}}},
              {{"id":"2","type":1,"name":"NoTotp","login":{{"username":"n","totp":null}}}},
              {{"id":"3","type":3,"name":"Card","card":{{}}}}
            ]}}"#
        );
        let out = import_bitwarden_export(&text).unwrap();
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.skipped, 2);
        assert_eq!(out.skip_reasons.len(), 2);
    }

    // -- Google Authenticator migration --------------------------------------
    // Hand-constructed protobuf, built byte-by-byte.

    fn enc_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }
    fn enc_tag(field: u64, wire: u64, out: &mut Vec<u8>) {
        enc_varint((field << 3) | wire, out);
    }
    fn enc_len_field(field: u64, bytes: &[u8], out: &mut Vec<u8>) {
        enc_tag(field, 2, out);
        enc_varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }
    fn enc_varint_field(field: u64, v: u64, out: &mut Vec<u8>) {
        enc_tag(field, 0, out);
        enc_varint(v, out);
    }
    fn otp_params(
        secret: &[u8],
        name: &str,
        issuer: &str,
        algo: u64,
        digits: u64,
        typ: u64,
        counter: u64,
    ) -> Vec<u8> {
        let mut m = Vec::new();
        enc_len_field(1, secret, &mut m);
        enc_len_field(2, name.as_bytes(), &mut m);
        if !issuer.is_empty() {
            enc_len_field(3, issuer.as_bytes(), &mut m);
        }
        enc_varint_field(4, algo, &mut m);
        enc_varint_field(5, digits, &mut m);
        enc_varint_field(6, typ, &mut m);
        if typ == 1 {
            enc_varint_field(7, counter, &mut m);
        }
        m
    }
    fn migration_uri(payload: &[u8]) -> String {
        let b64 = B64_STD.encode(payload);
        // Percent-encode the characters that are not URI-safe in a query.
        let enc: String = b64
            .chars()
            .map(|c| match c {
                '+' => "%2B".to_string(),
                '/' => "%2F".to_string(),
                '=' => "%3D".to_string(),
                c => c.to_string(),
            })
            .collect();
        format!("otpauth-migration://offline?data={enc}")
    }

    #[test]
    fn ga_migration_happy_path() {
        let secret1: &[u8] = b"12345678901234567890";
        let secret2: &[u8] = b"Hello!\xde\xad\xbe\xef";
        let mut payload = Vec::new();
        // TOTP, SHA256 (2), 8 digits (2), type TOTP (2)
        enc_len_field(
            1,
            &otp_params(secret1, "Example Corp:alice@example.invalid", "Example Corp", 2, 2, 2, 0),
            &mut payload,
        );
        // HOTP, SHA1 (1), 6 digits (1), type HOTP (1), counter 42
        enc_len_field(
            1,
            &otp_params(secret2, "checking", "Bank", 1, 1, 1, 42),
            &mut payload,
        );
        // Unknown / bookkeeping top-level fields must be skipped.
        enc_varint_field(2, 1, &mut payload); // version
        enc_varint_field(3, 2, &mut payload); // batch_size
        enc_varint_field(4, 0, &mut payload); // batch_index
        enc_varint_field(99, 7, &mut payload); // unknown varint field

        let out = import_google_authenticator_migration(&migration_uri(&payload)).unwrap();
        assert_eq!(out.skipped, 0, "{:?}", out.skip_reasons);
        assert_eq!(out.items.len(), 2);
        let a = &out.items[0];
        assert_eq!(a.secret_base32, base32_encode(secret1));
        assert_eq!(a.secret_base32, SECRET_B);
        assert_eq!(a.issuer, "Example Corp");
        assert_eq!(a.label, "alice@example.invalid");
        assert_eq!(a.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(a.digits, 8);
        assert_eq!(a.period, 30);
        assert_eq!(a.kind, OtpKind::Totp);
        let b = &out.items[1];
        assert_eq!(b.secret_base32, base32_encode(secret2));
        assert_eq!(b.secret_base32, SECRET_A);
        assert_eq!(b.issuer, "Bank");
        assert_eq!(b.label, "checking");
        assert_eq!(b.algorithm, OtpAlgorithm::Sha1);
        assert_eq!(b.digits, 6);
        assert_eq!(b.kind, OtpKind::Hotp { counter: 42 });
    }

    #[test]
    fn ga_migration_malformed_wire_is_typed_error() {
        // Field 1, length 5, but only 1 byte follows.
        let payload = vec![0x0a, 0x05, 0x01];
        assert!(matches!(
            import_google_authenticator_migration(&migration_uri(&payload)).unwrap_err(),
            ImportError::InvalidProtobuf(_)
        ));
        // Truncated varint tag.
        let payload = vec![0x80];
        assert!(matches!(
            import_google_authenticator_migration(&migration_uri(&payload)).unwrap_err(),
            ImportError::InvalidProtobuf(_)
        ));
        // Not base64 at all.
        assert!(matches!(
            import_google_authenticator_migration("otpauth-migration://offline?data=%%%").unwrap_err(),
            ImportError::InvalidBase64 | ImportError::InvalidProtobuf(_)
        ));
    }

    #[test]
    fn ga_migration_skip_counting() {
        let mut payload = Vec::new();
        enc_len_field(
            1,
            &otp_params(b"12345678901234567890", "good", "Good", 3, 2, 2, 0), // SHA512, 8 digits
            &mut payload,
        );
        enc_len_field(
            1,
            &otp_params(b"12345678901234567890", "md5", "Md5", 4, 1, 2, 0), // MD5 -> skip
            &mut payload,
        );
        // Missing-secret entry, built manually (name only).
        let mut no_secret = Vec::new();
        enc_len_field(2, b"nosecret", &mut no_secret);
        enc_varint_field(6, 2, &mut no_secret);
        enc_len_field(1, &no_secret, &mut payload);

        let out = import_google_authenticator_migration(&migration_uri(&payload)).unwrap();
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.items[0].algorithm, OtpAlgorithm::Sha512);
        assert_eq!(out.items[0].digits, 8);
        assert_eq!(out.skipped, 2);
        assert_eq!(out.skip_reasons.len(), 2);
        assert!(out.skip_reasons.iter().any(|r| r.contains("MD5")));
    }

    // -- LastPass --------------------------------------------------------------

    #[test]
    fn lastpass_is_honest_typed_refusal() {
        assert!(matches!(
            import_lastpass_authenticator_export("{}").unwrap_err(),
            ImportError::UnsupportedFormat(_)
        ));
        assert!(matches!(
            import_lastpass_authenticator_export("anything").unwrap_err(),
            ImportError::UnsupportedFormat(_)
        ));
    }

    // -- Export / round-trip ---------------------------------------------------

    #[test]
    fn export_otpauth_uris_round_trip() {
        let mut totp = AuthenticatorItem::new_totp("Example Corp", "alice@example.invalid", SECRET_B)
            .unwrap();
        totp.algorithm = OtpAlgorithm::Sha256;
        totp.digits = 8;
        totp.period = 60;
        let hotp_item = AuthenticatorItem::new_hotp("Bank", "checking", SECRET_A, 42).unwrap();
        let items = vec![totp, hotp_item];

        let text = export_otpauth_uris(&items);
        assert_eq!(text.lines().count(), 2);
        assert!(text.ends_with('\n'));
        for line in text.lines() {
            assert!(line.starts_with("otpauth://"), "{line}");
        }
        let back = import_otpauth(&text);
        assert_eq!(back.skipped, 0);
        assert_eq!(back.items, items);
        // Empty export is empty (and re-imports to nothing).
        assert_eq!(export_otpauth_uris(&[]), "");
    }

    // -- Hostile input: no panics ----------------------------------------------

    #[test]
    fn hostile_inputs_do_not_panic() {
        for input in ["", " ", "\u{0}\u{0}", "[]", "{}", "\"x\"", "otpauth-migration://offline?data=", "otpauth-migration://offline"] {
            let _ = import_twofas_export(input);
            let _ = import_aegis_export(input);
            let _ = import_ente_auth_export(input);
            let _ = import_bitwarden_export(input);
            let _ = import_google_authenticator_migration(input);
            let _ = import_lastpass_authenticator_export(input);
        }
    }
}
