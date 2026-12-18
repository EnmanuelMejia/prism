//! `il-pass-core` — Interstitium Pass: the zero-knowledge vault model and the
//! client-side crypto protocol of the Interstitium clone of the Proton Pass
//! component of the Visionary bundle (spec §2.5, register entry G-P1).
//!
//! # Key hierarchy (all client-side; the server never sees a usable key)
//!
//! ```text
//! master password
//!   └─ Argon2id(kdf_salt, KdfParams) ──────────────► master key
//!        ├─ HKDF(master, "interstitium-pass/auth/v1")    ─► auth token
//!        │     (sent to the server; the server stores only an Argon2id
//!        │      verifier of it — knowing the token does not yield the key)
//!        └─ HKDF(master, "interstitium-pass/stretch/v1") ─► stretched key
//!              └─ AES-256-GCM wrap ─► account key (random, per account)
//!                    └─ AES-256-GCM wrap ─► vault key (random, per vault)
//!                          └─ AES-256-GCM ─► item ciphertexts
//! ```
//!
//! The server (`il-pass-service`) stores: the KDF salt + params, the auth
//! verifier, the wrapped account key, wrapped vault keys, encrypted vault
//! names, and item ciphertexts. Nothing it stores can decrypt an item.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use il_crypto::{aead_decrypt, aead_encrypt, derive_key, generate_key, hkdf_expand, KdfParams};
use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Extra vault lock options (P-15): per-app additional password / PIN /
/// biometric-gate locks with stretched verifiers and throttling.
pub mod lock;

const AUTH_INFO: &[u8] = b"interstitium-pass/auth/v1";
const STRETCH_INFO: &[u8] = b"interstitium-pass/stretch/v1";
const ACCOUNT_KEY_AAD: &[u8] = b"interstitium-pass/account-key/v1";
const VAULT_KEY_AAD: &[u8] = b"interstitium-pass/vault-key/v1";
const VAULT_NAME_AAD: &[u8] = b"interstitium-pass/vault-name/v1";
const ITEM_AAD: &[u8] = b"interstitium-pass/item/v1";

#[derive(Debug, thiserror::Error)]
pub enum PassError {
    #[error(transparent)]
    Crypto(#[from] il_crypto::CryptoError),
    #[error("serialization failed: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("base64 decoding failed")]
    Base64,
    #[error("invalid TOTP secret")]
    TotpSecret,
}

pub type Result<T> = std::result::Result<T, PassError>;

/// Current unix time in seconds.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| PassError::Base64)
}

// ---------------------------------------------------------------------------
// Account enrollment / unlock
// ---------------------------------------------------------------------------

/// Everything a client must hand the server at registration. None of it can
/// decrypt anything: the auth token is verified, never stored raw; the
/// account key is wrapped under a key derived from the master password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Enrollment {
    /// Base64 Argon2id salt for the master password.
    pub kdf_salt: String,
    /// KDF cost parameters used at enrollment.
    pub kdf_params: KdfParams,
    /// Base64 auth token (HKDF output). The server stores an Argon2id
    /// verifier of this value.
    pub auth_token: String,
    /// Base64 wrapped account key (AES-256-GCM under the stretched key).
    pub protected_account_key: String,
}

/// A client's unlocked account keys. Held only in memory, only client-side.
pub struct AccountKeys {
    auth_token: Zeroizing<[u8; il_crypto::KEY_LEN]>,
    account_key: Zeroizing<[u8; il_crypto::KEY_LEN]>,
}

impl AccountKeys {
    /// Enroll a new account from a master password: derive the hierarchy and
    /// produce the server-bound [`Enrollment`].
    pub fn enroll(password: &str, kdf_params: KdfParams) -> Result<(AccountKeys, Enrollment)> {
        let account_key = generate_key();
        Self::enroll_with_shared_account_key(password, kdf_params, &account_key)
    }

    /// Enroll with a caller-supplied account key (Wave 2, suite enrollment):
    /// the unified suite generates ONE account key per account and wraps it
    /// under each domain's stretched key, so the identity domain
    /// (`il-identity`) and the Pass domain protect the same key. Everything
    /// else about the enrollment is identical to [`AccountKeys::enroll`].
    pub fn enroll_with_shared_account_key(
        password: &str,
        kdf_params: KdfParams,
        account_key: &[u8; il_crypto::KEY_LEN],
    ) -> Result<(AccountKeys, Enrollment)> {
        let salt = il_crypto::random_bytes::<{ il_crypto::SALT_LEN }>();
        let master = derive_key(password.as_bytes(), &salt, &kdf_params)?;
        let auth_token = hkdf_expand(&*master, AUTH_INFO)?;
        let stretched = hkdf_expand(&*master, STRETCH_INFO)?;
        let protected = aead_encrypt(&stretched, account_key, ACCOUNT_KEY_AAD);
        let keys = AccountKeys {
            auth_token: Zeroizing::new(auth_token),
            account_key: Zeroizing::new(*account_key),
        };
        let enrollment = Enrollment {
            kdf_salt: b64_encode(&salt),
            kdf_params,
            auth_token: b64_encode(&auth_token),
            protected_account_key: b64_encode(&protected),
        };
        Ok((keys, enrollment))
    }

    /// Unlock an existing account: re-derive from the password and unwrap the
    /// account key the server returned. A wrong password fails here, on the
    /// client, because the AEAD wrap will not open.
    pub fn unlock(
        password: &str,
        kdf_salt_b64: &str,
        kdf_params: KdfParams,
        protected_account_key_b64: &str,
    ) -> Result<AccountKeys> {
        let salt = b64_decode(kdf_salt_b64)?;
        let master = derive_key(password.as_bytes(), &salt, &kdf_params)?;
        let auth_token = hkdf_expand(&*master, AUTH_INFO)?;
        let stretched = hkdf_expand(&*master, STRETCH_INFO)?;
        let protected = b64_decode(protected_account_key_b64)?;
        let account_key_bytes = aead_decrypt(&stretched, &protected, ACCOUNT_KEY_AAD)?;
        let mut account_key = [0u8; il_crypto::KEY_LEN];
        account_key.copy_from_slice(&account_key_bytes);
        Ok(AccountKeys {
            auth_token: Zeroizing::new(auth_token),
            account_key: Zeroizing::new(account_key),
        })
    }

    /// Wrap an already-unlocked account key (Wave 2 suite unlock path): a
    /// client that signed in through the suite identity (`il-identity`)
    /// holds the shared account key and needs vault operations, not a
    /// Pass-native login — so the auth token is empty and
    /// [`AccountKeys::auth_token_b64`] must not be presented anywhere.
    pub fn from_account_key(account_key: [u8; il_crypto::KEY_LEN]) -> AccountKeys {
        AccountKeys {
            auth_token: Zeroizing::new([0u8; il_crypto::KEY_LEN]),
            account_key: Zeroizing::new(account_key),
        }
    }

    /// The base64 auth token to present at login.
    pub fn auth_token_b64(&self) -> String {
        b64_encode(&*self.auth_token)
    }

    /// The account key bytes (client-side only; never serialized, never
    /// sent anywhere). Suite clients use this to prove the identity domain
    /// and the Pass domain protect the same key (Wave 2 shared-key check).
    pub fn account_key_bytes(&self) -> &[u8; il_crypto::KEY_LEN] {
        &self.account_key
    }

    // -----------------------------------------------------------------------
    // Vaults
    // -----------------------------------------------------------------------

    /// Create a vault: fresh vault key, wrapped under the account key; the
    /// vault name is encrypted under the vault key.
    pub fn create_vault(&self, name: &str) -> Result<(VaultRecord, VaultKey)> {
        let vault_key = generate_key();
        let protected_key = aead_encrypt(&*self.account_key, &*vault_key, VAULT_KEY_AAD);
        let name_ct = aead_encrypt(&*vault_key, name.as_bytes(), VAULT_NAME_AAD);
        let now = now_unix();
        let record = VaultRecord {
            id: Uuid::new_v4().to_string(),
            name_ciphertext: b64_encode(&name_ct),
            protected_key: b64_encode(&protected_key),
            created_at: now,
            updated_at: now,
        };
        let vault_id = record.id.clone();
        Ok((
            record,
            VaultKey {
                key: vault_key,
                vault_id,
            },
        ))
    }

    /// Open a vault record returned by the server.
    pub fn open_vault(&self, record: &VaultRecord) -> Result<VaultKey> {
        let protected = b64_decode(&record.protected_key)?;
        let key_bytes = aead_decrypt(&*self.account_key, &protected, VAULT_KEY_AAD)?;
        let mut key = [0u8; il_crypto::KEY_LEN];
        key.copy_from_slice(&key_bytes);
        Ok(VaultKey {
            key: Zeroizing::new(key),
            vault_id: record.id.clone(),
        })
    }
}

/// A vault record as stored by the server: identifiers and ciphertext only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRecord {
    pub id: String,
    /// Base64 AES-256-GCM ciphertext of the vault name, under the vault key.
    pub name_ciphertext: String,
    /// Base64 wrapped vault key, under the account key.
    pub protected_key: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// An opened vault: holds the vault key client-side and encrypts/decrypts
/// the vault's name and items.
pub struct VaultKey {
    key: Zeroizing<[u8; il_crypto::KEY_LEN]>,
    vault_id: String,
}

impl VaultKey {
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Decrypt the vault's display name from its record.
    pub fn decrypt_name(&self, record: &VaultRecord) -> Result<String> {
        let ct = b64_decode(&record.name_ciphertext)?;
        let pt = aead_decrypt(&*self.key, &ct, VAULT_NAME_AAD)?;
        Ok(String::from_utf8_lossy(&pt).into_owned())
    }

    /// Encrypt a new item for storage.
    pub fn encrypt_item(&self, data: &ItemData) -> Result<StoredItem> {
        let now = now_unix();
        let plaintext = serde_json::to_vec(data)?;
        let ct = aead_encrypt(&*self.key, &plaintext, ITEM_AAD);
        Ok(StoredItem {
            id: Uuid::new_v4().to_string(),
            vault_id: self.vault_id.clone(),
            kind: data.kind(),
            ciphertext: b64_encode(&ct),
            favorite: false,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        })
    }

    /// Re-encrypt an existing item after an edit (keeps id and created_at).
    pub fn reencrypt_item(&self, existing: &StoredItem, data: &ItemData) -> Result<StoredItem> {
        let plaintext = serde_json::to_vec(data)?;
        let ct = aead_encrypt(&*self.key, &plaintext, ITEM_AAD);
        let mut item = existing.clone();
        item.kind = data.kind();
        item.ciphertext = b64_encode(&ct);
        item.updated_at = now_unix();
        Ok(item)
    }

    /// Decrypt a stored item back to its plaintext payload.
    pub fn decrypt_item(&self, item: &StoredItem) -> Result<ItemData> {
        let ct = b64_decode(&item.ciphertext)?;
        let pt = aead_decrypt(&*self.key, &ct, ITEM_AAD)?;
        Ok(serde_json::from_slice(&pt)?)
    }
}

// ---------------------------------------------------------------------------
// Item model (spec §2.5 P-1: logins, notes, cards, identities, custom fields,
// SSH-key-class items, integrated TOTP)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Login,
    SecureNote,
    Card,
    Identity,
    Totp,
    SshKey,
    Passkey,
}

/// The plaintext payload of a vault item. Exists only client-side and inside
/// the AEAD ciphertext; the server stores [`StoredItem`] instead.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ItemData {
    Login(LoginData),
    SecureNote(NoteData),
    Card(CardData),
    Identity(IdentityData),
    Totp(TotpData),
    SshKey(SshKeyData),
    Passkey(PasskeyData),
}

impl ItemData {
    pub fn kind(&self) -> ItemKind {
        match self {
            ItemData::Login(_) => ItemKind::Login,
            ItemData::SecureNote(_) => ItemKind::SecureNote,
            ItemData::Card(_) => ItemKind::Card,
            ItemData::Identity(_) => ItemKind::Identity,
            ItemData::Totp(_) => ItemKind::Totp,
            ItemData::SshKey(_) => ItemKind::SshKey,
            ItemData::Passkey(_) => ItemKind::Passkey,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    /// Concealed fields render masked in clients (PINs, recovery codes).
    pub concealed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginData {
    pub name: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub uris: Vec<String>,
    /// Base32 TOTP secret for the integrated authenticator (P-2).
    pub totp_secret: Option<String>,
    pub notes: Option<String>,
    pub custom_fields: Vec<CustomField>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NoteData {
    pub name: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CardData {
    pub name: String,
    pub holder: String,
    pub number: String,
    pub exp_month: u32,
    pub exp_year: u32,
    pub code: Option<String>,
    pub brand: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityData {
    pub name: String,
    pub full_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub address: Option<String>,
    pub custom_fields: Vec<CustomField>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TotpData {
    pub name: String,
    /// Base32-encoded shared secret.
    pub secret: String,
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub digits: u32,
    pub period: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SshKeyData {
    pub name: String,
    pub private_key: String,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
}

/// A stored WebAuthn/FIDO2 passkey (P-3). All key/credential material is
/// opaque bytes at this layer: this crate *stores* passkeys inside the
/// encrypted vault; it does not parse COSE or verify assertions (assertion
/// verification for account login lives in `il-auth-service::webauthn`,
/// which consumes `public_key` as the COSE credential public key).
/// The whole struct exists only inside the item AEAD ciphertext, exactly
/// like every other [`ItemData`] payload — the server never sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyData {
    pub name: String,
    /// Relying-party id the credential is scoped to (e.g. a domain).
    pub rp_id: String,
    /// Opaque user handle issued by the relying party at registration.
    pub user_handle: Vec<u8>,
    /// Opaque credential id (the WebAuthn credential identifier).
    pub credential_id: Vec<u8>,
    /// Credential public key, COSE_Key encoded bytes (opaque here).
    pub public_key: Vec<u8>,
    /// Credential private key bytes (opaque here; vault-encrypted at rest).
    pub private_key: Vec<u8>,
    /// Authenticator signature counter as last observed. Monotonicity is
    /// enforced by [`passkey::update_sign_count`]: a non-increasing count
    /// is the classic cloned-authenticator signal.
    pub sign_count: u32,
}

/// An item as stored by the server: metadata + ciphertext, nothing readable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredItem {
    pub id: String,
    pub vault_id: String,
    pub kind: ItemKind,
    /// Base64 AES-256-GCM ciphertext of the JSON [`ItemData`], under the vault key.
    pub ciphertext: String,
    pub favorite: bool,
    pub created_at: i64,
    pub updated_at: i64,
    /// Soft-delete (trash) marker; `None` while the item is live.
    pub deleted_at: Option<i64>,
}

// ---------------------------------------------------------------------------
// Decrypted item view + vault health report (P-9)
// ---------------------------------------------------------------------------

/// A decrypted vault item: the plaintext [`ItemData`] plus the metadata
/// the server-visible [`StoredItem`] carries in the clear (id, timestamps).
/// This is the unit client-side analysis (the health report, passkey
/// bookkeeping) works over — it exists only in client memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub data: ItemData,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Item {
    /// Pair a stored item's metadata with its decrypted payload.
    pub fn from_stored(stored: &StoredItem, data: ItemData) -> Item {
        Item {
            id: stored.id.clone(),
            data,
            created_at: stored.created_at,
            updated_at: stored.updated_at,
        }
    }
}

impl VaultKey {
    /// Decrypt a stored item into the [`Item`] view (payload + metadata).
    pub fn decrypt_item_full(&self, stored: &StoredItem) -> Result<Item> {
        Ok(Item::from_stored(stored, self.decrypt_item(stored)?))
    }
}

/// One year in seconds, for the health report's old-password rule.
pub const ONE_YEAR_SECS: i64 = 365 * 24 * 60 * 60;

/// The vault health report (P-9): plain counts + the ids of the affected
/// items, computed client-side over *decrypted* items. The server never
/// sees plaintext and never sees this report's inputs; the report itself
/// contains no password, secret, or key material — only counts and item
/// ids — so it is safe to render and to log.
///
/// # Rules (exactly as implemented by [`health_report`])
///
/// - **Weak password** — a login whose password is present and either
///   shorter than 12 characters, or missing an uppercase letter, or
///   missing a lowercase letter, or missing a digit. (Logins with no
///   password are not counted here.)
/// - **Reused password** — the same non-empty password on 2+ logins.
///   The count is the number of *affected items* (every login sharing a
///   password with at least one other login), never the password itself.
/// - **Missing TOTP** — a login that is usable (it has at least one URI
///   or a password) but has no `totp_secret` (absent or empty).
/// - **Old password** — a login with a password whose `updated_at` is
///   more than one year (365 days) before `now_unix`.
/// - **Compromised** — always `false` / `0` in this report: breach-corpus
///   lookup is the `il-breach-watch` service's job. This crate has no
///   breach database and invents none; [`HealthReport::breach_check_performed`]
///   stays `false` so no consumer can mistake the placeholder for a check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub total_items: usize,
    pub login_items: usize,
    pub weak_passwords: usize,
    pub weak_password_ids: Vec<String>,
    /// Number of login items affected by password reuse (see rules above).
    pub reused_passwords: usize,
    pub reused_password_ids: Vec<String>,
    pub missing_totp: usize,
    pub missing_totp_ids: Vec<String>,
    pub old_passwords: usize,
    pub old_password_ids: Vec<String>,
    /// Placeholder only — always `false`; see the type docs.
    pub compromised: bool,
    /// Placeholder only — always `0`; see the type docs.
    pub compromised_items: usize,
    /// Always `false`: no breach lookup is performed by this report.
    pub breach_check_performed: bool,
}

impl HealthReport {
    /// Sum of the per-rule affected-item counts (an item failing two
    /// rules counts twice — this is an issue count, not an item count).
    pub fn total_issues(&self) -> usize {
        self.weak_passwords + self.reused_passwords + self.missing_totp + self.old_passwords
    }
}

fn password_is_weak(password: &str) -> bool {
    password.chars().count() < 12
        || !password.chars().any(|c| c.is_ascii_uppercase())
        || !password.chars().any(|c| c.is_ascii_lowercase())
        || !password.chars().any(|c| c.is_ascii_digit())
}

/// Compute the [`HealthReport`] for decrypted `items` as of `now_unix`
/// (the parameter shadows [`now_unix`] the function on purpose: callers
/// pass the evaluation instant so reports are reproducible in tests).
/// See [`HealthReport`] for the exact rules.
pub fn health_report(items: &[Item], now_unix: i64) -> HealthReport {
    let mut report = HealthReport {
        total_items: items.len(),
        // Breach lookup is il-breach-watch's job; never claimed here.
        compromised: false,
        compromised_items: 0,
        breach_check_performed: false,
        ..HealthReport::default()
    };
    // Password -> ids of logins using it. Local to this call, dropped on
    // return, and never copied into the report (ids only leave).
    let mut by_password: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    for item in items {
        let ItemData::Login(login) = &item.data else {
            continue;
        };
        report.login_items += 1;
        let password = login.password.as_deref().filter(|p| !p.is_empty());
        if let Some(pw) = password {
            if password_is_weak(pw) {
                report.weak_password_ids.push(item.id.clone());
            }
            by_password.entry(pw).or_default().push(item.id.as_str());
            if item.updated_at < now_unix.saturating_sub(ONE_YEAR_SECS) {
                report.old_password_ids.push(item.id.clone());
            }
        }
        let has_totp = login.totp_secret.as_deref().is_some_and(|s| !s.is_empty());
        if !has_totp && (!login.uris.is_empty() || password.is_some()) {
            report.missing_totp_ids.push(item.id.clone());
        }
    }
    for (_pw, ids) in by_password.iter().filter(|(_, ids)| ids.len() >= 2) {
        report
            .reused_password_ids
            .extend(ids.iter().map(|s| s.to_string()));
    }
    report.reused_password_ids.sort();
    report.weak_passwords = report.weak_password_ids.len();
    report.reused_passwords = report.reused_password_ids.len();
    report.missing_totp = report.missing_totp_ids.len();
    report.old_passwords = report.old_password_ids.len();
    report
}

// ---------------------------------------------------------------------------
// Passkeys (P-3): storage helpers over ItemData::Passkey
// ---------------------------------------------------------------------------

pub mod passkey {
    //! Construction and bookkeeping for stored passkey items.
    //!
    //! Storage only: the credential material is opaque bytes inside the
    //! vault-encrypted [`ItemData::Passkey`] payload. Assertion
    //! *verification* against a stored credential's public key lives in
    //! `il-auth-service::webauthn`.

    use super::{ItemData, PasskeyData};

    /// Why a passkey bookkeeping operation was refused.
    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    pub enum PasskeyError {
        /// The presented sign count did not strictly increase over the
        /// stored count — the cloned-authenticator / replay signal.
        #[error(
            "passkey sign count did not increase (stored {stored}, presented {presented}): \
             possible cloned authenticator"
        )]
        CloneDetected { stored: u32, presented: u32 },
    }

    pub type Result<T> = std::result::Result<T, PasskeyError>;

    /// Build a stored passkey item from its registration parts:
    /// relying-party id, user handle, credential id, the credential
    /// public key (COSE bytes), the private key bytes, and the
    /// authenticator's initial sign count.
    pub fn new_item(
        name: &str,
        rp_id: &str,
        user_handle: &[u8],
        credential_id: &[u8],
        public_key_cose: &[u8],
        private_key: &[u8],
        sign_count: u32,
    ) -> ItemData {
        ItemData::Passkey(PasskeyData {
            name: name.to_string(),
            rp_id: rp_id.to_string(),
            user_handle: user_handle.to_vec(),
            credential_id: credential_id.to_vec(),
            public_key: public_key_cose.to_vec(),
            private_key: private_key.to_vec(),
            sign_count,
        })
    }

    /// Borrow the passkey payload of an item, if it is one.
    pub fn data(item: &ItemData) -> Option<&PasskeyData> {
        match item {
            ItemData::Passkey(data) => Some(data),
            _ => None,
        }
    }

    /// Record a newly observed sign count. The count must strictly
    /// increase; a lower-or-equal count is rejected as a clone signal
    /// ([`PasskeyError::CloneDetected`]) and the stored count is left
    /// untouched. Returns the accepted count.
    pub fn update_sign_count(data: &mut PasskeyData, presented: u32) -> Result<u32> {
        if presented <= data.sign_count {
            return Err(PasskeyError::CloneDetected {
                stored: data.sign_count,
                presented,
            });
        }
        data.sign_count = presented;
        Ok(data.sign_count)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{AccountKeys, ItemKind};
        use il_crypto::KdfParams;

        fn fixture_item() -> ItemData {
            new_item(
                "Example passkey",
                "example.invalid",
                b"user-handle-1",
                b"credential-id-1",
                &[0xa5, 0x01, 0x02, 0x03, 0x26], // COSE-shaped, opaque here
                &[7u8; 32],
                3,
            )
        }

        #[test]
        fn passkey_round_trips_through_encrypted_item_path() {
            let (keys, _e) =
                AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
            let (_record, vault) = keys.create_vault("Personal").unwrap();
            let item = fixture_item();
            assert_eq!(item.kind(), ItemKind::Passkey);
            let stored = vault.encrypt_item(&item).unwrap();
            assert_eq!(stored.kind, ItemKind::Passkey);
            // Nothing readable leaks into the stored form.
            assert!(!stored.ciphertext.contains("credential-id-1"));
            let back = vault.decrypt_item(&stored).unwrap();
            assert_eq!(back, item);
            let data = data(&back).expect("passkey payload");
            assert_eq!(data.rp_id, "example.invalid");
            assert_eq!(data.credential_id, b"credential-id-1");
            assert_eq!(data.sign_count, 3);
        }

        #[test]
        fn sign_count_must_strictly_increase() {
            let mut item = fixture_item();
            let data = match &mut item {
                ItemData::Passkey(d) => d,
                _ => unreachable!(),
            };
            assert_eq!(update_sign_count(data, 4).unwrap(), 4);
            // Replay of the same count: clone signal, stored count kept.
            match update_sign_count(data, 4) {
                Err(PasskeyError::CloneDetected {
                    stored: 4,
                    presented: 4,
                }) => {}
                other => panic!("expected CloneDetected, got {other:?}"),
            }
            // A lower count is likewise refused.
            assert!(matches!(
                update_sign_count(data, 1),
                Err(PasskeyError::CloneDetected { .. })
            ));
            assert_eq!(data.sign_count, 4);
        }

        #[test]
        fn wrong_vault_key_cannot_open_passkey_item() {
            let (keys, _e) =
                AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
            let (_record, vault) = keys.create_vault("Personal").unwrap();
            let stored = vault.encrypt_item(&fixture_item()).unwrap();
            let (stranger, _e2) =
                AccountKeys::enroll("a different password", KdfParams::reduced()).unwrap();
            let (_srec, stranger_vault) = stranger.create_vault("Personal").unwrap();
            // Same AEAD refusal pattern as the other vault crypto tests:
            // a blob sealed under one vault key does not open under another.
            assert!(stranger_vault.decrypt_item(&stored).is_err());
            let _ = keys;
        }
    }
}

// ---------------------------------------------------------------------------
// Integrated authenticator (P-2): RFC 4226 / RFC 6238 TOTP over HMAC-SHA1
// ---------------------------------------------------------------------------

fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::new();
    for ch in input.chars() {
        if ch == '=' || ch.is_whitespace() {
            continue;
        }
        let val = alphabet
            .iter()
            .position(|&c| c == ch.to_ascii_uppercase() as u8)
            .ok_or(PassError::TotpSecret)? as u32;
        bits = (bits << 5) | val;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push((bits >> bit_count) as u8);
        }
    }
    if out.is_empty() {
        return Err(PassError::TotpSecret);
    }
    Ok(out)
}

/// Compute the TOTP code for `secret_b32` at unix time `at_unix`.
pub fn totp_at(secret_b32: &str, at_unix: u64, digits: u32, period: u64) -> Result<String> {
    let secret = base32_decode(secret_b32)?;
    let counter = at_unix / period.max(1);
    let mut mac =
        <Hmac<Sha1> as Mac>::new_from_slice(&secret).map_err(|_| PassError::TotpSecret)?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(hash[offset]) & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let modulus = 10u32.pow(digits);
    Ok(format!(
        "{:0width$}",
        binary % modulus,
        width = digits as usize
    ))
}

/// The current TOTP code for a stored TOTP payload.
pub fn totp_now(data: &TotpData) -> Result<String> {
    totp_at(
        &data.secret,
        now_unix().max(0) as u64,
        data.digits,
        data.period,
    )
}

// ---------------------------------------------------------------------------
// Generators (P-5)
// ---------------------------------------------------------------------------

const PASSWORD_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const PASSWORD_SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}<>?";

/// Generate a random password of `len` characters.
pub fn generate_password(len: usize, symbols: bool) -> String {
    let mut charset: Vec<u8> = PASSWORD_CHARS.to_vec();
    if symbols {
        charset.extend_from_slice(PASSWORD_SYMBOLS);
    }
    let mut rng = OsRng;
    (0..len)
        .map(|_| charset[rng.gen_range(0..charset.len())] as char)
        .collect()
}

const PASSPHRASE_WORDS: &[&str] = &[
    "amber", "anchor", "apple", "arch", "arrow", "aspen", "atlas", "aurora", "bacon", "badge",
    "bamboo", "basin", "beacon", "birch", "bison", "bloom", "breeze", "bridge", "bronze", "brook",
    "cabin", "cactus", "canoe", "canyon", "cedar", "chalk", "cinder", "citrus", "cliff", "clover",
    "cobalt", "comet", "compass", "copper", "coral", "cosmos", "crane", "creek", "cricket",
    "dagger", "daisy", "delta", "desert", "dew", "diamond", "dolphin", "dune", "eagle", "echo",
    "ember", "falcon", "fern", "fjord", "flint", "forest", "forge", "fossil", "garnet", "glacier",
    "granite", "harbor", "harvest", "hazel", "heron", "hickory", "horizon", "iceberg", "indigo",
    "iris", "island", "ivory", "jade", "jasmine", "juniper", "karma", "kayak", "kelp", "lagoon",
    "lantern", "larch", "lava", "lemon", "lilac", "linden", "lotus", "lumen", "magnet", "mango",
    "maple", "marble", "meadow", "mesa", "meteor", "mint", "mistral", "monsoon",
];

/// Generate a passphrase of `words` words joined by `separator`, with a
/// trailing random digit for site complexity rules.
pub fn generate_passphrase(words: usize, separator: &str) -> String {
    let mut rng = OsRng;
    let mut parts: Vec<String> = (0..words)
        .map(|_| PASSPHRASE_WORDS[rng.gen_range(0..PASSPHRASE_WORDS.len())].to_string())
        .collect();
    parts.push(rng.gen_range(10..100).to_string());
    parts.join(separator)
}

// ---------------------------------------------------------------------------
// Proton Pass import (P-14)
// ---------------------------------------------------------------------------

pub mod import {
    //! Proton Pass JSON export import (spec §2.5, P-14).
    //!
    //! [`parse_proton_export`] converts an *unencrypted* Proton Pass JSON
    //! export into plaintext [`ItemData`] grouped by vault, plus an
    //! [`ImportReport`] — the reconciliation artifact: for every export,
    //! `items_seen == items_imported + items_skipped`, with a human-readable
    //! reason recorded for every skip. [`import_proton_export`] and
    //! [`encrypt_parsed_vault`] then encrypt the converted items under a
    //! target [`VaultKey`], producing the [`StoredItem`] ciphertexts the
    //! server stores. The export's plaintext never leaves the client.
    //!
    //! Encrypted exports (`"encrypted": true`) are refused with
    //! [`ImportError::EncryptedExport`] — this module never fake-decrypts.
    //!
    //! # Mapping decisions (where the Proton shape meets this crate's model)
    //!
    //! - A login's `content.totpUri` is parsed and its secret lands in
    //!   [`LoginData::totp_secret`] — the model's integrated authenticator —
    //!   rather than spawning a second item.
    //! - An `extraFields` entry of type `totp` becomes a separate
    //!   [`ItemData::Totp`] item (a login has only one `totp_secret` slot,
    //!   and notes/cards have none). Extra items are counted separately in
    //!   [`ImportReport::extra_items_created`] so the seen/imported/skipped
    //!   reconciliation above stays exact at Proton-item granularity.
    //! - Other extra fields become [`CustomField`]s where the model has a
    //!   `custom_fields` slot (login, identity). [`NoteData`] and
    //!   [`CardData`] have no such slot, so their extra fields are appended
    //!   to the note text / card notes as `name: value` lines instead of
    //!   being dropped.
    //! - A card's `pin` likewise has no slot in [`CardData`]; it is
    //!   preserved as a `PIN: …` line in the card's notes (inside the
    //!   encrypted item) rather than dropped.
    //! - A card whose `expirationDate` is missing or unparseable is skipped
    //!   with a reason: [`CardData`] requires a real month/year and this
    //!   importer does not fabricate one.
    //! - Identity address parts are joined into [`IdentityData::address`];
    //!   identity content keys the model does not know become custom fields
    //!   instead of being dropped.

    use super::{
        CardData, CustomField, IdentityData, ItemData, LoginData, NoteData, StoredItem, TotpData,
        VaultKey,
    };
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use std::collections::BTreeMap;

    /// Why an import could not run at all. Per-item problems do not fail an
    /// import; they are counted and explained in [`ImportReport`].
    #[derive(Debug, thiserror::Error)]
    pub enum ImportError {
        #[error(
            "encrypted Proton Pass exports are not supported: re-export from Proton Pass \
             with encryption off, then retry"
        )]
        EncryptedExport,
        #[error("malformed Proton Pass export: {0}")]
        Malformed(String),
        #[error(transparent)]
        Pass(#[from] super::PassError),
    }

    pub type Result<T> = std::result::Result<T, ImportError>;

    /// The reconciliation artifact of one import (P-14): how many vaults and
    /// items the export held, how many were imported or skipped and why, and
    /// the per-kind breakdown of what was produced. The Proton termination
    /// gate reconciles an account migration against this report.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ImportReport {
        pub vaults_seen: usize,
        pub items_seen: usize,
        /// Proton items converted (their primary [`ItemData`] was produced).
        pub items_imported: usize,
        pub items_skipped: usize,
        /// Additional items produced beyond the primaries (standalone TOTP
        /// items converted from `extraFields`). The number of stored items
        /// an import yields is `items_imported + extra_items_created`.
        pub extra_items_created: usize,
        pub logins: usize,
        pub notes: usize,
        pub cards: usize,
        pub identities: usize,
        pub totps: usize,
        /// One entry per skipped item, naming the vault and the reason.
        pub skip_reasons: Vec<String>,
    }

    impl ImportReport {
        /// Total stored items the import produces.
        pub fn stored_item_count(&self) -> usize {
            self.items_imported + self.extra_items_created
        }

        /// The reconciliation invariant: every seen item is accounted for.
        pub fn reconciles(&self) -> bool {
            self.items_seen == self.items_imported + self.items_skipped
        }
    }

    /// One vault's worth of converted plaintext items.
    #[derive(Debug, Clone, PartialEq)]
    pub struct ParsedVault {
        pub name: String,
        pub items: Vec<ItemData>,
    }

    /// A whole converted export: per-vault plaintext items + the report.
    #[derive(Debug, Clone, PartialEq)]
    pub struct ParsedExport {
        pub vaults: Vec<ParsedVault>,
        pub report: ImportReport,
    }

    // -----------------------------------------------------------------------
    // Proton export shape (field-tolerant: unknown fields ignored, missing
    // optionals defaulted)
    // -----------------------------------------------------------------------

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    struct ProtonExport {
        encrypted: bool,
        vaults: BTreeMap<String, ProtonVault>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    struct ProtonVault {
        name: Option<String>,
        items: Vec<ProtonItem>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    struct ProtonItem {
        #[serde(rename = "itemId")]
        item_id: Option<String>,
        #[serde(rename = "type")]
        item_type: Option<String>,
        data: Option<ProtonItemData>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    struct ProtonItemData {
        metadata: Option<ProtonMetadata>,
        #[serde(rename = "extraFields")]
        extra_fields: Vec<ProtonExtraField>,
        content: Option<Value>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    struct ProtonMetadata {
        name: Option<String>,
        note: Option<String>,
        #[serde(rename = "itemUuid")]
        item_uuid: Option<String>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    struct ProtonExtraField {
        #[serde(rename = "fieldName")]
        field_name: Option<String>,
        #[serde(rename = "type")]
        field_type: Option<String>,
        data: Option<ProtonExtraFieldData>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    struct ProtonExtraFieldData {
        content: Option<String>,
        #[serde(rename = "totpUri")]
        totp_uri: Option<String>,
    }

    // -----------------------------------------------------------------------
    // Small tolerant accessors over the loosely-typed content objects
    // -----------------------------------------------------------------------

    fn clean(s: &Option<String>) -> Option<String> {
        s.as_ref()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    fn v_str(content: &Value, key: &str) -> Option<String> {
        content
            .get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn v_strs(content: &Value, key: &str) -> Vec<String> {
        let Some(list) = content.get(key).and_then(|v| v.as_array()) else {
            return Vec::new();
        };
        list.iter()
            .filter_map(|entry| {
                entry
                    .as_str()
                    .map(|s| s.to_string())
                    .or_else(|| v_str(entry, "url"))
            })
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn append_line(text: &mut String, line: String) {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&line);
    }

    // -----------------------------------------------------------------------
    // TOTP URIs (otpauth://totp/…)
    // -----------------------------------------------------------------------

    struct ParsedTotp {
        secret: String,
        issuer: Option<String>,
        account: Option<String>,
        digits: u32,
        period: u64,
    }

    fn percent_decode(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'%' if i + 2 < bytes.len() => {
                    let hex = |b: u8| -> Option<u8> {
                        match b {
                            b'0'..=b'9' => Some(b - b'0'),
                            b'a'..=b'f' => Some(b - b'a' + 10),
                            b'A'..=b'F' => Some(b - b'A' + 10),
                            _ => None,
                        }
                    };
                    match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                        (Some(hi), Some(lo)) => {
                            out.push(hi * 16 + lo);
                            i += 3;
                        }
                        _ => {
                            out.push(bytes[i]);
                            i += 1;
                        }
                    }
                }
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                other => {
                    out.push(other);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Parse an `otpauth://totp/…` URI. Returns `None` for anything else
    /// (including `hotp`, whose counter model this crate does not store).
    fn parse_totp_uri(uri: &str) -> Option<ParsedTotp> {
        let rest = uri.trim().strip_prefix("otpauth://")?;
        let (kind, rest) = rest.split_once('/')?;
        if kind != "totp" {
            return None;
        }
        let (label, query) = match rest.split_once('?') {
            Some((label, query)) => (label, query),
            None => (rest, ""),
        };
        let mut params: BTreeMap<String, String> = BTreeMap::new();
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                params.insert(key.to_string(), percent_decode(value));
            }
        }
        let secret: String = params
            .get("secret")?
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
            .to_ascii_uppercase();
        if secret.is_empty() || super::base32_decode(&secret).is_err() {
            return None;
        }
        // The label is `Issuer:account` (issuer optional), percent-encoded.
        let label = percent_decode(label);
        let (label_issuer, label_account) = match label.split_once(':') {
            Some((issuer, account)) => (
                Some(issuer.trim().to_string()).filter(|s| !s.is_empty()),
                Some(account.trim().to_string()).filter(|s| !s.is_empty()),
            ),
            None => (
                None,
                Some(label.trim().to_string()).filter(|s| !s.is_empty()),
            ),
        };
        let issuer = params
            .get("issuer")
            .cloned()
            .filter(|s| !s.is_empty())
            .or(label_issuer);
        let account = params
            .get("account")
            .cloned()
            .filter(|s| !s.is_empty())
            .or(label_account);
        let digits = params
            .get("digits")
            .and_then(|d| d.parse::<u32>().ok())
            .filter(|d| (4..=10).contains(d))
            .unwrap_or(6);
        let period = params
            .get("period")
            .and_then(|p| p.parse::<u64>().ok())
            .filter(|p| *p > 0)
            .unwrap_or(30);
        Some(ParsedTotp {
            secret,
            issuer,
            account,
            digits,
            period,
        })
    }

    fn totp_item(name: String, parsed: &ParsedTotp) -> ItemData {
        ItemData::Totp(TotpData {
            name,
            secret: parsed.secret.clone(),
            issuer: parsed.issuer.clone(),
            account: parsed.account.clone(),
            digits: parsed.digits,
            period: parsed.period,
        })
    }

    // -----------------------------------------------------------------------
    // Per-item conversion. `Ok` carries the produced items (the primary
    // first, then any standalone TOTP items from extra fields); `Err` is the
    // skip reason.
    // -----------------------------------------------------------------------

    enum ExtraSink {
        /// Login / identity: extra fields have a real custom-field slot.
        CustomFields,
        /// Note / card: extra fields are appended to a text body.
        AppendText,
    }

    /// Convert one extra field into the sink, or into a standalone TOTP item
    /// (returned in `extra_items`). `item_name` names TOTP items whose field
    /// name is empty.
    fn convert_extra_field(
        field: &ProtonExtraField,
        item_name: &str,
        sink: &ExtraSink,
        custom_fields: &mut Vec<CustomField>,
        text: &mut String,
        extra_items: &mut Vec<ItemData>,
    ) {
        let Some(data) = &field.data else { return };
        let field_type = clean(&field.field_type)
            .map(|t| t.to_ascii_lowercase())
            .unwrap_or_else(|| "text".to_string());
        let field_name = clean(&field.field_name).unwrap_or_else(|| "Field".to_string());
        if field_type == "totp" {
            let uri = clean(&data.totp_uri)
                .or_else(|| clean(&data.content).filter(|c| c.starts_with("otpauth://")));
            if let Some(parsed) = uri.as_deref().and_then(parse_totp_uri) {
                let name = if field_name == "Field" {
                    item_name.to_string()
                } else {
                    field_name.clone()
                };
                extra_items.push(totp_item(name, &parsed));
                return;
            }
            // An unparseable TOTP field is preserved concealed, never dropped.
            let raw = clean(&data.totp_uri).or_else(|| clean(&data.content));
            if let Some(raw) = raw {
                match sink {
                    ExtraSink::CustomFields => custom_fields.push(CustomField {
                        name: field_name,
                        value: raw,
                        concealed: true,
                    }),
                    ExtraSink::AppendText => append_line(text, format!("{field_name}: {raw}")),
                }
            }
            return;
        }
        let Some(value) = clean(&data.content) else {
            return;
        };
        match sink {
            ExtraSink::CustomFields => custom_fields.push(CustomField {
                name: field_name,
                value,
                concealed: field_type == "hidden",
            }),
            ExtraSink::AppendText => append_line(text, format!("{field_name}: {value}")),
        }
    }

    fn item_label(item: &ProtonItem) -> String {
        let data = item.data.as_ref();
        let name = data
            .and_then(|d| d.metadata.as_ref())
            .and_then(|m| clean(&m.name));
        let uuid = data
            .and_then(|d| d.metadata.as_ref())
            .and_then(|m| clean(&m.item_uuid))
            .or_else(|| clean(&item.item_id));
        match (name, uuid) {
            (Some(name), _) => format!("'{name}'"),
            (None, Some(uuid)) => format!("item {uuid}"),
            (None, None) => "unnamed item".to_string(),
        }
    }

    fn convert_login(
        item: &ProtonItem,
        data: &ProtonItemData,
    ) -> std::result::Result<Vec<ItemData>, String> {
        let _ = item;
        let metadata = data.metadata.as_ref();
        let content = data.content.clone().unwrap_or(Value::Null);
        let username = v_str(&content, "username");
        let name = metadata
            .and_then(|m| clean(&m.name))
            .or_else(|| username.clone())
            .unwrap_or_else(|| "Untitled login".to_string());
        let mut uris = v_strs(&content, "urls");
        if let Some(single) = v_str(&content, "url") {
            if !uris.contains(&single) {
                uris.push(single);
            }
        }
        // The login's own TOTP URI feeds the integrated authenticator.
        let totp_secret = v_str(&content, "totpUri")
            .and_then(|uri| parse_totp_uri(&uri))
            .map(|parsed| parsed.secret)
            .or_else(|| {
                v_str(&content, "totpSecret").and_then(|raw| {
                    let normalized: String = raw
                        .chars()
                        .filter(|c| !c.is_whitespace() && *c != '-')
                        .collect::<String>()
                        .to_ascii_uppercase();
                    if super::base32_decode(&normalized).is_ok() {
                        Some(normalized)
                    } else {
                        None
                    }
                })
            });
        let mut custom_fields = Vec::new();
        let mut extra_items = Vec::new();
        let mut unused_text = String::new();
        for field in &data.extra_fields {
            convert_extra_field(
                field,
                &name,
                &ExtraSink::CustomFields,
                &mut custom_fields,
                &mut unused_text,
                &mut extra_items,
            );
        }
        let login = ItemData::Login(LoginData {
            name,
            username,
            password: v_str(&content, "password"),
            uris,
            totp_secret,
            notes: metadata.and_then(|m| clean(&m.note)),
            custom_fields,
        });
        let mut produced = vec![login];
        produced.extend(extra_items);
        Ok(produced)
    }

    fn convert_note(
        item: &ProtonItem,
        data: &ProtonItemData,
    ) -> std::result::Result<Vec<ItemData>, String> {
        let _ = item;
        let metadata = data.metadata.as_ref();
        let content = data.content.clone().unwrap_or(Value::Null);
        let name = metadata
            .and_then(|m| clean(&m.name))
            .unwrap_or_else(|| "Untitled note".to_string());
        // The note text lives in metadata.note; a content-carried text is a
        // tolerated fallback.
        let mut text = metadata
            .and_then(|m| m.note.clone())
            .filter(|t| !t.is_empty())
            .or_else(|| v_str(&content, "note"))
            .or_else(|| v_str(&content, "text"))
            .unwrap_or_default();
        let mut custom_fields = Vec::new();
        let mut extra_items = Vec::new();
        for field in &data.extra_fields {
            convert_extra_field(
                field,
                &name,
                &ExtraSink::AppendText,
                &mut custom_fields,
                &mut text,
                &mut extra_items,
            );
        }
        let mut produced = vec![ItemData::SecureNote(NoteData { name, text })];
        produced.extend(extra_items);
        Ok(produced)
    }

    /// Parse a Proton `expirationDate` (`MM/YY`, `MM/YYYY`, `YYYY-MM`, …)
    /// into `(month, year)`. Two-digit years are 20xx.
    fn parse_expiration(raw: &str) -> Option<(u32, u32)> {
        let raw = raw.trim();
        let (a, b) = raw.split_once('/').or_else(|| raw.split_once('-'))?;
        let a: u32 = a.trim().parse().ok()?;
        let b: u32 = b.trim().parse().ok()?;
        let full_year = |y: u32| -> Option<u32> {
            if y < 100 {
                Some(2000 + y)
            } else if (1900..=2199).contains(&y) {
                Some(y)
            } else {
                None
            }
        };
        if a > 31 {
            // YYYY-MM
            let year = full_year(a)?;
            if (1..=12).contains(&b) {
                return Some((b, year));
            }
            return None;
        }
        let year = full_year(b)?;
        if (1..=12).contains(&a) {
            Some((a, year))
        } else {
            None
        }
    }

    fn detect_brand(number: &str) -> Option<String> {
        let digits: String = number.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.starts_with('4') {
            Some("Visa".to_string())
        } else if digits.starts_with('5') || digits.starts_with('2') {
            Some("Mastercard".to_string())
        } else if digits.starts_with('3') {
            Some("American Express".to_string())
        } else if digits.starts_with('6') {
            Some("Discover".to_string())
        } else {
            None
        }
    }

    fn convert_card(
        item: &ProtonItem,
        data: &ProtonItemData,
    ) -> std::result::Result<Vec<ItemData>, String> {
        let label = item_label(item);
        let metadata = data.metadata.as_ref();
        let content = data.content.clone().unwrap_or(Value::Null);
        let number = v_str(&content, "number")
            .ok_or_else(|| format!("credit card {label} is missing its number"))?;
        let expiration_raw = v_str(&content, "expirationDate")
            .ok_or_else(|| format!("credit card {label} is missing its expirationDate"))?;
        let (exp_month, exp_year) = parse_expiration(&expiration_raw).ok_or_else(|| {
            format!("credit card {label} has an unparseable expirationDate '{expiration_raw}'")
        })?;
        let name = metadata.and_then(|m| clean(&m.name)).unwrap_or_else(|| {
            let digits: String = number.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                format!("Card ending {}", &digits[digits.len() - 4..])
            } else {
                "Untitled card".to_string()
            }
        });
        let mut notes = metadata.and_then(|m| clean(&m.note)).unwrap_or_default();
        // CardData has no PIN slot; the PIN is preserved in the (encrypted)
        // notes rather than dropped.
        if let Some(pin) = v_str(&content, "pin") {
            append_line(&mut notes, format!("PIN: {pin}"));
        }
        let mut custom_fields = Vec::new();
        let mut extra_items = Vec::new();
        for field in &data.extra_fields {
            convert_extra_field(
                field,
                &name,
                &ExtraSink::AppendText,
                &mut custom_fields,
                &mut notes,
                &mut extra_items,
            );
        }
        let brand = detect_brand(&number);
        let card = ItemData::Card(CardData {
            holder: v_str(&content, "cardholderName").unwrap_or_else(|| name.clone()),
            name,
            number,
            exp_month,
            exp_year,
            code: v_str(&content, "verificationNumber"),
            brand,
            notes: if notes.is_empty() { None } else { Some(notes) },
        });
        let mut produced = vec![card];
        produced.extend(extra_items);
        Ok(produced)
    }

    fn convert_identity(
        item: &ProtonItem,
        data: &ProtonItemData,
    ) -> std::result::Result<Vec<ItemData>, String> {
        let _ = item;
        let metadata = data.metadata.as_ref();
        let content = data.content.clone().unwrap_or(Value::Null);
        let full_name = v_str(&content, "fullName").or_else(|| {
            let parts: Vec<String> = ["firstName", "middleName", "lastName"]
                .iter()
                .filter_map(|key| v_str(&content, key))
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" "))
            }
        });
        let name = metadata
            .and_then(|m| clean(&m.name))
            .or_else(|| full_name.clone())
            .unwrap_or_else(|| "Untitled identity".to_string());
        let address_parts: Vec<String> = [
            "streetAddress",
            "address",
            "city",
            "stateOrProvince",
            "zipOrPostalCode",
            "postalCode",
            "countryOrRegion",
        ]
        .iter()
        .filter_map(|key| v_str(&content, key))
        .collect();
        let address = if address_parts.is_empty() {
            None
        } else {
            Some(address_parts.join(", "))
        };
        // Content keys the model has no dedicated slot for become custom
        // fields instead of being dropped.
        const KNOWN_KEYS: &[&str] = &[
            "fullName",
            "email",
            "phoneNumber",
            "phone",
            "firstName",
            "middleName",
            "lastName",
            "streetAddress",
            "address",
            "city",
            "stateOrProvince",
            "zipOrPostalCode",
            "postalCode",
            "countryOrRegion",
        ];
        let mut custom_fields = Vec::new();
        if let Some(object) = content.as_object() {
            for (key, value) in object {
                if KNOWN_KEYS.contains(&key.as_str()) {
                    continue;
                }
                let text = match value {
                    Value::String(s) => {
                        let trimmed = s.trim().to_string();
                        if trimmed.is_empty() {
                            continue;
                        }
                        trimmed
                    }
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                let lowered = key.to_ascii_lowercase();
                custom_fields.push(CustomField {
                    name: key.clone(),
                    value: text,
                    concealed: lowered.contains("social")
                        || lowered.contains("ssn")
                        || lowered.contains("password"),
                });
            }
        }
        if let Some(note) = metadata.and_then(|m| clean(&m.note)) {
            custom_fields.push(CustomField {
                name: "Notes".to_string(),
                value: note,
                concealed: false,
            });
        }
        let mut extra_items = Vec::new();
        let mut unused_text = String::new();
        for field in &data.extra_fields {
            convert_extra_field(
                field,
                &name,
                &ExtraSink::CustomFields,
                &mut custom_fields,
                &mut unused_text,
                &mut extra_items,
            );
        }
        let identity = ItemData::Identity(IdentityData {
            name,
            full_name,
            email: v_str(&content, "email"),
            phone: v_str(&content, "phoneNumber").or_else(|| v_str(&content, "phone")),
            address,
            custom_fields,
        });
        let mut produced = vec![identity];
        produced.extend(extra_items);
        Ok(produced)
    }

    fn convert_item(item: &ProtonItem) -> std::result::Result<Vec<ItemData>, String> {
        let label = item_label(item);
        let Some(item_type) = clean(&item.item_type) else {
            return Err(format!("{label} has no item type"));
        };
        let Some(data) = &item.data else {
            return Err(format!("{label} (type '{item_type}') has no data"));
        };
        match item_type.to_ascii_lowercase().as_str() {
            "login" => convert_login(item, data),
            "note" => convert_note(item, data),
            "creditcard" | "credit_card" | "card" => convert_card(item, data),
            "identity" => convert_identity(item, data),
            other => Err(format!("{label} has unknown type '{other}'")),
        }
    }

    fn count_kind(report: &mut ImportReport, data: &ItemData) {
        match data {
            ItemData::Login(_) => report.logins += 1,
            ItemData::SecureNote(_) => report.notes += 1,
            ItemData::Card(_) => report.cards += 1,
            ItemData::Identity(_) => report.identities += 1,
            ItemData::Totp(_) => report.totps += 1,
            // Proton Pass exports carry no SSH-key or passkey items, so
            // these kinds are never produced here and have no report field.
            ItemData::SshKey(_) => {}
            ItemData::Passkey(_) => {}
        }
    }

    // -----------------------------------------------------------------------
    // Public entry points
    // -----------------------------------------------------------------------

    /// Convert a Proton Pass JSON export (bytes) into per-vault plaintext
    /// items plus the reconciliation [`ImportReport`]. No crypto happens
    /// here; see [`import_proton_export`] for the encrypting form.
    pub fn parse_proton_export(input: &[u8]) -> Result<ParsedExport> {
        // Probe the encryption flag first: an encrypted export is refused
        // even if the rest of its shape differs from the plaintext shape.
        #[derive(Deserialize)]
        struct Probe {
            #[serde(default)]
            encrypted: bool,
        }
        let probe: Probe =
            serde_json::from_slice(input).map_err(|e| ImportError::Malformed(e.to_string()))?;
        if probe.encrypted {
            return Err(ImportError::EncryptedExport);
        }
        let export: ProtonExport =
            serde_json::from_slice(input).map_err(|e| ImportError::Malformed(e.to_string()))?;
        let mut report = ImportReport {
            vaults_seen: export.vaults.len(),
            ..Default::default()
        };
        let mut vaults = Vec::with_capacity(export.vaults.len());
        for (vault_id, proton_vault) in &export.vaults {
            let name = clean(&proton_vault.name).unwrap_or_else(|| vault_id.clone());
            report.items_seen += proton_vault.items.len();
            let mut items = Vec::new();
            for item in &proton_vault.items {
                match convert_item(item) {
                    Ok(produced) => {
                        report.items_imported += 1;
                        report.extra_items_created += produced.len().saturating_sub(1);
                        for data in &produced {
                            count_kind(&mut report, data);
                        }
                        items.extend(produced);
                    }
                    Err(reason) => {
                        report.items_skipped += 1;
                        report
                            .skip_reasons
                            .push(format!("vault '{name}': {reason}"));
                    }
                }
            }
            vaults.push(ParsedVault { name, items });
        }
        Ok(ParsedExport { vaults, report })
    }

    /// Encrypt one parsed vault's items under its opened [`VaultKey`].
    pub fn encrypt_parsed_vault(
        vault: &ParsedVault,
        vault_key: &VaultKey,
    ) -> Result<Vec<StoredItem>> {
        vault
            .items
            .iter()
            .map(|data| vault_key.encrypt_item(data).map_err(ImportError::from))
            .collect()
    }

    /// Import a Proton Pass JSON export into a single target vault: every
    /// vault in the export is converted and encrypted under `vault_key`.
    /// Returns the stored (encrypted) items and the reconciliation report.
    pub fn import_proton_export(
        input: &[u8],
        vault_key: &VaultKey,
    ) -> Result<(Vec<StoredItem>, ImportReport)> {
        let parsed = parse_proton_export(input)?;
        let mut stored = Vec::with_capacity(parsed.report.stored_item_count());
        for vault in &parsed.vaults {
            stored.extend(encrypt_parsed_vault(vault, vault_key)?);
        }
        Ok((stored, parsed.report))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{AccountKeys, ItemData};
        use il_crypto::KdfParams;

        /// Two vaults; a login with urls + totpUri + an extra field, a note,
        /// a card, an identity, a login carrying a TOTP extra field (which
        /// must spawn a standalone TOTP item), and one unknown-type item
        /// (which must be skipped and counted).
        const FIXTURE: &str = r#"{
            "encrypted": false,
            "vaults": {
                "vault-a": {
                    "name": "Personal",
                    "items": [
                        {
                            "itemId": "i-1",
                            "type": "login",
                            "data": {
                                "metadata": {"name": "GitHub", "note": "work account", "itemUuid": "u-1"},
                                "extraFields": [
                                    {"fieldName": "Recovery email", "type": "text", "data": {"content": "backup@example.invalid"}}
                                ],
                                "content": {
                                    "username": "enmanuel@example.invalid",
                                    "password": "fixture-password-1",
                                    "urls": ["https://github.com", "https://gist.github.com"],
                                    "totpUri": "otpauth://totp/GitHub:enmanuel?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30"
                                }
                            }
                        },
                        {
                            "itemId": "i-2",
                            "type": "note",
                            "data": {
                                "metadata": {"name": "Shopping list", "note": "eggs\nmilk", "itemUuid": "u-2"},
                                "extraFields": [],
                                "content": {}
                            }
                        },
                        {
                            "itemId": "i-3",
                            "type": "creditCard",
                            "data": {
                                "metadata": {"name": "Visa test", "note": "", "itemUuid": "u-3"},
                                "extraFields": [],
                                "content": {
                                    "cardholderName": "Fixture Holder",
                                    "number": "4111111111111111",
                                    "verificationNumber": "123",
                                    "expirationDate": "12/2030",
                                    "pin": "4321"
                                }
                            }
                        },
                        {
                            "itemId": "i-4",
                            "type": "identity",
                            "data": {
                                "metadata": {"name": "Me", "note": "", "itemUuid": "u-4"},
                                "extraFields": [],
                                "content": {
                                    "fullName": "Fixture Person",
                                    "email": "fixture@example.invalid",
                                    "phoneNumber": "+1-555-0100",
                                    "streetAddress": "1 Fixture Street",
                                    "city": "Springfield",
                                    "stateOrProvince": "XX",
                                    "zipOrPostalCode": "00000",
                                    "countryOrRegion": "US",
                                    "organization": "Fixture Org"
                                }
                            }
                        }
                    ]
                },
                "vault-b": {
                    "name": "Work",
                    "items": [
                        {
                            "itemId": "i-5",
                            "type": "login",
                            "data": {
                                "metadata": {"name": "VPN", "note": "", "itemUuid": "u-5"},
                                "extraFields": [
                                    {"fieldName": "VPN TOTP", "type": "totp", "data": {"totpUri": "otpauth://totp/VPNCo:vpn-user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=VPNCo"}}
                                ],
                                "content": {"username": "vpn-user", "password": "vpn-pass", "urls": []}
                            }
                        },
                        {
                            "itemId": "i-6",
                            "type": "alias",
                            "data": {
                                "metadata": {"name": "alias-1", "note": "", "itemUuid": "u-6"},
                                "extraFields": [],
                                "content": {}
                            }
                        }
                    ]
                }
            }
        }"#;

        fn test_vault() -> (AccountKeys, crate::VaultKey) {
            let (keys, _enrollment) =
                AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap();
            let (_record, vault) = keys.create_vault("Imported").unwrap();
            (keys, vault)
        }

        #[test]
        fn fixture_imports_and_decrypts_with_matching_fields() {
            let (_keys, vault) = test_vault();
            let (stored, report) = import_proton_export(FIXTURE.as_bytes(), &vault).unwrap();
            assert_eq!(stored.len(), report.stored_item_count());
            let decrypted: Vec<ItemData> = stored
                .iter()
                .map(|s| vault.decrypt_item(s).unwrap())
                .collect();

            let login = decrypted
                .iter()
                .find_map(|d| match d {
                    ItemData::Login(l) if l.name == "GitHub" => Some(l),
                    _ => None,
                })
                .expect("GitHub login imported");
            assert_eq!(login.username.as_deref(), Some("enmanuel@example.invalid"));
            assert_eq!(login.password.as_deref(), Some("fixture-password-1"));
            assert_eq!(
                login.uris,
                vec![
                    "https://github.com".to_string(),
                    "https://gist.github.com".to_string()
                ]
            );
            // The login's totpUri lands in the integrated authenticator slot.
            assert_eq!(login.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
            assert_eq!(login.notes.as_deref(), Some("work account"));
            assert_eq!(login.custom_fields.len(), 1);
            assert_eq!(login.custom_fields[0].name, "Recovery email");
            assert_eq!(login.custom_fields[0].value, "backup@example.invalid");
            assert!(!login.custom_fields[0].concealed);

            let note = decrypted
                .iter()
                .find_map(|d| match d {
                    ItemData::SecureNote(n) => Some(n),
                    _ => None,
                })
                .expect("note imported");
            assert_eq!(note.name, "Shopping list");
            assert_eq!(note.text, "eggs\nmilk");

            let card = decrypted
                .iter()
                .find_map(|d| match d {
                    ItemData::Card(c) => Some(c),
                    _ => None,
                })
                .expect("card imported");
            assert_eq!(card.name, "Visa test");
            assert_eq!(card.holder, "Fixture Holder");
            assert_eq!(card.number, "4111111111111111");
            assert_eq!(card.exp_month, 12);
            assert_eq!(card.exp_year, 2030);
            assert_eq!(card.code.as_deref(), Some("123"));
            assert_eq!(card.brand.as_deref(), Some("Visa"));
            assert!(
                card.notes.as_deref().unwrap_or("").contains("PIN: 4321"),
                "card PIN preserved in notes: {:?}",
                card.notes
            );

            let identity = decrypted
                .iter()
                .find_map(|d| match d {
                    ItemData::Identity(i) => Some(i),
                    _ => None,
                })
                .expect("identity imported");
            assert_eq!(identity.full_name.as_deref(), Some("Fixture Person"));
            assert_eq!(identity.email.as_deref(), Some("fixture@example.invalid"));
            assert_eq!(identity.phone.as_deref(), Some("+1-555-0100"));
            let address = identity.address.as_deref().unwrap_or("");
            assert!(address.contains("1 Fixture Street"), "address: {address}");
            assert!(address.contains("Springfield"), "address: {address}");
            assert!(
                identity
                    .custom_fields
                    .iter()
                    .any(|f| f.name == "organization" && f.value == "Fixture Org"),
                "unknown identity keys become custom fields: {:?}",
                identity.custom_fields
            );

            // The VPN login's TOTP extra field is a standalone TOTP item.
            let totp = decrypted
                .iter()
                .find_map(|d| match d {
                    ItemData::Totp(t) => Some(t),
                    _ => None,
                })
                .expect("standalone TOTP item imported");
            assert_eq!(totp.name, "VPN TOTP");
            assert_eq!(totp.secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
            assert_eq!(totp.issuer.as_deref(), Some("VPNCo"));
            assert_eq!(totp.account.as_deref(), Some("vpn-user"));
            assert_eq!(totp.digits, 6);
            assert_eq!(totp.period, 30);
            // And the code it yields is computable by the integrated engine.
            assert_eq!(crate::totp_at(&totp.secret, 59, 8, 30).unwrap(), "94287082");
        }

        #[test]
        fn report_counts_reconcile() {
            let parsed = parse_proton_export(FIXTURE.as_bytes()).unwrap();
            let report = &parsed.report;
            assert_eq!(report.vaults_seen, 2);
            assert_eq!(report.items_seen, 6);
            assert_eq!(report.items_imported, 5);
            assert_eq!(report.items_skipped, 1);
            assert_eq!(report.extra_items_created, 1);
            assert_eq!(report.stored_item_count(), 6);
            assert!(report.reconciles());
            assert_eq!(report.logins, 2);
            assert_eq!(report.notes, 1);
            assert_eq!(report.cards, 1);
            assert_eq!(report.identities, 1);
            assert_eq!(report.totps, 1);
            assert_eq!(report.skip_reasons.len(), 1);
            assert!(
                report.skip_reasons[0].contains("alias"),
                "skip reason names the unknown type: {}",
                report.skip_reasons[0]
            );
            assert_eq!(parsed.vaults.len(), 2);
            assert_eq!(parsed.vaults[0].name, "Personal");
            assert_eq!(parsed.vaults[1].name, "Work");
        }

        #[test]
        fn encrypted_export_is_a_typed_error() {
            let (_keys, vault) = test_vault();
            let fixture = br#"{"encrypted": true, "vaults": {}}"#;
            match import_proton_export(fixture, &vault) {
                Err(ImportError::EncryptedExport) => {}
                other => panic!("expected EncryptedExport, got {other:?}"),
            }
            match parse_proton_export(fixture) {
                Err(ImportError::EncryptedExport) => {}
                other => panic!("expected EncryptedExport, got {other:?}"),
            }
        }

        #[test]
        fn malformed_json_is_an_error_not_a_panic() {
            for bad in [
                &b"not json at all"[..],
                &br#"{"encrypted": false, "vaults": {"#[..],
                &b""[..],
                &br#"[1, 2, 3]"#[..],
            ] {
                match parse_proton_export(bad) {
                    Err(ImportError::Malformed(_)) => {}
                    other => panic!("expected Malformed for {bad:?}, got {other:?}"),
                }
            }
        }

        #[test]
        fn expiration_formats_parse() {
            assert_eq!(parse_expiration("12/2030"), Some((12, 2030)));
            assert_eq!(parse_expiration("03/29"), Some((3, 2029)));
            assert_eq!(parse_expiration("2030-12"), Some((12, 2030)));
            assert_eq!(parse_expiration("13/2030"), None);
            assert_eq!(parse_expiration("soon"), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_account() -> (AccountKeys, Enrollment) {
        AccountKeys::enroll("correct horse battery staple", KdfParams::reduced()).unwrap()
    }

    #[test]
    fn enroll_unlock_round_trip() {
        let (keys, enrollment) = test_account();
        let unlocked = AccountKeys::unlock(
            "correct horse battery staple",
            &enrollment.kdf_salt,
            enrollment.kdf_params,
            &enrollment.protected_account_key,
        )
        .unwrap();
        assert_eq!(unlocked.auth_token_b64(), keys.auth_token_b64());
        assert_eq!(unlocked.auth_token_b64(), enrollment.auth_token);
    }

    #[test]
    fn unlock_wrong_password_fails() {
        let (_keys, enrollment) = test_account();
        assert!(AccountKeys::unlock(
            "wrong password",
            &enrollment.kdf_salt,
            enrollment.kdf_params,
            &enrollment.protected_account_key,
        )
        .is_err());
    }

    #[test]
    fn vault_item_end_to_end() {
        let (keys, _enrollment) = test_account();
        let (record, vault) = keys.create_vault("Personal").unwrap();
        // Simulate the server round trip: only the record crosses the wire.
        let reopened = keys.open_vault(&record).unwrap();
        assert_eq!(reopened.decrypt_name(&record).unwrap(), "Personal");

        let data = ItemData::Login(LoginData {
            name: "Example".into(),
            username: Some("enmanuel@example.invalid".into()),
            password: Some("s3cret-test-value".into()),
            uris: vec!["https://example.invalid".into()],
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            notes: None,
            custom_fields: vec![CustomField {
                name: "pin".into(),
                value: "0000".into(),
                concealed: true,
            }],
        });
        let stored = vault.encrypt_item(&data).unwrap();
        // The stored form must not leak the plaintext anywhere.
        assert!(!stored.ciphertext.contains("s3cret"));
        let back = reopened.decrypt_item(&stored).unwrap();
        assert_eq!(back, data);
    }

    #[test]
    fn other_account_cannot_open_vault() {
        let (keys, _e) = test_account();
        let (record, _vault) = keys.create_vault("Personal").unwrap();
        let (stranger, _e2) =
            AccountKeys::enroll("a different password", KdfParams::reduced()).unwrap();
        assert!(stranger.open_vault(&record).is_err());
    }

    #[test]
    fn totp_rfc6238_vectors() {
        // RFC 6238 test secret: ASCII "12345678901234567890", base32 form below.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp_at(secret, 59, 8, 30).unwrap(), "94287082");
        assert_eq!(totp_at(secret, 1_111_111_109, 8, 30).unwrap(), "07081804");
        assert_eq!(totp_at(secret, 1_234_567_890, 8, 30).unwrap(), "89005924");
    }

    fn health_item(
        id: &str,
        password: Option<&str>,
        totp: bool,
        uris: bool,
        updated_at: i64,
    ) -> Item {
        Item {
            id: id.to_string(),
            data: ItemData::Login(LoginData {
                name: id.to_string(),
                username: Some("user@example.invalid".into()),
                password: password.map(|p| p.to_string()),
                uris: if uris {
                    vec!["https://example.invalid".into()]
                } else {
                    vec![]
                },
                totp_secret: if totp {
                    Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into())
                } else {
                    None
                },
                notes: None,
                custom_fields: vec![],
            }),
            created_at: updated_at,
            updated_at,
        }
    }

    #[test]
    fn health_report_exercises_each_rule() {
        let now: i64 = 1_700_000_000;
        let items = vec![
            // Weak only: short, no upper/digit; TOTP present, fresh.
            health_item("weak", Some("short"), true, true, now),
            // Reused pair: strong password shared by two logins.
            health_item("reuse-a", Some("Str0ngPassword!x"), true, true, now),
            health_item("reuse-b", Some("Str0ngPassword!x"), true, true, now),
            // Missing TOTP only: strong unique password, has a URI, no TOTP.
            health_item("no-totp", Some("An0therStrongPw"), false, true, now),
            // Old only: strong unique password, TOTP present, 2 years stale.
            health_item(
                "old",
                Some("OldButStr0ngPw!"),
                true,
                true,
                now - 2 * ONE_YEAR_SECS,
            ),
            // A non-login never counts in any login rule.
            Item {
                id: "note".into(),
                data: ItemData::SecureNote(NoteData {
                    name: "n".into(),
                    text: "t".into(),
                }),
                created_at: now - 3 * ONE_YEAR_SECS,
                updated_at: now - 3 * ONE_YEAR_SECS,
            },
        ];
        let report = health_report(&items, now);
        assert_eq!(report.total_items, 6);
        assert_eq!(report.login_items, 5);
        assert_eq!(report.weak_passwords, 1);
        assert_eq!(report.weak_password_ids, vec!["weak"]);
        assert_eq!(report.reused_passwords, 2);
        assert_eq!(report.reused_password_ids, vec!["reuse-a", "reuse-b"]);
        assert_eq!(report.missing_totp, 1);
        assert_eq!(report.missing_totp_ids, vec!["no-totp"]);
        assert_eq!(report.old_passwords, 1);
        assert_eq!(report.old_password_ids, vec!["old"]);
        assert_eq!(report.total_issues(), 5);
        // Breach lookup is il-breach-watch's job: placeholder stays false.
        assert!(!report.compromised);
        assert_eq!(report.compromised_items, 0);
        assert!(!report.breach_check_performed);
        // No password string may appear anywhere in the report.
        let debug = format!("{report:?}");
        for pw in [
            "short",
            "Str0ngPassword!x",
            "An0therStrongPw",
            "OldButStr0ngPw!",
        ] {
            assert!(!debug.contains(pw), "report leaked a password: {debug}");
        }
    }

    #[test]
    fn health_report_all_clean_vault_scores_zero() {
        let now: i64 = 1_700_000_000;
        let items = vec![
            health_item("a", Some("Str0ngPassword!x"), true, true, now),
            health_item("b", Some("D1fferentStrongPw"), true, true, now - 1000),
        ];
        let report = health_report(&items, now);
        assert_eq!(report.total_issues(), 0);
        assert_eq!(report.weak_passwords, 0);
        assert_eq!(report.reused_passwords, 0);
        assert_eq!(report.missing_totp, 0);
        assert_eq!(report.old_passwords, 0);
        assert!(report.weak_password_ids.is_empty());
        assert!(report.reused_password_ids.is_empty());
    }

    #[test]
    fn generators_produce_varied_output() {
        let a = generate_password(24, true);
        let b = generate_password(24, true);
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
        let phrase = generate_passphrase(4, "-");
        assert_eq!(phrase.split('-').count(), 5);
    }
}
