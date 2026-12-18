//! `il-identity` — the Interstitium suite identity: one account, one sign-in
//! across every product (spec §2.0), plus the identity record the enterprise
//! plane administers (E-5).
//!
//! Implemented (Wave 2 of the clone build, 2026-11-15):
//!
//! - **The identity record model** — [`IdentityRecord`] (primary email,
//!   display name, status, second factors, quotas), [`AddressRecord`]
//!   (the account's addresses/aliases), [`DeviceRecord`], and
//!   [`SessionRecord`] metadata. The auth service's store is authoritative
//!   for live sessions; these types are the shared wire/storage model.
//! - **Visionary quotas** — [`QuotaSet::visionary`] carries the audited
//!   tier numbers from the spec's ground facts (6 users, one pooled 6 TB
//!   storage pool shared by Mail+Drive per Q-15, 100 addresses, 10 custom
//!   domains, 25 calendars/user, 50 vaults, 50 wallets × 50 accounts,
//!   10 VPN devices/user).
//! - **The suite credential protocol** — the client-side half of single
//!   sign-in. One master password derives, per domain, an auth token and a
//!   stretched key (HKDF domain separation, as in `il-pass-core`):
//!
//!   ```text
//!   master password
//!     ├─ identity domain: HKDF "interstitium-identity/auth/v1"    → identity auth token
//!     │                   HKDF "interstitium-identity/stretch/v1" → wraps the account key
//!     └─ pass domain:     HKDF "interstitium-pass/auth/v1"        → pass auth token
//!                         HKDF "interstitium-pass/stretch/v1"     → wraps the SAME account key
//!   ```
//!
//!   The account key is generated once, at suite enrollment, and wrapped
//!   independently under each domain's stretched key — so the identity
//!   service and the Pass service each hold a wrap they cannot open, the
//!   client recovers **one and the same account key** from either, and
//!   every module's keys descend from it. Unlocking the suite asserts the
//!   two unwraps agree; a mismatch means the enrollments do not belong to
//!   the same account, and unlock fails ([`IdentityError::MismatchedKeys`]).
//! - **TOTP verification** for the auth service's 2FA step, reusing the
//!   RFC 6238 engine in `il-pass-core` until Wave 8 moves it into
//!   `il-authenticator-core` (its own key domain, Q-21). WebAuthn/FIDO2 is
//!   a recorded hook ([`SecondFactor::WebAuthn`]) — credential records are
//!   modeled now; the verification ceremony lands with the authenticator
//!   wave and is never claimed before then.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_crypto::{aead_decrypt, aead_encrypt, derive_key, generate_key, hkdf_expand, KdfParams};
use il_pass_core::{now_unix, Enrollment as PassEnrollment};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

const AUTH_INFO: &[u8] = b"interstitium-identity/auth/v1";
const STRETCH_INFO: &[u8] = b"interstitium-identity/stretch/v1";
const ACCOUNT_KEY_AAD: &[u8] = b"interstitium-identity/account-key/v1";

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error(transparent)]
    Crypto(#[from] il_crypto::CryptoError),
    #[error(transparent)]
    Pass(#[from] il_pass_core::PassError),
    #[error("base64 decoding failed")]
    Base64,
    #[error("the identity and pass enrollments wrap different account keys")]
    MismatchedKeys,
}

pub type Result<T> = std::result::Result<T, IdentityError>;

fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| IdentityError::Base64)
}

// ---------------------------------------------------------------------------
// Identity record model (spec §2.0, E-5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStatus {
    Active,
    Disabled,
}

/// A second factor enrolled on the identity. TOTP is verified by the auth
/// service; WebAuthn entries are credential *records* (the ceremony is a
/// later wave — see the crate docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SecondFactor {
    Totp { enabled: bool },
    WebAuthn { credential_id: String, label: String },
}

/// The suite identity record: one per account, shared by every product.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub id: String,
    pub primary_email: String,
    pub display_name: String,
    pub status: IdentityStatus,
    pub second_factors: Vec<SecondFactor>,
    pub quotas: QuotaSet,
    pub created_at: i64,
}

impl IdentityRecord {
    pub fn new(primary_email: &str, display_name: &str) -> IdentityRecord {
        IdentityRecord {
            id: Uuid::new_v4().to_string(),
            primary_email: primary_email.to_string(),
            display_name: display_name.to_string(),
            status: IdentityStatus::Active,
            second_factors: Vec::new(),
            quotas: QuotaSet::visionary(),
            created_at: now_unix(),
        }
    }

    pub fn totp_enabled(&self) -> bool {
        self.second_factors
            .iter()
            .any(|f| matches!(f, SecondFactor::Totp { enabled: true }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressKind {
    Primary,
    Alias,
    CustomDomain,
}

/// One address/alias belonging to an identity (spec §2.0/§2.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddressRecord {
    pub id: String,
    pub identity_id: String,
    pub address: String,
    pub kind: AddressKind,
    pub is_default_send: bool,
    pub created_at: i64,
}

/// A device the identity has signed in from (session/device management,
/// spec §2.0 account security row).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub identity_id: String,
    pub label: String,
    /// Free-form platform tag: `ios`, `android`, `web`, `desktop`.
    pub platform: String,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub revoked: bool,
}

/// Session metadata mirror. The auth service stores token *hashes* and is
/// authoritative; this record is what clients and the admin plane render.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub identity_id: String,
    pub device_id: Option<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub revoked: bool,
}

impl SessionRecord {
    pub fn is_live(&self, at_unix: i64) -> bool {
        !self.revoked && self.expires_at > at_unix
    }
}

// ---------------------------------------------------------------------------
// Quotas (spec ground facts, audited 2026-10-22; Q-15 pooled storage)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaSet {
    /// Users on the plan (family/org seats).
    pub max_users: u32,
    /// ONE pooled storage budget shared by Mail + Drive (Q-15).
    pub pooled_storage_bytes: u64,
    pub email_addresses: u32,
    pub custom_domains: u32,
    pub calendars_per_user: u32,
    pub vaults: u32,
    pub wallets: u32,
    pub accounts_per_wallet: u32,
    pub vpn_devices_per_user: u32,
}

impl QuotaSet {
    /// The Visionary tier's audited quotas (spec ground-facts table).
    pub fn visionary() -> QuotaSet {
        QuotaSet {
            max_users: 6,
            pooled_storage_bytes: 6 * (1 << 40), // 6 TB class pool
            email_addresses: 100,
            custom_domains: 10,
            calendars_per_user: 25,
            vaults: 50,
            wallets: 50,
            accounts_per_wallet: 50,
            vpn_devices_per_user: 10,
        }
    }
}

// ---------------------------------------------------------------------------
// Suite credential protocol (client-side)
// ---------------------------------------------------------------------------

/// Everything a client hands the identity service at registration. As with
/// Pass enrollment, none of it can decrypt anything: the auth token is
/// verified, never stored raw; the account key is wrapped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityEnrollment {
    pub kdf_salt: String,
    pub kdf_params: KdfParams,
    pub auth_token: String,
    pub protected_account_key: String,
}

/// The pair of enrollments created by one suite sign-up: identity + Pass,
/// wrapping the same account key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteEnrollment {
    pub identity: IdentityEnrollment,
    pub pass: PassEnrollment,
}

/// A client's unlocked suite keys. Held only in memory, only client-side.
pub struct SuiteKeys {
    identity_auth_token: Zeroizing<[u8; il_crypto::KEY_LEN]>,
    account_key: Zeroizing<[u8; il_crypto::KEY_LEN]>,
}

impl SuiteKeys {
    /// Enroll a new suite account from a master password: generate the
    /// account key once and produce both domain enrollments wrapping it.
    pub fn enroll_suite(
        password: &str,
        kdf_params: KdfParams,
    ) -> Result<(SuiteKeys, SuiteEnrollment)> {
        let account_key = generate_key();

        // Identity domain wrap.
        let salt = il_crypto::random_bytes::<{ il_crypto::SALT_LEN }>();
        let master = derive_key(password.as_bytes(), &salt, &kdf_params)?;
        let auth_token = hkdf_expand(&*master, AUTH_INFO)?;
        let stretched = hkdf_expand(&*master, STRETCH_INFO)?;
        let protected = aead_encrypt(&stretched, &*account_key, ACCOUNT_KEY_AAD);
        let identity = IdentityEnrollment {
            kdf_salt: b64_encode(&salt),
            kdf_params,
            auth_token: b64_encode(&auth_token),
            protected_account_key: b64_encode(&protected),
        };

        // Pass domain wrap of the SAME account key (il-pass-core).
        let (_pass_keys, pass) = il_pass_core::AccountKeys::enroll_with_shared_account_key(
            password,
            kdf_params,
            &account_key,
        )?;

        let keys = SuiteKeys {
            identity_auth_token: Zeroizing::new(auth_token),
            account_key,
        };
        Ok((keys, SuiteEnrollment { identity, pass }))
    }

    /// Unlock the identity side only (sign-in surfaces that do not need the
    /// vault): re-derive and unwrap the account key from the identity
    /// enrollment payload the server returned at login.
    pub fn unlock_identity(
        password: &str,
        kdf_salt_b64: &str,
        kdf_params: KdfParams,
        protected_account_key_b64: &str,
    ) -> Result<SuiteKeys> {
        let salt = b64_decode(kdf_salt_b64)?;
        let master = derive_key(password.as_bytes(), &salt, &kdf_params)?;
        let auth_token = hkdf_expand(&*master, AUTH_INFO)?;
        let stretched = hkdf_expand(&*master, STRETCH_INFO)?;
        let protected = b64_decode(protected_account_key_b64)?;
        let account_key_bytes = aead_decrypt(&stretched, &protected, ACCOUNT_KEY_AAD)?;
        let mut account_key = [0u8; il_crypto::KEY_LEN];
        account_key.copy_from_slice(&account_key_bytes);
        Ok(SuiteKeys {
            identity_auth_token: Zeroizing::new(auth_token),
            account_key: Zeroizing::new(account_key),
        })
    }

    /// Prove the shared-key invariant: unwrap the account key from BOTH the
    /// identity payload and the Pass payload (as returned by the two
    /// services at login) and require them to be the same key. This is the
    /// check a unified client runs after signing in to both services.
    pub fn verify_shared_account_key(
        &self,
        password: &str,
        pass_kdf_salt_b64: &str,
        pass_kdf_params: KdfParams,
        pass_protected_account_key_b64: &str,
    ) -> Result<()> {
        let pass_keys = il_pass_core::AccountKeys::unlock(
            password,
            pass_kdf_salt_b64,
            pass_kdf_params,
            pass_protected_account_key_b64,
        )?;
        if pass_keys.account_key_bytes() == &*self.account_key {
            Ok(())
        } else {
            Err(IdentityError::MismatchedKeys)
        }
    }

    /// The base64 identity auth token to present at identity login.
    pub fn identity_auth_token_b64(&self) -> String {
        b64_encode(&*self.identity_auth_token)
    }

    /// The shared account key bytes (client-side only; never serialized).
    pub fn account_key_bytes(&self) -> &[u8; il_crypto::KEY_LEN] {
        &self.account_key
    }
}

// ---------------------------------------------------------------------------
// TOTP verification (auth service 2FA step)
// ---------------------------------------------------------------------------

/// Verify a 6-digit TOTP `code` for `secret_b32` at `at_unix`, accepting the
/// previous and next 30-second steps for clock skew. Comparison is
/// constant-time over the code strings.
pub fn verify_totp(secret_b32: &str, code: &str, at_unix: u64) -> bool {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    for step in [-1i64, 0, 1] {
        let t = at_unix as i64 + step * 30;
        if t < 0 {
            continue;
        }
        if let Ok(expected) = il_pass_core::totp_at(secret_b32, t as u64, 6, 30) {
            if il_platform_constant_time_eq(code.as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    false
}

fn il_platform_constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visionary_quotas_match_the_audited_tier() {
        let q = QuotaSet::visionary();
        assert_eq!(q.max_users, 6);
        assert_eq!(q.email_addresses, 100);
        assert_eq!(q.custom_domains, 10);
        assert_eq!(q.calendars_per_user, 25);
        assert_eq!(q.vaults, 50);
        assert_eq!(q.wallets, 50);
        assert_eq!(q.accounts_per_wallet, 50);
        assert_eq!(q.vpn_devices_per_user, 10);
        assert_eq!(q.pooled_storage_bytes, 6 * (1 << 40));
    }

    #[test]
    fn suite_enrollment_shares_one_account_key() {
        let (keys, enrollment) =
            SuiteKeys::enroll_suite("correct horse battery staple", KdfParams::reduced())
                .unwrap();

        // Unlock from the identity payload alone.
        let via_identity = SuiteKeys::unlock_identity(
            "correct horse battery staple",
            &enrollment.identity.kdf_salt,
            enrollment.identity.kdf_params,
            &enrollment.identity.protected_account_key,
        )
        .unwrap();
        assert_eq!(via_identity.account_key_bytes(), keys.account_key_bytes());
        assert_eq!(
            via_identity.identity_auth_token_b64(),
            enrollment.identity.auth_token
        );

        // The Pass payload unwraps to the SAME account key.
        via_identity
            .verify_shared_account_key(
                "correct horse battery staple",
                &enrollment.pass.kdf_salt,
                enrollment.pass.kdf_params,
                &enrollment.pass.protected_account_key,
            )
            .unwrap();

        // And a Pass-side unlock sees the same key the identity side holds.
        let pass_keys = il_pass_core::AccountKeys::unlock(
            "correct horse battery staple",
            &enrollment.pass.kdf_salt,
            enrollment.pass.kdf_params,
            &enrollment.pass.protected_account_key,
        )
        .unwrap();
        assert_eq!(pass_keys.account_key_bytes(), keys.account_key_bytes());
    }

    #[test]
    fn unlock_wrong_password_fails() {
        let (_keys, enrollment) =
            SuiteKeys::enroll_suite("correct horse battery staple", KdfParams::reduced())
                .unwrap();
        assert!(SuiteKeys::unlock_identity(
            "wrong password",
            &enrollment.identity.kdf_salt,
            enrollment.identity.kdf_params,
            &enrollment.identity.protected_account_key,
        )
        .is_err());
    }

    #[test]
    fn mismatched_enrollments_are_detected() {
        let (keys, _enrollment) =
            SuiteKeys::enroll_suite("correct horse battery staple", KdfParams::reduced())
                .unwrap();
        // A Pass enrollment from a DIFFERENT suite account (different key).
        let (_other_keys, other_pass) =
            il_pass_core::AccountKeys::enroll("correct horse battery staple", KdfParams::reduced())
                .unwrap();
        let err = keys.verify_shared_account_key(
            "correct horse battery staple",
            &other_pass.kdf_salt,
            other_pass.kdf_params,
            &other_pass.protected_account_key,
        );
        assert!(matches!(err, Err(IdentityError::MismatchedKeys)));
    }

    #[test]
    fn totp_verification_window() {
        // RFC 6238 secret; at t=59 the 8-digit code is 94287082, so the
        // 6-digit code is 287082.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert!(verify_totp(secret, "287082", 59));
        assert!(verify_totp(secret, "287082", 59 + 29)); // same step, late
        assert!(verify_totp(secret, "287082", 59 + 30)); // next step, skew window
        assert!(!verify_totp(secret, "287082", 59 + 120)); // long past
        assert!(!verify_totp(secret, "000000", 59));
        assert!(!verify_totp(secret, "28708", 59)); // malformed
        assert!(!verify_totp("not-base32!", "287082", 59));
    }

    #[test]
    fn identity_record_defaults() {
        let rec = IdentityRecord::new("owner@example.invalid", "Owner");
        assert_eq!(rec.status, IdentityStatus::Active);
        assert!(!rec.totp_enabled());
        assert_eq!(rec.quotas.max_users, 6);
        let mut session = SessionRecord {
            id: "s1".into(),
            identity_id: rec.id.clone(),
            device_id: None,
            issued_at: 100,
            expires_at: 200,
            revoked: false,
        };
        assert!(session.is_live(150));
        assert!(!session.is_live(200));
        session.revoked = true;
        assert!(!session.is_live(150));
    }
}
