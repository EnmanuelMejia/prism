//! Extra vault lock options (spec §2.5, P-15): a per-app additional lock
//! — an additional password, a PIN, or a biometric gate — on top of the
//! account master password.
//!
//! # Verifier construction (documented, built ONLY from `il-crypto`)
//!
//! `il-crypto` exposes exactly three relevant primitives: Argon2id key
//! derivation ([`il_crypto::derive_key`] with explicit [`KdfParams`]),
//! HKDF-SHA256 domain-separated expansion ([`il_crypto::hkdf_expand`]),
//! and OS CSPRNG bytes ([`il_crypto::random_bytes`]). The verifier in
//! this module composes only those:
//!
//! ```text
//! salt     = random_bytes::<16>()                       (per verifier)
//! stretched = Argon2id(secret, salt, params)            (derive_key)
//! verifier  = HKDF-SHA256(stretched, info = b"interstitium-pass/lock-verifier/v1")
//! ```
//!
//! The stored [`VerifierRecord`] is `{ salt, params, verifier }` — never
//! the secret, never the stretched key. Verification re-derives and
//! compares in constant time. Default parameters are
//! [`KdfParams::suite_default`] (Argon2id, 64 MiB, t=3, p=4); tests and
//! constrained shells may store reduced parameters in the record — the
//! parameters travel with the record, so verification always uses the
//! parameters the verifier was created with.
//!
//! # PINs are low-entropy — throttling is part of the design, not an add-on
//!
//! A stretched verifier only slows offline guessing; it cannot make a
//! 4–6 digit PIN strong. The online path therefore goes through
//! [`UnlockGuard`], a deterministic state machine (the caller supplies
//! `now`, in unix seconds):
//!
//! - failure `n` (1-based, below the cap) imposes a backoff of
//!   `2^(n-1)` seconds (1, 2, 4, 8, …), during which *every* attempt —
//!   even with the correct secret — is refused with
//!   [`LockError::Backoff`] and does not count as a new failure;
//! - failure number `grace_attempts` triggers a **hard lockout**: every
//!   further attempt is refused with [`LockError::HardLockout`] until
//!   the guard is explicitly [`UnlockGuard::reset`] (the shell does that
//!   after a successful master-password unlock — that step is the
//!   shell's, this module only models the state machine);
//! - a successful attempt clears the failure count and the backoff.
//!
//! # Biometrics are NOT verified here
//!
//! [`LockMethod::BiometricGate`] has no verifier record. An unlock
//! attempt must present [`UnlockProof::PlatformAssertion`] — an opaque
//! platform assertion token (e.g. a WebAuthn / platform-authenticator
//! assertion produced by the OS). This core checks **presence and shape
//! only** (non-empty, 16..=4096 bytes) and says so: cryptographic
//! verification of the assertion belongs to the shell, which implements
//! [`PlatformAssertionVerifier`] and calls
//! [`UnlockGuard::attempt_with_platform_verifier`]. Without a shell
//! verifier, the presence/shape path is a policy gate, not proof of a
//! biometric — consumers must not present it as the latter.

use il_crypto::{derive_key, hkdf_expand, KdfParams};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// HKDF domain separator for lock verifiers (see module docs).
const LOCK_VERIFIER_INFO: &[u8] = b"interstitium-pass/lock-verifier/v1";
/// Minimum plausible platform-assertion size, in bytes (shape check only).
pub const MIN_ASSERTION_LEN: usize = 16;
/// Maximum plausible platform-assertion size, in bytes (shape check only).
pub const MAX_ASSERTION_LEN: usize = 4096;
/// Default consecutive-failure cap before hard lockout.
pub const DEFAULT_GRACE_ATTEMPTS: u32 = 5;
/// Default relock timeout for an app lock, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 300;

/// How an app is additionally locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockMethod {
    /// An additional password (beyond the master password).
    AdditionalPassword,
    /// A numeric PIN. Low-entropy: only meaningful behind [`UnlockGuard`]
    /// throttling (see module docs).
    Pin,
    /// A platform biometric gate. No verifier is stored; unlock requires
    /// an external platform assertion (see module docs).
    BiometricGate,
}

/// A salted, stretched verifier for an additional-password or PIN secret.
/// Construction is documented at module level; the secret itself and the
/// stretched key are never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierRecord {
    /// Base64 Argon2id salt (16 bytes).
    pub salt_b64: String,
    /// Argon2id cost parameters used for this verifier.
    pub params: KdfParams,
    /// Base64 HKDF-SHA256 expansion of the Argon2id-stretched secret.
    pub verifier_b64: String,
}

fn b64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl VerifierRecord {
    /// Build a verifier for `secret` with explicit Argon2id parameters.
    pub fn new(secret: &[u8], params: KdfParams) -> crate::Result<Self> {
        let salt = il_crypto::random_bytes::<{ il_crypto::SALT_LEN }>();
        let verifier = Self::derive(secret, &salt, &params)?;
        Ok(VerifierRecord {
            salt_b64: b64_encode(&salt),
            params,
            verifier_b64: b64_encode(&*verifier),
        })
    }

    /// Build a verifier with the suite-default Argon2id parameters.
    pub fn new_default(secret: &[u8]) -> crate::Result<Self> {
        Self::new(secret, KdfParams::suite_default())
    }

    fn derive(
        secret: &[u8],
        salt: &[u8],
        params: &KdfParams,
    ) -> crate::Result<Zeroizing<[u8; il_crypto::KEY_LEN]>> {
        let stretched = derive_key(secret, salt, params)?;
        let verifier = hkdf_expand(&*stretched, LOCK_VERIFIER_INFO)?;
        Ok(Zeroizing::new(verifier))
    }

    /// Check a candidate secret against this verifier (constant-time
    /// comparison of the derived verifier bytes).
    pub fn verify(&self, secret: &[u8]) -> bool {
        let (Some(salt), Some(expected)) =
            (b64_decode(&self.salt_b64), b64_decode(&self.verifier_b64))
        else {
            return false;
        };
        match Self::derive(secret, &salt, &self.params) {
            Ok(candidate) => constant_time_eq(&*candidate, &expected),
            Err(_) => false,
        }
    }
}

/// One app's additional-lock configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLock {
    pub method: LockMethod,
    /// The stretched verifier for `AdditionalPassword` / `Pin`.
    /// Always `None` for `BiometricGate` (no secret exists to verify).
    pub verifier: Option<VerifierRecord>,
    /// Seconds an unlock stays valid before the app relocks.
    pub timeout_secs: u64,
    /// Consecutive failures tolerated before hard lockout.
    pub grace_attempts: u32,
}

impl AppLock {
    /// A secret-based lock (additional password or PIN) with a verifier.
    pub fn with_secret(
        method: LockMethod,
        verifier: VerifierRecord,
        timeout_secs: u64,
        grace_attempts: u32,
    ) -> Self {
        debug_assert!(method != LockMethod::BiometricGate);
        AppLock {
            method,
            verifier: Some(verifier),
            timeout_secs,
            grace_attempts: grace_attempts.max(1),
        }
    }

    /// A biometric-gate lock: no verifier, assertion-gated (module docs).
    pub fn biometric(timeout_secs: u64) -> Self {
        AppLock {
            method: LockMethod::BiometricGate,
            verifier: None,
            timeout_secs,
            grace_attempts: DEFAULT_GRACE_ATTEMPTS,
        }
    }

    /// Whether an unlock granted at `unlocked_at` is still within this
    /// lock's relock timeout at `now`.
    pub fn is_unlocked_at(&self, unlocked_at: i64, now: i64) -> bool {
        now >= unlocked_at && (now - unlocked_at) < self.timeout_secs as i64
    }
}

/// The per-app lock policy for an account: `app_id → AppLock`. Apps with
/// no entry have no additional lock. Entries are fully independent —
/// changing, removing, or locking out one app never affects another.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockPolicy {
    pub apps: BTreeMap<String, AppLock>,
}

impl LockPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, app_id: &str) -> Option<&AppLock> {
        self.apps.get(app_id)
    }

    /// Set (or replace) the lock for one app; other apps are untouched.
    pub fn set(&mut self, app_id: &str, lock: AppLock) {
        self.apps.insert(app_id.to_string(), lock);
    }

    /// Remove the lock for one app. Returns whether one existed.
    pub fn remove(&mut self, app_id: &str) -> bool {
        self.apps.remove(app_id).is_some()
    }
}

/// What a caller presents to attempt an unlock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockProof {
    /// A typed secret (additional password or PIN), checked against the
    /// lock's [`VerifierRecord`].
    Secret(String),
    /// An opaque platform assertion token for a biometric gate. The core
    /// checks presence/shape only (see module docs); cryptographic
    /// verification is the shell's [`PlatformAssertionVerifier`] job.
    PlatformAssertion(Vec<u8>),
}

/// Shell-side verification of a platform assertion. The shell (OS /
/// WebAuthn layer) implements this; the core never fakes it.
pub trait PlatformAssertionVerifier {
    /// Return `true` iff `assertion` is a valid platform assertion for
    /// `app_id`. Implementations live in the shell, not in this crate.
    fn verify_platform_assertion(&self, app_id: &str, assertion: &[u8]) -> bool;
}

/// Why an unlock attempt was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LockError {
    #[error("wrong secret")]
    WrongSecret,
    #[error("this lock requires a secret proof")]
    SecretProofRequired,
    #[error("this lock requires a platform assertion proof")]
    AssertionProofRequired,
    #[error(
        "platform assertion is malformed (must be {MIN_ASSERTION_LEN}..={MAX_ASSERTION_LEN} bytes)"
    )]
    MalformedAssertion,
    #[error("platform assertion was rejected by the shell verifier")]
    AssertionRejected,
    #[error("no verifier is configured for this lock")]
    NoVerifierConfigured,
    #[error("too many attempts: retry after {retry_after_secs}s")]
    Backoff { retry_after_secs: i64 },
    #[error("hard lockout after too many failed attempts: a master unlock is required")]
    HardLockout,
}

/// A granted unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockGrant {
    /// The unlock is valid while `now < valid_until` (the lock's
    /// `timeout_secs` after the granting instant).
    pub valid_until: i64,
}

/// Deterministic unlock throttling state machine for ONE app lock.
/// One guard per app: guards (and therefore backoffs / lockouts) are
/// independent per app. All time is caller-supplied (`now`, unix
/// seconds), so schedules are exactly reproducible in tests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockGuard {
    /// Consecutive failures since the last success / reset.
    pub consecutive_failures: u32,
    /// Attempts are refused with backoff while `now < backoff_until`.
    pub backoff_until: Option<i64>,
    /// Hard lockout latch: set when the failure cap is reached, cleared
    /// only by [`UnlockGuard::reset`].
    pub hard_locked: bool,
}

impl UnlockGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all throttling state. The shell calls this after a
    /// successful master-password unlock (the recovery path out of a
    /// hard lockout).
    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.backoff_until = None;
        self.hard_locked = false;
    }

    /// The exponential backoff imposed by failure number `n` (1-based):
    /// `2^(n-1)` seconds — 1, 2, 4, 8, 16, …
    pub fn backoff_secs_for_failure(n: u32) -> i64 {
        let shift = n.saturating_sub(1).min(30);
        1i64 << shift
    }

    fn pre_check(&self, now: i64) -> Result<(), LockError> {
        if self.hard_locked {
            return Err(LockError::HardLockout);
        }
        if let Some(until) = self.backoff_until {
            if now < until {
                return Err(LockError::Backoff {
                    retry_after_secs: until - now,
                });
            }
        }
        Ok(())
    }

    fn record_failure(&mut self, lock: &AppLock, now: i64) -> LockError {
        self.consecutive_failures += 1;
        if self.consecutive_failures >= lock.grace_attempts.max(1) {
            self.hard_locked = true;
            self.backoff_until = None;
            LockError::HardLockout
        } else {
            let delay = Self::backoff_secs_for_failure(self.consecutive_failures);
            self.backoff_until = Some(now + delay);
            LockError::WrongSecret
        }
    }

    fn record_success(&mut self, lock: &AppLock, now: i64) -> UnlockGrant {
        self.consecutive_failures = 0;
        self.backoff_until = None;
        UnlockGrant {
            valid_until: now + lock.timeout_secs as i64,
        }
    }

    fn check_assertion_shape(proof: &UnlockProof) -> Result<&[u8], LockError> {
        match proof {
            UnlockProof::PlatformAssertion(bytes) => {
                if bytes.len() < MIN_ASSERTION_LEN || bytes.len() > MAX_ASSERTION_LEN {
                    Err(LockError::MalformedAssertion)
                } else {
                    Ok(bytes)
                }
            }
            UnlockProof::Secret(_) => Err(LockError::AssertionProofRequired),
        }
    }

    /// Attempt an unlock at `now`.
    ///
    /// - Secret locks verify `UnlockProof::Secret` against the lock's
    ///   verifier; wrong secrets feed the throttling machine.
    /// - A biometric gate accepts an [`UnlockProof::PlatformAssertion`]
    ///   on **presence/shape only** (see module docs — this is a policy
    ///   gate, not biometric verification) and refuses a missing or
    ///   malformed proof. Proof-shape refusals do not feed throttling;
    ///   there is no secret to brute-force on this path.
    pub fn attempt(
        &mut self,
        app_id: &str,
        lock: &AppLock,
        proof: &UnlockProof,
        now: i64,
    ) -> Result<UnlockGrant, LockError> {
        let _ = app_id;
        self.pre_check(now)?;
        match lock.method {
            LockMethod::AdditionalPassword | LockMethod::Pin => {
                let UnlockProof::Secret(secret) = proof else {
                    return Err(LockError::SecretProofRequired);
                };
                let Some(verifier) = &lock.verifier else {
                    return Err(LockError::NoVerifierConfigured);
                };
                if verifier.verify(secret.as_bytes()) {
                    Ok(self.record_success(lock, now))
                } else {
                    Err(self.record_failure(lock, now))
                }
            }
            LockMethod::BiometricGate => {
                Self::check_assertion_shape(proof)?;
                Ok(self.record_success(lock, now))
            }
        }
    }

    /// Attempt a biometric-gate unlock with real assertion verification
    /// delegated to the shell's [`PlatformAssertionVerifier`]. A shell
    /// rejection feeds the throttling machine like a wrong secret.
    pub fn attempt_with_platform_verifier<V: PlatformAssertionVerifier>(
        &mut self,
        app_id: &str,
        lock: &AppLock,
        proof: &UnlockProof,
        verifier: &V,
        now: i64,
    ) -> Result<UnlockGrant, LockError> {
        if lock.method != LockMethod::BiometricGate {
            return self.attempt(app_id, lock, proof, now);
        }
        self.pre_check(now)?;
        let assertion = Self::check_assertion_shape(proof)?;
        if verifier.verify_platform_assertion(app_id, assertion) {
            Ok(self.record_success(lock, now))
        } else {
            let _ = self.record_failure(lock, now);
            Err(LockError::AssertionRejected)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin_lock(pin: &str, grace_attempts: u32) -> AppLock {
        let verifier = VerifierRecord::new(pin.as_bytes(), KdfParams::reduced()).unwrap();
        AppLock::with_secret(LockMethod::Pin, verifier, 300, grace_attempts)
    }

    fn secret(secret: &str) -> UnlockProof {
        UnlockProof::Secret(secret.to_string())
    }

    #[test]
    fn verifier_accepts_correct_and_rejects_wrong_secret() {
        let record =
            VerifierRecord::new(b"correct horse battery staple", KdfParams::reduced()).unwrap();
        assert!(record.verify(b"correct horse battery staple"));
        assert!(!record.verify(b"correct horse battery staple!"));
        assert!(!record.verify(b""));
        // A second record for the same secret differs (random salt) yet
        // still verifies — salted, not a plain hash of the secret.
        let record2 =
            VerifierRecord::new(b"correct horse battery staple", KdfParams::reduced()).unwrap();
        assert_ne!(record.verifier_b64, record2.verifier_b64);
        assert!(record2.verify(b"correct horse battery staple"));
        // The record never contains the secret.
        assert!(!format!("{record:?}").contains("correct horse"));
    }

    #[test]
    fn pin_guard_backoff_schedule_is_exact() {
        // Cap of 5: failures at fixed instants must impose backoffs of
        // exactly 1, 2, 4, 8 s, and the 5th failure hard-locks.
        let lock = pin_lock("1234", 5);
        let mut guard = UnlockGuard::new();

        // Failure 1 at t=1000 → backoff until 1001.
        assert_eq!(
            guard.attempt("mail", &lock, &secret("0000"), 1000),
            Err(LockError::WrongSecret)
        );
        assert_eq!(guard.consecutive_failures, 1);
        assert_eq!(guard.backoff_until, Some(1001));
        // During backoff even the CORRECT pin is refused, and the refusal
        // does not count as another failure.
        assert_eq!(
            guard.attempt("mail", &lock, &secret("1234"), 1000),
            Err(LockError::Backoff {
                retry_after_secs: 1
            })
        );
        assert_eq!(guard.consecutive_failures, 1);

        // Failure 2 at t=1001 → backoff 2 s, until 1003.
        assert_eq!(
            guard.attempt("mail", &lock, &secret("0000"), 1001),
            Err(LockError::WrongSecret)
        );
        assert_eq!(guard.backoff_until, Some(1003));
        assert_eq!(
            guard.attempt("mail", &lock, &secret("0000"), 1002),
            Err(LockError::Backoff {
                retry_after_secs: 1
            })
        );
        assert_eq!(guard.consecutive_failures, 2);

        // Failure 3 at t=1003 → backoff 4 s, until 1007.
        assert_eq!(
            guard.attempt("mail", &lock, &secret("0000"), 1003),
            Err(LockError::WrongSecret)
        );
        assert_eq!(guard.backoff_until, Some(1007));

        // Failure 4 at t=1007 → backoff 8 s, until 1015.
        assert_eq!(
            guard.attempt("mail", &lock, &secret("0000"), 1007),
            Err(LockError::WrongSecret)
        );
        assert_eq!(guard.backoff_until, Some(1015));

        // Failure 5 at t=1015 → the cap: hard lockout.
        assert_eq!(
            guard.attempt("mail", &lock, &secret("0000"), 1015),
            Err(LockError::HardLockout)
        );
        assert!(guard.hard_locked);
    }

    #[test]
    fn lockout_after_cap_is_sticky_until_reset() {
        let lock = pin_lock("1234", 3);
        let mut guard = UnlockGuard::new();
        let _ = guard.attempt("mail", &lock, &secret("0000"), 0); // f1, backoff→1
        let _ = guard.attempt("mail", &lock, &secret("0000"), 1); // f2, backoff→3
        assert_eq!(
            guard.attempt("mail", &lock, &secret("0000"), 3),
            Err(LockError::HardLockout)
        );
        // Even the correct PIN, long after, is refused while latched.
        assert_eq!(
            guard.attempt("mail", &lock, &secret("1234"), 999_999),
            Err(LockError::HardLockout)
        );
        // The shell's master-unlock recovery path resets the guard.
        guard.reset();
        let grant = guard
            .attempt("mail", &lock, &secret("1234"), 999_999)
            .unwrap();
        assert_eq!(grant.valid_until, 999_999 + 300);
        assert_eq!(guard.consecutive_failures, 0);
    }

    #[test]
    fn success_clears_failures_and_grants_for_timeout() {
        let lock = pin_lock("1234", 5);
        let mut guard = UnlockGuard::new();
        let _ = guard.attempt("mail", &lock, &secret("0000"), 100);
        let grant = guard.attempt("mail", &lock, &secret("1234"), 101).unwrap();
        assert_eq!(grant.valid_until, 401);
        assert_eq!(guard.consecutive_failures, 0);
        assert_eq!(guard.backoff_until, None);
        assert!(lock.is_unlocked_at(101, 400));
        assert!(!lock.is_unlocked_at(101, 401));
    }

    #[test]
    fn per_app_policy_and_guards_are_independent() {
        let mut policy = LockPolicy::new();
        policy.set("mail", pin_lock("1111", 2));
        policy.set(
            "drive",
            AppLock::with_secret(
                LockMethod::AdditionalPassword,
                VerifierRecord::new(b"drive-password", KdfParams::reduced()).unwrap(),
                60,
                5,
            ),
        );
        // Lock "mail" out hard (cap 2).
        let mail_lock = policy.get("mail").unwrap().clone();
        let mut mail_guard = UnlockGuard::new();
        let _ = mail_guard.attempt("mail", &mail_lock, &secret("9999"), 0);
        assert_eq!(
            mail_guard.attempt("mail", &mail_lock, &secret("9999"), 1),
            Err(LockError::HardLockout)
        );
        // "drive" is unaffected: its own guard accepts its own secret,
        // and mail's PIN does not open drive.
        let drive_lock = policy.get("drive").unwrap().clone();
        let mut drive_guard = UnlockGuard::new();
        assert_eq!(
            drive_guard.attempt("drive", &drive_lock, &secret("1111"), 1),
            Err(LockError::WrongSecret)
        );
        assert!(drive_guard
            .attempt("drive", &drive_lock, &secret("drive-password"), 2)
            .is_ok());
        // Removing mail's lock leaves drive's in place.
        assert!(policy.remove("mail"));
        assert!(policy.get("mail").is_none());
        assert!(policy.get("drive").is_some());
        assert!(!policy.remove("mail"));
    }

    #[test]
    fn biometric_path_refuses_missing_or_malformed_proof() {
        let lock = AppLock::biometric(120);
        assert!(lock.verifier.is_none());
        let mut guard = UnlockGuard::new();
        // A secret is not an assertion.
        assert_eq!(
            guard.attempt("photos", &lock, &secret("1234"), 10),
            Err(LockError::AssertionProofRequired)
        );
        // Empty and too-short assertions are malformed.
        assert_eq!(
            guard.attempt("photos", &lock, &UnlockProof::PlatformAssertion(vec![]), 10),
            Err(LockError::MalformedAssertion)
        );
        assert_eq!(
            guard.attempt(
                "photos",
                &lock,
                &UnlockProof::PlatformAssertion(vec![1u8; 4]),
                10
            ),
            Err(LockError::MalformedAssertion)
        );
        // Shape refusals do not feed throttling (no secret to brute-force).
        assert_eq!(guard.consecutive_failures, 0);
        // A well-shaped assertion passes the core's presence/shape gate.
        let grant = guard
            .attempt(
                "photos",
                &lock,
                &UnlockProof::PlatformAssertion(vec![7u8; 64]),
                10,
            )
            .unwrap();
        assert_eq!(grant.valid_until, 130);
    }

    struct RejectingVerifier;
    impl PlatformAssertionVerifier for RejectingVerifier {
        fn verify_platform_assertion(&self, _app_id: &str, _assertion: &[u8]) -> bool {
            false
        }
    }

    #[test]
    fn biometric_shell_verifier_rejection_is_honored() {
        let lock = AppLock::biometric(120);
        let mut guard = UnlockGuard::new();
        // The core alone would accept this shape; the shell verifier's
        // rejection must win — the core does not fake verification.
        assert_eq!(
            guard.attempt_with_platform_verifier(
                "photos",
                &lock,
                &UnlockProof::PlatformAssertion(vec![7u8; 64]),
                &RejectingVerifier,
                10,
            ),
            Err(LockError::AssertionRejected)
        );
        assert_eq!(guard.consecutive_failures, 1);
    }
}
