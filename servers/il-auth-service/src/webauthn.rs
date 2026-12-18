//! WebAuthn assertion verification (P-3, account-login half).
//!
//! This module is the verification core for passkey sign-in: given a
//! stored credential (COSE public key + last observed sign count), it
//! verifies one ES256 (P-256 ECDSA, SHA-256) assertion as produced by a
//! WebAuthn authenticator for a `webauthn.get` ceremony:
//!
//! - `clientDataJSON` parses, its `type` is `webauthn.get`, its
//!   `challenge` is the base64url of the expected challenge, and its
//!   `origin` equals the expected origin;
//! - `authenticatorData` is at least 37 bytes, its `rpIdHash` equals
//!   SHA-256 of the expected relying-party id, and the user-present (UP)
//!   flag is set;
//! - the presented sign count strictly increases over the stored count
//!   (a lower-or-equal count is the cloned-authenticator / replay signal,
//!   the same rule as `il_pass_core::passkey::update_sign_count`);
//! - the DER-encoded ECDSA signature verifies under the credential's
//!   P-256 public key over
//!   `authenticatorData || SHA-256(clientDataJSON)`.
//!
//! Registration ceremony (added 2026-11-27, P-3 completion slice):
//! [`verify_registration`] parses the attestation object (CBOR), checks
//! `clientDataJSON` (`webauthn.create`, challenge, origin), the
//! authenticator data's rpIdHash / UP / AT flags, extracts the credential
//! id + COSE public key + initial sign count, and returns a
//! [`RegisteredCredential`]. Only attestation format `none` is accepted:
//! with `none` there is no attestation statement to verify, by the
//! format's own definition. Every other format (`packed`, `tpm`,
//! `fido-u2f`, …) is refused with
//! [`WebAuthnError::UnsupportedAttestationFormat`] rather than silently
//! trusted — support for those formats is named remaining work, not
//! faked. Credential storage/management and the login routes live in the
//! service layer (`il-auth-service` lib.rs), which persists the
//! [`StoredCredential`] this module produces, mirroring the vault-side
//! passkey item in `il-pass-core`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A WebAuthn credential as stored for an account: the credential id, the
/// COSE-encoded credential public key, and the last accepted sign count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredential {
    pub credential_id: Vec<u8>,
    /// COSE_Key bytes for an EC2 / ES256 / P-256 credential public key.
    pub public_key_cose: Vec<u8>,
    pub sign_count: u32,
}

/// Why an assertion was refused. Every check in the module docs maps to
/// one of these variants; nothing is refused silently.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebAuthnError {
    #[error("clientDataJSON is not valid JSON")]
    MalformedClientData,
    #[error("clientDataJSON type is not webauthn.get")]
    WrongCeremonyType,
    #[error("clientDataJSON challenge does not match the expected challenge")]
    ChallengeMismatch,
    #[error("clientDataJSON origin does not match the expected origin")]
    OriginMismatch,
    #[error("authenticatorData is too short or malformed")]
    MalformedAuthenticatorData,
    #[error("authenticatorData rpIdHash does not match the expected relying party")]
    RpIdMismatch,
    #[error("authenticatorData does not have the user-present (UP) flag set")]
    UserPresenceMissing,
    #[error(
        "sign count did not increase (stored {stored}, presented {presented}): \
         possible cloned authenticator or replayed assertion"
    )]
    SignCountNotIncreasing { stored: u32, presented: u32 },
    #[error("stored credential public key is not a well-formed COSE ES256/P-256 key")]
    MalformedPublicKey,
    #[error("assertion signature is not well-formed DER ECDSA")]
    MalformedSignature,
    #[error("assertion signature does not verify")]
    InvalidSignature,
    #[error("attestation object is malformed")]
    MalformedAttestation,
    #[error("attestation format {0:?} is not supported (only \"none\" is accepted)")]
    UnsupportedAttestationFormat(String),
    #[error("authenticator data carries no attested credential data (AT flag clear)")]
    MissingAttestedCredentialData,
}

/// A credential produced by a successful registration ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredCredential {
    pub credential: StoredCredential,
    /// The authenticator's AAGUID (16 bytes) as attested.
    pub aaguid: Vec<u8>,
}

pub type Result<T> = std::result::Result<T, WebAuthnError>;

// ---------------------------------------------------------------------------
// Minimal CBOR reader — only what a COSE_Key needs (maps, ints, strings,
// byte strings, arrays). Indefinite-length items are refused.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Cbor {
    UInt(u64),
    NegInt(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
}

fn cbor_argument(bytes: &[u8], pos: &mut usize, info: u8) -> Result<u64> {
    let read = |n: usize, pos: &mut usize| -> Result<u64> {
        let mut v: u64 = 0;
        for _ in 0..n {
            let b = *bytes.get(*pos).ok_or(WebAuthnError::MalformedPublicKey)?;
            *pos += 1;
            v = (v << 8) | u64::from(b);
        }
        Ok(v)
    };
    match info {
        0..=23 => Ok(u64::from(info)),
        24 => read(1, pos),
        25 => read(2, pos),
        26 => read(4, pos),
        27 => read(8, pos),
        _ => Err(WebAuthnError::MalformedPublicKey),
    }
}

fn parse_cbor(bytes: &[u8], pos: &mut usize) -> Result<Cbor> {
    let first = *bytes.get(*pos).ok_or(WebAuthnError::MalformedPublicKey)?;
    *pos += 1;
    let (major, info) = (first >> 5, first & 0x1f);
    let arg = cbor_argument(bytes, pos, info)?;
    match major {
        0 => Ok(Cbor::UInt(arg)),
        1 => Ok(Cbor::NegInt(-1 - i64::try_from(arg).map_err(|_| WebAuthnError::MalformedPublicKey)?)),
        2 | 3 => {
            let len = usize::try_from(arg).map_err(|_| WebAuthnError::MalformedPublicKey)?;
            let end = pos.checked_add(len).ok_or(WebAuthnError::MalformedPublicKey)?;
            let slice = bytes.get(*pos..end).ok_or(WebAuthnError::MalformedPublicKey)?;
            *pos = end;
            if major == 2 {
                Ok(Cbor::Bytes(slice.to_vec()))
            } else {
                Ok(Cbor::Text(
                    String::from_utf8(slice.to_vec()).map_err(|_| WebAuthnError::MalformedPublicKey)?,
                ))
            }
        }
        4 => {
            let mut items = Vec::new();
            for _ in 0..arg {
                items.push(parse_cbor(bytes, pos)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            let mut pairs = Vec::new();
            for _ in 0..arg {
                let k = parse_cbor(bytes, pos)?;
                let v = parse_cbor(bytes, pos)?;
                pairs.push((k, v));
            }
            Ok(Cbor::Map(pairs))
        }
        _ => Err(WebAuthnError::MalformedPublicKey),
    }
}

fn cose_int(map: &[(Cbor, Cbor)], key: i64) -> Option<i64> {
    map.iter().find_map(|(k, v)| match (k, v) {
        (Cbor::UInt(u), Cbor::UInt(x)) if i64::try_from(*u).ok() == Some(key) => {
            i64::try_from(*x).ok()
        }
        (Cbor::UInt(u), Cbor::NegInt(x)) if i64::try_from(*u).ok() == Some(key) => Some(*x),
        (Cbor::NegInt(u), Cbor::UInt(x)) if *u == key => i64::try_from(*x).ok(),
        (Cbor::NegInt(u), Cbor::NegInt(x)) if *u == key => Some(*x),
        _ => None,
    })
}

fn cose_bytes(map: &[(Cbor, Cbor)], key: i64) -> Option<Vec<u8>> {
    map.iter().find_map(|(k, v)| match (k, v) {
        (Cbor::NegInt(u), Cbor::Bytes(b)) if *u == key => Some(b.clone()),
        (Cbor::UInt(u), Cbor::Bytes(b)) if i64::try_from(*u).ok() == Some(key) => Some(b.clone()),
        _ => None,
    })
}

/// Extract the P-256 verifying key from a COSE credential public key.
/// Requires kty EC2 (2), alg ES256 (-7), curve P-256 (1), and 32-byte
/// x / y coordinates at keys -2 / -3.
fn verifying_key_from_cose(cose: &[u8]) -> Result<VerifyingKey> {
    let mut pos = 0;
    let parsed = parse_cbor(cose, &mut pos)?;
    let Cbor::Map(map) = parsed else {
        return Err(WebAuthnError::MalformedPublicKey);
    };
    if cose_int(&map, 1) != Some(2) // kty: EC2
        || cose_int(&map, 3) != Some(-7) // alg: ES256
        || cose_int(&map, -1) != Some(1)
    // crv: P-256
    {
        return Err(WebAuthnError::MalformedPublicKey);
    }
    let x = cose_bytes(&map, -2).ok_or(WebAuthnError::MalformedPublicKey)?;
    let y = cose_bytes(&map, -3).ok_or(WebAuthnError::MalformedPublicKey)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(WebAuthnError::MalformedPublicKey);
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| WebAuthnError::MalformedPublicKey)
}

// ---------------------------------------------------------------------------
// DER ECDSA signature -> fixed (r || s) form p256 verifies
// ---------------------------------------------------------------------------

fn der_read_length(bytes: &[u8], pos: &mut usize) -> Result<usize> {
    let first = *bytes.get(*pos).ok_or(WebAuthnError::MalformedSignature)?;
    *pos += 1;
    if first < 0x80 {
        return Ok(usize::from(first));
    }
    if first == 0x81 {
        let b = *bytes.get(*pos).ok_or(WebAuthnError::MalformedSignature)?;
        *pos += 1;
        return Ok(usize::from(b));
    }
    Err(WebAuthnError::MalformedSignature)
}

fn der_read_integer<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if bytes.get(*pos) != Some(&0x02) {
        return Err(WebAuthnError::MalformedSignature);
    }
    *pos += 1;
    let len = der_read_length(bytes, pos)?;
    let end = pos.checked_add(len).ok_or(WebAuthnError::MalformedSignature)?;
    let value = bytes.get(*pos..end).ok_or(WebAuthnError::MalformedSignature)?;
    *pos = end;
    Ok(value)
}

fn der_to_fixed(der: &[u8]) -> Result<Signature> {
    let mut pos = 0;
    if der.get(pos) != Some(&0x30) {
        return Err(WebAuthnError::MalformedSignature);
    }
    pos += 1;
    let _seq_len = der_read_length(der, &mut pos)?;
    let r_raw = der_read_integer(der, &mut pos)?;
    let s_raw = der_read_integer(der, &mut pos)?;
    let mut fixed = [0u8; 64];
    let (r_slot, s_slot) = fixed.split_at_mut(32);
    for (raw, slot) in [(r_raw, r_slot), (s_raw, s_slot)] {
        // Strip the DER sign-padding zero(s); the value must fit 32 bytes.
        let stripped: &[u8] = {
            let mut s = raw;
            while s.len() > 1 && s[0] == 0 {
                s = &s[1..];
            }
            s
        };
        if stripped.len() > 32 {
            return Err(WebAuthnError::MalformedSignature);
        }
        slot[32 - stripped.len()..].copy_from_slice(stripped);
    }
    Signature::try_from(fixed.as_slice()).map_err(|_| WebAuthnError::MalformedSignature)
}

// ---------------------------------------------------------------------------
// Registration ceremony
// ---------------------------------------------------------------------------

fn cbor_text_key<'a>(map: &'a [(Cbor, Cbor)], key: &str) -> Option<&'a Cbor> {
    map.iter().find_map(|(k, v)| match k {
        Cbor::Text(t) if t == key => Some(v),
        _ => None,
    })
}

fn check_client_data(
    client_data_json: &[u8],
    expected_type: &str,
    expected_origin: &str,
    expected_challenge: &[u8],
) -> Result<()> {
    let client_data: serde_json::Value =
        serde_json::from_slice(client_data_json).map_err(|_| WebAuthnError::MalformedClientData)?;
    if client_data["type"].as_str() != Some(expected_type) {
        return Err(WebAuthnError::WrongCeremonyType);
    }
    if client_data["challenge"].as_str() != Some(B64URL.encode(expected_challenge).as_str()) {
        return Err(WebAuthnError::ChallengeMismatch);
    }
    if client_data["origin"].as_str() != Some(expected_origin) {
        return Err(WebAuthnError::OriginMismatch);
    }
    Ok(())
}

/// Verify one WebAuthn registration ceremony (`webauthn.create`) with
/// attestation format `none` and return the credential to store.
///
/// Checks: clientData type/challenge/origin; attestation object is a
/// CBOR map with `fmt`/`attStmt`/`authData`; `fmt` is exactly `none` and
/// its attStmt is the empty map the format requires; authenticator data
/// rpIdHash matches, UP is set, AT is set; the attested credential data
/// (AAGUID, credential id, COSE key) parses and the COSE key is a valid
/// ES256/P-256 key under the same rules assertion verification uses.
pub fn verify_registration(
    rp_id: &str,
    expected_origin: &str,
    expected_challenge: &[u8],
    attestation_object: &[u8],
    client_data_json: &[u8],
) -> Result<RegisteredCredential> {
    check_client_data(client_data_json, "webauthn.create", expected_origin, expected_challenge)?;

    let mut pos = 0;
    let parsed = parse_cbor(attestation_object, &mut pos)
        .map_err(|_| WebAuthnError::MalformedAttestation)?;
    let Cbor::Map(map) = parsed else {
        return Err(WebAuthnError::MalformedAttestation);
    };
    let fmt = match cbor_text_key(&map, "fmt") {
        Some(Cbor::Text(s)) => s.clone(),
        _ => return Err(WebAuthnError::MalformedAttestation),
    };
    if fmt != "none" {
        return Err(WebAuthnError::UnsupportedAttestationFormat(fmt));
    }
    match cbor_text_key(&map, "attStmt") {
        Some(Cbor::Map(pairs)) if pairs.is_empty() => {}
        _ => return Err(WebAuthnError::MalformedAttestation),
    }
    let auth_data = match cbor_text_key(&map, "authData") {
        Some(Cbor::Bytes(b)) => b.clone(),
        _ => return Err(WebAuthnError::MalformedAttestation),
    };

    // authenticatorData: rpIdHash(32) || flags(1) || signCount(4) ||
    // AAGUID(16) || credIdLen(2) || credId || credentialPublicKey(CBOR)
    if auth_data.len() < 55 {
        return Err(WebAuthnError::MalformedAuthenticatorData);
    }
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    if auth_data[..32] != rp_hash[..] {
        return Err(WebAuthnError::RpIdMismatch);
    }
    let flags = auth_data[32];
    if flags & 0x01 == 0 {
        return Err(WebAuthnError::UserPresenceMissing);
    }
    if flags & 0x40 == 0 {
        return Err(WebAuthnError::MissingAttestedCredentialData);
    }
    let sign_count = u32::from_be_bytes(auth_data[33..37].try_into().expect("checked length"));
    let aaguid = auth_data[37..53].to_vec();
    let cred_len = u16::from_be_bytes(auth_data[53..55].try_into().expect("checked length")) as usize;
    let cred_end = 55usize.checked_add(cred_len).ok_or(WebAuthnError::MalformedAuthenticatorData)?;
    let credential_id = auth_data
        .get(55..cred_end)
        .ok_or(WebAuthnError::MalformedAuthenticatorData)?
        .to_vec();
    let cose = auth_data
        .get(cred_end..)
        .filter(|s| !s.is_empty())
        .ok_or(WebAuthnError::MalformedAuthenticatorData)?;
    // The COSE key must be a well-formed ES256/P-256 key — same gate as
    // assertion verification, so a registered credential is always one
    // an assertion can later be verified against.
    verifying_key_from_cose(cose)?;
    Ok(RegisteredCredential {
        credential: StoredCredential {
            credential_id,
            public_key_cose: cose.to_vec(),
            sign_count,
        },
        aaguid,
    })
}

// ---------------------------------------------------------------------------
// Assertion verification
// ---------------------------------------------------------------------------

/// Verify one WebAuthn assertion against a stored credential.
///
/// On success returns the presented sign count, which the caller must
/// persist as the credential's new stored count (for a vault passkey
/// item, `il_pass_core::passkey::update_sign_count` applies the same
/// monotonicity rule client-side). Nothing is mutated here.
pub fn verify_assertion(
    credential: &StoredCredential,
    rp_id: &str,
    expected_origin: &str,
    expected_challenge: &[u8],
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature_der: &[u8],
) -> Result<u32> {
    // clientDataJSON: ceremony type, challenge, origin.
    check_client_data(client_data_json, "webauthn.get", expected_origin, expected_challenge)?;

    // authenticatorData: rpIdHash || flags || signCount || …
    if authenticator_data.len() < 37 {
        return Err(WebAuthnError::MalformedAuthenticatorData);
    }
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    if authenticator_data[..32] != rp_hash[..] {
        return Err(WebAuthnError::RpIdMismatch);
    }
    let flags = authenticator_data[32];
    if flags & 0x01 == 0 {
        return Err(WebAuthnError::UserPresenceMissing);
    }
    let presented_count = u32::from_be_bytes(
        authenticator_data[33..37].try_into().expect("4-byte slice checked by length above"),
    );
    if presented_count <= credential.sign_count {
        return Err(WebAuthnError::SignCountNotIncreasing {
            stored: credential.sign_count,
            presented: presented_count,
        });
    }

    // Signature over authenticatorData || SHA-256(clientDataJSON).
    let client_hash = Sha256::digest(client_data_json);
    let mut signed = Vec::with_capacity(authenticator_data.len() + client_hash.len());
    signed.extend_from_slice(authenticator_data);
    signed.extend_from_slice(&client_hash);
    let key = verifying_key_from_cose(&credential.public_key_cose)?;
    let signature = der_to_fixed(signature_der)?;
    key.verify(&signed, &signature).map_err(|_| WebAuthnError::InvalidSignature)?;
    Ok(presented_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use p256::elliptic_curve::rand_core::OsRng;

    const RP_ID: &str = "example.invalid";
    const ORIGIN: &str = "https://example.invalid";
    const CHALLENGE: &[u8] = b"test-challenge-0123456789abcdef";

    struct Fixture {
        credential: StoredCredential,
        signing_key: SigningKey,
    }

    fn cose_es256(x: &[u8], y: &[u8]) -> Vec<u8> {
        // Hand-encoded CBOR map(5): {1: 2, 3: -7, -1: 1, -2: x, -3: y}
        let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        out.extend_from_slice(x);
        out.extend_from_slice(&[0x22, 0x58, 0x20]);
        out.extend_from_slice(y);
        out
    }

    fn fixture(stored_count: u32) -> Fixture {
        let signing_key = SigningKey::random(&mut OsRng);
        let point = signing_key.verifying_key().to_encoded_point(false);
        let cose = cose_es256(
            point.x().expect("uncompressed x"),
            point.y().expect("uncompressed y"),
        );
        Fixture {
            credential: StoredCredential {
                credential_id: b"credential-id-1".to_vec(),
                public_key_cose: cose,
                sign_count: stored_count,
            },
            signing_key,
        }
    }

    fn auth_data(rp_id: &str, flags: u8, count: u32) -> Vec<u8> {
        let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&count.to_be_bytes());
        out
    }

    fn client_data(challenge: &[u8]) -> Vec<u8> {
        serde_json::json!({
            "type": "webauthn.get",
            "challenge": B64URL.encode(challenge),
            "origin": ORIGIN,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn der_integer(raw: &[u8]) -> Vec<u8> {
        let mut v = raw;
        while v.len() > 1 && v[0] == 0 {
            v = &v[1..];
        }
        let mut out = vec![0x02];
        let needs_pad = v.first().is_some_and(|b| b & 0x80 != 0);
        out.push((v.len() + usize::from(needs_pad)) as u8);
        if needs_pad {
            out.push(0);
        }
        out.extend_from_slice(v);
        out
    }

    fn to_der(sig: &Signature) -> Vec<u8> {
        let bytes = sig.to_bytes();
        let mut body = der_integer(&bytes[..32]);
        body.extend_from_slice(&der_integer(&bytes[32..]));
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out
    }

    /// Build a fully valid assertion for `count`, returning
    /// (authenticator_data, client_data_json, signature_der).
    fn assertion(fx: &Fixture, count: u32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let ad = auth_data(RP_ID, 0x05, count); // UP | UV
        let cd = client_data(CHALLENGE);
        let mut signed = ad.clone();
        signed.extend_from_slice(&Sha256::digest(&cd));
        let sig: Signature = fx.signing_key.sign(&signed);
        (ad, cd, to_der(&sig))
    }

    #[test]
    fn valid_assertion_verifies_and_returns_new_count() {
        let fx = fixture(5);
        let (ad, cd, sig) = assertion(&fx, 6);
        let new_count =
            verify_assertion(&fx.credential, RP_ID, ORIGIN, CHALLENGE, &ad, &cd, &sig).unwrap();
        assert_eq!(new_count, 6);
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let fx = fixture(5);
        let (ad, cd, mut sig) = assertion(&fx, 6);
        // Flip a bit inside the s integer (near the end of the DER blob).
        let n = sig.len();
        sig[n - 2] ^= 0x01;
        match verify_assertion(&fx.credential, RP_ID, ORIGIN, CHALLENGE, &ad, &cd, &sig) {
            Err(WebAuthnError::InvalidSignature) | Err(WebAuthnError::MalformedSignature) => {}
            other => panic!("expected signature rejection, got {other:?}"),
        }
        // A signature over different data also fails the real check.
        let (ad2, cd2, _) = assertion(&fx, 7);
        let mut signed_other = ad2.clone();
        signed_other.extend_from_slice(&Sha256::digest(&cd2));
        let other_sig: Signature = fx.signing_key.sign(&signed_other);
        assert_eq!(
            verify_assertion(&fx.credential, RP_ID, ORIGIN, CHALLENGE, &ad, &cd, &to_der(&other_sig)),
            Err(WebAuthnError::InvalidSignature)
        );
    }

    #[test]
    fn wrong_rp_id_is_rejected() {
        let fx = fixture(5);
        let (ad, cd, sig) = assertion(&fx, 6);
        assert_eq!(
            verify_assertion(&fx.credential, "evil.invalid", ORIGIN, CHALLENGE, &ad, &cd, &sig),
            Err(WebAuthnError::RpIdMismatch)
        );
    }

    #[test]
    fn replayed_sign_count_is_rejected() {
        let fx = fixture(6);
        // The authenticator presents the count already stored: replay/clone.
        let (ad, cd, sig) = assertion(&fx, 6);
        assert_eq!(
            verify_assertion(&fx.credential, RP_ID, ORIGIN, CHALLENGE, &ad, &cd, &sig),
            Err(WebAuthnError::SignCountNotIncreasing { stored: 6, presented: 6 })
        );
        // A lower count is likewise refused.
        let fx2 = fixture(6);
        let (ad, cd, sig) = assertion(&fx2, 2);
        assert!(matches!(
            verify_assertion(&fx2.credential, RP_ID, ORIGIN, CHALLENGE, &ad, &cd, &sig),
            Err(WebAuthnError::SignCountNotIncreasing { .. })
        ));
    }

    // -- registration ceremony -------------------------------------------

    fn cbor_header(major: u8, len: usize) -> Vec<u8> {
        let m = major << 5;
        if len < 24 {
            vec![m | len as u8]
        } else if len < 256 {
            vec![m | 24, len as u8]
        } else {
            vec![m | 25, (len >> 8) as u8, len as u8]
        }
    }
    fn cbor_text(s: &str) -> Vec<u8> {
        let mut out = cbor_header(3, s.len());
        out.extend_from_slice(s.as_bytes());
        out
    }
    fn cbor_bytes(b: &[u8]) -> Vec<u8> {
        let mut out = cbor_header(2, b.len());
        out.extend_from_slice(b);
        out
    }

    fn client_data_create(challenge: &[u8]) -> Vec<u8> {
        serde_json::json!({
            "type": "webauthn.create",
            "challenge": B64URL.encode(challenge),
            "origin": ORIGIN,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn registration_auth_data(fx: &Fixture, flags: u8) -> Vec<u8> {
        let mut out = Sha256::digest(RP_ID.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&0u32.to_be_bytes()); // initial sign count
        out.extend_from_slice(&[7u8; 16]); // AAGUID
        out.extend_from_slice(&(fx.credential.credential_id.len() as u16).to_be_bytes());
        out.extend_from_slice(&fx.credential.credential_id);
        out.extend_from_slice(&fx.credential.public_key_cose);
        out
    }

    fn attestation_object(fmt: &str, auth_data: &[u8]) -> Vec<u8> {
        let mut out = vec![0xa3];
        out.extend_from_slice(&cbor_text("fmt"));
        out.extend_from_slice(&cbor_text(fmt));
        out.extend_from_slice(&cbor_text("attStmt"));
        out.push(0xa0);
        out.extend_from_slice(&cbor_text("authData"));
        out.extend_from_slice(&cbor_bytes(auth_data));
        out
    }

    #[test]
    fn valid_registration_returns_storable_credential() {
        let fx = fixture(0);
        let auth_data = registration_auth_data(&fx, 0x41); // UP | AT
        let att = attestation_object("none", &auth_data);
        let cd = client_data_create(CHALLENGE);
        let reg = verify_registration(RP_ID, ORIGIN, CHALLENGE, &att, &cd).unwrap();
        assert_eq!(reg.credential.credential_id, fx.credential.credential_id);
        assert_eq!(reg.credential.public_key_cose, fx.credential.public_key_cose);
        assert_eq!(reg.credential.sign_count, 0);
        assert_eq!(reg.aaguid, vec![7u8; 16]);
        // And the registered credential verifies a later assertion.
        let fx2 = Fixture { credential: reg.credential.clone(), signing_key: SigningKey::random(&mut OsRng) };
        let _ = fx2; // key continuity is covered by the HTTP flow test
        let (ad, cd2, sig) = assertion(&fx, 1);
        assert_eq!(
            verify_assertion(&reg.credential, RP_ID, ORIGIN, CHALLENGE, &ad, &cd2, &sig).unwrap(),
            1
        );
    }

    #[test]
    fn registration_rejects_non_none_format_and_missing_at() {
        let fx = fixture(0);
        let auth_data = registration_auth_data(&fx, 0x41);
        let att = attestation_object("packed", &auth_data);
        let cd = client_data_create(CHALLENGE);
        assert!(matches!(
            verify_registration(RP_ID, ORIGIN, CHALLENGE, &att, &cd),
            Err(WebAuthnError::UnsupportedAttestationFormat(_))
        ));
        // AT flag clear: no attested credential data to store.
        let auth_data = registration_auth_data(&fx, 0x01);
        let att = attestation_object("none", &auth_data);
        assert_eq!(
            verify_registration(RP_ID, ORIGIN, CHALLENGE, &att, &cd),
            Err(WebAuthnError::MissingAttestedCredentialData)
        );
    }

    #[test]
    fn registration_rejects_wrong_challenge_and_rp() {
        let fx = fixture(0);
        let auth_data = registration_auth_data(&fx, 0x41);
        let att = attestation_object("none", &auth_data);
        let cd = client_data_create(CHALLENGE);
        assert_eq!(
            verify_registration(RP_ID, ORIGIN, b"other-challenge", &att, &cd),
            Err(WebAuthnError::ChallengeMismatch)
        );
        assert_eq!(
            verify_registration("evil.invalid", ORIGIN, CHALLENGE, &att, &cd),
            Err(WebAuthnError::RpIdMismatch)
        );
        // An assertion clientData (webauthn.get) is not a registration.
        let (_, get_cd, _) = assertion(&fx, 1);
        assert_eq!(
            verify_registration(RP_ID, ORIGIN, CHALLENGE, &att, &get_cd),
            Err(WebAuthnError::WrongCeremonyType)
        );
    }

    #[test]
    fn missing_user_presence_and_wrong_challenge_are_rejected() {
        let fx = fixture(5);
        // UP flag clear, validly signed.
        let ad = auth_data(RP_ID, 0x04, 6);
        let cd = client_data(CHALLENGE);
        let mut signed = ad.clone();
        signed.extend_from_slice(&Sha256::digest(&cd));
        let sig: Signature = fx.signing_key.sign(&signed);
        assert_eq!(
            verify_assertion(&fx.credential, RP_ID, ORIGIN, CHALLENGE, &ad, &cd, &to_der(&sig)),
            Err(WebAuthnError::UserPresenceMissing)
        );
        // Challenge the server never issued.
        let (ad, cd, sig) = assertion(&fx, 6);
        assert_eq!(
            verify_assertion(&fx.credential, RP_ID, ORIGIN, b"other-challenge", &ad, &cd, &sig),
            Err(WebAuthnError::ChallengeMismatch)
        );
    }
}
