//! P-3 live exercise: registration ceremony + passkey login routes over
//! real HTTP against a running il-auth-service. A software authenticator
//! (p256 key, hand-encoded CBOR/COSE) registers with attestation format
//! "none", then signs in with an assertion — no password on the login
//! leg — and the replayed assertion is refused by sign-count monotonicity.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use il_auth_service::AuthConfig;
use il_crypto::KdfParams;
use il_identity::SuiteKeys;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::elliptic_curve::rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

fn start_auth() -> (String, PathBuf, AuthConfig) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!("il-auth-webauthn-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&store_path);
    let config = AuthConfig { issuer: format!("http://{addr}"), jwt_secret: "webauthn-flow-secret".into() };
    let (p, c) = (store_path.clone(), config.clone());
    std::thread::spawn(move || il_auth_service::serve(listener, &p, c));
    (addr, store_path, config)
}

fn request(addr: &str, method: &str, path: &str, token: Option<&str>, body: Option<&Value>) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", body_str.len());
    if let Some(t) = token { req.push_str(&format!("Authorization: Bearer {t}\r\n")); }
    req.push_str("\r\n");
    req.push_str(&body_str);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    (status, serde_json::from_str(body_text).unwrap_or(Value::Null))
}

// --- software authenticator -------------------------------------------------

fn cose_es256(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    out.extend_from_slice(x);
    out.extend_from_slice(&[0x22, 0x58, 0x20]);
    out.extend_from_slice(y);
    out
}
fn cbor_header(major: u8, len: usize) -> Vec<u8> {
    let m = major << 5;
    if len < 24 { vec![m | len as u8] } else if len < 256 { vec![m | 24, len as u8] } else { vec![m | 25, (len >> 8) as u8, len as u8] }
}
fn cbor_text(s: &str) -> Vec<u8> { let mut o = cbor_header(3, s.len()); o.extend_from_slice(s.as_bytes()); o }
fn cbor_bytes(b: &[u8]) -> Vec<u8> { let mut o = cbor_header(2, b.len()); o.extend_from_slice(b); o }
fn der_integer(raw: &[u8]) -> Vec<u8> {
    let mut v = raw;
    while v.len() > 1 && v[0] == 0 { v = &v[1..]; }
    let pad = v.first().is_some_and(|b| b & 0x80 != 0);
    let mut out = vec![0x02, (v.len() + usize::from(pad)) as u8];
    if pad { out.push(0); }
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

#[test]
fn register_then_passkey_login_over_http() {
    let (addr, store_path, config) = start_auth();
    let rp_id = "127.0.0.1"; // host of the issuer URL
    let origin = config.issuer.clone();

    let (suite_keys, enrollment) = SuiteKeys::enroll_suite("correct horse battery staple", KdfParams::reduced()).unwrap();
    let (status, _) = request(&addr, "POST", "/api/v1/identities/register", None, Some(&json!({
        "email": "owner@example.invalid", "display_name": "Owner", "enrollment": enrollment.identity })));
    assert_eq!(status, 201);
    let (status, login) = request(&addr, "POST", "/api/v1/identities/login", None, Some(&json!({
        "email": "owner@example.invalid", "auth_token": suite_keys.identity_auth_token_b64() })));
    assert_eq!(status, 200);
    let session = login["session_token"].as_str().unwrap().to_string();

    // Software authenticator key.
    let signing_key = SigningKey::random(&mut OsRng);
    let point = signing_key.verifying_key().to_encoded_point(false);
    let cose = cose_es256(point.x().unwrap(), point.y().unwrap());
    let credential_id = b"flow-credential-1".to_vec();

    // Registration: begin -> ceremony -> complete.
    let (status, begin) = request(&addr, "POST", "/api/v1/identities/webauthn/register/begin", Some(&session), Some(&json!({})));
    assert_eq!(status, 200);
    let reg_challenge = B64URL.decode(begin["challenge"].as_str().unwrap()).unwrap();
    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(0x41); // UP | AT
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[3u8; 16]);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&cose);
    let mut att = vec![0xa3];
    att.extend_from_slice(&cbor_text("fmt")); att.extend_from_slice(&cbor_text("none"));
    att.extend_from_slice(&cbor_text("attStmt")); att.push(0xa0);
    att.extend_from_slice(&cbor_text("authData")); att.extend_from_slice(&cbor_bytes(&auth_data));
    let create_cd = serde_json::json!({ "type": "webauthn.create", "challenge": B64URL.encode(&reg_challenge), "origin": origin, "crossOrigin": false }).to_string();
    let (status, reg) = request(&addr, "POST", "/api/v1/identities/webauthn/register/complete", Some(&session), Some(&json!({
        "challenge_id": begin["challenge_id"], "attestation_object": B64URL.encode(&att), "client_data_json": B64URL.encode(create_cd.as_bytes()) })));
    assert_eq!(status, 201, "register complete: {reg}");
    assert_eq!(reg["credential_id"], B64URL.encode(&credential_id));

    // Passkey login: begin -> assertion -> complete (no password).
    let do_login = |addr: &str, count: u32| -> (u16, Value) {
        let (status, begin) = request(addr, "POST", "/api/v1/identities/login/webauthn/begin", None, Some(&json!({ "email": "owner@example.invalid" })));
        assert_eq!(status, 200);
        let challenge = B64URL.decode(begin["challenge"].as_str().unwrap()).unwrap();
        let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
        ad.push(0x05);
        ad.extend_from_slice(&count.to_be_bytes());
        let cd = serde_json::json!({ "type": "webauthn.get", "challenge": B64URL.encode(&challenge), "origin": origin, "crossOrigin": false }).to_string();
        let mut signed = ad.clone();
        signed.extend_from_slice(&Sha256::digest(cd.as_bytes()));
        let sig: Signature = signing_key.sign(&signed);
        request(addr, "POST", "/api/v1/identities/login/webauthn/complete", None, Some(&json!({
            "email": "owner@example.invalid", "challenge_id": begin["challenge_id"],
            "credential_id": B64URL.encode(&credential_id), "authenticator_data": B64URL.encode(&ad),
            "client_data_json": B64URL.encode(cd.as_bytes()), "signature": B64URL.encode(to_der(&sig)) })))
    };
    let (status, login2) = do_login(&addr, 1);
    assert_eq!(status, 200, "passkey login: {login2}");
    let token2 = login2["session_token"].as_str().unwrap().to_string();
    let (status, info) = request(&addr, "GET", "/api/v1/session", Some(&token2), None);
    assert_eq!(status, 200);
    assert_eq!(info["email"], "owner@example.invalid");

    // Replayed count (same authenticator count again) is refused.
    let (status, _) = do_login(&addr, 1);
    assert_eq!(status, 401);
    // A fresh count succeeds — the stored count moved.
    let (status, _) = do_login(&addr, 2);
    assert_eq!(status, 200);

    // Unknown email gets no challenge.
    let (status, _) = request(&addr, "POST", "/api/v1/identities/login/webauthn/begin", None, Some(&json!({ "email": "nobody@example.invalid" })));
    assert_eq!(status, 401);

    let _ = std::fs::remove_file(&store_path);
}
