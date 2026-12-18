//! End-to-end exercise of the Interstitium Authenticator sync API over
//! real HTTP: the real `il-authenticator-core` blobs behind the real
//! service on a real TCP socket, with the store on disk. Blobs are real
//! core ciphertext throughout — the service must round-trip them
//! byte-identically without ever decrypting (it holds no key; the test
//! proves the point by opening the synced blob client-side with the
//! core after the round trip).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_authenticator_core::{AuthenticatorItem, StoreKey};
use il_authenticator_service::{AuthenticatorConfig, ServiceAuth, MAX_BLOB_BYTES};
use il_crypto::KdfParams;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-authenticator-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = AuthenticatorConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        il_authenticator_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body_text)
}

fn jrequest(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let bytes = body.map(|b| b.to_string().into_bytes());
    let (status, text) = request(addr, method, path, token, bytes.as_deref(), &[]);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn enroll_device(addr: &str, token: &str, name: &str) -> String {
    let (status, body) = jrequest(
        addr,
        "POST",
        "/api/v1/devices",
        Some(token),
        Some(&json!({ "name": name })),
    );
    assert_eq!(status, 201, "enroll device {name}: {body}");
    assert_eq!(body["name"], name);
    assert_eq!(body["revoked"], false);
    assert!(body["last_sync_at"].is_null());
    assert!(body["enrolled_at"].as_i64().unwrap() > 0);
    body["id"].as_str().unwrap().to_string()
}

/// A real core enrollment + two real encrypted blobs (v1 items, then an
/// extended item list) for one authenticator password.
fn real_blobs() -> (il_authenticator_core::Enrollment, String, String, Vec<AuthenticatorItem>) {
    let (store, enrollment) =
        StoreKey::enroll("authenticator password", KdfParams::reduced()).unwrap();
    let items_v1 = vec![
        AuthenticatorItem::new_totp(
            "Example Corp",
            "enmanuel@example.invalid",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )
        .unwrap(),
    ];
    let mut items_v2 = items_v1.clone();
    items_v2.push(
        AuthenticatorItem::new_hotp("Bank", "checking", "JBSWY3DPEHPK3PXP", 42).unwrap(),
    );
    (
        enrollment,
        store.export_blob_b64(&items_v1).unwrap(),
        store.export_blob_b64(&items_v2).unwrap(),
        items_v2,
    )
}

#[test]
fn blob_put_get_round_trip_and_version_conflict_retry() {
    let (addr, _store) = start_server();
    let (enrollment, blob_v1, blob_v2, items_v2) = real_blobs();

    // Health + identity; unauthenticated API access is refused (401).
    let (status, body) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["product"], "Interstitium Authenticator");
    let (status, body) = jrequest(&addr, "GET", "/api/v1/blob", None, None);
    assert_eq!(status, 401);
    assert_eq!(body["code"], "unauthorized");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/blob", Some("bogus"), None);
    assert_eq!(status, 401);

    // No blob yet: 404, typed.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/blob", Some(OWNER), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "blob_not_found");

    let phone = enroll_device(&addr, OWNER, "phone");
    let desktop = enroll_device(&addr, OWNER, "desktop");

    // First write (expected version 0) creates version 1.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": blob_v1, "device_id": phone, "expected_version": 0 })),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["version"], 1);

    // Round trip is byte-identical — string AND decoded bytes.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/blob", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["blob"], blob_v1);
    assert_eq!(body["version"], 1);
    assert_eq!(
        B64.decode(body["blob"].as_str().unwrap()).unwrap(),
        B64.decode(&blob_v1).unwrap()
    );
    assert_eq!(body["updated_by_device"], phone);

    // The sync write stamped the phone's last_sync_at, not the desktop's.
    let (status, devices) = jrequest(&addr, "GET", "/api/v1/devices", Some(OWNER), None);
    assert_eq!(status, 200);
    let devices = devices.as_array().unwrap();
    assert_eq!(devices.len(), 2);
    let phone_row = devices.iter().find(|d| d["id"] == phone).unwrap();
    assert!(phone_row["last_sync_at"].as_i64().unwrap() > 0);
    let desktop_row = devices.iter().find(|d| d["id"] == desktop).unwrap();
    assert!(desktop_row["last_sync_at"].is_null());

    // A second device writing from the stale version 0 is a 409 carrying
    // the current version — never a silent clobber.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": blob_v2, "device_id": desktop, "expected_version": 0 })),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "version_conflict");
    assert_eq!(body["current_version"], 1);
    // The stored blob is still v1 after the refused write.
    let (_, body) = jrequest(&addr, "GET", "/api/v1/blob", Some(OWNER), None);
    assert_eq!(body["blob"], blob_v1);
    assert_eq!(body["version"], 1);

    // Retry with the fresh version succeeds and bumps the version.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": blob_v2, "device_id": desktop, "expected_version": 1 })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["version"], 2);
    let (_, body) = jrequest(&addr, "GET", "/api/v1/blob", Some(OWNER), None);
    assert_eq!(body["blob"], blob_v2);
    assert_eq!(body["version"], 2);
    assert_eq!(body["updated_by_device"], desktop);

    // If-Match header form: stale header conflicts, fresh header writes.
    let bytes = json!({ "blob": blob_v1, "device_id": phone }).to_string().into_bytes();
    let (status, text) = request(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&bytes),
        &[("If-Match", "1")],
    );
    assert_eq!(status, 409, "{text}");
    let (status, text) = request(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&bytes),
        &[("If-Match", "2")],
    );
    assert_eq!(status, 200, "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["version"], 3);

    // Client-side proof: a blob that transited the server still opens
    // with the core under the authenticator password + enrollment (the
    // key material only a client ever holds), yielding the item list.
    // Alice's account gives a clean single-write channel for this.
    let alice_device = enroll_device(&addr, ALICE, "alice-phone");
    let (status, _) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(ALICE),
        Some(&json!({ "blob": blob_v2, "device_id": alice_device, "expected_version": 0 })),
    );
    assert_eq!(status, 201);
    let (_, body) = jrequest(&addr, "GET", "/api/v1/blob", Some(ALICE), None);
    assert_eq!(body["blob"], blob_v2);
    let unlocked = StoreKey::unlock("authenticator password", &enrollment).unwrap();
    assert_eq!(unlocked.import_blob_b64(&blob_v2).unwrap(), items_v2);
}

#[test]
fn device_list_revoke_flow_and_revoked_write_refused() {
    let (addr, _store) = start_server();
    let (_e, blob_v1, _b2, _i) = real_blobs();
    let phone = enroll_device(&addr, OWNER, "phone");
    let tablet = enroll_device(&addr, OWNER, "tablet");

    let (status, devices) = jrequest(&addr, "GET", "/api/v1/devices", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(devices.as_array().unwrap().len(), 2);

    // Revoke the tablet; revocation is idempotent for the owner.
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/devices/{tablet}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["revoked"], true);
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/devices/{tablet}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (_, devices) = jrequest(&addr, "GET", "/api/v1/devices", Some(OWNER), None);
    let tablet_row = devices
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == tablet)
        .unwrap()
        .clone();
    assert_eq!(tablet_row["revoked"], true);

    // A revoked device's write is a 403; the blob is untouched.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": blob_v1, "device_id": tablet, "expected_version": 0 })),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "device_revoked");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/blob", Some(OWNER), None);
    assert_eq!(status, 404);

    // An unknown device id cannot write either (404), and revoking an
    // unknown device is a 404.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": blob_v1, "device_id": "no-such-device", "expected_version": 0 })),
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "device_not_found");
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        "/api/v1/devices/no-such-device",
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);

    // The surviving device still writes fine.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": blob_v1, "device_id": phone, "expected_version": 0 })),
    );
    assert_eq!(status, 201, "{body}");
}

#[test]
fn cross_account_isolation() {
    let (addr, _store) = start_server();
    let (_e, blob_v1, _b2, _i) = real_blobs();
    let owner_device = enroll_device(&addr, OWNER, "owner-phone");
    let (status, _) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": blob_v1, "device_id": owner_device, "expected_version": 0 })),
    );
    assert_eq!(status, 201);

    // Alice cannot see the owner's blob (404, not 403 — no existence
    // leak), has no devices, and cannot use or revoke the owner's
    // device id.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/blob", Some(ALICE), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "blob_not_found");
    let (status, devices) = jrequest(&addr, "GET", "/api/v1/devices", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(devices.as_array().unwrap().len(), 0);
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(ALICE),
        Some(&json!({ "blob": blob_v1, "device_id": owner_device, "expected_version": 0 })),
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "device_not_found");
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/devices/{owner_device}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 404);
    // And the owner's device is still live afterwards.
    let (_, devices) = jrequest(&addr, "GET", "/api/v1/devices", Some(OWNER), None);
    assert_eq!(devices[0]["revoked"], false);
}

#[test]
fn blob_validation_oversize_and_envelope_shape() {
    let (addr, _store) = start_server();
    let device = enroll_device(&addr, OWNER, "phone");

    // Not base64 at all: 400.
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": "!!!not-base64!!!", "device_id": device, "expected_version": 0 })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_blob_encoding");

    // Valid base64 but not the core envelope shape (too short to hold
    // nonce + ciphertext + tag): 400.
    let short = B64.encode(b"tiny");
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": short, "device_id": device, "expected_version": 0 })),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_blob_envelope");

    // Oversized: 413 with the typed code, before any envelope judgement.
    let oversized = B64.encode(vec![7u8; MAX_BLOB_BYTES + 1]);
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/blob",
        Some(OWNER),
        Some(&json!({ "blob": oversized, "device_id": device, "expected_version": 0 })),
    );
    assert_eq!(status, 413, "{body}");
    assert_eq!(body["code"], "blob_too_large");
    assert_eq!(body["actual_bytes"], MAX_BLOB_BYTES + 1);

    // None of the refused writes stored anything.
    let (status, _) = jrequest(&addr, "GET", "/api/v1/blob", Some(OWNER), None);
    assert_eq!(status, 404);
}

#[test]
fn enrollment_round_trip_is_opaque_and_isolated() {
    let (addr, _store) = start_server();
    let (enrollment, _b1, _b2, _i) = real_blobs();
    let enrollment_json = serde_json::to_value(&enrollment).unwrap();

    // Nothing stored yet.
    let (status, body) = jrequest(&addr, "GET", "/api/v1/enrollment", Some(OWNER), None);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "enrollment_not_found");

    let (status, _) = jrequest(
        &addr,
        "PUT",
        "/api/v1/enrollment",
        Some(OWNER),
        Some(&enrollment_json),
    );
    assert_eq!(status, 200);
    let (status, body) = jrequest(&addr, "GET", "/api/v1/enrollment", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["kdf_salt"], enrollment_json["kdf_salt"]);
    assert_eq!(
        body["protected_store_key"],
        enrollment_json["protected_store_key"]
    );

    // Isolated per account, and malformed key material is refused.
    let (status, _) = jrequest(&addr, "GET", "/api/v1/enrollment", Some(ALICE), None);
    assert_eq!(status, 404);
    let mut bad = enrollment_json.clone();
    bad["protected_store_key"] = json!("!!!not-base64!!!");
    let (status, body) = jrequest(
        &addr,
        "PUT",
        "/api/v1/enrollment",
        Some(OWNER),
        Some(&bad),
    );
    assert_eq!(status, 400);
    assert_eq!(body["code"], "invalid_enrollment");
}
