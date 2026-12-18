//! Live-HTTP exercise of the M-21/M-22 protected-message slice in
//! `il-mail-portal`: sealed creation, metadata-only portal surface,
//! password open (wrong password decrypts nothing), recipient reply
//! sealed under the same key, sender reply read-back, expiry purge,
//! revocation, and account isolation — plus a store-file check that
//! neither the plaintext body nor the password ever lands on disk.

use il_mail_portal::{MailConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const PASSWORD: &str = "correct horse battery";

fn start_server() -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-mail-protected-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = MailConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        il_mail_portal::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

fn jrequest(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(text).unwrap_or(Value::Null))
}

fn create(addr: &str, token: &str, extra: Value) -> (u16, Value) {
    let mut payload = json!({
        "recipient": "external@example.net",
        "subject": "Quarterly figures",
        "body_text": "The secret body text.",
        "password": PASSWORD,
    });
    if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    jrequest(addr, "POST", "/api/v1/protected", Some(token), Some(&payload))
}

#[test]
fn protected_message_full_lifecycle() {
    let (addr, store_path) = start_server();

    // Validation: weak password and bad recipient are typed 400s.
    let (status, resp) = create(&addr, OWNER, json!({ "password": "short" }));
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["code"], "weak_password");
    let (status, resp) = create(&addr, OWNER, json!({ "recipient": "not-an-address" }));
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["code"], "invalid_recipient");
    // Unauthenticated creation is refused.
    let (status, _) = jrequest(&addr, "POST", "/api/v1/protected", None, Some(&json!({})));
    assert_eq!(status, 401);

    // Create: metadata only in the response — no subject/body echo.
    let (status, created) = create(&addr, OWNER, json!({}));
    assert_eq!(status, 201, "{created}");
    let id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["delivery_state"], "not_delivered_link_returned_to_sender");
    assert_eq!(created["encryption"], "argon2id+aes-256-gcm");
    assert!(created.get("subject").is_none() && created.get("body_text").is_none());

    // The on-disk store holds neither the plaintext nor the password.
    let on_disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!on_disk.contains("The secret body text."), "plaintext body on disk");
    assert!(!on_disk.contains("Quarterly figures"), "plaintext subject on disk");
    assert!(!on_disk.contains(PASSWORD), "password on disk");

    // Public portal metadata: no sealed content, no sender identity.
    let (status, meta) = jrequest(&addr, "GET", &format!("/portal/{id}"), None, None);
    assert_eq!(status, 200, "{meta}");
    assert_eq!(meta["recipient"], "external@example.net");
    assert!(meta.get("sender").is_none());
    assert!(meta.get("ciphertext_hex").is_none() && meta.get("body_text").is_none());

    // Wrong password: typed 401, nothing decrypted.
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/portal/{id}/open"),
        None,
        Some(&json!({ "password": "wrong password entirely" })),
    );
    assert_eq!(status, 401, "{resp}");
    assert_eq!(resp["code"], "wrong_password");
    assert!(resp.get("body_text").is_none());

    // Correct password opens the exact payload.
    let (status, opened) = jrequest(
        &addr,
        "POST",
        &format!("/portal/{id}/open"),
        None,
        Some(&json!({ "password": PASSWORD })),
    );
    assert_eq!(status, 200, "{opened}");
    assert_eq!(opened["subject"], "Quarterly figures");
    assert_eq!(opened["body_text"], "The secret body text.");

    // Reply with a wrong password stores nothing.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/portal/{id}/reply"),
        None,
        Some(&json!({ "password": "nope nope nope", "body_text": "intruder" })),
    );
    assert_eq!(status, 401);
    // Reply with the right password is sealed and counted.
    let (status, reply) = jrequest(
        &addr,
        "POST",
        &format!("/portal/{id}/reply"),
        None,
        Some(&json!({ "password": PASSWORD, "body_text": "Got it, thanks." })),
    );
    assert_eq!(status, 201, "{reply}");
    let on_disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!on_disk.contains("Got it, thanks."), "plaintext reply on disk");

    // Another account cannot list or read this message's replies.
    let (status, list) = jrequest(&addr, "GET", "/api/v1/protected", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(list["protected"].as_array().unwrap().len(), 0);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/protected/{id}/replies"),
        Some(ALICE),
        Some(&json!({ "password": PASSWORD })),
    );
    assert_eq!(status, 404);

    // The sender reads the reply back by presenting the password.
    let (status, replies) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/protected/{id}/replies"),
        Some(OWNER),
        Some(&json!({ "password": PASSWORD })),
    );
    assert_eq!(status, 200, "{replies}");
    let replies = replies["replies"].as_array().unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0]["body_text"], "Got it, thanks.");

    // Revocation: after delete, the portal surface is 404.
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/protected/{id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = jrequest(&addr, "GET", &format!("/portal/{id}"), None, None);
    assert_eq!(status, 404);
}

#[test]
fn expiring_message_self_destructs() {
    let (addr, _store) = start_server();
    let (status, created) = create(&addr, OWNER, json!({ "expires_in_seconds": 1 }));
    assert_eq!(status, 201, "{created}");
    let id = created["id"].as_str().unwrap().to_string();
    assert!(created["expires_at"].as_i64().unwrap() > created["created_at"].as_i64().unwrap());

    // Still openable inside its window is not asserted (Argon2 cost
    // makes the timing racy); after the window it is a typed 410 and
    // the record is purged — a second look is a plain 404.
    std::thread::sleep(std::time::Duration::from_millis(1_200));
    let (status, resp) = jrequest(
        &addr,
        "POST",
        &format!("/portal/{id}/open"),
        None,
        Some(&json!({ "password": PASSWORD })),
    );
    assert_eq!(status, 410, "{resp}");
    assert_eq!(resp["code"], "expired");
    let (status, _) = jrequest(&addr, "GET", &format!("/portal/{id}"), None, None);
    assert_eq!(status, 404);
    // And it no longer appears in the sender's list.
    let (status, list) = jrequest(&addr, "GET", "/api/v1/protected", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(list["protected"].as_array().unwrap().len(), 0);
}
