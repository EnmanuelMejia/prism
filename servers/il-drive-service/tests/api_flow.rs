//! End-to-end exercise of the Interstitium Drive API over real HTTP:
//! the real `il-drive-core` model behind the real service on a real TCP
//! socket, with the store on disk. Blobs are opaque bytes throughout —
//! the payloads below include non-UTF8 bytes to prove the service never
//! inspects or transforms content (byte-identical round trip via the
//! base64 envelope documented in the service).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_drive_service::{DriveConfig, ServiceAuth};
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
        "il-drive-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let path_clone = store_path.clone();
    std::thread::spawn(move || {
        let config = DriveConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        il_drive_service::serve(listener, &path_clone, config);
    });
    (addr, store_path)
}

fn start_server_on(store_path: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let config = DriveConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        il_drive_service::serve(listener, &store_path, config);
    });
    addr
}

/// Raw HTTP request; returns (status, raw body text).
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

fn create_folder(addr: &str, name: &str, parent: Option<&str>) -> String {
    let (status, body) = jrequest(
        addr,
        "POST",
        "/api/v1/folders",
        Some(OWNER),
        Some(&json!({ "name": name, "parent_id": parent })),
    );
    assert_eq!(status, 201, "create folder {name}: {body}");
    body["id"].as_str().unwrap().to_string()
}

fn create_file(addr: &str, name: &str, parent: Option<&str>, size: u64, blob_ref: &str) -> String {
    let (status, body) = jrequest(
        addr,
        "POST",
        "/api/v1/files",
        Some(OWNER),
        Some(&json!({
            "name": name, "parent_id": parent,
            "size_bytes": size, "blob_ref": blob_ref,
        })),
    );
    assert_eq!(status, 201, "create file {name}: {body}");
    body["id"].as_str().unwrap().to_string()
}

#[test]
fn full_file_lifecycle_over_http() {
    let (addr, _store) = start_server();

    // Health + identity; unauthenticated API access is refused.
    let (status, body) = jrequest(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(body["product"], "Interstitium Drive");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/children", None, None);
    assert_eq!(status, 401);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/children", Some("bogus"), None);
    assert_eq!(status, 401);

    // Register a file and upload its (opaque, non-UTF8) blob.
    let folder = create_folder(&addr, "Docs", None);
    let payload: Vec<u8> = (0u8..=255).collect();
    let file = create_file(
        &addr,
        "data.bin",
        Some(&folder),
        payload.len() as u64,
        "blob-1",
    );

    let (status, text) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-1",
        Some(OWNER),
        Some(&payload),
        &[],
    );
    assert_eq!(status, 201, "{text}");
    let (status, body) = jrequest(&addr, "GET", "/api/v1/blobs/blob-1", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(body["size_bytes"], payload.len());
    let round_tripped = B64.decode(body["data_base64"].as_str().unwrap()).unwrap();
    assert_eq!(
        round_tripped, payload,
        "blob must round-trip byte-identically"
    );

    // Quota sees the file.
    let (status, usage) = jrequest(&addr, "GET", "/api/v1/usage", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(usage["usage_bytes"], payload.len());
    assert_eq!(usage["pooled_usage_bytes"], payload.len());

    // Rename, then move into a second folder.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/rename"),
        Some(OWNER),
        Some(&json!({ "name": "renamed.bin" })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["name"], "renamed.bin");
    let archive = create_folder(&addr, "Archive", None);
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/move"),
        Some(OWNER),
        Some(&json!({ "parent_id": archive })),
    );
    assert_eq!(status, 200);
    assert_eq!(body["parent"], archive);

    // Children listing annotates the effective role.
    let (status, children) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/nodes/{archive}/children"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(children.as_array().unwrap().len(), 1);
    assert_eq!(children[0]["effective_role"], "owner");

    // Trash: usage drops, trashed bytes appear, trash listing shows it.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/trash"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (_, usage) = jrequest(&addr, "GET", "/api/v1/usage", Some(OWNER), None);
    assert_eq!(usage["usage_bytes"], 0);
    assert_eq!(usage["trashed_bytes"], payload.len());
    let (_, trash) = jrequest(&addr, "GET", "/api/v1/trash", Some(OWNER), None);
    assert_eq!(trash.as_array().unwrap().len(), 1);
    assert_eq!(trash[0]["is_trash_root"], true);

    // Restore brings it back...
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (_, usage) = jrequest(&addr, "GET", "/api/v1/usage", Some(OWNER), None);
    assert_eq!(usage["usage_bytes"], payload.len());

    // ...trash again and permanently delete: quota freed, node and blob gone.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/trash"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/nodes/{file}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["freed_bytes"], payload.len());
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/nodes/{file}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = jrequest(&addr, "GET", "/api/v1/blobs/blob-1", Some(OWNER), None);
    assert_eq!(status, 404);
    let (_, usage) = jrequest(&addr, "GET", "/api/v1/usage", Some(OWNER), None);
    assert_eq!(usage["usage_bytes"], 0);
    assert_eq!(usage["trashed_bytes"], 0);
}

#[test]
fn move_into_descendant_and_name_collision_are_typed() {
    let (addr, _store) = start_server();
    let a = create_folder(&addr, "A", None);
    let b = create_folder(&addr, "B", Some(&a));

    // Move A under its own descendant B: core Cycle -> typed 409.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{a}/move"),
        Some(OWNER),
        Some(&json!({ "parent_id": b })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "cycle");

    // Case-insensitive sibling collision: typed 409.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/folders",
        Some(OWNER),
        Some(&json!({ "name": "a", "parent_id": null })),
    );
    assert_eq!(status, 409);
    assert_eq!(body["code"], "name_conflict");
}

#[test]
fn share_link_create_resolve_revoke_and_password() {
    let (addr, _store) = start_server();
    let payload = b"shared-bytes".to_vec();
    let file = create_file(
        &addr,
        "shared.txt",
        None,
        payload.len() as u64,
        "blob-share",
    );
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-share",
        Some(OWNER),
        Some(&payload),
        &[],
    );
    assert_eq!(status, 201);

    // Password-protected viewer link.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "viewer", "password": "open-sesame-test" })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let link_id = body["link"]["id"].as_str().unwrap().to_string();
    // Only the hash is in the stored link record.
    assert_ne!(body["link"]["token_hash"], token);
    assert_eq!(body["link"]["token_hash"].as_str().unwrap().len(), 64);

    // Wrong / missing password: 401.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token, "password": "wrong" })),
    );
    assert_eq!(status, 401);
    assert_eq!(body["code"], "password_mismatch");
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 401);
    assert_eq!(body["code"], "password_required");

    // Correct password: node metadata + blob access grant.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token, "password": "open-sesame-test" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["node"]["name"], "shared.txt");
    assert_eq!(body["role"], "viewer");
    assert_eq!(body["blob_access"]["blob_ref"], "blob-share");

    // The grant fetches the blob unauthenticated, password via header.
    let (status, text) = request(
        &addr,
        "GET",
        &format!("/api/v1/share-links/{token}/blob"),
        None,
        None,
        &[("X-Share-Password", "open-sesame-test")],
    );
    assert_eq!(status, 200, "{text}");
    let envelope: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        B64.decode(envelope["data_base64"].as_str().unwrap())
            .unwrap(),
        payload
    );
    // A viewer link cannot upload through the link (D-13 needs Editor).
    let (status, _) = request(
        &addr,
        "PUT",
        &format!("/api/v1/share-links/{token}/blob"),
        None,
        Some(&payload),
        &[("X-Share-Password", "open-sesame-test")],
    );
    assert_eq!(status, 403);

    // Expired links resolve 404, indistinguishable from unknown tokens.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "viewer", "expires_at": 1 })),
    );
    assert_eq!(status, 201);
    let expired_token = body["token"].as_str().unwrap().to_string();
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": expired_token })),
    );
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": "no-such-token" })),
    );
    assert_eq!(status, 404);

    // Revoke: the original link now resolves 404.
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/share-links/{link_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token, "password": "open-sesame-test" })),
    );
    assert_eq!(status, 404);
}

#[test]
fn acl_grant_lets_second_identity_read_but_not_write() {
    let (addr, _store) = start_server();
    let payload = b"acl-bytes".to_vec();
    let file = create_file(&addr, "team.txt", None, payload.len() as u64, "blob-acl");
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-acl",
        Some(OWNER),
        Some(&payload),
        &[],
    );
    assert_eq!(status, 201);

    // Alice has no grant: the node does not exist as far as she is told.
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/nodes/{file}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 404);

    // Grant Viewer: she can read the node and the blob...
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/acl"),
        Some(OWNER),
        Some(&json!({ "principal": "alice", "role": "viewer" })),
    );
    assert_eq!(status, 200);
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/nodes/{file}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(body["effective_role"], "viewer");
    let (status, _) = jrequest(&addr, "GET", "/api/v1/blobs/blob-acl", Some(ALICE), None);
    assert_eq!(status, 200);

    // ...but not write beyond her role: rename, blob PUT, and granting
    // are all refused; and a non-owner cannot grant Owner at all.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/rename"),
        Some(ALICE),
        Some(&json!({ "name": "hijacked.txt" })),
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "permission_denied");
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-acl",
        Some(ALICE),
        Some(&payload),
        &[],
    );
    assert_eq!(status, 403);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/acl"),
        Some(ALICE),
        Some(&json!({ "principal": "alice", "role": "owner" })),
    );
    assert_eq!(status, 403);

    // Promote to Editor: rename now works. Revoke: access disappears.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/acl"),
        Some(OWNER),
        Some(&json!({ "principal": "alice", "role": "editor" })),
    );
    assert_eq!(status, 200);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/rename"),
        Some(ALICE),
        Some(&json!({ "name": "team-v2.txt" })),
    );
    assert_eq!(status, 200);
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/nodes/{file}/acl/alice"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/nodes/{file}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 404);
}

#[test]
fn blob_size_mismatch_is_rejected() {
    let (addr, _store) = start_server();
    let _file = create_file(&addr, "sized.bin", None, 5, "blob-sized");
    let (status, text) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-sized",
        Some(OWNER),
        Some(b"abc"),
        &[],
    );
    assert_eq!(status, 422, "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["code"], "blob_size_mismatch");
    assert_eq!(body["expected_bytes"], 5);
    assert_eq!(body["actual_bytes"], 3);
    // Exact size is accepted.
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-sized",
        Some(OWNER),
        Some(b"abcde"),
        &[],
    );
    assert_eq!(status, 201);
    // An unregistered ref is a 404, not a free-floating upload.
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-ghost",
        Some(OWNER),
        Some(b"abcde"),
        &[],
    );
    assert_eq!(status, 404);
}

fn read_store(path: &PathBuf) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unique_store_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "il-drive-test-{tag}-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn share_link_survives_restart_with_same_decisions() {
    let (addr, store_path) = start_server();
    let payload = b"link-persist-bytes".to_vec();
    let file = create_file(
        &addr,
        "linked.txt",
        None,
        payload.len() as u64,
        "blob-linked",
    );
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-linked",
        Some(OWNER),
        Some(&payload),
        &[],
    );
    assert_eq!(status, 201);

    // Password-protected viewer link; only hashes are ever stored.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "viewer", "password": "open-sesame-test" })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let link_id = body["link"]["id"].as_str().unwrap().to_string();
    let token_hash = body["link"]["token_hash"].as_str().unwrap().to_string();
    let password_hash = body["link"]["password_hash"].as_str().unwrap().to_string();

    // Pre-restart decision: correct password resolves.
    let (status, body) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token, "password": "open-sesame-test" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["node"]["name"], "linked.txt");

    // Restart over the same store file.
    let addr2 = start_server_on(store_path.clone());

    // The password gate survives intact: missing / wrong are 401s.
    let (status, body) = jrequest(
        &addr2,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 401);
    assert_eq!(body["code"], "password_required");
    let (status, body) = jrequest(
        &addr2,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token, "password": "wrong" })),
    );
    assert_eq!(status, 401);
    assert_eq!(body["code"], "password_mismatch");

    // Correct password: same access decision and metadata (the node id
    // itself is re-minted by the rebuild, per the service docs).
    let (status, body) = jrequest(
        &addr2,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token, "password": "open-sesame-test" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["node"]["name"], "linked.txt");
    assert_eq!(body["role"], "viewer");
    assert_eq!(body["blob_access"]["blob_ref"], "blob-linked");
    let rebuilt_node_id = body["node"]["id"].as_str().unwrap().to_string();

    // The link grant still fetches the blob after the restart.
    let (status, text) = request(
        &addr2,
        "GET",
        &format!("/api/v1/share-links/{token}/blob"),
        None,
        None,
        &[("X-Share-Password", "open-sesame-test")],
    );
    assert_eq!(status, 200, "{text}");
    let envelope: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        B64.decode(envelope["data_base64"].as_str().unwrap())
            .unwrap(),
        payload
    );

    // The persisted record is the same link, hashes only, with its
    // target remapped onto the rebuilt node id.
    let store = read_store(&store_path);
    let links = store["links"].as_array().unwrap();
    assert_eq!(links.len(), 1, "{store}");
    assert_eq!(links[0]["id"], link_id);
    assert_eq!(links[0]["token_hash"], token_hash);
    assert_eq!(links[0]["password_hash"], password_hash);
    assert_eq!(links[0]["revoked"], false);
    assert_eq!(links[0]["node"], rebuilt_node_id);
    // The raw token appears nowhere in the store file.
    assert!(!std::fs::read_to_string(&store_path)
        .unwrap()
        .contains(&token));
}

#[test]
fn revoked_share_link_stays_revoked_after_restart() {
    let (addr, store_path) = start_server();
    let file = create_file(&addr, "revoked.txt", None, 4, "blob-revoked");
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "viewer" })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let link_id = body["link"]["id"].as_str().unwrap().to_string();

    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/share-links/{link_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 404, "revoked link must not resolve pre-restart");

    let addr2 = start_server_on(store_path.clone());
    let (status, _) = jrequest(
        &addr2,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 404, "revoked link must stay revoked after restart");
    let store = read_store(&store_path);
    assert_eq!(store["links"][0]["revoked"], true, "{store}");
}

#[test]
fn share_link_expiring_during_downtime_resolves_expired_after_restart() {
    let (addr, store_path) = start_server();
    let file = create_file(&addr, "expiring.txt", None, 4, "blob-expiring");
    // Expiry far in the future at creation time (year 2100).
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "viewer", "expires_at": 4_102_444_800i64 })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let (status, _) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 200, "link is live before the restart");

    // Simulate the expiry instant passing while the service is down:
    // move the persisted record's expiry into the past, at rest.
    let mut store = read_store(&store_path);
    store["links"][0]["expires_at"] = json!(1);
    std::fs::write(&store_path, store.to_string()).unwrap();

    let addr2 = start_server_on(store_path);
    let (status, body) = jrequest(
        &addr2,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 404, "expiry is evaluated at access time");
    assert_eq!(body["code"], "link_expired");
}

#[test]
fn share_link_to_trashed_node_behaves_same_after_restart() {
    let (addr, store_path) = start_server();
    let payload = b"trashed-link-bytes".to_vec();
    let file = create_file(
        &addr,
        "trashed-linked.txt",
        None,
        payload.len() as u64,
        "blob-trashed-linked",
    );
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-trashed-linked",
        Some(OWNER),
        Some(&payload),
        &[],
    );
    assert_eq!(status, 201);
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "viewer" })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().unwrap().to_string();

    // Trash the target AFTER the link exists. Existing core semantics:
    // a link on a trashed node still validates — link lifetime is
    // governed by the link's own fields, not the node's trash state.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/trash"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (pre_status, pre_body) = jrequest(
        &addr,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(pre_status, 200, "{pre_body}");
    assert_eq!(pre_body["node"]["trashed"], true);
    let (pre_blob_status, _) = request(
        &addr,
        "GET",
        &format!("/api/v1/share-links/{token}/blob"),
        None,
        None,
        &[],
    );
    assert_eq!(pre_blob_status, 200);

    // After the restart the behaviour is exactly the pre-restart one.
    let addr2 = start_server_on(store_path);
    let (status, body) = jrequest(
        &addr2,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, pre_status, "{body}");
    assert_eq!(body["node"]["name"], "trashed-linked.txt");
    assert_eq!(body["node"]["trashed"], true);
    assert_eq!(body["role"], "viewer");
    let (status, text) = request(
        &addr2,
        "GET",
        &format!("/api/v1/share-links/{token}/blob"),
        None,
        None,
        &[],
    );
    assert_eq!(status, pre_blob_status, "{text}");
    let envelope: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        B64.decode(envelope["data_base64"].as_str().unwrap())
            .unwrap(),
        payload
    );
}

#[test]
fn old_shape_store_without_links_loads_and_can_persist_links() {
    let (addr, store_path) = start_server();
    let payload = b"old-shape-bytes".to_vec();
    let folder = create_folder(&addr, "OldKeep", None);
    let _file = create_file(
        &addr,
        "old.bin",
        Some(&folder),
        payload.len() as u64,
        "blob-old",
    );
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-old",
        Some(OWNER),
        Some(&payload),
        &[],
    );
    assert_eq!(status, 201);

    // Rewrite the snapshot in the OLD shape: no links section at all
    // (neither `links` nor `link_ids`), everything else untouched.
    let mut store = read_store(&store_path);
    let object = store.as_object_mut().unwrap();
    object.remove("links");
    object.remove("link_ids");
    let old_path = unique_store_path("oldshape");
    std::fs::write(&old_path, store.to_string()).unwrap();

    // The old-shape store loads cleanly: nodes and blobs are all there
    // (not silently dropped), not just an empty default store.
    let addr2 = start_server_on(old_path.clone());
    let (status, usage) = jrequest(&addr2, "GET", "/api/v1/usage", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(usage["usage_bytes"], payload.len());
    let (status, children) = jrequest(&addr2, "GET", "/api/v1/children", Some(OWNER), None);
    assert_eq!(status, 200);
    let folder2 = children
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "OldKeep")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, children) = jrequest(
        &addr2,
        "GET",
        &format!("/api/v1/nodes/{folder2}/children"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let file2 = children.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = jrequest(&addr2, "GET", "/api/v1/blobs/blob-old", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(
        B64.decode(body["data_base64"].as_str().unwrap()).unwrap(),
        payload
    );

    // And the loaded store can persist links in the normal save flow:
    // create one, restart, and it resolves.
    let (status, body) = jrequest(
        &addr2,
        "POST",
        &format!("/api/v1/nodes/{file2}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "viewer" })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let addr3 = start_server_on(old_path.clone());
    let (status, body) = jrequest(
        &addr3,
        "POST",
        "/api/v1/share-links/resolve",
        None,
        Some(&json!({ "token": token })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["node"]["name"], "old.bin");
    let store = read_store(&old_path);
    assert_eq!(store["links"].as_array().unwrap().len(), 1, "{store}");
}

#[test]
fn state_survives_restart_via_snapshot_rebuild() {
    let (addr, store_path) = start_server();
    let payload = b"persist-me".to_vec();
    let folder = create_folder(&addr, "Keep", None);
    let _file = create_file(
        &addr,
        "keep.bin",
        Some(&folder),
        payload.len() as u64,
        "blob-keep",
    );
    let (status, _) = request(
        &addr,
        "PUT",
        "/api/v1/blobs/blob-keep",
        Some(OWNER),
        Some(&payload),
        &[],
    );
    assert_eq!(status, 201);
    // Trash the folder (and its subtree) before the "restart".
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{folder}/trash"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);

    // Second instance over the same store file: tree, trash group and
    // blob are rebuilt (node ids are re-minted, per the service docs).
    let addr2 = start_server_on(store_path);
    let (status, trash) = jrequest(&addr2, "GET", "/api/v1/trash", Some(OWNER), None);
    assert_eq!(status, 200);
    let names: Vec<&str> = trash
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"Keep"), "{names:?}");
    assert!(names.contains(&"keep.bin"), "{names:?}");
    let root = trash
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "Keep")
        .unwrap();
    assert_eq!(root["is_trash_root"], true);
    let new_folder_id = root["id"].as_str().unwrap().to_string();

    // Restore through the rebuilt trash group, then read the blob back
    // through the restored file's registration.
    let (status, _) = jrequest(
        &addr2,
        "POST",
        &format!("/api/v1/nodes/{new_folder_id}/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, body) = jrequest(&addr2, "GET", "/api/v1/blobs/blob-keep", Some(OWNER), None);
    assert_eq!(status, 200);
    assert_eq!(
        B64.decode(body["data_base64"].as_str().unwrap()).unwrap(),
        payload
    );
}
