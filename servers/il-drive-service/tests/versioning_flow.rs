//! D-7 file versioning (service slice) over real HTTP: version
//! history on every content write, restore-as-append, retention
//! pruning with never-reused numbers, restart persistence, ACL
//! parity with the current-content paths, share-link current-only
//! reads, trash/permanent-delete interplay, and old-shape stores.
//!
//! Note on payload sizes: the service's pre-existing blob contract
//! accepts a PUT only when its length equals the file's registered
//! `size_bytes`, so successive writes in these tests use equal-length
//! payloads with different content (and therefore different hashes).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_drive_service::{DriveConfig, ServiceAuth};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn unique_store_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "il-drive-versioning-{tag}-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn spawn(store_path: PathBuf, max_versions: Option<u64>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let config = DriveConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice")], None),
        };
        match max_versions {
            Some(cap) => {
                il_drive_service::serve_with_max_versions(listener, &store_path, config, cap)
            }
            None => il_drive_service::serve(listener, &store_path, config),
        }
    });
    addr
}

fn start_server(max_versions: Option<u64>) -> (String, PathBuf) {
    let store_path = unique_store_path("fresh");
    let _ = std::fs::remove_file(&store_path);
    let addr = spawn(store_path.clone(), max_versions);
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

fn create_file(addr: &str, name: &str, size: u64, blob_ref: &str) -> String {
    let (status, body) = jrequest(
        addr,
        "POST",
        "/api/v1/files",
        Some(OWNER),
        Some(&json!({
            "name": name, "parent_id": null,
            "size_bytes": size, "blob_ref": blob_ref,
        })),
    );
    assert_eq!(status, 201, "create file {name}: {body}");
    body["id"].as_str().unwrap().to_string()
}

fn put_blob(addr: &str, blob_ref: &str, payload: &[u8]) -> u64 {
    let (status, text) = request(
        addr,
        "PUT",
        &format!("/api/v1/blobs/{blob_ref}"),
        Some(OWNER),
        Some(payload),
        &[],
    );
    assert_eq!(status, 201, "PUT {blob_ref}: {text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    body["version"].as_u64().unwrap()
}

fn get_current(addr: &str, blob_ref: &str, token: &str) -> Vec<u8> {
    let (status, body) = jrequest(
        addr,
        "GET",
        &format!("/api/v1/blobs/{blob_ref}"),
        Some(token),
        None,
    );
    assert_eq!(status, 200, "{body}");
    B64.decode(body["data_base64"].as_str().unwrap()).unwrap()
}

fn list_versions(addr: &str, node: &str, token: &str) -> (u16, Value) {
    jrequest(
        addr,
        "GET",
        &format!("/api/v1/nodes/{node}/versions"),
        Some(token),
        None,
    )
}

fn get_version(addr: &str, node: &str, version: u64, token: &str) -> (u16, Value) {
    jrequest(
        addr,
        "GET",
        &format!("/api/v1/nodes/{node}/versions/{version}"),
        Some(token),
        None,
    )
}

#[test]
fn three_writes_list_three_versions_and_fetch_old_content() {
    let (addr, _store) = start_server(None);
    let v1: &[u8] = b"alpha-v1";
    let v2: &[u8] = b"bravo-v2";
    let v3: &[u8] = b"charl-v3";
    assert_eq!(v1.len(), v2.len());
    assert_eq!(v2.len(), v3.len());
    let file = create_file(&addr, "versioned.bin", v1.len() as u64, "blob-ver");

    assert_eq!(put_blob(&addr, "blob-ver", v1), 1);
    assert_eq!(put_blob(&addr, "blob-ver", v2), 2);
    assert_eq!(put_blob(&addr, "blob-ver", v3), 3);

    let (status, list) = list_versions(&addr, &file, OWNER);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["retention_max_versions"], 200);
    assert_eq!(list["current_version"], 3);
    let versions = list["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 3, "{list}");
    // Newest first, with correct numbers, hashes and lengths.
    let expected: [(u64, &[u8]); 3] = [(3, v3), (2, v2), (1, v1)];
    for (entry, (num, payload)) in versions.iter().zip(expected.iter()) {
        assert_eq!(entry["version"], *num);
        assert_eq!(entry["size_bytes"], payload.len());
        assert_eq!(entry["sha256"], sha256_hex(payload));
        assert!(entry["created_at"].as_i64().unwrap() > 0);
        assert_eq!(entry["restored_from"], Value::Null);
    }
    assert_eq!(versions[0]["is_current"], true);
    assert_eq!(versions[2]["is_current"], false);
    // List is metadata only: no content rides in it.
    assert!(versions[0].get("data_base64").is_none());

    // Current content is the third write; version 1 fetches the first.
    assert_eq!(get_current(&addr, "blob-ver", OWNER), v3);
    let (status, fetched) = get_version(&addr, &file, 1, OWNER);
    assert_eq!(status, 200, "{fetched}");
    assert_eq!(fetched["sha256"], sha256_hex(v1));
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        v1
    );
    // A version number that was never assigned is a plain 404.
    let (status, body) = get_version(&addr, &file, 99, OWNER);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "version_not_found");
}

#[test]
fn restore_appends_new_version_and_leaves_source_unchanged() {
    let (addr, _store) = start_server(None);
    let v1: &[u8] = b"restore1";
    let v2: &[u8] = b"restore2";
    let v3: &[u8] = b"restore3";
    let file = create_file(&addr, "restore.bin", v1.len() as u64, "blob-restore");
    put_blob(&addr, "blob-restore", v1);
    put_blob(&addr, "blob-restore", v2);
    put_blob(&addr, "blob-restore", v3);

    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/versions/1/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["version"], 4);
    assert_eq!(body["restored_from"], 1);
    assert_eq!(body["sha256"], sha256_hex(v1));

    // Current content now equals version 1's content...
    assert_eq!(get_current(&addr, "blob-restore", OWNER), v1);
    // ...as a NEW version 4 recording restored_from 1...
    let (status, list) = list_versions(&addr, &file, OWNER);
    assert_eq!(status, 200);
    let versions = list["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 4, "{list}");
    assert_eq!(list["current_version"], 4);
    assert_eq!(versions[0]["version"], 4);
    assert_eq!(versions[0]["restored_from"], 1);
    assert_eq!(versions[0]["sha256"], sha256_hex(v1));
    // ...and version 1 itself is unchanged.
    let (status, fetched) = get_version(&addr, &file, 1, OWNER);
    assert_eq!(status, 200);
    assert_eq!(fetched["restored_from"], Value::Null);
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        v1
    );
}

#[test]
fn retention_prunes_oldest_and_never_reuses_numbers() {
    let (addr, _store) = start_server(Some(3));
    let payloads: [&[u8]; 5] = [
        b"ret-v001",
        b"ret-v002",
        b"ret-v003",
        b"ret-v004",
        b"ret-v005",
    ];
    let file = create_file(&addr, "retained.bin", 8, "blob-retention");
    for (i, payload) in payloads.iter().enumerate() {
        // The 5th write is assigned number 5 even though 1-2 get pruned.
        assert_eq!(put_blob(&addr, "blob-retention", payload), (i + 1) as u64);
    }

    let (status, list) = list_versions(&addr, &file, OWNER);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["retention_max_versions"], 3);
    let numbers: Vec<u64> = list["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_u64().unwrap())
        .collect();
    assert_eq!(numbers, vec![5, 4, 3], "{list}");
    assert_eq!(list["current_version"], 5);
    assert_eq!(get_current(&addr, "blob-retention", OWNER), payloads[4]);

    // Pruned versions are a typed 410, distinct from never-existing.
    for pruned in [1u64, 2] {
        let (status, body) = get_version(&addr, &file, pruned, OWNER);
        assert_eq!(status, 410, "version {pruned}: {body}");
        assert_eq!(body["code"], "version_pruned");
    }
    // Restoring a pruned version reports the same typed outcome.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/versions/1/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 410);
    assert_eq!(body["code"], "version_pruned");
    // Never-existing stays 404.
    let (status, body) = get_version(&addr, &file, 6, OWNER);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "version_not_found");
    // The oldest retained version still fetches.
    let (status, fetched) = get_version(&addr, &file, 3, OWNER);
    assert_eq!(status, 200);
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        payloads[2]
    );
}

#[test]
fn retention_of_one_keeps_only_current_and_writes_still_work() {
    let (addr, _store) = start_server(Some(1));
    let file = create_file(&addr, "single.bin", 8, "blob-single");
    put_blob(&addr, "blob-single", b"one-one1");
    put_blob(&addr, "blob-single", b"two-two2");
    assert_eq!(put_blob(&addr, "blob-single", b"thr-thr3"), 3);

    let (status, list) = list_versions(&addr, &file, OWNER);
    assert_eq!(status, 200, "{list}");
    let versions = list["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 1, "{list}");
    assert_eq!(versions[0]["version"], 3);
    assert_eq!(
        get_current(&addr, "blob-single", OWNER),
        b"thr-thr3".as_slice()
    );
    let (status, body) = get_version(&addr, &file, 2, OWNER);
    assert_eq!(status, 410);
    assert_eq!(body["code"], "version_pruned");
}

#[test]
fn history_survives_restart_intact() {
    let (addr, store_path) = start_server(None);
    let v1: &[u8] = b"restart1";
    let v2: &[u8] = b"restart2";
    let file = create_file(&addr, "restart.bin", v1.len() as u64, "blob-restart");
    put_blob(&addr, "blob-restart", v1);
    put_blob(&addr, "blob-restart", v2);
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/versions/1/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 201);

    // Restart over the same store. Node ids are re-minted by the
    // rebuild, so re-resolve the file by listing, as clients do.
    let addr2 = spawn(store_path.clone(), None);
    let (status, children) = jrequest(&addr2, "GET", "/api/v1/children", Some(OWNER), None);
    assert_eq!(status, 200);
    let file2 = children
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "restart.bin")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, list) = list_versions(&addr2, &file2, OWNER);
    assert_eq!(status, 200, "{list}");
    let versions = list["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 3, "{list}");
    assert_eq!(versions[0]["version"], 3);
    assert_eq!(versions[0]["restored_from"], 1);
    assert_eq!(versions[0]["sha256"], sha256_hex(v1));
    assert_eq!(versions[1]["version"], 2);
    assert_eq!(versions[1]["sha256"], sha256_hex(v2));
    assert_eq!(versions[2]["version"], 1);
    assert_eq!(versions[2]["sha256"], sha256_hex(v1));
    let (status, fetched) = get_version(&addr2, &file2, 2, OWNER);
    assert_eq!(status, 200);
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        v2
    );
    assert_eq!(get_current(&addr2, "blob-restart", OWNER), v1);

    // The persisted store carries the history under the version keys.
    let store: Value =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    assert_eq!(store["versions"].as_array().unwrap().len(), 3, "{store}");
    assert_eq!(store["version_counters"][0]["next_version"], 4);
}

#[test]
fn versions_enforce_same_access_control_as_current_content() {
    let (addr, _store) = start_server(None);
    let v1: &[u8] = b"acl-ver1";
    let v2: &[u8] = b"acl-ver2";
    let file = create_file(&addr, "acl.bin", v1.len() as u64, "blob-aclver");
    put_blob(&addr, "blob-aclver", v1);
    put_blob(&addr, "blob-aclver", v2);

    // Alice holds no role: the same denial as current content — the
    // node, its current blob, its version list and its old versions
    // are all 404 to her (existence is not leaked).
    let (status, _) = jrequest(&addr, "GET", "/api/v1/blobs/blob-aclver", Some(ALICE), None);
    assert_eq!(status, 404);
    let (status, _) = list_versions(&addr, &file, ALICE);
    assert_eq!(status, 404);
    let (status, _) = get_version(&addr, &file, 1, ALICE);
    assert_eq!(status, 404);

    // Viewer grant: she can list and fetch versions, like current
    // content — but restore is a write and is refused at Editor+.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/acl"),
        Some(OWNER),
        Some(&json!({ "principal": "alice", "role": "viewer" })),
    );
    assert_eq!(status, 200);
    let (status, list) = list_versions(&addr, &file, ALICE);
    assert_eq!(status, 200);
    assert_eq!(list["versions"].as_array().unwrap().len(), 2);
    let (status, fetched) = get_version(&addr, &file, 1, ALICE);
    assert_eq!(status, 200);
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        v1
    );
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/versions/1/restore"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 403);
    assert_eq!(body["code"], "permission_denied");

    // A share link serves the CURRENT version only: after the second
    // write it returns v2, and it exposes no way to pin version 1.
    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "viewer" })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let (status, text) = request(
        &addr,
        "GET",
        &format!("/api/v1/share-links/{token}/blob"),
        None,
        None,
        &[],
    );
    assert_eq!(status, 200, "{text}");
    let envelope: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        B64.decode(envelope["data_base64"].as_str().unwrap())
            .unwrap(),
        v2,
        "share links must serve current content only"
    );
    // The version routes themselves require suite authentication; a
    // share token is not a Bearer credential for them.
    let (status, _) = list_versions(&addr, &file, &token);
    assert_eq!(status, 401);
}

#[test]
fn editor_share_link_put_also_appends_a_version() {
    let (addr, _store) = start_server(None);
    let v1: &[u8] = b"linkput1";
    let v2: &[u8] = b"linkput2";
    let file = create_file(&addr, "linkput.bin", v1.len() as u64, "blob-linkput");
    put_blob(&addr, "blob-linkput", v1);

    let (status, body) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/share-links"),
        Some(OWNER),
        Some(&json!({ "role": "editor" })),
    );
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().unwrap().to_string();
    let (status, text) = request(
        &addr,
        "PUT",
        &format!("/api/v1/share-links/{token}/blob"),
        None,
        Some(v2),
        &[],
    );
    assert_eq!(status, 201, "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["version"], 2);

    let (status, list) = list_versions(&addr, &file, OWNER);
    assert_eq!(status, 200);
    assert_eq!(list["versions"].as_array().unwrap().len(), 2, "{list}");
    assert_eq!(list["versions"][0]["uploaded_by"], "share-link");
    let (status, fetched) = get_version(&addr, &file, 1, OWNER);
    assert_eq!(status, 200);
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        v1,
        "the link PUT must retain the prior content as version 1"
    );
    assert_eq!(get_current(&addr, "blob-linkput", OWNER), v2);
}

#[test]
fn trash_keeps_versions_and_permanent_delete_removes_them() {
    let (addr, store_path) = start_server(None);
    let v1: &[u8] = b"trash-v1";
    let v2: &[u8] = b"trash-v2";
    let file = create_file(&addr, "trash.bin", v1.len() as u64, "blob-trashver");
    put_blob(&addr, "blob-trashver", v1);
    put_blob(&addr, "blob-trashver", v2);

    // Trash: versions stay with the node...
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/trash"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, list) = list_versions(&addr, &file, OWNER);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["versions"].as_array().unwrap().len(), 2);

    // ...and are fully usable again after untrash.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, fetched) = get_version(&addr, &file, 1, OWNER);
    assert_eq!(status, 200);
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        v1
    );

    // Permanent delete removes the versions with the node: nothing
    // version-shaped for this blob_ref remains in the store.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/nodes/{file}/trash"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/nodes/{file}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = list_versions(&addr, &file, OWNER);
    assert_eq!(status, 404);
    let store: Value =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    let orphan_versions = store["versions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["blob_ref"] == "blob-trashver")
        .count();
    assert_eq!(orphan_versions, 0, "{store}");
    let orphan_counters = store["version_counters"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["blob_ref"] == "blob-trashver")
        .count();
    assert_eq!(orphan_counters, 0, "{store}");
}

#[test]
fn old_shape_store_without_version_sections_loads_and_backfills() {
    let (addr, store_path) = start_server(None);
    let v1: &[u8] = b"oldshape";
    let file = create_file(&addr, "old.bin", v1.len() as u64, "blob-oldshape");
    put_blob(&addr, "blob-oldshape", v1);

    // Rewrite the snapshot in the pre-versioning shape: no `versions`
    // and no `version_counters` sections at all.
    let mut store: Value =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    let object = store.as_object_mut().unwrap();
    object.remove("versions");
    object.remove("version_counters");
    let old_path = unique_store_path("oldshape");
    std::fs::write(&old_path, store.to_string()).unwrap();

    // It loads intact: the file and its current content are all there.
    let addr2 = spawn(old_path.clone(), None);
    let (status, children) = jrequest(&addr2, "GET", "/api/v1/children", Some(OWNER), None);
    assert_eq!(status, 200);
    let file2 = children
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "old.bin")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(get_current(&addr2, "blob-oldshape", OWNER), v1);
    let _ = file;
    // No history is fabricated for the asking...
    let (status, list) = list_versions(&addr2, &file2, OWNER);
    assert_eq!(status, 200);
    assert_eq!(list["versions"].as_array().unwrap().len(), 0, "{list}");

    // ...but the next write backfills the pre-existing content as
    // version 1 instead of discarding it, and takes version 2 itself.
    let v2: &[u8] = b"newshape";
    assert_eq!(v1.len(), v2.len());
    let (status, text) = request(
        &addr2,
        "PUT",
        "/api/v1/blobs/blob-oldshape",
        Some(OWNER),
        Some(v2),
        &[],
    );
    assert_eq!(status, 201, "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["version"], 2);
    let (status, list) = list_versions(&addr2, &file2, OWNER);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["versions"].as_array().unwrap().len(), 2, "{list}");
    let (status, fetched) = get_version(&addr2, &file2, 1, OWNER);
    assert_eq!(status, 200);
    assert_eq!(fetched["sha256"], sha256_hex(v1));
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        v1
    );
}
