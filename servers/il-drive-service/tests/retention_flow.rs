//! Q-16 time-based version retention over real HTTP: the combined
//! count-plus-window pruning rule in both directions, the `off`
//! window reading, the named spec profiles as config presets,
//! restart behaviour for expired versions, and the quota rule —
//! version history does not count against storage quota.
//!
//! Time control: no test sleeps. Versions are written normally, then
//! their persisted `created_at` is backdated in the store fixture
//! (the service's own persistence format, the way the restart tests
//! already work) and the service is restarted over the edited store
//! under the policy under test.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use il_drive_service::{
    DriveConfig, RetentionPolicy, RetentionWindow, ServiceAuth, RETENTION_PROFILE_BUSINESS,
    RETENTION_PROFILE_FREE,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const DAY: i64 = 86_400;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn unique_store_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "il-drive-retention-{tag}-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn spawn(store_path: PathBuf, policy: Option<RetentionPolicy>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let config = DriveConfig {
            auth: ServiceAuth::new(&[(OWNER, "owner-1")], None),
        };
        match policy {
            Some(policy) => {
                il_drive_service::serve_with_retention(listener, &store_path, config, policy)
            }
            None => il_drive_service::serve(listener, &store_path, config),
        }
    });
    addr
}

fn start_server(policy: RetentionPolicy) -> (String, PathBuf) {
    let store_path = unique_store_path("fresh");
    let _ = std::fs::remove_file(&store_path);
    let addr = spawn(store_path.clone(), Some(policy));
    (addr, store_path)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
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
    let (status, text) = request(addr, method, path, token, bytes.as_deref());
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
    );
    assert_eq!(status, 201, "PUT {blob_ref}: {text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    body["version"].as_u64().unwrap()
}

fn get_current(addr: &str, blob_ref: &str) -> Vec<u8> {
    let (status, body) = jrequest(
        addr,
        "GET",
        &format!("/api/v1/blobs/{blob_ref}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    B64.decode(body["data_base64"].as_str().unwrap()).unwrap()
}

fn list_versions(addr: &str, node: &str) -> (u16, Value) {
    jrequest(
        addr,
        "GET",
        &format!("/api/v1/nodes/{node}/versions"),
        Some(OWNER),
        None,
    )
}

fn get_version(addr: &str, node: &str, version: u64) -> (u16, Value) {
    jrequest(
        addr,
        "GET",
        &format!("/api/v1/nodes/{node}/versions/{version}"),
        Some(OWNER),
        None,
    )
}

/// Re-resolve a file's (re-minted) node id after a restart by listing
/// the root children, as clients do.
fn resolve_file_id(addr: &str, name: &str) -> String {
    let (status, children) = jrequest(addr, "GET", "/api/v1/children", Some(OWNER), None);
    assert_eq!(status, 200);
    children
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == name)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Copy the store at `from`, backdating the given blob_ref's version
/// records to `created_at`, and return the edited copy's path.
fn backdated_store(from: &PathBuf, blob_ref: &str, created_at: i64, tag: &str) -> PathBuf {
    let mut store: Value =
        serde_json::from_str(&std::fs::read_to_string(from).unwrap()).unwrap();
    for record in store["versions"].as_array_mut().unwrap() {
        if record["blob_ref"] == blob_ref {
            record["created_at"] = json!(created_at);
        }
    }
    let path = unique_store_path(tag);
    std::fs::write(&path, store.to_string()).unwrap();
    path
}

#[test]
fn version_inside_count_but_past_window_is_pruned_and_answers_410() {
    let policy = RetentionPolicy {
        max_versions: 200,
        window: RetentionWindow::Days(7),
    };
    let (addr, store_path) = start_server(policy);
    let v1: &[u8] = b"window-1";
    let v2: &[u8] = b"window-2";
    let file = create_file(&addr, "window.bin", v1.len() as u64, "blob-window");
    put_blob(&addr, "blob-window", v1);
    put_blob(&addr, "blob-window", v2);

    // Backdate ONLY version 1 (the current version 2 keeps its real
    // timestamp) to 8 days ago: inside the count cap of 200, past
    // the 7-day window.
    let mut store: Value =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    for record in store["versions"].as_array_mut().unwrap() {
        if record["version"] == 1 {
            record["created_at"] = json!(now_unix() - 8 * DAY);
        }
    }
    let aged_path = unique_store_path("aged");
    std::fs::write(&aged_path, store.to_string()).unwrap();

    // Restart under the same policy: the expired version must not
    // resurrect — startup retention removes it.
    let addr2 = spawn(aged_path.clone(), Some(policy));
    let file2 = resolve_file_id(&addr2, "window.bin");

    let (status, list) = list_versions(&addr2, &file2);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["retention_max_versions"], 200);
    assert_eq!(list["retention_window"], "7d");
    assert_eq!(list["retention_window_days"], 7);
    let versions = list["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 1, "{list}");
    assert_eq!(versions[0]["version"], 2);
    assert_eq!(list["current_version"], 2);
    assert_eq!(get_current(&addr2, "blob-window"), v2);

    // Fetch and restore of the expired version are the typed 410,
    // distinct from a never-existing version's 404.
    let (status, body) = get_version(&addr2, &file2, 1);
    assert_eq!(status, 410, "{body}");
    assert_eq!(body["code"], "version_pruned");
    let (status, body) = jrequest(
        &addr2,
        "POST",
        &format!("/api/v1/nodes/{file2}/versions/1/restore"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 410);
    assert_eq!(body["code"], "version_pruned");
    let (status, body) = get_version(&addr2, &file2, 99);
    assert_eq!(status, 404);
    assert_eq!(body["code"], "version_not_found");

    // The pruned record is gone from the persisted snapshot too (the
    // list request above proves the startup persist already ran).
    let persisted: Value =
        serde_json::from_str(&std::fs::read_to_string(&aged_path).unwrap()).unwrap();
    let persisted_versions: Vec<&Value> = persisted["versions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["blob_ref"] == "blob-window")
        .collect();
    assert_eq!(persisted_versions.len(), 1, "{persisted}");
    assert_eq!(persisted_versions[0]["version"], 2);

    // A second restart changes nothing: still pruned, still 410.
    let addr3 = spawn(aged_path.clone(), Some(policy));
    let file3 = resolve_file_id(&addr3, "window.bin");
    let (status, list) = list_versions(&addr3, &file3);
    assert_eq!(status, 200);
    assert_eq!(list["versions"].as_array().unwrap().len(), 1, "{list}");
    let (status, _) = get_version(&addr3, &file3, 1);
    assert_eq!(status, 410);
    let _ = file;
}

#[test]
fn version_inside_window_but_beyond_count_is_pruned() {
    // A generous 365-day window with a count cap of 2: the third
    // write prunes version 1 on count alone — the window does not
    // rescue it (the combined rule is EITHER-limit).
    let policy = RetentionPolicy {
        max_versions: 2,
        window: RetentionWindow::Days(365),
    };
    let (addr, _store) = start_server(policy);
    let file = create_file(&addr, "count.bin", 8, "blob-countwin");
    put_blob(&addr, "blob-countwin", b"count-v1");
    put_blob(&addr, "blob-countwin", b"count-v2");
    put_blob(&addr, "blob-countwin", b"count-v3");

    let (status, list) = list_versions(&addr, &file);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["retention_window"], "365d");
    let numbers: Vec<u64> = list["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_u64().unwrap())
        .collect();
    assert_eq!(numbers, vec![3, 2], "{list}");
    let (status, body) = get_version(&addr, &file, 1);
    assert_eq!(status, 410);
    assert_eq!(body["code"], "version_pruned");
}

#[test]
fn off_window_disables_age_pruning_but_not_the_count_cap() {
    // "off" attaches to the retention-window setting (Q-16): no
    // version is ever too OLD, however ancient — the count cap is
    // the only remaining limit.
    let policy = RetentionPolicy {
        max_versions: 200,
        window: RetentionWindow::Off,
    };
    let (addr, store_path) = start_server(policy);
    let v1: &[u8] = b"ancient1";
    let v2: &[u8] = b"ancient2";
    create_file(&addr, "ancient.bin", v1.len() as u64, "blob-ancient");
    put_blob(&addr, "blob-ancient", v1);
    put_blob(&addr, "blob-ancient", v2);

    // Backdate every version by roughly twenty years and restart.
    let aged_path = backdated_store(
        &store_path,
        "blob-ancient",
        now_unix() - 7_300 * DAY,
        "ancient",
    );
    let addr2 = spawn(aged_path, Some(policy));
    let file2 = resolve_file_id(&addr2, "ancient.bin");

    let (status, list) = list_versions(&addr2, &file2);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["retention_window"], "off");
    assert_eq!(list["retention_window_days"], Value::Null);
    assert_eq!(list["versions"].as_array().unwrap().len(), 2, "{list}");
    let (status, fetched) = get_version(&addr2, &file2, 1);
    assert_eq!(status, 200, "{fetched}");
    assert_eq!(
        B64.decode(fetched["data_base64"].as_str().unwrap())
            .unwrap(),
        v1
    );
}

#[test]
fn spec_profiles_are_exposed_as_config_presets() {
    // Free (Q-16): 10 versions, 7d window.
    let (addr, _store) = start_server(RETENTION_PROFILE_FREE);
    let file = create_file(&addr, "free.bin", 8, "blob-free");
    put_blob(&addr, "blob-free", b"free-v01");
    let (status, list) = list_versions(&addr, &file);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["retention_max_versions"], 10);
    assert_eq!(list["retention_window"], "7d");
    assert_eq!(list["retention_window_days"], 7);

    // Business (E-13): 365d window, count at the paid default.
    let (addr, _store) = start_server(RETENTION_PROFILE_BUSINESS);
    let file = create_file(&addr, "biz.bin", 8, "blob-biz");
    put_blob(&addr, "blob-biz", b"biz-v001");
    let (status, list) = list_versions(&addr, &file);
    assert_eq!(status, 200, "{list}");
    assert_eq!(list["retention_max_versions"], 200);
    assert_eq!(list["retention_window"], "365d");
    assert_eq!(list["retention_window_days"], 365);
}

#[test]
fn version_history_does_not_count_against_storage_quota() {
    // Q-16, first sentence. Three retained versions of an 8-byte
    // file exist (24 bytes of version content on disk), yet usage
    // reflects the current content only: 8 bytes, counted once.
    let policy = RetentionPolicy {
        max_versions: 200,
        window: RetentionWindow::Off,
    };
    let (addr, _store) = start_server(policy);
    let file = create_file(&addr, "quota.bin", 8, "blob-quota");
    put_blob(&addr, "blob-quota", b"quota-v1");
    put_blob(&addr, "blob-quota", b"quota-v2");
    put_blob(&addr, "blob-quota", b"quota-v3");

    let (status, list) = list_versions(&addr, &file);
    assert_eq!(status, 200);
    assert_eq!(list["versions"].as_array().unwrap().len(), 3, "{list}");

    let (status, usage) = jrequest(&addr, "GET", "/api/v1/usage", Some(OWNER), None);
    assert_eq!(status, 200, "{usage}");
    assert_eq!(usage["usage_bytes"], 8, "{usage}");
    assert_eq!(usage["pooled_usage_bytes"], 8, "{usage}");
    assert_eq!(usage["trashed_bytes"], 0, "{usage}");
    assert_eq!(usage["by_owner"][0]["usage_bytes"], 8, "{usage}");
}
