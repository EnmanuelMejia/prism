//! Lane L-44 rewire tests for `il-photos-service`: the
//! delegation paths onto `il-photos-core` that the pre-existing
//! `api_flow` contract tests do not cover, and the divergence
//! decisions documented in the lib docs. Each test pins one
//! decision so a future change cannot silently flip it:
//!
//! 1. Positive dimensions ADOPTED (create + PATCH).
//! 2. Cover-must-be-member ADOPTED for PATCH, service rule
//!    kept at CREATE.
//! 3. Duplicate `drive_blob_id`s still allowed (service wins).
//! 4. Album remove of a non-member still an idempotent 200
//!    (service wins over the core's `NotAlbumMember`).
//! 5. Empty `drive_blob_id` on PATCH now 400 (adopted).
//! 6. A pre-rewire-format `JsonStore` file loads unchanged
//!    (byte-compatible persistence, no migration), including
//!    a legacy width-0 record the old service could store.

use il_photos_service::{serve, PhotosConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane44-test-token";
const OWNER: &str = "user-enmanuel";
const OTHER: &str = "user-other";

fn start_with_path(store_path: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let config = PhotosConfig::new(ServiceAuth::new(&[TOKEN], None));
    std::thread::spawn(move || serve(listener, &store_path, config));
    addr
}

fn start(tag: &str) -> String {
    let store_path =
        std::env::temp_dir().join(format!("il-photos-l44-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    start_with_path(store_path)
}

fn request(addr: &str, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n{body_str}",
        body_str.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let text = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn must_photo(addr: &str, owner: &str, filename: &str, extra: Value) -> String {
    let mut body = json!({
        "owner": owner,
        "drive_blob_id": format!("blob-{filename}"),
        "filename": filename,
        "mime": "image/jpeg",
    });
    if let (Some(dst), Some(src)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let (status, photo) = request(addr, "POST", "/api/v1/photos", Some(&body));
    assert_eq!(status, 201, "create {filename}: {photo}");
    photo["id"].as_str().unwrap().to_string()
}

#[test]
fn positive_dimensions_adopted_on_create_and_patch() {
    let addr = start("dims");
    // Create: a present 0 dimension is the core's
    // InvalidDimensions, surfaced as a typed 400.
    for extra in [json!({ "width": 0 }), json!({ "height": 0 }), json!({ "width": 0, "height": 0 })] {
        let mut body = json!({
            "owner": OWNER, "drive_blob_id": "b-zero", "filename": "zero.jpg", "mime": "image/jpeg",
        });
        if let (Some(dst), Some(src)) = (body.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        let (status, err) = request(&addr, "POST", "/api/v1/photos", Some(&body));
        assert_eq!(status, 400, "{extra}: {err}");
        assert_eq!(err["code"], "invalid_dimensions", "{extra}");
    }
    // A positive dimension is still fine, and PATCHing one to
    // 0 is refused the same way (the record keeps its value).
    let id = must_photo(&addr, OWNER, "ok.jpg", json!({ "width": 800, "height": 600 }));
    let (status, err) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/photos/{id}"),
        Some(&json!({ "owner": OWNER, "width": 0 })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "invalid_dimensions");
    let (status, got) = request(&addr, "GET", &format!("/api/v1/photos/{id}?owner={OWNER}"), None);
    assert_eq!(status, 200);
    assert_eq!(got["width"], 800);
    // Divergence 6: an empty drive_blob_id on PATCH is 400,
    // where the old service silently stored it.
    let (status, err) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/photos/{id}"),
        Some(&json!({ "owner": OWNER, "drive_blob_id": "  " })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_request");
}

#[test]
fn duplicate_blob_ids_still_allowed() {
    let addr = start("dupblob");
    // Divergence 3 (service wins): two records may reference
    // the same Drive blob; the core's DuplicateBlobId does
    // not apply at this API because identity is the surrogate
    // id, not the blob reference.
    let first = must_photo(&addr, OWNER, "first.jpg", json!({ "drive_blob_id": "blob-shared" }));
    let second = must_photo(&addr, OWNER, "second.jpg", json!({ "drive_blob_id": "blob-shared" }));
    assert_ne!(first, second);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/photos?owner={OWNER}"), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 2);
}

#[test]
fn cover_member_rule_split_create_vs_patch() {
    let addr = start("cover");
    let member = must_photo(&addr, OWNER, "member.jpg", json!({}));
    let outsider = must_photo(&addr, OWNER, "outsider.jpg", json!({}));
    let foreign = must_photo(&addr, OTHER, "foreign.jpg", json!({}));

    // CREATE (service wins): a named cover that is the
    // owner's own photo is accepted on the empty album,
    // member or not — the core's member rule cannot apply
    // to an album with no members yet.
    let (status, album) = request(
        &addr,
        "POST",
        "/api/v1/albums",
        Some(&json!({ "owner": OWNER, "name": "Created", "cover_photo_id": outsider })),
    );
    assert_eq!(status, 201, "{album}");
    assert_eq!(album["cover_photo_id"], outsider);

    // A fresh album for the PATCH rule.
    let (status, album) = request(
        &addr,
        "POST",
        "/api/v1/albums",
        Some(&json!({ "owner": OWNER, "name": "Patched" })),
    );
    assert_eq!(status, 201);
    let album_id = album["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/albums/{album_id}/photos"),
        Some(&json!({ "owner": OWNER, "photo_id": member })),
    );
    assert_eq!(status, 200);

    // PATCH (core adopted): an owned but non-member cover is
    // a typed 400; a foreign cover is still 404 (the original
    // ownership rule runs first); a member cover succeeds.
    let (status, err) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/albums/{album_id}"),
        Some(&json!({ "owner": OWNER, "cover_photo_id": outsider })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "cover_not_member");
    let (status, _) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/albums/{album_id}"),
        Some(&json!({ "owner": OWNER, "cover_photo_id": foreign })),
    );
    assert_eq!(status, 404);
    let (status, album) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/albums/{album_id}"),
        Some(&json!({ "owner": OWNER, "cover_photo_id": member })),
    );
    assert_eq!(status, 200);
    assert_eq!(album["cover_photo_id"], member);
}

#[test]
fn album_remove_nonmember_stays_idempotent_200() {
    let addr = start("rmnonmember");
    let p1 = must_photo(&addr, OWNER, "in.jpg", json!({}));
    let p2 = must_photo(&addr, OWNER, "out.jpg", json!({}));
    let (status, album) = request(
        &addr,
        "POST",
        "/api/v1/albums",
        Some(&json!({ "owner": OWNER, "name": "Keep" })),
    );
    assert_eq!(status, 201);
    let album_id = album["id"].as_str().unwrap().to_string();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/albums/{album_id}/photos"),
        Some(&json!({ "owner": OWNER, "photo_id": p1 })),
    );
    assert_eq!(status, 200);

    // Divergence 4 (service wins): the core answers
    // NotAlbumMember here; the API keeps its historical
    // idempotent 200 with the album unchanged — for an owned
    // non-member and for a photo id that does not exist.
    for target in [&p2, &"no-such-photo".to_string()] {
        let (status, album) = request(
            &addr,
            "DELETE",
            &format!("/api/v1/albums/{album_id}/photos/{target}?owner={OWNER}"),
            None,
        );
        assert_eq!(status, 200, "remove {target}");
        assert_eq!(album["photo_ids"], json!([p1]), "remove {target}");
    }
}

#[test]
fn pre_rewire_store_format_loads_without_migration() {
    // A store file in exactly the pre-rewire serde shape
    // (the Store record types were not changed by L-44),
    // including a legacy width-0 record the old service
    // accepted and the core would now reject on create.
    let store_path =
        std::env::temp_dir().join(format!("il-photos-l44-{}-fixture.json", std::process::id()));
    let fixture = json!({
        "photos": [{
            "id": "legacy-photo-1",
            "owner": OWNER,
            "drive_blob_id": "blob-legacy",
            "filename": "legacy.jpg",
            "mime": "image/jpeg",
            "width": 0,
            "height": 600,
            "taken_at": 1709251200,
            "imported_at": 1709251200,
            "favorite": false,
            "archived": false
        }],
        "albums": [{
            "id": "legacy-album-1",
            "owner": OWNER,
            "name": "Legacy",
            "photo_ids": ["legacy-photo-1"],
            "cover_photo_id": "legacy-photo-1"
        }],
        "grants": []
    });
    std::fs::write(&store_path, fixture.to_string()).unwrap();
    let addr = start_with_path(store_path);

    // The record loads and reads back verbatim...
    let (status, got) = request(&addr, "GET", &format!("/api/v1/photos/legacy-photo-1?owner={OWNER}"), None);
    assert_eq!(status, 200, "{got}");
    assert_eq!(got["filename"], "legacy.jpg");
    assert_eq!(got["width"], 0);
    // ...the album graph built over it works...
    let (status, album) = request(&addr, "GET", &format!("/api/v1/albums/legacy-album-1?owner={OWNER}"), None);
    assert_eq!(status, 200, "{album}");
    assert_eq!(album["photos"].as_array().unwrap().len(), 1);
    assert_eq!(album["cover_photo_id"], "legacy-photo-1");
    // ...the timeline buckets it by its taken_at...
    let (status, tl) = request(&addr, "GET", &format!("/api/v1/timeline?owner={OWNER}"), None);
    assert_eq!(status, 200);
    assert_eq!(tl["buckets"][0]["month"], "2024-03");
    // ...and an unrelated PATCH still succeeds: untouched
    // legacy fields are not re-validated under the new rules.
    let (status, upd) = request(
        &addr,
        "PATCH",
        "/api/v1/photos/legacy-photo-1",
        Some(&json!({ "owner": OWNER, "favorite": true })),
    );
    assert_eq!(status, 200, "{upd}");
    assert_eq!(upd["favorite"], true);
    assert_eq!(upd["width"], 0);
}
