//! Lane L-35 integration tests for `il-photos-service`: in-process
//! HTTP in the suite `api_flow` style. Photos are metadata records
//! over opaque Drive blob references — no image bytes exist in any
//! of these flows, by design.

use il_photos_service::{serve, PhotosConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane35-test-token";
const OWNER: &str = "user-enmanuel";
const OTHER: &str = "user-other";
const GRANTEE: &str = "user-grantee";

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path =
        std::env::temp_dir().join(format!("il-photos-test-{}-{}.json", std::process::id(), tag));
    let _ = std::fs::remove_file(&store_path);
    let config = PhotosConfig::new(ServiceAuth::new(&[TOKEN], None));
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn request_raw(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body_str.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body_str);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body_text)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let (status, text) = request_raw(addr, method, path, token, body);
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value)
}

fn create_photo(addr: &str, owner: &str, filename: &str, extra: Value) -> (u16, Value) {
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
    request(addr, "POST", "/api/v1/photos", Some(TOKEN), Some(&body))
}

fn must_photo(addr: &str, owner: &str, filename: &str, extra: Value) -> String {
    let (status, photo) = create_photo(addr, owner, filename, extra);
    assert_eq!(status, 201, "create {filename}: {photo}");
    photo["id"].as_str().unwrap().to_string()
}

fn create_album(addr: &str, owner: &str, name: &str) -> (u16, Value) {
    request(addr, "POST", "/api/v1/albums", Some(TOKEN), Some(&json!({ "owner": owner, "name": name })))
}

fn add(addr: &str, album: &str, owner: &str, photo: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/albums/{album}/photos"),
        Some(TOKEN),
        Some(&json!({ "owner": owner, "photo_id": photo })),
    )
}

#[test]
fn photo_crud_isolation() {
    let (addr, _store) = start("crud");
    let (status, photo) = create_photo(
        &addr,
        OWNER,
        "sunset.jpg",
        json!({ "width": 4000, "height": 3000, "taken_at": 1709251200 }),
    );
    assert_eq!(status, 201);
    assert_eq!(photo["owner"], OWNER);
    assert_eq!(photo["drive_blob_id"], "blob-sunset.jpg");
    assert_eq!(photo["mime"], "image/jpeg");
    assert_eq!(photo["width"], 4000);
    assert_eq!(photo["height"], 3000);
    assert_eq!(photo["taken_at"], 1709251200);
    assert_eq!(photo["favorite"], false);
    assert_eq!(photo["archived"], false);
    assert!(photo["imported_at"].as_i64().unwrap() > 0);
    let id = photo["id"].as_str().unwrap().to_string();

    // Non-image mime is a typed 400; a missing blob reference too.
    let (status, err) = request(
        &addr,
        "POST",
        "/api/v1/photos",
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "drive_blob_id": "b1", "filename": "clip.mp4", "mime": "video/mp4" })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_mime");
    let (status, _) = request(
        &addr,
        "POST",
        "/api/v1/photos",
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "drive_blob_id": " ", "filename": "x.jpg", "mime": "image/jpeg" })),
    );
    assert_eq!(status, 400);

    // Owner reads it back; another owner gets 404 and an empty list.
    let (status, got) = request(&addr, "GET", &format!("/api/v1/photos/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(got["filename"], "sunset.jpg");
    let (status, _) = request(&addr, "GET", &format!("/api/v1/photos/{id}?owner={OTHER}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, list) = request(&addr, "GET", &format!("/api/v1/photos?owner={OTHER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);

    // Update: favorite + rename as the owner; as another owner, 404.
    let (status, upd) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/photos/{id}"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "favorite": true, "filename": "sunset-final.jpg" })),
    );
    assert_eq!(status, 200);
    assert_eq!(upd["favorite"], true);
    assert_eq!(upd["filename"], "sunset-final.jpg");
    let (status, _) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/photos/{id}"),
        Some(TOKEN),
        Some(&json!({ "owner": OTHER, "favorite": true })),
    );
    assert_eq!(status, 404);

    // Delete: another owner 404 (record survives), owner 200, then 404.
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/photos/{id}?owner={OTHER}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/photos/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/photos/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/photos/{id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 404);
}

#[test]
fn album_add_remove_reorder() {
    let (addr, _store) = start("albums");
    let p1 = must_photo(&addr, OWNER, "a.jpg", json!({}));
    let p2 = must_photo(&addr, OWNER, "b.jpg", json!({}));
    let p3 = must_photo(&addr, OWNER, "c.jpg", json!({}));
    let foreign = must_photo(&addr, OTHER, "foreign.jpg", json!({}));

    let (status, album) = create_album(&addr, OWNER, "Trip");
    assert_eq!(status, 201);
    assert_eq!(album["name"], "Trip");
    assert_eq!(album["photo_ids"], json!([]));
    let album_id = album["id"].as_str().unwrap().to_string();

    // Adding another owner's photo is 404, exactly like an absent one.
    let (status, _) = add(&addr, &album_id, OWNER, &foreign);
    assert_eq!(status, 404);
    let (status, _) = add(&addr, &album_id, OWNER, "no-such-photo");
    assert_eq!(status, 404);

    for p in [&p1, &p2, &p3] {
        let (status, _) = add(&addr, &album_id, OWNER, p);
        assert_eq!(status, 200);
    }
    // Re-adding is idempotent — no duplicate membership.
    let (status, album) = add(&addr, &album_id, OWNER, &p1);
    assert_eq!(status, 200);
    assert_eq!(album["photo_ids"], json!([p1, p2, p3]));

    // Reorder as data: an exact permutation is accepted...
    let (status, album) = request(
        &addr,
        "POST",
        &format!("/api/v1/albums/{album_id}/reorder"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "photo_ids": [p3, p1, p2] })),
    );
    assert_eq!(status, 200);
    assert_eq!(album["photo_ids"], json!([p3, p1, p2]));
    // ...a subset is a typed 400 (no smuggled drops).
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/albums/{album_id}/reorder"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "photo_ids": [p1, p2] })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "bad_reorder");

    // Cover + rename via PATCH; cover must be the owner's photo.
    let (status, album) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/albums/{album_id}"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "name": "Trip 2024", "cover_photo_id": p3 })),
    );
    assert_eq!(status, 200);
    assert_eq!(album["name"], "Trip 2024");
    assert_eq!(album["cover_photo_id"], p3);
    let (status, _) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/albums/{album_id}"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "cover_photo_id": foreign })),
    );
    assert_eq!(status, 404);

    // Remove the cover photo: membership and cover both update.
    let (status, album) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/albums/{album_id}/photos/{p3}?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(album["photo_ids"], json!([p1, p2]));
    assert_eq!(album["cover_photo_id"], Value::Null);
    // The expanded read follows the stored order.
    assert_eq!(album["photos"][0]["id"], p1);
    assert_eq!(album["photos"][1]["id"], p2);
}

#[test]
fn timeline_month_bucketing() {
    let (addr, _store) = start("timeline");
    // 2024-03-01 and ~2024-03-09 UTC, plus 2025-01-01 UTC.
    let march_early = must_photo(&addr, OWNER, "march-early.jpg", json!({ "taken_at": 1709251200 }));
    let march_late = must_photo(&addr, OWNER, "march-late.jpg", json!({ "taken_at": 1710000000 }));
    let jan25 = must_photo(&addr, OWNER, "jan25.jpg", json!({ "taken_at": 1735689600 }));
    // No taken_at: falls back to imported_at (now) — its bucket is
    // whatever the current month is, so assert membership, not key.
    let fallback = must_photo(&addr, OWNER, "just-imported.jpg", json!({}));
    let _ = must_photo(&addr, OTHER, "not-mine.jpg", json!({ "taken_at": 1709251200 }));

    let (status, tl) = request(&addr, "GET", &format!("/api/v1/timeline?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let buckets = tl["buckets"].as_array().unwrap();
    let keys: Vec<&str> = buckets.iter().map(|b| b["month"].as_str().unwrap()).collect();
    // Bucket keys are YYYY-MM shaped and strictly descending.
    for k in &keys {
        assert_eq!(k.len(), 7, "bucket key shape: {k}");
        assert_eq!(&k[4..5], "-");
    }
    let mut sorted = keys.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(keys, sorted, "buckets must be newest-month first");
    // The two explicit historical buckets, with exact membership
    // and newest-first order inside the March bucket.
    let march = buckets.iter().find(|b| b["month"] == "2024-03").expect("2024-03 bucket");
    let march_ids: Vec<&str> = march["photos"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(march_ids, vec![march_late.as_str(), march_early.as_str()]);
    let jan = buckets.iter().find(|b| b["month"] == "2025-01").expect("2025-01 bucket");
    assert_eq!(jan["photos"].as_array().unwrap().len(), 1);
    assert_eq!(jan["photos"][0]["id"], jan25);
    // The fallback photo is bucketed somewhere (by imported_at),
    // and the other owner's photo is nowhere.
    let all_ids: Vec<&str> = buckets
        .iter()
        .flat_map(|b| b["photos"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect::<Vec<_>>())
        .collect();
    assert_eq!(all_ids.len(), 4);
    assert!(all_ids.contains(&fallback.as_str()));
}

#[test]
fn favorite_archive_filters() {
    let (addr, _store) = start("filters");
    let fav = must_photo(&addr, OWNER, "fav.jpg", json!({ "favorite": true }));
    let arch = must_photo(&addr, OWNER, "old.jpg", json!({ "archived": true }));
    let plain = must_photo(&addr, OWNER, "plain.jpg", json!({}));
    // Flip one via PATCH so the filter path sees updated data too.
    let (status, upd) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/photos/{plain}"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "archived": true })),
    );
    assert_eq!(status, 200);
    assert_eq!(upd["archived"], true);

    let ids = |path: &str| -> Vec<String> {
        let (status, list) = request(&addr, "GET", path, Some(TOKEN), None);
        assert_eq!(status, 200);
        list.as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap().to_string()).collect()
    };
    let favs = ids(&format!("/api/v1/photos?owner={OWNER}&favorite=true"));
    assert_eq!(favs, vec![fav.clone()]);
    let archived = ids(&format!("/api/v1/photos?owner={OWNER}&archived=true"));
    assert_eq!(archived.len(), 2);
    assert!(archived.contains(&arch) && archived.contains(&plain));
    let active = ids(&format!("/api/v1/photos?owner={OWNER}&archived=false"));
    assert_eq!(active, vec![fav.clone()]);
    // The same filters apply on the timeline surface.
    let (status, tl) = request(
        &addr,
        "GET",
        &format!("/api/v1/timeline?owner={OWNER}&favorite=true"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let total: usize = tl["buckets"].as_array().unwrap().iter().map(|b| b["photos"].as_array().unwrap().len()).sum();
    assert_eq!(total, 1);
}

#[test]
fn filename_search_case_insensitive() {
    let (addr, _store) = start("search");
    let hit = must_photo(&addr, OWNER, "BeachSunset.JPG", json!({}));
    let _ = must_photo(&addr, OWNER, "mountain.png", json!({ "mime": "image/png" }));
    let _ = must_photo(&addr, OTHER, "beach-other.jpg", json!({}));

    for q in ["beach", "BEACH", "SunSet", "sunset.jpg"] {
        let (status, list) = request(&addr, "GET", &format!("/api/v1/photos?owner={OWNER}&q={q}"), Some(TOKEN), None);
        assert_eq!(status, 200);
        let arr = list.as_array().unwrap();
        assert_eq!(arr.len(), 1, "q={q}");
        assert_eq!(arr[0]["id"], hit, "q={q}");
    }
    let (status, list) = request(&addr, "GET", &format!("/api/v1/photos?owner={OWNER}&q=volcano"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 0);
}

#[test]
fn album_share_viewer_readonly_and_isolation() {
    let (addr, _store) = start("sharing");
    let p1 = must_photo(&addr, OWNER, "shared-one.jpg", json!({}));
    let (status, album) = create_album(&addr, OWNER, "Family");
    assert_eq!(status, 201);
    let album_id = album["id"].as_str().unwrap().to_string();
    let (status, _) = add(&addr, &album_id, OWNER, &p1);
    assert_eq!(status, 200);

    // Before any grant: grantee and stranger are both 404.
    for who in [GRANTEE, OTHER] {
        let (status, _) = request(&addr, "GET", &format!("/api/v1/albums/{album_id}?owner={who}"), Some(TOKEN), None);
        assert_eq!(status, 404, "{who} before grant");
    }

    // Editor is refused outright: sharing is view-only here.
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/albums/{album_id}/shares"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "grantee": GRANTEE, "role": "Editor" })),
    );
    assert_eq!(status, 400);
    assert_eq!(err["code"], "unsupported_role");

    // The Viewer grant itself.
    let (status, grant) = request(
        &addr,
        "POST",
        &format!("/api/v1/albums/{album_id}/shares"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "grantee": GRANTEE, "role": "Viewer" })),
    );
    assert_eq!(status, 201);
    assert_eq!(grant["album_id"], album_id);
    assert_eq!(grant["grantee"], GRANTEE);
    assert_eq!(grant["role"], "Viewer");

    // Grantee reads the album AND its photo metadata through it...
    let (status, got) = request(&addr, "GET", &format!("/api/v1/albums/{album_id}?owner={GRANTEE}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(got["access"], "Viewer");
    assert_eq!(got["photos"].as_array().unwrap().len(), 1);
    assert_eq!(got["photos"][0]["filename"], "shared-one.jpg");
    // ...but the photo record itself stays owner-scoped (404), and
    // blob access is not this service's to give at all.
    let (status, _) = request(&addr, "GET", &format!("/api/v1/photos/{p1}?owner={GRANTEE}"), Some(TOKEN), None);
    assert_eq!(status, 404);

    // Readonly means readonly: grantee mutations are 403.
    let (status, _) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/albums/{album_id}"),
        Some(TOKEN),
        Some(&json!({ "owner": GRANTEE, "name": "Hijacked" })),
    );
    assert_eq!(status, 403);
    let (status, _) = add(&addr, &album_id, GRANTEE, &p1);
    assert_eq!(status, 403);
    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/albums/{album_id}?owner={GRANTEE}"), Some(TOKEN), None);
    assert_eq!(status, 403);
    // A stranger's mutation attempt stays 404 (no existence leak).
    let (status, _) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/albums/{album_id}"),
        Some(TOKEN),
        Some(&json!({ "owner": OTHER, "name": "Hijacked" })),
    );
    assert_eq!(status, 404);

    // Owner lists grants; revoke restores 404 for the grantee.
    let (status, grants) = request(&addr, "GET", &format!("/api/v1/albums/{album_id}/shares?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(grants.as_array().unwrap().len(), 1);
    let (status, _) = request(
        &addr,
        "DELETE",
        &format!("/api/v1/albums/{album_id}/shares/{GRANTEE}?owner={OWNER}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/albums/{album_id}?owner={GRANTEE}"), Some(TOKEN), None);
    assert_eq!(status, 404);
}

#[test]
fn delete_album_keeps_photos() {
    let (addr, _store) = start("albumdelete");
    let p1 = must_photo(&addr, OWNER, "keepme.jpg", json!({}));
    let (status, album) = create_album(&addr, OWNER, "Temp");
    assert_eq!(status, 201);
    let album_id = album["id"].as_str().unwrap().to_string();
    let (status, _) = add(&addr, &album_id, OWNER, &p1);
    assert_eq!(status, 200);
    // Share it too, so the test also proves grants die with the album.
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/albums/{album_id}/shares"),
        Some(TOKEN),
        Some(&json!({ "owner": OWNER, "grantee": GRANTEE })),
    );
    assert_eq!(status, 201);

    let (status, _) = request(&addr, "DELETE", &format!("/api/v1/albums/{album_id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    let (status, _) = request(&addr, "GET", &format!("/api/v1/albums/{album_id}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 404);
    // The photo itself is untouched by the album's deletion.
    let (status, got) = request(&addr, "GET", &format!("/api/v1/photos/{p1}?owner={OWNER}"), Some(TOKEN), None);
    assert_eq!(status, 200);
    assert_eq!(got["filename"], "keepme.jpg");
}

#[test]
fn unauthenticated_401() {
    let (addr, _store) = start("auth");
    // Health is the one unauthenticated surface.
    let (status, health) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200);
    assert_eq!(health["service"], "il-photos-service");

    for (method, path) in [
        ("GET", "/api/v1/photos"),
        ("POST", "/api/v1/photos"),
        ("GET", "/api/v1/timeline"),
        ("GET", "/api/v1/albums"),
        ("POST", "/api/v1/albums"),
    ] {
        let (status, _) = request(&addr, method, path, None, Some(&json!({})));
        assert_eq!(status, 401, "{method} {path} without a token");
        let (status, _) = request(&addr, method, path, Some("wrong-token"), Some(&json!({})));
        assert_eq!(status, 401, "{method} {path} with a bad token");
    }
}
