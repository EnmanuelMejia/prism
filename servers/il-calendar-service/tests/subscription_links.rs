//! C-7 subscription links over real HTTP: create (raw token shown
//! exactly once, only its hash persisted) → unauthenticated feed
//! (the token IS the credential, rendering the calendar's current
//! state through the core serializer) → list / revoke management,
//! with the indistinguishable-404 rule for unknown / revoked /
//! expired tokens and restart persistence.

use il_calendar_service::{CalendarConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const OWNER: &str = "tok-owner";
const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// 2027-01-01T00:00:00Z.
const JAN1: i64 = 1_798_761_600;
const START: i64 = JAN1 + 12 * 3600;
const END: i64 = START + 3600;

fn start_server_on(store_path: PathBuf) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let config = CalendarConfig::with_auth(ServiceAuth::new(&[(OWNER, "owner-1"), (ALICE, "alice"), (BOB, "bob")], None));
        il_calendar_service::serve(listener, &store_path, config);
    });
    addr
}

fn start_server() -> (String, PathBuf) {
    let store_path = std::env::temp_dir().join(format!(
        "il-calendar-sub-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    (start_server_on(store_path.clone()), store_path)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String) {
    let (status, _headers, text) = request_full(addr, method, path, token, body);
    (status, text)
}

fn request_full(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, String, String) {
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
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let (headers, body_text) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    (status, headers.to_string(), body_text.to_string())
}

fn jrequest(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let (status, text) = request(addr, method, path, token, body);
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn create_calendar(addr: &str) -> String {
    let (status, resp) = jrequest(
        addr,
        "POST",
        "/api/v1/calendars",
        Some(OWNER),
        Some(&json!({ "name": "Subscribed" })),
    );
    assert_eq!(status, 201, "create calendar: {resp}");
    resp["id"].as_str().unwrap().to_string()
}

fn create_event(addr: &str, cal_id: &str, title: &str) {
    let (status, resp) = jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/events"),
        Some(OWNER),
        Some(&json!({ "title": title, "start": START, "end": END })),
    );
    assert_eq!(status, 201, "create event: {resp}");
}

fn create_link(addr: &str, token: &str, cal_id: &str, body: Value) -> (u16, Value) {
    jrequest(
        addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/subscription-links"),
        Some(token),
        Some(&body),
    )
}

fn feed(addr: &str, feed_path: &str) -> (u16, String, String) {
    request_full(addr, "GET", feed_path, None, None)
}

#[test]
fn create_then_feed_matches_authenticated_export_and_raw_token_is_never_stored() {
    let (addr, store_path) = start_server();
    let cal_id = create_calendar(&addr);
    create_event(&addr, &cal_id, "One");

    let (status, resp) = create_link(
        &addr,
        OWNER,
        &cal_id,
        json!({ "label": "Phone", "expires_at": null }),
    );
    assert_eq!(status, 201, "{resp}");
    let raw_token = resp["token"].as_str().unwrap().to_string();
    let feed_path = resp["feed_path"].as_str().unwrap().to_string();
    assert_eq!(feed_path, format!("/api/v1/subscription-links/{raw_token}"));
    let link = &resp["link"];
    assert_eq!(link["calendar_id"], cal_id);
    assert_eq!(link["label"], "Phone");
    assert_eq!(link["revoked"], false);
    assert_eq!(link["expires_at"], Value::Null);
    assert!(link["created_at"].as_i64().unwrap() > 0);
    // Metadata only: neither the create response's link view nor
    // any other field carries the token hash.
    let hash = il_platform::session_hash(&raw_token);
    assert!(link.get("token_hash").is_none(), "{link}");
    assert!(!resp.to_string().contains(&hash), "{resp}");

    // The authenticated export's bytes for the same calendar state.
    let (status, _h, export_bytes) =
        request_full(&addr, "GET", &format!("/api/v1/calendars/{cal_id}/export/ics"), Some(OWNER), None);
    assert_eq!(status, 200);

    // The feed: no Bearer at all, 200 text/calendar, identical bytes.
    let (status, headers, body) = feed(&addr, &feed_path);
    assert_eq!(status, 200, "{body}");
    assert!(headers.to_lowercase().contains("text/calendar"), "{headers}");
    assert_eq!(body, export_bytes);
    assert!(body.contains("SUMMARY:One\r\n"), "{body:?}");

    // The token is the credential: even a bogus Bearer is irrelevant
    // on the feed route, and the /ics alias serves the same bytes.
    let (status, _h, body2) = request_full(&addr, "GET", &feed_path, Some("bogus"), None);
    assert_eq!(status, 200);
    assert_eq!(body2, export_bytes);
    let (status, _h, body3) = feed(&addr, &format!("{feed_path}/ics"));
    assert_eq!(status, 200);
    assert_eq!(body3, export_bytes);

    // The persisted store holds the hash and NEVER the raw token.
    let disk = std::fs::read_to_string(&store_path).unwrap();
    assert!(!disk.contains(&raw_token), "raw subscription token must never be stored");
    assert!(disk.contains(&hash), "store should hold the token hash");
    assert!(disk.contains("subscription_links"), "{disk}");
}

#[test]
fn feed_is_live_events_added_after_creation_appear() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let (status, resp) = create_link(&addr, OWNER, &cal_id, json!({}));
    assert_eq!(status, 201, "{resp}");
    let feed_path = resp["feed_path"].as_str().unwrap().to_string();

    let (status, _h, body) = feed(&addr, &feed_path);
    assert_eq!(status, 200);
    assert!(!body.contains("LateAdd"), "{body:?}");

    create_event(&addr, &cal_id, "LateAdd");
    let (status, _h, body) = feed(&addr, &feed_path);
    assert_eq!(status, 200);
    assert!(body.contains("SUMMARY:LateAdd\r\n"), "{body:?}");
}

#[test]
fn revoked_expired_and_unknown_tokens_are_indistinguishable_404s() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    create_event(&addr, &cal_id, "One");

    // A link that will be revoked.
    let (status, resp) = create_link(&addr, OWNER, &cal_id, json!({}));
    assert_eq!(status, 201);
    let revoked_path = resp["feed_path"].as_str().unwrap().to_string();
    let revoked_id = resp["link"]["id"].as_str().unwrap().to_string();
    let (status, _h, body) = feed(&addr, &revoked_path);
    assert_eq!(status, 200, "{body}");

    // A link born expired (expiry in the past at fetch time).
    let (status, resp) = create_link(&addr, OWNER, &cal_id, json!({ "expires_at": 1 }));
    assert_eq!(status, 201, "{resp}");
    let expired_path = resp["feed_path"].as_str().unwrap().to_string();

    // Revoke the first link; revocation is immediate.
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal_id}/subscription-links/{revoked_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revoked"], true);

    let (s_revoked, b_revoked) = request(&addr, "GET", &revoked_path, None, None);
    let (s_expired, b_expired) = request(&addr, "GET", &expired_path, None, None);
    let (s_unknown, b_unknown) = request(
        &addr,
        "GET",
        "/api/v1/subscription-links/00000000000000000000000000000000-00000000000000000000000000000000",
        None,
        None,
    );
    assert_eq!(s_revoked, 404);
    assert_eq!(s_expired, 404);
    assert_eq!(s_unknown, 404);
    // Indistinguishable: identical status AND identical body.
    assert_eq!(b_revoked, b_expired);
    assert_eq!(b_expired, b_unknown);
    assert!(b_revoked.contains("not_found"), "{b_revoked}");

    // Listing shows both records with their state, metadata only.
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/subscription-links"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let links = body["subscription_links"].as_array().unwrap();
    assert_eq!(links.len(), 2);
    let revoked_row = links.iter().find(|l| l["id"] == revoked_id).unwrap();
    assert_eq!(revoked_row["revoked"], true);
    let expired_row = links.iter().find(|l| l["id"] != revoked_id).unwrap();
    assert_eq!(expired_row["revoked"], false);
    assert_eq!(expired_row["expires_at"], 1);
    assert!(links.iter().all(|l| l.get("token_hash").is_none()));
}

#[test]
fn subscription_link_access_control_matches_calendar_conventions() {
    let (addr, _store) = start_server();
    let cal_id = create_calendar(&addr);
    let (status, resp) = create_link(&addr, OWNER, &cal_id, json!({}));
    assert_eq!(status, 201);
    let link_id = resp["link"]["id"].as_str().unwrap().to_string();

    // Unauthenticated management is 401, as on every other route.
    for (method, path) in [
        ("POST", format!("/api/v1/calendars/{cal_id}/subscription-links")),
        ("GET", format!("/api/v1/calendars/{cal_id}/subscription-links")),
        ("DELETE", format!("/api/v1/calendars/{cal_id}/subscription-links/{link_id}")),
    ] {
        let (status, _) = jrequest(&addr, method, &path, None, Some(&json!({})));
        assert_eq!(status, 401, "{method} {path}");
    }

    // Bob has no access at all: create, list and revoke are all the
    // service's usual 404 isolation — he cannot even confirm the
    // calendar (or the link) exists.
    let (status, _) = create_link(&addr, BOB, &cal_id, json!({}));
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/subscription-links"),
        Some(BOB),
        None,
    );
    assert_eq!(status, 404);
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal_id}/subscription-links/{link_id}"),
        Some(BOB),
        None,
    );
    assert_eq!(status, 404);

    // Alice as Viewer: she can READ the calendar, so she may create
    // a link (the C-7 creation rule) — but management (list/revoke)
    // follows the share-management rule and is 403 for viewers.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": "alice", "role": "view" })),
    );
    assert_eq!(status, 201);
    let (status, alice_link) = create_link(&addr, ALICE, &cal_id, json!({}));
    assert_eq!(status, 201, "{alice_link}");
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/subscription-links"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "forbidden");
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal_id}/subscription-links/{link_id}"),
        Some(ALICE),
        None,
    );
    assert_eq!(status, 403);

    // Bob as Editor: management works — he can list and revoke.
    let (status, _) = jrequest(
        &addr,
        "POST",
        &format!("/api/v1/calendars/{cal_id}/shares"),
        Some(OWNER),
        Some(&json!({ "principal": "bob", "role": "edit" })),
    );
    assert_eq!(status, 201);
    let (status, body) = jrequest(
        &addr,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/subscription-links"),
        Some(BOB),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["subscription_links"].as_array().unwrap().len(), 2);
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal_id}/subscription-links/{link_id}"),
        Some(BOB),
        None,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revoked"], true);

    // Revoking a link id that does not exist on a visible calendar
    // is a typed 404.
    let (status, body) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal_id}/subscription-links/no-such-link"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(body["code"], "not_found");
}

#[test]
fn links_survive_restart_and_revocation_stays_revoked() {
    let (addr, store_path) = start_server();
    let cal_id = create_calendar(&addr);
    create_event(&addr, &cal_id, "Persisted");

    let (status, live) = create_link(&addr, OWNER, &cal_id, json!({ "label": "live" }));
    assert_eq!(status, 201);
    let live_path = live["feed_path"].as_str().unwrap().to_string();
    let (status, dead) = create_link(&addr, OWNER, &cal_id, json!({ "label": "dead" }));
    assert_eq!(status, 201);
    let dead_path = dead["feed_path"].as_str().unwrap().to_string();
    let dead_id = dead["link"]["id"].as_str().unwrap().to_string();
    let (status, _) = jrequest(
        &addr,
        "DELETE",
        &format!("/api/v1/calendars/{cal_id}/subscription-links/{dead_id}"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200);

    // Second instance over the same store file.
    let addr2 = start_server_on(store_path.clone());
    let (status, _h, body) = feed(&addr2, &live_path);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("SUMMARY:Persisted\r\n"), "{body:?}");
    let (status, _h, _b) = feed(&addr2, &dead_path);
    assert_eq!(status, 404);
    let (status, body) = jrequest(
        &addr2,
        "GET",
        &format!("/api/v1/calendars/{cal_id}/subscription-links"),
        Some(OWNER),
        None,
    );
    assert_eq!(status, 200, "{body}");
    let links = body["subscription_links"].as_array().unwrap();
    assert_eq!(links.len(), 2);
    assert_eq!(links.iter().filter(|l| l["revoked"] == true).count(), 1);
    assert_eq!(links.iter().filter(|l| l["revoked"] == false).count(), 1);
}

#[test]
fn old_shape_store_without_links_field_loads_intact() {
    let (addr, store_path) = start_server();
    let cal_id = create_calendar(&addr);
    create_event(&addr, &cal_id, "Legacy");

    // Rewrite the store in the pre-C-7 shape: no subscription_links
    // key at all. Serde-default discipline must load it intact.
    let mut stored: Value =
        serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
    assert!(stored.as_object_mut().unwrap().remove("subscription_links").is_some());
    let legacy_path = store_path.with_extension("legacy.json");
    std::fs::write(&legacy_path, stored.to_string()).unwrap();

    let addr2 = start_server_on(legacy_path);
    let (status, body) =
        jrequest(&addr2, "GET", &format!("/api/v1/calendars/{cal_id}"), Some(OWNER), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["name"], "Subscribed");
    // And the loaded store accepts new links whose feeds work.
    let (status, resp) = create_link(&addr2, OWNER, &cal_id, json!({}));
    assert_eq!(status, 201, "{resp}");
    let feed_path = resp["feed_path"].as_str().unwrap().to_string();
    let (status, _h, body) = feed(&addr2, &feed_path);
    assert_eq!(status, 200);
    assert!(body.contains("SUMMARY:Legacy\r\n"), "{body:?}");
}
