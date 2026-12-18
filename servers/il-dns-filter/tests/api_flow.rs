//! End-to-end exercise of the Interstitium DNS Filter API over
//! real HTTP. Covers every behavior the lane brief names,
//! including the honesty seams: the production list feed is
//! NotWired (a sync records a `not_wired` attempt, imports
//! nothing, and membership stays empty), a test double feed --
//! named as such -- is the only way membership enters in tests,
//! and decisions are recorded in the query log ONLY when a
//! caller invokes the record-decision endpoint (the service
//! does not intercept real DNS traffic).

use il_dns_filter::{DnsConfig, FeedError, ListFeed, ListMembership, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const ALICE: &str = "tok-alice";
const BOB: &str = "tok-bob";

/// Test double feed: returns a fixed, in-test membership set.
/// This is the ONLY feed that imports anything in these tests.
struct TestDoubleFeed {
    entries: Vec<ListMembership>,
}

impl ListFeed for TestDoubleFeed {
    fn name(&self) -> &str {
        "test-double"
    }
    fn fetch(&self) -> Result<Vec<ListMembership>, FeedError> {
        Ok(self.entries.clone())
    }
}

fn member(list_id: &str, domain: &str) -> ListMembership {
    ListMembership { list_id: list_id.to_string(), domain: domain.to_string() }
}

fn auth_config() -> DnsConfig {
    DnsConfig {
        auth: ServiceAuth::new(&[(ALICE, "alice@example.com"), (BOB, "bob@example.com")], None),
    }
}

fn fresh_store() -> PathBuf {
    let store_path = std::env::temp_dir().join(format!(
        "il-dns-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    store_path
}

/// `feed_entries = None` starts the PRODUCTION server
/// (NotWiredListFeed); `Some(entries)` starts one driven by the
/// test double feed carrying exactly those entries.
fn start_server(feed_entries: Option<Vec<ListMembership>>) -> String {
    let store_path = fresh_store();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || match feed_entries {
        Some(entries) => {
            il_dns_filter::serve_with_feed(
                listener,
                &store_path,
                auth_config(),
                Arc::new(TestDoubleFeed { entries }),
            );
        }
        None => {
            il_dns_filter::serve(listener, &store_path, auth_config());
        }
    });
    addr
}

fn request(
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
    let status: u16 =
        raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(body_text).unwrap_or(Value::Null))
}

fn create_profile(addr: &str, token: &str, name: &str, mode: &str) -> Value {
    let (status, body) = request(
        addr,
        "POST",
        "/api/v1/profiles",
        Some(token),
        Some(&json!({ "name": name, "mode": mode })),
    );
    assert_eq!(status, 201, "profile create: {body}");
    body
}

fn subscribe(addr: &str, token: &str, profile_id: &str, list_id: &str) -> Value {
    let (status, body) = request(
        addr,
        "POST",
        &format!("/api/v1/profiles/{profile_id}/subscriptions"),
        Some(token),
        Some(&json!({ "list_id": list_id })),
    );
    assert_eq!(status, 201, "subscribe: {body}");
    body
}

fn add_rule(
    addr: &str,
    token: &str,
    profile_id: &str,
    domain: &str,
    wildcard: bool,
    action: &str,
) -> Value {
    let (status, body) = request(
        addr,
        "POST",
        &format!("/api/v1/profiles/{profile_id}/rules"),
        Some(token),
        Some(&json!({ "domain": domain, "wildcard": wildcard, "action": action })),
    );
    assert_eq!(status, 201, "rule create: {body}");
    body
}

fn decide(addr: &str, token: &str, profile_id: &str, domain: &str) -> Value {
    let (status, body) = request(
        addr,
        "POST",
        &format!("/api/v1/profiles/{profile_id}/decide"),
        Some(token),
        Some(&json!({ "domain": domain })),
    );
    assert_eq!(status, 200, "decide: {body}");
    body
}

#[test]
fn profile_crud_isolation() {
    let addr = start_server(None);
    let profile = create_profile(&addr, ALICE, "Home", "blocklists_and_custom");
    assert_eq!(profile["account_id"], "alice@example.com");
    assert_eq!(profile["mode"], "blocklists_and_custom");
    assert_eq!(profile["name"], "Home");
    let id = profile["id"].as_str().unwrap().to_string();

    // Invalid mode -> 400 typed.
    let (status, body) = request(
        &addr,
        "POST",
        "/api/v1/profiles",
        Some(ALICE),
        Some(&json!({ "name": "x", "mode": "everything" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_filter_mode");

    // List + get for the owner.
    let (status, body) = request(&addr, "GET", "/api/v1/profiles", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["profiles"].as_array().unwrap().len(), 1);
    let (status, body) =
        request(&addr, "GET", &format!("/api/v1/profiles/{id}"), Some(ALICE), None);
    assert_eq!(status, 200, "{body}");

    // Patch mode + name.
    let (status, body) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/profiles/{id}"),
        Some(ALICE),
        Some(&json!({ "mode": "off", "name": "Off profile" })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["mode"], "off");
    assert_eq!(body["name"], "Off profile");

    // Bob: 404 on get/patch/delete, empty list -- never a hint.
    let (status, body) = request(&addr, "GET", &format!("/api/v1/profiles/{id}"), Some(BOB), None);
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["code"], "not_found");
    let (status, _b) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/profiles/{id}"),
        Some(BOB),
        Some(&json!({ "mode": "blocklists" })),
    );
    assert_eq!(status, 404);
    let (status, _b) =
        request(&addr, "DELETE", &format!("/api/v1/profiles/{id}"), Some(BOB), None);
    assert_eq!(status, 404);
    let (status, body) = request(&addr, "GET", "/api/v1/profiles", Some(BOB), None);
    assert_eq!(status, 200);
    assert_eq!(body["profiles"].as_array().unwrap().len(), 0);
    // Bob cannot add rules/subscriptions to Alice's profile either.
    let (status, _b) = request(
        &addr,
        "POST",
        &format!("/api/v1/profiles/{id}/rules"),
        Some(BOB),
        Some(&json!({ "domain": "x.example.com", "action": "block" })),
    );
    assert_eq!(status, 404);
    let (status, _b) = request(
        &addr,
        "POST",
        &format!("/api/v1/profiles/{id}/subscriptions"),
        Some(BOB),
        Some(&json!({ "list_id": "oisd-basic" })),
    );
    assert_eq!(status, 404);

    // Unauthenticated -> 401 typed.
    let (status, body) = request(&addr, "GET", "/api/v1/profiles", None, None);
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["code"], "unauthorized");

    // Owner delete, then gone.
    let (status, _b) = request(&addr, "DELETE", &format!("/api/v1/profiles/{id}"), Some(ALICE), None);
    assert_eq!(status, 200);
    let (status, _b) = request(&addr, "GET", &format!("/api/v1/profiles/{id}"), Some(ALICE), None);
    assert_eq!(status, 404);
}

#[test]
fn custom_block_and_allow_precedence() {
    let addr = start_server(Some(vec![member("oisd-basic", "evil.example.com")]));
    let profile = create_profile(&addr, ALICE, "Custom", "blocklists_and_custom");
    let pid = profile["id"].as_str().unwrap().to_string();
    subscribe(&addr, ALICE, &pid, "oisd-basic");
    let (status, body) = request(&addr, "POST", "/api/v1/sync", Some(ALICE), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imported"], 1);

    // List membership alone blocks.
    let d = decide(&addr, ALICE, &pid, "evil.example.com");
    assert_eq!(d["outcome"], "block");
    assert_eq!(d["reason"], "list_membership");
    assert_eq!(d["list_id"], "oisd-basic");

    // An exact custom BLOCK still blocks (custom class first,
    // reason becomes custom_rule).
    add_rule(&addr, ALICE, &pid, "evil.example.com", false, "block");
    let d = decide(&addr, ALICE, &pid, "evil.example.com");
    assert_eq!(d["outcome"], "block");
    assert_eq!(d["reason"], "custom_rule");

    // A wildcard ALLOW beats the exact block AND the list entry:
    // precedence is by class (allow > block > list), not
    // specificity. (The duplicate rule key is domain+wildcard,
    // so the wildcard allow coexists with the exact block.)
    add_rule(&addr, ALICE, &pid, "example.com", true, "allow");
    let d = decide(&addr, ALICE, &pid, "evil.example.com");
    assert_eq!(d["outcome"], "allow");
    assert_eq!(d["reason"], "custom_rule");

    // Duplicate rule (same domain + wildcard flag) -> 409 typed,
    // even with the other action.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/profiles/{pid}/rules"),
        Some(ALICE),
        Some(&json!({ "domain": "EVIL.example.com.", "wildcard": false, "action": "allow" })),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "duplicate_rule");

    // Duplicate subscription -> 409 typed.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/profiles/{pid}/subscriptions"),
        Some(ALICE),
        Some(&json!({ "list_id": "oisd-basic" })),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "duplicate_subscription");
}

#[test]
fn wildcard_matches_subdomain_not_apex() {
    let addr = start_server(None);
    let profile = create_profile(&addr, ALICE, "Wild", "blocklists_and_custom");
    let pid = profile["id"].as_str().unwrap().to_string();
    let rule = add_rule(&addr, ALICE, &pid, "Example.COM", true, "block");
    assert_eq!(rule["domain"], "example.com");
    assert_eq!(rule["wildcard"], true);

    // Subdomains (one or more labels) block.
    assert_eq!(decide(&addr, ALICE, &pid, "ads.example.com")["outcome"], "block");
    assert_eq!(decide(&addr, ALICE, &pid, "deep.ads.example.com")["outcome"], "block");
    // The apex itself does NOT match the wildcard rule.
    let apex = decide(&addr, ALICE, &pid, "example.com");
    assert_eq!(apex["outcome"], "allow");
    assert_eq!(apex["reason"], "no_match");
    // A merely-suffixed lookalike does not match either.
    assert_eq!(decide(&addr, ALICE, &pid, "notexample.com")["outcome"], "allow");
    assert_eq!(decide(&addr, ALICE, &pid, "example.com.evil.test")["outcome"], "allow");

    // An exact rule for the apex blocks the apex only.
    add_rule(&addr, ALICE, &pid, "example.com", false, "block");
    assert_eq!(decide(&addr, ALICE, &pid, "example.com")["outcome"], "block");
}

#[test]
fn list_membership_blocks_via_test_double_only() {
    // Membership enters ONLY through the test double feed.
    let addr = start_server(Some(vec![
        member("hagezi-pro", "tracker.example.com"),
        member("oisd-basic", "ads.example.com"),
    ]));
    let profile = create_profile(&addr, ALICE, "Lists", "blocklists");
    let pid = profile["id"].as_str().unwrap().to_string();
    subscribe(&addr, ALICE, &pid, "hagezi-pro");

    // Before sync, membership is empty: nothing blocks.
    assert_eq!(decide(&addr, ALICE, &pid, "tracker.example.com")["outcome"], "allow");

    let (status, body) = request(&addr, "POST", "/api/v1/sync", Some(ALICE), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["feed"], "test-double");
    assert_eq!(body["imported"], 2);
    assert_eq!(body["membership_size"], 2);

    // Subscribed list blocks its exact domain, with its list_id.
    let d = decide(&addr, ALICE, &pid, "tracker.example.com");
    assert_eq!(d["outcome"], "block");
    assert_eq!(d["reason"], "list_membership");
    assert_eq!(d["list_id"], "hagezi-pro");
    // The OTHER list's domain does not block: not subscribed.
    assert_eq!(decide(&addr, ALICE, &pid, "ads.example.com")["outcome"], "allow");
    // Membership is exact-only: subdomains of a listed domain pass.
    assert_eq!(decide(&addr, ALICE, &pid, "sub.tracker.example.com")["outcome"], "allow");

    // Disabling the subscription stops the block.
    let (status, body) =
        request(&addr, "GET", &format!("/api/v1/profiles/{pid}/subscriptions"), Some(ALICE), None);
    assert_eq!(status, 200);
    let sub_id = body["subscriptions"][0]["id"].as_str().unwrap().to_string();
    let (status, body) = request(
        &addr,
        "PATCH",
        &format!("/api/v1/profiles/{pid}/subscriptions/{sub_id}"),
        Some(ALICE),
        Some(&json!({ "enabled": false })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], false);
    assert_eq!(decide(&addr, ALICE, &pid, "tracker.example.com")["outcome"], "allow");
}

#[test]
fn production_sync_not_wired_imports_nothing() {
    let addr = start_server(None);
    let profile = create_profile(&addr, ALICE, "Prod", "blocklists");
    let pid = profile["id"].as_str().unwrap().to_string();
    subscribe(&addr, ALICE, &pid, "oisd-basic");

    // Production sync: typed 409, attempt recorded, nothing imported.
    let (status, body) = request(&addr, "POST", "/api/v1/sync", Some(ALICE), None);
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "list_feed_not_wired");

    let (status, body) = request(&addr, "GET", "/api/v1/membership", Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["count"], 0);
    assert!(body["membership"].as_array().unwrap().is_empty());

    // Nothing blocks, honestly: an unsubscribed-content domain passes.
    let d = decide(&addr, ALICE, &pid, "anything.example.com");
    assert_eq!(d["outcome"], "allow");
    assert_eq!(d["reason"], "no_match");

    let (status, body) = request(&addr, "GET", "/api/v1/sync-attempts", Some(ALICE), None);
    assert_eq!(status, 200);
    let attempts = body["sync_attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 1, "{body}");
    assert_eq!(attempts[0]["outcome"], "not_wired");
    assert_eq!(attempts[0]["feed"], "not-wired");
    assert_eq!(attempts[0]["imported"], 0);
}

#[test]
fn decision_normalizes_case_and_trailing_dot() {
    let addr = start_server(None);
    let profile = create_profile(&addr, ALICE, "Norm", "blocklists_and_custom");
    let pid = profile["id"].as_str().unwrap().to_string();
    // Rule stored normalized from a messy input.
    let rule = add_rule(&addr, ALICE, &pid, " Ads.Example.COM. ", false, "block");
    assert_eq!(rule["domain"], "ads.example.com");

    // Query in shouting case with a trailing dot still matches,
    // and the decision reports the normalized domain.
    let d = decide(&addr, ALICE, &pid, "ADS.EXAMPLE.COM.");
    assert_eq!(d["outcome"], "block");
    assert_eq!(d["reason"], "custom_rule");
    assert_eq!(d["domain"], "ads.example.com");

    // Invalid query shape -> 400 typed.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/profiles/{pid}/decide"),
        Some(ALICE),
        Some(&json!({ "domain": "not a domain" })),
    );
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_query_domain");

    // Off mode: even a blocked domain is allowed, reason profile_off.
    let off = create_profile(&addr, ALICE, "Off", "off");
    let off_id = off["id"].as_str().unwrap().to_string();
    let d = decide(&addr, ALICE, &off_id, "ads.example.com");
    assert_eq!(d["outcome"], "allow");
    assert_eq!(d["reason"], "profile_off");
}

#[test]
fn query_log_records_only_via_endpoint() {
    let addr = start_server(None);
    let profile = create_profile(&addr, ALICE, "Log", "blocklists_and_custom");
    let pid = profile["id"].as_str().unwrap().to_string();
    add_rule(&addr, ALICE, &pid, "ads.example.com", false, "block");

    // Pure decide calls record NOTHING.
    decide(&addr, ALICE, &pid, "ads.example.com");
    decide(&addr, ALICE, &pid, "clean.example.com");
    let (status, body) =
        request(&addr, "GET", &format!("/api/v1/profiles/{pid}/query-log"), Some(ALICE), None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["count"], 0);
    assert_eq!(body["cap"], 1000);
    assert!(body["query_log"].as_array().unwrap().is_empty());

    // Only the record-decision endpoint appends.
    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/profiles/{pid}/record-decision"),
        Some(ALICE),
        Some(&json!({ "domain": "ADS.example.com." })),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["profile_id"], pid);
    assert_eq!(body["domain"], "ads.example.com");
    assert_eq!(body["outcome"], "block");
    assert_eq!(body["reason"], "custom_rule");

    let (status, body) = request(
        &addr,
        "POST",
        &format!("/api/v1/profiles/{pid}/record-decision"),
        Some(ALICE),
        Some(&json!({ "domain": "clean.example.com" })),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["outcome"], "allow");
    assert_eq!(body["reason"], "no_match");

    let (status, body) =
        request(&addr, "GET", &format!("/api/v1/profiles/{pid}/query-log"), Some(ALICE), None);
    assert_eq!(status, 200);
    assert_eq!(body["count"], 2);
    let entries = body["query_log"].as_array().unwrap();
    assert_eq!(entries[0]["domain"], "ads.example.com");
    assert_eq!(entries[1]["domain"], "clean.example.com");

    // Bob cannot read Alice's log: 404.
    let (status, _b) =
        request(&addr, "GET", &format!("/api/v1/profiles/{pid}/query-log"), Some(BOB), None);
    assert_eq!(status, 404);
    // Health is public.
    let (status, body) = request(&addr, "GET", "/health", None, None);
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["service"], "il-dns-filter");
}
