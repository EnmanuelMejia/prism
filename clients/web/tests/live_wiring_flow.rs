//! W6 live data wiring — Org panel (driver run 2026-12-11) +
//! DNS Filter panel (driver run 2026-12-12) + Aliases panel
//! (driver run 2026-12-12) + Breach Watch panel (driver run
//! 2026-12-12) + Account Protection panel (driver run
//! 2026-12-12) + Authenticator panel (driver run 2026-12-14)
//! + Wallet panel (driver run 2026-12-14) + Assistant panel
//! (driver run 2026-12-15) + Mail panel (driver run
//! 2026-12-15) + VPN panel (driver run 2026-12-15) + Docs
//! panel (driver run 2026-12-15) + Drive panel (driver run
//! 2026-12-16).
//!
//! Live exercise over real HTTP: the real il-org-service and
//! the real il-dns-filter service, each on a real TCP socket
//! with its store on disk, driven through the web client's
//! `live` module — the same registry, endpoints and bridges
//! the browser host page's `prismLoadLiveOrg` /
//! `prismLoadLiveDns` use.
//!
//! Honest scope: Org and DNS Filter are the panels registered
//! in `LIVE_PANELS`, because each service list response IS
//! its bridge's input shape (Org: `GET /api/v1/orgs` ->
//! `{"orgs": [org_summary_json]}`; DNS: `GET /api/v1/profiles`
//! -> `{"profiles": [FilterProfile]}`, token-scoped to the
//! caller's account; Aliases: `GET /api/v1/aliases` ->
//! `{"aliases": [alias views]}`, scoped to the authenticated
//! caller's account; Breach: `GET /api/v1/findings` ->
//! `{"findings": [Finding views]}`, derived server-side from
//! the authenticated caller's own active watches — in these
//! tests the corpus is seeded ONLY through the service's own
//! feed seam by a named test-double feed, exactly as the
//! service's own api_flow tests do; the production feed is
//! NotWired and imports nothing; Account: `GET /api/v1/events`
//! -> `[Event fields]`, a bare array scoped to the token's
//! account — tokens are issued per account at registration
//! through the service's own register endpoint, and the
//! bridge reduces raw IP coordinates to their presence,
//! never rendering them; Authenticator: `GET /api/v1/devices`
//! -> `[public_json device records]`, a bare array scoped to
//! the token's account — the service's public view already
//! omits the account identity, and account isolation is by
//! Bearer token, never by client-supplied identity; Wallet:
//! `GET /api/v1/accounts` -> `{"accounts": [account_json]}`,
//! an envelope scoped to the caller's own accounts — the
//! caller identity IS the account owner; the bridge carries
//! the owner only to drop it (the renderer never renders
//! it) and the raw `balances_scaled` integers are ignored
//! by serde, never rendered; Assistant:
//! `GET /api/v1/conversations` ->
//! `{"conversations": [summary_json]}`, an envelope scoped to
//! the authenticated caller's own conversations — the list
//! handler filters on the caller identity the Bearer <redacted>
//! resolves to; the owner is ignored by the bridge and never
//! rendered, and the wiring is read-only: no conversation is
//! created, no message appended and no completion requested
//! through it — in production the service's provider is the
//! core's NotWired provider; Mail:
//! `GET /api/v1/messages` ->
//! `{"messages": [message_json]}`, an envelope scoped to the
//! authenticated caller's own mailbox — the parameterless
//! list handler resolves the caller from the Bearer <redacted> and
//! reads only that caller's mailbox; bodies, bcc, threading
//! headers and send bookkeeping are ignored by the bridge
//! and never rendered, only the attachment count is
//! derived, and the wiring is read-only: no message is
//! created, moved, flagged or sent through it; VPN:
//! `GET /api/v1/networks` -> `[network_json]`, a bare array
//! scoped to the authenticated token's own networks — the
//! token resolves to the owner's identity server-side and
//! another owner's networks are invisible; the bridge's
//! original `{"networks": [...]}` envelope expectation was
//! corrected to this true shape this run (the service's
//! bare array is pinned by its own API tests); the server
//! public key and address list are ignored by the bridge
//! and never rendered, and the wiring is read-only: no
//! network or peer is created and no config is fetched
//! through it; Docs: `GET /api/v1/documents` ->
//! `{"documents": [document_json]}`, an envelope scoped to
//! the authenticated caller's own documents plus documents
//! shared with them — the list handler resolves the caller
//! from the Bearer <redacted> and annotates each entry with the
//! caller's effective access; the bridge counts the blocks
//! and never carries them further (block bodies are
//! content, never list data), and the owner and Drive node
//! reference are never rendered; the wiring is read-only:
//! no document is created, edited or deleted through it;
//! Drive: `GET /api/v1/children` -> `[node_json]`, a bare
//! array scoped server-side to the root nodes the
//! authenticated token holds a role on — another account's
//! nodes are invisible; the bridge's original
//! `{"nodes": [...]}` envelope of flat view fields was
//! corrected to this true shape this run (the core `Node`
//! serialization plus `effective_role`, with the nested
//! `NodeKind` kind and the `parent` field name); the file
//! blob reference is carried by the bridge only to be
//! dropped and the owner is never rendered, and the wiring
//! is read-only: no node is created, renamed, moved or
//! deleted and no blob is fetched through it).
//! Failures are typed
//! outcomes that keep the boot empty state; no path here may
//! fabricate markup.

use il_web_client::live::{
    classify_live_result, LiveClient, LiveOutcome, ACCOUNT_PANEL, ALIASES_PANEL,
    ASSISTANT_PANEL, AUTHENTICATOR_PANEL, BREACH_PANEL, DNS_PANEL, DOCS_PANEL, DRIVE_PANEL,
    LIVE_PANELS, MAIL_PANEL, ORG_PANEL, VPN_PANEL, WALLET_PANEL,
};
use il_web_client::{WebClientError, WASM_EXPORTS};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

const OWNER: &str = "tok-owner";

fn start_org_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-org-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_org_service::OrgConfig {
        auth: il_org_service::ServiceAuth::new(&[(OWNER, "owner@example.com")], None),
    };
    std::thread::spawn(move || il_org_service::serve(listener, &store_path, config));
    addr
}

fn post_org(addr: &str, name: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = json!({ "name": name }).to_string();
    let req = format!(
        "POST /api/v1/orgs HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {OWNER}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(text).unwrap_or(Value::Null))
}

#[test]
fn live_org_panel_renders_real_service_data() {
    let addr = start_org_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any org exists the service's real empty list is a
    // Rendered outcome carrying the named empty state — live
    // wiring rendering truthfully, not the boot literal.
    match client.load_panel(&ORG_PANEL, Some(OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"orgs\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Create an org whose name needs escaping, then load live.
    let (status, created) = post_org(&addr, "Acme <b>Research</b>");
    assert_eq!(status, 201, "create org: {created}");
    match client.load_panel(&ORG_PANEL, Some(OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("org-list"), "{html}");
            assert!(html.contains("Acme"), "{html}");
            assert!(!html.contains("<b>Research</b>"), "name not escaped: {html}");
            assert!(html.contains("1 members"), "{html}");
            assert!(!html.contains("data-empty-state=\"orgs\""), "{html}");
            assert!(!html.contains("owner@example.com"), "owner identity leaked: {html}");
        }
        other => panic!("live org list must render, got {other:?}"),
    }
}

#[test]
fn live_org_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_org_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // No token and a wrong token are both AuthRequired — the
    // caller keeps the boot empty state, no rows appear.
    assert_eq!(client.load_panel(&ORG_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(client.load_panel(&ORG_PANEL, Some("tok-wrong")), LiveOutcome::AuthRequired);
    assert_eq!(LiveOutcome::AuthRequired.rendered_html(), None);

    // A dead endpoint is Transport, never a fabricated list.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&ORG_PANEL, Some(OWNER)) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    // Classification: other HTTP statuses are Unavailable; a
    // body the bridge refuses is Malformed (never mounted).
    assert_eq!(
        classify_live_result(&ORG_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    match il_web_client::live::render_live_body(&ORG_PANEL, &json!({ "orgs": [{}] })) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    // A well-shaped body renders through the real bridge.
    match il_web_client::live::render_live_body(
        &ORG_PANEL,
        &json!({ "orgs": [{ "id": "o1", "name": "N", "member_count": 2, "created_at": 0 }] }),
    ) {
        LiveOutcome::Rendered(html) => assert!(html.contains("org-list"), "{html}"),
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

#[test]
fn live_registry_matches_exports_and_host_page() {
    let page = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("host/index.html"),
    )
    .expect("host page exists");
    assert!(!LIVE_PANELS.is_empty());
    for panel in LIVE_PANELS {
        assert!(
            WASM_EXPORTS.contains(&panel.export_name),
            "panel {} names unknown export {}",
            panel.id, panel.export_name
        );
        assert!(
            page.contains(&format!("id=\"{}\"", panel.mount_id)),
            "host page has no mount #{} for panel {}",
            panel.mount_id, panel.id
        );
        assert!(panel.endpoint.starts_with("/api/v1/"), "endpoint {}", panel.endpoint);
    }
    // The browser entry point for the registered panel exists
    // and renders through the panel's own export.
    assert!(page.contains("window.prismLoadLiveOrg"), "host page lacks prismLoadLiveOrg");
    assert!(page.contains("wasm.render_org_list_json"), "prismLoadLiveOrg must use the org export");
    assert!(page.contains("window.prismLoadLiveDns"), "host page lacks prismLoadLiveDns");
    assert!(
        page.contains("wasm.render_dns_profile_list_json"),
        "prismLoadLiveDns must use the dns export"
    );
    assert!(
        page.contains("window.prismLoadLiveAliases"),
        "host page lacks prismLoadLiveAliases"
    );
    assert!(
        page.contains("wasm.render_alias_list_json"),
        "prismLoadLiveAliases must use the aliases export"
    );
    assert!(
        page.contains("window.prismLoadLiveBreach"),
        "host page lacks prismLoadLiveBreach"
    );
    assert!(
        page.contains("wasm.render_breach_finding_list_json"),
        "prismLoadLiveBreach must use the breach export"
    );
    assert!(
        page.contains("window.prismLoadLiveAccount"),
        "host page lacks prismLoadLiveAccount"
    );
    assert!(
        page.contains("wasm.render_account_security_event_list_json"),
        "prismLoadLiveAccount must use the account export"
    );
    assert!(
        page.contains("window.prismLoadLiveAuthenticator"),
        "host page lacks prismLoadLiveAuthenticator"
    );
    assert!(
        page.contains("wasm.render_authenticator_device_list_json"),
        "prismLoadLiveAuthenticator must use the authenticator export"
    );
    assert!(page.contains("window.prismLoadLiveWallet"), "host page lacks prismLoadLiveWallet");
    assert!(
        page.contains("wasm.render_wallet_account_list_json"),
        "prismLoadLiveWallet must use the wallet export"
    );
    assert!(
        page.contains("window.prismLoadLiveAssistant"),
        "host page lacks prismLoadLiveAssistant"
    );
    assert!(
        page.contains("wasm.render_assistant_conversation_list_json"),
        "prismLoadLiveAssistant must use the assistant export"
    );
    assert!(page.contains("window.prismLoadLiveMail"), "host page lacks prismLoadLiveMail");
    assert!(
        page.contains("wasm.render_mail_message_list_json"),
        "prismLoadLiveMail must use the mail export"
    );
    assert!(page.contains("window.prismLoadLiveVpn"), "host page lacks prismLoadLiveVpn");
    assert!(
        page.contains("wasm.render_vpn_network_list_json"),
        "prismLoadLiveVpn must use the vpn export"
    );
    assert!(page.contains("window.prismLoadLiveDocs"), "host page lacks prismLoadLiveDocs");
    assert!(
        page.contains("wasm.render_doc_list_json"),
        "prismLoadLiveDocs must use the docs export"
    );
    assert!(page.contains("window.prismLoadLiveDrive"), "host page lacks prismLoadLiveDrive");
    assert!(
        page.contains("wasm.render_drive_node_list_json"),
        "prismLoadLiveDrive must use the drive export"
    );
}

const DNS_OWNER: &str = "tok-dns-owner";

fn start_dns_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-dns-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_dns_filter::DnsConfig {
        auth: il_dns_filter::ServiceAuth::new(&[(DNS_OWNER, "dns-owner@example.com")], None),
    };
    std::thread::spawn(move || il_dns_filter::serve(listener, &store_path, config));
    addr
}

fn post_profile(addr: &str, name: &str, mode: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = json!({ "name": name, "mode": mode }).to_string();
    let req = format!(
        "POST /api/v1/profiles HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {DNS_OWNER}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(text).unwrap_or(Value::Null))
}

#[test]
fn live_dns_panel_renders_real_service_data() {
    let addr = start_dns_service();
    let client = LiveClient::new(format!("http://{addr}"));

    match client.load_panel(&DNS_PANEL, Some(DNS_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"dns-profiles\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    let (status, created) = post_profile(&addr, "Home <b>Net</b>", "blocklists_and_custom");
    assert_eq!(status, 201, "create profile: {created}");
    match client.load_panel(&DNS_PANEL, Some(DNS_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("dns-profile-list"), "{html}");
            assert!(html.contains("Home"), "{html}");
            assert!(!html.contains("<b>Net</b>"), "name not escaped: {html}");
            assert!(html.contains("blocklists_and_custom"), "{html}");
            assert!(!html.contains("data-empty-state=\"dns-profiles\""), "{html}");
            assert!(!html.contains("dns-owner@example.com"), "account identity leaked: {html}");
        }
        other => panic!("live dns list must render, got {other:?}"),
    }
}

#[test]
fn live_dns_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_dns_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(client.load_panel(&DNS_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(client.load_panel(&DNS_PANEL, Some("tok-wrong")), LiveOutcome::AuthRequired);

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&DNS_PANEL, Some(DNS_OWNER)) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(&DNS_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    // A wrong-typed profiles field is NOT the DNS envelope:
    // the bridge refuses it, so the outcome is Malformed,
    // never mounted. (A bare `[]` is not used here: serde's
    // struct-from-seq form reads it as an all-default
    // envelope, which renders the honest empty state.)
    match il_web_client::live::render_live_body(&DNS_PANEL, &json!({ "profiles": 42 })) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &DNS_PANEL,
        &json!({ "profiles": [{ "id": "p1", "account_id": "a1", "name": "N", "mode": "off", "created_at": 0 }] }),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("dns-profile-list"), "{html}");
            assert!(!html.contains("a1"), "account id leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

const ALIAS_OWNER: &str = "tok-alias-owner";

fn start_alias_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-aliases-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_alias_service::AliasConfig {
        auth: il_alias_service::ServiceAuth::new(
            &[(ALIAS_OWNER, "alias-owner@example.com")],
            None,
        ),
        alias_domain: "alias.interstitiumlabs.dev".to_string(),
    };
    std::thread::spawn(move || il_alias_service::serve(listener, &store_path, config));
    addr
}

fn post_alias_service(addr: &str, path: &str, body: Value) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = body.to_string();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {ALIAS_OWNER}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(text).unwrap_or(Value::Null))
}

#[test]
fn live_aliases_panel_renders_real_service_data() {
    let addr = start_alias_service();
    let client = LiveClient::new(format!("http://{addr}"));

    match client.load_panel(&ALIASES_PANEL, Some(ALIAS_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"aliases\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // An alias may only forward to one of the account's own
    // addresses: register the target first, then create an
    // alias whose label needs escaping.
    let (status, registered) =
        post_alias_service(&addr, "/api/v1/addresses", json!({ "address": "inbox@example.com" }));
    assert_eq!(status, 201, "register address: {registered}");
    let (status, created) = post_alias_service(
        &addr,
        "/api/v1/aliases",
        json!({
            "kind": "hide_my_email",
            "local_part": "shop",
            "target": "inbox@example.com",
            "label": "Home <b>Net</b>"
        }),
    );
    assert_eq!(status, 201, "create alias: {created}");
    match client.load_panel(&ALIASES_PANEL, Some(ALIAS_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("alias-list"), "{html}");
            assert!(html.contains("shop@alias.interstitiumlabs.dev"), "{html}");
            assert!(html.contains("hide_my_email"), "{html}");
            assert!(html.contains("Home"), "{html}");
            assert!(!html.contains("<b>Net</b>"), "label not escaped: {html}");
            // The forwarding target IS list data by the
            // renderer's design; the account identity is not.
            assert!(html.contains("inbox@example.com"), "{html}");
            assert!(!html.contains("data-empty-state=\"aliases\""), "{html}");
            assert!(
                !html.contains("alias-owner@example.com"),
                "account identity leaked: {html}"
            );
        }
        other => panic!("live alias list must render, got {other:?}"),
    }
}

#[test]
fn live_aliases_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_alias_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(client.load_panel(&ALIASES_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(
        client.load_panel(&ALIASES_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&ALIASES_PANEL, Some(ALIAS_OWNER)) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(&ALIASES_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    // A wrong-typed aliases field is NOT the Aliases envelope:
    // the bridge refuses it, so the outcome is Malformed,
    // never mounted.
    match il_web_client::live::render_live_body(&ALIASES_PANEL, &json!({ "aliases": 42 })) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &ALIASES_PANEL,
        &json!({ "aliases": [{
            "id": "a1", "account_id": "acct-secret", "address": "x@alias.interstitiumlabs.dev",
            "kind": "hide_my_email", "target": "inbox@example.com", "state": "active",
            "label": null, "forward_count": 3, "created_at": 0, "updated_at": 0
        }] }),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("alias-list"), "{html}");
            assert!(!html.contains("acct-secret"), "account id leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

const BREACH_OWNER: &str = "tok-breach-owner";

/// Test double feed for the Breach Watch service: returns a
/// fixed, in-test record set. This is the ONLY feed that
/// imports anything in these tests, named `test-double` in
/// every record's `source`, exactly as in the service's own
/// api_flow tests — seeded data can never pass as real.
struct BreachTestDoubleFeed {
    records: Vec<il_breach_watch::BreachRecord>,
}

impl il_breach_watch::BreachFeed for BreachTestDoubleFeed {
    fn name(&self) -> &str {
        "test-double"
    }
    fn fetch(&self) -> Result<Vec<il_breach_watch::BreachRecord>, il_breach_watch::FeedError> {
        Ok(self.records.clone())
    }
}

fn breach_record() -> il_breach_watch::BreachRecord {
    il_breach_watch::BreachRecord {
        id: "b-breach-owner".to_string(),
        source: "test-double".to_string(),
        breach_name: "Acme <b>Leak</b>".to_string(),
        breach_date: "2024-03-01".to_string(),
        data_classes: vec!["email addresses".to_string(), "passwords".to_string()],
        affected_identifier: "breach-owner@example.com".to_string(),
        severity: Some("high".to_string()),
        reference: None,
    }
}

/// Start a Breach Watch service. `with_feed = true` drives it
/// with the test-double feed carrying one record for the
/// owner's watched address; `false` starts the PRODUCTION
/// server (NotWiredFeed — sync imports nothing).
fn start_breach_service(with_feed: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-breach-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_breach_watch::BreachConfig {
        auth: il_breach_watch::ServiceAuth::new(
            &[(BREACH_OWNER, "breach-owner@example.com")],
            None,
        ),
    };
    std::thread::spawn(move || {
        if with_feed {
            il_breach_watch::serve_with_feed(
                listener,
                &store_path,
                config,
                Arc::new(BreachTestDoubleFeed { records: vec![breach_record()] }),
            );
        } else {
            il_breach_watch::serve(listener, &store_path, config);
        }
    });
    addr
}

fn post_breach(addr: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {BREACH_OWNER}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(text).unwrap_or(Value::Null))
}

#[test]
fn live_breach_panel_renders_real_service_data() {
    let addr = start_breach_service(true);
    let client = LiveClient::new(format!("http://{addr}"));

    // No watch yet: the service's real empty findings list is
    // a Rendered outcome carrying the named empty state.
    match client.load_panel(&BREACH_PANEL, Some(BREACH_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"breach-findings\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Watch the owner's own address, then sync the corpus in
    // through the feed seam (test double, named as such).
    let (status, watch) = post_breach(
        &addr,
        "/api/v1/watches",
        Some(json!({ "kind": "email", "value": "breach-owner@example.com" })),
    );
    assert_eq!(status, 201, "create watch: {watch}");
    let (status, synced) = post_breach(&addr, "/api/v1/sync", None);
    assert_eq!(status, 200, "sync: {synced}");
    assert_eq!(synced["imported"], 1, "sync: {synced}");

    match client.load_panel(&BREACH_PANEL, Some(BREACH_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("breach-finding-list"), "{html}");
            assert!(html.contains("Acme"), "{html}");
            assert!(!html.contains("<b>Leak</b>"), "name not escaped: {html}");
            // The affected identifier IS list data by the
            // renderer's design (it is what was breached).
            assert!(html.contains("breach-owner@example.com"), "{html}");
            assert!(html.contains("2024-03-01"), "{html}");
            assert!(html.contains("high"), "{html}");
            assert!(html.contains("passwords"), "{html}");
            assert!(!html.contains("data-empty-state=\"breach-findings\""), "{html}");
            // Server bookkeeping never renders: the breach id,
            // the feed source, and the watch ids stay out.
            assert!(!html.contains("b-breach-owner"), "breach id leaked: {html}");
            assert!(!html.contains("test-double"), "feed source leaked: {html}");
        }
        other => panic!("live breach list must render, got {other:?}"),
    }
}

#[test]
fn live_breach_panel_failures_are_typed_and_never_fabricate() {
    // The PRODUCTION service (NotWiredFeed): findings stay
    // empty no matter what — the panel renders the honest
    // empty state, never invented findings.
    let addr = start_breach_service(false);
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(client.load_panel(&BREACH_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(
        client.load_panel(&BREACH_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );
    match client.load_panel(&BREACH_PANEL, Some(BREACH_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"breach-findings\""), "{html}");
        }
        other => panic!("production empty list must render, got {other:?}"),
    }

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&BREACH_PANEL, Some(BREACH_OWNER)) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(&BREACH_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    // A wrong-typed findings field is NOT the Breach envelope:
    // the bridge refuses it, so the outcome is Malformed,
    // never mounted.
    match il_web_client::live::render_live_body(&BREACH_PANEL, &json!({ "findings": 42 })) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &BREACH_PANEL,
        &json!({ "findings": [{
            "breach_id": "b1", "source": "feed-x", "breach_name": "N",
            "breach_date": "2024-01-01", "data_classes": ["passwords"],
            "severity": "high", "reference": null,
            "identifier": "a@example.com", "watch_ids": ["w-secret"],
            "acked": false, "acked_at": null
        }], "count": 1, "unacked_count": 1 }),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("breach-finding-list"), "{html}");
            assert!(!html.contains("w-secret"), "watch id leaked: {html}");
            assert!(!html.contains("feed-x"), "feed source leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Account Protection panel (W6 live wiring, driver run 2026-12-12)
// ---------------------------------------------------------------------------

fn start_account_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || il_account_protection::serve(listener));
    addr
}

fn account_request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let status: u16 = raw.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(text).unwrap_or(Value::Null))
}

fn register_account(addr: &str, account_id: &str) -> String {
    let (status, body) = account_request(
        addr,
        "POST",
        "/api/v1/accounts/register",
        None,
        Some(json!({ "account_id": account_id })),
    );
    assert_eq!(status, 201, "register: {body}");
    body["token"].as_str().unwrap().to_string()
}

#[test]
fn live_account_panel_renders_real_service_data() {
    let addr = start_account_service();
    let token = register_account(&addr, "acct-live");
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any event exists the service's real empty list
    // is a Rendered outcome carrying the named empty state.
    match client.load_panel(&ACCOUNT_PANEL, Some(&token)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"account-security-events\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Ingest one event whose device id needs escaping and
    // which carries raw IP coordinates.
    let (status, ingested) = account_request(
        &addr,
        "POST",
        "/api/v1/events",
        Some(&token),
        Some(json!({
            "kind": "new_device", "at": 1796083200,
            "ip_geo": [40.7128, -74.006], "device_id": "lap<top>"
        })),
    );
    assert_eq!(status, 201, "ingest event: {ingested}");
    match client.load_panel(&ACCOUNT_PANEL, Some(&token)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("account-security-event-list"), "{html}");
            assert!(html.contains("new_device"), "{html}");
            assert!(html.contains("lap&lt;top&gt;"), "{html}");
            assert!(!html.contains("<top>"), "device not escaped: {html}");
            assert!(html.contains("Location observed"), "{html}");
            // Raw coordinates never render — presence only.
            assert!(!html.contains("40.7128"), "latitude leaked: {html}");
            assert!(!html.contains("-74.006"), "longitude leaked: {html}");
            assert!(!html.contains("data-empty-state=\"account-security-events\""), "{html}");
        }
        other => panic!("live account list must render, got {other:?}"),
    }

    // Isolation: a second account's token sees none of the
    // first account's events.
    let other_token = register_account(&addr, "acct-other");
    match client.load_panel(&ACCOUNT_PANEL, Some(&other_token)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"account-security-events\""), "{html}");
        }
        other => panic!("isolated empty list must render, got {other:?}"),
    }
}

#[test]
fn live_account_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_account_service();
    let token = register_account(&addr, "acct-fail");
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(client.load_panel(&ACCOUNT_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(
        client.load_panel(&ACCOUNT_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );
    let _ = token;

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&ACCOUNT_PANEL, Some("tok-any")) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(&ACCOUNT_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    // An envelope is NOT the Account shape: the service
    // returns a bare array, so the bridge refuses an object
    // body and the outcome is Malformed, never mounted.
    match il_web_client::live::render_live_body(&ACCOUNT_PANEL, &json!({ "events": [] })) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &ACCOUNT_PANEL,
        &json!([{
            "kind": "login_success", "at": 1796083200,
            "ip_geo": [40.7128, -74.006], "device_id": "phone"
        }]),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("account-security-event-list"), "{html}");
            assert!(!html.contains("40.7128"), "latitude leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Authenticator panel (W6 live wiring, driver run 2026-12-14)
// ---------------------------------------------------------------------------

const AUTH_OWNER: &str = "tok-auth-owner";
const AUTH_ALICE: &str = "tok-auth-alice";

fn start_authenticator_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-authenticator-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_authenticator_service::AuthenticatorConfig {
        auth: il_authenticator_service::ServiceAuth::new(
            &[(AUTH_OWNER, "owner-1"), (AUTH_ALICE, "alice")],
            None,
        ),
    };
    std::thread::spawn(move || {
        il_authenticator_service::serve(listener, &store_path, config)
    });
    addr
}

fn post_device(addr: &str, token: &str, name: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = json!({ "name": name }).to_string();
    let req = format!(
        "POST /api/v1/devices HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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

#[test]
fn live_authenticator_panel_renders_real_service_data() {
    let addr = start_authenticator_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any device exists the service's real empty list
    // is a Rendered outcome carrying the named empty state.
    match client.load_panel(&AUTHENTICATOR_PANEL, Some(AUTH_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"authenticator-devices\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Register a device whose name needs escaping, then load live.
    let (status, created) = post_device(&addr, AUTH_OWNER, "Phone <b>One</b>");
    assert_eq!(status, 201, "create device: {created}");
    match client.load_panel(&AUTHENTICATOR_PANEL, Some(AUTH_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("authenticator-device-list"), "{html}");
            assert!(html.contains("Phone"), "{html}");
            assert!(!html.contains("<b>One</b>"), "name not escaped: {html}");
            assert!(!html.contains("data-empty-state=\"authenticator-devices\""), "{html}");
            // The service's public view omits the account identity.
            assert!(!html.contains("owner-1"), "account identity leaked: {html}");
        }
        other => panic!("live authenticator list must render, got {other:?}"),
    }

    // Isolation: a second account's token sees none of the
    // first account's devices.
    match client.load_panel(&AUTHENTICATOR_PANEL, Some(AUTH_ALICE)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"authenticator-devices\""), "{html}");
        }
        other => panic!("isolated empty list must render, got {other:?}"),
    }
}

#[test]
fn live_authenticator_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_authenticator_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(
        client.load_panel(&AUTHENTICATOR_PANEL, None),
        LiveOutcome::AuthRequired
    );
    assert_eq!(
        client.load_panel(&AUTHENTICATOR_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&AUTHENTICATOR_PANEL, Some("tok-any")) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(
            &AUTHENTICATOR_PANEL,
            Err(WebClientError::Http(500, "boom".into()))
        ),
        LiveOutcome::Unavailable { status: 500 }
    );
    // An envelope is NOT the Authenticator shape: the service
    // returns a bare array, so the bridge refuses an object
    // body and the outcome is Malformed, never mounted.
    match il_web_client::live::render_live_body(
        &AUTHENTICATOR_PANEL,
        &json!({ "devices": [] }),
    ) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &AUTHENTICATOR_PANEL,
        &json!([{
            "id": "d1", "name": "Tablet", "enrolled_at": 1796083200,
            "last_sync_at": null, "revoked": false
        }]),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("authenticator-device-list"), "{html}");
            assert!(html.contains("Tablet"), "{html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Wallet panel (W6 live wiring, driver run 2026-12-14)
// ---------------------------------------------------------------------------

const WALLET_OWNER: &str = "tok-wallet-owner";
const WALLET_ALICE: &str = "tok-wallet-alice";

fn start_wallet_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-wallet-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_wallet_service::WalletConfig {
        auth: il_wallet_service::ServiceAuth::new(
            &[(WALLET_OWNER, "wallet-owner-1"), (WALLET_ALICE, "wallet-alice")],
            None,
        ),
    };
    std::thread::spawn(move || {
        il_wallet_service::serve(listener, &store_path, config)
    });
    addr
}

fn post_wallet_account(addr: &str, tok: &str, id: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = json!({ "id": id }).to_string();
    let req = format!(
        "POST /api/v1/accounts HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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

#[test]
fn live_wallet_panel_renders_real_service_data() {
    let addr = start_wallet_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any account exists the service's real empty list
    // is a Rendered outcome carrying the named empty state.
    match client.load_panel(&WALLET_PANEL, Some(WALLET_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"wallet-accounts\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Open an account through the service's own endpoint, then
    // load live.
    let (status, created) = post_wallet_account(&addr, WALLET_OWNER, "main-acct");
    assert_eq!(status, 201, "create account: {created}");
    match client.load_panel(&WALLET_PANEL, Some(WALLET_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("wallet-account-list"), "{html}");
            assert!(html.contains("main-acct"), "{html}");
            assert!(!html.contains("data-empty-state=\"wallet-accounts\""), "{html}");
            // The renderer never renders the account owner.
            assert!(!html.contains("wallet-owner-1"), "owner leaked: {html}");
            // The raw scaled integers are never rendered.
            assert!(!html.contains("balances_scaled"), "scaled balances leaked: {html}");
        }
        other => panic!("live wallet list must render, got {other:?}"),
    }

    // Isolation: a second account holder sees none of the
    // first holder's accounts.
    match client.load_panel(&WALLET_PANEL, Some(WALLET_ALICE)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"wallet-accounts\""), "{html}");
        }
        other => panic!("isolated empty list must render, got {other:?}"),
    }
}

#[test]
fn live_wallet_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_wallet_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(
        client.load_panel(&WALLET_PANEL, None),
        LiveOutcome::AuthRequired
    );
    assert_eq!(
        client.load_panel(&WALLET_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&WALLET_PANEL, Some("tok-any")) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(
            &WALLET_PANEL,
            Err(WebClientError::Http(500, "boom".into()))
        ),
        LiveOutcome::Unavailable { status: 500 }
    );
    // A bare array is NOT the Wallet shape: the service
    // returns the accounts envelope, so the bridge refuses an
    // array body and the outcome is Malformed, never mounted.
    match il_web_client::live::render_live_body(&WALLET_PANEL, &json!([])) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &WALLET_PANEL,
        &json!({ "accounts": [{
            "id": "Vault <b>One</b>", "owner": "wallet-owner-1",
            "balances": { "USD": "12.34" },
            "balances_scaled": { "USD": "1234" }
        }] }),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("wallet-account-list"), "{html}");
            assert!(html.contains("Vault"), "{html}");
            assert!(!html.contains("<b>One</b>"), "id not escaped: {html}");
            assert!(html.contains("12.34"), "{html}");
            assert!(!html.contains("1234"), "scaled balance leaked: {html}");
            assert!(!html.contains("wallet-owner-1"), "owner leaked: {html}");
            assert!(!html.contains("balances_scaled"), "{html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

const ASSISTANT_OWNER: &str = "tok-assistant-owner";
const ASSISTANT_ALICE: &str = "tok-assistant-alice";

fn start_assistant_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-assistant-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_assistant_service::AssistantConfig::production(
        il_assistant_service::ServiceAuth::new(
            &[
                (ASSISTANT_OWNER, "assistant-owner-1"),
                (ASSISTANT_ALICE, "assistant-alice"),
            ],
            None,
        ),
    );
    std::thread::spawn(move || {
        il_assistant_service::serve(listener, &store_path, config)
    });
    addr
}

fn post_conversation(addr: &str, tok: &str, id: &str, title: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = json!({ "id": id, "title": title }).to_string();
    let req = format!(
        "POST /api/v1/conversations HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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

#[test]
fn live_assistant_panel_renders_real_service_data() {
    let addr = start_assistant_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any conversation exists the service's real empty
    // list is a Rendered outcome carrying the named empty state.
    match client.load_panel(&ASSISTANT_PANEL, Some(ASSISTANT_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(
                html.contains("data-empty-state=\"assistant-conversations\""),
                "{html}"
            );
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Create a conversation through the service's own endpoint,
    // then load live.
    let (status, created) = post_conversation(&addr, ASSISTANT_OWNER, "conv-1", "Plan <Trip>");
    assert_eq!(status, 201, "create conversation: {created}");
    match client.load_panel(&ASSISTANT_PANEL, Some(ASSISTANT_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("assistant-conversation-list"), "{html}");
            assert!(html.contains("conv-1"), "{html}");
            assert!(html.contains("Plan &lt;Trip&gt;"), "title not escaped: {html}");
            assert!(!html.contains("<Trip>"), "{html}");
            assert!(
                !html.contains("data-empty-state=\"assistant-conversations\""),
                "{html}"
            );
            // The renderer never renders the conversation owner.
            assert!(!html.contains("assistant-owner-1"), "owner leaked: {html}");
        }
        other => panic!("live assistant list must render, got {other:?}"),
    }

    // Isolation: a second account holder sees none of the
    // first holder's conversations.
    match client.load_panel(&ASSISTANT_PANEL, Some(ASSISTANT_ALICE)) {
        LiveOutcome::Rendered(html) => {
            assert!(
                html.contains("data-empty-state=\"assistant-conversations\""),
                "{html}"
            );
        }
        other => panic!("isolated empty list must render, got {other:?}"),
    }
}

#[test]
fn live_assistant_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_assistant_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(
        client.load_panel(&ASSISTANT_PANEL, None),
        LiveOutcome::AuthRequired
    );
    assert_eq!(
        client.load_panel(&ASSISTANT_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&ASSISTANT_PANEL, Some("tok-any")) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(
            &ASSISTANT_PANEL,
            Err(WebClientError::Http(500, "boom".into()))
        ),
        LiveOutcome::Unavailable { status: 500 }
    );
    // A wrong-typed envelope field is the Malformed case: the
    // bridge refuses it and the outcome is Malformed, never
    // mounted. (A bare `[]` is NOT used here: serde's
    // struct-from-seq form reads it as an all-default envelope
    // and the bridge renders the honest empty state — the DNS
    // panel's recorded correction, 2026-12-12.)
    match il_web_client::live::render_live_body(
        &ASSISTANT_PANEL,
        &json!({ "conversations": 42 }),
    ) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &ASSISTANT_PANEL,
        &json!({ "conversations": [{
            "id": "Chat <b>One</b>", "owner": "assistant-owner-1",
            "title": "Hello <i>World</i>", "session_mode": "signed_in",
            "message_count": 2, "updated_at": 1796083200
        }] }),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("assistant-conversation-list"), "{html}");
            assert!(html.contains("Chat"), "{html}");
            assert!(!html.contains("<b>One</b>"), "id not escaped: {html}");
            assert!(html.contains("Hello"), "{html}");
            assert!(!html.contains("<i>World</i>"), "title not escaped: {html}");
            assert!(html.contains("signed_in"), "{html}");
            assert!(html.contains("2 messages"), "{html}");
            assert!(!html.contains("assistant-owner-1"), "owner leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

const MAIL_OWNER: &str = "tok-mail-owner";
const MAIL_ALICE: &str = "tok-mail-alice";

fn start_mail_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-mail-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_mail_portal::MailConfig {
        auth: il_mail_portal::ServiceAuth::new(
            &[(MAIL_OWNER, "mail-owner-1"), (MAIL_ALICE, "mail-alice")],
            None,
        ),
    };
    std::thread::spawn(move || il_mail_portal::serve(listener, &store_path, config));
    addr
}

fn post_message(addr: &str, tok: &str, id: &str, subject: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = json!({
        "id": id,
        "folder_id": "inbox",
        "from": "alice@example.com",
        "to": ["bob@example.com"],
        "subject": subject,
        "date": 1796083200_i64,
        "message_id_header": format!("<{id}@test>"),
        "body_text": "SECRET BODY TEXT",
        "bcc": ["hidden@example.com"]
    })
    .to_string();
    let req = format!(
        "POST /api/v1/messages HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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

#[test]
fn live_mail_panel_renders_real_service_data() {
    let addr = start_mail_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any message exists the service's real empty list
    // is a Rendered outcome carrying the named empty state.
    match client.load_panel(&MAIL_PANEL, Some(MAIL_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"mail-messages\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Seed a message through the service's own store endpoint
    // (the ingest seam), then load live.
    let (status, created) = post_message(&addr, MAIL_OWNER, "msg-1", "Hello <b>World</b>");
    assert_eq!(status, 201, "create message: {created}");
    match client.load_panel(&MAIL_PANEL, Some(MAIL_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("mail-message-list"), "{html}");
            assert!(html.contains("alice@example.com"), "{html}");
            assert!(html.contains("Hello &lt;b&gt;World&lt;/b&gt;"), "subject not escaped: {html}");
            assert!(!html.contains("<b>World</b>"), "{html}");
            assert!(html.contains("Unread"), "{html}");
            assert!(!html.contains("data-empty-state=\"mail-messages\""), "{html}");
            // Bodies and bcc never enter the list rendering.
            assert!(!html.contains("SECRET BODY TEXT"), "body leaked: {html}");
            assert!(!html.contains("hidden@example.com"), "bcc leaked: {html}");
        }
        other => panic!("live mail list must render, got {other:?}"),
    }

    // Isolation: a second account holder sees none of the
    // first holder's messages.
    match client.load_panel(&MAIL_PANEL, Some(MAIL_ALICE)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"mail-messages\""), "{html}");
        }
        other => panic!("isolated empty list must render, got {other:?}"),
    }
}

#[test]
fn live_mail_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_mail_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(client.load_panel(&MAIL_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(
        client.load_panel(&MAIL_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&MAIL_PANEL, Some("tok-any")) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(&MAIL_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    // A wrong-typed envelope field is the Malformed case.
    match il_web_client::live::render_live_body(&MAIL_PANEL, &json!({ "messages": 42 })) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &MAIL_PANEL,
        &json!({ "messages": [{
            "id": "m <b>1</b>", "from": "a@example.com", "to": ["b@example.com"],
            "subject": "Hi <i>there</i>", "date": 1796083200_i64,
            "flags": { "read": true, "starred": true },
            "attachments": [{}, {}],
            "body_text": "SECRET BODY TEXT", "bcc": ["hidden@example.com"]
        }] }),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("mail-message-list"), "{html}");
            assert!(!html.contains("<b>1</b>"), "id not escaped: {html}");
            assert!(html.contains("Hi &lt;i&gt;there&lt;/i&gt;"), "subject not escaped: {html}");
            assert!(html.contains("Starred"), "{html}");
            assert!(html.contains("2 attachments"), "{html}");
            assert!(!html.contains("Unread"), "{html}");
            assert!(!html.contains("SECRET BODY TEXT"), "body leaked: {html}");
            assert!(!html.contains("hidden@example.com"), "bcc leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

const VPN_OWNER: &str = "tok-vpn-owner";
const VPN_ALICE: &str = "tok-vpn-alice";

fn start_vpn_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-vpn-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_vpn_control::VpnControlConfig::new(il_vpn_control::ServiceAuth::with_identities(
        &[(VPN_OWNER, "vpn-owner-1"), (VPN_ALICE, "vpn-alice")],
        None,
    ));
    std::thread::spawn(move || il_vpn_control::serve(listener, &store_path, config));
    addr
}

fn post_network(addr: &str, tok: &str, name: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = json!({
        "name": name,
        "subnet": "10.44.0.0/24",
        "dns": ["10.44.0.1"]
    })
    .to_string();
    let req = format!(
        "POST /api/v1/networks HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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

#[test]
fn live_vpn_panel_renders_real_service_data() {
    let addr = start_vpn_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any network exists the service's real empty list
    // (a bare array) is a Rendered outcome carrying the named
    // empty state.
    match client.load_panel(&VPN_PANEL, Some(VPN_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"vpn-networks\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Seed a network through the service's own create endpoint,
    // then load live.
    let (status, created) = post_network(&addr, VPN_OWNER, "Home <VPN>");
    assert_eq!(status, 201, "create network: {created}");
    let server_public = created["server_public_key"].as_str().unwrap().to_string();
    assert!(!server_public.is_empty(), "create response carries the public key");
    match client.load_panel(&VPN_PANEL, Some(VPN_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("vpn-network-list"), "{html}");
            assert!(html.contains("Home &lt;VPN&gt;"), "name not escaped: {html}");
            assert!(!html.contains("<VPN>"), "{html}");
            assert!(html.contains("10.44.0.1"), "{html}");
            assert!(html.contains("10.44.0.0/24"), "{html}");
            assert!(html.contains("Port 51820"), "{html}");
            assert!(html.contains("0 peers"), "{html}");
            assert!(!html.contains("data-empty-state=\"vpn-networks\""), "{html}");
            // Key material and the owner identity never render.
            assert!(!html.contains(&server_public), "public key leaked: {html}");
            assert!(!html.contains("vpn-owner-1"), "owner leaked: {html}");
        }
        other => panic!("live vpn list must render, got {other:?}"),
    }

    // Isolation: a second account holder sees none of the
    // first holder's networks.
    match client.load_panel(&VPN_PANEL, Some(VPN_ALICE)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"vpn-networks\""), "{html}");
        }
        other => panic!("isolated empty list must render, got {other:?}"),
    }
}

#[test]
fn live_vpn_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_vpn_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(client.load_panel(&VPN_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(
        client.load_panel(&VPN_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&VPN_PANEL, Some("tok-any")) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(&VPN_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    // The retired envelope shape is the Malformed case now:
    // the service never sends it, so the bridge refuses it.
    match il_web_client::live::render_live_body(&VPN_PANEL, &json!({ "networks": [] })) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &VPN_PANEL,
        &json!([{
            "id": "n <b>1</b>", "owner": "vpn-owner-1", "name": "Home <VPN>",
            "server_public_key": "PUBKEY-NEVER-RENDERED",
            "address": "10.0.0.1", "subnet": "10.0.0.0/24",
            "addresses": ["10.0.0.1/24"], "listen_port": 51820,
            "dns": ["10.0.0.1"], "peer_count": 2, "created_at": 1700000000_i64
        }]),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("vpn-network-list"), "{html}");
            assert!(!html.contains("<b>1</b>"), "id not escaped: {html}");
            assert!(html.contains("Home &lt;VPN&gt;"), "name not escaped: {html}");
            assert!(html.contains("2 peers"), "{html}");
            assert!(!html.contains("PUBKEY-NEVER-RENDERED"), "public key leaked: {html}");
            assert!(!html.contains("vpn-owner-1"), "owner leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

const DOCS_OWNER: &str = "tok-docs-owner";
const DOCS_ALICE: &str = "tok-docs-alice";

fn start_docs_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-docs-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_docs_service::DocsConfig {
        auth: il_docs_service::ServiceAuth::new(
            &[(DOCS_OWNER, "docs-owner-1"), (DOCS_ALICE, "docs-alice")],
            None,
        ),
    };
    std::thread::spawn(move || il_docs_service::serve(listener, &store_path, config));
    addr
}

fn post_document(addr: &str, tok: &str, body: Value) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = body.to_string();
    let req = format!(
        "POST /api/v1/documents HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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

#[test]
fn live_docs_panel_renders_real_service_data() {
    let addr = start_docs_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any document exists the service's real empty list
    // is a Rendered outcome carrying the named empty state.
    match client.load_panel(&DOCS_PANEL, Some(DOCS_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"docs\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Seed a document through the service's own create endpoint,
    // with body text that must never become list data, then load
    // live.
    let (status, created) = post_document(
        &addr,
        DOCS_OWNER,
        json!({
            "id": "doc-1",
            "title": "Field <Notes>",
            "initial_text": "SECRET BODY TEXT"
        }),
    );
    assert_eq!(status, 201, "create document: {created}");
    match client.load_panel(&DOCS_PANEL, Some(DOCS_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("doc-list"), "{html}");
            assert!(html.contains("Field &lt;Notes&gt;"), "title not escaped: {html}");
            assert!(!html.contains("<Notes>"), "{html}");
            assert!(html.contains("1 blocks"), "{html}");
            assert!(html.contains("owner"), "access annotation missing: {html}");
            assert!(!html.contains("data-empty-state=\"docs\""), "{html}");
            // Block bodies, the owner identity and Drive node
            // references never render as list data.
            assert!(!html.contains("SECRET BODY TEXT"), "body leaked: {html}");
            assert!(!html.contains("docs-owner-1"), "owner leaked: {html}");
        }
        other => panic!("live docs list must render, got {other:?}"),
    }

    // Isolation: a second account holder sees none of the first
    // holder's documents.
    match client.load_panel(&DOCS_PANEL, Some(DOCS_ALICE)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"docs\""), "{html}");
        }
        other => panic!("isolated empty list must render, got {other:?}"),
    }
}

#[test]
fn live_docs_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_docs_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(client.load_panel(&DOCS_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(
        client.load_panel(&DOCS_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&DOCS_PANEL, Some("tok-any")) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(&DOCS_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    // A bare array is NOT this bridge's shape: the service sends
    // the {"documents": [...]} envelope, so the bridge refuses it.
    match il_web_client::live::render_live_body(&DOCS_PANEL, &json!([])) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &DOCS_PANEL,
        &json!({ "documents": [{
            "id": "d <b>1</b>", "owner": "docs-owner-1",
            "drive_node_id": "DRIVE-NODE-NEVER-RENDERED",
            "title": "Field <Notes>",
            "blocks": [{ "kind": "paragraph", "text": "SECRET BODY TEXT" }],
            "created_at": 1700000000_i64, "updated_at": 1700000000_i64,
            "revision": 3_u64, "access": "owner"
        }] }),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("doc-list"), "{html}");
            assert!(!html.contains("<b>1</b>"), "id not escaped: {html}");
            assert!(html.contains("Field &lt;Notes&gt;"), "title not escaped: {html}");
            assert!(html.contains("1 blocks"), "{html}");
            assert!(html.contains("r3"), "{html}");
            assert!(!html.contains("SECRET BODY TEXT"), "body leaked: {html}");
            assert!(!html.contains("DRIVE-NODE-NEVER-RENDERED"), "drive ref leaked: {html}");
            assert!(!html.contains("docs-owner-1"), "owner leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}

const DRIVE_OWNER: &str = "tok-drive-owner";
const DRIVE_ALICE: &str = "tok-drive-alice";

fn start_drive_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path: PathBuf = std::env::temp_dir().join(format!(
        "il-web-live-drive-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = il_drive_service::DriveConfig {
        auth: il_drive_service::ServiceAuth::new(
            &[(DRIVE_OWNER, "drive-owner-1"), (DRIVE_ALICE, "drive-alice")],
            None,
        ),
    };
    std::thread::spawn(move || il_drive_service::serve(listener, &store_path, config));
    addr
}

fn post_drive(addr: &str, tok: &str, path: &str, body: Value) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let body = body.to_string();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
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

#[test]
fn live_drive_panel_renders_real_service_data() {
    let addr = start_drive_service();
    let client = LiveClient::new(format!("http://{addr}"));

    // Before any node exists the service's real empty list
    // is a Rendered outcome carrying the named empty state.
    match client.load_panel(&DRIVE_PANEL, Some(DRIVE_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"drive-files\""), "{html}");
        }
        other => panic!("empty live list must render, got {other:?}"),
    }

    // Seed a folder and a file through the service's own
    // create endpoints, with a blob reference that must never
    // become list data, then load live.
    let (status, created) = post_drive(
        &addr,
        DRIVE_OWNER,
        "/api/v1/folders",
        json!({ "name": "Field <Notes>" }),
    );
    assert_eq!(status, 201, "create folder: {created}");
    let (status, created) = post_drive(
        &addr,
        DRIVE_OWNER,
        "/api/v1/files",
        json!({
            "name": "report.txt", "size_bytes": 2048,
            "blob_ref": "BLOB-REF-NEVER-RENDERED"
        }),
    );
    assert_eq!(status, 201, "create file: {created}");
    match client.load_panel(&DRIVE_PANEL, Some(DRIVE_OWNER)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("drive-node-list"), "{html}");
            assert!(html.contains("Field &lt;Notes&gt;"), "name not escaped: {html}");
            assert!(!html.contains("<Notes>"), "{html}");
            assert!(html.contains("data-kind=\"folder\""), "{html}");
            assert!(html.contains("data-kind=\"file\""), "{html}");
            assert!(html.contains("2048 byte(s)"), "{html}");
            assert!(!html.contains("data-empty-state=\"drive-files\""), "{html}");
            // Blob references and the owner identity never
            // render as list data.
            assert!(!html.contains("BLOB-REF-NEVER-RENDERED"), "blob ref leaked: {html}");
            assert!(!html.contains("drive-owner-1"), "owner leaked: {html}");
        }
        other => panic!("live drive list must render, got {other:?}"),
    }

    // Isolation: a second account holder sees none of the
    // first holder's nodes.
    match client.load_panel(&DRIVE_PANEL, Some(DRIVE_ALICE)) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("data-empty-state=\"drive-files\""), "{html}");
        }
        other => panic!("isolated empty list must render, got {other:?}"),
    }
}

#[test]
fn live_drive_panel_failures_are_typed_and_never_fabricate() {
    let addr = start_drive_service();
    let client = LiveClient::new(format!("http://{addr}"));

    assert_eq!(client.load_panel(&DRIVE_PANEL, None), LiveOutcome::AuthRequired);
    assert_eq!(
        client.load_panel(&DRIVE_PANEL, Some("tok-wrong")),
        LiveOutcome::AuthRequired
    );

    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let dead_client = LiveClient::new(format!("http://{dead}"));
    match dead_client.load_panel(&DRIVE_PANEL, Some("tok-any")) {
        LiveOutcome::Transport(_) => {}
        other => panic!("dead endpoint must be Transport, got {other:?}"),
    }

    assert_eq!(
        classify_live_result(&DRIVE_PANEL, Err(WebClientError::Http(500, "boom".into()))),
        LiveOutcome::Unavailable { status: 500 }
    );
    // The retired {"nodes": [...]} envelope is NOT this
    // bridge's shape any more: the service sends the bare
    // array, so the bridge refuses the envelope.
    match il_web_client::live::render_live_body(&DRIVE_PANEL, &json!({ "nodes": [] })) {
        LiveOutcome::Malformed(_) => {}
        other => panic!("bridge-refused body must be Malformed, got {other:?}"),
    }
    match il_web_client::live::render_live_body(
        &DRIVE_PANEL,
        &json!([
            {
                "id": "n <b>1</b>", "owner_id": "drive-owner-1", "parent": null,
                "kind": { "type": "file", "size_bytes": 7, "blob_ref": "BLOB-REF-NEVER-RENDERED" },
                "name": "Field <Notes>", "trashed": false, "effective_role": "owner",
                "created_at": 1700000000_i64, "modified_at": 1700000000_i64
            },
            {
                "id": "n2", "owner_id": "drive-owner-1", "parent": null,
                "kind": { "type": "folder" },
                "name": "Archive", "trashed": false, "effective_role": "owner",
                "created_at": 1700000000_i64, "modified_at": 1700000000_i64
            }
        ]),
    ) {
        LiveOutcome::Rendered(html) => {
            assert!(html.contains("drive-node-list"), "{html}");
            assert!(!html.contains("<b>1</b>"), "id not escaped: {html}");
            assert!(html.contains("Field &lt;Notes&gt;"), "name not escaped: {html}");
            assert!(html.contains("data-kind=\"file\""), "{html}");
            assert!(html.contains("data-kind=\"folder\""), "{html}");
            assert!(html.contains("7 byte(s)"), "{html}");
            assert!(!html.contains("BLOB-REF-NEVER-RENDERED"), "blob ref leaked: {html}");
            assert!(!html.contains("drive-owner-1"), "owner leaked: {html}");
        }
        other => panic!("well-shaped body must render, got {other:?}"),
    }
}
