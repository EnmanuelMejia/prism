//! Lane L-157 integration tests for `il-meet-service`: the media
//! plane (SFU-style relay of opaque frames) and the E2EE chat relay
//! for password-protected meetings.
//!
//! Honesty pins held here: the relay is byte-verbatim; host mute /
//! end have real media effect; only Admitted participants may
//! publish or pull; the service's stored state and responses never
//! contain a chat plaintext marker (ciphertext envelopes only);
//! passwordless meetings refuse chat typed; a removal bumps the
//! membership epoch and prior-epoch envelopes stop opening. This is
//! NOT WebRTC and the chat construction is NOT RFC 9420 MLS (see
//! `il-meet-core`).

use il_meet_core::{hex_decode, hex_encode_pub, MeetingChatKeys};
use il_meet_service::{serve, MeetConfig, ServiceAuth};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOKEN: &str = "lane157-test-token";
const TENANT: &str = "interstitium-labs";
const HOST: &str = "host@example.com";
const NOW: i64 = 1_700_000_000;
const PASSWORD: &str = "pw-l157-meeting";
const MARKER: &str = "PLAINTEXT-MARKER-l157-do-not-store";

fn start(tag: &str) -> (String, PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store_path = std::env::temp_dir().join(format!(
        "il-meet-test-{}-{}.json",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_file(&store_path);
    let config = MeetConfig::new(ServiceAuth::new(&[TOKEN], None));
    let path_clone = store_path.clone();
    std::thread::spawn(move || serve(listener, &path_clone, config));
    (addr, store_path)
}

fn request(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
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
    let body_text = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    let value: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);
    (status, value)
}

fn create_meeting(addr: &str, extra: Value) -> Value {
    let mut body = json!({
        "tenant": TENANT,
        "organizer": HOST,
        "title": "Media sync",
        "scheduled_start": NOW,
        "scheduled_end": NOW + 3600,
    });
    if let (Some(obj), Some(extra_obj)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    let (status, meeting) = request(addr, "POST", "/api/v1/meetings", Some(TOKEN), Some(&body));
    assert_eq!(status, 201, "create meeting: {meeting}");
    meeting
}

fn issue_token(addr: &str, meeting_id: &str, role: &str) -> String {
    let (status, body) = request(
        addr,
        "POST",
        &format!("/api/v1/meetings/{meeting_id}/join-tokens"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "role": role, "ttl_secs": 3600 })),
    );
    assert_eq!(status, 201, "issue token: {body}");
    body["token"].as_str().unwrap().to_string()
}

fn join(addr: &str, meeting_id: &str, body: Value) -> (u16, Value) {
    request(addr, "POST", &format!("/api/v1/meetings/{meeting_id}/join"), None, Some(&body))
}

/// Join by meeting password (no waiting room) and return the
/// admitted participant's id.
fn join_with_password(addr: &str, meeting_id: &str, name: &str, identity: Option<&str>) -> String {
    let mut body = json!({ "display_name": name, "password": PASSWORD });
    if let Some(id) = identity {
        body["identity"] = json!(id);
    }
    let (status, p) = join(addr, meeting_id, body);
    assert_eq!(status, 201, "join {name}: {p}");
    assert_eq!(p["state"], "Admitted", "join {name}: {p}");
    p["id"].as_str().unwrap().to_string()
}

fn publish_track(addr: &str, meeting_id: &str, participant_id: &str, kind: &str) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/meetings/{meeting_id}/tracks"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "participant_id": participant_id, "kind": kind })),
    )
}

fn publish_frame(
    addr: &str,
    meeting_id: &str,
    track_id: &str,
    participant_id: &str,
    seq: u64,
    payload: &[u8],
) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/meetings/{meeting_id}/tracks/{track_id}/frames"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "participant_id": participant_id,
            "seq": seq,
            "timestamp_ms": NOW * 1000 + seq as i64,
            "payload_hex": hex_encode_pub(payload),
        })),
    )
}

fn pull_frames(
    addr: &str,
    meeting_id: &str,
    track_id: &str,
    participant_id: &str,
    after_seq: Option<u64>,
) -> (u16, Value) {
    let mut path = format!(
        "/api/v1/meetings/{meeting_id}/tracks/{track_id}/frames?tenant={TENANT}&participant_id={participant_id}"
    );
    if let Some(a) = after_seq {
        path.push_str(&format!("&after_seq={a}"));
    }
    request(addr, "GET", &path, Some(TOKEN), None)
}

fn participant_action(
    addr: &str,
    meeting_id: &str,
    participant_id: &str,
    action: &str,
    body: Value,
) -> (u16, Value) {
    request(
        addr,
        "POST",
        &format!("/api/v1/meetings/{meeting_id}/participants/{participant_id}/{action}"),
        Some(TOKEN),
        Some(&body),
    )
}

#[test]
fn media_authorization_and_byte_verbatim_relay_incl_screen_share() {
    let (addr, _store) = start("media-authz");
    let meeting = create_meeting(&addr, json!({ "waiting_room": true }));
    let mid = meeting["id"].as_str().unwrap().to_string();
    let raw = issue_token(&addr, &mid, "Guest");
    // Guest parks in the waiting room: JoinRequested, not Admitted.
    let (status, guest) = join(&addr, &mid, json!({ "display_name": "Guest", "token": raw }));
    assert_eq!(status, 201);
    assert_eq!(guest["state"], "JoinRequested");
    let guest_id = guest["id"].as_str().unwrap().to_string();

    // A waiting-room participant may not publish or pull: typed 403.
    let (status, err) = publish_track(&addr, &mid, &guest_id, "Video");
    assert_eq!(status, 403, "waiting-room publish: {err}");
    assert_eq!(err["code"], "not_admitted");
    let (status, err) = pull_frames(&addr, &mid, "any-track", &guest_id, None);
    assert_eq!(status, 403, "waiting-room pull: {err}");
    assert_eq!(err["code"], "not_admitted");
    // A non-member participant id does not exist here: 404.
    let (status, err) = publish_track(&addr, &mid, "no-such-participant", "Video");
    assert_eq!(status, 404);
    assert_eq!(err["code"], "participant_not_found");

    // Host admits; the host joins via identity and bypasses.
    let (status, _) = participant_action(&addr, &mid, &guest_id, "admit", json!({}));
    assert_eq!(status, 200);
    let raw_host = issue_token(&addr, &mid, "Participant");
    let (status, host) = join(
        &addr,
        &mid,
        json!({ "display_name": "Host", "token": raw_host, "identity": HOST }),
    );
    assert_eq!(status, 201);
    assert_eq!(host["state"], "Admitted");
    let host_id = host["id"].as_str().unwrap().to_string();

    // The guest publishes a SCREEN-SHARE track and two frames with
    // arbitrary (ciphertext-shaped) bytes.
    let (status, track) = publish_track(&addr, &mid, &guest_id, "ScreenShare");
    assert_eq!(status, 201, "publish screen-share: {track}");
    assert_eq!(track["kind"], "ScreenShare");
    assert_eq!(track["state"], "Live");
    let tid = track["id"].as_str().unwrap().to_string();
    let payload0: Vec<u8> = (0u8..=255).collect();
    let payload1 = b"\x00opaque-ciphertext\xff\xfe".to_vec();
    let (status, _) = publish_frame(&addr, &mid, &tid, &guest_id, 0, &payload0);
    assert_eq!(status, 201);
    let (status, _) = publish_frame(&addr, &mid, &tid, &guest_id, 1, &payload1);
    assert_eq!(status, 201);

    // Only the publisher may publish frames to the track.
    let (status, err) = publish_frame(&addr, &mid, &tid, &host_id, 2, b"forged");
    assert_eq!(status, 403);
    assert_eq!(err["code"], "not_track_publisher");

    // Another Admitted participant pulls: frames out == frames in,
    // byte-verbatim.
    let (status, pull) = pull_frames(&addr, &mid, &tid, &host_id, None);
    assert_eq!(status, 200, "pull: {pull}");
    assert_eq!(pull["gap"], false);
    let frames = pull["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(hex_decode(frames[0]["payload_hex"].as_str().unwrap()).unwrap(), payload0);
    assert_eq!(hex_decode(frames[1]["payload_hex"].as_str().unwrap()).unwrap(), payload1);
    // Pull after seq 0 yields only seq 1.
    let (status, pull) = pull_frames(&addr, &mid, &tid, &host_id, Some(0));
    assert_eq!(status, 200);
    assert_eq!(pull["frames"].as_array().unwrap().len(), 1);
    assert_eq!(pull["frames"][0]["seq"], 1);
}

#[test]
fn host_mute_stops_relay_and_host_end_closes_track() {
    let (addr, _store) = start("media-host");
    let meeting = create_meeting(&addr, json!({ "password": PASSWORD }));
    let mid = meeting["id"].as_str().unwrap().to_string();
    let host_id = join_with_password(&addr, &mid, "Host", Some(HOST));
    let guest_id = join_with_password(&addr, &mid, "Guest", None);

    let (status, track) = publish_track(&addr, &mid, &guest_id, "Audio");
    assert_eq!(status, 201);
    let tid = track["id"].as_str().unwrap().to_string();
    let (status, _) = publish_frame(&addr, &mid, &tid, &guest_id, 0, b"voice-ciphertext");
    assert_eq!(status, 201);

    // A non-host may not host-mute the track.
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/tracks/{tid}/mute"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "participant_id": guest_id })),
    );
    assert_eq!(status, 403);
    assert_eq!(err["code"], "host_only");

    // Host mute: typed MutedByHost state, and the relay stops
    // serving the track's frames (pinned).
    let (status, muted) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/tracks/{tid}/mute"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "participant_id": host_id })),
    );
    assert_eq!(status, 200, "host mute: {muted}");
    assert_eq!(muted["state"], "MutedByHost");
    let (status, err) = pull_frames(&addr, &mid, &tid, &host_id, None);
    assert_eq!(status, 409, "pull of muted track: {err}");
    assert_eq!(err["code"], "track_not_live");
    let (status, err) = publish_frame(&addr, &mid, &tid, &guest_id, 1, b"more");
    assert_eq!(status, 409);
    assert_eq!(err["code"], "track_not_live");

    // Host ends another participant's track; it is closed.
    let (status, ended) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/tracks/{tid}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "participant_id": host_id })),
    );
    assert_eq!(status, 200, "host end: {ended}");
    assert_eq!(ended["state"], "Ended");

    // A participant may end their own track; another non-host
    // participant may not end someone else's.
    let (status, track2) = publish_track(&addr, &mid, &guest_id, "Video");
    assert_eq!(status, 201);
    let tid2 = track2["id"].as_str().unwrap().to_string();
    let other_id = join_with_password(&addr, &mid, "Other", None);
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/tracks/{tid2}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "participant_id": other_id })),
    );
    assert_eq!(status, 403);
    assert_eq!(err["code"], "not_track_publisher");
    let (status, ended) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/tracks/{tid2}/end"),
        Some(TOKEN),
        Some(&json!({ "tenant": TENANT, "participant_id": guest_id })),
    );
    assert_eq!(status, 200);
    assert_eq!(ended["state"], "Ended");

    // The participant-level host mute gains media effect too: it
    // host-mutes that participant's live tracks.
    let (status, track3) = publish_track(&addr, &mid, &guest_id, "Video");
    assert_eq!(status, 201);
    let tid3 = track3["id"].as_str().unwrap().to_string();
    let (status, _) = participant_action(&addr, &mid, &guest_id, "mute", json!({ "muted": true }));
    assert_eq!(status, 200);
    let (status, tracks) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{mid}/tracks?tenant={TENANT}&participant_id={host_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    let t3 = tracks
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == tid3)
        .unwrap()
        .clone();
    assert_eq!(t3["state"], "MutedByHost");
}

#[test]
fn chat_round_trip_through_service_with_no_plaintext_in_store() {
    let (addr, store_path) = start("chat-roundtrip");
    let meeting = create_meeting(&addr, json!({ "password": PASSWORD }));
    let mid = meeting["id"].as_str().unwrap().to_string();
    assert_eq!(meeting["membership_epoch"], 0);
    let alice_id = join_with_password(&addr, &mid, "Alice", None);
    let bob_id = join_with_password(&addr, &mid, "Bob", None);

    // Clients derive keys locally from the password (reduced KDF
    // params, as in the core tests) and seal client-side.
    let alice_keys = MeetingChatKeys::derive_reduced(PASSWORD, &mid).unwrap();
    let bob_keys = MeetingChatKeys::derive_reduced(PASSWORD, &mid).unwrap();
    let mut alice = alice_keys.sender(&alice_id, 0).unwrap();
    let envelope = alice.seal(MARKER.as_bytes()).unwrap();

    // Post the envelope: the body carries no key material, only the
    // ciphertext envelope fields.
    let (status, posted) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/chat"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT,
            "participant_id": alice_id,
            "epoch": envelope.epoch,
            "counter": envelope.counter,
            "ciphertext_hex": hex_encode_pub(&envelope.ciphertext),
        })),
    );
    assert_eq!(status, 201, "post chat: {posted}");
    assert!(!posted.to_string().contains(MARKER), "post response leaks plaintext");

    // Bob fetches and opens locally: the round-trip works through
    // the service's ciphertext-only relay.
    let (status, fetched) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{mid}/chat?tenant={TENANT}&participant_id={bob_id}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200, "fetch chat: {fetched}");
    assert!(!fetched.to_string().contains(MARKER), "fetch response leaks plaintext");
    let envelopes = fetched.as_array().unwrap();
    assert_eq!(envelopes.len(), 1);
    let wire = &envelopes[0];
    assert_eq!(wire["sender"], alice_id);
    let opened_env = il_meet_core::ChatEnvelope {
        meeting_id: mid.clone(),
        sender: wire["sender"].as_str().unwrap().to_string(),
        epoch: wire["epoch"].as_u64().unwrap(),
        counter: wire["counter"].as_u64().unwrap(),
        ciphertext: hex_decode(wire["ciphertext_hex"].as_str().unwrap()).unwrap(),
    };
    let mut bob_receiver = bob_keys.receiver(&alice_id, 0).unwrap();
    assert_eq!(bob_receiver.open(&opened_env).unwrap(), MARKER.as_bytes());

    // THE PIN: the plaintext marker appears nowhere in the
    // service's stored state -- and neither does the password (only
    // its SHA-256 verifier is stored) or any key material.
    let stored = std::fs::read_to_string(&store_path).unwrap();
    assert!(!stored.contains(MARKER), "plaintext marker found in stored state");
    assert!(!stored.contains(PASSWORD), "raw password found in stored state");
    assert!(stored.contains("ciphertext"), "envelopes are what is stored");
}

#[test]
fn passwordless_meeting_chat_is_refused_typed() {
    let (addr, _store) = start("chat-passwordless");
    let meeting = create_meeting(&addr, json!({}));
    let mid = meeting["id"].as_str().unwrap().to_string();
    assert_eq!(meeting["has_password"], false);
    let raw = issue_token(&addr, &mid, "Participant");
    let (status, p) = join(&addr, &mid, json!({ "display_name": "Solo", "token": raw }));
    assert_eq!(status, 201);
    assert_eq!(p["state"], "Admitted");
    let pid = p["id"].as_str().unwrap().to_string();

    // No honest shared secret exists for a passwordless meeting:
    // both chat endpoints refuse typed rather than downgrading.
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/chat"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT, "participant_id": pid, "epoch": 0, "counter": 0,
            "ciphertext_hex": "deadbeef",
        })),
    );
    assert_eq!(status, 403, "passwordless post: {err}");
    assert_eq!(err["code"], "chat_requires_password");
    let (status, err) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{mid}/chat?tenant={TENANT}&participant_id={pid}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 403, "passwordless fetch: {err}");
    assert_eq!(err["code"], "chat_requires_password");
}

#[test]
fn epoch_bump_on_removal_invalidates_prior_epoch_envelopes() {
    let (addr, _store) = start("chat-epoch");
    let meeting = create_meeting(&addr, json!({ "password": PASSWORD }));
    let mid = meeting["id"].as_str().unwrap().to_string();
    let host_id = join_with_password(&addr, &mid, "Host", Some(HOST));
    let alice_id = join_with_password(&addr, &mid, "Alice", None);
    let bob_id = join_with_password(&addr, &mid, "Bob", None);

    let alice_keys = MeetingChatKeys::derive_reduced(PASSWORD, &mid).unwrap();
    let mut alice = alice_keys.sender(&alice_id, 0).unwrap();
    let env0 = alice.seal(b"before removal").unwrap();
    let (status, _) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/chat"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT, "participant_id": alice_id, "epoch": 0,
            "counter": env0.counter, "ciphertext_hex": hex_encode_pub(&env0.ciphertext),
        })),
    );
    assert_eq!(status, 201);

    // The host removes Bob: the membership epoch bumps to 1.
    let (status, _) = participant_action(&addr, &mid, &bob_id, "remove", json!({}));
    assert_eq!(status, 200);
    let (status, view) = request(
        &addr,
        "GET",
        &format!("/api/v1/meetings/{mid}?tenant={TENANT}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(view["membership_epoch"], 1);

    // Posting under the stale epoch is refused typed.
    let (status, err) = request(
        &addr,
        "POST",
        &format!("/api/v1/meetings/{mid}/chat"),
        Some(TOKEN),
        Some(&json!({
            "tenant": TENANT, "participant_id": alice_id, "epoch": 0,
            "counter": 1, "ciphertext_hex": "deadbeef",
        })),
    );
    assert_eq!(status, 409, "stale-epoch post: {err}");
    assert_eq!(err["code"], "chat_epoch_mismatch");

    // And the prior-epoch envelope itself no longer opens in the
    // new epoch's context (AAD-bound), while it still opens under
    // epoch 0 -- the epoch stops replay across the removal, it does
    // not rewrite history. (Post-removal secrecy against a removed
    // participant who KNEW the password is NOT claimed: named
    // limitation in il-meet-core.)
    let bob_keys = MeetingChatKeys::derive_reduced(PASSWORD, &mid).unwrap();
    let mut new_epoch_receiver = bob_keys.receiver(&alice_id, 1).unwrap();
    assert_eq!(
        new_epoch_receiver.open(&env0).unwrap_err().code(),
        "chat_epoch_mismatch"
    );
    let mut old_epoch_receiver = bob_keys.receiver(&alice_id, 0).unwrap();
    assert_eq!(old_epoch_receiver.open(&env0).unwrap(), b"before removal");
    let _ = host_id;
}
