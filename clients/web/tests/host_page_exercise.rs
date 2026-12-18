//! W6 host-page exercise harness (driver run 2026-12-11).
//!
//! HONEST SCOPE: this is NOT a browser exercise. The VM has the
//! wasm32 target and a headless Chromium, but no `wasm-bindgen` CLI
//! or `wasm-pack`, so the page's `il_web_client.js` glue cannot be
//! generated this run without a large toolchain download + compile.
//! Exercising the packaged page in a real browser remains a named
//! W6 remainder.
//!
//! What this harness DOES close, deterministically, is the
//! HTML <-> export drift gap the earlier contract test
//! (`host_page_references_only_existing_exports`) left open. That
//! test proved export *names* exist and five mount ids exist. It
//! did not prove that:
//!   1. every id the page's JS looks up exists exactly once;
//!   2. every boot mount is written exactly once, by a real export;
//!   3. the page's own `EMPTY_*_JSON` literals — extracted from
//!      `host/index.html` itself, not copied here — actually parse
//!      through the real `json_render` bridges and render their
//!      named empty states (a serde field rename on either side
//!      would otherwise ship a page full of error sections);
//!   4. no boot render fabricates service data or an error section;
//!   5. the two dynamic entry points stay the only non-boot
//!      wasm-call mounts (the W6 live loader assigns a variable
//!      it rendered through an export; live_wiring_flow.rs pins
//!      that loader's export call and registry).
//!
//! The calendar agenda bridge moved out of the wasm32-only module
//! into `json_render` in the same run, so every export the page
//! calls is now exercised here through the exact code the browser
//! export delegates to. No new dependencies: the HTML/JS scanning
//! below is hand-rolled and fails loudly on shapes it does not
//! understand rather than skipping them.

use il_web_client::{json_render, render, WebShell, WASM_EXPORTS};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn page() -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join("host/index.html")).expect("host page exists")
}

/// All `id="..."` values, in document order.
fn element_ids(page: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = page;
    while let Some(idx) = rest.find(" id=\"") {
        rest = &rest[idx + " id=\"".len()..];
        let end = rest.find('"').expect("unterminated id attribute");
        ids.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    ids
}

/// One `getElementById('id').innerHTML = wasm.name(arg);` mount.
#[derive(Debug)]
struct Mount {
    id: String,
    export: String,
    arg: String,
}

/// Every `getElementById` lookup in the page, plus the mounts among
/// them (the `catch` handler's `textContent` write is a lookup, not
/// a mount).
fn lookups_and_mounts(page: &str) -> (Vec<String>, Vec<Mount>) {
    let mut lookups = Vec::new();
    let mut mounts = Vec::new();
    let mut rest = page;
    while let Some(idx) = rest.find("getElementById('") {
        rest = &rest[idx + "getElementById('".len()..];
        let end = rest.find('\'').expect("unterminated getElementById");
        let id = rest[..end].to_string();
        lookups.push(id.clone());
        let after = rest[end..].trim_start();
        let after = after.strip_prefix("')").expect("getElementById close");
        if let Some(assign) = after.trim_start().strip_prefix(".innerHTML") {
            let assign = assign.trim_start();
            let assign = assign.strip_prefix('=').expect("innerHTML assignment").trim_start();
            // A non-wasm assignment is a live-loader mount (the
            // W6 live-wiring slice, 2026-12-11): the loader assigns
            // a variable it rendered through a wasm export one
            // statement earlier. It is a lookup, not a boot/dynamic
            // mount; live_wiring_flow.rs pins its export call.
            let Some(call) = assign.strip_prefix("wasm.") else {
                rest = &rest[end..];
                continue;
            };
            let paren = call.find('(').expect("export call paren");
            let export = call[..paren].to_string();
            let close = call[paren..].find(')').expect("export call close") + paren;
            let arg = call[paren + 1..close].trim().to_string();
            mounts.push(Mount { id, export, arg });
        }
        rest = &rest[end..];
    }
    (lookups, mounts)
}

/// Convert the restricted JS literal the page uses (unquoted keys,
/// single-quoted strings, numbers, booleans, arrays, objects) to
/// JSON. Panics on anything outside that shape — a page change this
/// harness cannot read must fail the test, never be skipped.
fn js_literal_to_json(literal: &str) -> String {
    let chars: Vec<char> = literal.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            // Single-quoted string; the page uses no escapes.
            let mut j = i + 1;
            let mut s = String::new();
            while j < chars.len() && chars[j] != '\'' {
                assert!(chars[j] != '\\', "escape in page literal: {literal}");
                s.push(chars[j]);
                j += 1;
            }
            assert!(j < chars.len(), "unterminated string in: {literal}");
            out.push_str(&format!("\"{}\"", s.replace('"', "\\\"")));
            i = j + 1;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let mut j = i;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let word: String = chars[i..j].iter().collect();
            if ["true", "false", "null"].contains(&word.as_str()) {
                out.push_str(&word);
            } else {
                // Only object keys may be bare identifiers.
                let mut k = j;
                while k < chars.len() && chars[k].is_whitespace() {
                    k += 1;
                }
                assert!(k < chars.len() && chars[k] == ':', "bare identifier {word} is not a key in: {literal}");
                out.push_str(&format!("\"{word}\""));
            }
            i = j;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Every `const EMPTY_* = JSON.stringify(<literal>);` in the page,
/// as JSON text.
fn empty_constants(page: &str) -> BTreeMap<String, String> {
    let mut constants = BTreeMap::new();
    let mut rest = page;
    while let Some(idx) = rest.find("const EMPTY_") {
        rest = &rest[idx + "const ".len()..];
        let name_end = rest.find(' ').expect("constant name");
        let name = rest[..name_end].to_string();
        let open = rest.find("JSON.stringify(").expect("JSON.stringify") + "JSON.stringify(".len();
        // Balanced-paren scan, respecting single-quoted strings.
        let bytes: Vec<char> = rest[open..].chars().collect();
        let (mut depth, mut in_str, mut end) = (0i32, false, None);
        for (n, c) in bytes.iter().enumerate() {
            match c {
                '\'' => in_str = !in_str,
                '(' | '[' | '{' if !in_str => depth += 1,
                ']' | '}' if !in_str => depth -= 1,
                ')' if !in_str && depth == 0 => {
                    end = Some(n);
                    break;
                }
                ')' if !in_str => depth -= 1,
                _ => {}
            }
        }
        let literal: String = bytes[..end.expect("balanced JSON.stringify")].iter().collect();
        let json = js_literal_to_json(&literal);
        // The converted text must be real JSON before any bridge sees it.
        serde_json::from_str::<serde_json::Value>(&json)
            .unwrap_or_else(|e| panic!("{name} did not convert to JSON ({e}): {json}"));
        assert!(constants.insert(name.clone(), json).is_none(), "duplicate {name}");
        rest = &rest[open..];
    }
    constants
}

/// Run one export exactly as its wasm delegate does.
fn run_export(export: &str, arg: Option<&str>) -> String {
    let json = || arg.unwrap_or_else(|| panic!("{export} needs a JSON argument"));
    match export {
        "render_navigation_html" => render::render_navigation(&WebShell::navigation()),
        "render_pass_import_form_html" => render::render_pass_import_form(),
        "render_calendar_agenda_json" => json_render::render_calendar_agenda_json(json()),
        "render_pass_vault_list_json" => json_render::render_pass_vault_list_json(json()),
        "render_pass_item_detail_json" => json_render::render_pass_item_detail_json(json()),
        "render_pass_health_json" => json_render::render_pass_health_json(json()),
        "render_pass_item_edit_form_json" => json_render::render_pass_item_edit_form_json(json()),
        "render_pass_generator_json" => json_render::render_pass_generator_json(json()),
        "render_pass_import_report_json" => json_render::render_pass_import_report_json(json()),
        "render_drive_node_list_json" => json_render::render_drive_node_list_json(json()),
        "render_contact_list_json" => json_render::render_contact_list_json(json()),
        "render_photo_list_json" => json_render::render_photo_list_json(json()),
        "render_doc_list_json" => json_render::render_doc_list_json(json()),
        "render_workbook_list_json" => json_render::render_workbook_list_json(json()),
        "render_alias_list_json" => json_render::render_alias_list_json(json()),
        "render_vpn_network_list_json" => json_render::render_vpn_network_list_json(json()),
        "render_wallet_account_list_json" => json_render::render_wallet_account_list_json(json()),
        "render_meet_meeting_list_json" => json_render::render_meet_meeting_list_json(json()),
        "render_fax_job_list_json" => json_render::render_fax_job_list_json(json()),
        "render_authenticator_device_list_json" => {
            json_render::render_authenticator_device_list_json(json())
        }
        "render_mail_message_list_json" => json_render::render_mail_message_list_json(json()),
        "render_messaging_conversation_list_json" => {
            json_render::render_messaging_conversation_list_json(json())
        }
        "render_org_list_json" => json_render::render_org_list_json(json()),
        "render_assistant_conversation_list_json" => {
            json_render::render_assistant_conversation_list_json(json())
        }
        "render_phone_number_list_json" => json_render::render_phone_number_list_json(json()),
        "render_voicemail_message_list_json" => {
            json_render::render_voicemail_message_list_json(json())
        }
        "render_receptionist_attendant_list_json" => {
            json_render::render_receptionist_attendant_list_json(json())
        }
        "render_account_security_event_list_json" => {
            json_render::render_account_security_event_list_json(json())
        }
        "render_breach_finding_list_json" => json_render::render_breach_finding_list_json(json()),
        "render_dns_profile_list_json" => json_render::render_dns_profile_list_json(json()),
        "render_writer_job_list_json" => json_render::render_writer_job_list_json(json()),
        other => panic!("harness has no dispatch for export {other} — add it, do not skip it"),
    }
}

/// The marker each boot export's empty render must carry. List
/// panels name their `data-empty-state`; the four non-list boot
/// renders (navigation, health, import form, import report) name
/// the zero/static markup that proves the real renderer ran.
fn expected_marker(export: &str) -> String {
    let empty_state = match export {
        "render_calendar_agenda_json" => Some("agenda"),
        "render_pass_vault_list_json" => Some("pass-vaults"),
        "render_pass_generator_json" => Some("pass-generator"),
        "render_drive_node_list_json" => Some("drive-files"),
        "render_contact_list_json" => Some("contacts"),
        "render_photo_list_json" => Some("photos"),
        "render_doc_list_json" => Some("docs"),
        "render_workbook_list_json" => Some("sheets"),
        "render_alias_list_json" => Some("aliases"),
        "render_vpn_network_list_json" => Some("vpn-networks"),
        "render_wallet_account_list_json" => Some("wallet-accounts"),
        "render_meet_meeting_list_json" => Some("meet-meetings"),
        "render_fax_job_list_json" => Some("fax-jobs"),
        "render_authenticator_device_list_json" => Some("authenticator-devices"),
        "render_mail_message_list_json" => Some("mail-messages"),
        "render_messaging_conversation_list_json" => Some("messaging-conversations"),
        "render_org_list_json" => Some("orgs"),
        "render_assistant_conversation_list_json" => Some("assistant-conversations"),
        "render_phone_number_list_json" => Some("phone-numbers"),
        "render_voicemail_message_list_json" => Some("voicemail-messages"),
        "render_receptionist_attendant_list_json" => Some("receptionist-attendants"),
        "render_account_security_event_list_json" => Some("account-security-events"),
        "render_breach_finding_list_json" => Some("breach-findings"),
        "render_dns_profile_list_json" => Some("dns-profiles"),
        "render_writer_job_list_json" => Some("writer-jobs"),
        _ => None,
    };
    match empty_state {
        Some(name) => format!("data-empty-state=\"{name}\""),
        None => match export {
            "render_navigation_html" => "class=\"shell-navigation\"".to_string(),
            "render_pass_health_json" => "data-total-items=\"0\"".to_string(),
            "render_pass_import_form_html" => "class=\"pass-import-form\"".to_string(),
            "render_pass_import_report_json" => {
                "data-items-seen=\"0\" data-items-imported=\"0\"".to_string()
            }
            other => panic!("no expected boot marker for {other} — name it, do not skip it"),
        },
    }
}

#[test]
fn every_id_the_page_looks_up_exists_exactly_once() {
    let page = page();
    let ids = element_ids(&page);
    let (lookups, _) = lookups_and_mounts(&page);
    assert!(!lookups.is_empty());
    for id in &lookups {
        assert_eq!(
            ids.iter().filter(|e| *e == id).count(),
            1,
            "page JS looks up #{id}, which must exist exactly once (ids: {ids:?})"
        );
    }
    // No duplicate ids anywhere: getElementById would silently
    // mount into the first and leave the second panel blank.
    let mut seen = Vec::new();
    for id in &ids {
        assert!(!seen.contains(id), "duplicate element id #{id}");
        seen.push(id.clone());
    }
}

#[test]
fn boot_mounts_cover_every_export_except_the_two_dynamic_entry_points() {
    let page = page();
    let (_, mounts) = lookups_and_mounts(&page);
    let (boot, dynamic): (Vec<_>, Vec<_>) = mounts
        .iter()
        .partition(|m| m.arg.is_empty() || m.arg.starts_with("EMPTY_"));

    // The only mounts fed caller data are the named dynamic entry
    // points; anything else would be unexercised live wiring.
    let dynamic_exports: Vec<&str> = dynamic.iter().map(|m| m.export.as_str()).collect();
    assert_eq!(
        dynamic_exports,
        ["render_pass_item_detail_json", "render_pass_item_edit_form_json"],
        "dynamic mounts changed: {dynamic:?}"
    );
    assert!(page.contains("window.prismShowPassItem"));
    assert!(page.contains("window.prismShowPassEdit"));

    // Every other export boots exactly once, into its own element.
    assert_eq!(boot.len(), WASM_EXPORTS.len() - dynamic.len(), "boot mounts: {boot:?}");
    for name in WASM_EXPORTS {
        if dynamic_exports.contains(name) {
            continue;
        }
        assert_eq!(
            boot.iter().filter(|m| m.export == *name).count(),
            1,
            "export {name} must boot exactly once"
        );
    }
    let mut mount_ids = Vec::new();
    for m in &boot {
        assert!(WASM_EXPORTS.contains(&m.export.as_str()), "unknown export {}", m.export);
        assert!(!mount_ids.contains(&m.id), "#{} mounted twice at boot", m.id);
        mount_ids.push(m.id.clone());
    }
}

#[test]
fn the_pages_own_empty_literals_render_their_named_empty_states() {
    let page = page();
    let constants = empty_constants(&page);
    let (_, mounts) = lookups_and_mounts(&page);
    let mut used = Vec::new();
    let mut exercised = 0;
    for m in mounts.iter().filter(|m| m.arg.is_empty() || m.arg.starts_with("EMPTY_")) {
        let arg = if m.arg.is_empty() {
            None
        } else {
            used.push(m.arg.clone());
            Some(
                constants
                    .get(&m.arg)
                    .unwrap_or_else(|| panic!("#{} passes {}, which the page never defines", m.id, m.arg))
                    .as_str(),
            )
        };
        let html = run_export(&m.export, arg);
        assert!(
            !html.contains("data-empty-state=\"error\""),
            "#{} via {} rendered an ERROR section from the page's own {} — \
             the HTML literal and the Rust serde shape have drifted: {html}",
            m.id, m.export, m.arg
        );
        let marker = expected_marker(&m.export);
        assert!(
            html.contains(&marker),
            "#{} via {} lacks {marker}: {html}",
            m.id, m.export
        );
        exercised += 1;
    }
    assert_eq!(exercised, 29, "boot renders exercised");
    // No dead constants: every EMPTY_* the page defines is mounted.
    for name in constants.keys() {
        assert!(used.contains(name), "{name} is defined but never mounted");
    }
    // Navigation is registry-driven, not a stub: every compiled-in
    // module appears.
    let nav = run_export("render_navigation_html", None);
    for module in WebShell::navigation() {
        assert!(
            nav.contains(&format!("data-module-id=\"{}\"", module.id)),
            "navigation lacks module {}: {nav}",
            module.id
        );
    }
}

#[test]
fn calendar_agenda_bridge_is_native_and_refuses_malformed_payloads() {
    // The bridge the wasm export delegates to, exercised natively
    // for the first time (it was wasm32-only before 2026-12-11).
    for bad in [
        "not json",
        "{}",
        r#"{"range_start":0,"range_end":0}"#,
        r#"{"range_start":0,"range_end":0,"occurrences":[{"event_id":"e"}]}"#,
        r#"{"range_start":"0","range_end":0,"occurrences":[]}"#,
    ] {
        let html = json_render::render_calendar_agenda_json(bad);
        assert!(html.contains("calendar-error"), "{bad}: {html}");
        assert!(html.contains("data-empty-state=\"error\""), "{bad}: {html}");
        assert!(!html.contains("calendar-agenda"), "fabricated agenda for {bad}: {html}");
    }
    // One real occurrence round-trips, escaped, into its day.
    let html = json_render::render_calendar_agenda_json(
        r#"{"range_start":0,"range_end":86400,"occurrences":[
            {"event_id":"e1","calendar_id":"c1","title":"<b>Standup</b>",
             "start":3600,"end":7200,"all_day":false,"timezone":"UTC"}]}"#,
    );
    assert!(html.contains("calendar-agenda"), "{html}");
    assert!(!html.contains("<b>Standup</b>"), "title not escaped: {html}");
    assert!(html.contains("Standup"), "{html}");
    assert!(!html.contains("data-empty-state=\"agenda\""), "{html}");
}
