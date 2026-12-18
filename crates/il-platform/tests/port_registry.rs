//! Port-registry guard (lane L-60, 2026-11-17).
//!
//! Four default-port collision groups (8734, 8746, 8749, 8750, each
//! claimed by two or three services) survived because every lane
//! verified its own port against a partial tree. This test makes a
//! recurrence a build failure instead: it scans every sibling
//! `servers/*/src/main.rs` at test time, extracts the default
//! `127.0.0.1:PORT` literal, and asserts that
//!
//! 1. each `main.rs` names exactly one distinct default port
//!    (its doc header and its code literal agree),
//! 2. no two services share a default port, and
//! 3. every service appears in `servers/PORTS.md` with the same
//!    env var and the same port, and the registry lists no server
//!    that does not exist.
//!
//! `il-platform` hosts the guard because every server depends on it
//! (it is the shared scaffolding crate), so `cargo test --workspace`
//! always builds and runs it. The scan is relative to
//! `CARGO_MANIFEST_DIR` (`crates/il-platform` -> `../../servers`),
//! which is stable in this workspace layout; no checked-in copy of
//! the port list is kept in this crate, so the registry cannot drift
//! from the code it describes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// One service's scanned default: env var name and port.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ScannedDefault {
    env_var: String,
    port: u16,
}

fn servers_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../servers")
}

/// Extract every distinct `127.0.0.1:PORT` port literal in `text`.
fn extract_ports(text: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    let mut rest = text;
    while let Some(idx) = rest.find("127.0.0.1:") {
        let digits: String = rest[idx + "127.0.0.1:".len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(port) = digits.parse::<u16>() {
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        rest = &rest[idx + "127.0.0.1:".len()..];
    }
    ports
}

/// Extract the address env var: the first `env::var("...ADDR")` name.
fn extract_env_var(text: &str) -> Option<String> {
    let mut rest = text;
    while let Some(idx) = rest.find("env::var(\"") {
        let start = idx + "env::var(\"".len();
        let end = rest[start..].find('"')? + start;
        let name = &rest[start..end];
        if name.ends_with("ADDR") {
            return Some(name.to_string());
        }
        rest = &rest[end..];
    }
    None
}

/// Parse one server's `main.rs` source into its scanned default.
/// Errors when the header and the code disagree, or either is absent.
fn scan_main_rs(server: &str, text: &str) -> Result<ScannedDefault, String> {
    let ports = extract_ports(text);
    match ports.as_slice() {
        [] => Err(format!("{server}: no 127.0.0.1:PORT default literal found")),
        [port] => {
            let env_var =
                extract_env_var(text).ok_or_else(|| format!("{server}: no *ADDR env var found"))?;
            Ok(ScannedDefault {
                env_var,
                port: *port,
            })
        }
        many => Err(format!(
            "{server}: main.rs names several distinct default ports {many:?} \
             (doc header and code literal disagree)"
        )),
    }
}

/// Assert all scanned defaults are unique; the error names both
/// services claiming a duplicated port.
fn check_unique(scanned: &BTreeMap<String, ScannedDefault>) -> Result<(), String> {
    let mut by_port: BTreeMap<u16, &str> = BTreeMap::new();
    for (server, default) in scanned {
        if let Some(other) = by_port.insert(default.port, server) {
            return Err(format!(
                "default port {} is claimed by both {other} and {server}",
                default.port
            ));
        }
    }
    Ok(())
}

/// Parse the `servers/PORTS.md` registry table into server ->
/// (env var, port). Only table rows whose first cell starts with
/// `il-` are data rows.
fn parse_registry(markdown: &str) -> BTreeMap<String, ScannedDefault> {
    let mut registry = BTreeMap::new();
    for line in markdown.lines() {
        let cells: Vec<&str> = line.split('|').map(|c| c.trim()).collect();
        // Leading '|' makes cells[0] empty; data rows are
        // ["", server, env var, "127.0.0.1:PORT", since, lane, ""].
        if cells.len() >= 5 && cells[1].starts_with("il-") {
            if let Some(port) = extract_ports(cells[3]).first() {
                registry.insert(
                    cells[1].to_string(),
                    ScannedDefault {
                        env_var: cells[2].to_string(),
                        port: *port,
                    },
                );
            }
        }
    }
    registry
}

/// Scan every `servers/*/src/main.rs` in the tree.
fn scan_tree(servers: &Path) -> BTreeMap<String, ScannedDefault> {
    let mut scanned = BTreeMap::new();
    let entries = std::fs::read_dir(servers)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", servers.display()));
    for entry in entries {
        let path = entry.expect("servers dir entry").path();
        let main_rs = path.join("src/main.rs");
        if !main_rs.is_file() {
            continue;
        }
        let server = path
            .file_name()
            .expect("server dir name")
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&main_rs)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", main_rs.display()));
        let default =
            scan_main_rs(&server, &text).unwrap_or_else(|e| panic!("port-registry guard: {e}"));
        scanned.insert(server, default);
    }
    scanned
}

#[test]
fn server_default_ports_are_unique_and_registered() {
    let servers = servers_dir();
    let scanned = scan_tree(&servers);
    assert!(
        scanned.len() >= 20,
        "expected to scan the full servers/ tree, found only {} services",
        scanned.len()
    );

    check_unique(&scanned)
        .unwrap_or_else(|e| panic!("port-registry guard: duplicate default port: {e}"));

    let registry_text = std::fs::read_to_string(servers.join("PORTS.md"))
        .expect("servers/PORTS.md registry must exist");
    let registry = parse_registry(&registry_text);
    assert_eq!(
        registry.len(),
        scanned.len(),
        "PORTS.md must register exactly the services present in servers/ \
         (registry: {:?}, scanned: {:?})",
        registry.keys().collect::<Vec<_>>(),
        scanned.keys().collect::<Vec<_>>()
    );
    for (server, default) in &scanned {
        let registered = registry
            .get(server)
            .unwrap_or_else(|| panic!("port-registry guard: {server} missing from PORTS.md"));
        assert_eq!(
            registered, default,
            "port-registry guard: {server} default in main.rs \
             ({} = 127.0.0.1:{}) disagrees with PORTS.md ({} = 127.0.0.1:{})",
            default.env_var, default.port, registered.env_var, registered.port
        );
    }
}

#[test]
fn extraction_reads_a_default_and_rejects_header_code_disagreement() {
    let agreeing = "//! default `127.0.0.1:8737`\n\
                    std::env::var(\"IL_EXAMPLE_ADDR\")\
                    .unwrap_or_else(|_| \"127.0.0.1:8737\".to_string());";
    assert_eq!(
        scan_main_rs("il-example", agreeing).unwrap(),
        ScannedDefault {
            env_var: "IL_EXAMPLE_ADDR".to_string(),
            port: 8737
        }
    );

    let disagreeing = "//! default `127.0.0.1:8737`\n\
                       std::env::var(\"IL_EXAMPLE_ADDR\")\
                       .unwrap_or_else(|_| \"127.0.0.1:8740\".to_string());";
    assert!(scan_main_rs("il-example", disagreeing).is_err());
    assert!(scan_main_rs("il-example", "no address here").is_err());
}

#[test]
fn uniqueness_check_rejects_a_synthetic_duplicate() {
    let mut scanned = BTreeMap::new();
    scanned.insert(
        "il-one".to_string(),
        ScannedDefault {
            env_var: "IL_ONE_ADDR".to_string(),
            port: 8734,
        },
    );
    scanned.insert(
        "il-two".to_string(),
        ScannedDefault {
            env_var: "IL_TWO_ADDR".to_string(),
            port: 8734,
        },
    );
    let err = check_unique(&scanned).expect_err("a shared default port must be rejected");
    assert!(err.contains("8734"), "error names the port: {err}");
    assert!(
        err.contains("il-one") && err.contains("il-two"),
        "error names both claimants: {err}"
    );

    scanned.insert(
        "il-two".to_string(),
        ScannedDefault {
            env_var: "IL_TWO_ADDR".to_string(),
            port: 8739,
        },
    );
    assert!(check_unique(&scanned).is_ok());
}

#[test]
fn registry_parser_reads_table_rows() {
    let markdown = "# Registry\n\n\
                    | Server | Env var | Default | Since | Lane |\n\
                    | --- | --- | --- | --- | --- |\n\
                    | il-example | IL_EXAMPLE_ADDR | 127.0.0.1:8737 | 2026-11-17 | L-60 |\n";
    let registry = parse_registry(markdown);
    assert_eq!(
        registry.get("il-example"),
        Some(&ScannedDefault {
            env_var: "IL_EXAMPLE_ADDR".to_string(),
            port: 8737
        })
    );
}
