//! `il-pass-cli` binary — Interstitium Pass command-line client
//! (spec §2.5, row P-13). A thin shell over
//! `il_pass_service::cli`: parse args, resolve auth material, run
//! one command, print its formatted output, and exit with the typed
//! error's stable exit code on failure (the error line goes to
//! stderr as `il-pass-cli: error[<kind>]: <message>`).
//!
//! Guarantees and limitations are stated in the `cli` module docs:
//! zero-knowledge import (parse + encrypt client-side; the raw
//! export never reaches the server), metadata-only `list`, local
//! decryption only in `show`, and no password-only login — the API
//! exposes no pre-login KDF-material endpoint, so authenticated
//! commands take a session token or unlock material.

use il_pass_service::cli::{
    format_health, format_list, format_report, format_show, parse_args, resolve_session,
    run_health, run_import, run_list, run_show, unlock_from_args, CliClient, CliError, Command,
    USAGE,
};
use std::process::ExitCode;

fn run() -> Result<String, CliError> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = parse_args(&argv)?;
    if args.command == Command::Help {
        return Ok(USAGE.to_string());
    }
    let client = CliClient::new(&args.base_url)?;
    match &args.command {
        Command::Health => {
            let body = run_health(&client)?;
            Ok(format_health(&body))
        }
        Command::List => {
            let keys = unlock_from_args(&args)?;
            let session = resolve_session(&client, &args, keys.as_ref())?;
            let list = run_list(&client, &session)?;
            Ok(format_list(&list))
        }
        Command::Import { export } => {
            // Read + (inside run_import) parse the export before any
            // authenticated call is made: a refused export sends
            // nothing at all.
            let bytes = std::fs::read(export)?;
            let keys = unlock_from_args(&args)?.ok_or_else(|| {
                CliError::AuthRequired(
                    "import needs the vault keys: pass --password plus the unlock material (--kdf-salt, --kdf-params-json, --protected-account-key)".into(),
                )
            })?;
            let session = resolve_session(&client, &args, Some(&keys))?;
            let report = run_import(&client, &session, &keys, &bytes)?;
            Ok(format_report(&report))
        }
        Command::Show { id } => {
            let keys = unlock_from_args(&args)?.ok_or_else(|| {
                CliError::AuthRequired(
                    "show decrypts locally and needs the vault keys: pass --password plus the unlock material (--kdf-salt, --kdf-params-json, --protected-account-key)".into(),
                )
            })?;
            let session = resolve_session(&client, &args, Some(&keys))?;
            let data = run_show(&client, &session, &keys, id)?;
            Ok(format_show(&data))
        }
        Command::Help => unreachable!("help returned above"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(out) => {
            println!("{out}");
            ExitCode::from(0)
        }
        Err(e) => {
            eprintln!("il-pass-cli: error[{}]: {e}", e.kind());
            ExitCode::from(e.exit_code() as u8)
        }
    }
}
