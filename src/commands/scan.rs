// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use colored::Colorize;
use std::process;

pub(crate) fn cmd_scan(paths: &[String], vault_path: &str) {
    let scan_paths = scan_paths(paths);
    // The scan inputs are checked once, before the vault is read, whichever
    // kind it is.
    if murk_cli::vault4::is_pq_file(std::path::Path::new(vault_path)) {
        super::pq_commands::scan(&scan_paths, vault_path);
        return;
    }
    let (vault, murk, identity) = load_vault(vault_path);
    let pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));
    let secrets = murk_cli::resolve_secrets(&vault, &murk, &pubkey, &[]);
    scan_with(&scan_paths, &secrets);
}

/// The paths `murk scan` reads: `paths`, or the current directory. A path
/// that doesn't exist or can't be read is a bad argument: checked before
/// anything else, so a mistyped pre-commit path never reports "ok".
pub(crate) fn scan_paths(paths: &[String]) -> Vec<&str> {
    let scan_paths: Vec<&str> = if paths.is_empty() {
        vec!["."]
    } else {
        paths.iter().map(String::as_str).collect()
    };
    for path in &scan_paths {
        if let Err(e) = murk_cli::scan::check_scan_path(path) {
            die(&e, 2);
        }
    }
    scan_paths
}

/// Scan `scan_paths` for the values in `secrets` and report, exiting 1 on a
/// leak or an unreadable path.
pub(crate) fn scan_with(
    scan_paths: &[&str],
    secrets: &std::collections::BTreeMap<String, zeroize::Zeroizing<String>>,
) {
    if secrets.is_empty() {
        eprintln!("{} no secrets to scan for", "ok".green().bold());
        return;
    }

    let report = murk_cli::scan::scan_for_leaks(scan_paths, secrets, 8);

    for (path, reason) in &report.unreadable {
        eprintln!("{} cannot read {path}: {reason}", "warn".yellow().bold());
    }
    for f in &report.findings {
        eprintln!(
            "{} {} leaked in {}",
            "warn".yellow().bold(),
            f.key.bold(),
            f.path
        );
    }

    let findings = &report.findings;
    if !findings.is_empty() {
        eprintln!(
            "{} {} leaked secret{} found",
            "error".red().bold(),
            findings.len(),
            if findings.len() == 1 { "" } else { "s" }
        );
        process::exit(1);
    }
    if !report.unreadable.is_empty() {
        let n = report.unreadable.len();
        eprintln!(
            "{} scan incomplete: {n} path{} could not be read",
            "error".red().bold(),
            if n == 1 { "" } else { "s" }
        );
        process::exit(1);
    }
    eprintln!("{} no leaked secrets found", "ok".green().bold());
}
