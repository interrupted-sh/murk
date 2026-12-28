// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The 4.0 commands that run only at a terminal, with no key named: murk
//! takes its key only from MURK_KEY or MURK_KEY_FILE (SPEC.md, Discovery),
//! also there. The commands that need no terminal are rows PQ-K-no-key:* of
//! `tests/cli_vault4_commands.rs`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::driver::{self, Ran};
use super::terminal;
use crate::common::machines::{Machine, git_in};
use crate::common::rows::check;

/// Every file under `roots` outside `.git`, with its bytes.
fn files_under(roots: &[&Path]) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for root in roots {
        for e in walkdir::WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| e.file_name() != ".git")
            .flatten()
        {
            if e.file_type().is_file()
                && let Ok(bytes) = fs::read(e.path())
            {
                out.insert(e.path().to_path_buf(), bytes);
            }
        }
    }
    out
}

/// alice's 4.0 vault `.murk` from `murk init --pq` with no key named, so
/// her key is stored on the machine and `.env` points at it; `DB` added
/// with that key loaded, and committed in git. The machine's key file is
/// the stored key.
fn stored_key_machine(root: &Path) -> Result<Machine, String> {
    let home = root.join("alice-home");
    let dir = root.join("alice");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut m = Machine {
        name: "alice".into(),
        dir,
        home,
        key_file: PathBuf::new(),
    };
    // An empty MURK_KEY_FILE counts as unset.
    driver::murk_env_in(&m, &["init", "--pq"], &[("MURK_KEY_FILE", "")], "alice\n")
        .need("murk init --pq with no key named")?;
    let keys: Vec<PathBuf> = fs::read_dir(m.home.join(".config").join("murk").join("keys"))
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .collect();
    let [key] = keys.as_slice() else {
        return Err(format!("init --pq stores one key: {keys:?}"));
    };
    m.key_file = key.clone();
    driver::add(&m, "DB", "db-1", None).need("alice adds DB")?;
    for args in [
        &["init", "-q"][..],
        &["add", ".murk"],
        &["commit", "-q", "-m", "vault"],
    ] {
        let out = git_in(&m.dir, &m.home, None)
            .args(args)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    // The setup writes took the vault lock; a lock file stays. Remove it, so
    // a refused write that takes the lock shows.
    fs::remove_file(m.dir.join(".murk.lock")).map_err(|e| e.to_string())?;
    Ok(m)
}

/// Row PQ-K-no-key:terminal. `murk salvage REV`, `murk init --pq
/// --from-copy` and `murk trust --unverify` at a terminal, with no key
/// named and alice's key stored with `.env` pointing at it, fail saying no
/// key is configured, show no value, name no stored key and write nothing,
/// no lock file included. In strict mode and agent context each is refused
/// before any key.
///
/// Mutant: the operator key of a salvage falls back to the key stored for
/// the vault.
#[test]
fn row_pq_k_no_key_terminal() {
    check("PQ-K-no-key:terminal", |p| {
        let root = tempfile::TempDir::new().map_err(|e| e.to_string())?;
        let m = stored_key_machine(root.path())?;
        let control = driver::murk(&m, &["get", "DB"]);
        p.require(
            control.ok && control.stdout == "db-1\n",
            format!("the stored key reads once loaded: {}", control.summary()),
        )?;
        let hash = m
            .key_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        // alice's recipient fingerprint, from her pair entry.
        let entry = driver::murk(&m, &["trust", "--print-key"]);
        let recipient = entry
            .stdout
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_string();
        p.require(
            entry.ok && recipient.starts_with("SHA256:"),
            format!("alice's pair entry: {}", entry.summary()),
        )?;
        p.reached();
        let contexts: [&[(&str, &str)]; 3] = [
            &[("MURK_KEY_FILE", "")],
            &[("MURK_KEY_FILE", ""), ("MURK_STRICT", "1")],
            &[("MURK_KEY_FILE", ""), ("MURK_AGENT", "1")],
        ];
        let unverify = ["trust", "--unverify", recipient.as_str()];
        let commands: [(&str, &[&str]); 3] = [
            ("salvage", &["salvage", "HEAD"]),
            ("init --pq --from-copy", &["init", "--pq", "--from-copy"]),
            ("trust --unverify", &unverify),
        ];
        for (label, args) in commands {
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            for (i, env) in contexts.iter().enumerate() {
                let before = files_under(&[&m.home, &m.dir]);
                let ran: Ran = terminal::on_terminal(&m, &args, env, &["y".into()], false);
                let at = format!("{label} with {:?}", &env[1..]);
                p.note(format!("{at}: {}", ran.summary()));
                p.target(ran.refused(), format!("{at} fails: {}", ran.summary()));
                let says = if i == 0 {
                    ran.says("no key configured")
                } else {
                    ran.says("MURK_STRICT")
                        || ran.says("in agent context")
                        || ran.says("murk trust is refused under MURK_AGENT")
                };
                p.target(
                    says,
                    format!(
                        "{at} says no key is configured, or is refused in strict mode and agent context first: {}",
                        ran.summary()
                    ),
                );
                p.target(
                    !ran.says("db-1") && !ran.says("AGE-SECRET-KEY"),
                    format!("{at} shows no value and no key"),
                );
                p.target(
                    !ran.says(".config/murk/keys")
                        && !ran.says(r".config\murk\keys")
                        && (hash.is_empty() || !ran.says(&hash)),
                    format!("{at} names no stored key: {}", ran.summary()),
                );
                p.target(
                    files_under(&[&m.home, &m.dir]) == before,
                    format!("{at} writes nothing, no lock file included"),
                );
            }
        }
        Ok(())
    });
}
