// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk agent check`: a read-only report of which credentials this process
//! can reach in the places murk knows about (this HOME's key store and the
//! configured key), so an isolation recipe (a container, a separate user, CI)
//! can fail when the operator key is plainly there. A pass is not proof.

use super::*;
use age::secrecy::ExposeSecret;
use age::secrecy::SecretString;
use colored::Colorize;
use murk_cli::{KeySource, NamedKey};
use std::path::Path;

/// What a named key is, as far as this vault can tell.
enum Identity {
    /// An agent grant of this vault, by name.
    Grant(String),
    /// A key that opens the vault but is not a grant: a full recipient.
    Operator,
    /// murk could not tell; the reason, one line.
    Unknown(String),
}

/// The key directory as this process sees it.
enum KeyDir {
    /// `HOME` is unset or empty: there is no key directory to check.
    NoHome,
    /// Confirmed absent (`NotFound`).
    Absent,
    /// Something is there, but murk could not stat or list it. The same user
    /// can usually change that, so the key may well be reachable.
    Unreadable,
    /// Listable, with this many entries.
    Listable(usize),
}

/// One key this process names, as the check judged it.
struct Judged {
    /// What names it, for the `key` row.
    source: String,
    identity: Identity,
    /// `MURK_KEY_FILE` points into the key store: the operator's key by
    /// where it lives, never opened.
    in_store: bool,
}

/// `murk agent check [--vault FILE]`. Stats and lists only: it never prints
/// key material, never opens a stored key file, never creates or changes a
/// file, and names no path in the key directory.
///
/// It judges every key this process names, each on its own: `MURK_KEY` and
/// `MURK_KEY_FILE` (also when both are set, which every other command
/// refuses, because the process can unset either one), and the retiring key
/// (`MURK_RETIRING_KEY_FILE` or `--retiring-key`). A retiring key is the
/// operator's legacy key, which opens the vault's 3.x revisions: naming it
/// makes the operator key reachable, and it is never opened, so a missing
/// or unreadable file, or a FIFO, counts the same.
///
/// Exits 1 when the operator key is reachable, when murk could not look
/// somewhere it checks, or when a named key cannot be confirmed as a grant.
/// Exits 0 when every named key is a grant of this vault, or none is named,
/// and the key store holds no operator key.
pub(crate) fn cmd_agent_check(vault_path: &str) {
    let named = murk_cli::named_keys();
    let stored = murk_cli::find_stored_key_path(vault_path);
    let keys_dir = murk_cli::keys_dir().ok();
    let key_dir = match &keys_dir {
        None => KeyDir::NoHome,
        Some(dir) => match std::fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => KeyDir::Absent,
            Err(_) => KeyDir::Unreadable,
            Ok(_) => match std::fs::read_dir(dir) {
                Ok(entries) => KeyDir::Listable(entries.count()),
                Err(_) => KeyDir::Unreadable,
            },
        },
    };
    let mut retiring = None;
    let mut judged = Vec::new();
    for key in &named {
        match key {
            NamedKey::Inline(secret) => judged.push(Judged {
                source: KeySource::EnvVar.describe(),
                identity: identity_of(vault_path, secret),
                in_store: false,
            }),
            NamedKey::File(path) => {
                // A key file in the key store is the operator's by where it
                // lives. Do not open it (it may be a FIFO), and keep its
                // path, which any read error would quote, out of the report.
                let in_store = keys_dir.as_ref().is_some_and(|dir| is_inside(path, dir));
                judged.push(if in_store {
                    Judged {
                        source: "MURK_KEY_FILE (a path inside ~/.config/murk/keys)".into(),
                        identity: Identity::Unknown(
                            "not read: MURK_KEY_FILE points into the key store".into(),
                        ),
                        in_store,
                    }
                } else {
                    Judged {
                        source: KeySource::EnvFile(path.clone()).describe(),
                        identity: match murk_cli::read_key_file_for_check(path) {
                            Ok(secret) => identity_of(vault_path, &secret),
                            Err(e) => Identity::Unknown(first_line(&e)),
                        },
                        in_store,
                    }
                });
            }
            // Set, but not valid text: still a key the process can repair
            // and use. Never shown, not even in part.
            NamedKey::NotText(name) => judged.push(Judged {
                source: format!("{name} is set but is not valid text"),
                identity: Identity::Unknown(format!("{name} could not be read as text")),
                in_store: false,
            }),
            NamedKey::Retiring(label) => retiring = Some(*label),
        }
    }

    println!(
        "{}",
        "murk agent check: what this process can reach. It detects obvious reachability; it cannot prove isolation."
            .dimmed()
    );
    if judged.is_empty() {
        row("key", "none (MURK_KEY and MURK_KEY_FILE unset)");
        row("identity", "-");
    }
    if judged.len() > 1 {
        row(
            "key",
            "MURK_KEY and MURK_KEY_FILE are both set: unusable as they are, but either can be unset, so each is judged",
        );
    }
    for j in &judged {
        row("key", &j.source);
        let who = match &j.identity {
            Identity::Grant(name) => {
                format!("agent grant `{}`", murk_cli::terminal_text(name, false))
            }
            Identity::Operator => "a full recipient of this vault, not an agent grant".into(),
            Identity::Unknown(why) => format!("unknown: {why}"),
        };
        row("identity", &who);
        if j.in_store {
            row(
                "",
                "MURK_KEY_FILE points into ~/.config/murk/keys, the operator key store",
            );
        }
    }
    // Named, never opened: the file itself is the operator's legacy key.
    let retiring_text = match retiring {
        Some(label) => format!(
            "{label} is set: the operator's legacy key, which opens this vault's 3.x revisions (not opened)"
        ),
        None => "none (MURK_RETIRING_KEY_FILE unset, no --retiring-key)".into(),
    };
    row("retiring", &retiring_text);
    let stored_text = match &stored {
        // The error names its cause (no HOME, a vanished working directory)
        // and no key-store path.
        Err(e) => format!("not checked: {}", e.lines().next().unwrap_or_default()),
        Ok(found) => match found {
            murk_cli::StoredKey::Present(_) => {
                "a candidate key path exists; its contents were not inspected"
            }
            murk_cli::StoredKey::Absent => "no candidate key path for this vault exists",
            murk_cli::StoredKey::Unknown(_) => {
                "could not determine whether a candidate key path exists"
            }
        }
        .to_string(),
    };
    row("stored key", &stored_text);
    let dir_text = match key_dir {
        KeyDir::NoHome => "not checked: HOME is unset or empty".to_string(),
        KeyDir::Absent => "~/.config/murk/keys does not exist".into(),
        KeyDir::Unreadable => "~/.config/murk/keys exists but cannot be read".into(),
        KeyDir::Listable(0) => "~/.config/murk/keys is listable and empty".into(),
        KeyDir::Listable(n) => format!(
            "~/.config/murk/keys is listable and holds {n} key file{}",
            if n == 1 { "" } else { "s" }
        ),
    };
    row("key dir", &dir_text);
    let flag = |on: bool| if on { "on" } else { "off" };
    row(
        "context",
        &format!(
            "MURK_AGENT {}, strict mode {}",
            flag(murk_cli::hardening::agent_context()),
            flag(murk_cli::hardening::strict_mode())
        ),
    );

    let operator_reachable = matches!(stored, Ok(murk_cli::StoredKey::Present(_)))
        || matches!(key_dir, KeyDir::Listable(n) if n > 0)
        || retiring.is_some()
        || judged
            .iter()
            .any(|j| j.in_store || matches!(j.identity, Identity::Operator));
    // A place murk could not look may hold the operator key: never a pass.
    let could_not_look = !matches!(
        stored,
        Ok(murk_cli::StoredKey::Absent | murk_cli::StoredKey::Present(_))
    ) || matches!(key_dir, KeyDir::NoHome | KeyDir::Unreadable);
    let (ok, verdict) = if operator_reachable {
        (
            false,
            "the operator key is reachable by this OS user; a grant is not isolation here",
        )
    } else if could_not_look {
        (
            false,
            "murk could not check the key store, so it cannot confirm the operator key is out of reach",
        )
    } else {
        // Success only means the locations murk knows about came up empty: a
        // key copied elsewhere, or another HOME this user can read, is not
        // looked for. The wording must not claim more.
        if judged.is_empty() {
            (
                true,
                "no key configured, and no operator key found in this HOME's key store",
            )
        } else if judged
            .iter()
            .all(|j| matches!(j.identity, Identity::Grant(_)))
        {
            (
                true,
                if judged.len() > 1 {
                    "no operator key found in this HOME's key store; the configured keys are grants"
                } else {
                    "no operator key found in this HOME's key store; the configured key is a grant"
                },
            )
        } else {
            (
                false,
                "murk could not confirm that the configured key is a grant",
            )
        }
    };
    println!(
        "{} {verdict}",
        if ok {
            "verdict".green().bold()
        } else {
            "verdict".red().bold()
        }
    );
    if ok {
        println!(
            "  {}",
            "checked only $HOME/.config/murk/keys and the keys this process names; isolation is not verified"
                .dimmed()
        );
    } else {
        process::exit(1);
    }
}

fn row(label: &str, text: &str) {
    println!("  {:<10} {text}", label.bold());
}

/// Whether `path` lies inside `dir`, compared by real path so a symlink or a
/// `..` cannot hide it. Unresolvable paths are compared as given.
fn is_inside(path: &Path, dir: &Path) -> bool {
    path.starts_with(dir) || real_path(path).starts_with(real_path(dir))
}

/// `path` with symlinks resolved as far as it exists: the deepest existing
/// ancestor is canonicalized and the rest appended, so a file that does not
/// exist (yet) under a symlinked HOME still compares by its real location.
fn real_path(path: &Path) -> std::path::PathBuf {
    let mut rest = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(real) = std::fs::canonicalize(cur) {
            return rest.iter().rev().fold(real, |acc, part| acc.join(part));
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                cur = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// The first line of `text`.
fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or_default().to_string()
}

/// Classify the key `secret` by what it opens in `vault_path`. The vault is
/// inspected, not loaded: nothing is recorded in the trust pin.
fn identity_of(vault_path: &str, secret: &SecretString) -> Identity {
    if murk_cli::vault4::is_pq_file(Path::new(vault_path)) {
        return pq_identity(vault_path, secret.expose_secret());
    }
    let pubkey: Result<String, String> = murk_cli::crypto::parse_identity(secret.expose_secret())
        .map_err(|e| e.to_string())
        .and_then(|id| id.pubkey_string().map_err(|e| e.to_string()));
    let pubkey = match pubkey {
        Ok(pubkey) => pubkey,
        Err(e) => return Identity::Unknown(first_line(&e)),
    };
    let inspected = match murk_cli::inspect_vault_with(vault_path, secret.expose_secret()) {
        Ok(inspected) => inspected,
        Err(e) => {
            let msg = e.to_string();
            return Identity::Unknown(format!(
                "{vault_path} did not open with it: {}",
                msg.lines().next().unwrap_or_default()
            ));
        }
    };
    if !murk_cli::is_agent_identity(&inspected.murk, &pubkey) {
        return Identity::Operator;
    }
    let name = inspected
        .murk
        .grants
        .iter()
        .find(|(_, g)| murk_cli::same_recipient(&g.pubkey, &pubkey))
        .map(|(name, _)| name.clone())
        .unwrap_or_else(|| "(unnamed)".into());
    Identity::Grant(name)
}

/// [`identity_of`] for a post-quantum vault. A key that opens the `shared`
/// envelope loads as an operator, even with an `agents` entry (SPEC.md, A
/// grant load), so that is checked first. Otherwise the key is a grant only
/// when a grant load of the vault succeeds with it, which reads and writes
/// no trust record.
fn pq_identity(vault_path: &str, key_text: &str) -> Identity {
    use murk_cli::vault4::{self, grant};
    let first_line = |e: String| e.lines().next().unwrap_or_default().to_string();
    let path = Path::new(vault_path);
    let me = match vault4::seed_from_key_text(key_text) {
        Ok(seed) => vault4::Member::new(seed),
        Err(e) => return Identity::Unknown(first_line(e)),
    };
    let v = match vault4::read(path) {
        Ok((v, _)) => v,
        Err(e) => return Identity::Unknown(format!("{vault_path}: {}", first_line(e))),
    };
    if grant::opens_meta(&v, &me) {
        return Identity::Operator;
    }
    match grant::load(path, &me, key_text) {
        Ok(load) => Identity::Grant(load.name),
        Err(e) => Identity::Unknown(format!(
            "{vault_path} did not open with it: {}",
            first_line(e)
        )),
    }
}
