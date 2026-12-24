// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared plumbing for the command handlers: process-exit helpers, TTY prompts,
//! vault load/save wrappers, and the `Finding` reporting used by check commands.

use colored::Colorize;
use murk_cli::{MurkIdentity, types};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::process;

pub(crate) mod completion;
pub(crate) mod editor;
pub(crate) mod exec;
pub(crate) mod git;
pub(crate) mod grants;
pub(crate) mod info;
pub(crate) mod init;
pub(crate) mod migrate;
pub(crate) mod pq;
pub(crate) mod pq_commands;
pub(crate) mod pq_diff;
pub(crate) mod pq_grants;
pub(crate) mod pq_members;
pub(crate) mod pq_recover;
pub(crate) mod pq_salvage;
pub(crate) mod recipients;
pub(crate) mod recover;
pub(crate) mod scan;
pub(crate) mod secrets;
#[cfg(unix)]
pub(crate) mod signals;
pub(crate) mod supervise;
pub(crate) mod trust;
pub(crate) mod verify;

// `murk agent exec` reuses the plain `exec` handler.
pub(crate) use exec::cmd_exec;

/// Print an error message and exit with the given code.
///
/// A message may carry follow-up guidance on additional lines: the first line
/// is the error itself, and every line after it renders as an indented `hint`
/// (see `docs/cli-style.md`). Splitting here keeps presentation out of the
/// library — an error stays plain text with no prefixes or color baked in —
/// and leaves a narrow terminal one short line to wrap instead of a paragraph.
pub(crate) fn die(msg: &dyn std::fmt::Display, code: i32) -> ! {
    let text = msg.to_string();
    let mut lines = text.lines();
    eprintln!("{} {}", "✕".red(), lines.next().unwrap_or_default());
    for hint in lines {
        eprintln!("  {} {hint}", "hint".cyan().bold());
    }
    process::exit(code);
}

/// Unwrap a result or print the error and exit with code 1.
pub(crate) fn try_or_die<T>(result: Result<T, impl std::fmt::Display>) -> T {
    result.unwrap_or_else(|e| die(&e, 1))
}

/// Refuse to inject vault keys named like loader/shell/tool variables (see
/// [`murk_cli::is_reserved_env_name`]) unless the operator passed
/// `--allow-reserved`. A vault writer must not get to pick `PATH`,
/// `LD_PRELOAD`, `GIT_SSH_COMMAND` or `MURK_STRICT` for whoever runs it.
pub(crate) fn refuse_reserved<'a>(keys: impl IntoIterator<Item = &'a String>, allow: bool) {
    if allow {
        return;
    }
    let reserved: Vec<&str> = keys
        .into_iter()
        .map(String::as_str)
        .filter(|k| murk_cli::is_reserved_env_name(k))
        .collect();
    if !reserved.is_empty() {
        die(
            &format_args!(
                "refusing to set {} from the vault: {} control how programs, shells or murk itself run\nreview who added {} (`murk diff`, `git log -p`), then pass --allow-reserved if you mean it",
                reserved.join(", "),
                if reserved.len() == 1 {
                    "it would"
                } else {
                    "they would"
                },
                if reserved.len() == 1 { "it" } else { "them" },
            ),
            1,
        );
    }
}

/// Prompt the user for a line of input, with an optional default value.
pub(crate) fn prompt(label: &str, default: Option<&str>) -> String {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    if let Some(def) = default {
        eprint!("{label} [{def}]: ");
    } else {
        eprint!("{label}: ");
    }
    stdout.flush().ok();

    let mut line = String::new();
    stdin.lock().read_line(&mut line).unwrap_or(0);
    let trimmed = line.trim().to_string();

    if trimmed.is_empty() {
        default.unwrap_or("").to_string()
    } else {
        trimmed
    }
}

/// Why no one can answer a trust question here: `--yes`, agent context,
/// `MURK_STRICT`, or no terminal on stdin, checked in that order. `murk trust`
/// refuses a key made outside its audience and an id change at a pinned path
/// then, and `--forget-branch` and the review of a recovery refuse outright,
/// before anything is written.
pub(crate) fn cannot_ask(yes: bool) -> Option<&'static str> {
    if yes {
        Some("--yes")
    } else if murk_cli::hardening::agent_context() {
        Some("agent context (MURK_AGENT)")
    } else if murk_cli::hardening::strict_mode() {
        Some("MURK_STRICT")
    } else if !io::stdin().is_terminal() {
        Some("no terminal")
    } else {
        None
    }
}

/// Ask a yes/no question on the TTY. Defaults to no (anything but `y`/`yes`).
pub(crate) fn confirm(question: &str) -> bool {
    eprint!("{question} [y/N]: ");
    io::stderr().flush().ok();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).unwrap_or(0);
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

pub(crate) fn resolve_key() -> age::secrecy::SecretString {
    try_or_die(murk_cli::resolve_key())
}

pub(crate) fn load_vault(vault: &str) -> (types::Vault, types::Murk, MurkIdentity) {
    if let Some(warning) = murk_cli::env_permission_warning() {
        eprintln!("{warning}");
    }
    // `murk_cli::load_vault` refuses a vault this machine does not trust
    // (unsigned, untrusted signer, rolled back, ...), so every caller and
    // binding gets the same rules and the same warnings. What reaches here is
    // trusted, or unsigned and loaded by a key that cannot sign.
    let result = try_or_die(murk_cli::load_vault(vault));
    for warning in &result.1.warnings {
        eprintln!("{} {warning}", "warn".yellow().bold());
    }
    maybe_nudge_agent_path(vault);
    result
}

/// Whether a key resolves for `vault_path`. The MAC and signature need a key,
/// so without one nothing in the plaintext header can be integrity-checked.
pub(crate) fn key_resolves(vault_path: &str) -> bool {
    murk_cli::resolve_key_for_vault(vault_path).is_ok()
}

/// Say, once, that the header data a command is about to print was not
/// integrity-checked. Anyone with write access to the repo can edit the
/// plaintext header (drop an expiry, a revoke marker, a recipient) and without
/// a key nothing notices, so output read without one must not pass as fact.
pub(crate) fn warn_unverified() {
    eprintln!(
        "{} unverified header \u{2014} read without a key, so nothing here is integrity-checked",
        "warn".yellow().bold()
    );
}

/// [`warn_unverified`] for a command that only reads the plaintext header
/// (`ls`, `info`, `agent plan`, ...), when no key resolves for `vault_path`.
///
/// These commands keep working on a vault this machine has not trusted yet, so
/// they do not load it; a run that has a key is not labelled, but it is not
/// checked either. Only [`read_header`] verifies.
pub(crate) fn warn_if_keyless(vault_path: &str) {
    if !key_resolves(vault_path) {
        warn_unverified();
    }
}

/// Read the vault header for a command whose result gates something (`rotate
/// --list`), returning it with the decrypted state when a key verified it.
///
/// With a key the vault loads through [`murk_cli::load_vault`] — MAC, signature
/// and this machine's trust verdict — before anything is reported, so a header
/// edited by someone without the key fails the command instead of passing.
/// Whatever stops the load stops the command: a key that resolves but cannot
/// check the vault must not quietly downgrade to an unchecked read. With no
/// key nothing can be checked; the header is read as written (`None`) and the
/// caller must label what it reports (see [`warn_unverified`]).
pub(crate) fn read_header(vault_path: &str) -> (types::Vault, Option<types::Murk>) {
    if key_resolves(vault_path) {
        let (vault, murk, _identity) = load_vault(vault_path);
        (vault, Some(murk))
    } else {
        let vault = try_or_die(murk_cli::vault::read(std::path::Path::new(vault_path)));
        (vault, None)
    }
}

/// Fires the CI personal-key hint at most once per process. Module-level so
/// [`suppress_agent_nudge`] can consume it.
static AGENT_NUDGE: std::sync::Once = std::sync::Once::new();

/// One-time hint when CI is decrypting with the operator's personal stored key —
/// the agent anti-pattern. CI context alone never changes behavior (see
/// `hardening::ci_context`); this only points at the scoped path. Stays quiet
/// with an explicit key/grant, in agent context, or under strict.
///
/// The remedy it names is a grant key, never `murk agent exec`: agent exec
/// refuses the stored key unless `--allow-operator-key` is passed, and that path
/// prints its own warning (in or out of CI) and suppresses this hint.
pub(crate) fn maybe_nudge_agent_path(vault: &str) {
    if !murk_cli::hardening::ci_context()
        || murk_cli::hardening::agent_context()
        || murk_cli::hardening::strict_mode()
    {
        return;
    }
    if let Ok((_, murk_cli::KeySource::Auto(_))) = murk_cli::resolve_key_with_source(vault) {
        AGENT_NUDGE.call_once(|| {
            eprintln!(
                "{} CI is decrypting with your personal key",
                "hint".cyan().bold()
            );
            eprintln!(
                "  {}",
                "prefer a scoped grant key: `murk agent init`, then MURK_KEY_FILE + MURK_AGENT=1"
                    .dimmed()
            );
            eprintln!("  {}", "see docs/ai-agents.md".dimmed());
        });
    }
}

/// Silence [`maybe_nudge_agent_path`] for the rest of the process. For a command
/// that has already printed its own personal-key warning.
pub(crate) fn suppress_agent_nudge() {
    AGENT_NUDGE.call_once(|| {});
}

/// Load the vault while holding an exclusive lock for the entire read-modify-write cycle.
/// Returns the lock guard — hold it until after `save_vault` completes.
///
/// Every CLI write loads through here, so an agent grant is refused up front,
/// before any prompt or editor session. `save_vault` repeats the check.
pub(crate) fn load_vault_locked(
    vault: &str,
) -> (
    types::Vault,
    types::Murk,
    MurkIdentity,
    murk_cli::vault::VaultLock,
) {
    // Lock order: the vault lock first. The load and the save then take the
    // trust pin lock in short sections of their own (`murk_cli::pins::LOCK_ORDER`).
    let lock = try_or_die(
        murk_cli::vault::lock(std::path::Path::new(vault)).map_err(murk_cli::MurkError::Vault),
    );
    let (v, m, i) = load_vault(vault);
    try_or_die(murk_cli::ensure_writable(&m));
    (v, m, i, lock)
}

pub(crate) fn save_vault(
    vault_path: &str,
    vault: &mut types::Vault,
    original: &types::Murk,
    current: &types::Murk,
) {
    try_or_die(murk_cli::save_vault(vault_path, vault, original, current));
}

/// A write command's hold on a vault of either kind: the vault lock, and
/// what [`Session::save`] needs to write the changed state back. A 3.x vault
/// loads through [`load_vault_locked`] and saves through [`save_vault`],
/// exactly as before; a post-quantum (4.0) vault loads through the 4.0 keyed
/// load and saves through the 4.0 save path with all its checks, with the
/// command working on the 3.0 view of it ([`pq::projection`]).
pub(crate) struct Session {
    path: String,
    kind: SessionKind,
    _lock: murk_cli::vault::VaultLock,
}

enum SessionKind {
    Legacy {
        original: Box<types::Murk>,
    },
    Pq {
        me: murk_cli::vault4::Member,
        opened: Box<murk_cli::vault4::Opened>,
    },
}

impl Session {
    /// Lock and load the vault at `vault_path`: its header, its decrypted
    /// state and the loading key's recipient string.
    pub(crate) fn open(vault_path: &str) -> (types::Vault, types::Murk, String, Self) {
        let (vault, current, identity, session) = Self::load(vault_path);
        let pubkey = match identity {
            Ok(pubkey) => pubkey,
            Err(identity) => identity.pubkey_string().unwrap_or_else(|e| die(&e, 1)),
        };
        (vault, current, pubkey, session)
    }

    /// [`Session::open`] for a command that changes only the header and
    /// needs no recipient string (`murk policy`).
    pub(crate) fn open_header(vault_path: &str) -> (types::Vault, types::Murk, Self) {
        let (vault, current, _, session) = Self::load(vault_path);
        (vault, current, session)
    }

    /// The loaded state with the 4.0 key's recipient string, or the 3.x
    /// identity, whose recipient string is derived only when asked for.
    #[allow(clippy::type_complexity)]
    fn load(
        vault_path: &str,
    ) -> (
        types::Vault,
        types::Murk,
        Result<String, MurkIdentity>,
        Self,
    ) {
        if murk_cli::vault4::is_pq_file(std::path::Path::new(vault_path)) {
            let lock = pq::lock(vault_path);
            let (me, opened) = pq::open_vault(vault_path);
            let (vault, current) = pq::projection(&opened, &me);
            let pubkey = me.recipient.to_string();
            let session = Self {
                path: vault_path.to_string(),
                kind: SessionKind::Pq {
                    me,
                    opened: Box::new(opened),
                },
                _lock: lock,
            };
            return (vault, current, Ok(pubkey), session);
        }
        let (vault, murk, identity, lock) = load_vault_locked(vault_path);
        let session = Self {
            path: vault_path.to_string(),
            kind: SessionKind::Legacy {
                original: Box::new(murk.clone()),
            },
            _lock: lock,
        };
        (vault, murk, Err(identity), session)
    }

    /// Write `vault` and `current` back.
    pub(crate) fn save(self, vault: &mut types::Vault, current: &types::Murk) {
        self.save_as(vault, current, false);
    }

    /// [`Session::save`] for `murk rotate`, the explicit rotation that
    /// clears `revoked_at`: in a 4.0 vault only this save clears it, for each
    /// key the rotation cleared it on and on which no member's carried
    /// override stays exposed (SPEC.md, Adding values again). Returns the
    /// notes for the keys that keep their mark, to print after the save.
    pub(crate) fn save_rotation(
        self,
        vault: &mut types::Vault,
        current: &types::Murk,
    ) -> Vec<String> {
        self.save_as(vault, current, true)
    }

    fn save_as(
        self,
        vault: &mut types::Vault,
        current: &types::Murk,
        rotation: bool,
    ) -> Vec<String> {
        let mut notes = Vec::new();
        match &self.kind {
            SessionKind::Legacy { original } => save_vault(&self.path, vault, original, current),
            SessionKind::Pq { me, opened } => {
                let mut changes = pq::changes_of(opened, me, vault, current);
                if rotation {
                    let body = &opened.file.body;
                    for (k, e) in &body.schema {
                        if e.revoked_at.is_none()
                            || !vault.schema.get(k).is_some_and(|n| n.revoked_at.is_none())
                        {
                            continue;
                        }
                        let held = murk_cli::migration::stage::exposed_overrides(body, k);
                        if held.is_empty() {
                            changes.rotated.insert(k.clone());
                            continue;
                        }
                        let names: Vec<String> = held
                            .iter()
                            .map(|owner| pq::owner_name(Some(opened), owner))
                            .collect();
                        notes.push(format!(
                            "{k} keeps its mark: {} {} a personal override of it that 3.x history exposes, which this rotation does not replace. Each of them replaces theirs with a new value (`murk add {k} --group me`), then `murk rotate {k}` clears the mark",
                            names.join(", "),
                            if names.len() == 1 { "still holds" } else { "still hold" },
                        ));
                    }
                }
                pq::save(&self.path, opened, me, &changes);
            }
        }
        notes
    }
}

/// Read one secret value: a hidden prompt on a terminal, or all of piped
/// stdin with one trailing newline removed, so a multi-line value such as a
/// PEM key arrives whole (`cat key.pem | murk add TLS_KEY`).
///
/// The value is returned in [`zeroize::Zeroizing`] so the plaintext is wiped
/// from memory when the caller drops it. `rpassword` already returns the typed
/// password in a `String`; we wrap it (and the piped input) so the secret does
/// not linger on the heap after use.
pub(crate) fn resolve_value(key: &str) -> zeroize::Zeroizing<String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return prompt_value(key);
    }
    let mut value = zeroize::Zeroizing::new(String::new());
    stdin
        .lock()
        .read_to_string(&mut value)
        .unwrap_or_else(|e| die(&format_args!("reading stdin: {e}"), 1));
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() {
        die(&"empty value from stdin", 1);
    }
    value
}

/// Read one value of a batch: a hidden prompt on a terminal, or the next line
/// of piped stdin (e.g. `printf "v1\nv2\n" | murk rotate --all`). Piped batch
/// values can't span lines; call [`ensure_stdin_drained`] after the last one.
pub(crate) fn resolve_line(key: &str) -> zeroize::Zeroizing<String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return prompt_value(key);
    }
    let mut line = zeroize::Zeroizing::new(String::new());
    stdin
        .lock()
        .read_line(&mut line)
        .unwrap_or_else(|e| die(&format_args!("reading stdin: {e}"), 1));
    let trimmed = zeroize::Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string());
    if trimmed.is_empty() {
        die(&"empty value from stdin", 1);
    }
    trimmed
}

/// Refuse a piped batch that left input unread. Any leftover byte, even a
/// blank or whitespace-only line, means the lines didn't match the values one
/// for one, so the values read so far may belong to other keys.
pub(crate) fn ensure_stdin_drained(expected: usize) {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return;
    }
    let mut rest = zeroize::Zeroizing::new(String::new());
    stdin
        .lock()
        .read_to_string(&mut rest)
        .unwrap_or_else(|e| die(&format_args!("reading stdin: {e}"), 1));
    if !rest.is_empty() {
        die(
            &format_args!(
                "piped input has more lines than the {expected} values this batch takes, so nothing was changed\npiped batch values are one per line and can't span lines\nrotate a multi-line value on its own with `murk rotate KEY`, which reads all of stdin"
            ),
            1,
        );
    }
}

/// Prompt for a value without echo.
fn prompt_value(key: &str) -> zeroize::Zeroizing<String> {
    eprint!("value for {key}: ");
    io::stderr().flush().ok();
    let password = zeroize::Zeroizing::new(rpassword::read_password().unwrap_or_else(|e| {
        eprintln!();
        die(&format_args!("reading input: {e}"), 1);
    }));
    if password.is_empty() {
        die(&"empty value", 1);
    }
    password
}

/// Display suffix for a rotated value's tier: empty for the shared value,
/// otherwise ` (group NAME)` or ` (me)`, matching `add`/`generate`.
pub(crate) fn tier_label(tier: &murk_cli::SecretTier) -> String {
    match tier {
        murk_cli::SecretTier::Everyone => String::new(),
        murk_cli::SecretTier::Group(name) => format!(" (group {name})"),
        murk_cli::SecretTier::Me => " (me)".to_string(),
    }
}

/// One key's part in a rotation batch, worked out before any value is read.
pub(crate) struct KeyPlan {
    pub(crate) key: String,
    /// Tiers whose value is replaced, in prompt order. Each stays in its tier.
    pub(crate) targets: Vec<murk_cli::SecretTier>,
    /// Values of this key the operator can't rotate, each with the reason.
    /// They are reported and left as they are.
    pub(crate) skipped: Vec<String>,
    /// Printed after the key is rotated (e.g. an override left unchanged).
    pub(crate) note: Option<String>,
}

/// Where a rotation batch gets its new values.
pub(crate) enum ValueSource {
    /// A prompt per value on a terminal; one line per value, by position, when
    /// stdin is piped.
    Prompt,
    /// `--generate`: a fresh random value per tier.
    Generate { length: usize, hex: bool },
    /// `--values-from`: `KEY=value` lines, matched by key name.
    Named(Vec<(String, zeroize::Zeroizing<String>)>),
}

/// What a rotation batch did.
pub(crate) struct RotationOutcome {
    /// Keys whose planned values were all replaced.
    pub(crate) rotated: usize,
    /// Keys with a value left unrotated: one the operator can't rotate, or one
    /// `--values-from` didn't name.
    pub(crate) left: Vec<String>,
    /// The "rotated" report, printed by [`RotationOutcome::report`] only once
    /// the caller has saved the vault.
    done: Vec<String>,
}

impl RotationOutcome {
    /// Print what was rotated. Call only after the vault is saved, so a
    /// "rotated" line always means the new value is on disk.
    pub(crate) fn report(&self) {
        for line in &self.done {
            eprintln!("{line}");
        }
    }

    /// Print the "rotated N secrets" total. Also only after the save.
    pub(crate) fn report_total(&self) {
        let plural = if self.rotated == 1 { "" } else { "s" };
        eprintln!();
        eprintln!(
            "{} rotated {} secret{plural}",
            "✓".green(),
            self.rotated.to_string().bold(),
        );
    }
}

/// The vault's bytes before a command that waits for input loads it. A value
/// prompt or an editor can stay open for minutes, and a `git pull` or checkout
/// meanwhile does not take murk's lock; saving the vault loaded before it
/// would silently undo that change (even re-adding a revoked recipient). Take
/// the snapshot before loading, so any change after it is caught.
pub(crate) struct VaultSnapshot<'a> {
    path: &'a str,
    /// A post-quantum (4.0) vault, read through its own opener, which
    /// never blocks, follows no symlink and caps the size.
    pq: bool,
    bytes: Option<Vec<u8>>,
}

impl<'a> VaultSnapshot<'a> {
    pub(crate) fn take(path: &'a str) -> Self {
        let pq = murk_cli::vault4::is_pq_file(std::path::Path::new(path));
        let mut snapshot = Self {
            path,
            pq,
            bytes: None,
        };
        snapshot.bytes = snapshot.read();
        snapshot
    }

    fn read(&self) -> Option<Vec<u8>> {
        if self.pq {
            murk_cli::vault4::read_file(std::path::Path::new(self.path)).ok()
        } else {
            std::fs::read(self.path).ok()
        }
    }

    /// Exit with nothing saved if the file no longer has the snapshot's bytes.
    /// `waiting` says what murk was doing ("while the editor was open"), and
    /// `retry` how to start over.
    pub(crate) fn refuse_if_changed(&self, waiting: &str, retry: &str) {
        if self.read() != self.bytes {
            die(
                &format_args!(
                    "{} changed on disk {waiting} — nothing saved\n{retry}",
                    self.path
                ),
                1,
            );
        }
    }
}

/// Read `--values-from` input (`-` for stdin) with the `murk import` parser.
/// The raw contents are wiped as soon as they are parsed. A parse error, a
/// key named twice, or a line that is not blank, a comment or an entry aborts
/// with nothing rotated; those lines and unquoted " #" values are reported by
/// line number, never by value. A file is refused if it is a symlink, and a
/// warning names it if others can read it: it holds new plaintext
/// credentials, and `-` avoids writing them to disk at all.
pub(crate) fn read_values_from(path: &str) -> Vec<(String, zeroize::Zeroizing<String>)> {
    let mut contents = zeroize::Zeroizing::new(String::new());
    if path == "-" {
        io::stdin()
            .read_to_string(&mut contents)
            .unwrap_or_else(|e| die(&format_args!("reading stdin: {e}"), 1));
    } else {
        let file = std::path::Path::new(path);
        if file.is_symlink() {
            die(
                &format_args!(
                    "{path} is a symlink — refusing to follow it\npass the file itself, or pipe the values with `--values-from -`"
                ),
                1,
            );
        }
        if let Some(mode) = murk_cli::secret_file_loose_mode(file) {
            eprintln!(
                "{} {path} holds plaintext secrets and is readable by others (mode {mode:o}) — run `chmod 600 {path}`, or pipe the values with `--values-from -`",
                "warn".yellow().bold(),
            );
        }
        *contents = std::fs::read_to_string(file)
            .unwrap_or_else(|e| die(&format_args!("cannot read {path}: {e}"), 1));
    }
    let label = if path == "-" { "stdin" } else { path };
    let parsed = murk_cli::parse_env(&contents)
        .unwrap_or_else(|e| die(&format_args!("{label}, {e} — nothing rotated"), 1));
    // A line that is not an entry is usually the body of an unquoted
    // multi-line value: rotating the rest would cut that value to its first
    // line. Refuse the batch, naming lines only (their text may be a secret).
    if !parsed.skipped.is_empty() {
        let lines: Vec<String> = parsed.skipped.iter().map(ToString::to_string).collect();
        die(
            &format_args!(
                "{label} has lines that are not KEY=value entries, so nothing rotated\n{}\nquote a multi-line value (KEY=\"…\"), or remove the lines",
                lines.join("\n")
            ),
            1,
        );
    }
    for notice in &parsed.hash_notices {
        eprintln!("{} {notice}", "⚠".yellow());
    }
    if !parsed.duplicates.is_empty() {
        let lines: Vec<String> = parsed.duplicates.iter().map(ToString::to_string).collect();
        die(
            &format_args!(
                "{label} names a key more than once, so nothing was rotated\n{}\nkeep one line per key",
                lines.join("\n")
            ),
            1,
        );
    }
    parsed.pairs
}

/// Refuse a rotation batch whose values could land on the wrong key, before
/// any value is read or anything is written.
///
/// Piped prompt input is matched by position, so it is refused when a key
/// would be skipped or would take more than one value. `--values-from` input is
/// matched by name, so it is refused when it names a key this batch can't
/// rotate; keys it leaves out are simply not rotated. `retry` is an extra hint
/// line for the refusal (e.g. how to revoke now and rotate afterwards).
pub(crate) fn check_batch(
    vault: &types::Vault,
    plans: &[KeyPlan],
    source: &ValueSource,
    retry: Option<&str>,
) {
    let retry = retry.map(|r| format!("\n{r}")).unwrap_or_default();
    match source {
        ValueSource::Generate { .. } => {}
        ValueSource::Prompt => {
            if io::stdin().is_terminal() {
                return;
            }
            let shifting: Vec<String> = plans
                .iter()
                .filter_map(|p| {
                    if !p.skipped.is_empty() {
                        Some(format!("{}: {}", p.key, p.skipped.join("; ")))
                    } else if p.targets.len() > 1 {
                        Some(format!("{}: it holds values in more than one tier", p.key))
                    } else {
                        None
                    }
                })
                .collect();
            if !shifting.is_empty() {
                die(
                    &format_args!(
                        "refusing piped values, so nothing was changed: they are matched by position, and these keys would shift later values onto the wrong keys\n{}\nname each value instead with --values-from FILE (KEY=value lines){retry}",
                        shifting.join("\n")
                    ),
                    1,
                );
            }
        }
        ValueSource::Named(pairs) => {
            let mut problems = Vec::new();
            for (k, v) in pairs {
                let plan = plans.iter().find(|p| p.key == *k);
                let reason = match plan {
                    None if !vault.secrets.contains_key(k) => Some("not in this vault".to_string()),
                    None => Some("not part of this rotation".to_string()),
                    Some(p) if !p.skipped.is_empty() => Some(p.skipped.join("; ")),
                    Some(p) if p.targets.is_empty() => {
                        Some("nothing of it is left to rotate".to_string())
                    }
                    Some(p) if p.targets.len() > 1 => Some(
                        "it holds values in more than one tier; rotate it interactively"
                            .to_string(),
                    ),
                    Some(_) if v.is_empty() => Some("empty value".to_string()),
                    Some(_) => None,
                };
                if let Some(reason) = reason {
                    problems.push(format!("{k}: {reason}"));
                }
            }
            if !problems.is_empty() {
                die(
                    &format_args!(
                        "refusing --values-from: it names keys this rotation can't take, so nothing was changed\n{}{retry}",
                        problems.join("\n")
                    ),
                    1,
                );
            }
        }
    }
}

/// Replace every planned value from `source`, each in its own tier. Run
/// [`check_batch`] first. Every value is collected before any is written, so
/// input that runs short aborts with nothing changed. The caller saves, then
/// calls [`RotationOutcome::report`].
pub(crate) fn run_rotation(
    vault: &mut types::Vault,
    current: &mut types::Murk,
    pubkey: &str,
    plans: &[KeyPlan],
    source: &ValueSource,
) -> RotationOutcome {
    let named: std::collections::HashMap<&str, &zeroize::Zeroizing<String>> = match source {
        ValueSource::Named(pairs) => pairs.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        _ => Default::default(),
    };
    let mut left = Vec::new();
    let mut missing = Vec::new();
    let mut writes = Vec::new();
    // A batch of one value reads all of piped stdin, so a multi-line value
    // arrives whole; a longer batch reads one line per value.
    let prompted: usize = plans.iter().map(|p| p.targets.len()).sum();

    for plan in plans {
        let k = &plan.key;
        for reason in &plan.skipped {
            eprintln!("{} skipped {} — {reason}", "warn".yellow().bold(), k.bold());
        }
        if !plan.skipped.is_empty() {
            left.push(k.clone());
        }
        if plan.targets.is_empty() {
            continue;
        }
        if matches!(source, ValueSource::Named(_)) && !named.contains_key(k.as_str()) {
            missing.push(k.clone());
            continue;
        }
        let values: Vec<zeroize::Zeroizing<String>> = plan
            .targets
            .iter()
            .map(|tier| match source {
                ValueSource::Prompt if prompted == 1 => {
                    resolve_value(&format!("{k}{}", tier_label(tier)))
                }
                ValueSource::Prompt => resolve_line(&format!("{k}{}", tier_label(tier))),
                ValueSource::Generate { length, hex } => secrets::random_secret(*length, *hex),
                ValueSource::Named(_) => named[k.as_str()].clone(),
            })
            .collect();
        writes.push((plan, values));
    }
    if matches!(source, ValueSource::Prompt) && prompted > 1 {
        ensure_stdin_drained(prompted);
    }

    if !missing.is_empty() {
        eprintln!(
            "{} left unrotated, not named in --values-from: {}",
            "warn".yellow().bold(),
            missing.join(", ")
        );
        left.extend(missing);
    }

    let mut done = Vec::new();
    for (plan, values) in &writes {
        let k = &plan.key;
        for (tier, value) in plan.targets.iter().zip(values) {
            try_or_die(murk_cli::rotate_secret(
                vault, current, k, value, tier, pubkey,
            ));
            done.push(format!(
                "{} rotated {}{}",
                "◆".magenta(),
                k.bold(),
                tier_label(tier)
            ));
        }
        if let Some(note) = &plan.note {
            done.push(format!("  {}", note.dimmed()));
        }
    }
    RotationOutcome {
        rotated: writes.len(),
        left,
        done,
    }
}

/// Plan the rotation of the values a revoked recipient could read: the shared
/// value, and values in `exposed_groups` (the groups they belonged to). Other
/// tiers were never readable by them and are left alone. A group value the
/// operator can't read is skipped, since only a group member can rotate it.
pub(crate) fn plan_exposed(
    vault: &types::Vault,
    current: &types::Murk,
    pubkey: &str,
    keys: &[String],
    exposed_groups: &[String],
) -> Vec<KeyPlan> {
    use murk_cli::SecretTier;

    keys.iter()
        .map(|k| {
            let tiers = murk_cli::key_tiers(vault, current, k, pubkey);
            let mut targets = Vec::new();
            if tiers.shared {
                targets.push(SecretTier::Everyone);
            }
            targets.extend(
                tiers
                    .groups
                    .iter()
                    .filter(|g| exposed_groups.contains(g))
                    .map(|g| SecretTier::Group(g.clone())),
            );
            let skipped = tiers
                .foreign_groups
                .iter()
                .filter(|g| exposed_groups.contains(g))
                .map(|g| {
                    format!(
                        "it is held by group {g}, which you are not a member of — a member must rotate it"
                    )
                })
                .collect::<Vec<_>>();
            let note = (targets.is_empty() && skipped.is_empty())
                .then(|| format!("{k}: no value they could read is left to rotate"));
            KeyPlan {
                key: k.clone(),
                targets,
                skipped,
                note,
            }
        })
        .collect()
}

/// Rotate the planned values after a revoke, on the same in-memory state as
/// the revoke itself, so the caller saves both in one write. Keys left
/// unrotated (skipped, or not named in `--values-from`) keep a pending-rotation
/// marker, so `murk rotate --list` and `doctor` still flag them. The caller
/// saves, then calls [`RotationOutcome::report`] and
/// [`RotationOutcome::report_total`].
pub(crate) fn rotate_exposed(
    vault: &mut types::Vault,
    current: &mut types::Murk,
    pubkey: &str,
    plans: &[KeyPlan],
    source: &ValueSource,
) -> RotationOutcome {
    for plan in plans.iter().filter(|p| p.targets.is_empty()) {
        if let Some(note) = &plan.note {
            eprintln!("  {}", note.dimmed());
        }
    }
    let outcome = run_rotation(vault, current, pubkey, plans, source);
    murk_cli::mark_revoked(vault, &outcome.left, murk_cli::time::UtcTime::now());
    outcome
}

/// A single finding produced by a check command (`verify`, `doctor`, ...).
/// Each check either passes silently or pushes a `Finding` describing what's
/// wrong and how to fix it. See `docs/cli-style.md` for the output contract.
pub(crate) struct Finding {
    /// Short category tag for the failing-item line (e.g. "mac", "recipients").
    pub(crate) category: &'static str,
    /// One-line human-readable message.
    pub(crate) message: String,
    /// Optional fix hint, printed dimmed under the parent line.
    pub(crate) fix: Option<String>,
}

/// Emit a list of findings to stderr per the CLI style guide and exit(1) if
/// any exist. `header` is a single verb-phrase like "vault" or "repo" — the
/// reporter prints "warn N issue{s} in {header}" above the list.
///
/// Returns `()` on no findings. Exits the process on any finding — callers
/// should finish any "ok" lines before calling this.
pub(crate) fn report_findings(findings: &[Finding], header: &str) {
    if findings.is_empty() {
        return;
    }

    eprintln!();
    eprintln!(
        "{} {} issue{} in {}",
        "warn".yellow().bold(),
        findings.len(),
        if findings.len() == 1 { "" } else { "s" },
        header
    );
    for f in findings {
        eprintln!("  {} {} — {}", "✕".red(), f.category.bold(), f.message);
        if let Some(fix) = &f.fix {
            eprintln!("      {}", fix.dimmed());
        }
    }
    std::process::exit(1);
}

/// What a marked key of a 4.0 vault still waits for (SPEC.md, M15).
pub(crate) struct Owed {
    /// The names of the members whose carried personal override of the key is
    /// still exposed: who still owes its rotation.
    pub owners: Vec<String>,
    /// Whether the key holds only personal overrides now, no shared and no
    /// group value. The write that clears its mark depends on this, whoever
    /// still holds a carried override.
    pub only_overrides: bool,
}

/// What the marked keys of a 4.0 vault still wait for.
pub(crate) struct OwedBy {
    /// Whether the vault was moved from 3.x (it carries `migrated`). Its marks
    /// are explained so, not as a revoke; a vault without `migrated`, a copy
    /// of a moved one included, cannot date or name the move.
    pub moved: bool,
    /// What each marked key waits for, by key.
    pub keys: std::collections::BTreeMap<String, Owed>,
}

/// Render a [`murk_cli::RotationIssue`] as a doctor [`Finding`]. `marks` is
/// `Some` for a 4.0 vault, with what each of its marked keys still waits for,
/// and `None` for a 3.x vault, whose advice is the plain `murk rotate`. The
/// switch marks every value it carries as owed a rotation, because the 3.x
/// history of the vault is encrypted to legacy keys (SPEC.md, M15). A mark in
/// a moved vault is explained so, not as a revoke: the vault cannot date the
/// move, so a mark that a later revoke set reads the same, and it is owed for
/// that too. A 4.0 vault without `migrated` (a copy of a moved vault carries
/// the marks and not the record) reads as a revoke, and names no member who
/// owes a carried override, because it holds no record of one. In every 4.0
/// vault the advice follows the key's tiers now, whoever still holds a
/// carried override of it.
pub(crate) fn rotation_finding(issue: &murk_cli::RotationIssue, marks: Option<&OwedBy>) -> Finding {
    use murk_cli::RotationIssue::*;
    // Show the date portion of stored end-of-day timestamps; they read cleaner.
    let day = |ts: &str| ts.split('T').next().unwrap_or(ts).to_string();
    match issue {
        Overdue {
            key,
            last_rotated,
            interval_days,
            overdue_days,
        } => Finding {
            category: "rotation",
            message: format!(
                "{key} is {overdue_days}d overdue for rotation ({interval_days}d interval, last changed {})",
                day(last_rotated)
            ),
            fix: Some(format!("rotate it: `murk rotate {key}`")),
        },
        NoBaseline { key, interval_days } => Finding {
            category: "rotation",
            message: format!(
                "{key} has a {interval_days}d rotation interval but no last-updated timestamp"
            ),
            fix: Some(format!(
                "set a value so the clock can start: `murk add {key}`"
            )),
        },
        Expired {
            key,
            expired_at,
            days_ago,
        } => Finding {
            category: "expiry",
            message: format!("{key} expired {days_ago}d ago ({})", day(expired_at)),
            fix: Some(format!(
                "rotate it and set a new expiry: `murk rotate {key}` then `murk describe {key} ... --expires DATE`"
            )),
        },
        ExpiringSoon {
            key,
            expires_at,
            days_left,
        } => Finding {
            category: "expiry",
            message: format!("{key} expires in {days_left}d ({})", day(expires_at)),
            fix: Some(format!("rotate it before it lapses: `murk rotate {key}`")),
        },
        RevokePending { key, since } => {
            let owed = marks.and_then(|m| m.keys.get(key));
            let holders = owed.map(|o| &o.owners).filter(|names| !names.is_empty());
            Finding {
                category: "rotation",
                message: match (marks.is_some_and(|m| m.moved), holders) {
                    (true, Some(names)) => format!(
                        "{key} not rotated since the vault moved to post-quantum keys: its 3.x history is exposed to legacy keys (marked {}); {} {} a personal override of it that the move carried, which only {} can replace",
                        day(since),
                        names.join(", "),
                        if names.len() == 1 {
                            "still holds"
                        } else {
                            "still hold"
                        },
                        if names.len() == 1 {
                            "they"
                        } else {
                            "each of them"
                        },
                    ),
                    (true, None) => format!(
                        "{key} not rotated since the vault moved to post-quantum keys: its 3.x history is exposed to legacy keys (marked {})",
                        day(since)
                    ),
                    (false, _) => format!(
                        "{key} not rotated since a recipient was revoked on {}",
                        day(since)
                    ),
                },
                fix: Some(clearing_advice(key, owed)),
            }
        }
    }
}

/// The writes that clear the mark of `key`, from its tiers now: a key that
/// holds only personal overrides has no shared or group value for `murk rotate`
/// to replace, so the mark clears with `murk add --rotated` (for a member who
/// holds an override of it, and for one who holds none, with `--group
/// everyone`), and `murk rotate` clears nothing; any other key clears with
/// `murk rotate` once no carried override of it is left (SPEC.md, M15). `owed`
/// is `None` only for a 3.x vault, whose advice is the plain `murk rotate`.
fn clearing_advice(key: &str, owed: Option<&Owed>) -> String {
    let replace = owed
        .filter(|o| !o.owners.is_empty())
        .map(|_| {
            format!(
                "each of them replaces their override with a new value (`murk add {key} --group me`), then "
            )
        })
        .unwrap_or_default();
    if owed.is_some_and(|o| o.only_overrides) {
        format!(
            "{replace}`murk add {key} --rotated` clears the mark for a member who holds an override of it, and `murk add {key} --group everyone --rotated` (a new value everyone can read) for a member who holds none. {key} holds only personal overrides, so `murk rotate {key}` does not clear it"
        )
    } else if replace.is_empty() {
        format!("rotate it: `murk rotate {key}`")
    } else {
        format!("{replace}`murk rotate {key}` clears the mark")
    }
}

/// Render each key of a [`murk_cli::OrphanedGroup`] as a doctor [`Finding`].
pub(crate) fn orphan_findings(group: &murk_cli::OrphanedGroup) -> impl Iterator<Item = Finding> {
    group.keys.iter().map(|key| Finding {
        category: "orphaned",
        message: format!(
            "{key} is in group {}, which has no member who is a recipient. No recipient can read or rotate it.",
            group.name
        ),
        fix: Some(format!(
            "clear it: `murk rm {key} --group {g}`, then `murk group rm {g}` when the group holds no keys",
            g = group.name
        )),
    })
}

/// Rotation issues a recipient can act on: drops those of a key whose every
/// base value (shared or group) is in an orphaned group, since no recipient
/// can rotate it. Its orphan finding names the real fix.
pub(crate) fn rotatable_issues(
    vault: &types::Vault,
    orphaned: &[murk_cli::OrphanedGroup],
    issues: Vec<murk_cli::RotationIssue>,
) -> Vec<murk_cli::RotationIssue> {
    let only_orphaned = |key: &str| {
        vault.secrets.get(key).is_some_and(|e| {
            e.shared.is_empty()
                && !e.grouped.is_empty()
                && e.grouped.keys().all(|g| {
                    orphaned
                        .iter()
                        .any(|o| &o.name == g && o.keys.iter().any(|k| k == key))
                })
        })
    };
    issues
        .into_iter()
        .filter(|issue| {
            use murk_cli::RotationIssue::*;
            let (Overdue { key, .. }
            | NoBaseline { key, .. }
            | Expired { key, .. }
            | ExpiringSoon { key, .. }
            | RevokePending { key, .. }) = issue;
            !only_orphaned(key)
        })
        .collect()
}
