// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use age::secrecy::{ExposeSecret, SecretString};
use colored::Colorize;
use murk_cli::{KeySource, StoredKey, recovery, vault};
use std::path::Path;
use std::process;

/// Whether init words its hints for Windows, which has no `source .env`.
const WINDOWS: bool = cfg!(windows);

/// The path-free hint lines for strict and agent mode: how the user loads
/// their own key. Each line fits an 80-column terminal as a `hint`.
fn user_load_hint() -> &'static str {
    if WINDOWS {
        "the user must load it in this terminal: `$env:MURK_KEY_FILE = '<path>'`\n\
         or for new terminals: `setx MURK_KEY_FILE \"<path>\"`"
    } else {
        "the user must load it (`source .env` or direnv)"
    }
}

/// Store `secret_key` as this machine's key for `vault_name`, in
/// `~/.config/murk/keys/<hash>`: a `0600` file, created exclusively, so a key
/// that another init stored since the caller looked is never replaced. Under
/// MURK_STRICT or MURK_AGENT no message names the key store.
///
/// Callers confirm first that no key is stored for this vault (see
/// [`plan_key`]), so only now is the key directory created or chmod'ed.
pub(crate) fn store_key(vault_name: &str, secret_key: &str) -> std::path::PathBuf {
    let key_path = try_or_die(murk_cli::key_file_path(vault_name));
    let strict = murk_cli::hardening::strict_mode();
    let shown = key_path.display().to_string();
    // The key file, the key directory and `~/.config/murk`, longest first.
    let hidden: Vec<(String, &str)> = key_path
        .ancestors()
        .zip([
            "the key file",
            "the key directory",
            "the murk config directory",
        ])
        .map(|(path, name)| (path.display().to_string(), name))
        .collect();
    let redact = |msg: String| {
        if strict {
            hidden
                .iter()
                .fold(msg, |msg, (path, name)| msg.replace(path.as_str(), name))
        } else {
            msg
        }
    };
    if let Err(e) = murk_cli::provision_keys_dir() {
        die(&redact(e), 1);
    }
    let staged = match murk_cli::stage_key_file(&key_path, secret_key, false) {
        Ok(staged) => staged,
        Err(e) => die(&redact(e), 1),
    };
    if let Err(e) = staged.commit() {
        // `die` exits without running destructors: drop the staged key first.
        let (already_exists, reason) = (e.already_exists, e.reason.clone());
        drop(e);
        let msg = if already_exists && strict {
            format!(
                "a key for this vault was stored while init ran\n\
                 murk init never replaces a stored key\n\
                 {}\n\
                 then run murk init again",
                user_load_hint()
            )
        } else if already_exists {
            [
                format!("a key is already stored at {shown}"),
                "murk init never replaces a stored key".into(),
                "point MURK_KEY_FILE at it, then run murk init again".into(),
            ]
            .join("\n")
        } else {
            reason
        };
        die(&redact(msg), 1);
    }
    if strict {
        eprintln!("{} key saved", "◆".magenta());
    } else {
        eprintln!("{} key saved to {}", "◆".magenta(), shown.dimmed());
    }
    key_path
}

/// Generate a BIP39 keypair and store the key for `vault_name` (see
/// [`store_key`]). With `point_dotenv`, `.env` then references it. Returns
/// the secret key, wrapped in `Zeroizing` so the plaintext clears when the
/// caller drops it.
///
/// Callers check for a stored key first, so the key file this writes never
/// already exists: generation never replaces a stored identity.
fn generate_and_write_key(vault_name: &str, point_dotenv: bool) -> zeroize::Zeroizing<String> {
    // Under MURK_STRICT or MURK_AGENT, .env is not written: it would put the
    // key-store path in a file the agent can read. It is not looked at
    // either. A `.env` that is not a regular file (a named pipe) is never
    // opened: it is left alone, and the line that loads the key is printed.
    let strict = murk_cli::hardening::strict_mode();
    let irregular_dotenv = point_dotenv && !strict && !murk_cli::dotenv_is_editable();
    let point_dotenv = point_dotenv && !strict && !irregular_dotenv;
    // A key line in .env here names a key the environment does not hold: an
    // inline MURK_KEY, or a MURK_KEY_FILE nobody loaded. Replacing the line
    // drops that reference, so ask first.
    if point_dotenv
        && murk_cli::dotenv_has_murk_key()
        && !confirm(&format!(
            ".env already points at a key, but it is not loaded in this shell.\n\
             To use that key for this vault too, answer n, {}, and run murk init again.\n\
             Generate a separate key and replace the .env line? An inline MURK_KEY value in .env is lost; copy it out first if you need it.",
            if WINDOWS {
                "set it with `$env:MURK_KEY_FILE = '<path in .env>'`"
            } else {
                "run `source .env`"
            }
        ))
    {
        eprintln!("Aborted.");
        process::exit(1);
    }

    eprintln!("{} generating keypair...", "◆".magenta());
    let (phrase, secret_key, _pubkey) = try_or_die(recovery::generate());
    let key_path = store_key(vault_name, &secret_key);

    // Print recovery phrase.
    eprintln!();
    eprintln!(
        "{} {}",
        "⚠".yellow(),
        "RECOVERY WORDS — WRITE THESE DOWN AND STORE SAFELY:"
            .yellow()
            .bold()
    );
    eprintln!("  {}", phrase.as_str().bold());
    eprintln!();

    if point_dotenv {
        // Reference the key in .env only after the phrase is shown: if this
        // write fails, a retry stops at the stored key and would print no
        // phrase.
        try_or_die(murk_cli::write_key_ref_to_dotenv(&key_path));
        eprintln!(
            "  {}",
            ".env holds only the path to your key file; keep both out of git".dimmed()
        );
    } else if strict {
        eprintln!(
            "  {}",
            "strict mode (MURK_STRICT or MURK_AGENT): .env not written; murk uses this key only once MURK_KEY_FILE names it"
                .dimmed()
        );
    } else if irregular_dotenv {
        eprintln!(
            "  {}",
            ".env is not a regular file, so murk left it alone; murk uses this key only when MURK_KEY_FILE names it:"
                .dimmed()
        );
        eprintln!("  {}", load_line(&key_path));
    }

    secret_key
}

/// Report a reused key and, for a key file, point `.env` at it when `.env` has
/// no key line yet. An existing key line is left alone: it is the user's
/// choice. Inline `MURK_KEY` is never written to `.env`, and neither is a
/// strict-mode `MURK_KEY_FILE`: that is an agent or CI key, not the operator's
/// identity.
fn reuse_key(source: &KeySource) {
    let key_path = match source {
        KeySource::EnvVar => {
            eprintln!("{} using existing key from MURK_KEY", "◆".magenta());
            return;
        }
        KeySource::EnvFile(path) => path,
    };
    // A key-store path is never printed under MURK_STRICT or MURK_AGENT, even
    // the one MURK_KEY_FILE names.
    if murk_cli::hardening::strict_mode() {
        eprintln!("{} using existing key from MURK_KEY_FILE", "◆".magenta());
        return;
    }
    eprintln!(
        "{} using existing key {}",
        "◆".magenta(),
        key_path.display().to_string().dimmed()
    );
    if !murk_cli::dotenv_has_murk_key() {
        try_or_die(murk_cli::write_key_ref_to_dotenv(key_path));
        eprintln!("{} added MURK_KEY_FILE reference to .env", "◆".magenta());
    }
}

/// End `murk init` when a key is stored for this vault but not loaded, or
/// when murk could not check whether one is (`confirmed` false: the path
/// could not be stat'd, so it may hold a key).
///
/// The stored key is not opened. In a plain shell, for a confirmed key, init
/// points `.env` at it (when `.env` has no key line yet) and prints the line
/// that loads it. Under MURK_AGENT or MURK_STRICT it names no path and writes
/// nothing: loading the operator's key is the user's step, not an agent's.
/// Either way init exits 1, since it has no key to finish with.
pub(crate) fn stop_at_unloaded_key(path: &Path, confirmed: bool) -> ! {
    if murk_cli::hardening::strict_mode() {
        if !confirmed {
            // Nothing says a key is there, so do not tell the user to load one.
            die(
                &"murk could not check whether a key is stored for this vault\n\
                  init will not create a key beside one it cannot see\n\
                  the user can fix the access to the key store or the git metadata,\n\
                  or set MURK_KEY_FILE to an existing key; then run murk init again",
                1,
            );
        }
        die(
            &format_args!(
                "a key for this vault is stored on this machine, but it is not loaded\n\
                 init never reads a stored key: murk uses only MURK_KEY_FILE/MURK_KEY\n\
                 {}\n\
                 then run murk init again",
                user_load_hint()
            ),
            1,
        );
    }
    if !confirmed {
        die(
            &format_args!(
                "murk could not check whether a key is stored for this vault\n\
                 cannot read {}\n\
                 init will not create a key beside one it cannot see\n\
                 fix the permissions, or set MURK_KEY_FILE; then run murk init again",
                path.display()
            ),
            1,
        );
    }
    if !murk_cli::dotenv_is_editable() {
        eprintln!(
            "{} .env is not a regular file, so murk left it alone",
            "◆".magenta()
        );
    } else if murk_cli::dotenv_has_murk_key() {
        eprintln!(
            "{} .env already has a key line; check that it names this key",
            "◆".magenta()
        );
    } else {
        try_or_die(murk_cli::write_key_ref_to_dotenv(path));
        eprintln!("{} added MURK_KEY_FILE reference to .env", "◆".magenta());
    }
    eprintln!("  {}", load_line(path));
    die(
        &format_args!(
            "your key for this vault is stored, but it is not loaded\n\
             init never reads a stored key: murk uses only MURK_KEY_FILE/MURK_KEY\n\
             {}\n\
             then run murk init again",
            if WINDOWS {
                "load it in this terminal with the line above\n\
                 for new terminals: `setx MURK_KEY_FILE \"<path>\"`, then open a new one"
            } else {
                "load it (`source .env`, direnv, or the export line above)"
            }
        ),
        1,
    );
}

/// Say how to load the key `murk init --pq` just stored at `key_path`, and
/// point `.env` at it when that changes no one's choice: `.env` is a regular
/// file (or absent) with no key line yet. A `.env` that names another key,
/// or is no regular file, is left alone and the line that loads the key is
/// printed. Under MURK_STRICT or MURK_AGENT `.env` is neither read nor
/// written, and no path is printed.
pub(crate) fn point_at_new_key(key_path: &Path) {
    if murk_cli::hardening::strict_mode() {
        eprintln!(
            "  {}",
            "strict mode (MURK_STRICT or MURK_AGENT): .env not written; murk uses this key only once MURK_KEY_FILE names it"
                .dimmed()
        );
        return;
    }
    let left_alone = if !murk_cli::dotenv_is_editable() {
        ".env is not a regular file, so murk left it alone; murk uses this key only when MURK_KEY_FILE names it:"
    } else if murk_cli::dotenv_has_murk_key() {
        ".env is unchanged; murk uses this key only when MURK_KEY_FILE names it:"
    } else {
        try_or_die(murk_cli::write_key_ref_to_dotenv(key_path));
        eprintln!(
            "  {}",
            ".env holds only the path to your key file; keep both out of git".dimmed()
        );
        if WINDOWS {
            eprintln!("  {}", "murk uses it once MURK_KEY_FILE names it:".dimmed());
            eprintln!("  {}", load_line(key_path));
        } else {
            eprintln!(
                "  {}",
                "murk uses it once MURK_KEY_FILE is loaded: `source .env` or direnv".dimmed()
            );
        }
        return;
    };
    eprintln!("  {}", left_alone.dimmed());
    eprintln!("  {}", load_line(key_path));
}

/// The shell line that loads the key file at `path` in this terminal.
fn load_line(path: &Path) -> String {
    if WINDOWS {
        format!(
            "$env:MURK_KEY_FILE = '{}'",
            path.display().to_string().replace('\'', "''")
        )
    } else {
        format!(
            "export MURK_KEY_FILE='{}'",
            path.display().to_string().replace('\'', "'\\''")
        )
    }
}

/// The `--reuse-key` / `--separate-key` flags: what `murk init` does when
/// another vault in the same directory has a key stored on this machine
/// (`.murk.prod` next to `.murk`), and, for `--separate-key`, whenever this
/// vault has no stored key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyChoice {
    /// No flag: with a key loaded, ask on a terminal and stop anywhere else;
    /// with none, stop and name the two flags.
    Ask,
    /// `--reuse-key`: use the loaded key without asking; stop rather than make
    /// a new one.
    Reuse,
    /// `--separate-key`: make a new key for this vault.
    Separate,
}

impl KeyChoice {
    /// clap makes the two flags conflict, so at most one is set.
    pub(crate) fn from_flags(reuse: bool, separate: bool) -> Self {
        match (reuse, separate) {
            (true, _) => Self::Reuse,
            (false, true) => Self::Separate,
            (false, false) => Self::Ask,
        }
    }
}

/// Where the key for `murk init` comes from, decided before anything is
/// written.
enum KeyPlan {
    /// The key the environment names.
    Existing(murk_cli::DiscoveredKey),
    /// No key anywhere: generate one and point `.env` at it.
    Generate,
    /// A new key for this vault (`--separate-key`). `.env` gets its pointer
    /// only when it has no key line yet.
    Separate,
}

/// Comma-separated vault names, made safe for the terminal.
fn vault_list(names: &[String]) -> String {
    names
        .iter()
        .map(|n| murk_cli::terminal_text(n, false).to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Find the key `murk init` should use for `vault_name`.
///
/// No stored key is ever read: murk uses only `MURK_KEY` or `MURK_KEY_FILE`.
/// The key store is only stat'd (see [`murk_cli::find_stored_key_path`]), so
/// init never makes a second identity over or beside a key the operator
/// already has. In order:
///
/// 1. A key the environment names (see [`plan_with_loaded_key`]).
/// 2. A key stored for this vault (here or in a sibling worktree) but not
///    loaded, or a key path murk could not check: init stops (see
///    [`stop_at_unloaded_key`]).
/// 3. `--separate-key`: a new key for this vault only (see [`KeyPlan::Separate`]).
/// 4. Another vault in this directory with a stored key: init stops and
///    names the flags (see [`refuse_neighbour`]).
/// 5. Otherwise a new key.
fn plan_key(vault_name: &str, choice: KeyChoice) -> KeyPlan {
    if let Some(dk) = try_or_die(murk_cli::discover_existing_key()) {
        return plan_with_loaded_key(vault_name, choice, dk);
    }
    match try_or_die(murk_cli::find_stored_key_path(vault_name)) {
        StoredKey::Absent => {}
        StoredKey::Present(path) => stop_at_unloaded_key(&path, true),
        StoredKey::Unknown(path) => stop_at_unloaded_key(&path, false),
    }
    if choice == KeyChoice::Separate {
        return KeyPlan::Separate;
    }
    let neighbours = try_or_die(murk_cli::neighbour_vaults_with_keys(vault_name));
    if neighbours.is_empty() {
        no_neighbour_key(vault_name, choice)
    } else {
        refuse_neighbour(vault_name, &neighbours)
    }
}

/// Decide what init does with the key `MURK_KEY` or `MURK_KEY_FILE` names.
///
/// `--separate-key` asks for a new key: init makes one whenever this vault
/// has no stored key, whether or not another vault here has one. A key
/// stored for this vault (here or in a sibling worktree), or a key path murk
/// cannot check, keeps the loaded key instead: init never makes a second
/// identity for a vault, and says so.
///
/// Without that flag the loaded key is used as it is, unless this vault has
/// no stored key and another vault in this directory has one. Then the user
/// decides: the neighbour's key is never read, so init cannot tell whether
/// the loaded key is that one, and does not assume it. `--reuse-key` uses
/// the loaded key, and with no flag init asks once on a terminal and stops
/// anywhere else.
///
/// Under MURK_STRICT or MURK_AGENT nothing is asked. With no flag or
/// `--reuse-key` the loaded key is used and the key store is not looked at.
/// `--separate-key` follows the rules above, and no message names a path in
/// the key store.
///
/// With no usable `HOME` there is no key store, so no other vault can have a
/// stored key and the loaded key is used. `--separate-key` still needs the
/// key store, and stops on the `HOME` error.
fn plan_with_loaded_key(
    vault_name: &str,
    choice: KeyChoice,
    dk: murk_cli::DiscoveredKey,
) -> KeyPlan {
    let separate = choice == KeyChoice::Separate;
    if !separate && (murk_cli::hardening::strict_mode() || murk_cli::home_dir().is_none()) {
        return KeyPlan::Existing(dk);
    }
    if try_or_die(murk_cli::find_stored_key_path(vault_name)) != StoredKey::Absent {
        if separate {
            eprintln!(
                "{} a key for this vault is stored on this machine, or murk could not check: \
                 --separate-key makes no second key, so init uses the loaded key",
                "◆".magenta()
            );
        }
        return KeyPlan::Existing(dk);
    }
    if separate {
        return KeyPlan::Separate;
    }
    let neighbours = try_or_die(murk_cli::neighbour_vaults_with_keys(vault_name));
    if neighbours.is_empty() {
        return KeyPlan::Existing(dk);
    }
    match choice {
        KeyChoice::Reuse => KeyPlan::Existing(dk),
        KeyChoice::Separate => KeyPlan::Separate,
        KeyChoice::Ask if std::io::stdin().is_terminal() => {
            ask_loaded_or_separate(vault_name, &neighbours, dk)
        }
        KeyChoice::Ask => {
            let vault = vault_list(&[vault_name.to_string()]);
            die(
                &format_args!(
                    "another vault in this directory ({}) has a key stored on this machine\n\
                     a key is loaded, but init does not choose the key of {vault} without asking\n\
                     rerun with --reuse-key to use the loaded key for {vault}\n\
                     or with --separate-key to make a new key for {vault}",
                    vault_list(&neighbours)
                ),
                1,
            )
        }
    }
}

/// Ask once on the terminal: use the loaded key for this vault (the default)
/// or make a separate one. Any other answer, or end of input, aborts before
/// anything is written.
fn ask_loaded_or_separate(
    vault_name: &str,
    neighbours: &[String],
    dk: murk_cli::DiscoveredKey,
) -> KeyPlan {
    let vault = vault_list(&[vault_name.to_string()]);
    let loaded_from = match &dk.source {
        KeySource::EnvVar => "MURK_KEY",
        KeySource::EnvFile(_) => "MURK_KEY_FILE",
    };
    eprintln!(
        "another vault in this directory ({}) has a key stored on this machine",
        vault_list(neighbours)
    );
    eprintln!("  1) use the loaded key ({loaded_from}) for {vault} (default)");
    eprintln!("  2) make a separate key for {vault}");
    eprint!("choose [1]: ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line).unwrap_or(0);
    let answer = line.trim();
    let picked = match answer {
        "" if read > 0 => 1,
        _ => answer.parse::<usize>().unwrap_or(0),
    };
    match picked {
        1 => KeyPlan::Existing(dk),
        2 => KeyPlan::Separate,
        _ => {
            eprintln!("Aborted.");
            process::exit(1);
        }
    }
}

/// No other vault here has a stored key and none is loaded: generate one as
/// before. A `--reuse-key` that has nothing to reuse is an error, not a new
/// identity.
fn no_neighbour_key(vault_name: &str, choice: KeyChoice) -> KeyPlan {
    if choice == KeyChoice::Reuse {
        die(
            &format!(
                "--reuse-key: no key is loaded, and no other vault next to {} has a key stored on this machine",
                vault_list(&[vault_name.to_string()])
            ),
            1,
        );
    }
    KeyPlan::Generate
}

/// Stop when another vault in this directory has a key stored on this
/// machine and none is loaded. That key is not read: to use it for this vault
/// too, the user loads it (the `.env` pointer of the first vault) and runs
/// init again. Under MURK_STRICT or MURK_AGENT the hint names no path, as
/// everywhere else.
fn refuse_neighbour(vault_name: &str, neighbours: &[String]) -> ! {
    let vault = vault_list(&[vault_name.to_string()]);
    let others = vault_list(neighbours);
    let load = if murk_cli::hardening::strict_mode() {
        user_load_hint()
    } else if WINDOWS {
        "load it in this terminal: `$env:MURK_KEY_FILE = '<path in .env>'`"
    } else {
        "load it (`source .env` or direnv)"
    };
    die(
        &format_args!(
            "another vault in this directory ({others}) has a key stored on this machine\n\
             init never reads a stored key: murk uses only MURK_KEY_FILE/MURK_KEY\n\
             to use that key for {vault} too: {load}\n\
             then run murk init --vault {vault} again\n\
             or pass --separate-key to make a new key for {vault}"
        ),
        1,
    )
}

/// Carry out `plan` and return the key. Run after the vault name is checked,
/// so nothing is stored for a name init then refuses.
fn apply_key_plan(vault_name: &str, plan: KeyPlan) -> SecretString {
    match plan {
        KeyPlan::Existing(dk) => {
            reuse_key(&dk.source);
            dk.secret_key
        }
        KeyPlan::Generate => SecretString::from(generate_and_write_key(vault_name, true).as_str()),
        KeyPlan::Separate => {
            // A `.env` with no key line gets the pointer, as on a first init.
            // One that names another key, or is no regular file, is left
            // alone. Strict mode never writes `.env`, so it does not read it.
            let strict = murk_cli::hardening::strict_mode();
            let leave_dotenv = strict || murk_cli::dotenv_has_murk_key();
            let key = generate_and_write_key(vault_name, !leave_dotenv);
            if leave_dotenv && !strict {
                let path = try_or_die(murk_cli::key_file_path(vault_name));
                eprintln!(
                    "  {}",
                    ".env is unchanged; murk uses this key only when MURK_KEY_FILE names it:"
                        .dimmed()
                );
                eprintln!("  {}", load_line(&path));
            }
            SecretString::from(key.as_str())
        }
    }
}

pub(crate) fn cmd_init(vault_name: &str, choice: KeyChoice) {
    let vault_path = Path::new(vault_name);

    // If vault already exists, handle onboarding flow.
    if vault_path.exists() {
        let vault = try_or_die(vault::read(vault_path));

        eprintln!("{}", format!("{vault_name} already exists").dimmed());

        // Reuse a key the environment names. A key stored for this vault but
        // not loaded, or one stored for another vault here, stops init (see
        // `plan_key`). Only a newcomer with neither gets a new key.
        let plan = plan_key(vault_name, choice);
        let generates = matches!(plan, KeyPlan::Generate | KeyPlan::Separate);
        let secret_key = apply_key_plan(vault_name, plan);
        if generates {
            eprintln!();
        }

        let status = try_or_die(murk_cli::check_init_status(
            &vault,
            secret_key.expose_secret(),
        ));
        if status.authorized {
            let name_display = match &status.display_name {
                Some(name) if !name.is_empty() => {
                    format!("  {}", murk_cli::terminal_text(name, false).bold())
                }
                _ => String::new(),
            };
            eprintln!(
                "{} authorized  {}{}",
                "◆".magenta(),
                status.pubkey.dimmed(),
                name_display
            );
            let trusted = murk_cli::pins::read(vault_name)
                .ok()
                .flatten()
                .is_some_and(|p| p.has_trust());
            if !trusted {
                eprintln!(
                    "  {}",
                    "next: review who signed the vault and run `murk trust` (once per machine)"
                        .dimmed()
                );
            }
        } else {
            eprintln!(
                "{} {}",
                "⚠".yellow(),
                "not authorized \u{2014} share your public key to get added:".yellow()
            );
            eprintln!("  {}", status.pubkey.bold());
            print_signing_fingerprint(secret_key.expose_secret());
        }
        return;
    }

    // --- New vault flow ---

    // Same lookup as above, so an explicit MURK_KEY / MURK_KEY_FILE becomes the
    // first recipient, and a key already stored for this vault path (here, say
    // after the vault file was deleted, or in a sibling worktree) stops init
    // rather than being read, overwritten or shadowed. Decided before the name
    // prompt, carried out after the name checks.
    let plan = plan_key(vault_name, choice);

    // Prompt for display name.
    let name = prompt("Enter your name or email", None);
    if name.is_empty() {
        die(&"name is required", 1);
    }
    for (what, text) in [("name", name.as_str()), ("vault name", vault_name)] {
        if let Err(why) = murk_cli::new_text(text, false) {
            die(&format_args!("{what} {why}"), 1);
        }
    }

    let secret_key = apply_key_plan(vault_name, plan);
    let identity = try_or_die(murk_cli::crypto::parse_identity(secret_key.expose_secret()));

    let v = try_or_die(murk_cli::create_vault(vault_name, &identity, &name));
    // Create exclusively: a vault that appeared while init waited at the
    // prompt (a `git pull` in another terminal) must not be replaced.
    match vault::create(vault_path, &v) {
        Ok(()) => {}
        Err(vault::VaultError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => die(
            &format!(
                "{vault_name} appeared while murk init was running; it was left unchanged\n\
                 run murk init again to use it"
            ),
            1,
        ),
        Err(e) => die(&e, 1),
    }
    try_or_die(murk_cli::pin_created_vault(vault_name, &v, &identity));

    eprintln!();
    eprintln!(
        "{} vault initialized — added {} as recipient",
        "◆".magenta(),
        name.bold()
    );
    eprintln!("  {}", "run: murk add KEY".dimmed());
}

/// The fingerprint teammates' `murk trust` shows for this key's first signed
/// write, so the person who authorizes it can confirm it.
fn print_signing_fingerprint(secret_key: &str) {
    let Some(sk) = murk_cli::crypto::parse_identity(secret_key)
        .ok()
        .and_then(|id| id.signing_key())
    else {
        return;
    };
    if let Some(fp) = murk_cli::signing::fingerprint(&sk.verifying_key()) {
        eprintln!(
            "  {}",
            format!("signing key {fp} — teammates confirm this on your first write").dimmed()
        );
    }
}
