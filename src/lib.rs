// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Encrypted secrets manager for developers: one file, age encryption, git-friendly.
//!
//! This library provides the core functionality for murk: vault I/O, age encryption,
//! BIP39 key recovery, and secret management. The CLI binary wraps this library.

#![warn(clippy::pedantic)]
#![allow(
    clippy::doc_markdown,
    clippy::cast_possible_wrap,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::similar_names,
    clippy::too_many_arguments,
    clippy::implicit_hasher
)]

// The hooks of interrupted saves and of the trust file's size limit
// (`MURK_TEST_STOP_AFTER` and `MURK_TEST_TRUST_FILE_LIMIT`, see
// `pqtrust::stop_after` and `pqtrust::LIMIT_VAR`) must never reach a shipped
// binary.
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!(
    "the test-hooks feature (MURK_TEST_STOP_AFTER, MURK_TEST_TRUST_FILE_LIMIT) is for debug test builds only and must never reach an optimized binary"
);

// Domain modules — pub(crate) unless main.rs needs direct path access.
pub(crate) mod agent;
pub mod agents;
pub mod cli;
pub(crate) mod codename;
pub mod connect;
pub mod console;
pub mod crypto;
pub(crate) mod debt;
pub mod dotenv;
pub(crate) mod env;
pub mod error;
pub(crate) mod export;
pub(crate) mod fsutil;
pub(crate) mod git;
pub mod github;
pub(crate) mod grants;
pub(crate) mod groups;
pub mod handover;
pub mod hardening;
pub(crate) mod hex;
pub(crate) mod info;
pub(crate) mod init;
pub mod mask;
pub(crate) mod merge;
pub mod migration;
pub mod pins;
pub(crate) mod policy;
pub mod pq;
pub mod pqtrust;
pub mod quantum;
pub(crate) mod recipients;
pub mod recovery;
pub mod scan;
pub(crate) mod secrets;
pub mod signing;
pub mod time;
pub mod trust;
pub mod types;
pub(crate) mod validate;
pub mod values;
pub mod vault;
pub mod vault4;

#[cfg(feature = "python")]
mod python;

// Shared test utilities
#[cfg(test)]
pub mod testutil;

// Property-based invariant tests (crypto roundtrip, tamper-evidence, scope
// isolation). Kept in their own file so lib.rs doesn't grow.
#[cfg(test)]
mod property_tests;

// Re-exports: keep the flat murk_cli::foo() API for main.rs
pub use agent::{AgentPlan, AgentPlanKey, agent_plan, format_agent_plan_text};
pub use dotenv::parse_env;
pub use env::read_key_file_for_check;
pub use env::{
    ENVRC_DOTENV_LINE, EnvrcStatus, KeySource, NO_KEY_ERROR, NamedKey, StagedKeyFile, StoredKey,
    UncommittedKeyFile, agent_key_file_path, agent_keys_dir, dotenv_has_murk_key,
    dotenv_is_editable, env_permission_warning, find_stored_key_path, home_dir, home_short,
    key_file_path, keys_dir, locate_key, named_keys, neighbour_vaults_with_keys,
    provision_keys_dir, resolve_key, resolve_key_with_source, retiring_identity, retiring_key_path,
    secret_file_loose_mode, set_retiring_key_file, stage_key_file, strip_key_env, write_envrc,
    write_key_ref_to_dotenv, write_key_to_dotenv, write_key_to_file,
};
pub use error::MurkError;
pub use export::{DiffEntry, DiffKind, diff_secrets, export_secrets, resolve_secrets};
pub use git::{
    CommitSignature, CommitSigner, MergeDriverSetup, MergeDriverSetupStep, git_command,
    last_commit_signature, setup_merge_driver, vault_at_revision,
};
pub use github::{GitHubError, fetch_keys};
pub use grants::{create_grant, parse_ttl, remove_grant, validate_grant_name};
pub use groups::{
    SecretTier, add_member, create_group, delete_group, remove_member, resolve_member,
    validate_group_name,
};
pub use info::{InfoEntry, VaultInfo, lifecycle_segment, vault_codename, vault_info};
pub use init::{
    DiscoveredKey, InitStatus, check_init_status, create_vault, discover_existing_key,
    pin_created_vault,
};
pub use merge::{MergeDriverOutput, run_merge_driver, run_merge_driver_into};
pub use policy::{
    agent_policy_applies, check_agent_keys, enforce_agent_policy, ensure_writable,
    is_agent_identity, is_agent_key_allowed,
};
pub use recipients::{
    OrphanedGroup, RecipientEntry, RevokeResult, authorize_recipient, canonical_recipient,
    duplicate_recipients, key_type_label, list_recipients, orphaned_groups, revoke_recipient,
    revoke_targets, same_recipient, truncate_pubkey,
};
pub use secrets::{
    EXPIRY_WARN_DAYS, KeyTiers, RotationIssue, SecretWrite, add_grouped_secret, add_secret,
    check_foreign_groups, describe_key, get_secret, key_tiers, list_keys, mark_revoked,
    remove_secret, require_group_access, rotate_secret, rotation_health, set_secret,
};
pub use validate::{is_deceptive, new_text, set_component, terminal_text, unsafe_text_fields};

use std::path::Path;

mod load;
mod mac;
mod save;
mod signature;

pub use load::{
    InspectedVault, RevisionTrust, decrypt_vault, decrypt_vault_revision, inspect_vault,
    inspect_vault_with, load_parsed_vault, load_vault, lock_for_write, verify_grant_signature,
};
/// Escape and truncate vault-supplied text for display (see `validate::show`).
// Internal helpers surfaced at the crate root only for the split-out unit and
// property tests to reach across module boundaries.
#[cfg(test)]
pub(crate) use mac::compute_mac_v5;
pub(crate) use mac::{compute_mac, decode_mac_key, generate_mac_key, verify_mac};
pub use save::{save_covering, save_handover, save_vault};
pub(crate) use signature::{register_signer, sign_vault, signing_identity, verify_vault_signature};

/// Check whether a key name is a valid shell identifier (safe for `export KEY=...`).
/// Must start with a letter or underscore, and contain only `[A-Za-z0-9_]`.
pub fn is_valid_key_name(key: &str) -> bool {
    !key.is_empty()
        && key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Environment variables that change how a program, its loader or its shell
/// runs, matched exactly (case-insensitively, since Windows env names are).
/// Injecting one from a vault hands whoever wrote the vault code execution or
/// control over murk itself, so `export`/`exec`/`agent exec` refuse them unless
/// `--allow-reserved` is passed, and `murk mcp` always refuses them.
const RESERVED_ENV_NAMES: &[&str] = &[
    // Search paths and interpreter start-up hooks (whole families by prefix
    // below).
    "PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "CLASSPATH",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "GOFLAGS",
    "MAVEN_OPTS",
    "GRADLE_OPTS",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    // Shell start-up and prompt hooks.
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "SHELLOPTS",
    "BASHOPTS",
    "IFS",
    "SHELL",
    "PS0",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "PROMPT_COMMAND",
    "CDPATH",
    // bash runs `$(...)` in MAILPATH messages; zsh expands its prompts,
    // TIMEFMT and WATCHFMT under PROMPT_SUBST (common with prompt themes),
    // runs NULLCMD/READNULLCMD for a bare redirection, and autoloads functions
    // and modules from FPATH/MODULE_PATH; INPUTRC key bindings can type
    // commands; fish autoloads functions from fish_function_path.
    "PROMPT",
    "PROMPT2",
    "PROMPT3",
    "PROMPT4",
    "RPROMPT",
    "RPROMPT2",
    "RPS1",
    "RPS2",
    "SPROMPT",
    "TIMEFMT",
    "WATCHFMT",
    "MAILPATH",
    "NULLCMD",
    "READNULLCMD",
    "FPATH",
    "MODULE_PATH",
    "INPUTRC",
    "FISH_FUNCTION_PATH",
    "FISH_COMPLETE_PATH",
    "FISH_USER_PATHS",
    // Interpreter and build hooks outside the prefix families: compilers,
    // linkers and flags that make and cargo build scripts use (a flag such as
    // `-fplugin=` loads code), extra makefiles and make flags, Erlang/Elixir
    // flags (`-eval` runs code) and code paths, Node's TLS switch and REPL
    // module, irb/gem/PHP start-up files.
    "CC",
    "CXX",
    "CPP",
    "LD",
    "AR",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "MAKEFILES",
    "MAKEFLAGS",
    "GNUMAKEFLAGS",
    "ERL_AFLAGS",
    "ERL_FLAGS",
    "ERL_ZFLAGS",
    "ERL_LIBS",
    "ELIXIR_ERL_OPTIONS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "NODE_REPL_EXTERNAL_MODULE",
    "IRBRC",
    "GEMRC",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    // Where package managers download code from, which toolchain or
    // interpreter they run, and which files they load. Exact names: `GO`,
    // `UV_`, `YARN_` and `HOMEBREW_` prefixes would catch application secrets
    // such as GOOGLE_API_KEY, YARN_NPM_AUTH_TOKEN or HOMEBREW_GITHUB_API_TOKEN.
    "GOPROXY",
    "GOSUMDB",
    "GONOSUMDB",
    "GOINSECURE",
    "GOTOOLCHAIN",
    "GOENV",
    "GOVCS",
    "UV_INDEX",
    "UV_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_EXTRA_INDEX_URL",
    "UV_FIND_LINKS",
    "UV_INSECURE_HOST",
    "UV_CONFIG_FILE",
    "UV_PYTHON_INSTALL_MIRROR",
    "UV_PYPY_INSTALL_MIRROR",
    "UV_GRAALPY_INSTALL_MIRROR",
    "UV_PYODIDE_INSTALL_MIRROR",
    "UV_PYTHON_DOWNLOADS_JSON_URL",
    "UV_ASTRAL_MIRROR_URL",
    "UV_DOWNLOAD_URL",
    "UV_INSTALLER_GITHUB_BASE_URL",
    "UV_INSTALLER_GHE_BASE_URL",
    "UV_PYTHON",
    "UV_PYTHON_DOWNLOADS",
    "UV_PYTHON_PREFERENCE",
    "UV_PYTHON_SEARCH_PATH",
    "UV_PYTHON_INSTALL_DIR",
    "UV_PYTHON_CACHE_DIR",
    "UV_TOOL_DIR",
    "UV_ENV_FILE",
    "YARN_YARN_PATH",
    "YARN_RC_FILENAME",
    "YARN_NPM_REGISTRY_SERVER",
    "YARN_REGISTRY",
    "COREPACK_NPM_REGISTRY",
    "HOMEBREW_API_DOMAIN",
    "HOMEBREW_BOTTLE_DOMAIN",
    "HOMEBREW_ARTIFACT_DOMAIN",
    "HOMEBREW_BREW_GIT_REMOTE",
    "HOMEBREW_CORE_GIT_REMOTE",
    // Config files and daemons that clients trust: a kubeconfig, AWS config
    // or docker config in the repo can run a credential command, a chosen
    // DOCKER_HOST receives registry credentials, GNUPGHOME picks the keys
    // signatures verify against, SSH_AUTH_SOCK the agent ssh signs with.
    "KUBECONFIG",
    "KUBE_EDITOR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CA_BUNDLE",
    "GNUPGHOME",
    "SSH_AUTH_SOCK",
    "CURL_HOME",
    "WGETRC",
    // Where tools write scratch files and shell history, and where libc and
    // curses read locale, message catalogs, host aliases and terminal
    // descriptions.
    "TMPDIR",
    "TMP",
    "TEMP",
    "TMPPREFIX",
    "HISTFILE",
    "NLSPATH",
    "LOCPATH",
    "HOSTALIASES",
    "TERMINFO",
    "TERMINFO_DIRS",
    // Where tools read their configuration, and commands tools run.
    "HOME",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "MANPAGER",
    "LESSOPEN",
    "LESSCLOSE",
    "BROWSER",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "SUDO_EDITOR",
    "SYSTEMD_EDITOR",
    // Windows: the home and profile directories (murk falls back to
    // USERPROFILE for its key store and signer pins), the shell, executable
    // extensions, system directories and PowerShell's module path. Except for
    // PSMODULEPATH, `--clean-env` keeps these names on Windows.
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PATHEXT",
    "COMSPEC",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "PSMODULEPATH",
];

/// Reserved name prefixes: the dynamic loader (`LD_`, `DYLD_`), git (every
/// `GIT_*` variable, including `GIT_SSH_COMMAND` and `GIT_CONFIG_*`), bash
/// exported functions, interpreter and build-tool families whose variables
/// load code (`PYTHON*` includes `PYTHONPATH` and `PYTHONUSERBASE`), TLS trust
/// (`SSL_CERT_FILE`), npm configuration (`npm_config_script_shell`), Lua
/// (`LUA_INIT` runs code, `LUA_PATH` picks modules), the XDG base directories
/// (where tools read config and murk puts `murk edit`'s scratch file), direnv
/// (`DIRENV_CONFIG` can allow `.envrc` files, `DIRENV_BASH` is the shell it
/// runs), and murk's own settings (a vault must not switch off `MURK_STRICT`
/// or pick the trusted signers of a nested murk). `NODE_` is not a prefix:
/// `NODE_ENV` is an ordinary application setting. Nor are `MAIL`, `DOCKER_`
/// or `SSH_`: `MAIL_PASSWORD`, `DOCKER_PASSWORD` and `SSH_PRIVATE_KEY` are
/// ordinary secrets.
const RESERVED_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "GIT_",
    "BASH_FUNC_",
    "PYTHON",
    "PERL",
    "RUBY",
    "JAVA_",
    "_JAVA_",
    "JDK_",
    "DOTNET_",
    "CARGO_",
    "RUSTC",
    "SSL_",
    "PIP_",
    "GEM_",
    "BUNDLE_",
    "NPM_CONFIG_",
    "LUA_",
    "XDG_",
    "DIRENV_",
    "MURK_",
];

/// Reserved name suffixes: proxies (`HTTPS_PROXY`, `ALL_PROXY`, …), which
/// would route the child's traffic — and the secrets in its environment —
/// through a host the vault writer chose.
const RESERVED_ENV_SUFFIXES: &[&str] = &["_PROXY"];

/// Whether injecting `name` into a process environment would let the vault
/// change how that process (or its loader, shell, or murk itself) runs.
pub fn is_reserved_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    RESERVED_ENV_NAMES.contains(&upper.as_str())
        || RESERVED_ENV_PREFIXES.iter().any(|p| upper.starts_with(p))
        || RESERVED_ENV_SUFFIXES.iter().any(|s| upper.ends_with(s))
}

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use zeroize::Zeroizing;

// Re-export polymorphic types for consumers.
pub use crypto::{MurkIdentity, MurkRecipient};

/// Decrypt and validate the meta blob of a vault.
///
/// `Ok(None)` when there is no meta or `identity` cannot decrypt it (not a
/// recipient) — callers fall back to showing pubkeys. A meta that decrypts but
/// is corrupt or fails [`validate::meta`] is an `Err`, never a silent `None`:
/// treating it as absent would drop groups, grants, and GitHub pins. Grants
/// are not meta recipients from 3.x on; a 2.x vault still encrypted its meta to
/// them, so there an expired grant gets an `Err`, the same TTL gate as a full
/// load, and can't read recipient names or group membership after its TTL.
pub fn decrypt_meta(
    vault: &types::Vault,
    identity: &crypto::MurkIdentity,
) -> Result<Option<types::Meta>, String> {
    if vault.meta.is_empty() {
        return Ok(None);
    }
    let Ok(plaintext) = decrypt_value(&vault.meta, identity) else {
        return Ok(None);
    };
    let meta: types::Meta = serde_json::from_slice(&plaintext)
        .map_err(|_| "vault meta is corrupt — vault may have been tampered with".to_string())?;
    validate::meta(&meta)
        .map_err(|e| format!("vault meta is invalid ({e}) — vault may have been tampered with"))?;
    if vault.version.starts_with("2.") {
        let pubkey = identity.pubkey_string().map_err(|e| e.to_string())?;
        let now = time::UtcTime::now();
        for (name, grant) in meta.grants.iter().filter(|(_, g)| g.pubkey == pubkey) {
            policy::check_grant_expiry(name, grant, now).map_err(|e| e.to_string())?;
        }
    }
    Ok(Some(meta))
}

/// Parse a list of pubkey strings into recipients (age or SSH).
pub(crate) fn parse_recipients(
    pubkeys: &[String],
) -> Result<Vec<crypto::MurkRecipient>, MurkError> {
    pubkeys
        .iter()
        .map(|pk| crypto::parse_recipient(pk).map_err(MurkError::from))
        .collect()
}

/// Encrypt a value and return base64-encoded ciphertext.
pub fn encrypt_value(
    plaintext: &[u8],
    recipients: &[crypto::MurkRecipient],
) -> Result<String, MurkError> {
    encrypt_value_to(plaintext, &crypto::SafeRecipients::check(recipients)?)
}

/// [`encrypt_value`] to a recipient set already checked.
pub(crate) fn encrypt_value_to(
    plaintext: &[u8],
    recipients: &crypto::SafeRecipients<'_>,
) -> Result<String, MurkError> {
    Ok(BASE64.encode(crypto::encrypt_to(plaintext, recipients)?))
}

/// Decrypt a base64-encoded ciphertext and return plaintext bytes.
///
/// The returned buffer is zeroized on drop.
pub fn decrypt_value(
    encoded: &str,
    identity: &crypto::MurkIdentity,
) -> Result<Zeroizing<Vec<u8>>, MurkError> {
    let ciphertext = BASE64.decode(encoded).map_err(|e| {
        MurkError::Crypto(crypto::CryptoError::Decrypt(format!("invalid base64: {e}")))
    })?;
    Ok(crypto::decrypt(&ciphertext, identity)?)
}

/// Validate decrypted bytes as UTF-8 and return a zeroizing `String`.
///
/// The returned `String` and the input `&[u8]` are both zeroized when dropped
/// (assuming the caller holds the bytes inside a `Zeroizing`), so plaintext
/// never escapes to a non-zeroed buffer.
pub(crate) fn plaintext_bytes_to_zeroizing_string(
    bytes: &[u8],
) -> Result<Zeroizing<String>, std::str::Utf8Error> {
    let s = std::str::from_utf8(bytes)?;
    Ok(Zeroizing::new(s.to_owned()))
}

/// Read a vault file from disk.
///
/// This is a thin wrapper around `vault::read` for a convenient string-path API.
pub fn read_vault(vault_path: &str) -> Result<types::Vault, MurkError> {
    Ok(vault::read(Path::new(vault_path))?)
}

/// Resolve a vault path argument, walking up parent directories to discover the vault.
///
/// Mirrors how git finds `.git` and cargo finds `Cargo.toml`: if the user passed a bare
/// filename (no path separator, not absolute) and it does not exist in the current
/// directory, walk up from CWD looking for a file of that name, as far as the first
/// boundary:
///
/// - a directory containing `.git` (the git root — don't escape the repo)
/// - `$HOME` (don't traverse into parents of the user's home)
///
/// With no boundary above CWD (outside every git repo and outside `$HOME`, say under
/// `/tmp`), there is no walk at all: a vault another user planted in a shared ancestor
/// directory must never be picked up.
///
/// If a match is found, returns the absolute path. Otherwise returns the input unchanged,
/// so downstream error messages still reference what the user asked for.
///
/// Explicit paths (absolute, or containing `/` or `\`) are returned unchanged — the user
/// told us exactly where to look, so don't second-guess them.
pub fn resolve_vault_path(arg: &str) -> String {
    // Explicit path: no traversal.
    if arg.is_empty() || arg.contains('/') || arg.contains('\\') || Path::new(arg).is_absolute() {
        return arg.to_string();
    }

    let Ok(cwd) = std::env::current_dir() else {
        return arg.to_string();
    };

    // Found in CWD — nothing to discover.
    if cwd.join(arg).exists() {
        return arg.to_string();
    }

    // Compare the working directory and HOME by their real paths (see
    // `git::real_dir`), so a symlinked HOME still counts as a boundary. On
    // Unix the working directory is already real; on Windows it keeps the
    // spelling it was entered by (an 8.3 short name, say), and a canonical
    // HOME is a verbatim `\\?\` path, so neither would ever match HOME.
    let cwd = crate::git::real_dir(&cwd).unwrap_or(cwd);
    let home = crate::env::home_dir().map(|h| crate::git::real_dir(&h).unwrap_or(h));
    let is_boundary =
        |dir: &Path| dir.join(".git").exists() || home.as_deref().is_some_and(|h| dir == h);
    let Some(boundary) = cwd.ancestors().find(|dir| is_boundary(dir)) else {
        return arg.to_string();
    };

    for dir in cwd.ancestors() {
        let candidate = dir.join(arg);
        if candidate.exists() {
            return candidate.to_string_lossy().into_owned();
        }
        if dir == boundary {
            break;
        }
    }

    arg.to_string()
}

/// Generate an ISO-8601 UTC timestamp.
pub(crate) fn now_utc() -> String {
    time::UtcTime::now().format()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

    use std::fs;

    use crate::testutil::ENV_LOCK;

    #[test]
    fn resolve_vault_path_finds_in_parent_dir() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        // Create a fake git repo with a vault at the root and a nested subdir.
        fs::create_dir(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".murk"), "{}").unwrap();
        let nested = dir.path().join("a").join("b");
        fs::create_dir_all(&nested).unwrap();

        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&nested).unwrap();
        let got = resolve_vault_path(".murk");
        std::env::set_current_dir(prev).unwrap();

        assert_eq!(
            std::fs::canonicalize(&got).unwrap(),
            std::fs::canonicalize(dir.path().join(".murk")).unwrap()
        );
    }

    #[test]
    fn resolve_vault_path_returns_as_is_when_found_in_cwd() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".murk"), "{}").unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir.path()).unwrap();
        let got = resolve_vault_path(".murk");
        std::env::set_current_dir(prev).unwrap();
        assert_eq!(got, ".murk");
    }

    #[test]
    fn resolve_vault_path_passes_through_explicit_paths() {
        assert_eq!(resolve_vault_path("/abs/path.murk"), "/abs/path.murk");
        assert_eq!(resolve_vault_path("./foo.murk"), "./foo.murk");
        assert_eq!(resolve_vault_path("sub/dir.murk"), "sub/dir.murk");
    }

    #[test]
    fn resolve_vault_path_stops_at_git_root() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        // Vault lives OUTSIDE the git repo; traversal should not find it.
        fs::write(dir.path().join(".murk"), "{}").unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir(&repo).unwrap();
        fs::create_dir(repo.join(".git")).unwrap();
        let nested = repo.join("sub");
        fs::create_dir(&nested).unwrap();

        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&nested).unwrap();
        let got = resolve_vault_path(".murk");
        std::env::set_current_dir(prev).unwrap();

        // Unchanged — we stopped at the git root and never saw the outer vault.
        assert_eq!(got, ".murk");
    }

    #[test]
    fn encrypt_decrypt_value_roundtrip() {
        let (secret, pubkey) = generate_keypair();
        let recipient = make_recipient(&pubkey);
        let identity = make_identity(&secret);

        let encoded = encrypt_value(b"hello world", &[recipient]).unwrap();
        let decrypted = decrypt_value(&encoded, &identity).unwrap();
        assert_eq!(&decrypted[..], b"hello world");
    }

    #[test]
    fn decrypt_value_invalid_base64() {
        let (secret, _) = generate_keypair();
        let identity = make_identity(&secret);

        let result = decrypt_value("not!valid!base64!!!", &identity);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid base64"));
    }

    #[test]
    fn encrypt_value_multiple_recipients() {
        let (secret_a, pubkey_a) = generate_keypair();
        let (secret_b, pubkey_b) = generate_keypair();

        let recipients = vec![make_recipient(&pubkey_a), make_recipient(&pubkey_b)];
        let encoded = encrypt_value(b"shared secret", &recipients).unwrap();

        // Both can decrypt.
        let id_a = make_identity(&secret_a);
        let id_b = make_identity(&secret_b);
        assert_eq!(
            &decrypt_value(&encoded, &id_a).unwrap()[..],
            b"shared secret"
        );
        assert_eq!(
            &decrypt_value(&encoded, &id_b).unwrap()[..],
            b"shared secret"
        );
    }

    #[test]
    fn decrypt_value_wrong_key_fails() {
        let (_, pubkey) = generate_keypair();
        let (wrong_secret, _) = generate_keypair();

        let recipient = make_recipient(&pubkey);
        let wrong_identity = make_identity(&wrong_secret);

        let encoded = encrypt_value(b"secret", &[recipient]).unwrap();
        assert!(decrypt_value(&encoded, &wrong_identity).is_err());
    }

    #[test]
    fn valid_key_names() {
        assert!(is_valid_key_name("DATABASE_URL"));
        assert!(is_valid_key_name("_PRIVATE"));
        assert!(is_valid_key_name("A"));
        assert!(is_valid_key_name("key123"));
    }

    #[test]
    fn invalid_key_names() {
        assert!(!is_valid_key_name(""));
        assert!(!is_valid_key_name("123_START"));
        assert!(!is_valid_key_name("KEY-NAME"));
        assert!(!is_valid_key_name("KEY NAME"));
        assert!(!is_valid_key_name("FOO$(bar)"));
        assert!(!is_valid_key_name("KEY=VAL"));
    }

    #[test]
    fn now_utc_format() {
        let ts = now_utc();
        assert!(ts.ends_with('Z'));
        assert_eq!(ts.len(), 20);
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[7..8], "-");
        assert_eq!(&ts[10..11], "T");
    }
}
