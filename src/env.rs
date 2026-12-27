// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Environment and `.env` file handling.

use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;

use age::secrecy::SecretString;
use zeroize::Zeroizing;

/// Shell-escape a string using single quotes, safe for embedding in shell scripts.
/// If the value is a simple identifier (alphanumeric, `-`, `_`, `.`, `/`), returns it bare.
pub(crate) fn shell_escape(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Reject symlinks at the given path to prevent symlink-clobber attacks.
/// Returns Ok(()) if the path does not exist or is not a symlink.
pub(crate) fn reject_symlink(path: &Path, label: &str) -> Result<(), String> {
    if path.is_symlink() {
        return Err(format!(
            "{label} is a symlink — refusing to follow for security"
        ));
    }
    Ok(())
}

/// The mode bits (`& 0o777`) of the file at `path` if it is readable by group
/// or others, else `None`. Always `None` on non-Unix platforms, where file
/// modes are not enforced, and when the file cannot be stat'd.
pub fn secret_file_loose_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = fs::metadata(path).ok()?.mode();
        (mode & WORLD_READABLE_MASK != 0).then_some(mode & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Read a file, rejecting symlinks and (on Unix) group/world-readable permissions.
/// The contents are a key, so they come back in a [`Zeroizing`] buffer; callers
/// build their `SecretString` with `SecretString::from(&str)`, an exact-size
/// copy, because `From<String>` shrinks the buffer and frees the original
/// un-wiped.
///
/// Under MURK_STRICT and MURK_AGENT no error names `path`: it can be a
/// key-store path, which those modes never print. The chmod hint then names
/// the variable (`label`) that holds it instead. A `label` that is a flag
/// (`--retiring-key`) gave a path the caller typed, which is quoted as
/// given.
fn read_secret_file(path: &Path, label: &str) -> Result<Zeroizing<String>, String> {
    reject_symlink(path, label)?;

    if let Some(mode) = secret_file_loose_mode(path) {
        let target = if crate::hardening::strict_mode() && !label.starts_with("--") {
            format!("\"${label}\"")
        } else {
            path.display().to_string()
        };
        return Err(format!(
            "{label} is readable by others (mode {mode:o}). Run: chmod 600 {target}"
        ));
    }

    fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read {label}: {e}"))
}

/// Environment variable for the secret key.
pub const ENV_MURK_KEY: &str = "MURK_KEY";
/// Environment variable for the secret key file path.
pub const ENV_MURK_KEY_FILE: &str = "MURK_KEY_FILE";

/// Environment variable for the legacy key file that opens the 3.x base of a
/// move to post-quantum keys (SPEC.md, M7, What the comparison opens).
pub const ENV_MURK_RETIRING_KEY_FILE: &str = "MURK_RETIRING_KEY_FILE";

/// The `--retiring-key FILE` the command line gave, for [`retiring_identity`].
static RETIRING_KEY_FILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Record the path `--retiring-key` named. It wins over
/// `MURK_RETIRING_KEY_FILE`.
pub fn set_retiring_key_file(path: &str) {
    let _ = RETIRING_KEY_FILE.set(path.to_string());
}

/// The path of the retiring key file: `--retiring-key`, else
/// `MURK_RETIRING_KEY_FILE`. A variable that is set but is not valid text
/// is an error, never taken for unset (see [`not_text_error`]).
pub fn retiring_key_path() -> Result<Option<String>, String> {
    match retiring_key_source() {
        None => Ok(None),
        Some(Retiring::Flag(path) | Retiring::Var(path)) => Ok(Some(path)),
        Some(Retiring::VarNotText) => Err(not_text_error(ENV_MURK_RETIRING_KEY_FILE)),
    }
}

/// What names the retiring key.
enum Retiring {
    /// `--retiring-key FILE`.
    Flag(String),
    /// `MURK_RETIRING_KEY_FILE`, as text.
    Var(String),
    /// `MURK_RETIRING_KEY_FILE`, set and not empty, but not valid text. Its
    /// bytes are not kept.
    VarNotText,
}

impl Retiring {
    /// The flag or the variable, for a message.
    fn label(&self) -> &'static str {
        match self {
            Retiring::Flag(_) => "--retiring-key",
            Retiring::Var(_) | Retiring::VarNotText => ENV_MURK_RETIRING_KEY_FILE,
        }
    }
}

/// What names the retiring key: the flag, else the variable.
fn retiring_key_source() -> Option<Retiring> {
    if let Some(path) = RETIRING_KEY_FILE.get() {
        return Some(Retiring::Flag(path.clone()));
    }
    match key_var(ENV_MURK_RETIRING_KEY_FILE) {
        KeyVar::Unset => None,
        KeyVar::Text(path) => Some(Retiring::Var(path)),
        KeyVar::NotText => Some(Retiring::VarNotText),
    }
}

/// The legacy key that decrypts the 3.x base of a move (SPEC.md, M7): the file
/// `--retiring-key` names, else `MURK_RETIRING_KEY_FILE`. `Ok(None)` when
/// neither is set. A key that cannot be read is an error, never taken for no
/// key: a retiring key is used only to decrypt, and compared with what the
/// 4.0 vault holds.
///
/// Under MURK_STRICT and MURK_AGENT an error about a file that
/// `MURK_RETIRING_KEY_FILE` names quotes the variable, not the path (see
/// [`read_secret_file`]); a path the `--retiring-key` flag gave is the
/// caller's own text and is quoted as given.
pub fn retiring_identity() -> Result<Option<crate::crypto::MurkIdentity>, String> {
    let Some(retiring) = retiring_key_source() else {
        return Ok(None);
    };
    let label = retiring.label();
    let Some(path) = retiring_key_path()? else {
        return Ok(None);
    };
    let contents = read_secret_file(Path::new(&path), label)?;
    let shown = if label == ENV_MURK_RETIRING_KEY_FILE && crate::hardening::strict_mode() {
        format!("\"${label}\"")
    } else {
        path.clone()
    };
    crate::crypto::parse_identity(&contents)
        .map(Some)
        .map_err(|e| format!("the retiring key file {shown} does not hold a legacy key: {e}"))
}

/// Remove the key variables from a child's environment. murk's subprocesses —
/// the editor, the `exec` child, `git` — go through this, so the key never
/// leaks into a program (or its hooks, filters, and helpers) that has no use
/// for it.
pub fn strip_key_env(cmd: &mut std::process::Command) {
    cmd.env_remove(ENV_MURK_KEY);
    cmd.env_remove(ENV_MURK_KEY_FILE);
    // The legacy key opens every 3.x revision in the history.
    cmd.env_remove(ENV_MURK_RETIRING_KEY_FILE);
}

/// File mode for `.env`: owner read/write only.
#[cfg(unix)]
const SECRET_FILE_MODE: u32 = 0o600;

/// Bitmask for group/other permission bits.
#[cfg(unix)]
const WORLD_READABLE_MASK: u32 = 0o077;

/// Resolve the secret key from `MURK_KEY` or `MURK_KEY_FILE` (never both —
/// see [`env_key`]) and nothing else.
///
/// Returns the key wrapped in `SecretString` so it is zeroized on drop.
pub fn resolve_key() -> Result<SecretString, String> {
    resolve_key_with_source().map(|(k, _)| k)
}

/// Where the resolved key came from. The environment is the only source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// From `MURK_KEY` environment variable.
    EnvVar,
    /// From `MURK_KEY_FILE` environment variable (path).
    EnvFile(std::path::PathBuf),
}

impl KeySource {
    /// Human-readable description for display.
    pub fn describe(&self) -> String {
        match self {
            KeySource::EnvVar => "MURK_KEY environment variable".into(),
            KeySource::EnvFile(p) => format!("MURK_KEY_FILE {}", p.display()),
        }
    }
}

/// A key the environment names directly.
enum EnvKey {
    /// Inline key material from `MURK_KEY`.
    Inline(String),
    /// A key file path from `MURK_KEY_FILE`.
    File(std::path::PathBuf),
}

/// Read `MURK_KEY` / `MURK_KEY_FILE`, treating an empty value as unset.
///
/// Setting both is an error rather than a precedence rule: a key that arrives
/// from somewhere unexpected (a dotenv file a tool loads, an inherited shell
/// variable) must not silently outrank or be outranked by the one the caller
/// meant. Callers that hand a child a key in one variable blank the other.
///
/// A variable that is set but is not valid text is an error too, never taken
/// for unset: murk would otherwise fall back to the other variable, or report
/// no key, while the process still holds the key that variable names.
///
/// It reads them through [`raw_env_keys`], the one place that reads the key
/// environment variables — see `tests/invariants.rs`.
fn env_key() -> Result<Option<EnvKey>, String> {
    match raw_env_keys() {
        (KeyVar::NotText, _) => Err(not_text_error(ENV_MURK_KEY)),
        (_, KeyVar::NotText) => Err(not_text_error(ENV_MURK_KEY_FILE)),
        (KeyVar::Text(_), KeyVar::Text(_)) => Err([
            "MURK_KEY and MURK_KEY_FILE are both set",
            "murk will not pick one: they may name different keys",
            "unset one of them (`unset MURK_KEY` or `unset MURK_KEY_FILE`)",
        ]
        .join("\n")),
        (KeyVar::Text(k), KeyVar::Unset) => Ok(Some(EnvKey::Inline(k))),
        (KeyVar::Unset, KeyVar::Text(path)) => Ok(Some(EnvKey::File(path.into()))),
        (KeyVar::Unset, KeyVar::Unset) => Ok(None),
    }
}

/// One key variable as the environment holds it. It has no `Debug`: the
/// value is a key or the path of one.
enum KeyVar {
    /// Unset, or set to the empty string.
    Unset,
    /// Set to text.
    Text(String),
    /// Set, not empty, and not valid text. Its bytes are not kept.
    NotText,
}

/// The variable `name` as a [`KeyVar`].
fn key_var(name: &str) -> KeyVar {
    match env::var_os(name) {
        Some(value) if !value.is_empty() => {
            value.into_string().map_or(KeyVar::NotText, KeyVar::Text)
        }
        _ => KeyVar::Unset,
    }
}

/// `MURK_KEY` and `MURK_KEY_FILE` as the environment holds them.
fn raw_env_keys() -> (KeyVar, KeyVar) {
    (key_var(ENV_MURK_KEY), key_var(ENV_MURK_KEY_FILE))
}

/// The refusal of a key variable that is set but is not valid text. It
/// names the variable and never shows any part of its value.
fn not_text_error(name: &str) -> String {
    [
        format!("{name} is set but is not valid text"),
        "murk does not use it, and does not fall back to another key".into(),
        format!("set {name} to plain text, or unset it"),
    ]
    .join("\n")
}

/// Read the key file at `path` for `murk agent check`, which must never
/// block. It is opened without following a final symlink and, on Unix, with
/// `O_NONBLOCK`, so a FIFO opens without waiting for a writer; the open file
/// is then checked with `fstat`, so nothing can be swapped in between a
/// check and the open. Anything but a regular file is not a readable key
/// file. The permission rule is [`read_secret_file`]'s: owner-only on Unix,
/// and under MURK_STRICT and MURK_AGENT the hint names the variable, not
/// the path. Other commands keep [`read_secret_file`], which reads a FIFO.
pub fn read_key_file_for_check(path: &Path) -> Result<SecretString, String> {
    use std::io::Read;
    const LABEL: &str = "MURK_KEY_FILE";
    reject_symlink(path, LABEL)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let cannot = |e: std::io::Error| format!("cannot read {LABEL}: {e}");
    let mut file = options.open(path).map_err(cannot)?;
    let meta = file.metadata().map_err(cannot)?;
    if !meta.is_file() {
        return Err(format!(
            "{LABEL} is not a regular file, so it is not a readable key file"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o777;
        if mode & WORLD_READABLE_MASK != 0 {
            let target = if crate::hardening::strict_mode() {
                format!("\"${LABEL}\"")
            } else {
                path.display().to_string()
            };
            return Err(format!(
                "{LABEL} is readable by others (mode {mode:o}). Run: chmod 600 {target}"
            ));
        }
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text).map_err(cannot)?;
    Ok(SecretString::from(text.as_str()))
}

/// The error for "no key configured". One summary line, then one action per
/// line: the CLI renders each trailing line as an indented `hint` (see
/// `main::die`), so this must stay plain text, each line short enough for a
/// narrow terminal.
///
/// It names no path in `~/.config/murk/keys`, and the resolver never checks
/// whether a stored key exists. A path an agent can paste into
/// `MURK_KEY_FILE` would turn this refusal back into the fallback it replaces.
#[cfg(not(windows))]
pub const NO_KEY_ERROR: &str = "no key configured: set MURK_KEY_FILE or MURK_KEY\n\
     murk uses only these variables; it does not look for a stored key\n\
     load the pointer murk init wrote: `source .env` or direnv\n\
     for direnv: run `murk env`, then `direnv allow`\n\
     no .env in this checkout? run `murk init` here to recreate it\n\
     new to this vault? run `murk init`, then ask to be authorized";
/// Windows has no `source .env`: name the PowerShell and `setx` forms.
#[cfg(windows)]
pub const NO_KEY_ERROR: &str = "no key configured: set MURK_KEY_FILE or MURK_KEY\n\
     murk uses only these variables; it does not look for a stored key\n\
     this terminal: `$env:MURK_KEY_FILE = '<path in .env>'`\n\
     new terminals: `setx MURK_KEY_FILE \"<path>\"`, then open a new one\n\
     no .env in this checkout? run `murk init` here to recreate it\n\
     new to this vault? run `murk init`, then ask to be authorized";

/// Resolve the secret key and report where it came from: `MURK_KEY` (an
/// explicit key) or `MURK_KEY_FILE` (a path to a key file). Setting both is
/// an error (see [`env_key`]).
///
/// There is no other source. murk does not look in `~/.config/murk/keys` and
/// does not read `.env`; the key does not depend on the vault or the working
/// directory. A key found by location would reach any process running as the
/// same user that cleared its environment, an agent included.
pub fn resolve_key_with_source() -> Result<(SecretString, KeySource), String> {
    match env_key()? {
        Some(EnvKey::Inline(k)) => Ok((SecretString::from(k), KeySource::EnvVar)),
        // File paths return full contents (not trimmed) so that plugin identity
        // files — which contain a `# public key: age1...` header above an
        // `AGE-PLUGIN-...-1...` pointer — round-trip intact through parse_identity.
        Some(EnvKey::File(path)) => {
            let contents = read_secret_file(&path, "MURK_KEY_FILE")?;
            Ok((
                SecretString::from(contents.as_str()),
                KeySource::EnvFile(path),
            ))
        }
        None => Err(NO_KEY_ERROR.into()),
    }
}

/// Where [`resolve_key_with_source`] would take the key from, without reading
/// it — `Ok(None)` when no source is configured, and the same error as the
/// resolver when both key variables are set (see [`env_key`]). A file source
/// is reported even when the file is missing, unreadable or has loose
/// permissions, so callers can inspect its location (e.g. `murk doctor`'s
/// inside-the-repo check) independently of whether the key itself would load.
pub fn locate_key() -> Result<Option<KeySource>, String> {
    match env_key()? {
        Some(EnvKey::Inline(k)) => {
            // Only the source matters here; wipe the key material on drop.
            drop(Zeroizing::new(k));
            Ok(Some(KeySource::EnvVar))
        }
        Some(EnvKey::File(path)) => Ok(Some(KeySource::EnvFile(path))),
        None => Ok(None),
    }
}

/// Read a key the environment supplied directly — `MURK_KEY`, or the file at
/// `MURK_KEY_FILE`. The same sources as [`resolve_key_with_source`], but
/// `Ok(None)` instead of an error when neither is set: `murk init` uses it to
/// reuse an already-present identity instead of generating a new one.
///
/// Returns `Ok(None)` when neither variable is set, and an error when both are
/// (see [`env_key`]). The value comes back in a `SecretString` (zeroized on
/// drop) and is trimmed — init later writes it back as a single-line key file;
/// the runtime path deliberately does not trim, to keep plugin identity files
/// intact. The [`KeySource`] says which variable supplied it.
pub fn key_from_env_only() -> Result<Option<(SecretString, KeySource)>, String> {
    match env_key()? {
        Some(EnvKey::Inline(k)) => Ok(Some((SecretString::from(k), KeySource::EnvVar))),
        Some(EnvKey::File(path)) => {
            let contents = read_secret_file(&path, "MURK_KEY_FILE")?;
            Ok(Some((
                SecretString::from(contents.trim()),
                KeySource::EnvFile(path),
            )))
        }
        None => Ok(None),
    }
}

/// A key this process names, for `murk agent check`, which judges each one
/// on its own.
pub enum NamedKey {
    /// `MURK_KEY`: the key itself.
    Inline(SecretString),
    /// `MURK_KEY_FILE`: the path. It is not opened here (see
    /// [`read_key_file_for_check`]).
    File(std::path::PathBuf),
    /// `MURK_KEY` or `MURK_KEY_FILE` (the name), set and not empty, but not
    /// valid text. It still names a key: the process can repair the value
    /// and use it. Its bytes are not kept.
    NotText(&'static str),
    /// The retiring key, by what names it: `--retiring-key` or
    /// `MURK_RETIRING_KEY_FILE`. Only the operator holds a legacy key that
    /// opens the vault's 3.x revisions, so naming it is enough: nothing
    /// opens it for the check.
    Retiring(&'static str),
}

/// Every key this process names: `MURK_KEY`, `MURK_KEY_FILE` and the
/// retiring key, each one that is set, also when both key variables are
/// (which [`resolve_key`] refuses). Nothing is opened.
pub fn named_keys() -> Vec<NamedKey> {
    let (key, file) = raw_env_keys();
    let mut out = Vec::new();
    match key {
        KeyVar::Text(k) => out.push(NamedKey::Inline(SecretString::from(k))),
        KeyVar::NotText => out.push(NamedKey::NotText(ENV_MURK_KEY)),
        KeyVar::Unset => {}
    }
    match file {
        KeyVar::Text(path) => out.push(NamedKey::File(path.into())),
        KeyVar::NotText => out.push(NamedKey::NotText(ENV_MURK_KEY_FILE)),
        KeyVar::Unset => {}
    }
    if let Some(retiring) = retiring_key_source() {
        out.push(NamedKey::Retiring(retiring.label()));
    }
    out
}

/// The loose-permission warning for a `.env` mode, if it is group/other-readable
/// (Unix only). `None` when the mode is owner-only.
#[cfg(unix)]
fn world_readable_warning(mode: u32) -> Option<String> {
    (mode & WORLD_READABLE_MASK != 0).then(|| {
        format!(
            "\x1b[1;33mwarning:\x1b[0m .env is readable by others (mode {:o}). Run: \x1b[1mchmod 600 .env\x1b[0m",
            mode & 0o777
        )
    })
}

/// The warning to show when `.env` in the cwd has loose permissions, else `None`.
/// Always `None` on non-Unix platforms, where file modes are not enforced.
pub fn env_permission_warning() -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let env_path = Path::new(".env");
        if env_path.exists()
            && let Ok(meta) = fs::metadata(env_path)
        {
            return world_readable_warning(meta.permissions().mode());
        }
    }
    None
}

/// Whether `.env` is a file murk may try to rewrite: there is none yet, or it
/// is a regular file or a symlink. A symlink is refused by the write itself,
/// with its own error. Anything else (a named pipe, a device, a directory)
/// murk does not open: reading a named pipe would block.
pub fn dotenv_is_editable() -> bool {
    match fs::symlink_metadata(".env") {
        Ok(meta) => meta.file_type().is_file() || meta.file_type().is_symlink(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Check whether `.env` already contains a `MURK_KEY` line.
///
/// A `.env` that is neither a regular file nor a symlink (a named pipe, a
/// device, a directory) is never opened, and counts as having a key line, so
/// that callers leave it alone. A symlink is read only when it leads to a
/// regular file.
pub fn dotenv_has_murk_key() -> bool {
    let env_path = Path::new(".env");
    match fs::symlink_metadata(env_path) {
        Err(_) => return false,
        Ok(meta) if meta.file_type().is_symlink() => {
            if !fs::metadata(env_path).is_ok_and(|target| target.is_file()) {
                return false;
            }
        }
        Ok(meta) if !meta.is_file() => return true,
        Ok(_) => {}
    }
    let contents = fs::read_to_string(env_path).unwrap_or_default();
    contents.lines().any(|l| {
        l.starts_with("MURK_KEY=")
            || l.starts_with("export MURK_KEY=")
            || l.starts_with("MURK_KEY_FILE=")
            || l.starts_with("export MURK_KEY_FILE=")
    })
}

/// Write a MURK_KEY to `.env`, removing any existing MURK_KEY lines.
/// On Unix, sets file permissions to 600 atomically at creation time to
/// prevent a TOCTOU window where the secret key is world-readable.
/// On non-Unix platforms, permissions are not hardened.
pub fn write_key_to_dotenv(secret_key: &str) -> Result<(), String> {
    let env_path = Path::new(".env");
    reject_symlink(env_path, ".env")?;
    refuse_irregular_dotenv()?;

    // Read existing content (minus any MURK_KEY lines).
    let existing = if env_path.exists() {
        let contents = fs::read_to_string(env_path).map_err(|e| format!("reading .env: {e}"))?;
        let filtered: Vec<&str> = contents
            .lines()
            .filter(|l| !l.starts_with("MURK_KEY=") && !l.starts_with("export MURK_KEY="))
            .collect();
        filtered.join("\n") + "\n"
    } else {
        String::new()
    };

    let full_content = format!("{existing}export MURK_KEY={secret_key}\n");

    write_secret_file(
        env_path,
        full_content.as_bytes(),
        "opening .env",
        "writing .env",
    )
}

/// Create or truncate `path` and write `contents`. On Unix the file is created
/// `0600` atomically (no window where it is world-readable) and opened with
/// `O_NOFOLLOW`, so a symlink planted after the caller's check is refused. An
/// existing file is set to `0600` before anything is written to it: `mode()`
/// only applies at creation, and the file is about to hold a secret. On
/// non-Unix platforms permissions are not hardened. Errors are prefixed with
/// `open_context` or `write_context` depending on which step failed.
fn write_secret_file(
    path: &Path,
    contents: &[u8],
    open_context: &str,
    write_context: &str,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(SECRET_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("{open_context}: {e}"))?;
        file.set_permissions(fs::Permissions::from_mode(SECRET_FILE_MODE))
            .map_err(|e| format!("{open_context}: {e}"))?;
        file.write_all(contents)
            .map_err(|e| format!("{write_context}: {e}"))
    }
    #[cfg(not(unix))]
    {
        let _ = open_context;
        fs::write(path, contents).map_err(|e| format!("{write_context}: {e}"))
    }
}

/// The absolute — but *lexical* — path of `vault_path`: cwd-joined when
/// relative, with symlinks left unresolved. Using the literal path is important
/// for security: a symlink `.murk` pointing at another project's vault must not
/// resolve to that project's key file.
fn absolute_vault_path(vault_path: &str) -> Result<std::path::PathBuf, String> {
    let p = std::path::Path::new(vault_path);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    Ok(std::env::current_dir()
        .map_err(|e| format!("cannot resolve vault path: {e}"))?
        .join(p))
}

/// The spelling of directory `dir` that key file names are computed from. On
/// Unix the working directory is already the real path (the kernel returns
/// it), so this is `dir` as given, and a symlinked `--vault` directory keeps
/// its own key. On Windows one directory has many spellings — 8.3 short names
/// (`RUNNER~1`), drive-letter case, `/` or `\` — and the working directory
/// keeps whichever one was used to enter it, while git runs the merge driver
/// from its own canonical one; the real path (see [`crate::git::real_dir`])
/// makes every spelling name the same key.
fn key_naming_dir(dir: &Path) -> std::path::PathBuf {
    if cfg!(windows) {
        crate::git::real_dir(dir).unwrap_or_else(|| dir.to_path_buf())
    } else {
        dir.to_path_buf()
    }
}

/// The path that names `abs`'s key files: its directory as
/// [`key_naming_dir`] spells it, and its file name as given — a symlinked
/// vault file still never borrows its target's key.
fn key_naming_path(abs: &Path) -> std::path::PathBuf {
    match (abs.parent(), abs.file_name()) {
        (Some(dir), Some(name)) => key_naming_dir(dir).join(name),
        _ => abs.to_path_buf(),
    }
}

/// Truncated SHA-256 of an absolute vault path — the filename a vault's key is
/// stored under, in both `keys/` and `agent-keys/`.
fn vault_hash(abs_path: &Path) -> String {
    use sha2::{Digest, Sha256};

    let hash = Sha256::digest(abs_path.to_string_lossy().as_bytes());
    hash.iter().take(8).fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The key file path for a vault: `~/.config/murk/keys/<hash>`.
///
/// This is where `murk init` *writes* a key, keyed on the vault's own path
/// (see [`key_naming_path`]). It only computes the path: it creates nothing.
/// A writer calls [`provision_keys_dir`] first.
pub fn key_file_path(vault_path: &str) -> Result<std::path::PathBuf, String> {
    let abs_path = key_naming_path(&absolute_vault_path(vault_path)?);
    Ok(keys_dir()?.join(vault_hash(&abs_path)))
}

/// What [`find_stored_key_path`] found at a candidate key path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredKey {
    /// Every candidate path is confirmed absent (`NotFound`).
    Absent,
    /// Something is at this path: a file, a symlink (dangling or not), a FIFO.
    Present(std::path::PathBuf),
    /// murk could not tell whether this path exists (permission denied, a
    /// file where a directory should be, ...). Treated as stored by `init`
    /// and as "could not look" by `agent check`.
    Unknown(std::path::PathBuf),
}

/// `Ok(true)` when something is at `path`, `Ok(false)` when it is confirmed
/// absent, `Err(())` when murk could not tell. Uses `symlink_metadata`, so a
/// dangling symlink counts as present and a FIFO is never opened.
fn path_present(path: &Path) -> Result<bool, ()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(()),
    }
}

/// Find where a key for `vault_path` is already stored.
///
/// The runtime never uses this: murk takes its key only from `MURK_KEY` or
/// `MURK_KEY_FILE`. It exists so `murk init` does not generate a second
/// identity over (or beside) one the operator already has, and so
/// `murk agent check` can report whether the operator key is reachable. It
/// returns a path and nothing else; no caller opens the file through it.
///
/// It only computes paths and stats them (without following a final
/// symlink): it creates no directory and changes no mode, so a report run
/// from an agent's sandbox leaves the disk as it found it. Only a confirmed
/// `NotFound` counts as absent; a path murk could not stat is
/// [`StoredKey::Unknown`], never absent. An error means `HOME` cannot be
/// resolved, so nothing was checked.
///
/// Checks this checkout's own `keys/<hash>` first (on Windows, also under the
/// path as spelled, where murk before 0.14 stored it), then the same vault
/// path in every sibling git worktree of the same repository — main checkout
/// first, then linked worktrees in a stable order. A worktree puts the same
/// vault at a different absolute path, so without the sibling check `init`
/// in a fresh worktree would mint a second identity for the same operator.
///
/// When some git metadata of the repository exists but cannot be read, the
/// verified sibling worktrees are still checked, and a key under one of them
/// counts as found. With none found, the answer is [`StoredKey::Unknown`],
/// naming that metadata: a sibling murk could not see may hold the key.
pub fn find_stored_key_path(vault_path: &str) -> Result<StoredKey, String> {
    let keys_dir = keys_dir()?;
    let as_spelled = absolute_vault_path(vault_path)?;
    let siblings = key_naming_path(&as_spelled)
        .parent()
        .map(sibling_worktree_dirs)
        .unwrap_or_default();
    Ok(
        match (
            probe_stored_key(&keys_dir, &as_spelled, &siblings.checkouts),
            siblings.unreadable,
        ) {
            (StoredKey::Absent, Some(unreadable)) => StoredKey::Unknown(unreadable),
            (found, _) => found,
        },
    )
}

/// `dir` as it sits in every other git worktree of its repository: main
/// checkout first, then linked worktrees in a stable order. Empty outside git.
/// [`crate::git::Siblings::unreadable`] names git metadata that exists but
/// cannot be read.
fn sibling_worktree_dirs(dir: &Path) -> crate::git::Siblings {
    let Some(root) = crate::git::worktree_root(dir).map(|root| key_naming_dir(&root)) else {
        return crate::git::Siblings::default();
    };
    let Ok(relative) = dir.strip_prefix(&root) else {
        return crate::git::Siblings::default();
    };
    let mut siblings = crate::git::sibling_worktrees(&root);
    for worktree in &mut siblings.checkouts {
        *worktree = worktree.join(relative);
    }
    siblings
}

/// Stat the key paths of the vault at `as_spelled` (absolute, as given): its
/// own, the pre-0.14 Windows spelling, then the same file name in each of
/// `siblings` (see [`sibling_worktree_dirs`]). The first path with something
/// at it wins; a path murk could not stat makes the answer
/// [`StoredKey::Unknown`] unless a later one is present.
fn probe_stored_key(
    keys_dir: &Path,
    as_spelled: &Path,
    siblings: &[std::path::PathBuf],
) -> StoredKey {
    let abs_path = key_naming_path(as_spelled);
    let own = keys_dir.join(vault_hash(&abs_path));
    let legacy = keys_dir.join(vault_hash(as_spelled));

    let mut candidates = vec![own.clone()];
    if legacy != own {
        candidates.push(legacy);
    }
    if let Some(name) = abs_path.file_name() {
        candidates.extend(
            siblings
                .iter()
                .map(|dir| keys_dir.join(vault_hash(&key_naming_path(&dir.join(name))))),
        );
    }

    let mut unknown = None;
    for path in candidates {
        match path_present(&path) {
            Ok(true) => return StoredKey::Present(path),
            Ok(false) => {}
            Err(()) => {
                unknown.get_or_insert(path);
            }
        }
    }
    unknown.map_or(StoredKey::Absent, StoredKey::Unknown)
}

/// The *other* vaults in the directory of `vault_path` that have a key stored
/// on this machine, sorted by name. `murk init` names them when a repository
/// gets a second vault (`.murk.staging`, `.murk.prod` next to `.murk`), so it
/// neither reads that key nor silently makes a second identity beside it.
///
/// A vault counts when a regular file of that name (not a symlink) sits in
/// this directory, or at the same relative directory of a sibling git
/// worktree, and [`find_stored_key_path`] would not report its key as absent.
/// Like that lookup this only lists names and stats key paths: no key is
/// opened and nothing is created. An error means `HOME` cannot be resolved.
pub fn neighbour_vaults_with_keys(vault_path: &str) -> Result<Vec<String>, String> {
    let keys_dir = keys_dir()?;
    if path_present(&keys_dir) == Ok(false) {
        return Ok(Vec::new());
    }
    let as_spelled = absolute_vault_path(vault_path)?;
    let abs_path = key_naming_path(&as_spelled);
    let (Some(dir), Some(spelled_dir), Some(own_name)) =
        (abs_path.parent(), as_spelled.parent(), abs_path.file_name())
    else {
        return Ok(Vec::new());
    };
    // Unreadable git metadata hides only neighbours in worktrees murk could
    // not verify: init decides on this vault's own key path first, which is
    // then unknown too unless a key was found (see `find_stored_key_path`).
    let siblings = sibling_worktree_dirs(dir).checkouts;

    let names: std::collections::BTreeSet<String> = std::iter::once(dir)
        .chain(siblings.iter().map(std::path::PathBuf::as_path))
        .filter_map(|d| fs::read_dir(d).ok())
        .flat_map(Iterator::flatten)
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| std::ffi::OsStr::new(name) != own_name)
        .collect();

    Ok(names
        .into_iter()
        .filter(|name| {
            probe_stored_key(&keys_dir, &spelled_dir.join(name), &siblings) != StoredKey::Absent
        })
        .collect())
}

/// Compute the file path for an agent grant key:
/// `~/.config/murk/agent-keys/<vault-hash>-<name>`.
///
/// Grant keys live in a separate `agent-keys/` directory, not in
/// `~/.config/murk/keys/`, so [`find_stored_key_path`] never reports one as
/// the operator's key. The vault hash prefix keeps a grant named the same
/// across two vaults from colliding.
pub fn agent_key_file_path(vault_path: &str, name: &str) -> Result<std::path::PathBuf, String> {
    let short_hash = vault_hash(&key_naming_path(&absolute_vault_path(vault_path)?));
    Ok(agent_keys_dir()?.join(format!("{short_hash}-{name}")))
}

/// The home directory: `HOME`, else `USERPROFILE`. `None` when neither is
/// set, or when the one set is empty or a relative path: such a path would
/// resolve against the working directory, often inside a checkout, so a
/// file a repository commits there would pass for this machine's trust pin,
/// stored key or config. murk then warns once and uses no home directory.
pub fn home_dir() -> Option<std::path::PathBuf> {
    static WARNED: std::sync::Once = std::sync::Once::new();
    let (name, home) = [
        ("HOME", std::env::var_os("HOME")),
        ("USERPROFILE", std::env::var_os("USERPROFILE")),
    ]
    .into_iter()
    .find_map(|(name, value)| Some((name, value?)))?;
    let home = std::path::PathBuf::from(home);
    if home.is_absolute() {
        return Some(home);
    }
    WARNED.call_once(|| {
        let shown = if home.as_os_str().is_empty() {
            "empty".to_string()
        } else {
            format!("\"{}\"", home.display())
        };
        eprintln!(
            "warn {name} is {shown}, not an absolute path, so murk uses no home directory: it keeps no trust pin (every signed vault is refused unless MURK_TRUSTED_SIGNERS names its signer) and reads no stored key (set MURK_KEY or MURK_KEY_FILE). Set {name} to your home directory"
        );
    });
    None
}

/// Collapse a leading `$HOME` in `path` to `~` for display. Grant key paths live
/// under `~/.config/murk/agent-keys/`, so the absolute form eats 30+ columns of
/// every line that prints one — and a shell expands `~` back, so a printed
/// command stays copy-pasteable.
pub fn home_short(path: &str) -> String {
    match home_dir() {
        Some(home) => shorten_home(path, &home.to_string_lossy()),
        None => path.to_string(),
    }
}

/// The pure prefix rule behind [`home_short`], split out so it can be tested
/// without mutating the process environment (same shape as
/// `hardening::effective_strict_from`). Only a whole path component matches, so
/// `/home/mickeybob` keeps its full path when `$HOME` is `/home/mickey`.
fn shorten_home(path: &str, home: &str) -> String {
    let home = home.trim_end_matches('/');
    if home.is_empty() {
        return path.to_string();
    }
    match path.strip_prefix(home) {
        Some("") => "~".to_string(),
        Some(rest) if rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_string(),
    }
}

/// Return `~/.config/murk/agent-keys/`, creating it if needed (dir `0700`).
/// An error when a git repository tracks a file in it (see
/// [`config_subdir`]).
pub fn agent_keys_dir() -> Result<std::path::PathBuf, String> {
    config_subdir("agent-keys", "agent key directory")
}

/// Return `~/.config/murk/keys/`, creating it if needed (dir `0700`). For
/// writers only; a reader computes the path with [`keys_dir`]. An error when
/// a git repository tracks a file in it (see [`config_subdir`]).
pub fn provision_keys_dir() -> Result<std::path::PathBuf, String> {
    config_subdir("keys", "key directory")
}

/// `~/.config/murk/keys/`, computed only: nothing is created or changed.
pub fn keys_dir() -> Result<std::path::PathBuf, String> {
    Ok(config_root()?.join("keys"))
}

/// `~/.config/murk`, under the home directory [`home_dir`] accepts.
fn config_root() -> Result<std::path::PathBuf, String> {
    let home = home_dir()
        .ok_or("cannot determine home directory: HOME is unset, empty or not an absolute path")?;
    Ok(home.join(".config").join("murk"))
}

/// Return `~/.config/murk/<name>/`, creating it if needed. On Unix both it and
/// `~/.config/murk` are set to `0700`. `what` names the directory in the
/// errors. An error, before anything is created, when a git repository
/// tracks a file in it, or murk cannot ask git (see
/// [`crate::pins::committed_dir`]): a key file that a repository commits is
/// never read or replaced.
fn config_subdir(name: &str, what: &str) -> Result<std::path::PathBuf, String> {
    let dir = config_root()?.join(name);
    // Under MURK_STRICT or MURK_AGENT no message names a key directory.
    let strict = crate::hardening::strict_mode();
    if crate::pins::committed_dir(
        &dir,
        &format!("the {what}"),
        "murk stores no key there. Set MURK_KEY or MURK_KEY_FILE",
        strict,
    ) {
        let shown = if strict {
            String::new()
        } else {
            format!(" {}", dir.display())
        };
        return Err(format!(
            "murk does not use the {what}{shown}: a git repository tracks a file in it, or murk cannot ask git (see the warning above). Set MURK_KEY or MURK_KEY_FILE, or set HOME to a directory outside the repository"
        ));
    }
    fs::create_dir_all(&dir).map_err(|e| format!("creating {what}: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let parent = dir.parent().unwrap(); // ~/.config/murk
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("setting permissions on {}: {e}", parent.display()))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("setting permissions on {}: {e}", dir.display()))?;
    }

    Ok(dir)
}

/// Store a secret key at `path`, replacing any file already there.
///
/// [`stage_key_file`] then [`StagedKeyFile::commit`]: the key goes to a `0600`
/// temporary file in the same directory, which is renamed over `path`. An
/// existing file is never truncated and rewritten in place, so it cannot hand
/// its own mode (or its other hard links) to the key. A symlink at `path` is
/// refused; the rename replaces the directory entry and never follows one.
pub fn write_key_to_file(path: &Path, secret_key: &str) -> Result<(), String> {
    stage_key_file(path, secret_key, true)?
        .commit()
        .map_err(|e| e.reason)
}

/// A secret key written to a `0600` temporary file beside its destination and
/// not yet renamed into place. Dropping it deletes the temporary file, so a
/// caller that fails between staging and [`commit`](Self::commit) leaves the
/// destination exactly as it was.
pub struct StagedKeyFile {
    tmp: tempfile::NamedTempFile,
    target: std::path::PathBuf,
    existing: Existing,
}

/// What [`StagedKeyFile::commit`] may do to a file already at the destination.
enum Existing {
    /// Leave it: the rename is exclusive.
    Refuse,
    /// Replace the file that was there at staging (`None`: there was none),
    /// and nothing else.
    Replace(Option<FileStamp>),
}

/// Enough of a file's metadata to tell whether it was replaced or rewritten.
#[derive(PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64),
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some(FileStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        inode: {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        },
    })
}

/// Write `secret_key` to a `0600` temporary file in `path`'s directory, ready
/// to be renamed over `path` by [`StagedKeyFile::commit`]. Staging is where an
/// unwritable directory fails, before the caller commits to anything else.
///
/// With `replace`, the commit replaces the file that is at `path` now, and
/// only that file: if it changes in between, the commit refuses. Without it,
/// the commit refuses any file at `path`.
pub fn stage_key_file(
    path: &Path,
    secret_key: &str,
    replace: bool,
) -> Result<StagedKeyFile, String> {
    reject_symlink(path, &path.display().to_string())?;
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut tmp =
        tempfile::NamedTempFile::new_in(dir).map_err(|e| format!("writing key file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(SECRET_FILE_MODE))
            .map_err(|e| format!("writing key file: {e}"))?;
    }
    tmp.write_all(secret_key.as_bytes())
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|e| format!("writing key file: {e}"))?;
    Ok(StagedKeyFile {
        tmp,
        target: path.to_path_buf(),
        existing: if replace {
            Existing::Replace(file_stamp(path))
        } else {
            Existing::Refuse
        },
    })
}

/// A [`StagedKeyFile`] that could not be renamed into place. The destination
/// is untouched. Dropping this deletes the staged key; [`keep`](Self::keep)
/// leaves it on disk instead, for a key that must not be lost.
pub struct UncommittedKeyFile {
    pub reason: String,
    /// A file was at the destination and replacing it was not allowed (see
    /// [`stage_key_file`]'s `replace`).
    pub already_exists: bool,
    staged: Box<StagedKeyFile>,
}

impl UncommittedKeyFile {
    /// Keep the staged key file (`0600`, beside the destination) and return
    /// its path.
    pub fn keep(self) -> Result<std::path::PathBuf, String> {
        self.staged
            .tmp
            .keep()
            .map(|(_, path)| path)
            .map_err(|e| format!("keeping the staged key file: {}", e.error))
    }
}

impl StagedKeyFile {
    /// Where [`commit`](Self::commit) puts the key.
    pub fn target(&self) -> &Path {
        &self.target
    }

    /// Rename the staged key over its destination. Refused, with the
    /// destination left alone, when it is a symlink, when a file appeared there
    /// and replacing was not allowed, or when the file to be replaced changed
    /// since staging.
    pub fn commit(self) -> Result<(), UncommittedKeyFile> {
        let shown = self.target.display().to_string();
        let refuse = |staged, reason: String| {
            Err(UncommittedKeyFile {
                reason,
                already_exists: false,
                staged: Box::new(staged),
            })
        };
        if let Err(reason) = reject_symlink(&self.target, &shown) {
            return refuse(self, reason);
        }
        if let Existing::Replace(stamp) = &self.existing
            && *stamp != file_stamp(&self.target)
        {
            return refuse(
                self,
                format!("{shown} changed while the key was being written — left it untouched"),
            );
        }
        let Self {
            tmp,
            target,
            existing,
        } = self;
        let persisted = match &existing {
            Existing::Replace(_) => tmp.persist(&target),
            Existing::Refuse => tmp.persist_noclobber(&target),
        };
        persisted.map(drop).map_err(|e| {
            let already_exists = e.error.kind() == std::io::ErrorKind::AlreadyExists;
            let reason = if already_exists {
                format!("{shown} already exists — refusing to overwrite it")
            } else {
                format!("writing key file {shown}: {}", e.error)
            };
            UncommittedKeyFile {
                reason,
                already_exists,
                staged: Box::new(StagedKeyFile {
                    tmp: e.file,
                    target,
                    existing,
                }),
            }
        })
    }
}

/// Write a MURK_KEY_FILE reference to `.env`, removing any existing MURK_KEY/MURK_KEY_FILE lines.
pub fn write_key_ref_to_dotenv(key_file_path: &std::path::Path) -> Result<(), String> {
    let env_path = Path::new(".env");
    reject_symlink(env_path, ".env")?;
    refuse_irregular_dotenv()?;

    let existing = if env_path.exists() {
        let contents = fs::read_to_string(env_path).map_err(|e| format!("reading .env: {e}"))?;
        let filtered: Vec<&str> = contents
            .lines()
            .filter(|l| {
                !l.starts_with("MURK_KEY=")
                    && !l.starts_with("export MURK_KEY=")
                    && !l.starts_with("MURK_KEY_FILE=")
                    && !l.starts_with("export MURK_KEY_FILE=")
            })
            .collect();
        filtered.join("\n") + "\n"
    } else {
        String::new()
    };

    let full_content = format!(
        "{existing}export MURK_KEY_FILE='{}'\n",
        key_file_path.display().to_string().replace('\'', "'\\''")
    );

    write_secret_file(
        env_path,
        full_content.as_bytes(),
        "opening .env",
        "writing .env",
    )
}

/// Refuse to read or rewrite a `.env` that is not a regular file (see
/// [`dotenv_is_editable`]).
fn refuse_irregular_dotenv() -> Result<(), String> {
    if dotenv_is_editable() {
        Ok(())
    } else {
        Err(".env is not a regular file; murk does not edit it".into())
    }
}

/// Status of `.envrc` after writing.
#[derive(Debug, PartialEq, Eq)]
pub enum EnvrcStatus {
    /// `.envrc` already contained `murk export`. `loads_dotenv` says whether
    /// it also loads `.env`, where `murk init` writes the key pointer; murk
    /// does not edit an existing line, so the caller says what to add.
    AlreadyPresent { loads_dotenv: bool },
    /// Appended murk export line to existing `.envrc`.
    Appended,
    /// Created a new `.envrc` file.
    Created,
}

/// The direnv line that loads `.env` (and with it `murk init`'s
/// `MURK_KEY_FILE` pointer) before `murk export` runs. murk itself never
/// reads `.env`; direnv does, in the shell the user allowed.
pub const ENVRC_DOTENV_LINE: &str = "dotenv_if_exists";

/// Whether `.envrc` text loads the default `.env` before the first
/// `murk export` line: a `dotenv` or `dotenv_if_exists` call with no argument
/// or with `.env` as its argument, on a line of its own. A comment, another
/// file (`dotenv .env.local`) or a loader after `murk export` does not count:
/// `murk export` would then run without the key pointer.
fn envrc_loads_default_dotenv(contents: &str) -> bool {
    for line in contents.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if line.contains("murk export") {
            return false;
        }
        let mut words = line.split_whitespace();
        let loader = matches!(words.next(), Some("dotenv" | "dotenv_if_exists"));
        let default_file = matches!(
            words.next().map(|w| w.trim_matches(['"', '\''])),
            None | Some(".env" | "./.env")
        );
        if loader && default_file && words.next().is_none() {
            return true;
        }
    }
    false
}

/// Write a `.envrc` file for direnv integration: [`ENVRC_DOTENV_LINE`], then
/// `murk export`, which needs the key the pointer names.
///
/// If `.envrc` exists and already contains `murk export`, returns
/// `AlreadyPresent` and changes nothing. If it exists but doesn't, appends the
/// lines (the dotenv line only when the file already loads `.env`, see
/// [`envrc_loads_default_dotenv`]). Otherwise creates the file.
pub fn write_envrc(vault_name: &str) -> Result<EnvrcStatus, String> {
    let envrc = Path::new(".envrc");
    reject_symlink(envrc, ".envrc")?;
    let safe_vault_name = shell_escape(vault_name);
    let murk_line = format!("eval \"$(murk export --vault {safe_vault_name})\"");

    if envrc.exists() {
        let contents = fs::read_to_string(envrc).map_err(|e| format!("reading .envrc: {e}"))?;
        let loads_dotenv = envrc_loads_default_dotenv(&contents);
        if contents.contains("murk export") {
            return Ok(EnvrcStatus::AlreadyPresent { loads_dotenv });
        }
        let block = if loads_dotenv {
            murk_line
        } else {
            format!("{ENVRC_DOTENV_LINE}\n{murk_line}")
        };
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(envrc)
            .map_err(|e| format!("writing .envrc: {e}"))?;
        writeln!(file, "\n{block}").map_err(|e| format!("writing .envrc: {e}"))?;
        Ok(EnvrcStatus::Appended)
    } else {
        write_secret_file(
            envrc,
            format!("{ENVRC_DOTENV_LINE}\n{murk_line}\n").as_bytes(),
            "writing .envrc",
            "writing .envrc",
        )?;
        Ok(EnvrcStatus::Created)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use age::secrecy::ExposeSecret;

    use crate::testutil::{CWD_LOCK, ENV_LOCK};

    /// Helper: acquire both locks and cd to a clean temp dir.
    /// Returns guards and the previous cwd. The cwd is restored on drop
    /// via the returned `prev` path — callers must restore manually before
    /// asserting so panics don't leave cwd changed.
    fn resolve_key_sandbox(
        name: &str,
    ) -> (
        std::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tmp = std::env::temp_dir().join(format!("murk_test_{name}"));
        let _ = std::fs::create_dir_all(&tmp);
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&tmp).unwrap();
        (env, cwd, tmp, prev)
    }

    fn resolve_key_sandbox_teardown(tmp: &std::path::Path, prev: &std::path::Path) {
        std::env::set_current_dir(prev).unwrap();
        let _ = std::fs::remove_dir_all(tmp);
    }

    #[test]
    fn resolve_key_from_env() {
        let (_env, _cwd, tmp, prev) = resolve_key_sandbox("from_env");
        let key = "AGE-SECRET-KEY-1TEST";
        unsafe { env::set_var("MURK_KEY", key) };
        let result = resolve_key();
        unsafe { env::remove_var("MURK_KEY") };
        resolve_key_sandbox_teardown(&tmp, &prev);

        let secret = result.unwrap();
        assert_eq!(secret.expose_secret(), key);
    }

    #[test]
    fn resolve_key_from_file() {
        let (_env, _cwd, tmp, prev) = resolve_key_sandbox("from_file");
        unsafe { env::remove_var("MURK_KEY") };

        let path = std::env::temp_dir().join("murk_test_key_file");
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&path)
                    .unwrap();
                std::io::Write::write_all(&mut f, b"AGE-SECRET-KEY-1FROMFILE\n").unwrap();
            }
            #[cfg(not(unix))]
            std::fs::write(&path, "AGE-SECRET-KEY-1FROMFILE\n").unwrap();
        }

        unsafe { env::set_var("MURK_KEY_FILE", path.to_str().unwrap()) };
        let result = resolve_key();
        unsafe { env::remove_var("MURK_KEY_FILE") };
        std::fs::remove_file(&path).ok();
        resolve_key_sandbox_teardown(&tmp, &prev);

        let secret = result.unwrap();
        // File contents pass through unmodified so plugin identity files
        // (multi-line with `# public key:` header) round-trip intact.
        assert_eq!(secret.expose_secret().trim(), "AGE-SECRET-KEY-1FROMFILE");
    }

    #[test]
    fn resolve_key_file_not_found() {
        let (_env, _cwd, tmp, prev) = resolve_key_sandbox("file_not_found");
        unsafe { env::remove_var("MURK_KEY") };
        unsafe { env::set_var("MURK_KEY_FILE", "/nonexistent/path/murk_key") };
        let result = resolve_key();
        unsafe { env::remove_var("MURK_KEY_FILE") };
        resolve_key_sandbox_teardown(&tmp, &prev);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot read"));
    }

    #[test]
    fn resolve_key_neither_set() {
        let (_env, _cwd, tmp, prev) = resolve_key_sandbox("neither_set");
        let _home = crate::testutil::temp_home();
        unsafe { env::remove_var("MURK_KEY") };
        unsafe { env::remove_var("MURK_KEY_FILE") };
        let result = resolve_key();
        resolve_key_sandbox_teardown(&tmp, &prev);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), NO_KEY_ERROR);
    }

    #[test]
    fn resolve_key_empty_string_treated_as_unset() {
        let (_env, _cwd, tmp, prev) = resolve_key_sandbox("empty_string");
        let _home = crate::testutil::temp_home();
        unsafe { env::set_var("MURK_KEY", "") };
        unsafe { env::remove_var("MURK_KEY_FILE") };
        let result = resolve_key();
        unsafe { env::remove_var("MURK_KEY") };
        resolve_key_sandbox_teardown(&tmp, &prev);

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), NO_KEY_ERROR);
    }

    #[test]
    fn murk_key_and_key_file_together_are_rejected() {
        let (_env, _cwd, tmp, prev) = resolve_key_sandbox("both");
        let path = std::env::temp_dir().join("murk_test_key_both");
        std::fs::write(&path, "AGE-SECRET-KEY-1FILE\n").unwrap();

        unsafe { env::set_var("MURK_KEY", "AGE-SECRET-KEY-1DIRECT") };
        unsafe { env::set_var("MURK_KEY_FILE", path.to_str().unwrap()) };
        let resolved = resolve_key();
        let env_only = key_from_env_only();
        unsafe { env::remove_var("MURK_KEY") };
        unsafe { env::remove_var("MURK_KEY_FILE") };
        std::fs::remove_file(&path).ok();
        resolve_key_sandbox_teardown(&tmp, &prev);

        // Neither the runtime path nor init's env-only read picks a winner.
        assert!(resolved.unwrap_err().contains("both set"));
        assert!(env_only.err().unwrap().contains("both set"));
    }

    #[cfg(unix)]
    #[test]
    fn key_from_env_only_rejects_world_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unsafe { env::remove_var("MURK_KEY") };

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("loose.key");
        std::fs::write(&path, "AGE-SECRET-KEY-1LOOSE\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        unsafe { env::set_var("MURK_KEY_FILE", path.to_str().unwrap()) };
        let result = key_from_env_only();
        unsafe { env::remove_var("MURK_KEY_FILE") };

        assert!(
            result.is_err(),
            "a group/world-readable MURK_KEY_FILE must be refused, matching \
             resolve_key_with_source's read_secret_file check"
        );
        assert!(result.unwrap_err().contains("readable by others"));
    }

    #[test]
    fn key_from_env_only_trims_and_accepts_tight_permissions() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unsafe { env::remove_var("MURK_KEY") };

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("tight.key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            std::io::Write::write_all(&mut f, b"  AGE-SECRET-KEY-1TIGHT  \n").unwrap();
        }
        #[cfg(not(unix))]
        std::fs::write(&path, "  AGE-SECRET-KEY-1TIGHT  \n").unwrap();

        unsafe { env::set_var("MURK_KEY_FILE", path.to_str().unwrap()) };
        let result = key_from_env_only();
        unsafe { env::remove_var("MURK_KEY_FILE") };

        let (key, _source) = result.unwrap().unwrap();
        assert_eq!(key.expose_secret(), "AGE-SECRET-KEY-1TIGHT");
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_warning_flags_group_and_other_bits() {
        // Owner-only mode: no warning.
        assert_eq!(world_readable_warning(0o600), None);
        // Group- or world-readable modes: a warning naming the octal mode.
        for mode in [0o644, 0o640, 0o604, 0o666] {
            let msg =
                world_readable_warning(mode).unwrap_or_else(|| panic!("mode {mode:o} should warn"));
            assert!(msg.contains("readable by others"));
            assert!(
                msg.contains(&format!("{mode:o}")),
                "warning should name the octal mode {mode:o}: {msg}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn env_permission_warning_matches_dotenv_mode() {
        use std::os::unix::fs::PermissionsExt;

        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let dir = std::env::temp_dir().join("murk_test_perms");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env_path = dir.join(".env");
        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();

        // No .env at all: no warning.
        assert_eq!(env_permission_warning(), None);

        // Secure .env (0o600): no warning.
        std::fs::write(&env_path, "KEY=val\n").unwrap();
        std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(env_permission_warning(), None);

        // Loose .env (0o644): warns.
        std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            env_permission_warning().is_some_and(|m| m.contains("readable by others")),
            "a group/world-readable .env must produce a warning"
        );

        std::env::set_current_dir(original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resolve_key_does_not_read_dotenv() {
        // Even if .env sits in CWD with an inline
        // MURK_KEY, resolve_key_with_source must not pick it up. The runtime
        // only trusts the environment.
        //
        // Lock order: ENV_LOCK before CWD_LOCK, matching every other test
        // that grabs both. Reversing the order deadlocks against parallel
        // tests that hold ENV_LOCK while waiting for CWD_LOCK.
        let _env_lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let dir = std::env::temp_dir().join("murk_test_resolve_ignores_dotenv");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(".env"),
            "MURK_KEY=AGE-SECRET-KEY-1SHOULDNEVERBEREAD\n",
        )
        .unwrap();

        // Preserve and clear any ambient key env so we see the true fallback.
        let prev_key = env::var(ENV_MURK_KEY).ok();
        let prev_keyfile = env::var(ENV_MURK_KEY_FILE).ok();
        unsafe {
            env::remove_var(ENV_MURK_KEY);
            env::remove_var(ENV_MURK_KEY_FILE);
        }

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let result = resolve_key_with_source();
        std::env::set_current_dir(original_dir).unwrap();

        unsafe {
            if let Some(v) = prev_key {
                env::set_var(ENV_MURK_KEY, v);
            }
            if let Some(v) = prev_keyfile {
                env::set_var(ENV_MURK_KEY_FILE, v);
            }
        }

        assert!(
            result.is_err(),
            "resolve_key_with_source must not fall back to .env"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Run `f` with each `(name, value)` set (`None` = removed), then restore
    /// the previous values. The caller holds `ENV_LOCK`.
    fn with_env<T>(vars: &[(&str, Option<&std::ffi::OsStr>)], f: impl FnOnce() -> T) -> T {
        let saved: Vec<_> = vars
            .iter()
            .map(|(name, _)| (*name, env::var_os(name)))
            .collect();
        for (name, value) in vars {
            // SAFETY: the caller holds ENV_LOCK, so no other test thread
            // reads or writes the environment meanwhile.
            unsafe {
                match value {
                    Some(v) => env::set_var(name, v),
                    None => env::remove_var(name),
                }
            }
        }
        let out = f();
        for (name, value) in saved {
            // SAFETY: as above.
            unsafe {
                match value {
                    Some(v) => env::set_var(name, v),
                    None => env::remove_var(name),
                }
            }
        }
        out
    }

    #[test]
    fn resolve_key_never_uses_a_stored_key() {
        // The 0.14 fallback: with no key variable set, murk read
        // ~/.config/murk/keys/<hash of the vault path> and decrypted as the
        // operator, for any process (an agent included) that cleared its
        // environment. A valid key sits exactly where that lookup found it;
        // no context — plain, agent, strict, or an agent harness's own
        // marker — may resolve it, and the bindings' `has_identity` (which is
        // `resolve_key().is_ok()`) must stay false.
        let _env_lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::TempDir::new().unwrap();
        let project = tempfile::TempDir::new().unwrap();
        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(project.path()).unwrap();

        let base: Vec<(&str, Option<&std::ffi::OsStr>)> = vec![
            ("HOME", Some(home.path().as_os_str())),
            (ENV_MURK_KEY, None),
            (ENV_MURK_KEY_FILE, None),
            ("MURK_AGENT", None),
            ("MURK_STRICT", None),
            ("BB_THREAD_ID", None),
            ("CLAUDECODE", None),
            ("OMPCODE", None),
        ];
        let results = with_env(&base, || {
            provision_keys_dir().unwrap();
            let stored = key_file_path(".murk").unwrap();
            write_key_to_file(&stored, "AGE-SECRET-KEY-1STOREDOPERATORKEY").unwrap();
            let found = find_stored_key_path(".murk");
            let mut results = Vec::new();
            for context in [
                None,
                Some("MURK_AGENT"),
                Some("MURK_STRICT"),
                Some("BB_THREAD_ID"),
                Some("CLAUDECODE"),
                Some("OMPCODE"),
            ] {
                let one = std::ffi::OsStr::new("1");
                let vars: Vec<_> = context.map(|name| (name, Some(one))).into_iter().collect();
                let (resolved, located) = with_env(&vars, || (resolve_key(), locate_key()));
                results.push((context, resolved.map(|_| ()), located));
            }
            (stored, found, results)
        });
        std::env::set_current_dir(original_dir).unwrap();

        let (stored, found, results) = results;
        assert_eq!(
            found,
            Ok(StoredKey::Present(stored)),
            "the fixture key is where 0.14 looked"
        );
        for (context, resolved, located) in results {
            assert_eq!(
                resolved,
                Err(NO_KEY_ERROR.to_string()),
                "context {context:?} must not resolve the stored key"
            );
            assert_eq!(located, Ok(None), "context {context:?}");
        }
    }

    #[test]
    fn find_stored_key_path_changes_nothing_on_disk() {
        // `murk agent check` and init's locate step may run in an agent's
        // sandbox: looking for the operator key must not create
        // ~/.config/murk or tighten the mode of a directory that exists.
        let _env_lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::TempDir::new().unwrap();
        let config = home.path().join(".config");
        let vars = [("HOME", Some(home.path().as_os_str()))];

        let absent = with_env(&vars, || {
            (
                find_stored_key_path("/project/.murk"),
                key_file_path("/project/.murk").is_ok(),
                keys_dir().is_ok(),
            )
        });
        assert_eq!(absent, (Ok(StoredKey::Absent), true, true));
        assert!(!config.exists(), "locating created {config:?}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let keys = config.join("murk").join("keys");
            std::fs::create_dir_all(&keys).unwrap();
            for dir in [keys.parent().unwrap(), &keys] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let found = with_env(&vars, || find_stored_key_path("/project/.murk"));
            assert_eq!(found, Ok(StoredKey::Absent));
            for dir in [keys.parent().unwrap(), &keys] {
                let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o755, "locating changed the mode of {dir:?}");
            }
        }
    }

    #[test]
    fn dotenv_has_murk_key_true() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_has_key_true");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".env"), "MURK_KEY=test\n").unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        assert!(dotenv_has_murk_key());
        std::env::set_current_dir(original_dir).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dotenv_has_murk_key_false() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_has_key_false");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".env"), "OTHER=val\n").unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        assert!(!dotenv_has_murk_key());
        std::env::set_current_dir(original_dir).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dotenv_has_murk_key_no_file() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_has_key_nofile");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        assert!(!dotenv_has_murk_key());
        std::env::set_current_dir(original_dir).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_key_to_dotenv_creates_new() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_write_key_new");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        write_key_to_dotenv("AGE-SECRET-KEY-1NEW").unwrap();

        let contents = std::fs::read_to_string(dir.join(".env")).unwrap();
        assert!(contents.contains("export MURK_KEY=AGE-SECRET-KEY-1NEW"));

        std::env::set_current_dir(original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_key_to_dotenv_replaces_existing() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_write_key_replace");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(".env"),
            "OTHER=keep\nMURK_KEY=old\nexport MURK_KEY=also_old\n",
        )
        .unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        write_key_to_dotenv("AGE-SECRET-KEY-1REPLACED").unwrap();

        let contents = std::fs::read_to_string(dir.join(".env")).unwrap();
        assert!(contents.contains("OTHER=keep"));
        assert!(contents.contains("export MURK_KEY=AGE-SECRET-KEY-1REPLACED"));
        assert!(!contents.contains("MURK_KEY=old"));
        assert!(!contents.contains("also_old"));

        std::env::set_current_dir(original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn write_key_to_dotenv_permissions_are_600() {
        use std::os::unix::fs::PermissionsExt;

        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let dir = std::env::temp_dir().join("murk_test_write_key_perms");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();

        // Create new .env — should be 0o600 from the start.
        write_key_to_dotenv("AGE-SECRET-KEY-1PERMTEST").unwrap();
        let meta = std::fs::metadata(dir.join(".env")).unwrap();
        assert_eq!(
            meta.permissions().mode() & 0o777,
            SECRET_FILE_MODE,
            "new .env should be created with mode 600"
        );

        // Replace existing — should still be 0o600.
        write_key_to_dotenv("AGE-SECRET-KEY-1PERMTEST2").unwrap();
        let meta = std::fs::metadata(dir.join(".env")).unwrap();
        assert_eq!(
            meta.permissions().mode() & 0o777,
            SECRET_FILE_MODE,
            "rewritten .env should maintain mode 600"
        );

        std::env::set_current_dir(original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_envrc_creates_new() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_envrc_new");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let status = write_envrc(".murk").unwrap();
        assert_eq!(status, EnvrcStatus::Created);

        let contents = std::fs::read_to_string(dir.join(".envrc")).unwrap();
        // `murk export` needs the key pointer from .env, so direnv must load
        // .env first: murk itself never reads it.
        assert_eq!(
            contents,
            "dotenv_if_exists\neval \"$(murk export --vault .murk)\"\n"
        );

        std::env::set_current_dir(original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_envrc_appends() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_envrc_append");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".envrc"), "existing content\n").unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let status = write_envrc(".murk").unwrap();
        assert_eq!(status, EnvrcStatus::Appended);

        let contents = std::fs::read_to_string(dir.join(".envrc")).unwrap();
        assert!(contents.contains("existing content"));
        assert!(contents.contains("murk export"));

        std::env::set_current_dir(original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_default_dotenv_loader_before_murk_export_counts() {
        // `murk export` in .envrc needs the key pointer from .env, so only a
        // real loader of that file, ahead of the export, may stand in for the
        // one `murk env` would add.
        let export = "eval \"$(murk export --vault .murk)\"";
        for (envrc, loads) in [
            ("dotenv_if_exists\n", true),
            ("dotenv\n", true),
            ("  dotenv .env\n", true),
            ("dotenv_if_exists './.env'\n", true),
            ("# dotenv\n", false),
            ("#dotenv_if_exists\n", false),
            ("dotenv .env.local\n", false),
            ("dotenv_if_exists .env extra\n", false),
            ("source_up\nexport DOTENV_DIR=x\n", false),
            ("", false),
        ] {
            assert_eq!(envrc_loads_default_dotenv(envrc), loads, "{envrc:?}");
            let before = format!("{envrc}{export}\n");
            assert_eq!(envrc_loads_default_dotenv(&before), loads, "{before:?}");
        }
        let after = format!("{export}\ndotenv_if_exists\n");
        assert!(!envrc_loads_default_dotenv(&after), "{after:?}");
    }

    #[test]
    fn write_envrc_adds_the_loader_when_the_existing_one_is_not_real() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::TempDir::new().unwrap();
        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir.path()).unwrap();

        // A commented-out loader and a loader for another file: neither loads
        // .env, so the appended block carries its own.
        std::fs::write(".envrc", "# dotenv\ndotenv .env.local\n").unwrap();
        let appended = write_envrc(".murk").unwrap();
        let contents = std::fs::read_to_string(".envrc").unwrap();

        // An existing murk export line behind a commented-out loader: changed
        // nothing, and the caller is told .env is not loaded.
        std::fs::write(".envrc", "# dotenv\neval \"$(murk export)\"\n").unwrap();
        let present = write_envrc(".murk").unwrap();
        let unchanged = std::fs::read_to_string(".envrc").unwrap();
        std::env::set_current_dir(original_dir).unwrap();

        assert_eq!(appended, EnvrcStatus::Appended);
        assert!(
            contents.ends_with("\ndotenv_if_exists\neval \"$(murk export --vault .murk)\"\n"),
            "{contents:?}"
        );
        assert_eq!(
            present,
            EnvrcStatus::AlreadyPresent {
                loads_dotenv: false
            }
        );
        assert_eq!(unchanged, "# dotenv\neval \"$(murk export)\"\n");
    }

    #[test]
    fn write_envrc_already_present() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_envrc_present");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(".envrc"),
            "eval \"$(murk export --vault .murk)\"\n",
        )
        .unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let status = write_envrc(".murk").unwrap();
        assert_eq!(
            status,
            EnvrcStatus::AlreadyPresent {
                loads_dotenv: false
            }
        );

        std::env::set_current_dir(original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reject_symlink_ok_for_regular_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("regular.txt");
        std::fs::write(&path, "content").unwrap();
        assert!(reject_symlink(&path, "test").is_ok());
    }

    #[test]
    fn reject_symlink_ok_for_nonexistent() {
        let path = std::path::Path::new("/tmp/does_not_exist_murk_test");
        assert!(reject_symlink(path, "test").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlink_rejects_symlink() {
        let dir = tempfile::TempDir::new().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/tmp/target", &link).unwrap();
        let result = reject_symlink(&link, "test");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("symlink"));
    }

    #[test]
    fn staging_without_replace_never_replaces_an_existing_key_file() {
        // Another `murk init` stored a key after this one's discovery check.
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "AGE-SECRET-KEY-1FIRST\n").unwrap();

        let Err(err) = stage_key_file(&path, "AGE-SECRET-KEY-1SECOND", false)
            .unwrap()
            .commit()
        else {
            panic!("an existing key file must not be replaced");
        };

        assert!(err.already_exists, "{}", err.reason);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"AGE-SECRET-KEY-1FIRST\n",
            "existing key file was modified"
        );
    }

    #[cfg(unix)]
    #[test]
    fn staging_creates_a_0600_key_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("key");

        stage_key_file(&path, "AGE-SECRET-KEY-1NEW", false)
            .unwrap()
            .commit()
            .unwrap_or_else(|e| panic!("{}", e.reason));

        assert_eq!(std::fs::read(&path).unwrap(), b"AGE-SECRET-KEY-1NEW");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn read_secret_file_rejects_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("loose.key");
        std::fs::write(&path, "secret").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let result = read_secret_file(&path, "test");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("readable by others"));
    }

    #[cfg(unix)]
    #[test]
    fn read_secret_file_accepts_600() {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("tight.key");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut f, b"secret").unwrap();
        let result = read_secret_file(&path, "test");
        assert!(result.is_ok());
        assert_eq!(result.unwrap().as_str(), "secret");
    }

    /// A staged key replaces only the file it was staged against: one that
    /// was rewritten, or that appeared, in the meantime is left untouched, and
    /// the staged key can still be kept rather than lost.
    #[test]
    fn staged_key_never_replaces_a_file_that_changed() {
        let dir = tempfile::TempDir::new().unwrap();
        let rewritten = dir.path().join("rewritten");
        std::fs::write(&rewritten, "AGE-SECRET-KEY-1OLD\n").unwrap();
        let staged = stage_key_file(&rewritten, "AGE-SECRET-KEY-1NEW", true).unwrap();
        std::fs::write(&rewritten, "AGE-SECRET-KEY-1SOMEONE-ELSE\n").unwrap();
        let refused = staged.commit().expect_err("a changed file is not replaced");
        assert!(refused.reason.contains("changed"), "{}", refused.reason);
        assert_eq!(
            std::fs::read_to_string(&rewritten).unwrap(),
            "AGE-SECRET-KEY-1SOMEONE-ELSE\n"
        );
        let kept = refused.keep().unwrap();
        assert_eq!(
            std::fs::read_to_string(kept).unwrap(),
            "AGE-SECRET-KEY-1NEW"
        );

        let appeared = dir.path().join("appeared");
        let staged = stage_key_file(&appeared, "AGE-SECRET-KEY-1NEW", true).unwrap();
        std::fs::write(&appeared, "AGE-SECRET-KEY-1SOMEONE-ELSE\n").unwrap();
        assert!(staged.commit().is_err());
        assert_eq!(
            std::fs::read_to_string(&appeared).unwrap(),
            "AGE-SECRET-KEY-1SOMEONE-ELSE\n"
        );

        // Unchanged, the same staging replaces it.
        let staged = stage_key_file(&appeared, "AGE-SECRET-KEY-1NEW", true).unwrap();
        assert!(staged.commit().is_ok(), "an unchanged file is replaced");
        assert_eq!(
            std::fs::read_to_string(&appeared).unwrap(),
            "AGE-SECRET-KEY-1NEW"
        );
    }

    #[test]
    fn shell_escape_bare_identifiers() {
        assert_eq!(shell_escape(".murk"), ".murk");
        assert_eq!(shell_escape("my-vault.murk"), "my-vault.murk");
        assert_eq!(
            shell_escape("/home/user/.config/murk/key"),
            "/home/user/.config/murk/key"
        );
    }

    #[test]
    fn shell_escape_quotes_special_chars() {
        assert_eq!(shell_escape("my vault"), "'my vault'");
        assert_eq!(shell_escape("it's"), "'it'\\''s'");
        assert_eq!(shell_escape("val'ue"), "'val'\\''ue'");
    }

    #[test]
    fn write_envrc_escapes_vault_name() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_envrc_escape");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let status = write_envrc("my vault.murk").unwrap();
        assert_eq!(status, EnvrcStatus::Created);

        let contents = std::fs::read_to_string(dir.join(".envrc")).unwrap();
        assert!(contents.contains("'my vault.murk'"));

        std::env::set_current_dir(original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn key_source_describe_renders_each_variant() {
        assert_eq!(
            KeySource::EnvVar.describe(),
            "MURK_KEY environment variable"
        );
        let p = std::path::PathBuf::from("/keys/env-file");
        let env_file = KeySource::EnvFile(p.clone()).describe();
        assert!(env_file.contains("MURK_KEY_FILE"));
        assert!(env_file.contains("/keys/env-file"));
    }

    #[test]
    fn dotenv_has_murk_key_detects_key_file_variants() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let original_dir = std::env::current_dir().unwrap();
        // A bare MURK_KEY_FILE= line and an `export`-prefixed one both count.
        for line in ["MURK_KEY_FILE=/path\n", "export MURK_KEY_FILE=/path\n"] {
            let dir = std::env::temp_dir().join("murk_test_has_keyfile");
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(".env"), line).unwrap();
            std::env::set_current_dir(&dir).unwrap();
            assert!(dotenv_has_murk_key(), "line {line:?} should be detected");
            std::env::set_current_dir(&original_dir).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn write_key_ref_to_dotenv_creates_new() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_write_ref_new");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        write_key_ref_to_dotenv(std::path::Path::new("/keys/vault-key")).unwrap();
        let contents = std::fs::read_to_string(dir.join(".env")).unwrap();
        std::env::set_current_dir(&original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(contents.contains("export MURK_KEY_FILE='/keys/vault-key'"));
    }

    #[test]
    fn write_key_ref_to_dotenv_strips_all_key_lines_and_keeps_others() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_write_ref_replace");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(".env"),
            "KEEP=1\n\
             MURK_KEY=oldinline\n\
             export MURK_KEY=oldinline2\n\
             MURK_KEY_FILE=/oldfile\n\
             export MURK_KEY_FILE=/oldfile2\n",
        )
        .unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        write_key_ref_to_dotenv(std::path::Path::new("/keys/new-key")).unwrap();
        let contents = std::fs::read_to_string(dir.join(".env")).unwrap();
        std::env::set_current_dir(&original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        // Unrelated line is preserved.
        assert!(
            contents.contains("KEEP=1"),
            "unrelated line dropped: {contents:?}"
        );
        // Exactly the new reference remains.
        assert!(contents.contains("export MURK_KEY_FILE='/keys/new-key'"));
        // Every prior key/key-file line (all four forms) is stripped.
        assert!(
            !contents.contains("oldinline"),
            "inline key survived: {contents:?}"
        );
        assert!(
            !contents.contains("/oldfile"),
            "old key-file survived: {contents:?}"
        );
    }

    #[test]
    fn write_key_ref_to_dotenv_escapes_single_quotes() {
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join("murk_test_write_ref_escape");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let original_dir = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        write_key_ref_to_dotenv(std::path::Path::new("/keys/a'b")).unwrap();
        let contents = std::fs::read_to_string(dir.join(".env")).unwrap();
        std::env::set_current_dir(&original_dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        // A `'` in the path is escaped so the quoted assignment can't break out.
        assert!(
            contents.contains("export MURK_KEY_FILE='/keys/a'\\''b'"),
            "single quote not escaped: {contents:?}"
        );
    }

    #[test]
    fn config_key_paths_live_under_home_config_murk() {
        // key_file_path / agent_key_file_path / agent_keys_dir must all resolve
        // beneath ~/.config/murk — a stubbed empty path (mutant) would break the
        // per-vault key isolation these paths encode.
        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let prev_home = std::env::var_os("HOME");
        let home = std::env::temp_dir().join("murk_test_config_paths_home");
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        unsafe { std::env::set_var("HOME", &home) };

        let keys_root = home.join(".config").join("murk").join("keys");
        let agent_root = home.join(".config").join("murk").join("agent-keys");

        let key_path = key_file_path("/project/.murk").unwrap();
        let agent_path = agent_key_file_path("/project/.murk", "cursor").unwrap();
        let agent_dir = agent_keys_dir().unwrap();

        unsafe {
            match &prev_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }
        let _ = std::fs::remove_dir_all(&home);

        assert!(
            key_path.starts_with(&keys_root),
            "key_file_path {key_path:?} not under {keys_root:?}"
        );
        assert_eq!(agent_dir, agent_root);
        assert!(
            agent_path.starts_with(&agent_root),
            "agent_key_file_path {agent_path:?} not under {agent_root:?}"
        );
        // The grant key file is named for the grant, keeping distinct grants apart.
        assert!(
            agent_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("-cursor")),
            "agent key file {agent_path:?} should end with the grant name"
        );
    }

    #[test]
    fn vault_hash_is_truncated_sha256_of_the_path() {
        // The key filename scheme is on-disk state: changing it orphans every
        // operator's stored key. Pinned against
        // `printf '%s' /project/.murk | shasum -a 256 | cut -c1-16`.
        assert_eq!(vault_hash(Path::new("/project/.murk")), "55cdcbc361a1e937");
        assert_eq!(vault_hash(Path::new("/other/.murk")), "5db2a3f97067d5c8");
    }

    #[test]
    fn vault_key_file_is_keyed_on_absolute_lexical_path() {
        // Which key file a vault uses must depend only on where the vault sits:
        // relative and absolute spellings of one vault share a key, two vaults
        // never do, and a symlinked vault does not borrow its target's key.
        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let prev_home = std::env::var_os("HOME");
        let original_dir = std::env::current_dir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("HOME", home.path()) };
        std::env::set_current_dir(project.path()).unwrap();

        // current_dir, not project.path(): macOS reports /var temp dirs as
        // /private/var once they are the cwd.
        let cwd = std::env::current_dir().unwrap();
        let abs = cwd.join("proj.murk");
        let abs_str = abs.to_str().unwrap().to_string();
        let other = cwd.join("other").join("proj.murk");

        let resolved_rel = absolute_vault_path("proj.murk");
        let resolved_abs = absolute_vault_path(&abs_str);
        let key_rel = key_file_path("proj.murk");
        let key_abs = key_file_path(&abs_str);
        let key_other = key_file_path(other.to_str().unwrap());
        let agent_rel = agent_key_file_path("proj.murk", "cursor");

        #[cfg(unix)]
        let (key_real, key_link) = {
            std::fs::create_dir_all(cwd.join("a")).unwrap();
            std::fs::create_dir_all(cwd.join("b")).unwrap();
            std::fs::write(cwd.join("a").join(".murk"), "").unwrap();
            std::os::unix::fs::symlink(cwd.join("a").join(".murk"), cwd.join("b").join(".murk"))
                .unwrap();
            (key_file_path("a/.murk"), key_file_path("b/.murk"))
        };

        std::env::set_current_dir(&original_dir).unwrap();
        unsafe {
            match &prev_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }

        let keys_root = home.path().join(".config").join("murk").join("keys");
        let agent_root = home.path().join(".config").join("murk").join("agent-keys");
        let hash = vault_hash(&key_naming_path(&abs));

        assert_eq!(resolved_rel.unwrap(), abs);
        assert_eq!(resolved_abs.unwrap(), abs);
        assert_eq!(key_rel.unwrap(), keys_root.join(&hash));
        assert_eq!(key_abs.unwrap(), keys_root.join(&hash));
        assert_eq!(
            key_other.unwrap(),
            keys_root.join(vault_hash(&key_naming_path(&other)))
        );
        assert_ne!(vault_hash(&other), hash);
        assert_eq!(
            agent_rel.unwrap(),
            agent_root.join(format!("{hash}-cursor"))
        );
        #[cfg(unix)]
        assert_ne!(
            key_link.unwrap(),
            key_real.unwrap(),
            "a symlinked vault must not resolve to its target's key file"
        );
    }

    /// Windows: every spelling of a vault's directory names the same key, the
    /// one git's merge driver computes from its canonical working directory,
    /// and a key stored under the spelling used before 0.14 is still found.
    /// Only Windows has these spellings; the body is compiled everywhere.
    #[test]
    fn every_spelling_of_a_windows_vault_dir_finds_the_same_key() {
        if !cfg!(windows) {
            return;
        }
        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev_home = std::env::var_os("HOME");
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("HOME", home.path()) };

        let dir = project.path().to_str().unwrap().to_string();
        let (drive, rest) = dir.split_at(1);
        let spellings = [
            format!(r"{}{rest}\.murk", drive.to_ascii_uppercase()),
            format!(r"{}{rest}\.murk", drive.to_ascii_lowercase()),
            format!("{dir}/.murk").replace('\\', "/"),
        ];
        let keys: Vec<_> = spellings
            .iter()
            .map(|s| key_file_path(s).unwrap())
            .collect();

        // A key stored by murk before 0.14 under the lowercase spelling.
        let legacy = home
            .path()
            .join(".config")
            .join("murk")
            .join("keys")
            .join(vault_hash(Path::new(&spellings[1])));
        let found_before = find_stored_key_path(&spellings[1]);
        if legacy != keys[1] {
            std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
            std::fs::write(&legacy, "AGE-SECRET-KEY-TEST").unwrap();
        }
        let found_legacy = find_stored_key_path(&spellings[1]);

        unsafe {
            match &prev_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }

        assert_eq!(keys[0], keys[1]);
        assert_eq!(keys[0], keys[2]);
        assert_eq!(found_before, Ok(StoredKey::Absent));
        assert_eq!(
            found_legacy,
            Ok(StoredKey::Present(if legacy == keys[1] {
                keys[1].clone()
            } else {
                legacy
            }))
        );
    }

    #[test]
    fn home_short_collapses_the_process_home() {
        // The env-reading wrapper a grant handoff prints through; the prefix
        // rule itself is covered by shorten_home_collapses_only_whole_components.
        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev_home = std::env::var_os("HOME");
        // A platform-absolute HOME: on Windows a drive-less path counts as
        // no home directory (see `home_dir`).
        let home = if cfg!(windows) {
            "C:/Users/mickey"
        } else {
            "/home/mickey"
        };
        unsafe { std::env::set_var("HOME", home) };

        let inside = home_short(&format!("{home}/.config/murk/agent-keys/ab-codex"));
        let outside = home_short("/etc/murk/k");

        unsafe {
            match &prev_home {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
        }

        assert_eq!(inside, "~/.config/murk/agent-keys/ab-codex");
        assert_eq!(outside, "/etc/murk/k");
    }

    #[test]
    fn shorten_home_collapses_only_whole_components() {
        // The display path a grant handoff prints: $HOME becomes `~`, and a
        // shell expands it back, so the printed command stays runnable.
        assert_eq!(
            shorten_home(
                "/home/mickey/.config/murk/agent-keys/ab-codex",
                "/home/mickey"
            ),
            "~/.config/murk/agent-keys/ab-codex"
        );
        // Exactly $HOME.
        assert_eq!(shorten_home("/home/mickey", "/home/mickey"), "~");
        // A trailing slash on $HOME must not leave a doubled separator.
        assert_eq!(shorten_home("/home/mickey/k", "/home/mickey/"), "~/k");
        // Sibling directories that merely share a prefix keep their full path —
        // collapsing these would print a path pointing at the wrong user.
        assert_eq!(
            shorten_home("/home/mickeybob/k", "/home/mickey"),
            "/home/mickeybob/k"
        );
        // Unrelated paths, and an empty $HOME, are passed through untouched.
        assert_eq!(shorten_home("/etc/murk/k", "/home/mickey"), "/etc/murk/k");
        assert_eq!(shorten_home("/home/mickey/k", ""), "/home/mickey/k");
        assert_eq!(shorten_home("relative/k", "/home/mickey"), "relative/k");
    }

    /// The children murk spawns (editor, `exec` child, git) never inherit the
    /// key variables; other variables pass through.
    #[test]
    fn strip_key_env_removes_only_the_key_variables() {
        use std::ffi::OsStr;
        let mut cmd = std::process::Command::new("true");
        cmd.env(ENV_MURK_KEY, "AGE-SECRET-KEY-1CHILD")
            .env(ENV_MURK_KEY_FILE, "/keys/k")
            .env(ENV_MURK_RETIRING_KEY_FILE, "/keys/legacy")
            .env("MURK_VAULT", ".murk");
        strip_key_env(&mut cmd);
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(envs[OsStr::new(ENV_MURK_KEY)], None);
        assert_eq!(envs[OsStr::new(ENV_MURK_KEY_FILE)], None);
        // The legacy key opens every 3.x revision of the history.
        assert_eq!(envs[OsStr::new(ENV_MURK_RETIRING_KEY_FILE)], None);
        assert_eq!(envs[OsStr::new("MURK_VAULT")], Some(OsStr::new(".murk")));
    }

    /// The loose-permission error names the file's own mode bits.
    #[cfg(unix)]
    #[test]
    fn secret_file_loose_mode_reports_the_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("k");
        std::fs::write(&path, "AGE-SECRET-KEY-1MODE").unwrap();
        for (mode, loose) in [(0o640, Some(0o640)), (0o604, Some(0o604)), (0o600, None)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(secret_file_loose_mode(&path), loose, "{mode:o}");
        }
    }

    #[test]
    fn locate_key_reports_murk_key_as_the_source() {
        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        unsafe { env::set_var(ENV_MURK_KEY, "AGE-SECRET-KEY-1LOCATE") };
        unsafe { env::remove_var(ENV_MURK_KEY_FILE) };
        let located = locate_key();
        unsafe { env::remove_var(ENV_MURK_KEY) };
        assert_eq!(located, Ok(Some(KeySource::EnvVar)));
    }

    /// `--vault dir/./.murk` and `dir//.murk` are the vault `dir/.murk` and use
    /// its key; a key murk before 0.14 stored under the path as spelled is
    /// still found, and a missing one is not invented.
    #[test]
    fn redundant_path_segments_name_the_same_vault_key() {
        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let project = tempfile::tempdir().unwrap();
        let plain = project.path().join(".murk");
        let plain_key = key_file_path(plain.to_str().unwrap()).unwrap();
        for spelled in [
            format!("{}/./.murk", project.path().display()),
            format!("{}//.murk", project.path().display()),
        ] {
            assert_eq!(key_file_path(&spelled).unwrap(), plain_key, "{spelled}");
            assert_eq!(
                find_stored_key_path(&spelled),
                Ok(StoredKey::Absent),
                "{spelled}"
            );
            let legacy = provision_keys_dir()
                .unwrap()
                .join(vault_hash(Path::new(&spelled)));
            assert_ne!(legacy, plain_key);
            std::fs::write(&legacy, "AGE-SECRET-KEY-1LEGACY").unwrap();
            assert_eq!(
                find_stored_key_path(&spelled),
                Ok(StoredKey::Present(legacy.clone())),
                "{spelled}"
            );
            std::fs::remove_file(&legacy).unwrap();
        }
    }

    /// `murk init` names the other vaults beside this one that have a stored
    /// key, never this vault itself nor a vault with no key, and asking
    /// neither creates a key store nor reads a key.
    #[test]
    fn neighbour_vaults_with_keys_are_named_without_creating_a_key_store() {
        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let keys_dir = Path::new(&env::var_os("HOME").unwrap()).join(".config/murk/keys");
        let project = tempfile::tempdir().unwrap();
        let path = |name: &str| project.path().join(name).to_str().unwrap().to_string();
        for name in [".murk", ".murk.staging", ".murk.prod"] {
            std::fs::write(path(name), "").unwrap();
        }

        assert_eq!(neighbour_vaults_with_keys(&path(".murk")), Ok(vec![]));
        assert!(!keys_dir.exists(), "asking created {}", keys_dir.display());

        provision_keys_dir().unwrap();
        // Not a key: only the path's presence counts, nothing is read.
        std::fs::write(key_file_path(&path(".murk.staging")).unwrap(), "").unwrap();
        std::fs::write(
            key_file_path(&path(".murk")).unwrap(),
            "AGE-SECRET-KEY-1OWN",
        )
        .unwrap();
        assert_eq!(
            neighbour_vaults_with_keys(&path(".murk")),
            Ok(vec![".murk.staging".to_string()])
        );
    }

    /// A key variable that is set but is not valid text is refused by name,
    /// never taken for unset, and no part of its value is shown.
    #[cfg(unix)]
    #[test]
    fn a_key_variable_that_is_not_valid_text_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let saved: Vec<_> = [ENV_MURK_KEY, ENV_MURK_KEY_FILE]
            .into_iter()
            .map(|name| (name, env::var_os(name)))
            .collect();
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("good.key");
        std::fs::write(&file, "AGE-SECRET-KEY-1GOOD\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let bad = std::ffi::OsStr::from_bytes(b"AGE-SECRET-KEY-1BAD\xff");
        // A bad MURK_KEY beside a good MURK_KEY_FILE: refused, as two keys
        // are, not the file used. A bad MURK_KEY_FILE alone: refused, not
        // "no key configured".
        for (name, key, key_file) in [
            (ENV_MURK_KEY, Some(bad), Some(file.as_os_str())),
            (ENV_MURK_KEY_FILE, None, Some(bad)),
        ] {
            unsafe {
                match key {
                    Some(v) => env::set_var(ENV_MURK_KEY, v),
                    None => env::remove_var(ENV_MURK_KEY),
                }
                match key_file {
                    Some(v) => env::set_var(ENV_MURK_KEY_FILE, v),
                    None => env::remove_var(ENV_MURK_KEY_FILE),
                }
            }
            let resolved = resolve_key().map(|_| ()).unwrap_err();
            let located = locate_key().map(|_| ()).unwrap_err();
            for err in [resolved, located] {
                assert!(
                    err.starts_with(&format!("{name} is set but is not valid text")),
                    "{err}"
                );
                assert!(
                    !err.contains("SECRET-KEY") && !err.contains('\u{fffd}'),
                    "{err}"
                );
            }
        }
        unsafe {
            for (name, value) in saved {
                match value {
                    Some(v) => env::set_var(name, v),
                    None => env::remove_var(name),
                }
            }
        }
    }
}
