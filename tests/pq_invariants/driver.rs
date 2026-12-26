// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The 4.0 command-line surface this harness assumes, in one place.
//!
//! murk does not write 4.0 yet, so every command, flag, environment variable
//! and trust-file field the rows use is named here and nowhere else. When the
//! implementation picks another spelling, change it here. The assumptions:
//!
//! | What | Assumed spelling | SPEC.md |
//! | ---- | ---------------- | ------- |
//! | make a 4.0 vault | `murk init --pq`, prints the bundle line `murk-bundle-pq1 …` | 1116 |
//! | authorize | `murk circle authorize <bundle> --name N [--yes \| --pair R S]`; the interactive check answered `y` (or `n`) on stdin | 1120 |
//! | revoke | `murk circle revoke R [--delete-groups G…] [--allow-orphan] --yes` | 1081 |
//! | groups | `murk group create G`, `group add G --member X [--yes \| --pair R S \| --bundle FILE]`, `group rm G --member X`, `group confirm G [--yes \| --bundle FILE]` | 1149, 1155 |
//! | values | `murk add K [--group everyone\|G\|me]` (value on stdin), `murk rm K` and `murk describe K TEXT`, each a save | 3.0 |
//! | grants | `murk agent grant --name N --only K --out FILE [--renew]` (a renew with another `--only` re-scopes), `murk agent revoke N` | 1196 |
//! | trust | `murk trust --yes [--re-add X]`, where X is a full recipient fingerprint or public key (a 4.0 vault takes no name), a revoked grant's included | 1169 |
//! | CI | `MURK_TRUSTED_SIGNERS` holding pair entries `pq SHA256:… SHA256:…`, comma-separated | 1180 |
//! | signature check | `murk verify --signature-only` | 1199 |
//! | loads | `murk export --json`; a history load is a load on a detached HEAD, or `murk diff REV` | 3.0 |
//! | merges | git with the murk driver configured per clone, or `murk merge-driver -- O A B .murk` run by hand | 3.0 |
//! | trust file | one `pq-<vault id>.json` in the pin directory, every 4.0 trust fact, read by the strict grammar ([`PqRecords`]); the pin is only a marker ([`pin_marker`]); a recovery keeps `<hash>.pq.json.bad-<unix time>` | Encodings, rule 7 |
//! | salvage | `murk salvage REV [--vault P] [--json] [--pair R S \| --bundle FILE \| --unattributed]`, the first 12 characters of the commit typed on stdin | Salvaging |
//! | salvaged and rotated values | `murk add KEY --salvaged-from <full commit> --vault P --group A [--pair R S \| --bundle FILE \| --unattributed]`, `murk add KEY --rotated`, `murk rotate KEY`, `murk doctor` | Salvaging |
//! | verified pairs | `murk trust --unverify <recipient fp>` (answered on stdin), `murk trust --shares-identity-with PATH` | Salvaging, rule 7 |
//! | a save stopped at a publish point | `MURK_TEST_STOP_AFTER=<point>` on a `test-hooks` build: the process exits with status 86 right after that step ([`StopAt`]) | 1403-1415 |
//!
//! The stop hook is the one piece the implementation has to add for tests
//! only: SPEC.md requires the rows of rule 12 to stop a save after each
//! step, and no outside process can stop a save at a chosen point reliably.
//! A failed rename is made for real where it can be
//! ([`authorize_failing_rename`]).
//!
//! Messages the rows look for are the SPEC's own wording (a distinctive
//! fragment of it); where SPEC.md gives none, a row checks only the outcome.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use super::keys::Fp;
use crate::common::machines::Machine;
use crate::common::murk_bin;
use crate::terminal;

/// The bundle line prefix `murk init --pq` prints.
pub const BUNDLE_LINE: &str = "murk-bundle-pq1 ";
/// The environment variable of the stop hook.
pub const STOP_VAR: &str = "MURK_TEST_STOP_AFTER";
/// The exit status of a save the stop hook stopped.
pub const STOP_STATUS: i32 = 86;

/// The stop points of the test hook (SPEC.md, Test hook for interrupted
/// saves). The hook stops the command right after the named step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopAt {
    /// Rule 12 step 1: the trust file with the pending removal.
    PendingRemoval,
    /// The new vault staged, not yet renamed.
    BeforeRename,
    /// Step 2: the vault file renamed into place.
    Rename,
    /// Step 3: the trust file with the removal committed.
    PqJson,
    /// Step 4: the pin marker.
    Pin,
    /// `<point>.tmp-written`: an atomic replace of the trust file with its
    /// temporary file written and fsynced, before the rename.
    TmpWritten(Replace),
    /// `<point>.renamed`: an atomic replace renamed, before the directory
    /// fsync.
    Renamed(Replace),
    /// `recovery-kept`: rule 7's recovery with the old bytes kept at
    /// `.bad-…` and the directory fsynced, before the new trust file.
    RecoveryKept,
}

/// The atomic replaces of the trust file the hook names (`<point>` of
/// `<point>.tmp-written` and `<point>.renamed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replace {
    /// The replace that completes at `pending-removal`.
    PendingRemoval,
    /// The replace that completes at `pq-json`.
    PqJson,
    /// `murk trust`'s replace, a recovery's included.
    Trust,
    /// A current load's.
    Load,
    /// A keyed merge's.
    Merge,
    /// `murk trust --unverify`'s.
    Unverify,
    /// `murk trust --re-add`'s.
    ReAdd,
    /// A grant revoke's.
    GrantRevoke,
}

impl Replace {
    pub const ALL: [Self; 8] = [
        Self::PendingRemoval,
        Self::PqJson,
        Self::Trust,
        Self::Load,
        Self::Merge,
        Self::Unverify,
        Self::ReAdd,
        Self::GrantRevoke,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::PendingRemoval => "pending-removal",
            Self::PqJson => "pq-json",
            Self::Trust => "trust",
            Self::Load => "load",
            Self::Merge => "merge",
            Self::Unverify => "unverify",
            Self::ReAdd => "re-add",
            Self::GrantRevoke => "grant-revoke",
        }
    }
}

impl StopAt {
    /// The points a save that removes a key reaches, in order, without
    /// `before-rename` (a rename that has not happened is not one of rule
    /// 12's states).
    pub const ALL: [Self; 4] = [Self::PendingRemoval, Self::Rename, Self::PqJson, Self::Pin];

    /// The points inside the atomic replaces of a save that removes a key.
    pub const REPLACES: [Self; 4] = [
        Self::TmpWritten(Replace::PendingRemoval),
        Self::Renamed(Replace::PendingRemoval),
        Self::TmpWritten(Replace::PqJson),
        Self::Renamed(Replace::PqJson),
    ];

    pub fn name(self) -> String {
        match self {
            Self::PendingRemoval => "pending-removal".into(),
            Self::BeforeRename => "before-rename".into(),
            Self::Rename => "rename".into(),
            Self::PqJson => "pq-json".into(),
            Self::Pin => "pin".into(),
            Self::TmpWritten(r) => format!("{}.tmp-written", r.name()),
            Self::Renamed(r) => format!("{}.renamed", r.name()),
            Self::RecoveryKept => "recovery-kept".into(),
        }
    }
}

/// How a command that checks a pair out of band is answered.
#[derive(Clone, Debug)]
pub enum Confirm {
    /// The interactive check, answered yes at the terminal for every pair
    /// shown.
    Interactive,
    /// The interactive check, answered no.
    Decline,
    /// `--yes`.
    Yes,
    /// `--pair <recipient fp> <signer fp>`.
    Pair(Fp, Fp),
    /// `--bundle <file>` with the bundle text (the source of the verifying
    /// key), and the interactive check answered yes.
    Bundle(String),
}

/// What one murk command did.
#[derive(Clone, Debug)]
pub struct Ran {
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Ran {
    pub fn of(out: &Output) -> Self {
        Self {
            ok: out.status.success(),
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    pub fn refused(&self) -> bool {
        !self.ok
    }

    /// Whether stdout or stderr says `text` (case-insensitive).
    pub fn says(&self, text: &str) -> bool {
        let t = text.to_lowercase();
        self.stdout.to_lowercase().contains(&t) || self.stderr.to_lowercase().contains(&t)
    }

    /// Whether the stop hook stopped the command.
    pub fn stopped(&self) -> bool {
        self.code == Some(STOP_STATUS)
    }

    /// One line for a note.
    pub fn summary(&self) -> String {
        let text = if self.stderr.trim().is_empty() {
            &self.stdout
        } else {
            &self.stderr
        };
        let first: String = text.trim().lines().take(3).collect::<Vec<_>>().join(" / ");
        format!("exit {:?}: {first}", self.code)
    }

    /// `Err` with `what` and the output, unless the command succeeded.
    pub fn need(self, what: &str) -> Result<Self, String> {
        if self.ok {
            Ok(self)
        } else {
            Err(format!("{what}: {}", self.summary()))
        }
    }

    /// The bundle line in the output.
    pub fn bundle(&self) -> Option<String> {
        self.stdout
            .lines()
            .chain(self.stderr.lines())
            .find_map(|l| l.find(BUNDLE_LINE).map(|i| l[i..].trim().to_string()))
    }

    /// The values `murk export --json` printed.
    pub fn values(&self) -> std::collections::BTreeMap<String, String> {
        serde_json::from_str::<serde_json::Value>(&self.stdout)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .map(|o| {
                o.into_iter()
                    .filter_map(|(k, v)| Some((k, v.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn run(mut cmd: assert_cmd::Command, stdin: Option<&str>) -> Ran {
    if let Some(input) = stdin {
        cmd.write_stdin(input.to_string());
    }
    match cmd.output() {
        Ok(out) => Ran::of(&out),
        Err(e) => Ran {
            ok: false,
            code: None,
            stdout: String::new(),
            stderr: format!("could not run murk: {e}"),
        },
    }
}

/// A murk command on `m`, as its person, with `args`.
pub fn murk(m: &Machine, args: &[&str]) -> Ran {
    let mut cmd = m.murk();
    cmd.args(args);
    run(cmd, None)
}

/// As [`murk`], with `stdin`.
pub fn murk_in(m: &Machine, args: &[&str], stdin: &str) -> Ran {
    let mut cmd = m.murk();
    cmd.args(args);
    run(cmd, Some(stdin))
}

/// A murk command on `m` with no key at all (a keyless repo writer, or a
/// signature check in CI).
pub fn murk_keyless(m: &Machine, args: &[&str], env: &[(&str, &str)]) -> Ran {
    let mut cmd = murk_bin(&m.home);
    cmd.current_dir(&m.dir).args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    run(cmd, None)
}

/// A murk command on `m` with extra environment.
pub fn murk_env(m: &Machine, args: &[&str], env: &[(&str, &str)]) -> Ran {
    murk_env_os(m, args, &os_env(env))
}

/// [`murk_env`] with values that need not be valid text.
pub fn murk_env_os(m: &Machine, args: &[&str], env: &[(&str, &std::ffi::OsStr)]) -> Ran {
    let mut cmd = m.murk();
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    run(cmd, None)
}

/// `env` with its values as `OsStr`.
fn os_env<'a>(env: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a std::ffi::OsStr)> {
    env.iter()
        .map(|(k, v)| (*k, std::ffi::OsStr::new(*v)))
        .collect()
}

/// [`murk_env`] with `stdin` piped in.
pub fn murk_env_in(m: &Machine, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Ran {
    let mut cmd = m.murk();
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    run(cmd, Some(stdin))
}

/// `murk init --pq`: make or reuse the machine's post-quantum key and, in a
/// directory with no vault, make a 4.0 vault. Prints the key's bundle.
pub fn init_pq(m: &Machine) -> Ran {
    murk_in(m, &["init", "--pq"], &format!("{}\n", m.name))
}

/// The answers to the interactive check: yes for every pair it shows.
fn yes_answers() -> Vec<String> {
    vec!["y".to_string(); 16]
}

/// `args` answered as `confirm` says. Every verification question reads
/// the terminal, never stdin (SPEC.md line 1376), so an answered check runs
/// on a pseudo-terminal: its stdout is the command's, its stderr everything
/// the terminal showed.
fn with_confirm(m: &Machine, mut args: Vec<String>, confirm: &Confirm) -> Ran {
    let answers = match confirm {
        Confirm::Interactive => Some(yes_answers()),
        Confirm::Decline => Some(vec!["n".to_string()]),
        Confirm::Yes => {
            args.push("--yes".into());
            None
        }
        Confirm::Pair(r, s) => {
            args.extend(["--pair".into(), r.to_string(), s.to_string()]);
            None
        }
        Confirm::Bundle(text) => {
            let file = m.home.join("bundle.txt");
            if let Err(e) = fs::write(&file, text) {
                return failed(format!("could not write the bundle file: {e}"));
            }
            args.extend(["--bundle".into(), file.display().to_string()]);
            Some(yes_answers())
        }
    };
    match answers {
        Some(answers) => terminal::on_terminal(m, &args, &[], &answers, true),
        None => {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            murk(m, &refs)
        }
    }
}

/// A command that could not be run.
fn failed(stderr: String) -> Ran {
    Ran {
        ok: false,
        code: None,
        stdout: String::new(),
        stderr,
    }
}

/// `murk circle authorize <bundle> --name <name>`.
pub fn authorize(m: &Machine, bundle: &str, name: &str, confirm: &Confirm) -> Ran {
    let args = vec![
        "circle".into(),
        "authorize".into(),
        bundle.into(),
        "--name".into(),
        name.into(),
    ];
    with_confirm(m, args, confirm)
}

/// `murk circle authorize` of anything that is not a bundle (an X25519 key,
/// an ssh key, `github:USER`, a plugin recipient, a bare `age1pq1…`).
pub fn authorize_key(m: &Machine, key: &str) -> Ran {
    murk(m, &["circle", "authorize", key, "--name", "other", "--yes"])
}

/// Options of a revoke.
#[derive(Clone, Debug, Default)]
pub struct Revoke {
    pub delete_groups: Vec<String>,
    pub allow_orphan: bool,
}

/// `murk circle revoke <who> --yes`.
pub fn revoke(m: &Machine, who: &str, opts: &Revoke) -> Ran {
    murk_env(
        m,
        &revoke_args(who, opts)
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        &[],
    )
}

fn revoke_args(who: &str, opts: &Revoke) -> Vec<String> {
    let mut args: Vec<String> = vec!["circle".into(), "revoke".into(), who.into(), "--yes".into()];
    for g in &opts.delete_groups {
        args.push("--delete-groups".into());
        args.push(g.clone());
    }
    if opts.allow_orphan {
        args.push("--allow-orphan".into());
    }
    args
}

/// A revoke stopped by the stop hook after `at`.
pub fn revoke_stopped(m: &Machine, who: &str, at: StopAt) -> Ran {
    let args = revoke_args(who, &Revoke::default());
    murk_env(
        m,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        &[(STOP_VAR, &at.name())],
    )
}

/// `murk args` on `m` with the stop hook set to `at`: any command that
/// writes the trust file (a load, `murk trust`, a recovery, a keyed merge,
/// `--unverify`, `--re-add`, a grant revoke) stopped at one of its points.
pub fn murk_stopped(m: &Machine, args: &[&str], at: StopAt) -> Ran {
    murk_env(m, args, &[(STOP_VAR, &at.name())])
}

/// Make `file` immutable (or writable again) with the platform's own flag:
/// `chflags uchg` on macOS, `chattr +i` elsewhere. The flag stops a rename
/// over the file and leaves it readable. Returns whether it worked;
/// `chattr` needs privilege.
fn set_immutable(file: &Path, on: bool) -> bool {
    let (tool, flag) = if cfg!(target_os = "macos") {
        ("chflags", if on { "uchg" } else { "nouchg" })
    } else {
        ("chattr", if on { "+i" } else { "-i" })
    };
    std::process::Command::new(tool)
        .arg(flag)
        .arg(file)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Whether [`authorize_failing_rename`] can make a vault rename fail here:
/// the build has the stop hook (`test-hooks`), or the platform's immutable
/// flag works on a file (without privilege, `chattr` does not).
pub fn rename_can_fail() -> bool {
    if cfg!(feature = "test-hooks") {
        return true;
    }
    let Ok(dir) = tempfile::tempdir() else {
        return false;
    };
    let probe = dir.path().join("probe");
    if fs::write(&probe, b"").is_err() {
        return false;
    }
    let works = set_immutable(&probe, true);
    if works {
        set_immutable(&probe, false);
    }
    works
}

/// `murk circle authorize <bundle> --name <name> --yes` whose vault rename
/// fails. The vault file is made immutable, so murk stages its new file and
/// the rename over the vault fails. Where the flag cannot be set (no
/// privilege for `chattr`), the stop hook ends the save just before its
/// rename ([`StopAt::BeforeRename`]), which leaves the same files, and the
/// staged file is removed so a later `git add -A` does not pick it up.
/// Returns what the command did and how it was made to fail.
pub fn authorize_failing_rename(
    m: &Machine,
    bundle: &str,
    name: &str,
) -> Result<(Ran, &'static str), String> {
    let file = m.dir.join(".murk");
    let args = ["circle", "authorize", bundle, "--name", name, "--yes"];
    if set_immutable(&file, true) {
        let ran = murk(m, &args);
        if !set_immutable(&file, false) {
            return Err(format!("could not make {} writable again", file.display()));
        }
        return Ok((ran, "an immutable vault file"));
    }
    if !cfg!(feature = "test-hooks") {
        return Err(
            "this build has no stop hook and the vault file cannot be made immutable here, so the rename cannot be made to fail (see rename_can_fail)".into(),
        );
    }
    let ran = murk_env(m, &args, &[(STOP_VAR, &StopAt::BeforeRename.name())]);
    if let Ok(dir) = fs::read_dir(&m.dir) {
        for entry in dir.flatten() {
            if entry.file_name().to_string_lossy().starts_with(".tmp") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    Ok((ran, "a stop before the rename"))
}

/// `murk merge-driver -- <base> <ours> <theirs> .murk` run by hand on `m`
/// with `env`, over the three file contents: what git runs for a merge, with
/// an environment git cannot pass (`MURK_TRUSTED_SIGNERS`, say). Returns the
/// command and the file the driver left as the result.
pub fn merge_driver(
    m: &Machine,
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
    env: &[(&str, &str)],
) -> Result<(Ran, Vec<u8>), String> {
    merge_driver_os(m, base, ours, theirs, &os_env(env))
}

/// [`merge_driver`] with values that need not be valid text.
pub fn merge_driver_os(
    m: &Machine,
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
    env: &[(&str, &std::ffi::OsStr)],
) -> Result<(Ran, Vec<u8>), String> {
    let path = |name: &str| m.home.join(format!("merge-{name}.murk"));
    for (name, bytes) in [("base", base), ("ours", ours), ("theirs", theirs)] {
        fs::write(path(name), bytes).map_err(|e| e.to_string())?;
    }
    let (b, o, t) = (
        path("base").display().to_string(),
        path("ours").display().to_string(),
        path("theirs").display().to_string(),
    );
    let ran = murk_env_os(m, &["merge-driver", "--", &b, &o, &t, ".murk"], env);
    let merged = fs::read(path("ours")).map_err(|e| e.to_string())?;
    Ok((ran, merged))
}

pub fn group_create(m: &Machine, g: &str) -> Ran {
    murk(m, &["group", "create", g])
}

/// `murk group add <g> --member <who>`, with the out-of-band check answered
/// as `confirm`.
pub fn group_add(m: &Machine, g: &str, who: &str, confirm: &Confirm) -> Ran {
    let args = vec![
        "group".into(),
        "add".into(),
        g.into(),
        "--member".into(),
        who.into(),
    ];
    with_confirm(m, args, confirm)
}

pub fn group_rm_member(m: &Machine, g: &str, who: &str) -> Ran {
    murk(m, &["group", "rm", g, "--member", who])
}

/// `murk group confirm <g>`.
pub fn group_confirm(m: &Machine, g: &str, confirm: &Confirm) -> Ran {
    with_confirm(m, vec!["group".into(), "confirm".into(), g.into()], confirm)
}

/// `murk describe <key> <text>`: a save that changes only a schema entry.
pub fn describe(m: &Machine, key: &str, text: &str) -> Ran {
    murk(m, &["describe", key, text])
}

/// `murk add <key>` with `value` on stdin, to `group` (`me`, a group name,
/// or `None` to keep the tier).
pub fn add(m: &Machine, key: &str, value: &str, group: Option<&str>) -> Ran {
    let mut args = vec!["add", key];
    if let Some(g) = group {
        args.extend(["--group", g]);
    }
    murk_in(m, &args, value)
}

pub fn rm(m: &Machine, key: &str) -> Ran {
    murk(m, &["rm", key])
}

/// `murk agent grant` writing the grant's key file to `out`.
pub fn grant(m: &Machine, name: &str, only: &[&str], out: &Path, renew: bool) -> Ran {
    let out_s = out.display().to_string();
    let mut args = vec!["agent", "grant", "--name", name, "--out", &out_s, "--force"];
    for k in only {
        args.extend(["--only", k]);
    }
    if renew {
        args.push("--renew");
    }
    murk(m, &args)
}

pub fn grant_revoke(m: &Machine, name: &str) -> Ran {
    murk(m, &["agent", "revoke", name])
}

/// A load as a grant: `murk export --json` with the grant's key file.
pub fn grant_load(m: &Machine, key_file: &Path) -> Ran {
    let mut cmd = murk_bin(&m.home);
    cmd.current_dir(&m.dir)
        .env("MURK_KEY_FILE", key_file)
        .args(["export", "--json"]);
    run(cmd, None)
}

/// A keyed load on `m`: `murk export --json`.
pub fn load(m: &Machine) -> Ran {
    murk(m, &["export", "--json"])
}

/// A load under `MURK_TRUSTED_SIGNERS` (pair entries).
pub fn load_trusting(m: &Machine, entries: &[String]) -> Ran {
    murk_env(
        m,
        &["export", "--json"],
        &[("MURK_TRUSTED_SIGNERS", &entries.join(","))],
    )
}

/// `murk verify --signature-only` with no key, trusting `entries`.
pub fn verify_signature_only(m: &Machine, entries: &[String]) -> Ran {
    murk_keyless(
        m,
        &["verify", "--signature-only"],
        &[("MURK_TRUSTED_SIGNERS", &entries.join(","))],
    )
}

pub fn trust(m: &Machine) -> Ran {
    murk(m, &["trust", "--yes"])
}

pub fn trust_re_add(m: &Machine, who: &str) -> Ran {
    murk(m, &["trust", "--yes", "--re-add", who])
}

/// `murk diff <rev>`.
pub fn diff(m: &Machine, rev: &str) -> Ran {
    murk(m, &["diff", rev])
}

/// `murk verify` with the machine's key.
pub fn verify(m: &Machine) -> Ran {
    murk(m, &["verify"])
}

// ── Salvage, rotated values, verified pairs ──

/// How a salvage (or `murk add --salvaged-from`) attributes the signer.
#[derive(Clone, Debug)]
pub enum Evidence {
    /// A pair this machine verified; no flag.
    Verified,
    /// `--pair <recipient fp> <signer fp>`, typed.
    Pair(Fp, Fp),
    /// `--bundle FILE`; the interactive comparison is answered on stdin
    /// (`true` yes, `false` no).
    Bundle(String, bool),
    /// `--unattributed`.
    Unattributed,
}

fn evidence_args(m: &Machine, e: &Evidence) -> Result<Vec<String>, String> {
    Ok(match e {
        Evidence::Verified => Vec::new(),
        Evidence::Pair(r, s) => vec!["--pair".into(), r.to_string(), s.to_string()],
        Evidence::Bundle(text, _) => {
            let file = m.home.join("salvage-bundle.txt");
            fs::write(&file, text).map_err(|e| e.to_string())?;
            vec!["--bundle".into(), file.display().to_string()]
        }
        Evidence::Unattributed => vec!["--unattributed".into()],
    })
}

/// `murk salvage REV` with `evidence` and no terminal, `prefix` (normally
/// the first 12 characters of the resolved commit) piped on stdin, which
/// never answers it: salvage refuses here (SPEC.md line 1376). `json` adds
/// `--json`; `vault` adds `--vault`.
pub fn salvage_no_terminal(
    m: &Machine,
    rev: &str,
    evidence: &Evidence,
    prefix: &str,
    json: bool,
    vault: Option<&str>,
) -> Ran {
    let mut args: Vec<String> = vec!["salvage".into(), rev.into()];
    if let Some(v) = vault {
        args.extend(["--vault".into(), v.into()]);
    }
    if json {
        args.push("--json".into());
    }
    match evidence_args(m, evidence) {
        Ok(extra) => args.extend(extra),
        Err(e) => return failed(e),
    }
    let mut stdin = String::new();
    if let Evidence::Bundle(_, yes) = evidence {
        stdin.push_str(if *yes { "y\n" } else { "n\n" });
    }
    stdin.push_str(prefix);
    stdin.push('\n');
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    murk_in(m, &refs, &stdin)
}

/// `murk add KEY --salvaged-from COMMIT --group GROUP` with `value` on stdin
/// and `evidence`; `vault` adds `--vault`.
pub fn add_salvaged(
    m: &Machine,
    key: &str,
    value: &str,
    commit: &str,
    group: Option<&str>,
    evidence: &Evidence,
    vault: Option<&str>,
) -> Ran {
    let mut args: Vec<String> = vec![
        "add".into(),
        key.into(),
        "--salvaged-from".into(),
        commit.into(),
    ];
    if let Some(v) = vault {
        args.extend(["--vault".into(), v.into()]);
    }
    if let Some(g) = group {
        args.extend(["--group".into(), g.into()]);
    }
    match evidence_args(m, evidence) {
        Ok(extra) => args.extend(extra),
        Err(e) => return failed(e),
    }
    let mut stdin = String::new();
    if let Evidence::Bundle(_, yes) = evidence {
        stdin.push_str(if *yes { "y\n" } else { "n\n" });
    }
    stdin.push_str(value);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    murk_in(m, &refs, &stdin)
}

/// `murk add KEY --rotated` with `value` on stdin.
pub fn add_rotated(m: &Machine, key: &str, value: &str) -> Ran {
    murk_in(m, &["add", key, "--rotated"], value)
}

/// `murk rotate KEY` with `value` on stdin.
pub fn rotate(m: &Machine, key: &str, value: &str) -> Ran {
    murk_in(m, &["rotate", key], value)
}

/// `murk doctor`.
pub fn doctor(m: &Machine) -> Ran {
    murk(m, &["doctor"])
}

/// `murk trust --unverify <recipient fp>` with no terminal, `yes` piped:
/// refused, since piped stdin never answers a verification question.
pub fn trust_unverify_no_terminal(m: &Machine, recipient: &Fp, yes: bool) -> Ran {
    murk_in(
        m,
        &["trust", "--unverify", &recipient.to_string()],
        if yes { "y\n" } else { "n\n" },
    )
}

/// `murk trust` with no terminal, both answers piped. As in 3.0, only a
/// terminal answers the trust question, so with no terminal it takes
/// `--yes` (SPEC.md, Terminals: "`murk trust`'s trust question itself reads
/// its answer as in 3.0"); the piped answers are there to show that nothing
/// reads them: the verification question is not asked.
pub fn trust_no_terminal(m: &Machine, verify: bool) -> Ran {
    murk_in(
        m,
        &["trust", "--yes"],
        if verify { "y\ny\n" } else { "y\nn\n" },
    )
}

/// `murk salvage REV` on a terminal, where its questions are asked: the
/// bundle comparison (when `evidence` is a bundle) and then `prefix` typed
/// at the commit-prefix question. With `json`, stdout is the command's and
/// stderr the screen.
pub fn salvage(
    m: &Machine,
    rev: &str,
    evidence: &Evidence,
    prefix: &str,
    json: bool,
    vault: Option<&str>,
) -> Ran {
    terminal::salvage_tty(m, rev, evidence, prefix, json, vault, &[])
}

/// `murk trust --unverify <recipient fp>` on a terminal, the shown pair
/// answered `yes` or not.
pub fn trust_unverify(m: &Machine, recipient: &Fp, yes: bool) -> Ran {
    terminal::trust_unverify_tty(m, &recipient.to_string(), yes)
}

/// `murk trust` on a terminal: the trust question answered yes, then the
/// verification question answered `verify`. stdout is the command's,
/// stderr the screen.
pub fn trust_interactive(m: &Machine, verify: bool) -> Ran {
    let args = vec!["trust".to_string()];
    let answers = ["y", if verify { "y" } else { "n" }].map(String::from);
    terminal::on_terminal(m, &args, &[], &answers, true)
}

/// `murk trust --re-add K…` on a terminal: the trust question answered yes,
/// then the verification question answered no. stdout is the command's,
/// stderr the screen.
pub fn trust_re_add_interactive(m: &Machine, keys: &[&str]) -> Ran {
    let mut args = vec!["trust".to_string()];
    for k in keys {
        args.push("--re-add".to_string());
        args.push((*k).to_string());
    }
    let answers = ["y", "n"].map(String::from);
    terminal::on_terminal(m, &args, &[], &answers, true)
}

/// `murk trust` at a terminal where the vault is at a new place for an id
/// this machine already knows: it answers the place decision "same", then
/// accepts the review and declines verification.
pub fn trust_interactive_same_place(m: &Machine) -> Ran {
    let args = vec!["trust".to_string()];
    let answers = ["same", "y", "n"].map(String::from);
    terminal::on_terminal(m, &args, &[], &answers, true)
}

/// `murk trust --yes --shares-identity-with OTHER`.
pub fn trust_shares_identity_with(m: &Machine, other: &str) -> Ran {
    murk(m, &["trust", "--yes", "--shares-identity-with", other])
}

// ── Trust files ──

/// The directory of `m`'s pins.
pub fn pin_dir(m: &Machine) -> PathBuf {
    m.home.join(".config").join("murk").join("signer-pins")
}

/// Every file in `m`'s home directory and its checkout, `.git` included,
/// with its bytes: what "writes nothing" is checked against.
pub fn every_file(m: &Machine) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for root in [&m.home, &m.dir] {
        for e in walkdir::WalkDir::new(root).into_iter().flatten() {
            if e.file_type().is_file()
                && let Ok(bytes) = std::fs::read(e.path())
            {
                out.insert(e.path().to_path_buf(), bytes);
            }
        }
    }
    out
}

/// The paths where `after` differs from `before`.
pub fn changed_files(
    before: &std::collections::BTreeMap<PathBuf, Vec<u8>>,
    after: &std::collections::BTreeMap<PathBuf, Vec<u8>>,
) -> Vec<PathBuf> {
    before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `m`'s pin, sidecar and 4.0 record files, by name, with their bytes.
pub fn trust_files(m: &Machine) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    if let Ok(dir) = fs::read_dir(pin_dir(m)) {
        for e in dir.flatten() {
            let path = e.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            if name.ends_with(".json")
                && let Ok(bytes) = fs::read(&path)
            {
                out.insert(name, bytes);
            }
        }
    }
    out
}

/// The pin file of `m`'s vault (the one `.json` that is none of the files
/// next to it).
pub fn pin_file(m: &Machine) -> Option<PathBuf> {
    let mut pins: Vec<PathBuf> = fs::read_dir(pin_dir(m))
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| trust_file_kind(n) == "pin" && n.ends_with(".json"))
        })
        .collect();
    (pins.len() == 1).then(|| pins.remove(0))
}

/// The trust file of `m`'s vault `.murk`: `pq-<vault id>.json` in the pin
/// directory, one for each vault id (SPEC.md rule 7). Falls back to the
/// one `pq-*.json` file of the pin directory when the vault file is gone.
pub fn pq_file(m: &Machine) -> Option<PathBuf> {
    let id = vault_id_at(&m.dir.join(".murk")).or_else(|| {
        let mut ids: Vec<String> = fs::read_dir(pin_dir(m))
            .ok()?
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_prefix("pq-")?
                    .strip_suffix(".json")
                    .map(str::to_string)
            })
            .collect();
        (ids.len() == 1).then(|| ids.remove(0))
    })?;
    pq_file_of(m, &id)
}

/// `pq-<id>.json` in `m`'s pin directory, when `id` names files (32
/// lowercase hex).
pub fn pq_file_of(m: &Machine, id: &str) -> Option<PathBuf> {
    let ok = id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    ok.then(|| pin_dir(m).join(format!("pq-{id}.json")))
}

/// `pq-<id>.witness` in `m`'s pin directory: the loss witness.
pub fn witness_file_of(m: &Machine, id: &str) -> Option<PathBuf> {
    pq_file_of(m, id).map(|p| p.with_extension("witness"))
}

/// The vault id in the header of the vault file at `path`.
pub fn vault_id_at(path: &Path) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    v["vault_id"].as_str().map(str::to_string)
}

/// The kept bytes of a trust file `murk trust` replaced in a recovery:
/// `pq-<vault id>.json.bad-<unix time>` (SPEC.md rule 7, Recovery).
pub fn bad_files(m: &Machine) -> Vec<PathBuf> {
    fs::read_dir(pin_dir(m))
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("pq-") && n.contains(".json.bad-"))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// One pair as the trust file records it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PairRecord {
    pub recipient: String,
    pub signer: String,
    /// Confirmed independently on this machine (`added_by` is null).
    pub independent: bool,
    /// The adder this machine holds the pair on the word of.
    pub added_by: Option<String>,
    /// A person compared the full pair out of band on this machine (SPEC.md,
    /// Salvaging, Verified pairs).
    pub verified: bool,
}

/// One accepted epoch (SPEC.md rule 5).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EpochRecord {
    /// `shared` or `group:<name>`.
    pub audience: String,
    pub epoch: String,
    pub members_hash: String,
    /// The key commitment, empty when the recording machine did not open
    /// the key.
    pub key_hash: String,
    /// Whether it is the audience's current epoch.
    pub current: bool,
    /// Whether a recording on a branch whose mark held it moved the mark to
    /// another epoch of the audience (rule 10, V7).
    pub replaced: bool,
}

/// What the one 4.0 trust file `<hash>.pq.json` holds (SPEC.md, Encodings,
/// "The 4.0 trust file"), read by the strict grammar
/// ([`super::strict::check_pq_file`]). Only the fields the rows read are
/// kept here; the grammar checks every field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqRecords {
    pub vault_id: String,
    pub kind: String,
    pub pairs: Vec<PairRecord>,
    /// The keys of the removal records (one per key, rule 10).
    pub removed: Vec<String>,
    /// Each removal record's generation, by key.
    pub removed_at: std::collections::BTreeMap<String, u64>,
    /// The keys of rule 12's pending removals.
    pub pending_removals: Vec<String>,
    /// Removals from a group (rule 10, Removal from a group), committed and
    /// pending, as (group, key).
    pub group_removals: Vec<(String, String)>,
    pub pending_group_removals: Vec<(String, String)>,
    pub epochs: Vec<EpochRecord>,
    /// The overall mark.
    pub generation: u64,
    /// The mark of each branch.
    pub branches: std::collections::BTreeMap<String, u64>,
    pub ever_trusted: Vec<String>,
    /// Deleted groups and their members.
    pub deleted_groups: std::collections::BTreeMap<String, Vec<String>>,
    /// Re-admitted grant ids, by grant recipient fingerprint.
    pub readmitted_grants: std::collections::BTreeMap<String, Vec<String>>,
}

impl PqRecords {
    /// The records, or why the file is refused.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        super::strict::check_pq_file(bytes)?;
        let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let s = |x: &serde_json::Value| x.as_str().unwrap_or_default().to_string();
        let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
        let strings = |x: &serde_json::Value| -> Vec<String> {
            x.as_array()
                .map(|a| a.iter().map(s).collect())
                .unwrap_or_default()
        };
        let map_of_lists = |k: &str| -> std::collections::BTreeMap<String, Vec<String>> {
            v[k].as_object()
                .map(|o| o.iter().map(|(k, x)| (k.clone(), strings(x))).collect())
                .unwrap_or_default()
        };
        Ok(Self {
            vault_id: s(&v["vault_id"]),
            kind: s(&v["kind"]),
            pairs: list("pairs")
                .iter()
                .map(|p| PairRecord {
                    recipient: s(&p["recipient"]),
                    signer: s(&p["signer"]),
                    independent: p["added_by"].is_null(),
                    added_by: p["added_by"].as_str().map(str::to_string),
                    verified: p["verified"].as_bool().unwrap_or(false),
                })
                .collect(),
            removed: list("removed").iter().map(|r| s(&r["key"])).collect(),
            removed_at: list("removed")
                .iter()
                .map(|r| (s(&r["key"]), r["at"].as_u64().unwrap_or(0)))
                .collect(),
            pending_removals: list("pending_removals")
                .iter()
                .map(|r| s(&r["key"]))
                .collect(),
            group_removals: list("group_removals")
                .iter()
                .map(|r| (s(&r["group"]), s(&r["key"])))
                .collect(),
            pending_group_removals: list("pending_group_removals")
                .iter()
                .map(|r| (s(&r["group"]), s(&r["key"])))
                .collect(),
            epochs: list("epochs")
                .iter()
                .map(|e| EpochRecord {
                    audience: s(&e["audience"]),
                    epoch: s(&e["epoch"]),
                    members_hash: s(&e["members_sha256"]),
                    key_hash: s(&e["key_sha256"]),
                    current: e["current"].as_bool().unwrap_or(false),
                    replaced: e["replaced"].as_bool().unwrap_or(false),
                })
                .collect(),
            generation: v["generation"].as_u64().unwrap_or(0),
            branches: v["branches"]
                .as_object()
                .map(|o| {
                    o.iter()
                        .map(|(k, x)| (k.clone(), x.as_u64().unwrap_or(0)))
                        .collect()
                })
                .unwrap_or_default(),
            ever_trusted: strings(&v["ever_trusted"]),
            deleted_groups: map_of_lists("deleted_groups"),
            readmitted_grants: map_of_lists("readmitted_grants"),
        })
    }

    /// The pair this machine holds for `recipient`.
    pub fn pair_of(&self, recipient: &str) -> Option<&PairRecord> {
        self.pairs.iter().find(|p| p.recipient == recipient)
    }

    /// Whether `key` counts as removed from `group` here, committed or
    /// pending.
    pub fn counts_group_removed(&self, group: &str, key: &str) -> bool {
        self.group_removals
            .iter()
            .chain(&self.pending_group_removals)
            .any(|(g, k)| g == group && k == key)
    }

    /// Whether `key` is removed here: a removal record or a pending removal,
    /// which every read counts as committed (rule 12).
    pub fn counts_removed(&self, key: &str) -> bool {
        self.removed
            .iter()
            .chain(&self.pending_removals)
            .any(|k| k == key)
    }
}

/// `m`'s trust file, when it exists and reads by the grammar.
pub fn pq_records(m: &Machine) -> Option<PqRecords> {
    pq_records_checked(m)?.ok()
}

/// `m`'s trust file: `None` without the file, else the records or why the
/// strict grammar refuses them.
pub fn pq_records_checked(m: &Machine) -> Option<Result<PqRecords, String>> {
    let bytes = fs::read(pq_file(m)?).ok()?;
    Some(PqRecords::parse(&bytes))
}

/// The 3.0 pin as a 4.0 marker (SPEC.md rule 7, The pin): its `vault_id` and
/// `ever_trusted`, when that holds recipient fingerprints (`SHA256:…`).
pub fn pin_marker(m: &Machine) -> Option<(String, Vec<String>)> {
    let pin = pin_json(m)?;
    let ever: Vec<String> = pin["ever_trusted"]
        .as_array()?
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    ever.iter().any(|k| k.starts_with("SHA256:")).then(|| {
        (
            pin["vault_id"].as_str().unwrap_or_default().to_string(),
            ever,
        )
    })
}

/// `m`'s pin as JSON.
pub fn pin_json(m: &Machine) -> Option<serde_json::Value> {
    serde_json::from_slice(&fs::read(pin_file(m)?).ok()?).ok()
}

/// A snapshot of the trust files, by name (see [`trust_files`]).
pub type TrustFiles = std::collections::BTreeMap<String, Vec<u8>>;

/// Which trust file `name` is: `pin`, `sidecar` (3.x only), `pq` (the
/// 4.0 trust file `pq-<id>.json`), `witness` or `lineage` (the 4.0 loss
/// witness and lineage cache).
pub fn trust_file_kind(name: &str) -> &'static str {
    if name.starts_with("pq-") && name.ends_with(".json") {
        "pq"
    } else if name.starts_with("pq-") && name.ends_with(".witness") {
        "witness"
    } else if name.starts_with("pq-") && name.ends_with(".lineage") {
        "lineage"
    } else if name.ends_with(".lineage.json") {
        "sidecar"
    } else {
        "pin"
    }
}

/// Whether `value`, a list of recipient fingerprints or a map keyed by them,
/// names `fp`.
fn names(value: &serde_json::Value, fp: &str) -> bool {
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .any(|x| x.as_str() == Some(fp) || x["key"].as_str() == Some(fp)),
        serde_json::Value::Object(map) => map.contains_key(fp),
        _ => false,
    }
}

/// `m`'s trust file as JSON, when it parses.
pub fn pq_json(m: &Machine) -> Option<serde_json::Value> {
    serde_json::from_slice(&fs::read(pq_file(m)?).ok()?).ok()
}

/// Whether field `field` (`trusted`, `removed`, …) of `m`'s trust records
/// names `fp`: the 4.0 trust file when there is one (every 4.0 fact is
/// there, rule 7), else the 3.x pin.
pub fn pin_names(m: &Machine, field: &str, fp: &str) -> bool {
    match pq_json(m) {
        Some(records) => names(&records[field], fp),
        None => pin_json(m).is_some_and(|pin| names(&pin[field], fp)),
    }
}

/// `m`'s sidecar, `<hash>.lineage.json`, next to the pin (3.x only).
pub fn sidecar_json(m: &Machine) -> Option<serde_json::Value> {
    let path = murk_cli::pins::sidecar_path(&pin_file(m)?);
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

/// Whether `m`'s trust records hold `group` among `deleted_groups`: the 4.0
/// trust file when there is one, else the 3.x pin or sidecar.
pub fn deleted_group_held(m: &Machine, group: &str) -> bool {
    let holds = |v: serde_json::Value| v["deleted_groups"].get(group).is_some();
    match pq_json(m) {
        Some(records) => holds(records),
        None => pin_json(m).is_some_and(holds) || sidecar_json(m).is_some_and(holds),
    }
}

/// Whether the trust file holds a pending removal of `fp` (SPEC.md rule
/// 12, step 1).
pub fn pending_removal(m: &Machine, fp: &str) -> bool {
    pq_records(m).is_some_and(|r| r.pending_removals.iter().any(|k| k == fp))
}

/// The fields of a murk 0.15.x pin (`murk_cli::pins::TrustPin` before 4.0).
/// A 0.15 component reads its pin into that type, so it drops every field it
/// does not know (a format major added for 4.0, say) when it writes it back.
const PIN_FIELDS_0_15: [&str; 17] = [
    "v",
    "vault_id",
    "generation",
    "branches",
    "ever_trusted",
    "trusted",
    "grants",
    "groups",
    "signers",
    "added_by",
    "removed",
    "removed_on",
    "removed_at_commit",
    "head",
    "branch_heads",
    "accepted_pre_upgrade",
    "was_signed",
];

/// What murk 0.15.x does to a pin it accepts a 3.x vault with, sharing this
/// `HOME`: it keeps only the fields its pin type knows and writes the pin
/// back with a changed mark. It never opens `<hash>.pq.json`.
pub fn rewrite_pin_as_0_15(m: &Machine) -> Result<(), String> {
    let path = pin_file(m).ok_or("no pin to rewrite")?;
    let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut pin: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("the pin is not JSON: {e}"))?;
    let fields = pin.as_object_mut().ok_or("the pin is not a JSON object")?;
    fields.retain(|name, _| PIN_FIELDS_0_15.contains(&name.as_str()));
    fields.insert("v".into(), murk_cli::pins::PIN_VERSION.into());
    let branches = fields
        .entry("branches")
        .or_insert_with(|| serde_json::json!({}));
    if let Some(b) = branches.as_object_mut() {
        b.insert("old".into(), 1.into());
    }
    let text = serde_json::to_string_pretty(&pin).map_err(|e| e.to_string())?;
    fs::write(&path, text).map_err(|e| e.to_string())
}
