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
//! | trust | `murk trust --yes [--re-add X]`, where X is a name or a full recipient fingerprint, a revoked grant's included | 1169 |
//! | CI | `MURK_TRUSTED_SIGNERS` holding pair entries `pq SHA256:… SHA256:…`, comma-separated | 1180 |
//! | signature check | `murk verify --signature-only` | 1199 |
//! | loads | `murk export --json`; a history load is a load on a detached HEAD, or `murk diff REV` | 3.0 |
//! | merges | git with the murk driver configured per clone, or `murk merge-driver -- O A B .murk` run by hand | 3.0 |
//! | trust files | next to the pin and its sidecar: `<hash>.pq.json` (pairs, epochs; [`PqRecords`]) and `<hash>.kind.json` (kind, pending removals; [`KindRecord`]), both read by the strict grammar | 1137-1162, 1259-1270 |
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

/// The bundle line prefix `murk init --pq` prints.
pub const BUNDLE_LINE: &str = "murk-bundle-pq1 ";
/// The environment variable of the stop hook.
pub const STOP_VAR: &str = "MURK_TEST_STOP_AFTER";
/// The exit status of a save the stop hook stopped.
pub const STOP_STATUS: i32 = 86;

/// The publish points of a save (SPEC.md lines 1184-1188). The stop hook
/// stops the save right after the named step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopAt {
    /// Step 1: the pending removal is in `<hash>.kind.json`.
    PendingRemoval,
    /// Step 2: the vault file was renamed into place.
    Rename,
    /// Step 3, first write: pairs and epochs in `<hash>.pq.json`.
    PqJson,
    /// Step 3, second write: the removal in the sidecar.
    Sidecar,
    /// Step 3, third write: the pin.
    Pin,
    /// Step 4: `<hash>.kind.json` written again without the pending removal.
    PendingCleared,
    /// Just before the rename, with the new file staged: a save whose rename
    /// did not happen (SPEC.md line 1409).
    BeforeRename,
}

impl StopAt {
    /// The points of rule 12, in order (SPEC.md lines 1407-1415, without
    /// `before-rename`, which a rule-12 row does not stop at).
    pub const ALL: [Self; 6] = [
        Self::PendingRemoval,
        Self::Rename,
        Self::PqJson,
        Self::Sidecar,
        Self::Pin,
        Self::PendingCleared,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::PendingRemoval => "pending-removal",
            Self::Rename => "rename",
            Self::PqJson => "pq-json",
            Self::Sidecar => "sidecar",
            Self::Pin => "pin",
            Self::PendingCleared => "pending-cleared",
            Self::BeforeRename => "before-rename",
        }
    }
}

/// How a command that checks a pair out of band is answered.
#[derive(Clone, Debug)]
pub enum Confirm {
    /// The interactive check, answered yes on stdin for every pair shown.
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
    let mut cmd = m.murk();
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    run(cmd, None)
}

/// `murk init --pq`: make or reuse the machine's post-quantum key and, in a
/// directory with no vault, make a 4.0 vault. Prints the key's bundle.
pub fn init_pq(m: &Machine) -> Ran {
    murk_in(m, &["init", "--pq"], &format!("{}\n", m.name))
}

/// The answers to the interactive check: yes for every pair it shows.
fn yes_answers() -> String {
    "y\n".repeat(16)
}

fn with_confirm(m: &Machine, mut args: Vec<String>, confirm: &Confirm) -> Ran {
    let stdin = match confirm {
        Confirm::Interactive => Some(yes_answers()),
        Confirm::Decline => Some("n\n".to_string()),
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
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match stdin {
        Some(input) => murk_in(m, &refs, &input),
        None => murk(m, &refs),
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
        &[(STOP_VAR, at.name())],
    )
}

/// An authorize stopped by the stop hook after `at` (for an unpublished
/// authorize: [`StopAt::PendingRemoval`] is never reached, so the rename is
/// the only point that matters).
pub fn authorize_stopped(m: &Machine, bundle: &str, name: &str, at: StopAt) -> Ran {
    murk_env(
        m,
        &["circle", "authorize", bundle, "--name", name, "--yes"],
        &[(STOP_VAR, at.name())],
    )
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
    let ran = murk_env(m, &args, &[(STOP_VAR, StopAt::BeforeRename.name())]);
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
    let path = |name: &str| m.home.join(format!("merge-{name}.murk"));
    for (name, bytes) in [("base", base), ("ours", ours), ("theirs", theirs)] {
        fs::write(path(name), bytes).map_err(|e| e.to_string())?;
    }
    let (b, o, t) = (
        path("base").display().to_string(),
        path("ours").display().to_string(),
        path("theirs").display().to_string(),
    );
    let ran = murk_env(m, &["merge-driver", "--", &b, &o, &t, ".murk"], env);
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

// ── Trust files ──

/// The directory of `m`'s pins.
pub fn pin_dir(m: &Machine) -> PathBuf {
    m.home.join(".config").join("murk").join("signer-pins")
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

/// `<hash>.pq.json` next to the pin (SPEC.md lines 1137-1153).
pub fn pq_file(m: &Machine) -> Option<PathBuf> {
    pin_file(m).map(|p| p.with_extension("pq.json"))
}

/// `<hash>.kind.json` next to the pin (SPEC.md lines 1155-1162).
pub fn kind_file(m: &Machine) -> Option<PathBuf> {
    pin_file(m).map(|p| p.with_extension("kind.json"))
}

/// The files `murk trust` moved a `<hash>.pq.json` aside to
/// (`<hash>.pq.json.quarantined-<unix time>`, SPEC.md rule 7).
pub fn quarantined_pq_files(m: &Machine) -> Vec<PathBuf> {
    fs::read_dir(pin_dir(m))
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.contains(".pq.json.quarantined-"))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// One pair as `<hash>.pq.json` records it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PairRecord {
    pub recipient: String,
    pub signer: String,
    /// Confirmed independently on this machine (`added_by` is null).
    pub independent: bool,
    /// The adder this machine holds the pair on the word of.
    pub added_by: Option<String>,
}

/// One accepted epoch (SPEC.md rule 5 and line 1135).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EpochRecord {
    /// `shared` or `group:<name>`.
    pub audience: String,
    pub epoch: String,
    pub members_hash: String,
}

/// What `<hash>.pq.json` holds (SPEC.md lines 1137-1153), read by the
/// strict grammar ([`super::strict::check_pq_file`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqRecords {
    pub vault_id: String,
    pub kind: String,
    pub pairs: Vec<PairRecord>,
    pub removed: Vec<String>,
    pub epochs: Vec<EpochRecord>,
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
                })
                .collect(),
            removed: list("removed").iter().map(s).collect(),
            epochs: list("epochs")
                .iter()
                .map(|e| EpochRecord {
                    audience: s(&e["audience"]),
                    epoch: s(&e["epoch"]),
                    members_hash: s(&e["members_sha256"]),
                })
                .collect(),
            readmitted_grants: v["readmitted_grants"]
                .as_object()
                .map(|o| {
                    o.iter()
                        .map(|(k, ids)| {
                            let ids = ids.as_array().cloned().unwrap_or_default();
                            (k.clone(), ids.iter().map(s).collect())
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// The signer fingerprint this machine holds for `recipient`.
    pub fn pair_of(&self, recipient: &str) -> Option<&PairRecord> {
        self.pairs.iter().find(|p| p.recipient == recipient)
    }
}

/// What `<hash>.kind.json` holds (SPEC.md lines 1155-1162), read by the
/// strict grammar ([`super::strict::check_kind_file`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KindRecord {
    pub vault_id: String,
    /// `"4.0"` or `"3"`.
    pub kind: String,
    /// The keys (recipient fingerprints) of rule 12's pending removals.
    pub pending_removals: Vec<String>,
}

impl KindRecord {
    /// The record, or why the file is refused.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        super::strict::check_kind_file(bytes)?;
        let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let s = |x: &serde_json::Value| x.as_str().unwrap_or_default().to_string();
        Ok(Self {
            vault_id: s(&v["vault_id"]),
            kind: s(&v["kind"]),
            pending_removals: v["pending_removals"]
                .as_array()
                .map(|l| l.iter().map(|r| s(&r["key"])).collect())
                .unwrap_or_default(),
        })
    }
}

/// `m`'s 4.0 records, when the file exists and reads by the grammar.
pub fn pq_records(m: &Machine) -> Option<PqRecords> {
    pq_records_checked(m)?.ok()
}

/// `m`'s 4.0 records: `None` without the file, else the records or why the
/// strict grammar refuses them.
pub fn pq_records_checked(m: &Machine) -> Option<Result<PqRecords, String>> {
    let bytes = fs::read(pq_file(m)?).ok()?;
    Some(PqRecords::parse(&bytes))
}

/// `m`'s kind record: `None` without the file, else the record or why the
/// strict grammar refuses it.
pub fn kind_record(m: &Machine) -> Option<Result<KindRecord, String>> {
    let bytes = fs::read(kind_file(m)?).ok()?;
    Some(KindRecord::parse(&bytes))
}

/// `m`'s pin as JSON.
pub fn pin_json(m: &Machine) -> Option<serde_json::Value> {
    serde_json::from_slice(&fs::read(pin_file(m)?).ok()?).ok()
}

/// A snapshot of the trust files, by name (see [`trust_files`]).
pub type TrustFiles = std::collections::BTreeMap<String, Vec<u8>>;

/// Which trust file `name` is: `pin`, `sidecar`, `pq` or `kind`.
pub fn trust_file_kind(name: &str) -> &'static str {
    if name.ends_with(".pq.json") {
        "pq"
    } else if name.ends_with(".kind.json") {
        "kind"
    } else if name.ends_with(".lineage.json") {
        "sidecar"
    } else {
        "pin"
    }
}

/// The bytes of trust file `which` (`pin`, `sidecar` or `pq`) in a snapshot.
pub fn trust_file<'a>(files: &'a TrustFiles, which: &str) -> Option<&'a Vec<u8>> {
    files
        .iter()
        .find(|(name, _)| trust_file_kind(name) == which)
        .map(|(_, bytes)| bytes)
}

/// Whether trust file `which` differs between two snapshots.
pub fn trust_file_changed(before: &TrustFiles, after: &TrustFiles, which: &str) -> bool {
    trust_file(before, which) != trust_file(after, which)
}

/// Whether `value`, a list of recipient fingerprints or a map keyed by them,
/// names `fp`.
fn names(value: &serde_json::Value, fp: &str) -> bool {
    match value {
        serde_json::Value::Array(items) => items.iter().any(|x| x.as_str() == Some(fp)),
        serde_json::Value::Object(map) => map.contains_key(fp),
        _ => false,
    }
}

/// Whether field `field` of `m`'s pin (`trusted`, `removed`) names `fp`.
pub fn pin_names(m: &Machine, field: &str, fp: &str) -> bool {
    pin_json(m).is_some_and(|pin| names(&pin[field], fp))
}

/// `m`'s sidecar, `<hash>.lineage.json`, next to the pin.
pub fn sidecar_json(m: &Machine) -> Option<serde_json::Value> {
    let path = murk_cli::pins::sidecar_path(&pin_file(m)?);
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

/// Whether the sidecar's `removals` hold `fp` (SPEC.md line 1187).
pub fn sidecar_removed(m: &Machine, fp: &str) -> bool {
    sidecar_json(m).is_some_and(|side| names(&side["removals"], fp))
}

/// Whether `m`'s trust records hold `group` among `deleted_groups`. SPEC.md
/// line 1181 keeps the record with the sidecar; the pin is read too, so a
/// row follows whichever the implementation picks.
pub fn deleted_group_held(m: &Machine, group: &str) -> bool {
    let holds = |v: serde_json::Value| v["deleted_groups"].get(group).is_some();
    pin_json(m).is_some_and(holds) || sidecar_json(m).is_some_and(holds)
}

/// Whether `<hash>.kind.json` holds a pending removal of `fp` (SPEC.md rule
/// 12, step 1).
pub fn pending_removal(m: &Machine, fp: &str) -> bool {
    kind_record(m)
        .and_then(Result::ok)
        .is_some_and(|r| r.pending_removals.iter().any(|k| k == fp))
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
