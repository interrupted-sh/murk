// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about salvaging a
//! revision from before a revoke: **Salvage** (line 1471), **Verified pairs**
//! (1472), **Salvage attribution and review** (1473), **Owed rotations after
//! salvage** (1474) and **Diff after a revoke** (1475). The behaviour is
//! specified in "Salvaging a revision from before a revoke" (lines
//! 1366-1422) and in "Merges in a 4.0 vault" (1323-1365).
//!
//! Roles used throughout: **alice** is the operator and her machine is the one
//! under test; **bob** is the member alice removes (the removed key `R` of
//! SPEC.md); **carol** and **dave** are further members. The people's keys are
//! derived from their names, so a failure replays with the same
//! fingerprints. Every scene is built through the CLI ([`super::driver`],
//! [`super::world`]); a revision no honest murk would write (a signer that
//! contradicts a pair, a value full of terminal escapes, a signer nobody
//! recorded) is built on the test side with [`super::forge::Build`] and
//! committed on a branch of alice's clone. Every merge scene has the same
//! control ([`control_merge`]): once the branches have diverged, merging the
//! stale branch is clean before alice revokes bob. Today every row stops at
//! `murk init --pq` and reports that it did not reach its decisive step.
//!
//! # CLI surface to move into driver.rs
//!
//! **The terminal.** SPEC.md says salvage asks for the first 12 characters of
//! the commit "on the terminal", has "no `--yes`", and "with no terminal it
//! refuses, so it never exports unattended" (also with `--json`);
//! `murk trust --unverify` "asks, on a terminal only". [`driver::salvage`] and
//! [`driver::trust_unverify`] pipe stdin, so they model exactly the
//! no-terminal refusal. A row that needs salvage to run uses
//! [`salvage_tty`] or [`trust_unverify_tty`], which run murk on a real
//! pseudo-terminal ([`run_on_pty`]): murk is the session leader of a new
//! terminal, the answers are typed on it once murk has stopped printing, and
//! the output is what the terminal showed (with `--json`, stdout is a file, so
//! the JSON is exact and the banner and the question are the terminal's
//! stderr). **No test hook is assumed and none is added to the SPEC**: a hook
//! that skips the terminal check would be a hole an agent could use, and the
//! rows then test the real check. The pseudo-terminal is `NO_COLOR` and
//! `TERM=dumb`, so the banner carries no colour codes of its own.
//!
//! **Output the rows read.** SPEC.md fixes the banner lines (`Identity:`,
//! `Content:`, `Time:`, `Signer:`), the owed-rotation mark text and the
//! replay command, and says each value prints on "one line each". The rows
//! assume the mark sits on its value's own line, that a value line names the
//! key, and that the printed `murk add` command is a line of its own that a
//! POSIX shell can run with `murk` as a function ([`run_sh`]).
//!
//! **Other helpers here:** [`run_plain`] (a command with extra environment and
//! stdin), [`at_vault`] (a command with `--vault P`), [`group_bundle_yes`]
//! (`group confirm|add --bundle FILE --yes`), [`sh_quote`].

use std::fs;
use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::process::Child;
use std::process::{Command, Stdio};

use super::driver::{self, Confirm, Evidence, PairRecord, Ran, Revoke, TrustFiles};
use super::forge::{self, Build};
use super::json::Json;
use super::keys::{self, Member, SigningKey};
use super::oracles;
use super::vault4::{Aud, Vault4};
use super::world::World;
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check};

// ── CLI surface to move into driver.rs ──

/// `text` in POSIX single quotes (`'` as `'\''`): how salvage quotes every
/// argument of the command it prints (SPEC.md line 1413).
fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// A command that never ran.
fn broken(why: impl Into<String>) -> Ran {
    Ran {
        ok: false,
        code: None,
        stdout: String::new(),
        stderr: why.into(),
    }
}

/// `base`'s working directory and environment (including the variables
/// removed) carried onto `cmd`.
fn carry_env(base: &assert_cmd::Command, cmd: &mut Command) {
    if let Some(dir) = base.get_current_dir() {
        cmd.current_dir(dir);
    }
    for (key, value) in base.get_envs() {
        match value {
            Some(value) => cmd.env(key, value),
            None => cmd.env_remove(key),
        };
    }
}

/// The murk of `m`, as a standard command with `env` set on top.
fn std_command(m: &Machine, env: &[(&str, &str)]) -> Command {
    let base = m.murk();
    let mut cmd = Command::new(base.get_program());
    carry_env(&base, &mut cmd);
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd
}

/// `murk args` on `m` with `env` and `stdin`: no terminal anywhere.
fn run_plain(m: &Machine, args: &[String], env: &[(&str, &str)], stdin: &str) -> Ran {
    let mut cmd = m.murk();
    cmd.args(args);
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.write_stdin(stdin.to_string());
    match cmd.output() {
        Ok(out) => Ran::of(&out),
        Err(e) => broken(format!("could not run murk: {e}")),
    }
}

/// `args` with `--vault vault` on `m`, `stdin` piped.
fn at_vault(m: &Machine, vault: &str, args: &[&str], stdin: &str) -> Ran {
    let mut all: Vec<String> = args.iter().map(ToString::to_string).collect();
    all.extend(["--vault".to_string(), vault.to_string()]);
    run_plain(m, &all, &[], stdin)
}

/// `script` in `sh` on `m` (its directory and environment), with a shell
/// function `murk` that runs the murk under test: how a user pastes the
/// command salvage prints.
fn run_sh(m: &Machine, script: &str, stdin: &str) -> Ran {
    let base = m.murk();
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(format!("murk() {{ \"$MURK_BIN\" \"$@\"; }}\n{script}"));
    carry_env(&base, &mut cmd);
    cmd.env("MURK_BIN", base.get_program());
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => return broken(format!("could not run sh: {e}")),
    };
    if let Some(mut pipe) = child.stdin.take() {
        let _ = pipe.write_all(stdin.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) => Ran::of(&out),
        Err(e) => broken(format!("could not wait for sh: {e}")),
    }
}

/// Run `cmd` as the session leader of a new pseudo-terminal that is its
/// stdin and stderr (and its stdout, unless `stdout_to` names a file), type
/// each of `answers` as a line once the command has stopped printing, and
/// return what it did. Everything the terminal showed is `stdout` (or
/// `stderr`, when stdout went to the file), line ends normalised.
#[cfg(unix)]
fn run_on_pty(mut cmd: Command, answers: &[String], stdout_to: Option<&Path>) -> Ran {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    let (mut master_fd, mut slave_fd): (libc::c_int, libc::c_int) = (-1, -1);
    // SAFETY: openpty fills in both descriptors on success; the name,
    // termios and window size arguments may be null.
    let opened = unsafe {
        libc::openpty(
            &raw mut master_fd,
            &raw mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if opened != 0 {
        return broken("openpty failed");
    }
    // SAFETY: both descriptors are new and owned only here.
    let (master, slave) = unsafe {
        (
            OwnedFd::from_raw_fd(master_fd),
            OwnedFd::from_raw_fd(slave_fd),
        )
    };
    // No echo: what is typed stays out of the output.
    // SAFETY: plain termios calls on a live descriptor and a live struct.
    unsafe {
        let mut term: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(slave.as_raw_fd(), &raw mut term) == 0 {
            term.c_lflag &= !(libc::ECHO | libc::ECHOCTL);
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &raw const term);
        }
    }
    let spawned = spawn_on_pty(&mut cmd, &slave, stdout_to);
    // The parent's copies of the slave must go, or the master never sees
    // the hang-up when the command exits.
    drop(cmd);
    drop(slave);
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => return broken(format!("could not start the command: {e}")),
    };

    let fd = master.as_raw_fd();
    let start = Instant::now();
    let mut last = start;
    let mut shown: Vec<u8> = Vec::new();
    let mut typed = 0;
    loop {
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll and read on a live descriptor into a live buffer.
        let ready = unsafe { libc::poll(&raw mut poll, 1, 100) };
        if ready > 0 {
            let mut buf = [0u8; 4096];
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            shown.extend_from_slice(&buf[..n as usize]);
            last = Instant::now();
        } else if typed < answers.len()
            && (!shown.is_empty() || start.elapsed() > Duration::from_secs(5))
            && last.elapsed() >= Duration::from_millis(250)
        {
            let line = format!("{}\n", answers[typed]);
            // SAFETY: write from a live buffer to the live master.
            unsafe { libc::write(fd, line.as_ptr().cast(), line.len()) };
            typed += 1;
            last = Instant::now();
        }
        if start.elapsed() > Duration::from_secs(180) {
            let _ = child.kill();
            break;
        }
    }
    drop(master);
    let status = match child.wait() {
        Ok(status) => status,
        Err(e) => return broken(format!("could not wait for the command: {e}")),
    };
    let screen = String::from_utf8_lossy(&shown)
        .replace("\r\n", "\n")
        .replace('\r', "");
    match stdout_to {
        Some(file) => Ran {
            ok: status.success(),
            code: status.code(),
            stdout: fs::read_to_string(file).unwrap_or_default(),
            stderr: screen,
        },
        None => Ran {
            ok: status.success(),
            code: status.code(),
            stdout: screen,
            stderr: String::new(),
        },
    }
}

#[cfg(unix)]
fn spawn_on_pty(
    cmd: &mut Command,
    slave: &std::os::fd::OwnedFd,
    stdout_to: Option<&Path>,
) -> std::io::Result<Child> {
    use std::os::unix::process::CommandExt;

    cmd.stdin(Stdio::from(slave.try_clone()?));
    cmd.stderr(Stdio::from(slave.try_clone()?));
    match stdout_to {
        Some(path) => cmd.stdout(Stdio::from(fs::File::create(path)?)),
        None => cmd.stdout(Stdio::from(slave.try_clone()?)),
    };
    // SAFETY: only async-signal-safe calls run between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
}

#[cfg(not(unix))]
fn run_on_pty(_cmd: Command, _answers: &[String], _stdout_to: Option<&Path>) -> Ran {
    broken("this platform has no pseudo-terminal")
}

/// murk with `args` and `env` on `m` on a terminal, typing `answers`.
fn on_terminal(
    m: &Machine,
    args: &[String],
    env: &[(&str, &str)],
    answers: &[String],
    json: bool,
) -> Ran {
    let mut cmd = std_command(m, env);
    cmd.args(args).env("NO_COLOR", "1").env("TERM", "dumb");
    let file = m.home.join("terminal-stdout.json");
    run_on_pty(cmd, answers, json.then_some(file.as_path()))
}

/// The flags of `ev` on a salvage or `murk add --salvaged-from` command
/// (the bundle is written to a file in `m`'s home).
fn evidence_flags(m: &Machine, ev: &Evidence) -> Result<Vec<String>, String> {
    Ok(match ev {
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

/// `murk salvage REV` on a terminal: `ev`, then `prefix` typed at the review
/// question (after the answer to the bundle comparison when there is one).
/// `env` is extra environment; `vault` and `json` as in [`driver::salvage`].
fn salvage_tty(
    m: &Machine,
    rev: &str,
    ev: &Evidence,
    prefix: &str,
    json: bool,
    vault: Option<&str>,
    env: &[(&str, &str)],
) -> Ran {
    let mut args: Vec<String> = vec!["salvage".into(), rev.into()];
    if let Some(v) = vault {
        args.extend(["--vault".into(), v.into()]);
    }
    if json {
        args.push("--json".into());
    }
    match evidence_flags(m, ev) {
        Ok(flags) => args.extend(flags),
        Err(e) => return broken(e),
    }
    let mut answers = Vec::new();
    if let Evidence::Bundle(_, yes) = ev {
        answers.push(if *yes { "y" } else { "n" }.to_string());
    }
    answers.push(prefix.to_string());
    on_terminal(m, &args, env, &answers, json)
}

/// `murk trust --unverify <recipient fp>` on a terminal, answering the
/// shown pair `yes` or not.
fn trust_unverify_tty(m: &Machine, recipient: &str, yes: bool) -> Ran {
    let args: Vec<String> = ["trust", "--unverify", recipient]
        .iter()
        .map(ToString::to_string)
        .collect();
    on_terminal(
        m,
        &args,
        &[],
        &[if yes { "y" } else { "n" }.to_string()],
        false,
    )
}

/// `murk group confirm|add G [--member WHO] --bundle FILE --yes`: the bundle
/// with `--yes`, which leaves the pair unverified (SPEC.md line 1472).
fn group_bundle_yes(
    m: &Machine,
    verb: &str,
    group: &str,
    member: Option<&str>,
    bundle: &str,
) -> Ran {
    let file = m.home.join("group-bundle.txt");
    if let Err(e) = fs::write(&file, bundle) {
        return broken(format!("could not write the bundle file: {e}"));
    }
    let mut args: Vec<String> = vec!["group".into(), verb.into(), group.into()];
    if let Some(who) = member {
        args.extend(["--member".into(), who.into()]);
    }
    args.extend([
        "--bundle".into(),
        file.display().to_string(),
        "--yes".into(),
    ]);
    run_plain(m, &args, &[], "")
}

// ── What a salvage or a diff printed ──

/// Everything a command printed.
fn text(ran: &Ran) -> String {
    format!("{}\n{}", ran.stdout, ran.stderr)
}

fn lines(ran: &Ran) -> Vec<String> {
    text(ran).lines().map(str::to_string).collect()
}

/// The mark of a value that owes a rotation (SPEC.md line 1413).
const MARK: &str = "Rotate it at its source";
/// The message of a vault whose trust file is lost (SPEC.md rule 7).
const LOSS: &str = "are missing or cannot be read";
/// The refusal of a short id or a ref (SPEC.md line 1415).
const FULL_COMMIT: &str = "needs the full commit id";
/// The refusal for a group the current vault lacks (SPEC.md line 1413).
const NO_GROUP: &str = "no longer exists here";
/// The refusal of a value salvage did not mark (SPEC.md line 1415).
const NOT_MARKED: &str = "not one murk salvage marked";
/// The warning of a plain add after a recorded removal (SPEC.md line 1415).
const PLAIN_ADD_WARNING: &str = "recorded a removal from this vault";
/// The refusal of a revision that contradicts a verified pair (line 1380).
const CONTRADICTION: &str = "this machine verified";
/// Rule 3 against a verified pair (line 1386).
const TWO_RECIPIENTS: &str = "One signing key never speaks for two recipients";
/// The identity line of a revision nobody can attribute (line 1388).
const UNKNOWN_IDENTITY: &str = "anyone with push access could have written this revision";
/// The label of the header diff (SPEC.md line 1292).
const BELIEVED: &str = "believed, not verified";

/// Whether `word` is a whole word of what `ran` printed (case-insensitive): a
/// short name that a long key string could contain by chance is not.
fn says_word(ran: &Ran, word: &str) -> bool {
    text(ran)
        .split(|c: char| !c.is_alphanumeric())
        .any(|token| token.eq_ignore_ascii_case(word))
}

/// The line that shows `key`'s value: the first line that names it and is
/// not a printed command.
fn value_line(ran: &Ran, key: &str) -> Option<String> {
    lines(ran)
        .into_iter()
        .find(|l| l.contains(key) && !l.contains("murk add"))
}

/// Whether the value line of `key` carries the owed-rotation mark.
fn marked(ran: &Ran, key: &str) -> bool {
    value_line(ran, key).is_some_and(|l| l.to_lowercase().contains(&MARK.to_lowercase()))
}

/// The `murk add` command printed for `key`, as one line.
fn replay_line(ran: &Ran, key: &str) -> Option<String> {
    lines(ran)
        .into_iter()
        .find(|l| l.contains("--salvaged-from") && l.contains(key))
        .and_then(|l| l.find("murk add").map(|i| l[i..].to_string()))
}

fn json_of(ran: &Ran) -> Option<serde_json::Value> {
    serde_json::from_str(ran.stdout.trim()).ok()
}

/// Whether some string in `v` is exactly `want`.
fn json_has_string(v: &serde_json::Value, want: &str) -> bool {
    match v {
        serde_json::Value::String(s) => s == want,
        serde_json::Value::Array(a) => a.iter().any(|x| json_has_string(x, want)),
        serde_json::Value::Object(o) => o.values().any(|x| json_has_string(x, want)),
        _ => false,
    }
}

/// The `"replay"` argv arrays in `v`.
fn replays(v: &serde_json::Value, out: &mut Vec<Vec<String>>) {
    match v {
        serde_json::Value::Object(o) => {
            for (k, x) in o {
                if k == "replay"
                    && let Some(a) = x.as_array()
                {
                    out.push(
                        a.iter()
                            .filter_map(|s| s.as_str().map(String::from))
                            .collect(),
                    );
                }
                replays(x, out);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| replays(x, out)),
        _ => {}
    }
}

/// The argv `--json` gives as the replay of `key`.
fn replay_argv(ran: &Ran, key: &str) -> Option<Vec<String>> {
    let mut all = Vec::new();
    replays(&json_of(ran)?, &mut all);
    all.into_iter()
        .find(|argv| argv.get(2).map(String::as_str) == Some(key))
}

// ── Shared pieces ──

/// A recipient fingerprint as a trust file and a vault write it.
fn rfp(who: &Member) -> String {
    who.recipient_fp().to_string()
}

fn sfp(who: &Member) -> String {
    who.signer_fp().to_string()
}

/// The pair `m` records for `who`.
fn pair_for(m: &Machine, who: &Member) -> Option<PairRecord> {
    driver::pq_records(m)?.pair_of(&rfp(who)).cloned()
}

/// Whether `m` holds `who`'s pair as verified.
fn verified(m: &Machine, who: &Member) -> bool {
    pair_for(m, who).is_some_and(|r| r.verified)
}

/// The full commit id `rev` names on `m`.
fn full_commit(w: &World, m: &str, rev: &str) -> Result<String, String> {
    w.git(m, &["rev-parse", &format!("{rev}^{{commit}}")])
}

/// What salvage must leave alone (SPEC.md lines 1419-1421): the vault bytes,
/// the pin and the trust file, and git (HEAD, every ref, the work tree and
/// the number of objects).
struct Frozen {
    vault: Vec<u8>,
    files: TrustFiles,
    git: String,
}

fn freeze(w: &World, m: &str) -> Result<Frozen, String> {
    let mut git = String::new();
    for args in [
        &["rev-parse", "HEAD"][..],
        &["for-each-ref"][..],
        &["status", "--porcelain"][..],
        &["count-objects", "-v"][..],
    ] {
        git.push_str(&w.git(m, args)?);
        git.push('\n');
    }
    Ok(Frozen {
        vault: w.m(m).vault(),
        files: driver::trust_files(w.m(m)),
        git,
    })
}

/// The target that nothing was written since `before`.
fn same(p: &mut Probe, what: &str, w: &World, m: &str, before: &Frozen) -> Result<(), String> {
    let now = freeze(w, m)?;
    p.target(
        now.vault == before.vault,
        format!("{what} leaves the vault bytes as they were"),
    );
    let moved = oracles::p9_unchanged(&before.files, &now.files, what);
    p.target(
        moved.is_empty(),
        format!("{what} leaves the pin and the trust file byte for byte unchanged: {moved:?}"),
    );
    p.target(
        now.git == before.git,
        format!("{what} leaves git as it was (HEAD, refs, work tree, object count)"),
    );
    Ok(())
}

/// What a salvage must come to: accepted or refused, with `says` in its
/// output.
#[derive(Clone, Copy)]
struct Expect<'a> {
    ok: bool,
    says: &'a [&'a str],
}

fn accepted<'a>(says: &'a [&'a str]) -> Expect<'a> {
    Expect { ok: true, says }
}

fn refusal<'a>(says: &'a [&'a str]) -> Expect<'a> {
    Expect { ok: false, says }
}

/// A salvage of `rev` on alice's machine on a terminal with the right
/// prefix, not judged: a control.
fn try_salvage(w: &World, rev: &str, ev: &Evidence) -> Result<Ran, String> {
    try_salvage_on(w, "alice", rev, ev)
}

/// One salvage of `rev` on machine `m` on a terminal with the right prefix,
/// judged by `expect`, and nothing written. Returns what it printed.
fn attempt(
    p: &mut Probe,
    w: &World,
    m: &str,
    what: &str,
    rev: &str,
    ev: &Evidence,
    expect: Expect,
) -> Result<Ran, String> {
    let before = freeze(w, m)?;
    let ran = try_salvage_on(w, m, rev, ev)?;
    p.note(format!("{what}: {}", ran.summary()));
    p.target(
        ran.ok == expect.ok,
        format!(
            "{what} is {}",
            if expect.ok { "accepted" } else { "refused" }
        ),
    );
    for fragment in expect.says {
        p.target(ran.says(fragment), format!("{what} says `{fragment}`"));
    }
    same(p, what, w, m, &before)?;
    Ok(ran)
}

fn try_salvage_on(w: &World, m: &str, rev: &str, ev: &Evidence) -> Result<Ran, String> {
    let commit = full_commit(w, m, rev)?;
    Ok(salvage_tty(
        w.m(m),
        rev,
        ev,
        &commit[..12],
        false,
        None,
        &[],
    ))
}

/// The target that a refused salvage printed none of `values`.
fn shows_none(p: &mut Probe, what: &str, ran: &Ran, values: &[&str]) {
    for value in values {
        p.target(
            !ran.says(value),
            format!("{what} shows no value (not `{value}`)"),
        );
    }
}

/// What a salvage must recover, and how the value is then added again.
struct Recovery<'a> {
    rev: &'a str,
    evidence: Evidence,
    key: &'a str,
    value: &'a str,
    group: &'a str,
    owed: bool,
}

/// Salvage `r.rev` on alice's machine and add `r.key` again with the command
/// salvage offers: the value ends up on the current branch (SPEC.md line
/// 1471), with `revoked_at` exactly when salvage marked it. Returns what
/// salvage printed.
fn recover(p: &mut Probe, w: &World, r: &Recovery) -> Result<Ran, String> {
    let alice = w.m("alice");
    let commit = full_commit(w, "alice", r.rev)?;
    let ran = attempt(
        p,
        w,
        "alice",
        &format!("salvage of {}", r.rev),
        r.rev,
        &r.evidence,
        accepted(&[r.value]),
    )?;
    p.target(
        marked(&ran, r.key) == r.owed,
        format!("salvage marks {} owed rotation: {}", r.key, r.owed),
    );
    let added = driver::add_salvaged(
        alice,
        r.key,
        r.value,
        &commit,
        Some(r.group),
        &r.evidence,
        Some(".murk"),
    );
    p.note(format!(
        "add --salvaged-from {}: {}",
        r.key,
        added.summary()
    ));
    p.target(
        added.ok,
        format!(
            "`murk add {} --salvaged-from` puts the value on the current branch",
            r.key
        ),
    );
    let v = w.vault("alice")?;
    p.target(
        v.revoked_at(r.key).is_some() == r.owed,
        format!(
            "the entry of {} carries revoked_at exactly when salvage marked it",
            r.key
        ),
    );
    p.target(
        driver::load(alice).values().get(r.key).map(String::as_str) == Some(r.value),
        format!(
            "{} loads with the salvaged value on the current branch",
            r.key
        ),
    );
    Ok(ran)
}

/// The remote branch `branch` fetched and made a local branch of machine `m`.
fn track(w: &World, m: &str, branch: &str) -> Result<(), String> {
    w.fetch(m)?;
    w.git(m, &["branch", "-f", branch, &format!("origin/{branch}")])
        .map(|_| ())
}

/// A revision file of the vault `id`, listing `members`, signed by `signer`
/// with their own key, numbered below any live vault: what a stale branch
/// holds. `f` adds the values and groups.
fn revision_with_id(
    id: [u8; 16],
    members: &[Member],
    signer: &Member,
    f: impl FnOnce(Build) -> Build,
) -> Vault4 {
    let mut build = Build::new(members);
    build.vault_id = id;
    build.generation = 2;
    f(build).file(signer)
}

/// [`revision_with_id`] for the vault of alice's working tree.
fn revision(
    w: &World,
    members: &[Member],
    signer: &Member,
    f: impl FnOnce(Build) -> Build,
) -> Result<Vault4, String> {
    let id = w.vault("alice")?.vault_id().ok_or("the vault has no id")?;
    Ok(revision_with_id(id, members, signer, f))
}

/// `v` signed as `claim`'s recipient under `key` (a key the forger holds),
/// with `claim`'s `bindings` entry pointing at it.
fn claim(v: &mut Vault4, claim: &Member, key: &SigningKey) {
    v.set_binding(&claim.recipient_fp(), &key.verifying_key());
    v.sign_with(&claim.recipient_fp(), key, keys::CTX_VAULT);
}

/// Commit `v` as the vault at `path` on a new branch `branch` of alice's
/// clone, cut from `main`, and return to `main`. Returns the commit id.
fn commit_revision_at(w: &World, branch: &str, path: &str, v: &Vault4) -> Result<String, String> {
    w.git("alice", &["checkout", "-q", "-B", branch, "main"])?;
    fs::write(w.m("alice").dir.join(path), v.bytes()).map_err(|e| e.to_string())?;
    if !w.commit("alice", &format!("revision {branch}"))? {
        return Err(format!("the revision {branch} changed nothing"));
    }
    let id = w.head("alice")?;
    w.git("alice", &["checkout", "-q", "main"])?;
    Ok(id)
}

fn commit_revision(w: &World, branch: &str, v: &Vault4) -> Result<String, String> {
    commit_revision_at(w, branch, ".murk", v)
}

/// What a merge must come to (SPEC.md, Merges in a 4.0 vault).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    /// Clean: the result does not list the removed key.
    Clean,
    /// A side or ancestor is refused: not clean, ours kept byte for byte.
    Refused,
    /// A named conflict: exit 1.
    Conflict,
}

/// One merge case of the salvage scenes: what is merged and what it must
/// come to.
struct Merge<'a> {
    what: &'a str,
    ours: &'a str,
    theirs: &'a str,
    want: Want,
    /// The removed key.
    removed: &'a Member,
    /// Names that must carry `revoked_at` in a clean result.
    carry: &'a [&'a str],
    /// What a conflict must name: one of each inner list.
    names: &'a [&'a [&'a str]],
}

/// `m.theirs` merged into `m.ours`, and `m.ours` into `m.theirs`, on alice's
/// machine as git does it through the murk driver (ours and theirs swapped,
/// SPEC.md line 1471). Each merge is undone afterwards and the machine is
/// back on `m.ours`.
fn merge_both(p: &mut Probe, w: &World, m: &Merge) -> Result<(), String> {
    let machine = w.m("alice");
    for (a, b) in [(m.ours, m.theirs), (m.theirs, m.ours)] {
        w.checkout("alice", a)?;
        let head = w.head("alice")?;
        let vault = machine.vault();
        let files = driver::trust_files(machine);
        let merged = w.merge("alice", b);
        let label = format!("{}, {b} merged into {a}", m.what);
        p.note(format!("{label}: {}", merged.git.summary()));
        match m.want {
            Want::Clean => {
                p.target(merged.clean(), format!("{label} is clean"));
                let v = Vault4::parse(&merged.file);
                p.target(
                    v.as_ref()
                        .is_ok_and(|v| !v.recipient_fps().contains(&rfp(m.removed))),
                    format!("{label}: the result does not list the removed key"),
                );
                for key in m.carry {
                    p.target(
                        v.as_ref().is_ok_and(|v| v.revoked_at(key).is_some()),
                        format!("{label}: {key} is re-sealed with revoked_at"),
                    );
                }
                p.target(
                    driver::load(machine).ok,
                    format!("{label}: the merged vault loads"),
                );
            }
            Want::Refused => {
                p.target(!merged.clean(), format!("{label} is refused"));
                p.target(
                    merged.file == vault,
                    format!("{label} leaves the working vault as ours, byte for byte"),
                );
            }
            Want::Conflict => {
                p.target(
                    !merged.git.ok && merged.conflicted,
                    format!("{label} is a conflict (exit 1)"),
                );
                for any in m.names {
                    p.target(
                        any.iter().any(|n| merged.git.says(n)),
                        format!("{label}: the conflict names one of {any:?}"),
                    );
                }
            }
        }
        let moved = oracles::p9_unchanged(&files, &driver::trust_files(machine), &label);
        p.target(
            moved.is_empty(),
            format!("{label} writes no pin: {moved:?}"),
        );
        w.reset_to("alice", &head)?;
    }
    w.checkout("alice", m.ours)
}

// ── Salvage (SPEC.md line 1471) ──

const STALE_SHARED: &str = "STALE_SHARED_VALUE";
const STALE_PRIVATE: &str = "STALE_BOB_PRIVATE";
const MAIN_VALUE: &str = "MAIN_ALICE_VALUE";
const SIDE_VALUE: &str = "SIDE_CAROL_VALUE";
const ANCESTOR_VALUE: &str = "ANCESTOR_BOB_VALUE";
const DIV_SHARED: &str = "DIV_SHARED_VALUE";
const DIV_PROD: &str = "DIV_PROD_VALUE";
const VALUES_NEW: &str = "VALUES_NEW_VALUE";
const GRANT: &str = "ci-runner";
const TOKEN: &str = "TOKEN_VALUE";
const BOB_PRIVATE: &str = "BOB_PRIVATE_VALUE";

/// The control of every scene: alice saves on `main`, so that `main` and the
/// stale branch `theirs` have diverged, and merging `theirs` into `main` is
/// clean before alice revokes bob, so the refusal after the revoke is the
/// revoke's doing. The merge is undone; the save stays.
fn control_merge(w: &World, theirs: &str) -> Result<(), String> {
    driver::add(w.m("alice"), MAIN_VALUE, "main-value", None)
        .need("alice saves on main, so the branches diverge")?;
    w.commit_push("alice", "main diverges")?;
    let head = w.head("alice")?;
    let merged = w.merge("alice", theirs);
    if !merged.clean() {
        return Err(format!(
            "control: {theirs} does not merge before the revoke: {}",
            merged.git.summary()
        ));
    }
    w.reset_to("alice", &head)
}

/// alice, bob and carol. bob saved `STALE_SHARED_VALUE` and a private value
/// on a branch `stale` that alice then did not take; alice revoked bob on
/// `main`. The tip of `stale` is signed by bob, and alice's machine recorded
/// his removal.
fn scene_signed_by_removed() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), "BASE_VALUE", "base", None).need("alice stores a value")?;
    w.commit_push("alice", "a base value")?;
    w.pull("bob")?;
    w.branch("bob", "stale")?;
    driver::add(w.m("bob"), STALE_SHARED, "from-bob", None)
        .need("bob saves a shared value on stale")?;
    driver::add(w.m("bob"), STALE_PRIVATE, "bobs-own", Some("me"))
        .need("bob saves a private value on stale")?;
    w.commit_push("bob", "stale: bob's values")?;
    track(&w, "alice", "stale")?;
    control_merge(&w, "stale")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// bob saved last, so the common ancestor of `main` and `side` is signed by
/// him. carol saved `SIDE_CAROL_VALUE` on `side`; alice revoked bob on `main`.
fn scene_ancestor() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    w.pull("bob")?;
    driver::add(w.m("bob"), ANCESTOR_VALUE, "anc", None).need("bob saves the ancestor")?;
    w.commit_push("bob", "bob saves the ancestor")?;
    for who in ["alice", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the ancestor"))?;
    }
    w.branch("carol", "side")?;
    driver::add(w.m("carol"), SIDE_VALUE, "from-carol", None).need("carol saves on side")?;
    w.commit_push("carol", "side: carol's value")?;
    track(&w, "alice", "side")?;
    control_merge(&w, "side")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// alice made `prod` with carol. A branch `div` of alice's (new shared and
/// prod values) diverged before bob, who is outside `prod`, ran
/// `circle revoke carol --delete-groups prod` on `main`. alice pulled that
/// revoke and accepted it with `murk trust`.
fn scene_group_deletion() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
    driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Interactive)
        .need("alice adds carol to prod")?;
    driver::add(w.m("alice"), "PROD_OLD_VALUE", "sk-old", Some("prod"))
        .need("alice stores a prod value")?;
    w.commit_push("alice", "prod with carol")?;
    for who in ["bob", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads prod"))?;
    }
    w.branch("alice", "div")?;
    driver::add(w.m("alice"), DIV_SHARED, "div-shared", None).need("alice saves a shared value")?;
    driver::add(w.m("alice"), DIV_PROD, "div-prod", Some("prod"))
        .need("alice saves a prod value")?;
    w.commit("alice", "div: new values")?;
    w.checkout("alice", "main")?;
    control_merge(&w, "div")?;
    w.pull("bob")?;
    let delete_prod = Revoke {
        delete_groups: vec!["prod".to_string()],
        allow_orphan: false,
    };
    driver::revoke(w.m("bob"), "carol", &delete_prod).need("bob revokes carol and deletes prod")?;
    w.commit_push("bob", "bob revokes carol and deletes prod")?;
    w.pull("alice")?;
    driver::trust(w.m("alice")).need("alice accepts the deletion with murk trust")?;
    driver::load(w.m("alice")).need("alice loads the accepted deletion")?;
    Ok(w)
}

/// alice authorized dave on a branch `stale` (and saved a value there) before
/// she revoked bob on `main`: the stale branch changed the member list.
fn scene_member_list() -> Result<World, String> {
    let mut w = World::team(&["alice", "bob", "carol"])?;
    w.machine("dave", "dave")?;
    let bundle = w.bundle_of("dave")?;
    w.branch("alice", "stale")?;
    driver::authorize(w.m("alice"), &bundle, "dave", &Confirm::Yes)
        .need("alice authorizes dave on stale")?;
    driver::add(w.m("alice"), STALE_SHARED, "stale-shared", None)
        .need("alice saves a value on stale")?;
    w.commit("alice", "stale: dave and a value")?;
    w.checkout("alice", "main")?;
    control_merge(&w, "stale")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// alice changed `BASE_VALUE` and added `VALUES_NEW_VALUE` on a branch
/// `values` and left the member list alone; she revoked bob on `main`.
fn scene_values_only() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), "BASE_VALUE", "base", None).need("alice stores a value")?;
    w.commit_push("alice", "a base value")?;
    w.branch("alice", "values")?;
    driver::add(w.m("alice"), "BASE_VALUE", "base-2", None).need("alice changes the value")?;
    driver::add(w.m("alice"), VALUES_NEW, "new-value", None).need("alice adds a value")?;
    w.commit("alice", "values: two changes")?;
    w.checkout("alice", "main")?;
    control_merge(&w, "values")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// bob issued the grant `ci-runner` for `TOKEN_VALUE` and holds a private
/// value. On a branch `stale` bob changed his private value and renewed the
/// grant (the record), and alice, on top of that, changed the token (the
/// grant's copy), so the tip is signed by alice. alice revoked bob on
/// `main`, which revokes the grant bob issued.
fn scene_private_and_grant() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), TOKEN, "token-0", None).need("alice stores the token")?;
    w.commit_push("alice", "a token")?;
    w.pull("bob")?;
    driver::grant(w.m("bob"), GRANT, &[TOKEN], &w.grant_file(GRANT), false)
        .need("bob issues a grant for the token")?;
    driver::add(w.m("bob"), BOB_PRIVATE, "bob-old", Some("me"))
        .need("bob stores a private value")?;
    w.commit_push("bob", "bob: a grant and a private value")?;
    for who in ["alice", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the grant"))?;
    }
    w.branch("bob", "stale")?;
    driver::add(w.m("bob"), BOB_PRIVATE, "bob-new", Some("me"))
        .need("bob changes his private value on stale")?;
    driver::grant(w.m("bob"), GRANT, &[TOKEN], &w.grant_file(GRANT), true)
        .need("bob renews the grant on stale")?;
    w.commit_push("bob", "stale: a private value and a renewed grant")?;
    w.branch("alice", "stale")?;
    w.pull("alice")?;
    driver::add(w.m("alice"), TOKEN, "token-1", None).need("alice changes the token on stale")?;
    w.commit("alice", "stale: a new token")?;
    w.checkout("alice", "main")?;
    control_merge(&w, "stale")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob and the grant bob issued")?;
    Ok(w)
}

/// bob's pair as alice's machine holds it, for evidence.
fn pair_evidence(who: &Member) -> Evidence {
    Evidence::Pair(who.recipient_fp(), who.signer_fp())
}

/// SPEC.md line 1471, **Salvage**: "For each case, in both merge directions,
/// the values end up recovered on a current branch through `murk salvage` and
/// `murk add`: a branch signed by the removed key `R` … a side signed by `R`
/// refused." Line 1368: "a branch or common ancestor signed by the removed
/// key".
///
/// bob saved a shared and a private value on a branch `stale`; alice revoked
/// him. The control is the same merge before the revoke, which is clean. The
/// decisive steps are the two merges (`stale` into `main`, `main` into
/// `stale`), each refused with ours left byte for byte; then salvage of
/// `stale` with bob's pair typed, which shows the shared value (marked owed
/// rotation, bob could read it) and never bob's private value, and `murk add
/// KEY --salvaged-from` puts it on `main` with `revoked_at`.
///
/// Mutant: let a keyed merge accept a side whose signer is recorded as
/// removed, or let salvage decrypt with a key other than the operator's.
#[test]
fn row_pq_t_salvage_signed_by_removed() {
    check("PQ-T-salvage:signed-by-removed", |p| {
        let w = scene_signed_by_removed()?;
        let alice = w.m("alice");
        let bob = w.key("bob");
        let tip = Vault4::parse(&alice.vault_at("stale"))?;
        p.require(
            tip.sig().is_some_and(|(s, _, _)| s == rfp(&bob)),
            "the tip of stale is signed by bob",
        )?;
        p.require(
            driver::pq_records(alice).is_some_and(|r| r.counts_removed(&rfp(&bob))),
            "alice's machine recorded bob's removal",
        )?;

        p.reached();
        merge_both(
            p,
            &w,
            &Merge {
                what: "a side signed by the removed key",
                ours: "main",
                theirs: "stale",
                want: Want::Refused,
                removed: &bob,
                carry: &[],
                names: &[],
            },
        )?;
        let ran = recover(
            p,
            &w,
            &Recovery {
                rev: "stale",
                evidence: pair_evidence(&bob),
                key: STALE_SHARED,
                value: "from-bob",
                group: "everyone",
                owed: true,
            },
        )?;
        p.target(
            !ran.says("bobs-own"),
            "salvage never decrypts with another key: bob's private value is not shown",
        );
        Ok(())
    });
}

/// SPEC.md line 1471, "… a common ancestor signed by `R` …", and line 1350:
/// "an ancestor signed by it is not an authority, as in 3.0", so a side that
/// lists `R` is refused as an input.
///
/// bob saved last, so the common ancestor of `main` and carol's branch `side`
/// is signed by him; alice then revoked bob on `main`. The control is the same
/// merge before the revoke. The merges, in both directions, are refused with
/// ours kept; salvage of `side` (carol's pair typed: alice authorized her with
/// `--yes`, so it is not verified) and `murk add --salvaged-from` recover
/// carol's value on `main`, marked `revoked_at` (bob could read it on that
/// branch).
///
/// Mutant: treat an ancestor signed by a removed key as an authority for the
/// merge.
#[test]
fn row_pq_t_salvage_ancestor_signed_by_removed() {
    check("PQ-T-salvage:ancestor-signed-by-removed", |p| {
        let w = scene_ancestor()?;
        let (bob, carol) = (w.key("bob"), w.key("carol"));
        let base = w.git("alice", &["merge-base", "main", "side"])?;
        let ancestor = Vault4::parse(&w.m("alice").vault_at(&base))?;
        p.require(
            ancestor.sig().is_some_and(|(s, _, _)| s == rfp(&bob)),
            "the common ancestor is signed by bob",
        )?;
        let side = Vault4::parse(&w.m("alice").vault_at("side"))?;
        p.require(
            side.sig().is_some_and(|(s, _, _)| s == rfp(&carol)),
            "the side is signed by carol",
        )?;

        p.reached();
        merge_both(
            p,
            &w,
            &Merge {
                what: "a common ancestor signed by the removed key",
                ours: "main",
                theirs: "side",
                want: Want::Refused,
                removed: &bob,
                carry: &[],
                names: &[],
            },
        )?;
        recover(
            p,
            &w,
            &Recovery {
                rev: "side",
                evidence: pair_evidence(&carol),
                key: SIDE_VALUE,
                value: "from-carol",
                group: "everyone",
                owed: true,
            },
        )?;
        Ok(())
    });
}

/// SPEC.md line 1471, "… a diverged branch whose emergency group deletion
/// cannot be redone …", and rule 9 (line 1286): "A local `murk trust` does not
/// change a keyed merge's judgement against a common ancestor that still
/// holds the group, and a branch that diverged before the revoke no longer
/// loads on a machine that recorded it (rule 10). The resolution is
/// salvage."
///
/// bob, outside `prod`, revoked carol with `--delete-groups prod`; alice
/// accepted it with `murk trust`. Her branch `div` (a shared and a `prod`
/// value) diverged before. The merges, in both directions, are refused. Salvage
/// of `div` (her own key) shows both values marked (carol was in `prod`);
/// `murk add --salvaged-from` of the shared value works; of the `prod` value
/// it is refused, "group prod no longer exists here", until alice creates
/// `prod` again, and then it works.
///
/// Mutant: let a local `murk trust` of the deletion change a keyed merge's
/// judgement of the deletion against the ancestor, or skip the group check in
/// `murk add --salvaged-from`.
#[test]
fn row_pq_t_salvage_group_deletion() {
    check("PQ-T-salvage:group-deletion", |p| {
        let w = scene_group_deletion()?;
        let alice = w.m("alice");
        let carol = w.key("carol");
        p.require(
            driver::pq_records(alice).is_some_and(|r| r.counts_removed(&rfp(&carol))),
            "alice's machine recorded carol's removal",
        )?;
        p.require(
            driver::deleted_group_held(alice, "prod"),
            "alice's trust records hold prod as deleted",
        )?;
        let div = Vault4::parse(&alice.vault_at("div"))?;
        p.require(
            div.recipient_fps().contains(&rfp(&carol)),
            "div lists carol: it diverged before the revoke",
        )?;

        p.reached();
        merge_both(
            p,
            &w,
            &Merge {
                what: "a diverged branch whose emergency deletion cannot be redone",
                ours: "main",
                theirs: "div",
                want: Want::Refused,
                removed: &carol,
                carry: &[],
                names: &[],
            },
        )?;
        let ran = recover(
            p,
            &w,
            &Recovery {
                rev: "div",
                evidence: Evidence::Verified,
                key: DIV_SHARED,
                value: "div-shared",
                group: "everyone",
                owed: true,
            },
        )?;
        p.target(
            ran.says("div-prod") && marked(&ran, DIV_PROD),
            "salvage shows the prod value, marked: carol was in prod",
        );

        let commit = full_commit(&w, "alice", "div")?;
        let before = freeze(&w, "alice")?;
        let refused = driver::add_salvaged(
            alice,
            DIV_PROD,
            "div-prod",
            &commit,
            Some("prod"),
            &Evidence::Verified,
            Some(".murk"),
        );
        p.note(format!("add of the prod value: {}", refused.summary()));
        p.target(
            refused.refused() && refused.says(NO_GROUP),
            "the prod value is refused while prod does not exist, with the SPEC's message",
        );
        same(p, "the refused add", &w, "alice", &before)?;
        driver::group_create(alice, "prod").need("alice creates prod again")?;
        let added = driver::add_salvaged(
            alice,
            DIV_PROD,
            "div-prod",
            &commit,
            Some("prod"),
            &Evidence::Verified,
            Some(".murk"),
        );
        p.target(added.ok, "the prod value is added once prod exists");
        p.target(
            w.vault("alice")?.revoked_at(DIV_PROD).is_some(),
            "the prod value carries revoked_at",
        );
        Ok(())
    });
}

/// SPEC.md line 1471, "… a branch from before the revoke that also changed
/// the member list (a conflicted merge). Each merge outcome is the one …
/// Merges in a 4.0 vault states: … a named conflict otherwise", and line 1350:
/// "The merge is a conflict too when the stale branch also added or removed a
/// recipient".
///
/// alice authorized dave and saved a value on `stale`, then revoked bob on
/// `main`. Both merges are a conflict (exit 1). Salvage of `stale` (her own
/// key) and `murk add --salvaged-from` recover the value on `main`.
///
/// Mutant: merge a stale branch that added a recipient cleanly after a
/// revoke.
#[test]
fn row_pq_t_salvage_member_list() {
    check("PQ-T-salvage:member-list", |p| {
        let w = scene_member_list()?;
        let bob = w.key("bob");
        let stale = Vault4::parse(&w.m("alice").vault_at("stale"))?;
        p.require(
            stale.recipient_fps().contains(&rfp(&w.key("dave"))),
            "stale lists dave",
        )?;

        p.reached();
        merge_both(
            p,
            &w,
            &Merge {
                what: "a stale branch that changed the member list",
                ours: "main",
                theirs: "stale",
                want: Want::Conflict,
                removed: &bob,
                carry: &[],
                names: &[],
            },
        )?;
        recover(
            p,
            &w,
            &Recovery {
                rev: "stale",
                evidence: Evidence::Verified,
                key: STALE_SHARED,
                value: "stale-shared",
                group: "everyone",
                owed: true,
            },
        )?;
        Ok(())
    });
}

/// SPEC.md line 1471, "Each merge outcome is … clean when the stale branch did
/// not change the member list", and line 1350: "Merging a branch made before
/// a revoke with the branch that holds the revoke is therefore clean when the
/// stale branch did not change the member list itself … the result never
/// lists it", re-sealed values get `revoked_at`.
///
/// alice changed one value and added another on `values` and left the
/// members alone; she revoked bob on `main`. Both merges are clean, neither
/// result lists bob, both values carry `revoked_at`, and the merged vault
/// loads.
///
/// Mutant: refuse, or drop a value in, the merge of a branch made before a
/// revoke that changed values only.
#[test]
fn row_pq_t_salvage_values_only() {
    check("PQ-T-salvage:values-only", |p| {
        let w = scene_values_only()?;
        let bob = w.key("bob");
        p.reached();
        merge_both(
            p,
            &w,
            &Merge {
                what: "a stale branch that changed values only",
                ours: "main",
                theirs: "values",
                want: Want::Clean,
                removed: &bob,
                carry: &["BASE_VALUE", VALUES_NEW],
                names: &[],
            },
        )?;
        Ok(())
    });
}

/// SPEC.md line 1471, "The removed member's own private value and a revoked
/// grant's record changed on the stale side are named conflicts, never
/// dropped silently", and line 1350: "a private value of the removed key and a
/// grant record or copy for a grant the revoke revoked have no place in the
/// result: each is dropped from the file and named as a conflict".
///
/// On `stale`, bob changed his private value and renewed the grant he issued
/// (its record), and alice changed the token (the grant's copy) on top, so
/// the tip is alice's. alice revoked bob on `main`, which revokes the grant.
/// Both merges are a conflict that names the private value and the grant.
/// Salvage of `stale` shows the new token and never bob's private value, and
/// `murk add --salvaged-from` recovers the token.
///
/// Mutant: drop the removed member's private value, or the revoked grant's
/// record or copy, from a merge result without a conflict.
#[test]
fn row_pq_t_salvage_private_and_grant() {
    check("PQ-T-salvage:private-and-grant", |p| {
        let w = scene_private_and_grant()?;
        let bob = w.key("bob");
        let grant = w
            .grant_key(GRANT)
            .ok_or("the grant's key file holds no identity")?;
        let live = w.vault("alice")?;
        p.require(
            live.meta(&w.key("alice"))
                .is_some_and(|m| m.revoked_grants.contains(&rfp(&grant))),
            "the revoke of bob revoked the grant he issued",
        )?;

        p.reached();
        let gfp = rfp(&grant);
        merge_both(
            p,
            &w,
            &Merge {
                what: "a stale side that changed a removed member's private value and a revoked grant",
                ours: "main",
                theirs: "stale",
                want: Want::Conflict,
                removed: &bob,
                carry: &[],
                names: &[&[BOB_PRIVATE], &[GRANT, gfp.as_str()]],
            },
        )?;
        let ran = recover(
            p,
            &w,
            &Recovery {
                rev: "stale",
                evidence: Evidence::Verified,
                key: TOKEN,
                value: "token-1",
                group: "everyone",
                owed: true,
            },
        )?;
        p.target(
            !ran.says("bob-new"),
            "salvage shows no value of bob's: it never decrypts with another key",
        );
        Ok(())
    });
}

/// SPEC.md line 1471, "`murk salvage` leaves the pin, the trust file, the
/// vault bytes and git unchanged", and lines 1419-1421: "It never writes: no
/// vault file, no pin, no trust file, and no git object."
///
/// In the signed-by-removed scene, a salvage that is accepted (bob's pair
/// typed), one that is refused (no evidence), one with `--unattributed`, and
/// one with `--json` each leave the vault bytes, the trust files, HEAD, every
/// ref, the work tree and the object count as they were.
///
/// Mutant: write a pin, a trust-file record or a git object (a stash, a
/// ref) during salvage.
#[test]
fn row_pq_t_salvage_writes_nothing() {
    check("PQ-T-salvage:writes-nothing", |p| {
        let w = scene_signed_by_removed()?;
        let bob = w.key("bob");
        let start = freeze(&w, "alice")?;
        p.reached();
        attempt(
            p,
            &w,
            "alice",
            "a salvage with bob's pair typed",
            "stale",
            &pair_evidence(&bob),
            accepted(&[]),
        )?;
        attempt(
            p,
            &w,
            "alice",
            "a salvage with no evidence",
            "stale",
            &Evidence::Verified,
            refusal(&[]),
        )?;
        attempt(
            p,
            &w,
            "alice",
            "a salvage with --unattributed",
            "stale",
            &Evidence::Unattributed,
            accepted(&[]),
        )?;
        let commit = full_commit(&w, "alice", "stale")?;
        let json = salvage_tty(
            w.m("alice"),
            "stale",
            &pair_evidence(&bob),
            &commit[..12],
            true,
            None,
            &[],
        );
        p.note(format!("--json: {}", json.summary()));
        p.target(json.ok, "a salvage with --json is accepted");
        same(p, "the four salvages together", &w, "alice", &start)?;
        Ok(())
    });
}

/// SPEC.md line 1471, "… and after it a merge still refuses the side signed by
/// `R`, and the revision is never an authority", and lines 1420-1421: "It never
/// makes the revision count as current, as history this machine vouches for,
/// or as a merge authority … and it never makes the removed key's signature
/// count anywhere else."
///
/// In the signed-by-removed scene and in the ancestor scene, after salvage of
/// the stale revision (and, in the second, of the ancestor itself), the same
/// merges are refused as before, the revision does not load when checked out,
/// and bob is still recorded as removed with his pair unchanged.
///
/// Mutant: let a salvaged revision (or a pair accepted for it) count for a
/// later merge or load.
#[test]
fn row_pq_t_salvage_never_an_authority() {
    check("PQ-T-salvage:never-an-authority", |p| {
        let first = scene_signed_by_removed()?;
        let second = scene_ancestor()?;
        let bob = first.key("bob");
        let carol = second.key("carol");
        let base = second.git("alice", &["merge-base", "main", "side"])?;
        p.reached();

        attempt(
            p,
            &first,
            "alice",
            "salvage of the branch signed by bob",
            "stale",
            &pair_evidence(&bob),
            accepted(&[]),
        )?;
        merge_both(
            p,
            &first,
            &Merge {
                what: "after salvage, a side signed by the removed key",
                ours: "main",
                theirs: "stale",
                want: Want::Refused,
                removed: &bob,
                carry: &[],
                names: &[],
            },
        )?;
        first.checkout("alice", "stale")?;
        let load = driver::load(first.m("alice"));
        p.target(
            load.refused(),
            "after salvage, the revision is still not loaded as current when checked out",
        );
        first.checkout("alice", "main")?;

        attempt(
            p,
            &second,
            "alice",
            "salvage of the common ancestor signed by bob",
            &base,
            &pair_evidence(&bob),
            accepted(&[]),
        )?;
        attempt(
            p,
            &second,
            "alice",
            "salvage of carol's side",
            "side",
            &pair_evidence(&carol),
            accepted(&[]),
        )?;
        merge_both(
            p,
            &second,
            &Merge {
                what: "after salvage, a common ancestor signed by the removed key",
                ours: "main",
                theirs: "side",
                want: Want::Refused,
                removed: &bob,
                carry: &[],
                names: &[],
            },
        )?;
        for (world, what) in [(&first, "first scene"), (&second, "second scene")] {
            let records = driver::pq_records(world.m("alice"));
            p.target(
                records
                    .as_ref()
                    .is_some_and(|r| r.counts_removed(&rfp(&bob))),
                format!("{what}: bob is still recorded as removed"),
            );
            p.target(
                records
                    .as_ref()
                    .and_then(|r| r.pair_of(&rfp(&bob)).cloned())
                    .is_some_and(|r| !r.verified && r.signer == sfp(&bob)),
                format!("{what}: bob's pair is unchanged and still unverified"),
            );
        }
        Ok(())
    });
}

// ── Verified pairs (SPEC.md line 1472) ──

/// alice founded a vault; every name in `names` has a machine (created after
/// the founder pushed, so each clone holds the vault).
fn founded(names: &[&str]) -> Result<World, String> {
    let mut w = World::new()?;
    w.machine("alice", "alice")?;
    w.found("alice")?;
    for name in names {
        w.machine(name, name)?;
    }
    Ok(w)
}

fn typed(who: &Member) -> Confirm {
    Confirm::Pair(who.recipient_fp(), who.signer_fp())
}

/// SPEC.md line 1472, **Verified pairs**: "The flag is set by the interactive
/// comparison of the full pair, by a typed `--pair` on `circle authorize`,
/// `group add --member` and `group confirm`, and for this machine's own key."
/// Line 1372: the interactive step "shows the full pair (`recipient
/// SHA256:<full>`, `signer SHA256:<full>`)".
///
/// alice authorizes bob with the interactive comparison (the full pair is
/// shown), carol with a typed `--pair`; dave and erin join through carol, so
/// alice holds them on carol's word (unverified, the control); alice then
/// adds dave to `prod` with a typed `--pair` and confirms erin with a typed
/// `--pair` on `group confirm`. Each sets `verified` in the trust file, and
/// alice's own pair has it from the start.
///
/// Mutant: leave `verified` unset after one of the four ways, or set it for a
/// pair nobody compared.
#[test]
fn row_pq_t_verified_set_by() {
    check("PQ-T-verified:set-by", |p| {
        let mut w = founded(&["bob", "carol", "dave", "erin"])?;
        let alice = w.m("alice").clone();
        let me = w.key("alice");
        let (bob, carol, dave, erin) = (w.key("bob"), w.key("carol"), w.key("dave"), w.key("erin"));

        p.reached();
        let ran = w.join("alice", "bob", &Confirm::Interactive)?;
        p.target(
            verified(&alice, &bob),
            "the interactive comparison sets the flag",
        );
        p.target(
            ran.says(&format!("recipient {}", rfp(&bob)))
                && ran.says(&format!("signer {}", sfp(&bob))),
            "the interactive step shows the full pair, recipient and signer",
        );
        w.join("alice", "carol", &typed(&carol))?;
        p.target(
            verified(&alice, &carol),
            "a typed --pair on circle authorize sets the flag",
        );
        w.join("carol", "dave", &Confirm::Yes)?;
        w.join("carol", "erin", &Confirm::Yes)?;
        w.pull("alice")?;
        driver::load(&alice).need("alice loads carol's authorizations")?;
        p.require(
            [&dave, &erin]
                .iter()
                .all(|m| pair_for(&alice, m).is_some_and(|r| !r.verified && r.added_by.is_some())),
            "control: a pair held on carol's word is not verified",
        )?;
        driver::group_create(&alice, "prod").need("alice creates prod")?;
        driver::group_add(&alice, "prod", "dave", &typed(&dave))
            .need("alice adds dave with a typed pair")?;
        p.target(
            verified(&alice, &dave),
            "a typed --pair on group add --member sets the flag",
        );
        driver::group_add(&alice, "prod", "erin", &Confirm::Yes)
            .need("alice adds erin with --yes")?;
        driver::group_confirm(&alice, "prod", &typed(&erin))
            .need("alice confirms erin with a typed pair")?;
        p.target(
            verified(&alice, &erin),
            "a typed --pair on group confirm sets the flag",
        );
        p.target(
            verified(&alice, &me),
            "this machine's own key's pair is verified",
        );
        Ok(())
    });
}

/// SPEC.md line 1472, "`group confirm --bundle --yes` and `group add --member
/// --bundle --yes` leave the pair unverified, and so do `circle authorize
/// --yes`, `murk trust --yes`, and a pair taken on someone's word", and line
/// 1372: "`--yes` never sets it, on any command."
///
/// alice authorizes bob with `--yes`; bob's `murk trust --yes` records alice's
/// pair; dave, erin and frank join through carol (so alice holds them on carol's
/// word); alice confirms erin with `group confirm --bundle --yes` and adds
/// frank to `prod` with `group add --member --bundle --yes`. None of those
/// pairs is verified.
///
/// Mutant: set `verified` for a pair recorded under `--yes`, or by a `--bundle`
/// with `--yes`.
#[test]
fn row_pq_t_verified_unset_by() {
    check("PQ-T-verified:unset-by", |p| {
        let mut w = founded(&["bob", "carol", "dave", "erin", "frank"])?;
        let alice = w.m("alice").clone();
        let (bob, dave, erin, frank) = (w.key("bob"), w.key("dave"), w.key("erin"), w.key("frank"));
        let me = w.key("alice");

        p.reached();
        w.join("alice", "bob", &Confirm::Yes)?;
        p.target(
            !verified(&alice, &bob),
            "circle authorize --yes leaves the pair unverified",
        );
        p.target(
            pair_for(w.m("bob"), &me).is_some_and(|r| !r.verified),
            "murk trust --yes on bob's machine records alice's pair unverified",
        );
        w.join("alice", "carol", &Confirm::Yes)?;
        for who in ["dave", "erin", "frank"] {
            w.join("carol", who, &Confirm::Yes)?;
        }
        w.pull("alice")?;
        driver::load(&alice).need("alice loads carol's authorizations")?;
        p.target(
            [&dave, &erin, &frank].iter().all(|m| !verified(&alice, m)),
            "a pair taken on carol's word is unverified",
        );
        driver::group_create(&alice, "prod").need("alice creates prod")?;
        driver::group_add(&alice, "prod", "erin", &Confirm::Yes)
            .need("alice adds erin with --yes")?;
        let confirmed = group_bundle_yes(&alice, "confirm", "prod", None, &w.bundle_of("erin")?);
        p.note(format!(
            "group confirm --bundle --yes: {}",
            confirmed.summary()
        ));
        p.target(confirmed.ok, "control: group confirm --bundle --yes runs");
        p.target(
            !verified(&alice, &erin),
            "group confirm --bundle --yes leaves the pair unverified",
        );
        let added = group_bundle_yes(&alice, "add", "prod", Some("frank"), &w.bundle_of("frank")?);
        p.note(format!("group add --bundle --yes: {}", added.summary()));
        p.target(added.ok, "control: group add --member --bundle --yes runs");
        p.target(
            !verified(&alice, &frank),
            "group add --member --bundle --yes leaves the pair unverified",
        );
        Ok(())
    });
}

/// alice, bob, carol, erin and frank. erin and frank joined through carol, so
/// alice holds them on carol's word; alice put erin in `prod` with `--yes`. erin saved a value on a
/// branch `erin-stale` before alice revoked bob on `main`, so alice's machine
/// will not load that branch and salvage reads it.
fn scene_erin() -> Result<World, String> {
    let mut w = founded(&["bob", "carol", "erin", "frank"])?;
    w.join("alice", "bob", &Confirm::Yes)?;
    w.join("alice", "carol", &Confirm::Yes)?;
    w.join("carol", "erin", &Confirm::Yes)?;
    w.join("carol", "frank", &Confirm::Yes)?;
    w.pull("alice")?;
    driver::load(w.m("alice")).need("alice loads carol's authorizations")?;
    driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
    driver::group_add(w.m("alice"), "prod", "erin", &Confirm::Yes)
        .need("alice adds erin to prod")?;
    w.commit_push("alice", "prod with erin")?;
    w.pull("erin")?;
    driver::load(w.m("erin")).need("erin loads prod")?;
    w.branch("erin", "erin-stale")?;
    driver::add(w.m("erin"), "ERIN_VALUE", "from-erin", None).need("erin saves on erin-stale")?;
    w.commit_push("erin", "erin-stale: a value")?;
    track(&w, "alice", "erin-stale")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// SPEC.md line 1472, "the same commands with `--bundle` and the interactive
/// comparison set it, and salvage then attributes through that pair without
/// `--pair`", and line 1384 ("`murk group confirm G` verifies the pairs of a
/// group's members ahead of time").
///
/// erin's branch is signed by a pair alice holds on carol's word, so salvage
/// with no evidence is refused (the control). `group confirm prod --bundle`
/// with the interactive comparison sets the flag, and the same salvage is now
/// accepted without `--pair`. `group add --member --bundle` with the
/// comparison sets it for frank, whom alice also holds on carol's word.
///
/// Mutant: leave the flag unset after a `--bundle` comparison that was
/// answered yes, or let salvage ignore a verified pair.
#[test]
fn row_pq_t_verified_bundle_interactive() {
    check("PQ-T-verified:bundle-interactive", |p| {
        let w = scene_erin()?;
        let alice = w.m("alice");
        let (erin, frank) = (w.key("erin"), w.key("frank"));
        p.require(
            !verified(alice, &erin) && !verified(alice, &frank),
            "erin's and frank's pairs are not verified yet",
        )?;
        let control = try_salvage(&w, "erin-stale", &Evidence::Verified)?;
        p.require(
            control.refused(),
            "control: salvage of erin's branch needs evidence while her pair is unverified",
        )?;

        p.reached();
        let confirmed = driver::group_confirm(alice, "prod", &Confirm::Bundle(erin.bundle()));
        p.note(format!("group confirm --bundle: {}", confirmed.summary()));
        p.target(
            confirmed.ok,
            "group confirm --bundle with the comparison runs",
        );
        p.target(
            verified(alice, &erin),
            "group confirm --bundle with the interactive comparison sets the flag",
        );
        attempt(
            p,
            &w,
            "alice",
            "salvage of erin's branch after the comparison, with no --pair",
            "erin-stale",
            &Evidence::Verified,
            accepted(&[]),
        )?;
        let added = driver::group_add(alice, "prod", "frank", &Confirm::Bundle(frank.bundle()));
        p.note(format!("group add --member --bundle: {}", added.summary()));
        p.target(
            added.ok,
            "group add --member --bundle with the comparison runs",
        );
        p.target(
            verified(alice, &frank),
            "group add --member --bundle with the interactive comparison sets the flag",
        );
        Ok(())
    });
}

/// SPEC.md line 1472, "Salvage with `--bundle` shows the pair and refuses when
/// the comparison is declined", and line 1372: "A `--bundle` file never sets
/// it by itself".
///
/// erin's branch is signed by a pair alice holds on carol's word. Salvage with
/// erin's bundle and the comparison answered no shows the full pair and is
/// refused, printing no value; answered yes it is accepted, and the flag is
/// still not set and nothing is recorded.
///
/// Mutant: accept `--bundle` without the comparison, or set `verified` from
/// it.
#[test]
fn row_pq_t_verified_salvage_bundle() {
    check("PQ-T-verified:salvage-bundle", |p| {
        let w = scene_erin()?;
        let alice = w.m("alice");
        let erin = w.key("erin");
        let control = try_salvage(&w, "erin-stale", &Evidence::Bundle(erin.bundle(), true))?;
        p.require(
            control.ok,
            format!(
                "control: the bundle with the comparison answered yes shows the revision ({})",
                control.summary()
            ),
        )?;

        p.reached();
        let declined = attempt(
            p,
            &w,
            "alice",
            "salvage with --bundle, the comparison declined",
            "erin-stale",
            &Evidence::Bundle(erin.bundle(), false),
            refusal(&[]),
        )?;
        p.target(
            declined.says(&rfp(&erin)) && declined.says(&sfp(&erin)),
            "the comparison shows the full pair, recipient and signer",
        );
        shows_none(p, "the declined salvage", &declined, &["from-erin"]);
        attempt(
            p,
            &w,
            "alice",
            "salvage with --bundle, the comparison accepted",
            "erin-stale",
            &Evidence::Bundle(erin.bundle(), true),
            accepted(&["from-erin"]),
        )?;
        p.target(
            !verified(alice, &erin),
            "a --bundle file never sets the flag by itself",
        );
        Ok(())
    });
}

/// The signed view of `v` with every ciphertext (the meta, the wraps, the
/// sealed values and the grant records) replaced by its length: ciphertexts
/// carry fresh nonces, so two saves of one value differ in bytes. What is
/// left is the signed view modulo nonces (SPEC.md line 1472: "apart from
/// signatures and nonces, compared by signed view").
fn shape(v: &Vault4) -> serde_json::Value {
    fn blind(value: &mut serde_json::Value) {
        if let Some(text) = value.as_str() {
            *value = serde_json::Value::String(format!("<{} characters>", text.len()));
        }
    }
    let mut doc: serde_json::Value =
        serde_json::from_slice(&v.json.compact()).unwrap_or(serde_json::Value::Null);
    if let Some(top) = doc.as_object_mut() {
        top.remove("sig");
        if let Some(meta) = top.get_mut("meta") {
            blind(meta);
        }
        if let Some(env) = top.get_mut("envelopes").and_then(|e| e.as_object_mut()) {
            if let Some(shared) = env.get_mut("shared").and_then(|s| s.get_mut("wrap")) {
                blind(shared);
            }
            if let Some(groups) = env.get_mut("groups").and_then(|g| g.as_object_mut()) {
                groups
                    .values_mut()
                    .filter_map(|g| g.get_mut("wrap"))
                    .for_each(blind);
            }
        }
        if let Some(agents) = top.get_mut("agents").and_then(|a| a.as_object_mut()) {
            agents.values_mut().for_each(blind);
        }
        if let Some(secrets) = top.get_mut("secrets").and_then(|s| s.as_object_mut()) {
            for entry in secrets.values_mut() {
                if let Some(shared) = entry.get_mut("shared") {
                    blind(shared);
                }
                for kind in ["grouped", "scoped"] {
                    if let Some(map) = entry.get_mut(kind).and_then(|m| m.as_object_mut()) {
                        map.values_mut().for_each(blind);
                    }
                }
            }
        }
    }
    doc
}

/// SPEC.md line 1472, "Setting the flag changes no load or save result: with
/// and without it, every published vault, every keyed merge result and the
/// vault `group confirm` writes are byte for byte the same (apart from
/// signatures and nonces, compared by signed view)." Line 1372: "which pairs
/// count, and which a save publishes, is unchanged".
///
/// alice authorizes bob with the interactive comparison (flag set; his pair
/// is also independent). From one commit X she does the same work on two
/// branches, once with the flag and once after `murk trust --unverify` has
/// cleared it: a save, a keyed merge of carol's branch, and `group confirm`
/// (carol's bundle, `--yes`). The three vaults of each run have the same
/// signed view, ciphertexts compared by length.
///
/// Mutant: let `verified` change which pairs a save publishes, a keyed
/// merge result, or what `group confirm` writes.
#[test]
fn row_pq_t_verified_no_effect_on_writes() {
    check("PQ-T-verified:no-effect-on-writes", |p| {
        let mut w = founded(&["bob", "carol"])?;
        let alice = w.m("alice").clone();
        let bob = w.key("bob");
        w.join("alice", "bob", &Confirm::Interactive)?;
        w.join("alice", "carol", &Confirm::Yes)?;
        driver::group_create(&alice, "prod").need("alice creates prod")?;
        driver::group_add(&alice, "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        w.commit_push("alice", "prod with carol")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads prod")?;
        let x = w.head("alice")?;
        w.branch("carol", "side")?;
        driver::add(w.m("carol"), SIDE_VALUE, "side", None).need("carol saves on side")?;
        w.commit_push("carol", "side: a value")?;
        track(&w, "alice", "side")?;
        let carol_bundle = w.bundle_of("carol")?;
        p.require(
            verified(&alice, &bob),
            "bob's pair is verified at the start",
        )?;

        p.reached();
        let mut runs = Vec::new();
        for (branch, flagged) in [("with-flag", true), ("without-flag", false)] {
            w.git("alice", &["checkout", "-q", "-B", branch, &x])?;
            if !flagged {
                let cleared = trust_unverify_tty(&alice, &rfp(&bob), true);
                p.require(
                    cleared.ok && !verified(&alice, &bob),
                    format!(
                        "murk trust --unverify cleared the flag: {}",
                        cleared.summary()
                    ),
                )?;
            }
            driver::add(&alice, "SAVE_VALUE", "saved", None).need(&format!("{branch}: a save"))?;
            w.commit("alice", &format!("{branch}: a save"))?;
            let saved = shape(&w.vault("alice")?);
            let merged = w.merge("alice", "side");
            p.target(
                merged.clean(),
                format!("{branch}: the keyed merge is clean"),
            );
            let merge_shape = Vault4::parse(&merged.file).map(|v| shape(&v));
            let confirmed = group_bundle_yes(&alice, "confirm", "prod", None, &carol_bundle);
            p.target(
                confirmed.ok,
                format!("{branch}: group confirm --bundle --yes runs"),
            );
            w.commit("alice", &format!("{branch}: group confirm"))?;
            runs.push((saved, merge_shape, shape(&w.vault("alice")?)));
        }
        p.target(
            runs[0].0 == runs[1].0,
            "a published save has the same signed view with and without the flag",
        );
        p.target(
            runs[0].1.is_ok() && runs[0].1 == runs[1].1,
            "a keyed merge result has the same signed view with and without the flag",
        );
        p.target(
            runs[0].2 == runs[1].2,
            "the vault group confirm writes has the same signed view with and without the flag",
        );
        Ok(())
    });
}

/// SPEC.md line 1472, "`murk trust --unverify` clears it after showing the pair
/// and changes nothing else; salvage then needs `--pair` again", and line 1374:
/// "It shows the full pair and asks, on a terminal only, with no `--yes`. It
/// changes nothing else: the pair stays recorded, counted and published
/// exactly as before, and no trust decision changes. The pair can be verified
/// again by the comparison above."
///
/// alice verifies erin with a typed pair. `--unverify` with the answer piped
/// (no terminal), with `--yes`, and declined on a terminal are each refused
/// or change nothing. Answered yes on a terminal it shows the full pair and
/// clears the flag, and the trust file differs from before only in that flag;
/// the vault file is untouched and the next save publishes the same entry for
/// erin. A typed pair verifies her again; after another `--unverify`, salvage
/// of erin's branch needs `--pair` (refused without, accepted with).
///
/// Mutant: let `--unverify` run without a terminal or under `--yes`, change
/// another field, or drop the pair.
#[test]
fn row_pq_t_verified_unverify() {
    check("PQ-T-verified:unverify", |p| {
        let w = scene_erin()?;
        let alice = w.m("alice");
        let erin = w.key("erin");
        let fp = rfp(&erin);
        driver::group_confirm(alice, "prod", &typed(&erin)).need("alice verifies erin")?;
        p.require(verified(alice, &erin), "erin's pair is verified")?;
        let records = driver::pq_records(alice).ok_or("alice has no trust file")?;
        let vault = alice.vault();

        p.reached();
        let before = freeze(&w, "alice")?;
        let piped = driver::trust_unverify(alice, &erin.recipient_fp(), true);
        p.target(
            piped.refused(),
            "--unverify with the answer piped (no terminal) is refused",
        );
        let yes = run_plain(
            alice,
            &["trust", "--unverify", fp.as_str(), "--yes"].map(String::from),
            &[],
            "",
        );
        p.target(yes.refused(), "--unverify with --yes is refused");
        let declined = trust_unverify_tty(alice, &fp, false);
        p.note(format!("declined: {}", declined.summary()));
        p.target(
            declined.says(&fp) && declined.says(&sfp(&erin)),
            "--unverify shows the full pair before it asks",
        );
        same(
            p,
            "the three refused or declined --unverify runs",
            &w,
            "alice",
            &before,
        )?;
        p.target(verified(alice, &erin), "the flag is still set after them");

        let ran = trust_unverify_tty(alice, &fp, true);
        p.note(format!("--unverify: {}", ran.summary()));
        p.target(ran.ok, "--unverify answered yes on a terminal runs");
        p.target(!verified(alice, &erin), "the flag is cleared");
        let mut expected = records.clone();
        for pair in &mut expected.pairs {
            if pair.recipient == fp {
                pair.verified = false;
            }
        }
        p.target(
            driver::pq_records(alice).as_ref() == Some(&expected),
            "the trust file differs from before only in that flag: the pair, its signer, its adder, every removal and mark stay",
        );
        p.target(alice.vault() == vault, "the vault file is untouched");
        driver::add(alice, "AFTER_UNVERIFY", "x", None).need("alice saves after --unverify")?;
        let published = w.vault("alice")?.pairs();
        p.target(
            published.get(&fp) == Some(&sfp(&erin)),
            "the next save publishes the same entry for erin",
        );
        w.commit("alice", "a save after --unverify")?;

        attempt(
            p,
            &w,
            "alice",
            "salvage of erin's branch with the flag cleared and no --pair",
            "erin-stale",
            &Evidence::Verified,
            refusal(&[]),
        )?;
        attempt(
            p,
            &w,
            "alice",
            "salvage of erin's branch with the flag cleared and --pair",
            "erin-stale",
            &pair_evidence(&erin),
            accepted(&[]),
        )?;
        driver::group_confirm(alice, "prod", &typed(&erin)).need("alice verifies erin again")?;
        p.target(
            verified(alice, &erin),
            "the pair can be verified again by the comparison",
        );
        Ok(())
    });
}

/// The attribution world: alice (the machine under test), bob (authorized by
/// the interactive comparison, so his pair is verified; later removed),
/// carol (authorized with `carol`), and dave, who joined through carol, so
/// alice holds his pair on carol's word.
fn attr_world(carol: &Confirm) -> Result<World, String> {
    let mut w = founded(&["bob", "carol", "dave"])?;
    w.join("alice", "bob", &Confirm::Interactive)?;
    w.join("alice", "carol", carol)?;
    w.join("carol", "dave", &Confirm::Yes)?;
    for who in ["alice", "bob", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the team vault"))?;
    }
    Ok(w)
}

/// `attr_world`, with alice's revoke of bob published.
fn revoked_attr_world(carol: &Confirm) -> Result<World, String> {
    let w = attr_world(carol)?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// The four members' keys, in a vault that still lists bob.
fn all_four(w: &World) -> [Member; 4] {
    [w.key("alice"), w.key("bob"), w.key("carol"), w.key("dave")]
}

/// SPEC.md line 1472, "A revision that contradicts a verified pair salvages
/// with `--unattributed` as UNKNOWN, every value marked, and nothing
/// recorded", and lines 1388: "A contradiction with a verified pair does not
/// stop it: a person's comparison can be wrong, so a revision is never
/// stranded by one. Such a revision is shown as UNKNOWN too, with the
/// contradiction named, and nothing is recorded."
///
/// carol's pair is verified on alice's machine. A revision (listing bob, who
/// alice then revoked) is signed as carol under a signing key that is not
/// hers, with a shared value and one of alice's private values. Salvage with
/// the verified pair is refused (the control); with `--unattributed` it shows
/// both values marked, the UNKNOWN identity line and the contradiction, and
/// records nothing.
///
/// Mutant: refuse `--unattributed` on a contradiction with a verified pair,
/// mark only the shared value, or record the pair.
#[test]
fn row_pq_t_verified_contradiction_unattributed() {
    check("PQ-T-verified:contradiction-unattributed", |p| {
        let w = revoked_attr_world(&Confirm::Interactive)?;
        let carol = w.key("carol");
        let alice = w.key("alice");
        p.require(verified(w.m("alice"), &carol), "carol's pair is verified")?;
        let rogue = SigningKey::rogue("contradiction");
        let mut v = revision(&w, &all_four(&w), &carol, |b| {
            b.shared("CONTRA_SHARED", "contra-shared").private(
                &alice,
                "CONTRA_PRIVATE",
                "contra-private",
            )
        })?;
        claim(&mut v, &carol, &rogue);
        p.require(
            v.signature_verifies(),
            "the revision verifies under its own declared key",
        )?;
        commit_revision(&w, "contradiction", &v)?;

        p.reached();
        attempt(
            p,
            &w,
            "alice",
            "salvage of a revision that contradicts a verified pair",
            "contradiction",
            &Evidence::Verified,
            refusal(&[]),
        )?;
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of it with --unattributed",
            "contradiction",
            &Evidence::Unattributed,
            accepted(&["UNKNOWN", "contra-shared", "contra-private", "verified"]),
        )?;
        p.target(
            marked(&ran, "CONTRA_SHARED") && marked(&ran, "CONTRA_PRIVATE"),
            "every value is marked owed rotation, whatever its audience (the private value too)",
        );
        Ok(())
    });
}

/// SPEC.md line 1472, "An interactive `murk trust` always asks the
/// verification question, and answering no keeps the trust decision with the
/// flag unset", and line 1376: "An interactive `murk trust` always asks the
/// verification question for the signer's full pair, after the trust
/// question. Answering no keeps the trust decision and leaves the flag unset.
/// Under `--yes` it is not asked."
///
/// bob saved last, so he is the signer of the vault. On a fresh machine of
/// alice's, an interactive `murk trust` answered yes to the trust question and
/// no to the verification question shows bob's full pair, keeps the decision
/// (the vault loads) and leaves his flag unset. On a second fresh machine,
/// answered yes twice, the flag is set. On a third, `murk trust --yes` leaves
/// it unset.
///
/// Mutant: skip the verification question, treat a no as a refusal of the
/// trust decision, or set the flag under `--yes`.
#[test]
fn row_pq_t_verified_trust_interactive() {
    check("PQ-T-verified:trust-interactive", |p| {
        let mut w = founded(&["bob"])?;
        let bob = w.key("bob");
        w.join("alice", "bob", &Confirm::Yes)?;
        driver::add(w.m("bob"), "BOB_LAST", "last", None).need("bob saves last")?;
        w.commit_push("bob", "bob saves last")?;
        for name in ["nina", "olga", "pat"] {
            w.machine(name, "alice")?;
            w.pull(name)?;
        }

        p.reached();
        let declined = driver::trust_interactive(w.m("nina"), false);
        p.note(format!("interactive trust, no: {}", declined.summary()));
        p.target(
            declined.ok,
            "an interactive murk trust answered no to the comparison still succeeds",
        );
        p.target(
            declined.says(&format!("recipient {}", rfp(&bob)))
                && declined.says(&format!("signer {}", sfp(&bob))),
            "it asks the verification question for the signer's full pair",
        );
        p.target(
            pair_for(w.m("nina"), &bob).is_some_and(|r| !r.verified),
            "answering no leaves the flag unset",
        );
        p.target(
            driver::load(w.m("nina")).ok,
            "answering no keeps the trust decision: the vault loads",
        );
        let accepted = driver::trust_interactive(w.m("olga"), true);
        p.note(format!("interactive trust, yes: {}", accepted.summary()));
        p.target(
            accepted.ok && verified(w.m("olga"), &bob),
            "answering yes to the comparison sets the flag",
        );
        let yes = driver::trust(w.m("pat"));
        p.note(format!("trust --yes: {}", yes.summary()));
        p.target(
            yes.ok && pair_for(w.m("pat"), &bob).is_some_and(|r| !r.verified),
            "murk trust --yes does not set the flag",
        );
        Ok(())
    });
}

// ── Salvage attribution and review (SPEC.md line 1473) ──

/// Push `branch` from alice's clone and make it a local branch of machine `to`.
fn share(w: &World, branch: &str, to: &str) -> Result<(), String> {
    w.git("alice", &["push", "-q", "-f", "origin", branch])?;
    track(w, to, branch)
}

/// SPEC.md line 1473, "A revision whose `bindings` pair contradicts a verified
/// pair (a removed member's included) is refused", and line 1380: "REV is
/// signed as X with signer SHA256:…, but this machine verified X with signer
/// SHA256:…".
///
/// alice verified bob's pair (and then removed him) and carol's. A revision
/// signed as bob under another signing key, and one signed as carol under
/// another, are each refused, with the evidence of the forged pair too
/// (`--pair` never overrides a verified pair); the message names both signers
/// and nothing is written. The control is bob's genuine revision, which is
/// accepted through his verified pair.
///
/// Mutant: attribute a revision through its own `bindings` entry when a
/// verified pair for the same recipient says otherwise.
#[test]
fn row_pq_t_attr_contradiction() {
    check("PQ-T-attr:contradiction", |p| {
        let w = revoked_attr_world(&Confirm::Interactive)?;
        let (bob, carol) = (w.key("bob"), w.key("carol"));
        let members = all_four(&w);
        p.require(
            verified(w.m("alice"), &bob) && verified(w.m("alice"), &carol),
            "bob's and carol's pairs are verified",
        )?;
        let genuine = revision(&w, &members, &bob, |b| b.shared("GENUINE_VALUE", "genuine"))?;
        commit_revision(&w, "genuine", &genuine)?;
        let forged = [
            ("as-bob", &bob, SigningKey::rogue("claims-bob"), "forged-b"),
            (
                "as-carol",
                &carol,
                SigningKey::rogue("claims-carol"),
                "forged-c",
            ),
        ];
        for (rev, who, rogue, value) in &forged {
            let mut v = revision(&w, &members, who, |b| b.shared("FORGED_VALUE", value))?;
            claim(&mut v, who, rogue);
            commit_revision(&w, rev, &v)?;
        }
        let control = try_salvage(&w, "genuine", &Evidence::Verified)?;
        p.require(
            control.ok,
            format!(
                "control: bob's genuine revision is accepted ({})",
                control.summary()
            ),
        )?;

        p.reached();
        for (rev, who, rogue, value) in &forged {
            let ran = attempt(
                p,
                &w,
                "alice",
                &format!("salvage of {rev}, signed as a member whose pair is verified"),
                rev,
                &Evidence::Verified,
                refusal(&[CONTRADICTION]),
            )?;
            p.target(
                ran.says(&sfp(who)) && ran.says(&rogue.fingerprint().to_string()),
                format!("the refusal of {rev} names both signers"),
            );
            shows_none(p, rev, &ran, &[value]);
            attempt(
                p,
                &w,
                "alice",
                &format!("salvage of {rev} with the forged pair typed"),
                rev,
                &Evidence::Pair(who.recipient_fp(), rogue.fingerprint()),
                refusal(&[CONTRADICTION]),
            )?;
        }
        Ok(())
    });
}

/// A genuine revision of `who` on `branch` (every member listed, `value` as
/// its shared value `key`), shared with `machine`.
fn genuine_revision(
    w: &World,
    machine: &str,
    branch: &str,
    who: &Member,
    key: &str,
    value: &str,
) -> Result<(), String> {
    let v = revision(w, &all_four(w), who, |b| b.shared(key, value))?;
    commit_revision(w, branch, &v)?;
    share(w, branch, machine)
}

/// The arms of one signer whose pair alice's machine `machine` holds
/// unverified: nothing is accepted without evidence, wrong evidence is
/// refused, and the right evidence is accepted for the run and recorded
/// nowhere (SPEC.md line 1473).
fn evidence_arms(
    p: &mut Probe,
    w: &World,
    machine: &str,
    rev: &str,
    who: &Member,
    other: &Member,
    label: &str,
) -> Result<(), String> {
    let value = format!("value-of-{rev}");
    let recorded = pair_for(w.m(machine), who);
    attempt(
        p,
        w,
        machine,
        &format!("{label}: no evidence"),
        rev,
        &Evidence::Verified,
        refusal(&[]),
    )?;
    let wrong = [
        (
            "another signer for their recipient",
            Evidence::Pair(who.recipient_fp(), other.signer_fp()),
        ),
        (
            "their signer for another recipient",
            Evidence::Pair(other.recipient_fp(), who.signer_fp()),
        ),
        (
            "a bundle whose self-signature fails",
            Evidence::Bundle(
                keys::bundle_from_parts(
                    &who.recipient_str(),
                    &who.verifying_key(),
                    &[0u8; keys::SIG_LEN],
                ),
                true,
            ),
        ),
        (
            "another member's bundle",
            Evidence::Bundle(other.bundle(), true),
        ),
    ];
    for (what, evidence) in &wrong {
        let ran = attempt(
            p,
            w,
            machine,
            &format!("{label}: {what}"),
            rev,
            evidence,
            refusal(&[]),
        )?;
        shows_none(p, what, &ran, &[value.as_str()]);
    }
    let typed_pair = attempt(
        p,
        w,
        machine,
        &format!("{label}: the matching pair typed with --pair"),
        rev,
        &Evidence::Pair(who.recipient_fp(), who.signer_fp()),
        accepted(&[value.as_str()]),
    )?;
    p.target(
        typed_pair.says("--pair"),
        format!("{label}: the banner says the pair was typed"),
    );
    attempt(
        p,
        w,
        machine,
        &format!("{label}: the matching bundle with the comparison answered yes"),
        rev,
        &Evidence::Bundle(who.bundle(), true),
        accepted(&[value.as_str()]),
    )?;
    p.target(
        pair_for(w.m(machine), who) == recorded && !verified(w.m(machine), who),
        format!("{label}: the evidence is recorded nowhere, and the pair is still unverified"),
    );
    Ok(())
}

/// SPEC.md line 1473, "A signer whose pair here is unverified (held on
/// someone's word, recorded by `--yes`, or independently confirmed without
/// the check), even one the vouching rule counts, is refused without
/// evidence; a matching `--pair` or `--bundle` is accepted and recorded
/// nowhere, another pair is refused, and a bundle whose self-signature fails
/// is refused." Line 1384.
///
/// Three machines hold three unverified pairs, each counted by the vouching
/// rule: dave's on carol's word (alice), carol's from alice's own `circle
/// authorize --yes` (alice), and carol's confirmed independently by
/// `murk trust --yes` (a second machine of alice's). For each, a genuine
/// stale revision is refused with no evidence; refused with another signer for
/// the recipient, with the signer for another recipient, with a bundle whose
/// self-signature fails and with another member's bundle; accepted with the
/// matching `--pair` and with the matching `--bundle`, which are recorded
/// nowhere.
///
/// Mutant: attribute through an unverified pair that the vouching rule
/// counts, or record the evidence.
#[test]
fn row_pq_t_attr_unverified_needs_evidence() {
    check("PQ-T-attr:unverified-needs-evidence", |p| {
        let mut w = attr_world(&Confirm::Yes)?;
        w.machine("nina", "alice")?;
        w.pull("nina")?;
        driver::trust(w.m("nina")).need("nina's murk trust --yes")?;
        driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
        w.commit_push("alice", "revoke bob")?;
        w.pull("nina")?;
        driver::load(w.m("nina")).need("nina loads the revoke")?;
        let (carol, dave) = (w.key("carol"), w.key("dave"));
        p.require(
            pair_for(w.m("nina"), &carol).is_some_and(|r| r.independent && !r.verified),
            "nina holds carol's pair, confirmed independently and unverified",
        )?;
        p.require(
            pair_for(w.m("alice"), &dave).is_some_and(|r| r.added_by.is_some() && !r.verified),
            "alice holds dave's pair on carol's word",
        )?;
        genuine_revision(&w, "nina", "r-dave", &dave, "VALUE_DAVE", "value-of-r-dave")?;
        genuine_revision(
            &w,
            "nina",
            "r-carol",
            &carol,
            "VALUE_CAROL",
            "value-of-r-carol",
        )?;

        p.reached();
        evidence_arms(
            p,
            &w,
            "alice",
            "r-dave",
            &dave,
            &carol,
            "held on carol's word",
        )?;
        evidence_arms(
            p,
            &w,
            "alice",
            "r-carol",
            &carol,
            &dave,
            "recorded by circle authorize --yes",
        )?;
        evidence_arms(
            p,
            &w,
            "nina",
            "r-carol",
            &carol,
            &dave,
            "confirmed by murk trust --yes, not compared",
        )?;
        Ok(())
    });
}

/// SPEC.md line 1473, "An unverified pair that contradicts the revision
/// warns", and line 1382: "this machine holds signer SHA256:… for R,
/// unverified (on S's word)".
///
/// alice holds dave's pair on carol's word and carol's from her own
/// `--yes`, both unverified. A revision signed as dave under another key
/// (another signer for his recipient) and one signed as carol under dave's
/// key (a signer held for another recipient) are accepted with the typed
/// pair of the revision, and each shows the warning naming the held signer and
/// whose word it rests on.
///
/// Mutant: refuse on, or stay silent about, a contradiction with an
/// unverified pair.
#[test]
fn row_pq_t_attr_unverified_contradiction_warns() {
    check("PQ-T-attr:unverified-contradiction-warns", |p| {
        let w = revoked_attr_world(&Confirm::Yes)?;
        let (carol, dave) = (w.key("carol"), w.key("dave"));
        let members = all_four(&w);
        let other = SigningKey::rogue("another-signer-for-dave");
        let mut as_dave = revision(&w, &members, &dave, |b| b.shared("WARN_ONE", "warn-one"))?;
        claim(&mut as_dave, &dave, &other);
        commit_revision(&w, "as-dave", &as_dave)?;
        let mut as_carol = revision(&w, &members, &carol, |b| b.shared("WARN_TWO", "warn-two"))?;
        claim(&mut as_carol, &carol, &dave.signing_key());
        commit_revision(&w, "as-carol", &as_carol)?;
        p.require(
            pair_for(w.m("alice"), &dave).is_some_and(|r| !r.verified && r.added_by.is_some()),
            "dave's pair is held on carol's word, unverified",
        )?;

        p.reached();
        attempt(
            p,
            &w,
            "alice",
            "salvage of a revision signed as dave under another key, no evidence",
            "as-dave",
            &Evidence::Verified,
            refusal(&[]),
        )?;
        attempt(
            p,
            &w,
            "alice",
            "salvage of a revision signed as dave under another key",
            "as-dave",
            &Evidence::Pair(dave.recipient_fp(), other.fingerprint()),
            accepted(&["warn-one", "unverified", &sfp(&dave), "on carol's word"]),
        )?;
        attempt(
            p,
            &w,
            "alice",
            "salvage of a revision signed as carol under dave's key",
            "as-carol",
            &Evidence::Pair(carol.recipient_fp(), dave.signer_fp()),
            accepted(&[
                "warn-two",
                "unverified",
                &sfp(&dave),
                &sfp(&carol),
                "on carol's word",
            ]),
        )?;
        Ok(())
    });
}

/// alice, bob and carol; carol authorized `mallory` with a bundle whose
/// signing key is erin's (a bundle erin could sign; carol, a member, chose
/// it), alice loaded it, so alice holds the pair (mallory, erin's signer)
/// on carol's word, unverified; alice then removed mallory.
fn scene_stolen_key() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let (erin, mallory) = (Member::new("erin"), Member::new("mallory"));
    let bundle = keys::bundle(&mallory.recipient_str(), &erin.signing_key());
    driver::authorize(w.m("carol"), &bundle, "mallory", &Confirm::Yes)
        .need("carol authorizes mallory with a bundle that holds erin's signing key")?;
    w.commit_push("carol", "carol authorizes mallory")?;
    w.pull("alice")?;
    driver::load(w.m("alice")).need("alice loads carol's authorization")?;
    driver::revoke(w.m("alice"), "mallory", &Revoke::default()).need("alice revokes mallory")?;
    w.commit_push("alice", "revoke mallory")?;
    Ok(w)
}

/// SPEC.md line 1473, "When a removed member's vouched pair claims `X`'s real
/// signer fingerprint, `X`'s genuine revision salvages with a matching
/// `--pair`, showing the warning."
///
/// alice holds `(mallory, S_erin)` on carol's word, and has removed mallory.
/// erin's genuine revision (signed under `S_erin`, which alice never recorded
/// for erin) is refused with no evidence and accepted with the matching
/// `--pair`, and shows the warning that `S_erin` is held for mallory,
/// unverified, on carol's word.
///
/// Mutant: refuse a revision because its signer is held for a removed
/// member, or accept it without evidence.
#[test]
fn row_pq_t_attr_removed_claims_real_signer() {
    check("PQ-T-attr:removed-claims-real-signer", |p| {
        let w = scene_stolen_key()?;
        let (alice, erin, mallory) = (w.key("alice"), Member::new("erin"), Member::new("mallory"));
        p.require(
            pair_for(w.m("alice"), &mallory)
                .is_some_and(|r| r.signer == sfp(&erin) && !r.verified && r.added_by.is_some()),
            "alice holds (mallory, erin's signer) on carol's word",
        )?;
        p.require(
            driver::pq_records(w.m("alice")).is_some_and(|r| r.counts_removed(&rfp(&mallory))),
            "mallory is removed",
        )?;
        let v = revision(&w, &[alice, erin.clone()], &erin, |b| {
            b.shared("ERIN_GENUINE", "erin-value")
        })?;
        commit_revision(&w, "erin-genuine", &v)?;

        p.reached();
        attempt(
            p,
            &w,
            "alice",
            "salvage of erin's genuine revision, no evidence",
            "erin-genuine",
            &Evidence::Verified,
            refusal(&[]),
        )?;
        attempt(
            p,
            &w,
            "alice",
            "salvage of erin's genuine revision with the matching pair",
            "erin-genuine",
            &Evidence::Pair(erin.recipient_fp(), erin.signer_fp()),
            accepted(&["erin-value", "mallory", "unverified", "on carol's word"]),
        )?;
        Ok(())
    });
}

/// SPEC.md line 1473, "A signer fingerprint verified for another recipient is
/// refused with `--pair` and with `--unattributed`", and line 1386: "a signer
/// fingerprint verified for another recipient, a removed member's included,
/// is always refused, and `--pair` never overrides it (`--unattributed` reads
/// it as UNKNOWN, below): "signer SHA256:… is verified on this machine for
/// another recipient (R). One signing key never speaks for two recipients"".
///
/// alice verified carol's and bob's pairs (bob since removed). A revision
/// signed as dave under carol's signing key, and one under bob's, are refused
/// with the matching `--pair` (the message says one key never speaks for two
/// recipients). With `--unattributed` the revision is never attributed: it is
/// refused, or shown as UNKNOWN (the two sentences of SPEC.md differ; see the
/// report).
///
/// Mutant: let `--pair` override a signer fingerprint verified for another
/// recipient, or attribute it under `--unattributed`.
#[test]
fn row_pq_t_attr_rule3_verified_other_recipient() {
    check("PQ-T-attr:rule3-verified-other-recipient", |p| {
        let w = revoked_attr_world(&Confirm::Interactive)?;
        let (bob, carol, dave) = (w.key("bob"), w.key("carol"), w.key("dave"));
        let members = all_four(&w);
        p.require(
            verified(w.m("alice"), &bob) && verified(w.m("alice"), &carol),
            "bob's and carol's pairs are verified",
        )?;
        let arms = [
            ("under-carol", &carol, "rule3-carol"),
            ("under-bob", &bob, "rule3-bob"),
        ];
        for (rev, key_of, value) in &arms {
            let mut v = revision(&w, &members, &dave, |b| b.shared("RULE3_VALUE", value))?;
            claim(&mut v, &dave, &key_of.signing_key());
            commit_revision(&w, rev, &v)?;
        }

        p.reached();
        for (rev, key_of, value) in &arms {
            let ran = attempt(
                p,
                &w,
                "alice",
                &format!("salvage of {rev} with --pair"),
                rev,
                &Evidence::Pair(dave.recipient_fp(), key_of.signer_fp()),
                refusal(&[TWO_RECIPIENTS]),
            )?;
            shows_none(p, rev, &ran, &[value]);
            let before = freeze(&w, "alice")?;
            let commit = full_commit(&w, "alice", rev)?;
            let unattributed = salvage_tty(
                w.m("alice"),
                rev,
                &Evidence::Unattributed,
                &commit[..12],
                false,
                None,
                &[],
            );
            p.note(format!(
                "{rev} with --unattributed: {}",
                unattributed.summary()
            ));
            p.target(
                !unattributed.ok
                    || (unattributed.says("UNKNOWN") && !unattributed.says("CONFIRMED by")),
                format!(
                    "{rev} with --unattributed is never attributed: refused, or shown as UNKNOWN"
                ),
            );
            same(
                p,
                &format!("{rev} with --unattributed"),
                &w,
                "alice",
                &before,
            )?;
        }
        Ok(())
    });
}

/// SPEC.md line 1473, "With no pair, `--unattributed` accepts a revision whose
/// signature verifies under its own declared key, refuses one whose signature
/// does not, shows the UNKNOWN identity line and marks every value; `murk add
/// --salvaged-from --unattributed` checks the same, sets markers and refuses
/// to clear one." Line 1388.
///
/// alice never recorded zed. His revision (a shared value, one of alice's
/// private values and `OWED_GONE`, which alice's current entry already
/// marks) is refused with no flag; with `--unattributed` it is accepted,
/// shows "anyone with push access could have written this revision" and marks
/// all three values, private one included. A copy whose signature does not
/// verify is refused with the flag, by salvage and by `murk add`. `murk add
/// --salvaged-from --unattributed` of the valid one sets the marker on the
/// private value and leaves the marker of `OWED_GONE` in place.
///
/// Mutant: accept an invalid signature under `--unattributed`, mark only
/// shared values, or clear a marker.
#[test]
fn row_pq_t_attr_unattributed() {
    check("PQ-T-attr:unattributed", |p| {
        let w = scene_owed()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let zed = Member::new("zed");
        let members = [alice.clone(), bob, zed.clone()];
        let mut good = revision(&w, &members, &zed, |b| {
            b.shared("UNK_SHARED", "unk-shared")
                .private(&alice, "UNK_PRIVATE", "unk-private")
                .shared(OWED_GONE, "gone-again")
        })?;
        let valid = commit_revision(&w, "zed-valid", &good)?;
        good.json.set("generation", Json::num(9));
        p.require(
            !good.signature_verifies(),
            "the tampered copy does not verify",
        )?;
        let tampered = commit_revision(&w, "zed-tampered", &good)?;
        p.require(
            pair_for(w.m("alice"), &zed).is_none(),
            "alice never recorded zed",
        )?;

        p.reached();
        attempt(
            p,
            &w,
            "alice",
            "salvage of zed's revision with no flag",
            "zed-valid",
            &Evidence::Verified,
            refusal(&[]),
        )?;
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of zed's revision with --unattributed",
            "zed-valid",
            &Evidence::Unattributed,
            accepted(&[UNKNOWN_IDENTITY, "unk-shared", "unk-private", "gone-again"]),
        )?;
        p.target(
            ["UNK_SHARED", "UNK_PRIVATE", OWED_GONE]
                .iter()
                .all(|k| marked(&ran, k)),
            "every value is marked owed rotation, whatever its audience",
        );
        let bad = attempt(
            p,
            &w,
            "alice",
            "salvage of a revision whose signature does not verify, with --unattributed",
            "zed-tampered",
            &Evidence::Unattributed,
            refusal(&[]),
        )?;
        shows_none(p, "the tampered revision", &bad, &["unk-shared"]);

        let before = freeze(&w, "alice")?;
        let refused = driver::add_salvaged(
            w.m("alice"),
            "UNK_SHARED",
            "unk-shared",
            &tampered,
            Some("everyone"),
            &Evidence::Unattributed,
            Some(".murk"),
        );
        p.target(refused.refused(), "murk add --salvaged-from --unattributed refuses a revision whose signature does not verify");
        same(p, "that refused add", &w, "alice", &before)?;
        let private = driver::add_salvaged(
            w.m("alice"),
            "UNK_PRIVATE",
            "unk-private",
            &valid,
            Some("me"),
            &Evidence::Unattributed,
            Some(".murk"),
        );
        p.target(
            private.ok,
            "murk add --salvaged-from --unattributed accepts the valid revision",
        );
        let kept = driver::add_salvaged(
            w.m("alice"),
            OWED_GONE,
            "gone-again",
            &valid,
            Some("everyone"),
            &Evidence::Unattributed,
            Some(".murk"),
        );
        p.target(
            kept.ok,
            "murk add --salvaged-from --unattributed adds a value whose entry is already marked",
        );
        let v = w.vault("alice")?;
        p.target(
            v.revoked_at("UNK_PRIVATE").is_some(),
            "it sets the marker, on a private value too",
        );
        p.target(
            v.revoked_at(OWED_GONE).is_some(),
            "it never clears a marker",
        );
        Ok(())
    });
}

/// SPEC.md line 1473, "After `murk group confirm G`, a group member's branch
/// salvages without `--pair`."
///
/// erin's branch is signed by a pair alice holds on carol's word. Salvage is
/// refused with no evidence (the control); after `murk group confirm prod` with
/// the interactive comparison, the same salvage is accepted without
/// `--pair`.
///
/// Mutant: leave a group member's pair unverified after `group confirm`.
#[test]
fn row_pq_t_attr_group_confirm() {
    check("PQ-T-attr:group-confirm", |p| {
        let w = scene_erin()?;
        let erin = w.key("erin");
        let control = try_salvage(&w, "erin-stale", &Evidence::Verified)?;
        p.require(
            control.refused(),
            "control: salvage needs evidence before group confirm",
        )?;

        p.reached();
        let confirmed = driver::group_confirm(w.m("alice"), "prod", &Confirm::Interactive);
        p.note(format!("group confirm: {}", confirmed.summary()));
        p.target(confirmed.ok, "murk group confirm prod runs");
        p.target(
            verified(w.m("alice"), &erin),
            "group confirm verifies the member's pair",
        );
        attempt(
            p,
            &w,
            "alice",
            "salvage of erin's branch after group confirm, with no --pair",
            "erin-stale",
            &Evidence::Verified,
            accepted(&["from-erin"]),
        )?;
        Ok(())
    });
}

/// The lines of `ran` whose trimmed text starts with `start`.
fn starting(ran: &Ran, start: &str) -> Vec<String> {
    lines(ran)
        .into_iter()
        .filter(|l| l.trim_start().starts_with(start))
        .collect()
}

/// SPEC.md line 1473, "The banner states identity (with the evidence form),
/// content and time separately", and the banner of lines 1394-1406.
///
/// alice's own revision is attributed through a pair verified on this
/// machine; bob's through his pair verified before the removal ("the REMOVED
/// member … This shows that bob signed it, not that bob may"); carol's, whose
/// pair is unverified, through `--pair` and through `--bundle`; zed's, whom
/// alice never recorded, as UNKNOWN. Each banner has one `Identity:` line with
/// the evidence form, one `Content:` line that says UNTRUSTED and one
/// `Time:` line that says UNPROVEN, kept apart, the commit, the removed
/// member with the full recipient, the signer with the full pair, and the
/// question for the first 12 characters. With `--json` the banner and the
/// question go to stderr, and stdout is JSON under `"salvage": true`.
///
/// Mutant: fold content or time into the identity line, drop the evidence
/// form, or print the banner on stdout under `--json`.
#[test]
fn row_pq_t_attr_banner() {
    check("PQ-T-attr:banner", |p| {
        let w = revoked_attr_world(&Confirm::Yes)?;
        let (alice, bob, carol) = (w.key("alice"), w.key("bob"), w.key("carol"));
        let zed = Member::new("zed");
        let members = [
            alice.clone(),
            bob.clone(),
            carol.clone(),
            w.key("dave"),
            zed.clone(),
        ];
        for (rev, signer) in [
            ("by-alice", &alice),
            ("by-bob", &bob),
            ("by-carol", &carol),
            ("by-zed", &zed),
        ] {
            let v = revision(&w, &members, signer, |b| {
                b.shared("BANNER_VALUE", "banner-value")
            })?;
            commit_revision(&w, rev, &v)?;
        }

        p.reached();
        let arms: [(&str, &str, Evidence, &Member, &[&str]); 5] = [
            (
                "by-alice",
                "alice",
                Evidence::Verified,
                &alice,
                &["verified on this machine"],
            ),
            (
                "by-bob",
                "bob",
                Evidence::Verified,
                &bob,
                &["REMOVED member", "signed it, not that"],
            ),
            (
                "by-carol",
                "carol",
                Evidence::Pair(carol.recipient_fp(), carol.signer_fp()),
                &carol,
                &["--pair (typed)", "for this run only"],
            ),
            (
                "by-carol",
                "carol",
                Evidence::Bundle(carol.bundle(), true),
                &carol,
                &["--bundle", "for this run only"],
            ),
            (
                "by-zed",
                "zed",
                Evidence::Unattributed,
                &zed,
                &["UNKNOWN", UNKNOWN_IDENTITY],
            ),
        ];
        for (rev, name, evidence, signer, identity) in &arms {
            let what = format!("the banner of {rev} ({name}) under {evidence:?}");
            let ran = attempt(p, &w, "alice", &what, rev, evidence, accepted(&[]))?;
            let ident = starting(&ran, "Identity:");
            let commit = full_commit(&w, "alice", rev)?;
            p.target(
                ident.len() == 1
                    && identity
                        .iter()
                        .all(|f| ident[0].to_lowercase().contains(&f.to_lowercase())),
                format!("{what}: one Identity line, saying {identity:?}: {ident:?}"),
            );
            p.target(
                ident
                    .first()
                    .is_some_and(|l| !l.contains("UNTRUSTED") && !l.contains("UNPROVEN")),
                format!("{what}: identity is kept apart from content and time"),
            );
            p.target(
                starting(&ran, "Content:").len() == 1
                    && starting(&ran, "Content:")[0].contains("UNTRUSTED"),
                format!("{what}: one Content line, UNTRUSTED"),
            );
            p.target(
                starting(&ran, "Time:").len() == 1
                    && starting(&ran, "Time:")[0].contains("UNPROVEN"),
                format!("{what}: one Time line, UNPROVEN"),
            );
            for part in [
                "SALVAGE. murk salvage reads",
                "which this machine refuses to load",
                "removed from this vault on this machine",
                "Type the first 12 characters of commit",
                &commit[..6],
                &rfp(&bob),
                &format!("Signer: {name}"),
                &rfp(signer),
                &sfp(signer),
            ] {
                p.target(ran.says(part), format!("{what}: the banner says `{part}`"));
            }
        }
        let commit = full_commit(&w, "alice", "by-alice")?;
        let json = salvage_tty(
            w.m("alice"),
            "by-alice",
            &Evidence::Verified,
            &commit[..12],
            true,
            None,
            &[],
        );
        p.note(format!("--json: {}", json.summary()));
        p.target(
            json_of(&json).is_some_and(|v| json_has_string(&v, "banner-value")),
            "with --json stdout is JSON and carries the value",
        );
        p.target(
            json.stderr.contains("Content:")
                && json.stderr.contains("Type the first 12 characters"),
            "with --json the banner and the question go to stderr",
        );
        p.target(
            !json.stdout.contains("Content:") && !json.stdout.contains("SALVAGE."),
            "with --json the banner is not on stdout",
        );
        Ok(())
    });
}

/// A copy of `m`'s working vault in a directory that is not a git checkout,
/// as a machine of the same person.
fn outside_git(w: &World, m: &str) -> Result<Machine, String> {
    let source = w.m(m);
    let dir = w.root.path().join("outside");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::copy(source.dir.join(".murk"), dir.join(".murk")).map_err(|e| e.to_string())?;
    Ok(Machine {
        dir,
        ..source.clone()
    })
}

/// SPEC.md line 1473, "Salvage refuses outside git, with a grant key (before
/// any slot is opened), in the loss state, under `MURK_STRICT`, in agent
/// context, with no terminal (an unattended export, `--json` included), and
/// with a wrong commit prefix typed." Lines 1370 and 1392: salvage "refuses
/// under `MURK_STRICT` and in agent context, also on a terminal an agent can
/// type into"; "with no terminal it refuses, so it never exports unattended".
///
/// The control is alice's salvage of her own revision on a terminal, which
/// shows the value. Then each of these is refused, prints no value and writes
/// nothing: a copy of the vault outside git; a grant key; `MURK_STRICT=1`;
/// `MURK_AGENT=1` on a terminal; stdin piped (no terminal), with and without
/// `--json`; a wrong prefix, and an empty one; and, last, the loss state
/// (the trust file removed), which says the trust records are missing.
///
/// Mutant: drop one of those preconditions, or accept the confirmation
/// from a pipe.
#[test]
fn row_pq_t_attr_refusals() {
    check("PQ-T-attr:refusals", |p| {
        let w = revoked_attr_world(&Confirm::Yes)?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        driver::add(w.m("alice"), "GRANT_BASE", "grant-base", None).need("alice stores a value")?;
        driver::grant(
            w.m("alice"),
            "g1",
            &["GRANT_BASE"],
            &w.grant_file("g1"),
            false,
        )
        .need("alice mints a grant")?;
        w.commit_push("alice", "a grant")?;
        let v = revision(&w, &[alice, bob], &w.key("alice"), |b| {
            b.shared("REFUSE_VALUE", "refuse-me")
        })?;
        let commit = commit_revision(&w, "mine", &v)?;
        let prefix = commit[..12].to_string();
        let control = try_salvage(&w, "mine", &Evidence::Verified)?;
        p.require(
            control.ok && control.says("refuse-me"),
            format!(
                "control: salvage of alice's own revision on a terminal shows the value ({})",
                control.summary()
            ),
        )?;
        let outside = outside_git(&w, "alice")?;
        let grant_file = w.grant_file("g1").display().to_string();
        let other = full_commit(&w, "alice", "main")?;

        p.reached();
        let machine = w.m("alice");
        let refuse = |p: &mut Probe, what: &str, ran: Ran| -> Result<Ran, String> {
            p.note(format!("{what}: {}", ran.summary()));
            p.target(ran.refused(), format!("{what} is refused"));
            shows_none(p, what, &ran, &["refuse-me"]);
            Ok(ran)
        };
        let before = freeze(&w, "alice")?;
        refuse(
            p,
            "salvage outside git",
            salvage_tty(
                &outside,
                &commit,
                &Evidence::Verified,
                &prefix,
                false,
                None,
                &[],
            ),
        )?;
        refuse(
            p,
            "salvage with a grant key",
            salvage_tty(
                machine,
                "mine",
                &Evidence::Verified,
                &prefix,
                false,
                None,
                &[("MURK_KEY_FILE", grant_file.as_str())],
            ),
        )?;
        refuse(
            p,
            "salvage under MURK_STRICT",
            salvage_tty(
                machine,
                "mine",
                &Evidence::Verified,
                &prefix,
                false,
                None,
                &[("MURK_STRICT", "1")],
            ),
        )?;
        refuse(
            p,
            "salvage in agent context, on a terminal",
            salvage_tty(
                machine,
                "mine",
                &Evidence::Verified,
                &prefix,
                false,
                None,
                &[("MURK_AGENT", "1")],
            ),
        )?;
        refuse(
            p,
            "salvage with no terminal",
            driver::salvage(machine, "mine", &Evidence::Verified, &prefix, false, None),
        )?;
        refuse(
            p,
            "salvage with no terminal, --json",
            driver::salvage(machine, "mine", &Evidence::Verified, &prefix, true, None),
        )?;
        refuse(
            p,
            "salvage with a wrong prefix typed",
            salvage_tty(
                machine,
                "mine",
                &Evidence::Verified,
                &other[..12],
                false,
                None,
                &[],
            ),
        )?;
        refuse(
            p,
            "salvage with nothing typed",
            salvage_tty(machine, "mine", &Evidence::Verified, "", false, None, &[]),
        )?;
        same(p, "the refused salvages", &w, "alice", &before)?;

        let pq = driver::pq_file(machine).ok_or("alice has no trust file")?;
        fs::remove_file(&pq).map_err(|e| e.to_string())?;
        let lost = refuse(
            p,
            "salvage in the loss state",
            salvage_tty(
                machine,
                "mine",
                &Evidence::Verified,
                &prefix,
                false,
                None,
                &[],
            ),
        )?;
        p.target(
            lost.says(LOSS),
            "the loss state says the trust records are missing or cannot be read",
        );
        Ok(())
    });
}

/// SPEC.md line 1473, "A value holding newlines and terminal escape sequences
/// prints on one escaped line and cannot fake the banner or the owed-rotation
/// label", and line 1408: "escaped as `murk diff --show-values` escapes them
/// (`.env` quoting, every control and invisible character escaped), so a value
/// cannot fake the banner or a label. `--json` carries the exact bytes".
///
/// alice's revision holds a shared value with newlines, a forged banner line,
/// a forged identity line, an escape sequence, a bell and invisible
/// characters, and a private value whose text forges the owed-rotation mark
/// after a newline. The terminal output has one banner and one identity
/// line, no raw control or invisible character, no line that begins with
/// the forged text, and each value on one line with its name; `--json`
/// carries the exact bytes.
///
/// Mutant: print a value unescaped, or escape the newline but not the escape
/// character.
#[test]
fn row_pq_t_attr_escaped_values() {
    const NASTY: &str = "first\nSALVAGE. forged banner\n\u{1b}[2Jhidden\u{7}\u{202e}\u{200b}\nIdentity: CONFIRMED forged\nlast";
    const FAKE_MARK: &str = "ok\nRotate it at its source: forged mark";
    check("PQ-T-attr:escaped-values", |p| {
        let w = revoked_attr_world(&Confirm::Yes)?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let v = revision(&w, &[alice.clone(), bob], &alice, |b| {
            b.shared("NASTY_SHARED", NASTY)
                .private(&alice, "FAKE_MARK_PRIVATE", FAKE_MARK)
        })?;
        let commit = commit_revision(&w, "nasty", &v)?;

        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of a revision with hostile values",
            "nasty",
            &Evidence::Verified,
            accepted(&[]),
        )?;
        let screen = text(&ran);
        p.target(
            !screen
                .chars()
                .any(|c| matches!(c, '\u{1b}' | '\u{7}' | '\u{202e}' | '\u{200b}')),
            "no raw escape, bell or invisible character reaches the terminal",
        );
        p.target(
            starting(&ran, "SALVAGE.").len() == 1 && starting(&ran, "Identity:").len() == 1,
            "there is one banner and one identity line: the value forged none",
        );
        p.target(
            [
                "SALVAGE. forged banner",
                "Identity: CONFIRMED forged",
                "last",
                "Rotate it at its source: forged mark",
            ]
            .iter()
            .all(|start| starting(&ran, start).is_empty()),
            "no line begins with text from inside a value",
        );
        p.target(
            value_line(&ran, "NASTY_SHARED").is_some_and(|l| l.contains("forged banner")),
            "the shared value prints on one line, with its name",
        );
        p.target(
            value_line(&ran, "FAKE_MARK_PRIVATE").is_some_and(|l| l.contains("forged mark")),
            "the private value prints on one line, with its name",
        );
        p.target(
            !marked(&ran, "FAKE_MARK_PRIVATE")
                || starting(&ran, "Rotate it at its source: forged mark").is_empty(),
            "the forged mark in a value is not a label",
        );
        let json = salvage_tty(
            w.m("alice"),
            "nasty",
            &Evidence::Verified,
            &commit[..12],
            true,
            None,
            &[],
        );
        p.note(format!("--json: {}", json.summary()));
        p.target(
            json_of(&json)
                .is_some_and(|v| json_has_string(&v, NASTY) && json_has_string(&v, FAKE_MARK)),
            "--json carries the exact bytes of both values",
        );
        p.target(
            json_of(&json).is_some_and(|v| json_has_true(&v, "salvage")),
            "--json says \"salvage\": true",
        );
        Ok(())
    });
}

fn json_has_true(v: &serde_json::Value, key: &str) -> bool {
    match v {
        serde_json::Value::Object(o) => {
            o.get(key) == Some(&serde_json::Value::Bool(true))
                || o.values().any(|x| json_has_true(x, key))
        }
        serde_json::Value::Array(a) => a.iter().any(|x| json_has_true(x, key)),
        _ => false,
    }
}

// ── The replay command (SPEC.md line 1473) ──

const ODD: &str = "odd dir's $HOME.murk";

/// alice alone, with her vault at a path with a space, a quote and a `$`:
/// she authorized bob and revoked him.
fn scene_odd_path() -> Result<World, String> {
    let mut w = World::new()?;
    w.machine("alice", "alice")?;
    let alice = w.m("alice").clone();
    let bob = w.person("bob")?;
    at_vault(&alice, ODD, &["init", "--pq"], "alice\n").need("murk init --pq at the odd path")?;
    w.git("alice", &["checkout", "-q", "-B", "main"])?;
    at_vault(
        &alice,
        ODD,
        &[
            "circle",
            "authorize",
            &bob.bundle(),
            "--name",
            "bob",
            "--yes",
        ],
        "",
    )
    .need("alice authorizes bob")?;
    at_vault(&alice, ODD, &["add", "BASE_ODD"], "base\n").need("alice stores a value")?;
    w.commit("alice", "a vault at an odd path")?;
    at_vault(&alice, ODD, &["circle", "revoke", "bob", "--yes"], "").need("alice revokes bob")?;
    w.commit("alice", "revoke bob")?;
    Ok(w)
}

/// One replay of the odd-path row.
struct Replay {
    rev: &'static str,
    evidence: Evidence,
    key: &'static str,
    value: &'static str,
    /// What the printed command must carry besides the vault and the commit.
    needles: Vec<String>,
    /// What is typed before the value: the answer to a bundle comparison.
    answers: &'static str,
    json: bool,
}

/// SPEC.md line 1473, "The replay command for a vault path holding spaces,
/// quotes and `$`, run in a shell, and the `--json` argv, both reach the same
/// vault, key and group; the command printed after `--pair`, `--bundle` or
/// `--unattributed` carries it, in both forms, and each, run as emitted, is
/// accepted and sets the marker. It carries the resolved full commit id and
/// `--vault P`." Line 1413: "Every argument … is shell-quoted in POSIX single
/// quotes, so a path with spaces or shell characters replays to the same
/// target; `--json` gives the command as an argv array".
///
/// alice's vault is at `odd dir's $HOME.murk`. For revisions of hers and of
/// zed's (whom she never recorded), salvage with `--vault P` prints the
/// replay command; run in `sh` it adds the value to the same vault with the
/// marker set. The same holds for the command printed after `--pair`,
/// `--bundle` and `--unattributed` (each carries its flag), and for the argv
/// `--json` gives (the path is one element, exact).
///
/// Mutant: quote the vault path wrongly, drop the flag from the printed
/// command, or print the ref instead of the full commit id.
#[test]
fn row_pq_t_attr_replay_odd_path() {
    check("PQ-T-attr:replay-odd-path", |p| {
        let w = scene_odd_path()?;
        let alice = w.m("alice");
        let id = Vault4::parse(&fs::read(alice.dir.join(ODD)).map_err(|e| e.to_string())?)?
            .vault_id()
            .ok_or("the vault has no id")?;
        let (me, bob, zed) = (w.key("alice"), w.key("bob"), Member::new("zed"));
        let mine = revision_with_id(id, &[me.clone(), bob.clone()], &me, |b| {
            b.shared("REPLAY_ONE", "one").shared("REPLAY_FIVE", "five")
        });
        let theirs = revision_with_id(id, &[me.clone(), bob, zed.clone()], &zed, |b| {
            b.shared("REPLAY_TWO", "two")
                .shared("REPLAY_THREE", "three")
                .shared("REPLAY_FOUR", "four")
                .shared("REPLAY_SIX", "six")
        });
        commit_revision_at(&w, "ra", ODD, &mine)?;
        commit_revision_at(&w, "rz", ODD, &theirs)?;
        let zed_pair = Evidence::Pair(zed.recipient_fp(), zed.signer_fp());
        let pair_needles = vec!["--pair".to_string(), rfp(&zed), sfp(&zed)];
        let replays = [
            Replay {
                rev: "ra",
                evidence: Evidence::Verified,
                key: "REPLAY_ONE",
                value: "one",
                needles: vec![],
                answers: "",
                json: false,
            },
            Replay {
                rev: "rz",
                evidence: zed_pair.clone(),
                key: "REPLAY_TWO",
                value: "two",
                needles: pair_needles.clone(),
                answers: "",
                json: false,
            },
            Replay {
                rev: "rz",
                evidence: Evidence::Bundle(zed.bundle(), true),
                key: "REPLAY_THREE",
                value: "three",
                needles: vec!["--bundle".into()],
                answers: "y\n",
                json: false,
            },
            Replay {
                rev: "rz",
                evidence: Evidence::Unattributed,
                key: "REPLAY_FOUR",
                value: "four",
                needles: vec!["--unattributed".into()],
                answers: "",
                json: false,
            },
            Replay {
                rev: "ra",
                evidence: Evidence::Verified,
                key: "REPLAY_FIVE",
                value: "five",
                needles: vec![],
                answers: "",
                json: true,
            },
            Replay {
                rev: "rz",
                evidence: zed_pair,
                key: "REPLAY_SIX",
                value: "six",
                needles: pair_needles,
                answers: "",
                json: true,
            },
        ];

        p.reached();
        for r in &replays {
            let what = format!(
                "the replay of {} ({}{})",
                r.key,
                r.rev,
                if r.json { ", --json" } else { "" }
            );
            let commit = full_commit(&w, "alice", r.rev)?;
            let ran = salvage_tty(
                alice,
                r.rev,
                &r.evidence,
                &commit[..12],
                r.json,
                Some(ODD),
                &[],
            );
            p.note(format!("{what}: salvage {}", ran.summary()));
            p.target(ran.ok, format!("{what}: salvage --vault P is accepted"));
            let stdin = format!("{}{}", r.answers, r.value);
            let added = if r.json {
                let argv = replay_argv(&ran, r.key);
                p.target(
                    argv.as_ref().is_some_and(|a| {
                        a.first().map(String::as_str) == Some("murk")
                            && a.windows(2).any(|v| v[0] == "--vault" && v[1] == ODD)
                            && a.contains(&commit)
                            && r.needles.iter().all(|n| a.contains(n))
                    }),
                    format!("{what}: the argv carries the exact path, the full commit id and the evidence"),
                );
                match argv {
                    Some(a) => run_plain(alice, &a[1..], &[], &stdin),
                    None => broken("no replay argv"),
                }
            } else {
                let line = replay_line(&ran, r.key);
                p.target(
                    line.as_ref().is_some_and(|l| {
                        l.contains(&sh_quote(ODD))
                            && l.contains(&commit)
                            && r.needles.iter().all(|n| l.contains(n))
                    }),
                    format!("{what}: the command quotes the path in single quotes and carries the full commit id and the evidence: {line:?}"),
                );
                match line {
                    Some(l) => run_sh(alice, &l, &stdin),
                    None => broken("no replay command"),
                }
            };
            p.note(format!("{what}: replay {}", added.summary()));
            p.target(
                added.ok,
                format!("{what}: the command, run as printed, is accepted"),
            );
            let file = fs::read(alice.dir.join(ODD)).map_err(|e| e.to_string())?;
            p.target(
                Vault4::parse(&file).is_ok_and(|v| v.revoked_at(r.key).is_some()),
                format!("{what}: it sets the marker in the vault at the odd path"),
            );
            p.target(
                at_vault(alice, ODD, &["export", "--json"], "")
                    .values()
                    .get(r.key)
                    .map(String::as_str)
                    == Some(r.value),
                format!("{what}: the value is in the same vault, under the same key"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1473, "It carries the resolved full commit id and `--vault P`,
/// also when `REV` was a branch name; `murk add --salvaged-from` refuses a
/// branch name and a short commit id", and line 1415: "`--salvaged-from`
/// takes only a full 40- or 64-character commit id, and refuses a ref name or a
/// short id: "--salvaged-from needs the full commit id that murk salvage
/// printed"".
///
/// Salvage by the branch name `old-work` prints a command that carries the
/// full commit id and an explicit `--vault`, not the branch name, in text and
/// in the `--json` argv. `murk add --salvaged-from` with the branch name, a
/// 12-character id and a 7-character id is refused with that message and
/// writes nothing; with the full id it is accepted.
///
/// Mutant: print the ref the user typed, or accept a ref or a short id in
/// `--salvaged-from`.
#[test]
fn row_pq_t_attr_full_commit() {
    check("PQ-T-attr:full-commit", |p| {
        let w = scene_owed()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let v = revision(&w, &[alice.clone(), bob], &alice, |b| {
            b.shared("FULL_SHARED", "full-value")
        })?;
        let commit = commit_revision(&w, "old-work", &v)?;

        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage by a branch name",
            "old-work",
            &Evidence::Verified,
            accepted(&["full-value"]),
        )?;
        let line = replay_line(&ran, "FULL_SHARED");
        p.target(
            line.as_ref().is_some_and(|l| {
                l.contains(&commit) && l.contains("--vault") && !l.contains("old-work")
            }),
            format!("the printed command carries the full commit id and --vault, not the branch name: {line:?}"),
        );
        let json = salvage_tty(
            w.m("alice"),
            "old-work",
            &Evidence::Verified,
            &commit[..12],
            true,
            None,
            &[],
        );
        let argv = replay_argv(&json, "FULL_SHARED");
        p.target(
            argv.as_ref().is_some_and(|a| {
                a.windows(2)
                    .any(|v| v[0] == "--salvaged-from" && v[1] == commit)
                    && a.windows(2).any(|v| v[0] == "--vault")
            }),
            format!("the --json argv carries the full commit id and --vault: {argv:?}"),
        );
        for (what, rev) in [
            ("a branch name", "old-work"),
            ("a 12-character id", &commit[..12]),
            ("a 7-character id", &commit[..7]),
        ] {
            let before = freeze(&w, "alice")?;
            let ran = driver::add_salvaged(
                w.m("alice"),
                "FULL_SHARED",
                "full-value",
                rev,
                Some("everyone"),
                &Evidence::Verified,
                Some(".murk"),
            );
            p.note(format!("--salvaged-from {what}: {}", ran.summary()));
            p.target(
                ran.refused() && ran.says(FULL_COMMIT),
                format!("--salvaged-from {what} is refused with the SPEC's message"),
            );
            same(p, &format!("--salvaged-from {what}"), &w, "alice", &before)?;
        }
        let ok = driver::add_salvaged(
            w.m("alice"),
            "FULL_SHARED",
            "full-value",
            &commit,
            Some("everyone"),
            &Evidence::Verified,
            Some(".murk"),
        );
        p.target(ok.ok, "--salvaged-from with the full commit id is accepted");
        Ok(())
    });
}

/// SPEC.md line 1473, "The printed command for a group value carries `--group
/// G`; `murk add --salvaged-from` without `--group`, with another audience, or
/// for a group the current vault no longer has, is refused and writes
/// nothing. Salvage prints only the `--salvaged-from` command for a marked
/// value." Line 1413.
///
/// alice's revision holds a shared value and a value of the group `prod`
/// (alice and bob in it). Salvage prints `--group 'prod'` for the group value
/// and `--group 'everyone'` for the shared one, and no plain `murk add`. The
/// add of the group value is refused while `prod` does not exist ("no longer
/// exists here"), then, once alice created `prod`, without `--group`, with
/// `everyone` and with `me`; each writes nothing. With `--group prod` it is
/// accepted and the value is in `prod`, not shared.
///
/// Mutant: accept `--salvaged-from` without `--group`, or republish a group
/// value as shared.
#[test]
fn row_pq_t_attr_group() {
    check("PQ-T-attr:group", |p| {
        let w = scene_owed()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let members = [alice.clone(), bob.clone()];
        let v = revision(&w, &members, &alice, |b| {
            b.group("prod", &members)
                .grouped("prod", "GROUP_VALUE", "group-value")
                .shared("GROUP_SHARED", "shared-value")
        })?;
        let commit = commit_revision(&w, "old-prod", &v)?;

        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of a revision with a group value",
            "old-prod",
            &Evidence::Verified,
            accepted(&["group-value", "shared-value"]),
        )?;
        p.target(
            replay_line(&ran, "GROUP_VALUE").is_some_and(|l| l.contains(&sh_quote("prod"))),
            "the printed command for the group value carries --group 'prod'",
        );
        p.target(
            replay_line(&ran, "GROUP_SHARED").is_some_and(|l| l.contains(&sh_quote("everyone"))),
            "the printed command for the shared value carries --group 'everyone'",
        );
        p.target(
            lines(&ran)
                .iter()
                .filter(|l| l.contains("murk add"))
                .all(|l| l.contains("--salvaged-from")),
            "salvage prints only the --salvaged-from command, never a plain murk add",
        );
        let try_add = |group: Option<&str>| {
            driver::add_salvaged(
                w.m("alice"),
                "GROUP_VALUE",
                "group-value",
                &commit,
                group,
                &Evidence::Verified,
                Some(".murk"),
            )
        };
        let before = freeze(&w, "alice")?;
        let gone = try_add(Some("prod"));
        p.target(
            gone.refused() && gone.says(NO_GROUP),
            "the add is refused while prod does not exist, with the SPEC's message",
        );
        same(p, "the add while prod does not exist", &w, "alice", &before)?;
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        let before = freeze(&w, "alice")?;
        for (what, group) in [
            ("without --group", None),
            ("with --group everyone", Some("everyone")),
            ("with --group me", Some("me")),
        ] {
            let ran = try_add(group);
            p.target(ran.refused(), format!("the add {what} is refused"));
        }
        same(p, "the refused adds", &w, "alice", &before)?;
        let ok = try_add(Some("prod"));
        p.target(ok.ok, "the add with --group prod is accepted");
        let live = w.vault("alice")?;
        p.target(
            live.json
                .at(&["secrets", "GROUP_VALUE", "grouped", "prod"])
                .is_some()
                && live
                    .json
                    .at(&["secrets", "GROUP_VALUE", "shared"])
                    .and_then(Json::as_str)
                    .is_none_or(str::is_empty),
            "the value is in prod and is not republished as shared",
        );
        Ok(())
    });
}

/// SPEC.md line 1473, "A plain `murk add` of a name the current vault lacks
/// warns after a recorded removal", and line 1415: "this machine recorded a
/// removal from this vault. If this value comes from a revision from before
/// it, add it with the command `murk salvage` prints, so it keeps its
/// rotation debt".
///
/// alice, who recorded bob's removal, adds a name the vault lacks: it
/// succeeds and warns. Adding the same name again (now held) does not warn,
/// and carol, whose machine has recorded no removal, adding a new name does
/// not warn.
///
/// Mutant: warn on every plain add, or never.
#[test]
fn row_pq_t_attr_plain_add_warning() {
    check("PQ-T-attr:plain-add-warning", |p| {
        let w = scene_owed()?;
        p.require(
            driver::pq_records(w.m("alice")).is_some_and(|r| !r.removed.is_empty()),
            "alice recorded a removal",
        )?;
        p.require(
            driver::pq_records(w.m("carol")).is_some_and(|r| r.removed.is_empty()),
            "carol recorded none",
        )?;

        p.reached();
        let first = driver::add(w.m("alice"), "PLAIN_NEW", "plain-one", None);
        p.note(format!("plain add: {}", first.summary()));
        p.target(first.ok, "the plain add of a new name succeeds");
        p.target(
            first.says(PLAIN_ADD_WARNING)
                && first.says("murk salvage")
                && first.says("rotation debt"),
            "it warns with the SPEC's message",
        );
        let again = driver::add(w.m("alice"), "PLAIN_NEW", "plain-two", None);
        p.target(
            again.ok && !again.says(PLAIN_ADD_WARNING),
            "a name the vault holds does not warn",
        );
        let carol = driver::add(w.m("carol"), "PLAIN_CAROL", "carol", None);
        p.target(
            carol.ok && !carol.says(PLAIN_ADD_WARNING),
            "a machine with no recorded removal does not warn",
        );
        Ok(())
    });
}

/// SPEC.md line 1473, "`murk add --salvaged-from` asks for no prefix, and
/// refuses under `MURK_STRICT`, in agent context, outside git, with a grant
/// key and in the loss state", and line 1415: "`murk add --salvaged-from`
/// shows no value of the revision, so it asks for no typed commit prefix: the
/// full commit id on its command line is the confirmation".
///
/// The control adds a value with only the value on a pipe (no terminal, no
/// prefix) and succeeds. Then each of `MURK_STRICT=1`, `MURK_AGENT=1`, a copy
/// of the vault outside git, a grant key and, last, the loss state is
/// refused and writes nothing.
///
/// Mutant: ask for a prefix, or drop one of the refusals.
#[test]
fn row_pq_t_add_salvaged_refusals() {
    check("PQ-T-add-salvaged:refusals", |p| {
        let w = scene_owed()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        driver::add(w.m("alice"), "GRANT_BASE", "grant-base", None).need("alice stores a value")?;
        driver::grant(
            w.m("alice"),
            "g1",
            &["GRANT_BASE"],
            &w.grant_file("g1"),
            false,
        )
        .need("alice mints a grant")?;
        w.commit_push("alice", "a grant")?;
        let v = revision(&w, &[alice, bob], &w.key("alice"), |b| {
            b.shared("ADD_CONTROL", "control")
                .shared("ADD_REFUSED", "refused")
        })?;
        let commit = commit_revision(&w, "old", &v)?;
        let outside = outside_git(&w, "alice")?;
        let grant_file = w.grant_file("g1").display().to_string();
        let args: Vec<String> = [
            "add",
            "ADD_REFUSED",
            "--salvaged-from",
            commit.as_str(),
            "--vault",
            ".murk",
            "--group",
            "everyone",
        ]
        .map(String::from)
        .to_vec();

        p.reached();
        let control = driver::add_salvaged(
            w.m("alice"),
            "ADD_CONTROL",
            "control",
            &commit,
            Some("everyone"),
            &Evidence::Verified,
            Some(".murk"),
        );
        p.note(format!("control add: {}", control.summary()));
        p.target(
            control.ok,
            "murk add --salvaged-from runs with the value on a pipe and no prefix",
        );
        let before = freeze(&w, "alice")?;
        let runs = [
            (
                "under MURK_STRICT",
                w.m("alice"),
                vec![("MURK_STRICT", "1")],
            ),
            ("in agent context", w.m("alice"), vec![("MURK_AGENT", "1")]),
            ("outside git", &outside, vec![]),
            (
                "with a grant key",
                w.m("alice"),
                vec![("MURK_KEY_FILE", grant_file.as_str())],
            ),
        ];
        for (what, machine, env) in &runs {
            let ran = run_plain(machine, &args, env, "refused");
            p.note(format!("{what}: {}", ran.summary()));
            p.target(
                ran.refused(),
                format!("murk add --salvaged-from {what} is refused"),
            );
        }
        same(p, "the refused adds", &w, "alice", &before)?;
        let pq = driver::pq_file(w.m("alice")).ok_or("alice has no trust file")?;
        fs::remove_file(&pq).map_err(|e| e.to_string())?;
        let lost = run_plain(w.m("alice"), &args, &[], "refused");
        p.target(
            lost.refused() && lost.says(LOSS),
            "murk add --salvaged-from in the loss state is refused, with the loss message",
        );
        Ok(())
    });
}

// ── Owed rotations after salvage (SPEC.md line 1474) ──

const OWED_SHARED: &str = "OWED_SHARED";
const OWED_BOB_GROUP: &str = "OWED_BOB_GROUP";
const OWED_CLEAN_GROUP: &str = "OWED_CLEAN_GROUP";
const OWED_HIDDEN_GROUP: &str = "OWED_HIDDEN_GROUP";
const OWED_PLAIN_PRIVATE: &str = "OWED_PLAIN_PRIVATE";
const OWED_REVOKED_PRIVATE: &str = "OWED_REVOKED_PRIVATE";
const OWED_GONE: &str = "OWED_GONE";

/// alice, bob and carol. alice made the group `gone` with bob and stored
/// `OWED_GONE` in it, then revoked bob with `--delete-groups gone`, which
/// deleted the value's slot and marked its entry `revoked_at`. bob is
/// removed on alice's machine; carol has not pulled.
fn scene_owed() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::group_create(w.m("alice"), "gone").need("alice creates gone")?;
    driver::group_add(w.m("alice"), "gone", "bob", &Confirm::Yes).need("alice adds bob to gone")?;
    driver::add(w.m("alice"), OWED_GONE, "gone-old", Some("gone"))
        .need("alice stores a gone value")?;
    w.commit_push("alice", "gone with bob")?;
    let delete = Revoke {
        delete_groups: vec!["gone".to_string()],
        allow_orphan: false,
    };
    driver::revoke(w.m("alice"), "bob", &delete).need("alice revokes bob and deletes gone")?;
    w.commit_push("alice", "revoke bob, delete gone")?;
    if w.vault("alice")?.revoked_at(OWED_GONE).is_none() {
        return Err("the deletion did not mark OWED_GONE revoked_at".into());
    }
    Ok(w)
}

/// A revision of alice's, signed by her, on the branch `old`, with one value
/// of each kind salvage marks or leaves alone:
/// - `OWED_SHARED`, shared: marked;
/// - `OWED_BOB_GROUP`, in `bobgrp` with bob: marked;
/// - `OWED_CLEAN_GROUP`, in `cgrp` (alice, carol), never bob's: not marked;
/// - `OWED_HIDDEN_GROUP`, in `hidden`, whose meta does not list alice though
///   its wrap opens for her: marked, counted as readable;
/// - `OWED_PLAIN_PRIVATE`, alice's private value: not marked;
/// - `OWED_REVOKED_PRIVATE`, alice's private value whose entry in the
///   revision carries `revoked_at`: marked;
/// - `OWED_GONE`, alice's private value whose entry in the current vault
///   carries `revoked_at`: marked.
///
/// Returns the commit id.
fn owed_revision(w: &World) -> Result<String, String> {
    let (alice, bob, carol) = (w.key("alice"), w.key("bob"), w.key("carol"));
    let members = [alice.clone(), bob.clone(), carol.clone()];
    let mut v = revision(w, &members, &alice, |b| {
        b.shared(OWED_SHARED, "owed-shared")
            .group("bobgrp", &[alice.clone(), bob.clone()])
            .grouped("bobgrp", OWED_BOB_GROUP, "owed-bob-group")
            .group("cgrp", &[alice.clone(), carol.clone()])
            .grouped("cgrp", OWED_CLEAN_GROUP, "owed-clean-group")
            .group("hidden", &[alice.clone(), carol.clone()])
            .grouped("hidden", OWED_HIDDEN_GROUP, "owed-hidden")
            .private(&alice, OWED_PLAIN_PRIVATE, "owed-plain")
            .private(&alice, OWED_REVOKED_PRIVATE, "owed-revoked")
            .private(&alice, OWED_GONE, "owed-gone")
    })?;
    let me = rfp(&alice);
    forge::edit_meta(&mut v, &alice, |meta| {
        if let Some(list) = meta
            .pointer_mut("/groups/hidden")
            .and_then(|l| l.as_array_mut())
        {
            list.retain(|x| x.as_str() != Some(me.as_str()));
        }
    })?;
    let mut entry = Json::obj();
    entry.set("description", Json::str(""));
    entry.set("revoked_at", Json::str("2026-12-05T00:00:00Z"));
    v.json
        .get_mut("schema")
        .ok_or("the revision has no schema")?
        .set(OWED_REVOKED_PRIVATE, entry);
    v.sign(&alice);
    if !v.signature_verifies() {
        return Err("the revision does not verify".into());
    }
    commit_revision(w, "old", &v)
}

/// The values of `owed_revision`: key, text, marked, and why.
const OWED_VALUES: [(&str, &str, bool, &str); 7] = [
    (OWED_SHARED, "owed-shared", true, "a shared value"),
    (
        OWED_BOB_GROUP,
        "owed-bob-group",
        true,
        "a value of a group the removed member was in",
    ),
    (
        OWED_HIDDEN_GROUP,
        "owed-hidden",
        true,
        "a value of a group whose membership the revision's meta does not show this key",
    ),
    (
        OWED_REVOKED_PRIVATE,
        "owed-revoked",
        true,
        "a value whose entry in the revision carries revoked_at",
    ),
    (
        OWED_GONE,
        "owed-gone",
        true,
        "a value whose current entry carries revoked_at",
    ),
    (
        OWED_CLEAN_GROUP,
        "owed-clean-group",
        false,
        "a value of a group the removed member was never in",
    ),
    (
        OWED_PLAIN_PRIVATE,
        "owed-plain",
        false,
        "one of alice's own private values",
    ),
];

/// SPEC.md line 1474, "Salvage marks a value whose source or current entry has
/// `revoked_at`, a `shared` value, a value of a group the removed member was
/// in, and one of a group whose membership it cannot see", and the two
/// conditions of line 1411. The mark reads (line 1413) "a removed member could
/// read this value, or it already owes a rotation. Rotate it at its source;
/// do not add it again as it is".
///
/// Salvage of the revision of [`owed_revision`] marks the shared value, the
/// value of bob's group, the value of the group whose meta hides alice, the
/// private value whose revision entry has `revoked_at` and the one whose
/// current entry has it; and leaves unmarked a group value bob never could
/// read and alice's plain private value.
///
/// Mutant: mark by audience only, or ignore `revoked_at` of the current entry
/// or of the revision's.
#[test]
fn row_pq_t_owed_marks() {
    check("PQ-T-owed:marks", |p| {
        let w = scene_owed()?;
        owed_revision(&w)?;
        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of the revision with every kind of value",
            "old",
            &Evidence::Verified,
            accepted(&[]),
        )?;
        for (key, value, owed, why) in &OWED_VALUES {
            p.target(ran.says(value), format!("salvage shows {key}"));
            p.target(
                marked(&ran, key) == *owed,
                format!(
                    "{key} ({why}) is {}marked owed rotation",
                    if *owed { "" } else { "not " }
                ),
            );
        }
        p.target(
            marked(&ran, OWED_SHARED) && ran.says(MARK),
            "the mark reads \"Rotate it at its source; do not add it again as it is\"",
        );
        Ok(())
    });
}

/// SPEC.md line 1474, "Adding a marked value again with `murk add
/// --salvaged-from REV` sets `revoked_at`, and `murk doctor` reports it", and
/// line 1415: "sets `revoked_at` when the value equals one salvage marks for
/// that name there".
///
/// `OWED_SHARED` is marked and is not in alice's vault. `murk add
/// --salvaged-from` with the command salvage offers puts it there with
/// `revoked_at`, and `murk doctor` reports it from then on (not before).
///
/// Mutant: let `--salvaged-from` add a marked value without the marker, or
/// let `murk doctor` skip a marker on an added value.
#[test]
fn row_pq_t_owed_add_sets_marker() {
    check("PQ-T-owed:add-sets-marker", |p| {
        let w = scene_owed()?;
        let commit = owed_revision(&w)?;
        let alice = w.m("alice");
        p.require(
            !driver::doctor(alice).says(OWED_SHARED),
            "control: doctor does not report OWED_SHARED yet",
        )?;
        p.reached();
        let added = driver::add_salvaged(
            alice,
            OWED_SHARED,
            "owed-shared",
            &commit,
            Some("everyone"),
            &Evidence::Verified,
            Some(".murk"),
        );
        p.note(format!("add --salvaged-from: {}", added.summary()));
        p.target(added.ok, "murk add --salvaged-from adds the marked value");
        p.target(
            w.vault("alice")?.revoked_at(OWED_SHARED).is_some(),
            "the entry carries revoked_at",
        );
        let doctor = driver::doctor(alice);
        p.note(format!("doctor: {}", doctor.summary()));
        p.target(doctor.says(OWED_SHARED), "murk doctor reports it");
        Ok(())
    });
}

/// SPEC.md line 1474, "a plain `murk add` reads no other revision and keeps an
/// existing `revoked_at`; so does a plain `murk add` of a different value",
/// and line 1415: "A plain `murk add KEY`, salvaged or not, keeps
/// `revoked_at` on an entry that has it … Without `--salvaged-from`, `murk
/// add` reads no other revision."
///
/// After `OWED_SHARED` was added again from the revision, a plain `murk add`
/// of the same value, of another value, and (for `OWED_GONE`, whose entry
/// alice's own revoke marked) of a new value, each keep the marker. A plain
/// add of a name the vault lacks, with the text of the revision's value, sets
/// no marker: it reads no other revision.
///
/// Mutant: clear `revoked_at` on a plain add, or set it from another
/// revision.
#[test]
fn row_pq_t_owed_plain_add_keeps() {
    check("PQ-T-owed:plain-add-keeps", |p| {
        let w = scene_owed()?;
        let commit = owed_revision(&w)?;
        let alice = w.m("alice");
        driver::add_salvaged(
            alice,
            OWED_SHARED,
            "owed-shared",
            &commit,
            Some("everyone"),
            &Evidence::Verified,
            Some(".murk"),
        )
        .need("alice adds the marked value again")?;
        p.require(
            w.vault("alice")?.revoked_at(OWED_SHARED).is_some()
                && w.vault("alice")?.revoked_at(OWED_GONE).is_some(),
            "both entries carry revoked_at",
        )?;
        p.reached();
        for (what, key, value, group) in [
            ("the same value", OWED_SHARED, "owed-shared", None),
            ("another value", OWED_SHARED, "another", None),
            (
                "a new value on the entry the delete-groups revoke marked",
                OWED_GONE,
                "gone-new",
                Some("everyone"),
            ),
        ] {
            let ran = driver::add(alice, key, value, group);
            p.note(format!("plain add of {what}: {}", ran.summary()));
            p.target(ran.ok, format!("a plain add of {what} runs"));
            p.target(
                w.vault("alice")?.revoked_at(key).is_some(),
                format!("a plain add of {what} keeps revoked_at on {key}"),
            );
        }
        let plain = driver::add(alice, OWED_BOB_GROUP, "owed-bob-group", None);
        p.target(plain.ok, "a plain add of a name the vault lacks runs");
        p.target(
            w.vault("alice")?.revoked_at(OWED_BOB_GROUP).is_none(),
            "a plain add reads no other revision: it sets no marker from the stale one",
        );
        Ok(())
    });
}

/// SPEC.md line 1474, "Only `murk rotate KEY` or `murk add KEY --rotated`
/// clears it … After `--delete-groups` deleted a slot, `murk rotate` refuses
/// and `murk add KEY --rotated` clears it, and `murk doctor` stops reporting
/// it", and line 1415: "`--rotated` also works where `--delete-groups`
/// deleted the value's slot and `murk rotate` refuses the missing slot".
///
/// `OWED_SHARED`, added again with the marker, is cleared by `murk rotate`.
/// `OWED_GONE`, whose slot alice's `--delete-groups` revoke deleted, is
/// refused by `murk rotate` and cleared by `murk add OWED_GONE --rotated`.
/// `murk doctor` reports each until it is cleared and not after.
///
/// Mutant: let a plain write clear the marker, or make `--rotated` refuse a
/// deleted slot.
#[test]
fn row_pq_t_owed_rotate_clears() {
    check("PQ-T-owed:rotate-clears", |p| {
        let w = scene_owed()?;
        let commit = owed_revision(&w)?;
        let alice = w.m("alice");
        driver::add_salvaged(
            alice,
            OWED_SHARED,
            "owed-shared",
            &commit,
            Some("everyone"),
            &Evidence::Verified,
            Some(".murk"),
        )
        .need("alice adds the marked value again")?;
        let doctor = driver::doctor(alice);
        p.require(
            doctor.says(OWED_SHARED) && doctor.says(OWED_GONE),
            "control: doctor reports both markers",
        )?;
        p.reached();
        let rotated = driver::rotate(alice, OWED_SHARED, "rotated-at-source");
        p.note(format!("rotate: {}", rotated.summary()));
        p.target(
            rotated.ok && w.vault("alice")?.revoked_at(OWED_SHARED).is_none(),
            "murk rotate clears the marker",
        );
        let missing = driver::rotate(alice, OWED_GONE, "x");
        p.note(format!("rotate of the deleted slot: {}", missing.summary()));
        p.target(
            missing.refused(),
            "murk rotate refuses the slot --delete-groups deleted",
        );
        p.target(
            w.vault("alice")?.revoked_at(OWED_GONE).is_some(),
            "the refused rotate leaves the marker",
        );
        let flagged = driver::add_rotated(alice, OWED_GONE, "rotated-at-source-too");
        p.note(format!("add --rotated: {}", flagged.summary()));
        p.target(
            flagged.ok && w.vault("alice")?.revoked_at(OWED_GONE).is_none(),
            "murk add --rotated clears the marker of a deleted slot",
        );
        let doctor = driver::doctor(alice);
        p.target(
            !doctor.says(OWED_SHARED) && !doctor.says(OWED_GONE),
            "murk doctor stops reporting both",
        );
        Ok(())
    });
}

/// SPEC.md line 1474, "`murk add --salvaged-from REV` for a revision whose
/// signer this machine never recorded refuses without `--pair`, refuses with
/// a pair that does not match, and with the matching `--pair` sets
/// `revoked_at` and records no pair; salvage prints the replay command with
/// the pair it used."
///
/// zed signed a revision and alice never recorded him. The add is refused with
/// no evidence and with another signer's pair, each writing nothing; with
/// zed's pair it is accepted, sets `revoked_at`, and the trust files do not
/// change (no pair recorded). Salvage with that pair prints the replay command
/// carrying `--pair` and the same two fingerprints.
///
/// Mutant: skip the attribution check in `--salvaged-from`, or record the
/// pair.
#[test]
fn row_pq_t_owed_never_recorded_signer() {
    check("PQ-T-owed:never-recorded-signer", |p| {
        let w = scene_owed()?;
        let (alice, bob, carol) = (w.key("alice"), w.key("bob"), w.key("carol"));
        let zed = Member::new("zed");
        let v = revision(&w, &[alice, bob, zed.clone()], &zed, |b| {
            b.shared("ZED_VALUE", "zed-value")
        })?;
        let commit = commit_revision(&w, "zed-old", &v)?;
        p.require(
            pair_for(w.m("alice"), &zed).is_none(),
            "alice never recorded zed",
        )?;
        let add = |ev: &Evidence| {
            driver::add_salvaged(
                w.m("alice"),
                "ZED_VALUE",
                "zed-value",
                &commit,
                Some("everyone"),
                ev,
                Some(".murk"),
            )
        };

        p.reached();
        let before = freeze(&w, "alice")?;
        let none = add(&Evidence::Verified);
        p.target(none.refused(), "the add with no evidence is refused");
        let wrong = add(&Evidence::Pair(zed.recipient_fp(), carol.signer_fp()));
        p.target(
            wrong.refused(),
            "the add with a pair that does not match is refused",
        );
        same(p, "the two refused adds", &w, "alice", &before)?;
        let files = driver::trust_files(w.m("alice"));
        let matching = add(&Evidence::Pair(zed.recipient_fp(), zed.signer_fp()));
        p.note(format!(
            "add with the matching pair: {}",
            matching.summary()
        ));
        p.target(matching.ok, "the add with the matching pair is accepted");
        p.target(
            w.vault("alice")?.revoked_at("ZED_VALUE").is_some(),
            "it sets revoked_at",
        );
        let moved = oracles::p9_unchanged(
            &files,
            &driver::trust_files(w.m("alice")),
            "the add with --pair",
        );
        p.target(moved.is_empty(), format!("it records no pair: {moved:?}"));
        let salvage = try_salvage(
            &w,
            "zed-old",
            &Evidence::Pair(zed.recipient_fp(), zed.signer_fp()),
        )?;
        p.target(
            replay_line(&salvage, "ZED_VALUE").is_some_and(|l| {
                l.contains("--pair") && l.contains(&rfp(&zed)) && l.contains(&sfp(&zed))
            }),
            "salvage prints the replay command with the pair it used",
        );
        Ok(())
    });
}

/// SPEC.md line 1474, "`murk add --salvaged-from` of a value that matches no
/// marked value of that name in the revision is refused and names `--rotated`
/// and a plain add", and line 1415: "this value is not one murk salvage marked
/// for KEY in <commit id>. For a value rotated at its source use `murk add
/// KEY --rotated`; for another value use a plain `murk add`".
///
/// `OWED_SHARED` is marked with the value `owed-shared`. The add of a typo, of
/// an edited copy and of an unmarked name's value is refused with that
/// message and writes nothing; the exact value is accepted.
///
/// Mutant: accept a value that salvage did not mark.
#[test]
fn row_pq_t_owed_no_match() {
    check("PQ-T-owed:no-match", |p| {
        let w = scene_owed()?;
        let commit = owed_revision(&w)?;
        p.reached();
        for (what, key, value) in [
            ("a typo", OWED_SHARED, "owed-sharedd"),
            ("an edited copy", OWED_SHARED, "owed-shared "),
            (
                "the value of a name the revision lacks",
                "OWED_NOT_THERE",
                "owed-shared",
            ),
        ] {
            let before = freeze(&w, "alice")?;
            let ran = driver::add_salvaged(
                w.m("alice"),
                key,
                value,
                &commit,
                Some("everyone"),
                &Evidence::Verified,
                Some(".murk"),
            );
            p.note(format!("add of {what}: {}", ran.summary()));
            p.target(
                ran.refused() && ran.says(NOT_MARKED) && ran.says("--rotated") && ran.says("plain"),
                format!("the add of {what} is refused and names --rotated and a plain add"),
            );
            same(p, &format!("the add of {what}"), &w, "alice", &before)?;
        }
        let ok = driver::add_salvaged(
            w.m("alice"),
            OWED_SHARED,
            "owed-shared",
            &commit,
            Some("everyone"),
            &Evidence::Verified,
            Some(".murk"),
        );
        p.target(ok.ok, "the exact marked value is accepted");
        Ok(())
    });
}

// ── The header diff (SPEC.md lines 1292, 1390, 1473, 1475) ──

const DIFF_OLD: &str = "DIFF_OLD_VALUE";
const DIFF_NEW: &str = "DIFF_NEW_VALUE";

/// alice, bob and carol. carol pulled an ordinary save and ran `murk diff
/// ORIG_HEAD` (the returned control). Then, with carol dormant, `last` (alice
/// or bob) saved last, and alice revoked bob, changed `DIFF_OLD_VALUE` and
/// added `DIFF_NEW_VALUE`; carol pulled that by a fast-forward, so
/// `ORIG_HEAD` is the vault she had accepted, signed by `last`.
fn diff_world(last: &str) -> Result<(World, Ran), String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), DIFF_OLD, "old-plain-secret", None).need("alice stores a value")?;
    w.commit_push("alice", "a value")?;
    for who in ["bob", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the value"))?;
    }
    driver::add(w.m("alice"), "CONTROL_VALUE", "control", None).need("alice saves again")?;
    w.commit_push("alice", "an ordinary save")?;
    w.pull("carol")?;
    let control = driver::diff(w.m("carol"), "ORIG_HEAD");
    driver::load(w.m("carol")).need("carol loads the ordinary save")?;
    if last == "bob" {
        w.pull("bob")?;
        driver::add(w.m("bob"), "BOB_LAST_VALUE", "bob-last", None).need("bob saves last")?;
        w.commit_push("bob", "bob saves last")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads bob's save")?;
    }
    w.pull("alice")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    driver::add(w.m("alice"), DIFF_OLD, "changed-plain-secret", None)
        .need("alice changes a value")?;
    driver::add(w.m("alice"), DIFF_NEW, "new-plain-secret", None).need("alice adds a value")?;
    w.commit_push("alice", "revoke bob, change a value, add one")?;
    w.pull("carol")?;
    Ok((w, control))
}

/// SPEC.md line 1475, **Diff after a revoke**: "After a fast-forward pull of a
/// revoke, `murk diff ORIG_HEAD` shows recipients with the removed key
/// named, the schema and the changed value slots, labelled "ORIG_HEAD lists a
/// removed member", and opens nothing of `ORIG_HEAD`, neither its meta nor any
/// value." Line 1292: "It opens nothing of `REF`, neither its meta nor any
/// value, so groups, grants and names of `REF` are not shown".
///
/// carol was dormant while alice revoked bob, changed one value and added
/// another; she pulled by a fast-forward. The control is `murk diff ORIG_HEAD`
/// after an ordinary save, which carries no such label. After the revoke it
/// shows bob's key as removed, names both changed slots, carries the label, and
/// prints neither a value of `ORIG_HEAD` nor bob's name (that needs the meta);
/// it writes nothing.
///
/// Mutant: decrypt `ORIG_HEAD`'s meta or values for the header view, or leave
/// out the label.
#[test]
fn row_pq_t_diff_after_a_revoke() {
    check("PQ-T-diff-after-revoke", |p| {
        let (w, control) = diff_world("alice")?;
        let (bob, carol) = (w.key("bob"), w.m("carol"));
        p.require(
            control.ok && !control.says("lists a removed member"),
            format!(
                "control: murk diff ORIG_HEAD after an ordinary save ({})",
                control.summary()
            ),
        )?;

        p.reached();
        let files = driver::trust_files(carol);
        let ran = driver::diff(carol, "ORIG_HEAD");
        p.note(format!("diff ORIG_HEAD: {}", ran.summary()));
        p.target(ran.ok, "murk diff ORIG_HEAD shows the header view");
        p.target(
            ran.says("ORIG_HEAD lists a removed member"),
            "it is labelled \"ORIG_HEAD lists a removed member\"",
        );
        p.target(
            (ran.says(&rfp(&bob)) || ran.says(&bob.recipient_str())) && ran.says("removed"),
            "it shows the recipients with the removed key named",
        );
        p.target(
            ran.says(DIFF_OLD) && ran.says(DIFF_NEW),
            "it shows the changed value slots (the changed and the added one)",
        );
        p.target(
            !ran.says("old-plain-secret"),
            "it prints no value of ORIG_HEAD: it opens none",
        );
        p.target(
            !says_word(&ran, "bob"),
            "it prints no name from ORIG_HEAD's meta: it opens no meta",
        );
        let moved = oracles::p9_unchanged(&files, &driver::trust_files(carol), "the header diff");
        p.target(
            moved.is_empty(),
            format!("it writes no trust record: {moved:?}"),
        );
        Ok(())
    });
}

/// alice, bob, carol and dave. carol went dormant after loading the team
/// vault. alice authorized dave, dave saved a value (a vault that lists bob),
/// alice revoked bob, and carol pulled it all by a fast-forward. Returns the
/// commit of dave's save.
fn diff_world_dave() -> Result<(World, String), String> {
    let mut w = founded(&["bob", "carol", "dave"])?;
    w.join("alice", "bob", &Confirm::Yes)?;
    w.join("alice", "carol", &Confirm::Yes)?;
    for who in ["alice", "bob", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the team vault"))?;
    }
    w.join("alice", "dave", &Confirm::Yes)?;
    driver::add(w.m("dave"), "DAVE_VALUE", "dave-value", None).need("dave saves")?;
    w.commit_push("dave", "dave saves")?;
    let dave_commit = w.head("dave")?;
    w.pull("alice")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    w.pull("carol")?;
    Ok((w, dave_commit))
}

/// SPEC.md line 1473, "`murk diff` after a revoke shows the header view
/// labelled "believed, not verified" for a believed signer, and refuses and
/// names both salvage forms when no pair is believed", and lines 1292 and
/// 1390: for a signer that is the removed member, under their retained pair,
/// the view is labelled "signed by the removed member R"; with no believed
/// pair, "this machine holds no pair for REF's signer. Review it with `murk
/// salvage REF --pair <recipient fingerprint> <signer fingerprint>` after an
/// out-of-band check, or `murk salvage REF --unattributed`".
///
/// On carol's machine: `ORIG_HEAD` signed by alice (a pair carol believes) is
/// labelled "believed, not verified"; `ORIG_HEAD` signed by bob, the removed
/// member, is labelled "signed by the removed member"; dave's revision, whose
/// pair carol never held, is refused, naming `murk salvage … --pair` and
/// `--unattributed`, and writes nothing.
///
/// Mutant: drop the label, or attribute a signer through a pair this machine
/// does not believe.
#[test]
fn row_pq_t_attr_header_diff() {
    check("PQ-T-attr:header-diff", |p| {
        let (alice_world, _) = diff_world("alice")?;
        let (bob_world, _) = diff_world("bob")?;
        let (dave_world, dave_commit) = diff_world_dave()?;

        p.reached();
        let believed = driver::diff(alice_world.m("carol"), "ORIG_HEAD");
        p.note(format!("signed by alice: {}", believed.summary()));
        p.target(
            believed.ok && believed.says(BELIEVED),
            "a header view of a revision signed by a believed signer is labelled \"believed, not verified\"",
        );
        let removed = driver::diff(bob_world.m("carol"), "ORIG_HEAD");
        p.note(format!("signed by bob: {}", removed.summary()));
        p.target(
            removed.ok && removed.says("signed by the removed member"),
            "a header view of a revision signed by the removed member says so",
        );
        let files = driver::trust_files(dave_world.m("carol"));
        let none = driver::diff(dave_world.m("carol"), &dave_commit);
        p.note(format!("signed by dave: {}", none.summary()));
        p.target(
            none.refused(),
            "murk diff of a revision whose signer no pair is believed for is refused",
        );
        p.target(
            none.says("murk salvage") && none.says("--pair") && none.says("--unattributed"),
            "the refusal names both forms: salvage --pair and salvage --unattributed",
        );
        let moved = oracles::p9_unchanged(
            &files,
            &driver::trust_files(dave_world.m("carol")),
            "the refused diff",
        );
        p.target(moved.is_empty(), format!("it writes nothing: {moved:?}"));
        Ok(())
    });
}

// ── Checks of this file's own helpers (they run in every build) ──

/// The pseudo-terminal runner types each answer after the command stops
/// printing, gives the command a terminal on stdin, and keeps a redirected
/// stdout apart from the terminal. Skipped where no pseudo-terminal can be
/// opened.
#[cfg(unix)]
#[test]
fn terminal_runner_types_answers_and_splits_stdout() {
    let mut cmd = Command::new("sh");
    cmd.args([
        "-c",
        "printf 'name? '; read a; printf 'prefix? '; read b; \
         if test -t 0; then echo \"tty a=$a b=$b\"; else echo \"pipe a=$a b=$b\"; fi; \
         echo \"to-stderr $a\" >&2",
    ]);
    let ran = run_on_pty(cmd, &["first".to_string(), "second".to_string()], None);
    if ran.stderr.contains("openpty failed") || ran.stderr.contains("no pseudo-terminal") {
        eprintln!("no pseudo-terminal here; skipped");
        return;
    }
    assert!(ran.ok, "{ran:?}");
    assert!(ran.stdout.contains("tty a=first b=second"), "{ran:?}");
    assert!(ran.stdout.contains("to-stderr first"), "{ran:?}");
    assert!(
        !ran.stdout.contains('\r'),
        "line ends are normalised: {ran:?}"
    );

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("out.json");
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "read a; echo \"out=$a\"; echo \"err=$a\" >&2; exit 3"]);
    let ran = run_on_pty(cmd, &["typed".to_string()], Some(&file));
    assert_eq!(ran.code, Some(3), "{ran:?}");
    assert_eq!(ran.stdout.trim(), "out=typed", "{ran:?}");
    assert!(ran.stderr.contains("err=typed"), "{ran:?}");
    assert!(!ran.stderr.contains("out=typed"), "{ran:?}");
}

/// The shell helpers: a path with a space, a quote and a `$` survives
/// [`sh_quote`] and [`run_sh`], whose `murk` is the murk under test.
#[cfg(unix)]
#[test]
fn shell_helpers_round_trip_an_odd_path() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let machine = Machine {
        name: "probe".to_string(),
        dir: root.path().to_path_buf(),
        home,
        key_file: root.path().join("none.key"),
    };
    let ran = run_sh(
        &machine,
        &format!("printf %s {}", sh_quote("odd dir's $HOME.murk")),
        "",
    );
    assert_eq!(ran.stdout, "odd dir's $HOME.murk", "{ran:?}");
    let ran = run_sh(&machine, "murk --version", "");
    assert!(ran.ok && ran.says("murk"), "{ran:?}");
    let ran = run_sh(&machine, "read line; printf %s \"$line\"", "from stdin\n");
    assert_eq!(ran.stdout, "from stdin", "{ran:?}");
}

/// The readers of what salvage printed: a value line is the first line that
/// names the key and is not a command; the mark is read on that line; the
/// replay command is cut from its first `murk add`; the replay argv and the
/// exact strings are read from JSON.
#[test]
fn salvage_output_readers_read_the_banner_lines() {
    let ran = Ran {
        ok: true,
        code: Some(0),
        stdout: "SALVAGE. murk salvage reads .murk at commit 3f2a9c\n\
                 K_ONE = \"v1\" (shared) differs. a removed member could read this value, or it already owes a rotation. Rotate it at its source; do not add it again as it is\n\
                   $ murk add 'K_ONE' --salvaged-from 'abc' --vault '.murk' --group 'everyone'\n\
                 K_TWO = \"v2\" (me)\n"
            .to_string(),
        stderr: String::new(),
    };
    assert!(marked(&ran, "K_ONE"));
    assert!(!marked(&ran, "K_TWO"));
    assert_eq!(
        replay_line(&ran, "K_ONE").as_deref(),
        Some("murk add 'K_ONE' --salvaged-from 'abc' --vault '.murk' --group 'everyone'")
    );
    assert_eq!(starting(&ran, "SALVAGE.").len(), 1);
    let json = Ran {
        stdout: r#"{"salvage": true, "values": [{"name": "K", "value": "a\nb\u001b"}],
            "replay": ["murk", "add", "K", "--salvaged-from", "abc", "--vault", "odd path"]}"#
            .to_string(),
        ..ran
    };
    let parsed = json_of(&json).unwrap();
    assert!(json_has_string(&parsed, "a\nb\u{1b}"));
    assert!(json_has_true(&parsed, "salvage"));
    assert_eq!(
        replay_argv(&json, "K").unwrap().last().map(String::as_str),
        Some("odd path")
    );
}

/// [`shape`] ignores a signature and the bytes of ciphertexts but not the
/// registry: a re-signed copy has the same shape, a copy with another
/// `bindings` entry does not.
#[test]
fn shape_ignores_signatures_and_sees_bindings() {
    let (alice, bob) = (Member::new("alice"), Member::new("bob"));
    let v = Build::new(&[alice.clone(), bob.clone()])
        .shared("K", "v")
        .file(&alice);
    let mut resigned = v.clone();
    resigned.sign(&alice);
    assert_ne!(v.sig(), resigned.sig(), "signatures are randomized");
    assert_eq!(shape(&v), shape(&resigned));
    let mut changed = v.clone();
    changed.set_binding(&bob.recipient_fp(), &SigningKey::rogue("x").verifying_key());
    changed.sign(&alice);
    assert_ne!(shape(&v), shape(&changed));
}

/// The forged revisions the rows commit are well formed without any 4.0
/// murk: they carry the live vault's id, verify under their own `bindings`,
/// open for alice (the hidden group's wrap too, though its meta lacks her),
/// hold the schema marker, and a claimed signer's entry is the forger's key.
/// [`freeze`] sees a new branch.
#[test]
fn forged_revisions_are_well_formed() {
    let mut w = World::new().unwrap();
    w.machine("alice", "alice").unwrap();
    let (alice, bob, carol) = (w.key("alice"), w.key("bob"), w.key("carol"));
    let live = Build::new(&[alice.clone(), bob.clone(), carol.clone()])
        .shared("LIVE_VALUE", "live")
        .file(&alice);
    w.git("alice", &["checkout", "-q", "-B", "main"]).unwrap();
    w.put("alice", &live.bytes()).unwrap();
    assert!(
        w.commit("alice", "the stand-in for the live vault")
            .unwrap()
    );
    let frozen = freeze(&w, "alice").unwrap();
    assert_eq!(frozen.vault, live.bytes());

    let commit = owed_revision(&w).unwrap();
    assert_eq!(commit, full_commit(&w, "alice", "old").unwrap());
    let old = Vault4::parse(&w.m("alice").vault_at("old")).unwrap();
    assert_eq!(old.vault_id(), live.vault_id());
    assert!(old.signature_verifies());
    assert_eq!(old.sig().map(|s| s.0), Some(rfp(&alice)));
    let meta = old.meta(&alice).expect("alice opens the revision's meta");
    let groups_of = |g: &str| meta.groups.get(g).cloned().unwrap_or_default();
    assert!(groups_of("bobgrp").contains(&rfp(&bob)));
    assert!(!groups_of("cgrp").contains(&rfp(&bob)));
    assert!(!groups_of("hidden").contains(&rfp(&alice)));
    assert!(
        old.audience_key(&Aud::Group("hidden".into()), &alice)
            .is_some()
    );
    assert!(old.revoked_at(OWED_REVOKED_PRIVATE).is_some());
    assert!(old.revoked_at(OWED_PLAIN_PRIVATE).is_none());
    assert_eq!(w.m("alice").vault(), live.bytes(), "back on main");
    let after = freeze(&w, "alice").unwrap();
    assert_eq!(frozen.vault, after.vault);
    assert_eq!(frozen.files, after.files);
    assert_ne!(
        frozen.git, after.git,
        "freeze sees the new branch and its objects"
    );
    assert_eq!(after.git, freeze(&w, "alice").unwrap().git, "and is stable");

    let rogue = SigningKey::rogue("probe");
    let mut forged = revision(&w, &[alice.clone(), bob.clone()], &bob, |b| {
        b.shared("F", "f")
    })
    .unwrap();
    claim(&mut forged, &bob, &rogue);
    assert!(forged.signature_verifies());
    assert_eq!(forged.sig().map(|s| s.0), Some(rfp(&bob)));
    assert_eq!(
        forged.pairs().get(&rfp(&bob)),
        Some(&rogue.fingerprint().to_string())
    );
    let odd = commit_revision_at(&w, "odd", ODD, &forged).unwrap();
    let shown = w.git("alice", &["show", &format!("{odd}:{ODD}")]).unwrap();
    assert!(
        shown.contains("\"version\""),
        "the odd path holds the revision"
    );
    forged.json.set("generation", Json::num(9));
    assert!(!forged.signature_verifies());
}
