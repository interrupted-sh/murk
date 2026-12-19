// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about salvaging a
//! revision from before a revoke: **Salvage** (line 1474), **Verified pairs**
//! (1475), **Salvage attribution and review** (1476), **Owed rotations after
//! salvage** (1477) and **Diff after a revoke** (1478). The behaviour is
//! specified in "Salvaging a revision from before a revoke" (lines
//! 1366-1424) and in "Merges in a 4.0 vault" (1323-1365).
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
//! # CLI surface to move into driver.rs and terminal.rs
//!
//! **The terminal.** SPEC.md line 1378: every verification question, and
//! salvage's commit-prefix question, "reads its answer from the terminal
//! (`/dev/tty`), never from stdin; salvage refuses with no terminal". A
//! command that is answered therefore runs on a real pseudo-terminal
//! ([`run_on_pty`]): murk is the session leader of a new terminal, the answers
//! are typed on it once murk has stopped printing, and the output is what the
//! terminal showed (with `--json`, stdout is a file, so the JSON is exact and
//! the banner and the question are the terminal's stderr). [`salvage_tty`]
//! and [`trust_unverify_tty`] run there; the `*_no_terminal` runners pipe
//! stdin, which never answers, and model the refusals with no terminal. **No
//! test hook is assumed and none is added to the SPEC**: a hook that skips
//! the terminal check would be a hole an agent could use, and the rows then
//! test the real check. The pseudo-terminal is `NO_COLOR` and `TERM=dumb`, so
//! the banner carries no colour codes of its own.
//!
//! **Added here, under `// ── CLI surface ──`.** [`Tty`] (murk on a terminal
//! with variables set or removed, a pipe on stdin and the answers typed),
//! [`piped_into`] and [`run_on_terminal`] (a pipe on stdin while the
//! pseudo-terminal is only the controlling terminal: `--bundle -`, and a
//! `murk add` whose value is piped while its comparison is asked on the
//! terminal), [`run_sh_on_terminal`] (the printed command on a terminal),
//! [`with_pair`] and [`join_with_pair`] (a command that records a pair, with
//! `--pair` typed and the shown pair answered at a terminal), [`ReadOnly`] (a
//! read-only directory), and two raw readers: [`stored_flag`] (the trust
//! file's `verified` field as written, absent is not `false`) and
//! [`json_find`] (a key at any depth of a diff's JSON).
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
use std::path::{Path, PathBuf};
use std::process::Command;

use super::driver::{self, Confirm, Evidence, PairRecord, Ran, Revoke, StopAt, TrustFiles};
use super::forge::{self, Build};
use super::json::Json;
use super::keys::{self, Member, SigningKey};
use super::oracles;
use super::rows_places;
#[cfg(unix)]
use super::terminal::piped_into;
use super::terminal::{
    at_vault, broken, carry_env, group_bundle_yes, run_on_pty, run_on_pty_with_stdin, run_plain,
    run_sh, salvage_tty, sh_quote, std_command, trust_unverify_tty,
};
use super::vault4::{Aud, Vault4, b64, unb64};
use super::world::World;
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check, not_applicable};

// ── What a salvage or a diff printed ──

/// Everything a command printed.
fn text(ran: &Ran) -> String {
    format!("{}\n{}", ran.stdout, ran.stderr)
}

fn lines(ran: &Ran) -> Vec<String> {
    text(ran).lines().map(str::to_string).collect()
}

/// The mark of a value that owes a rotation (SPEC.md line 1416).
const MARK: &str = "Rotate it at its source";
/// The message of a vault whose trust file is lost (SPEC.md rule 7).
const LOSS: &str = "are missing or cannot be read";
/// The refusal of a short id or a ref (SPEC.md line 1418).
const FULL_COMMIT: &str = "needs the full commit id";
/// The refusal for a group the current vault lacks (SPEC.md line 1416).
const NO_GROUP: &str = "no longer exists here";
/// The refusal of a value salvage did not mark (SPEC.md line 1418).
const NOT_MARKED: &str = "not one murk salvage marked";
/// The warning of a plain add after a recorded removal (SPEC.md line 1418).
const PLAIN_ADD_WARNING: &str = "recorded a removal from this vault";
/// The refusal of a revision that contradicts a verified pair (line 1383).
const CONTRADICTION: &str = "this machine verified";
/// Rule 3 against a verified pair (line 1389).
const TWO_RECIPIENTS: &str = "One signing key never speaks for two recipients";
/// The identity line of a revision nobody can attribute (line 1391).
const UNKNOWN_IDENTITY: &str = "anyone with push access could have written this revision";
/// What a command that records a pair says when it leaves it unverified
/// (SPEC.md line 1372).
const UNVERIFIED_NOTE: &str = "pair unverified: run without --yes at a terminal to verify it";
/// What such a command says when it records nothing and this machine holds
/// no pair for the member (SPEC.md line 1373).
const NOT_CONFIRMED_NOTE: &str = "pair is not confirmed on this machine";

/// Whether a recording command that recorded nothing says how it left the
/// member's pair: kept unverified while this machine holds it (`held`), else
/// not confirmed here.
fn tells_how_left(ran: &Ran, held: bool) -> bool {
    if held {
        ran.says("kept ") && ran.says(UNVERIFIED_NOTE)
    } else {
        ran.says(NOT_CONFIRMED_NOTE)
    }
}

/// The reason rule 10 gives for refusing a vault that lists a removed key
/// (SPEC.md line 1288).
const RULE10: &str = "which this machine recorded as removed from this vault";
/// The label the header diff used to give a view (SPEC.md line 1393 has
/// replaced it with the labels of its result list); no label says it now.
const BELIEVED: &str = "believed, not verified";

/// Whether `word` is a whole word of what `ran` printed (case-insensitive): a
/// short name that a long key string could contain by chance is not.
fn says_word(ran: &Ran, word: &str) -> bool {
    text(ran)
        .split(|c: char| !c.is_alphanumeric())
        .any(|token| token.eq_ignore_ascii_case(word))
}

// ── CLI surface ──

/// The answers of a terminal that says yes to every question it is asked.
const YES: [&str; 16] = ["y"; 16];
/// … and no to every question.
const NO: [&str; 16] = ["n"; 16];

/// A command line as the owned strings the runners take.
fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(ToString::to_string).collect()
}

/// [`run_on_pty`] with `stdin` on a pipe instead of the terminal, when there
/// is one: what a command reads from stdin is `stdin`, and what it reads from
/// the terminal is what the terminal types.
fn run_on_terminal(
    cmd: Command,
    stdin: Option<&str>,
    answers: &[String],
    stdout_to: Option<&Path>,
) -> Ran {
    match stdin {
        Some(text) => run_on_pty_with_stdin(cmd, text, answers, stdout_to),
        None => run_on_pty(cmd, answers, stdout_to),
    }
}

/// How murk is run on a terminal: with environment variables set or removed,
/// with a pipe on stdin, and with the answers typed at it.
#[derive(Clone, Copy, Default)]
struct Tty<'a> {
    env: &'a [(&'a str, &'a str)],
    unset: &'a [&'a str],
    stdin: Option<&'a str>,
    answers: &'a [&'a str],
}

impl<'a> Tty<'a> {
    fn answering(answers: &'a [&'a str]) -> Self {
        Self {
            answers,
            ..Self::default()
        }
    }

    fn env(self, env: &'a [(&'a str, &'a str)]) -> Self {
        Self { env, ..self }
    }

    fn unset(self, unset: &'a [&'a str]) -> Self {
        Self { unset, ..self }
    }

    fn piped(self, stdin: &'a str) -> Self {
        Self {
            stdin: Some(stdin),
            ..self
        }
    }

    /// `murk command` on `m` as configured; what the terminal showed is in
    /// the output.
    fn run(self, m: &Machine, command: &[String]) -> Ran {
        let mut cmd = std_command(m, self.env);
        for key in self.unset {
            cmd.env_remove(key);
        }
        cmd.args(command).env("NO_COLOR", "1").env("TERM", "dumb");
        let answers: Vec<String> = self.answers.iter().map(ToString::to_string).collect();
        run_on_terminal(cmd, self.stdin, &answers, None)
    }
}

/// `script` in `sh` on `m` as [`run_sh`] runs it (how a user pastes the
/// command salvage prints), on a terminal, with `stdin` piped: the command
/// `murk add --salvaged-from --bundle` asks its comparison on the terminal
/// while the value it adds comes on a pipe.
fn run_sh_on_terminal(m: &Machine, script: &str, stdin: &str, answers: &[&str]) -> Ran {
    let base = m.murk();
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(format!("murk() {{ \"$MURK_BIN\" \"$@\"; }}\n{script}"));
    carry_env(&base, &mut cmd);
    cmd.env("MURK_BIN", base.get_program())
        .env("NO_COLOR", "1")
        .env("TERM", "dumb");
    let answers: Vec<String> = answers.iter().map(ToString::to_string).collect();
    run_on_terminal(cmd, Some(stdin), &answers, None)
}

/// `circle authorize <bundle> --name <name>`.
fn authorize_cmd(bundle: &str, name: &str) -> Vec<String> {
    args(&["circle", "authorize", bundle, "--name", name])
}

/// `group add G --member WHO` (`verb` `add`) or `group confirm G` (`confirm`,
/// with no member).
fn group_cmd(verb: &str, group: &str, member: Option<&str>) -> Vec<String> {
    let mut command = args(&["group", verb, group]);
    if let Some(who) = member {
        command.extend(args(&["--member", who]));
    }
    command
}

/// `command` with `--pair <recipient fp> <signer fp>` of `who`, run on a
/// terminal answered as `answers` says: the full pair is typed, and shown for
/// the same comparison as without it (SPEC.md line 1372).
fn with_pair(m: &Machine, mut command: Vec<String>, who: &Member, answers: &[&str]) -> Ran {
    command.extend(args(&["--pair", &rfp(who), &sfp(who)]));
    Tty::answering(answers).run(m, &command)
}

/// As [`World::join`], with `by` authorizing `who` with a `--pair` answered
/// yes at a terminal.
fn join_with_pair(w: &World, by: &str, who: &str) -> Result<Ran, String> {
    let bundle = w.bundle_of(who)?;
    w.pull(by)?;
    let ran = with_pair(w.m(by), authorize_cmd(&bundle, who), &w.key(who), &YES)
        .need(&format!("{by} authorizes {who} with --pair at a terminal"))?;
    w.commit_push(by, &format!("authorize {who}"))?;
    w.pull(who)?;
    driver::trust(w.m(who)).need(&format!("{who}: murk trust"))?;
    Ok(ran)
}

/// A directory that is read-only until this is dropped (Unix permissions; as
/// root it changes nothing).
struct ReadOnly(PathBuf);

impl ReadOnly {
    fn on(dir: &Path) -> Result<Self, String> {
        set_mode(dir, 0o555)?;
        Ok(Self(dir.to_path_buf()))
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        let _ = set_mode(&self.0, 0o755);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Err("these rows need Unix permissions".to_string())
}

/// The `verified` field of the record for `recipient` in the trust file
/// `bytes`: `None` when the record or the field is not there, which is not
/// `false` (every field is always present, SPEC.md line 1156).
fn stored_flag_in(bytes: &[u8], recipient: &str) -> Option<bool> {
    let doc: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    doc.get("pairs")?
        .as_array()?
        .iter()
        .find(|pair| pair.get("recipient").and_then(serde_json::Value::as_str) == Some(recipient))?
        .get("verified")?
        .as_bool()
}

/// The `verified` field `m`'s trust file stores for `who`'s recipient.
fn stored_flag(m: &Machine, who: &Member) -> Option<bool> {
    stored_flag_in(&fs::read(driver::pq_file(m)?).ok()?, &rfp(who))
}

/// Whether `line` says `needle`: a word as a whole word, anything else as
/// text (case-insensitive), so that `own` is not found in `known`.
fn line_has(line: &str, needle: &str) -> bool {
    let (line, needle) = (line.to_lowercase(), needle.to_lowercase());
    if needle.chars().all(char::is_alphanumeric) {
        line.split(|c: char| !c.is_alphanumeric())
            .any(|w| w == needle)
    } else {
        line.contains(&needle)
    }
}

/// Whether some string in `v` says `word` as a whole word.
fn json_mentions(v: &serde_json::Value, word: &str) -> bool {
    match v {
        serde_json::Value::String(s) => line_has(s, word),
        serde_json::Value::Array(a) => a.iter().any(|x| json_mentions(x, word)),
        serde_json::Value::Object(o) => o.values().any(|x| json_mentions(x, word)),
        _ => false,
    }
}

/// `text` (padded base64) with the unused low bits of its last symbol set: a
/// non-canonical encoding that a lenient decoder reads as the same bytes and
/// a strict one refuses (SPEC.md line 996: "canonical padded base64").
/// `None` for a text with no padding, which has no unused bits.
fn non_canonical(text: &str) -> Option<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let body = text.trim_end_matches('=');
    let padding = text.len() - body.len();
    if padding == 0 {
        return None;
    }
    let last = *body.as_bytes().last()?;
    let index = ALPHABET.iter().position(|&c| c == last)?;
    let mut out = body[..body.len() - 1].to_string();
    out.push(ALPHABET[index | 1] as char);
    out.push_str(&"=".repeat(padding));
    Some(out)
}

/// `v` with one byte of its signature flipped: the signer, the view and every
/// signed byte stay, so the signature alone fails.
fn corrupt_sig(v: &mut Vault4) {
    if let Some((signer, view, mut sig)) = v.sig() {
        if let Some(byte) = sig.first_mut() {
            *byte ^= 0xff;
        }
        let mut field = Json::obj();
        field.set("signer", Json::str(signer));
        field.set("v", Json::num(view));
        field.set("sig", Json::str(b64(&sig)));
        v.json.set("sig", field);
    }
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

/// What salvage must leave alone (SPEC.md lines 1422-1424): the vault bytes,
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
/// 1474), with `revoked_at` exactly when salvage marked it. Returns what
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

/// Commit `v` as the vault at `path` on a new branch `branch` of machine
/// `m`'s clone, cut from `main`, and return to `main`. Returns the commit id.
fn commit_revision_on(
    w: &World,
    m: &str,
    branch: &str,
    path: &str,
    v: &Vault4,
) -> Result<String, String> {
    w.git(m, &["checkout", "-q", "-B", branch, "main"])?;
    fs::write(w.m(m).dir.join(path), v.bytes()).map_err(|e| e.to_string())?;
    if !w.commit(m, &format!("revision {branch}"))? {
        return Err(format!("the revision {branch} changed nothing"));
    }
    let id = w.head(m)?;
    w.git(m, &["checkout", "-q", "main"])?;
    Ok(id)
}

/// [`commit_revision_on`] for alice's clone.
fn commit_revision_at(w: &World, branch: &str, path: &str, v: &Vault4) -> Result<String, String> {
    commit_revision_on(w, "alice", branch, path, v)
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
/// SPEC.md line 1474). Each merge is undone afterwards, and so are the
/// records of the load that checks its result, and the machine is back on
/// `m.ours`.
fn merge_both(p: &mut Probe, w: &World, m: &Merge) -> Result<(), String> {
    merge_one(p, w, m)?;
    merge_one(
        p,
        w,
        &Merge {
            ours: m.theirs,
            theirs: m.ours,
            ..*m
        },
    )?;
    w.checkout("alice", m.ours)
}

/// `m.theirs` merged into `m.ours` alone, as [`merge_both`] does each
/// direction. The merge is undone and the machine is back on `m.ours`.
fn merge_one(p: &mut Probe, w: &World, m: &Merge) -> Result<(), String> {
    let machine = w.m("alice");
    let (a, b) = (m.ours, m.theirs);
    w.checkout("alice", a)?;
    let head = w.head("alice")?;
    let vault = machine.vault();
    let files = driver::trust_files(machine);
    let merged = w.merge("alice", b);
    // Before the load of a clean result below: a load records the merged
    // vault, which the merge itself does not (Merges in a 4.0 vault, Removed
    // members: a merge "records nothing else, no mark, epoch, group or
    // pair").
    let after = driver::trust_files(machine);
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
    let moved = oracles::p9_unchanged(&files, &after, &label);
    p.target(
        moved.is_empty(),
        format!("{label} writes no pin: {moved:?}"),
    );
    w.reset_to("alice", &head)?;
    restore_trust_files(machine, &files)
}

// ── Salvage (SPEC.md line 1474) ──

const STALE_SHARED: &str = "STALE_SHARED_VALUE";
const STALE_PRIVATE: &str = "STALE_BOB_PRIVATE";
const MAIN_VALUE: &str = "MAIN_ALICE_VALUE";
const SIDE_VALUE: &str = "SIDE_CAROL_VALUE";
const ANCESTOR_VALUE: &str = "ANCESTOR_BOB_VALUE";
const DIV_SHARED: &str = "DIV_SHARED_VALUE";
const DIV_PROD: &str = "DIV_PROD_VALUE";
const DIVS_SHARED: &str = "DIVS_SHARED_VALUE";
const VALUES_NEW: &str = "VALUES_NEW_VALUE";
const GRANT: &str = "ci-runner";
/// The key file the grant is first issued to: the renewal on `stale` writes a
/// new key to [`GRANT`]'s, and `main`'s revoke is of the first key.
const GRANT_FIRST: &str = "ci-runner-first";
const TOKEN: &str = "TOKEN_VALUE";
const BOB_PRIVATE: &str = "BOB_PRIVATE_VALUE";

/// The control of every scene: alice saves on `main`, so that `main` and the
/// stale branch `theirs` have diverged, and merging `theirs` into `main` is
/// clean before alice revokes bob, so the refusal after the revoke is the
/// revoke's doing. The merge is undone, and so are the records it wrote (a
/// keyed merge records the revoked grant ids it writes, which would leave
/// `main`'s own grant refused on this machine); the save stays.
fn control_merge(w: &World, theirs: &str) -> Result<(), String> {
    driver::add(w.m("alice"), MAIN_VALUE, "main-value", None)
        .need("alice saves on main, so the branches diverge")?;
    w.commit_push("alice", "main diverges")?;
    let head = w.head("alice")?;
    let before = driver::trust_files(w.m("alice"));
    let merged = w.merge("alice", theirs);
    if !merged.clean() {
        return Err(format!(
            "control: {theirs} does not merge before the revoke: {}",
            merged.git.summary()
        ));
    }
    w.reset_to("alice", &head)?;
    restore_trust_files(w.m("alice"), &before)
}

/// Put `m`'s trust files back to `before` (see [`driver::trust_files`]): the
/// files a command wrote are written over, the ones it made are removed.
fn restore_trust_files(
    m: &Machine,
    before: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let dir = driver::pin_dir(m);
    for name in driver::trust_files(m)
        .keys()
        .filter(|n| !before.contains_key(*n))
    {
        fs::remove_file(dir.join(name)).map_err(|e| e.to_string())?;
    }
    for (name, bytes) in before {
        fs::write(dir.join(name), bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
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

/// alice made `prod` with carol. Two branches of alice's diverged before
/// bob, who is outside `prod`, ran `circle revoke carol --delete-groups
/// prod` on `main`: `div` (new shared and prod values) and `divs` (a new
/// shared value only, which leaves `prod` alone). alice pulled that revoke
/// and accepted it with `murk trust`.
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
    w.branch("alice", "divs")?;
    driver::add(w.m("alice"), DIVS_SHARED, "divs-shared", None)
        .need("alice saves a shared value on divs")?;
    w.commit("alice", "divs: a shared value")?;
    w.checkout("alice", "main")?;
    w.branch("alice", "div")?;
    driver::add(w.m("alice"), DIV_SHARED, "div-shared", None).need("alice saves a shared value")?;
    driver::add(w.m("alice"), DIV_PROD, "div-prod", Some("prod"))
        .need("alice saves a prod value")?;
    w.commit("alice", "div: new values")?;
    w.checkout("alice", "main")?;
    control_merge(&w, "div")?;
    control_merge(&w, "divs")?;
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
/// value; alice saved after that, so the common ancestor is hers. On a branch
/// `stale` bob changed his private value and renewed the grant (the record),
/// and alice, on top of that, changed the token (the grant's copy), so the
/// tip is signed by alice. alice revoked bob on `main`, which revokes the
/// grant bob issued.
fn scene_private_and_grant() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), TOKEN, "token-0", None).need("alice stores the token")?;
    w.commit_push("alice", "a token")?;
    w.pull("bob")?;
    driver::grant(
        w.m("bob"),
        GRANT,
        &[TOKEN],
        &w.grant_file(GRANT_FIRST),
        false,
    )
    .need("bob issues a grant for the token")?;
    driver::add(w.m("bob"), BOB_PRIVATE, "bob-old", Some("me"))
        .need("bob stores a private value")?;
    w.commit_push("bob", "bob: a grant and a private value")?;
    for who in ["alice", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the grant"))?;
    }
    // alice saves next, so that the common ancestor of the two branches is
    // hers: one bob signed is no authority, and the merge would stop there.
    driver::add(w.m("alice"), "ALICE_AFTER_GRANT", "after-grant", None)
        .need("alice saves after the grant")?;
    w.commit_push("alice", "a value after the grant")?;
    w.pull("bob")?;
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

/// SPEC.md line 1474, **Salvage**: "For each case, in both merge directions,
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

/// SPEC.md line 1474, "… a common ancestor signed by `R` …", and line 1350:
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

/// SPEC.md line 1474, "… a diverged branch whose emergency group deletion
/// cannot be redone …", and rule 9 (line 1286): "A local `murk trust` does not
/// change a keyed merge's judgement against a common ancestor that still
/// holds the group, and a branch that diverged before the revoke no longer
/// loads on a machine that recorded it (rule 10). The resolution is
/// salvage."
///
/// bob, outside `prod`, revoked carol with `--delete-groups prod`; alice
/// accepted it with `murk trust`. Her branch `div` (a shared and a `prod`
/// value) diverged before. The merges of `div`, in both directions, are named
/// conflicts that name the `prod` value, not refusals: the stale branch
/// changed a group the removal touched (Merges in a 4.0 vault, Removed
/// members: "The merge is a conflict too when the stale branch also … changed
/// a group the removal touched"; Testing, Salvage: "a named conflict
/// otherwise"), and a conflicted file is ours with the changes the conflict
/// lets through (Conflicted files), so it is not asserted byte for byte. Her
/// branch `divs` (a shared value only) leaves `prod` alone, so the merge is
/// rule 9's own judgement: `main` merged into `divs` is refused with `divs`
/// kept byte for byte, though alice accepted the deletion with `murk trust`
/// on `main`. Salvage of `div` (her own key) shows both values marked (carol
/// was in `prod`); `murk add --salvaged-from` of the shared value works; of
/// the `prod` value it is refused, "group prod no longer exists here", until
/// alice creates `prod` again, and then it works.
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
                want: Want::Conflict,
                removed: &carol,
                carry: &[],
                names: &[&[DIV_PROD]],
            },
        )?;
        merge_one(
            p,
            &w,
            &Merge {
                what: "a diverged branch that left the group alone, the deletion made by a non-member",
                ours: "divs",
                theirs: "main",
                want: Want::Refused,
                removed: &carol,
                carry: &[],
                names: &[],
            },
        )?;
        w.checkout("alice", "main")?;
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

/// SPEC.md line 1474, "… a branch from before the revoke that also changed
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

/// SPEC.md line 1474, "Each merge outcome is … clean when the stale branch did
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

/// SPEC.md line 1474, "The removed member's own private value and a revoked
/// grant's record changed on the stale side are named conflicts, never
/// dropped silently", and line 1350: "a private value of the removed key and a
/// grant record or copy for a grant the revoke revoked have no place in the
/// result: each is dropped from the file and named as a conflict".
///
/// On `stale`, bob changed his private value and renewed the grant he issued
/// (its record), and alice changed the token (the grant's copy) on top, so
/// the tip is alice's. alice revoked bob on `main`, which revokes the grant:
/// both sides changed the grant. Both merges are a conflict that names the
/// grant by its name (`grants.NAME`) and the private value. Salvage of
/// `stale` shows the new token and never bob's private value, and `murk add
/// --salvaged-from` recovers the token. The merge stops at the grant, so the
/// conflicts of a removed key's private value and of a revoked grant's
/// record are their own rows (`PQ-T-salvage:removed-private`,
/// `PQ-T-salvage:revoked-grant-record`), each in a scene where nothing else
/// conflicts.
///
/// Mutant: merge a grant that both sides changed without a conflict.
#[test]
fn row_pq_t_salvage_private_and_grant() {
    check("PQ-T-salvage:private-and-grant", |p| {
        let w = scene_private_and_grant()?;
        let bob = w.key("bob");
        let first = w
            .grant_key(GRANT_FIRST)
            .ok_or("the first grant's key file holds no identity")?;
        let live = w.vault("alice")?;
        p.require(
            live.meta(&w.key("alice"))
                .is_some_and(|m| m.revoked_grants.contains(&rfp(&first))),
            "the revoke of bob revoked the grant he issued",
        )?;

        p.reached();
        let grant_line = format!("grants.{GRANT}: both sides changed");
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
                names: &[&[BOB_PRIVATE], &[grant_line.as_str()]],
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

/// The stale branch of [`row_pq_t_salvage_removed_private`]: after alice's
/// save, bob changes his private value on `stale` and alice saves a new key
/// on top (so the tip is hers, not the removed signer's); alice revokes bob
/// on `main`. Nothing else differs, so the private value is the only thing
/// a merge can conflict on.
fn scene_removed_private() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    w.pull("bob")?;
    driver::add(w.m("bob"), BOB_PRIVATE, "bob-old", Some("me"))
        .need("bob stores a private value")?;
    w.commit_push("bob", "bob: a private value")?;
    w.pull("alice")?;
    driver::add(w.m("alice"), "ALICE_AFTER", "after", None).need("alice saves after bob")?;
    w.commit_push("alice", "a value after bob's")?;
    w.pull("bob")?;
    w.branch("bob", "stale")?;
    driver::add(w.m("bob"), BOB_PRIVATE, "bob-new", Some("me"))
        .need("bob changes his private value on stale")?;
    w.commit_push("bob", "stale: a private value")?;
    w.branch("alice", "stale")?;
    w.pull("alice")?;
    driver::add(w.m("alice"), "STALE_NOTE", "note", None).need("alice saves on stale")?;
    w.commit("alice", "stale: a note")?;
    w.checkout("alice", "main")?;
    control_merge(&w, "stale")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// SPEC.md line 1350: "a private value of the removed key … has no place in
/// the result: it is dropped from the file and named as a conflict".
///
/// On `stale`, bob changed his private value, and alice saved a new key on
/// top; alice revoked bob on `main`. Nothing else differs between the
/// sides, so the private value is the only conflict: both merges are a
/// conflict that names it as a value of a key the merged vault no longer
/// holds, and salvage of `stale` never shows bob's value.
///
/// Mutant: drop the removed member's private value from a merge result
/// without a conflict.
#[test]
fn row_pq_t_salvage_removed_private() {
    check("PQ-T-salvage:removed-private", |p| {
        let w = scene_removed_private()?;
        let bob = w.key("bob");
        p.reached();
        let line = format!(
            "secrets.{BOB_PRIVATE} (private {}): changed on a side for a key the merged vault no longer holds",
            rfp(&bob)
        );
        merge_both(
            p,
            &w,
            &Merge {
                what: "a stale side that changed only a removed member's private value",
                ours: "main",
                theirs: "stale",
                want: Want::Conflict,
                removed: &bob,
                carry: &[],
                names: &[&[line.as_str()]],
            },
        )?;
        let ran = try_salvage(&w, "stale", &Evidence::Unattributed)?;
        p.target(
            ran.ok && !ran.says("bob-new") && !ran.says("bob-old"),
            format!(
                "salvage of stale shows no value of bob's: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// The grant name [`scene_revoked_grant`] mints on `stale`.
const STALE_GRANT: &str = "stale-runner";

/// The stale branch of [`row_pq_t_salvage_revoked_grant_record`]: bob mints
/// a grant for the token on `stale` and alice saves a new key on top; alice
/// revokes bob on `main`, which revokes the grants bob issued (a grant that
/// trusts a removed member is revoked with them). Nothing else differs.
fn scene_revoked_grant() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), TOKEN, "token-0", None).need("alice stores the token")?;
    w.commit_push("alice", "a token")?;
    w.pull("bob")?;
    w.branch("bob", "stale")?;
    driver::grant(
        w.m("bob"),
        STALE_GRANT,
        &[TOKEN],
        &w.grant_file(STALE_GRANT),
        false,
    )
    .need("bob issues a grant on stale")?;
    w.commit_push("bob", "stale: a grant")?;
    w.branch("alice", "stale")?;
    w.pull("alice")?;
    driver::add(w.m("alice"), "STALE_NOTE", "note", None).need("alice saves on stale")?;
    w.commit("alice", "stale: a note")?;
    w.checkout("alice", "main")?;
    control_merge(&w, "stale")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// SPEC.md line 1350: "a grant record or copy for a grant the revoke revoked
/// ha[s] no place in the result: each is dropped from the file and named as a
/// conflict", and line 1474: "a revoked grant's record changed on the stale
/// side [is a] named conflict, never dropped silently".
///
/// On `stale`, bob issued a grant for the token, and alice saved a new key
/// on top; alice revoked bob on `main`, so the grant, which trusts bob, is
/// revoked with him. Both merges are a conflict that names the grant's
/// record (`agents.KEY`) and its copy of the token (`secrets.TOKEN (private
/// KEY)`).
///
/// Mutant: drop a revoked grant's record from a merge result without a
/// conflict.
#[test]
fn row_pq_t_salvage_revoked_grant_record() {
    check("PQ-T-salvage:revoked-grant-record", |p| {
        let w = scene_revoked_grant()?;
        let bob = w.key("bob");
        let grant = w
            .grant_key(STALE_GRANT)
            .ok_or("the grant's key file holds no identity")?;
        let gfp = rfp(&grant);
        p.reached();
        let record = format!(
            "agents.{gfp}: the record of a grant the merged vault no longer holds changed on a side"
        );
        let copy = format!("secrets.{TOKEN} (private {gfp})");
        merge_both(
            p,
            &w,
            &Merge {
                what: "a stale side that issued a grant the revoke revokes",
                ours: "main",
                theirs: "stale",
                want: Want::Conflict,
                removed: &bob,
                carry: &[],
                names: &[&[record.as_str()], &[copy.as_str()]],
            },
        )?;
        Ok(())
    });
}

/// SPEC.md line 1474, "`murk salvage` leaves the pin, the trust file, the
/// vault bytes and git unchanged", lines 1422-1424: "It never writes: no
/// vault file, no pin, no trust file, and no git object", and line 1370:
/// salvage "runs those checks read-only: it commits none of a load's updates,
/// so it records no epoch, removal, pending-removal completion, fork
/// fingerprint or mark, and writes nothing to the trust file or the pin".
///
/// In the signed-by-removed scene, a salvage that is accepted (bob's pair
/// typed), one that is refused (no evidence), one with `--unattributed`, and
/// one with `--json` each leave the vault bytes, the trust files, HEAD, every
/// ref, the work tree and the object count as they were. In a second scene
/// alice pulled a revoke by a fast-forward and has not loaded it, so a normal
/// load of the current vault would record a removal, an epoch and a mark: a
/// salvage of `ORIG_HEAD` there, with and without `--json`, leaves the trust
/// files byte for byte as they were, and a normal load afterwards does record
/// them (the control). In a third scene alice's vault id is checked out at a
/// new place whose lineage check fails (a separate vault of that id, in a
/// repository of its own): a salvage there leaves every file of her pin
/// directory as it was, the lineage cache included, and a normal load there
/// afterwards caches the failure (the control).
///
/// Mutant: write a pin, a trust-file record or a git object (a stash, a
/// ref) during salvage, or commit a load's updates (a removal, an epoch, a
/// mark) when the current vault is checked read-only, or cache a failed
/// lineage check.
#[test]
fn row_pq_t_salvage_writes_nothing() {
    check("PQ-T-salvage:writes-nothing", |p| {
        let w = scene_signed_by_removed()?;
        let bob = w.key("bob");
        let start = freeze(&w, "alice")?;
        let pulled = scene_pulled_revoke("alice")?;
        let pulled_bob = pulled.key("bob");
        let mut far = World::team(&["alice", "bob", "carol"])?;
        let separate = rows_places::separate_vault(&far, "alice", 5, "alice", None)?;
        let elsewhere = rows_places::repo_with(&mut far, "alice", "elsewhere", &separate.bytes())?;
        let id = driver::vault_id_at(&elsewhere.dir.join(".murk")).ok_or("no vault id")?;
        let lineage = driver::pin_dir(&elsewhere).join(format!("pq-{id}.lineage"));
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
        let before = freeze(&pulled, "alice")?;
        p.require(
            driver::pq_records(pulled.m("alice"))
                .is_some_and(|r| !r.counts_removed(&rfp(&pulled_bob))),
            "alice's machine has not recorded bob's removal",
        )?;
        attempt(
            p,
            &pulled,
            "alice",
            "a salvage of ORIG_HEAD straight after a fast-forward pull of a revoke",
            "ORIG_HEAD",
            &Evidence::Verified,
            accepted(&[]),
        )?;
        let pulled_commit = full_commit(&pulled, "alice", "ORIG_HEAD")?;
        let json = salvage_tty(
            pulled.m("alice"),
            "ORIG_HEAD",
            &Evidence::Verified,
            &pulled_commit[..12],
            true,
            None,
            &[],
        );
        p.target(json.ok, "the same salvage with --json is accepted");
        same(
            p,
            "the two salvages after the pull",
            &pulled,
            "alice",
            &before,
        )?;
        let loaded = driver::load(pulled.m("alice"));
        let moved = oracles::p9_unchanged(
            &before.files,
            &driver::trust_files(pulled.m("alice")),
            "a normal load",
        );
        p.target(
            loaded.ok
                && !moved.is_empty()
                && driver::pq_records(pulled.m("alice"))
                    .is_some_and(|r| r.counts_removed(&rfp(&pulled_bob))),
            "control: a normal load of the same vault records bob's removal (and an epoch and a mark), so the salvage left real writes undone",
        );

        let pins = rows_places::pins(&elsewhere);
        let head = far.git("elsewhere", &["rev-parse", "HEAD"])?;
        let at_new_place = salvage_tty(
            &elsewhere,
            "HEAD",
            &Evidence::Verified,
            &head.trim()[..12],
            false,
            None,
            &[],
        );
        p.note(format!(
            "salvage at a new place whose lineage check fails: {}",
            at_new_place.summary()
        ));
        p.target(
            at_new_place.ok && at_new_place.says("separate"),
            "salvage at a new place whose lineage check fails shows the revision's value",
        );
        p.target(
            rows_places::pins(&elsewhere) == pins && !lineage.exists(),
            "salvage at that new place leaves every file of the pin directory as it was, and caches no lineage failure",
        );
        let loaded = driver::load(&elsewhere);
        p.target(
            lineage.exists(),
            format!(
                "control: a normal load at that place caches the failed lineage check ({})",
                loaded.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 1370, "only when the current vault at `P` would load normally
/// for this operator key under that trust file (every load check, rule 10
/// included; opening a stale revision's meta is not enough)", and line 1418:
/// `murk add --salvaged-from` "has the same precondition that the current
/// vault would load normally for this operator key, checked the same
/// read-only way before its own save". Line 1288: "P lists K, which this
/// machine recorded as removed from this vault".
///
/// bob's stale branch is salvaged with his pair typed while alice's work tree
/// holds the current vault (the control: accepted). With the stale branch
/// itself checked out, the vault at `P` lists bob, whom her machine recorded
/// as removed, so it would not load although her key opens its meta: salvage
/// and `murk add --salvaged-from` are each refused, with a reason that names
/// the removal, print no value, and write nothing. Back on `main`, the same
/// `murk add --salvaged-from` works.
///
/// Mutant: let salvage or `murk add --salvaged-from` run when the vault at
/// `P` is a stale revision that rule 10 refuses, because the operator's key
/// opens its meta.
#[test]
fn row_pq_t_salvage_current_vault_must_load() {
    check("PQ-T-salvage:current-vault-must-load", |p| {
        let w = scene_signed_by_removed()?;
        let alice = w.m("alice");
        let bob = w.key("bob");
        let evidence = pair_evidence(&bob);
        let commit = full_commit(&w, "alice", "stale")?;
        let control = try_salvage(&w, "stale", &evidence)?;
        p.require(
            control.ok && control.says("from-bob"),
            format!(
                "control: with the current vault checked out, the stale branch is salvaged ({})",
                control.summary()
            ),
        )?;
        let add = |ev: &Evidence| {
            driver::add_salvaged(
                alice,
                STALE_SHARED,
                "from-bob",
                &commit,
                Some("everyone"),
                ev,
                Some(".murk"),
            )
        };
        w.checkout("alice", "stale")?;
        p.require(
            driver::load(alice).refused(),
            "with the stale branch checked out, the vault at P does not load on alice's machine",
        )?;

        p.reached();
        let before = freeze(&w, "alice")?;
        let ran = try_salvage(&w, "stale", &evidence)?;
        p.note(format!(
            "salvage from the stale checkout: {}",
            ran.summary()
        ));
        p.target(
            ran.refused() && !ran.says("from-bob"),
            "salvage is refused when the vault at P is a stale revision rule 10 refuses, and shows no value",
        );
        p.target(
            ran.says("recorded as removed") || ran.says("would not load"),
            "the refusal says the current vault would not load, and why",
        );
        let added = add(&evidence);
        p.note(format!(
            "add --salvaged-from from the stale checkout: {}",
            added.summary()
        ));
        p.target(
            added.refused(),
            "murk add --salvaged-from is refused in the same state",
        );
        same(p, "the two refused runs", &w, "alice", &before)?;
        w.checkout("alice", "main")?;
        let back = add(&evidence);
        p.note(format!("add --salvaged-from on main: {}", back.summary()));
        p.target(
            back.ok && w.vault("alice")?.revoked_at(STALE_SHARED).is_some(),
            "back on main, the same murk add --salvaged-from works and marks the value",
        );
        Ok(())
    });
}

/// SPEC.md line 1474, "… and after it a merge still refuses the side signed by
/// `R`, and the revision is never an authority", and lines 1423-1424: "It never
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
        p.target(
            load.says(RULE10) && load.says("murk salvage"),
            "that refusal is rule 10's: the vault lists a key this machine recorded as removed, and it points at `murk salvage`",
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

// ── Verified pairs (SPEC.md lines 1372-1378 and 1475) ──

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

/// SPEC.md line 1475, **Verified pairs**: "At an interactive terminal,
/// outside agent context and `MURK_STRICT`, without `--yes`, the comparison
/// question sets the flag for a pair recorded by `circle authorize`, `group
/// add --member`, `group confirm` and `murk trust`, also for a pair given with
/// `--pair` or `--bundle`". Line 1372: the question "shows the full pair
/// (`recipient SHA256:<full>`, `signer SHA256:<full>`)" and is "the same
/// question for a pair given with `--pair`".
///
/// alice authorizes bob with the comparison (the full pair is shown), carol
/// with a `--pair` whose shown pair is answered yes at the terminal; dave and
/// erin join through carol, so alice holds them on carol's word (unverified,
/// the control); alice then adds dave to `prod` with a `--pair` at a terminal
/// and confirms erin with a `--pair` at a terminal. Each sets `verified` in
/// the trust file. (`murk trust` and `--bundle` have their own rows; the
/// machine's own pair is never stored as verified, see the own-pair row.)
///
/// Mutant: leave `verified` unset after one of these ways, or set it for a
/// pair nobody compared.
#[test]
fn row_pq_t_verified_set_by() {
    check("PQ-T-verified:set-by", |p| {
        let mut w = founded(&["bob", "carol", "dave", "erin"])?;
        let alice = w.m("alice").clone();
        let (bob, carol, dave, erin) = (w.key("bob"), w.key("carol"), w.key("dave"), w.key("erin"));

        p.reached();
        let ran = w.join("alice", "bob", &Confirm::Interactive)?;
        p.target(
            verified(&alice, &bob),
            "the comparison at a terminal sets the flag",
        );
        p.target(
            ran.says(&format!("recipient {}", rfp(&bob)))
                && ran.says(&format!("signer {}", sfp(&bob))),
            "the question shows the full pair, recipient and signer",
        );
        let ran = join_with_pair(&w, "alice", "carol")?;
        p.target(
            verified(&alice, &carol),
            "circle authorize with --pair, the shown pair answered yes at a terminal, sets the flag",
        );
        p.target(
            ran.says(&format!("recipient {}", rfp(&carol)))
                && ran.says(&format!("signer {}", sfp(&carol))),
            "the question about a typed --pair shows the full pair too",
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
        let added = with_pair(&alice, group_cmd("add", "prod", Some("dave")), &dave, &YES);
        p.note(format!("group add --pair: {}", added.summary()));
        p.target(
            added.ok && verified(&alice, &dave),
            "group add --member with --pair, answered yes at a terminal, sets the flag",
        );
        driver::group_add(&alice, "prod", "erin", &Confirm::Yes)
            .need("alice adds erin with --yes")?;
        let confirmed = with_pair(&alice, group_cmd("confirm", "prod", None), &erin, &YES);
        p.note(format!("group confirm --pair: {}", confirmed.summary()));
        p.target(
            confirmed.ok && verified(&alice, &erin),
            "group confirm with --pair, answered yes at a terminal, sets the flag",
        );
        Ok(())
    });
}

/// SPEC.md line 1477, "Headless `--pair --yes` records the pair unverified
/// and says so. `--bundle --yes` without `--pair` in `group add --member` and
/// `group confirm` records nothing (`--yes` never upgrades a pair held on
/// another signer's word, and the vouching rule may then drop it), and the
/// output says the pair is not confirmed on this machine, or kept unverified
/// where it is still held", and line 1373: "Nothing else sets or clears it:
/// with no terminal, in agent context, under `MURK_STRICT`, or under `--yes`,
/// the question is not asked, the recording commands still work, and a pair
/// they record stays unverified, which their output says ("recorded X's pair
/// unverified: run without --yes at a terminal to verify it")."
///
/// alice authorizes bob with `--yes` (the output says the pair is unverified);
/// bob's `murk trust --yes` records alice's pair; dave, erin, frank, gina and
/// hana join through carol (so alice holds them on carol's word); alice
/// confirms erin with `group confirm --bundle --yes` and adds frank to `prod`
/// with `group add --member --bundle --yes`: neither records a pair, and each
/// says how it left the pair. She adds gina with a typed `--pair` and no
/// terminal, and hana with `--pair` and `--yes`: both pairs are recorded. None
/// of those pairs is verified, and the output of each recording command says
/// so.
///
/// Mutant: set `verified` for a pair recorded under `--yes`, with no terminal
/// or by a `--bundle` with `--yes`, or stay silent about it.
#[test]
fn row_pq_t_verified_unset_by() {
    check("PQ-T-verified:unset-by", |p| {
        let mut w = founded(&["bob", "carol", "dave", "erin", "frank", "gina", "hana"])?;
        let alice = w.m("alice").clone();
        let (bob, dave, erin, frank, gina, hana) = (
            w.key("bob"),
            w.key("dave"),
            w.key("erin"),
            w.key("frank"),
            w.key("gina"),
            w.key("hana"),
        );
        let me = w.key("alice");

        p.reached();
        let authorized = w.join("alice", "bob", &Confirm::Yes)?;
        p.target(
            !verified(&alice, &bob),
            "circle authorize --yes leaves the pair unverified",
        );
        p.target(
            authorized.says(UNVERIFIED_NOTE),
            "circle authorize --yes says the pair is unverified and how to verify it",
        );
        p.target(
            pair_for(w.m("bob"), &me).is_some_and(|r| !r.verified),
            "murk trust --yes on bob's machine records alice's pair unverified",
        );
        w.join("alice", "carol", &Confirm::Yes)?;
        for who in ["dave", "erin", "frank", "gina", "hana"] {
            w.join("carol", who, &Confirm::Yes)?;
        }
        w.pull("alice")?;
        driver::load(&alice).need("alice loads carol's authorizations")?;
        p.target(
            [&dave, &erin, &frank, &gina, &hana]
                .iter()
                .all(|m| !verified(&alice, m)),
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
        p.target(
            tells_how_left(&confirmed, pair_for(&alice, &erin).is_some()),
            "group confirm --bundle --yes records nothing and says how it left erin's pair: kept unverified while held, else not confirmed here",
        );
        let added = group_bundle_yes(&alice, "add", "prod", Some("frank"), &w.bundle_of("frank")?);
        p.note(format!("group add --bundle --yes: {}", added.summary()));
        p.target(added.ok, "control: group add --member --bundle --yes runs");
        p.target(
            !verified(&alice, &frank),
            "group add --member --bundle --yes leaves the pair unverified",
        );
        p.target(
            tells_how_left(&added, pair_for(&alice, &frank).is_some()),
            "group add --member --bundle --yes records nothing and says how it left frank's pair: kept unverified while held, else not confirmed here",
        );
        let headless = driver::group_add(&alice, "prod", "gina", &typed(&gina));
        p.note(format!(
            "group add --pair, no terminal: {}",
            headless.summary()
        ));
        p.target(
            headless.ok,
            "control: group add --member with --pair and no terminal runs",
        );
        p.target(
            pair_for(&alice, &gina).is_some_and(|r| !r.verified),
            "a --pair with no terminal records the pair, unverified",
        );
        p.target(headless.says(UNVERIFIED_NOTE), "and the output says so");
        let (r, s) = (rfp(&hana), sfp(&hana));
        let mut command = group_cmd("add", "prod", Some("hana"));
        command.extend(args(&["--yes", "--pair", &r, &s]));
        let with_yes = run_plain(&alice, &command, &[], "");
        p.note(format!("group add --pair --yes: {}", with_yes.summary()));
        p.target(
            with_yes.ok,
            "control: group add --member with --pair and --yes runs",
        );
        p.target(
            pair_for(&alice, &hana).is_some_and(|r| !r.verified),
            "a --pair under --yes records the pair, unverified",
        );
        p.target(with_yes.says(UNVERIFIED_NOTE), "and the output says so");
        Ok(())
    });
}

/// alice, bob, carol, erin and frank. alice compared bob's pair at a terminal
/// (it is verified; he is removed below). erin and frank joined through carol,
/// so alice holds them on carol's word; alice put erin in `prod` with
/// `--yes`. erin saved a value on a branch `erin-stale` before alice revoked
/// bob on `main`, so alice's machine will not load that branch and salvage
/// reads it.
///
/// erin saved once on `main` before that, so a revision she signed is in
/// `main`'s history, which is where `group confirm` and `group add --member`
/// find her verifying key when no bundle is given (SPEC.md, Key bytes for a
/// confirmation); alice's own saves publish only pairs she confirmed, so her
/// vault does not carry it.
///
/// erin runs `murk trust` once alice's `prod` vault is out, before she saves
/// again: that vault has made her pair for alice count no longer (erin held
/// it on carol's word, and carol is not in `prod`, which holds alice; SPEC.md,
/// Signer registry: a pair on another member's word counts only while that
/// member is in every group that holds the recipient). A machine in that
/// state refuses every later save until its member has checked alice's pair
/// again.
fn scene_erin() -> Result<World, String> {
    let mut w = founded(&["bob", "carol", "erin", "frank"])?;
    w.join("alice", "bob", &Confirm::Interactive)?;
    w.join("alice", "carol", &Confirm::Yes)?;
    w.join("carol", "erin", &Confirm::Yes)?;
    w.join("carol", "frank", &Confirm::Yes)?;
    w.pull("alice")?;
    driver::load(w.m("alice")).need("alice loads carol's authorizations")?;
    w.pull("erin")?;
    driver::add(w.m("erin"), "ERIN_EARLIER", "earlier", None).need("erin saves on main")?;
    w.commit_push("erin", "erin saves on main")?;
    w.pull("alice")?;
    driver::load(w.m("alice")).need("alice loads erin's save")?;
    driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
    driver::group_add(w.m("alice"), "prod", "erin", &Confirm::Yes)
        .need("alice adds erin to prod")?;
    w.commit_push("alice", "prod with erin")?;
    w.pull("erin")?;
    driver::load(w.m("erin")).need("erin loads prod")?;
    driver::trust(w.m("erin")).need("erin checks alice's pair with murk trust")?;
    w.branch("erin", "erin-stale")?;
    driver::add(w.m("erin"), "ERIN_VALUE", "from-erin", None).need("erin saves on erin-stale")?;
    w.commit_push("erin", "erin-stale: a value")?;
    track(&w, "alice", "erin-stale")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    Ok(w)
}

/// SPEC.md line 1475, "the comparison question sets the flag for a pair
/// recorded by `circle authorize`, `group add --member`, `group confirm` and
/// `murk trust`, also for a pair given with `--pair` or `--bundle`; salvage
/// then attributes through it without `--pair`", and line 1387 ("`murk group
/// confirm G` verifies the pairs of a group's members ahead of time").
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

/// SPEC.md line 1475, "Salvage with `--bundle` shows the pair and refuses when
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
/// carry fresh nonces, so two saves of one value differ in bytes. The counter
/// and the schema's `created` and `updated` stamps are left out too: they say
/// when and in which order a run happened (the second run's merge is numbered
/// above the first's, because the machine's mark moved), not what it
/// published. What is left is SPEC.md line 1475's "semantic state
/// (recipients, bindings, schema, envelopes' members, plaintext values,
/// meta)", with the ciphertext lengths in it.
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
        // The counter and the schema's wall-clock stamps say when and in
        // which order a save ran, not what it published (a machine's mark
        // makes the second run's merge number higher).
        top.remove("generation");
        if let Some(schema) = top.get_mut("schema").and_then(|s| s.as_object_mut()) {
            for entry in schema.values_mut().filter_map(|e| e.as_object_mut()) {
                entry.remove("created");
                entry.remove("updated");
            }
        }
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

/// SPEC.md line 1475, "Setting the flag changes no load or save result: with
/// and without it, every published vault, every keyed merge result and the
/// vault `group confirm` writes are the same, compared by semantic state
/// (recipients, bindings, schema, envelopes' members, plaintext values, meta)
/// with only `verified` toggled … No published data holds `verified`." Line
/// 1372: "which pairs count, and which a save publishes, is unchanged".
///
/// alice authorizes bob with the interactive comparison (flag set; his pair
/// is also independent). From one commit X she does the same work on two
/// branches, once with the flag and once after `murk trust --unverify` has
/// cleared it: a save, a keyed merge of carol's branch, and `group confirm`
/// (carol's bundle, `--yes`). The three vaults of each run have the same
/// signed view, ciphertexts compared by length, and the plaintext values the
/// same; none of the published vaults holds the word `verified`.
///
/// Mutant: let `verified` change which pairs a save publishes, a keyed
/// merge result, or what `group confirm` writes, or publish the flag.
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
        let mut published: Vec<(String, Vec<u8>)> = Vec::new();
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
            published.push((format!("{branch}: a save"), w.m("alice").vault()));
            let merged = w.merge("alice", "side");
            p.target(
                merged.clean(),
                format!("{branch}: the keyed merge is clean"),
            );
            let merge_shape = Vault4::parse(&merged.file).map(|v| shape(&v));
            published.push((format!("{branch}: the merge result"), merged.file.clone()));
            let confirmed = group_bundle_yes(&alice, "confirm", "prod", None, &carol_bundle);
            p.target(
                confirmed.ok,
                format!("{branch}: group confirm --bundle --yes runs"),
            );
            w.commit("alice", &format!("{branch}: group confirm"))?;
            published.push((format!("{branch}: group confirm"), w.m("alice").vault()));
            runs.push((
                saved,
                merge_shape,
                shape(&w.vault("alice")?),
                driver::load(&alice).values(),
            ));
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
        p.target(
            runs[0].3 == runs[1].3,
            "the plaintext values are the same with and without the flag",
        );
        p.target(
            published
                .iter()
                .all(|(_, bytes)| !String::from_utf8_lossy(bytes).contains("verified")),
            "no published vault (a save, a merge result, a group confirm) holds `verified`",
        );
        Ok(())
    });
}

/// SPEC.md line 1475, "`murk trust --unverify` clears the flag at such a
/// terminal, and refuses with no terminal, in agent context, under
/// `MURK_STRICT`, in the loss state, read-only, under `MURK_NO_SIGNER_PIN`
/// and with another flag; it clears a removed member's pair … `murk trust
/// --unverify` clears it after showing the pair and changes nothing else;
/// salvage then needs `--pair` again", and line 1374: "It shows the full
/// pair … It changes nothing else: the pair stays recorded, counted and
/// published exactly as before, and no trust decision changes." Line 1372:
/// "`murk trust --unverify` on the current own pair refuses: nothing is
/// stored to clear." (The refusals by condition are the `unverify-refusals`
/// row.)
///
/// alice verifies erin with a `--pair` at a terminal. `--unverify` with the
/// answer piped (no terminal), with `--yes` on a terminal, and declined on a
/// terminal are each refused or change nothing. Answered yes on a terminal it
/// shows the full pair and clears the flag, and the trust file differs from
/// before only in that flag; the vault file is untouched and the next save
/// publishes the same entry for erin. A typed pair verifies her again; after
/// another `--unverify`, salvage of erin's branch needs `--pair` (refused
/// without, accepted with). bob, whose pair alice compared when she
/// authorized him and who is removed since, is cleared too, and stays
/// recorded as removed with his pair; `--unverify` of alice's own current
/// pair is refused and changes nothing.
///
/// Mutant: let `--unverify` run without a terminal or under `--yes`, change
/// another field, drop the pair, refuse a removed member's pair or clear the
/// own pair.
#[test]
fn row_pq_t_verified_unverify() {
    check("PQ-T-verified:unverify", |p| {
        let w = scene_erin()?;
        let alice = w.m("alice");
        let erin = w.key("erin");
        let fp = rfp(&erin);
        with_pair(alice, group_cmd("confirm", "prod", None), &erin, &YES)
            .need("alice verifies erin with a --pair at a terminal")?;
        p.require(verified(alice, &erin), "erin's pair is verified")?;
        let records = driver::pq_records(alice).ok_or("alice has no trust file")?;
        let vault = alice.vault();

        p.reached();
        let before = freeze(&w, "alice")?;
        let piped = driver::trust_unverify_no_terminal(alice, &erin.recipient_fp(), true);
        p.target(
            piped.refused(),
            "--unverify with the answer piped (no terminal) is refused",
        );
        let yes = Tty::answering(&YES).run(alice, &args(&["trust", "--unverify", &fp, "--yes"]));
        p.target(
            yes.refused(),
            "--unverify with --yes, on a terminal, is refused",
        );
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
        with_pair(alice, group_cmd("confirm", "prod", None), &erin, &YES)
            .need("alice verifies erin again")?;
        p.target(
            verified(alice, &erin),
            "the pair can be verified again by the comparison",
        );

        // bob: alice compared his pair when she authorized him, and removed
        // him since. A removed member's pair is cleared like any other.
        let bob = w.key("bob");
        p.require(
            verified(alice, &bob)
                && driver::pq_records(alice).is_some_and(|r| r.counts_removed(&rfp(&bob))),
            "bob's pair is verified on alice's machine and bob is removed",
        )?;
        let before_bob = driver::pq_records(alice).ok_or("alice has no trust file")?;
        let removed = trust_unverify_tty(alice, &rfp(&bob), true);
        p.note(format!("--unverify of bob: {}", removed.summary()));
        p.target(
            removed.ok && !verified(alice, &bob),
            "--unverify clears a removed member's pair",
        );
        let mut expected_bob = before_bob.clone();
        for pair in &mut expected_bob.pairs {
            if pair.recipient == rfp(&bob) {
                pair.verified = false;
            }
        }
        p.target(
            driver::pq_records(alice).as_ref() == Some(&expected_bob),
            "the removed member's pair stays recorded and so does his removal: only the flag changes",
        );

        // alice's own current pair: derived, so nothing is stored to clear.
        let me = w.key("alice");
        let before_own = freeze(&w, "alice")?;
        let own = trust_unverify_tty(alice, &rfp(&me), true);
        p.note(format!("--unverify of the own pair: {}", own.summary()));
        p.target(
            own.refused(),
            "--unverify of the current own pair is refused: nothing is stored to clear",
        );
        same(
            p,
            "the refused --unverify of the own pair",
            &w,
            "alice",
            &before_own,
        )?;
        Ok(())
    });
}

/// The attribution world: alice (the machine under test), bob (authorized by
/// the interactive comparison, so his pair is verified; later removed),
/// carol (authorized with `carol`), and dave, who joined through carol, so
/// alice holds his pair on carol's word. bob and carol follow every
/// authorization, so each of them loads what the next signs.
fn attr_world(carol: &Confirm) -> Result<World, String> {
    let mut w = founded(&["bob", "carol", "dave"])?;
    w.join("alice", "bob", &Confirm::Interactive)?;
    w.join("alice", "carol", carol)?;
    // bob loads the vault in which alice vouched for carol before carol
    // signs one herself: a machine that never saw that authorization does
    // not believe carol's entry and refuses her signature until `murk
    // trust` (SPEC.md, Signer registry in a 4.0 vault).
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the vault that authorizes carol")?;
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

/// SPEC.md line 1475, "A revision that contradicts a verified pair salvages
/// with `--unattributed` as UNKNOWN, every value marked, and nothing
/// recorded", and line 1391: "A contradiction with a verified pair does not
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

/// SPEC.md line 1376, "The verification question is separate from
/// acceptance. Where the definition above lets it be asked, `murk trust` asks
/// it for the signer's full pair after the trust question … A yes sets the
/// flag on that exact pair if it is recorded, or on the pair this run records
/// … A no leaves an existing flag as it was and a new pair unverified, and
/// keeps the trust decision." Line 1475: "Piped stdin never answers a
/// verification question." Line 1372: under `--yes` the question is not
/// asked.
///
/// bob saved last, so he is the signer of the vault. On a fresh machine of
/// alice's, `murk trust` on a terminal answered yes to the trust question and
/// no to the verification question shows bob's full pair, keeps the decision
/// (the vault loads) and leaves his flag unset. On a second fresh machine,
/// answered yes twice, the flag is set. On a third, `murk trust --yes` leaves
/// it unset. On a fourth, with no terminal and both answers piped, the trust
/// question reads stdin as in 3.0 and the verification question is never
/// asked: the vault loads and the flag is unset; `murk trust` there again,
/// without `--yes` and with answers piped, on a vault that already loads,
/// leaves the flag unset too.
///
/// Mutant: skip the verification question, treat a no as a refusal of the
/// trust decision, set the flag under `--yes`, or let a piped answer set it.
#[test]
fn row_pq_t_verified_trust_interactive() {
    check("PQ-T-verified:trust-interactive", |p| {
        let mut w = founded(&["bob"])?;
        let bob = w.key("bob");
        w.join("alice", "bob", &Confirm::Yes)?;
        driver::add(w.m("bob"), "BOB_LAST", "last", None).need("bob saves last")?;
        w.commit_push("bob", "bob saves last")?;
        for name in ["nina", "olga", "pat", "quin"] {
            w.machine(name, "alice")?;
            w.pull(name)?;
        }

        p.reached();
        let declined = driver::trust_interactive(w.m("nina"), false);
        p.note(format!("interactive trust, no: {}", declined.summary()));
        p.target(
            declined.ok,
            "murk trust on a terminal, answered no to the comparison, still succeeds",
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
        let piped = driver::trust_no_terminal(w.m("quin"), true);
        p.note(format!("trust, no terminal: {}", piped.summary()));
        p.target(
            piped.ok && driver::load(w.m("quin")).ok,
            "with no terminal the trust question takes --yes as in 3.0, and the vault loads",
        );
        p.target(
            pair_for(w.m("quin"), &bob).is_some_and(|r| !r.verified),
            "piped stdin never answers the verification question: the flag is unset",
        );
        let again = run_plain(w.m("quin"), &args(&["trust"]), &[], "y\ny\n");
        p.note(format!(
            "trust without --yes, no terminal, answers piped: {}",
            again.summary()
        ));
        p.target(
            pair_for(w.m("quin"), &bob).is_some_and(|r| !r.verified),
            "on a vault that already loads, murk trust without --yes and with answers piped asks no verification question: the flag stays unset",
        );
        Ok(())
    });
}

/// SPEC.md line 1376: the question is asked "also when the vault already
/// loads (when `murk trust` otherwise records nothing). A yes sets the flag on
/// that exact pair if it is recorded … it never records a pair by itself. A no
/// leaves an existing flag as it was". Line 1372: not asked under
/// `MURK_STRICT` or in agent context.
///
/// nina accepted a vault bob signed with `murk trust --yes`, so it loads and
/// bob's pair is unverified. `murk trust` on a terminal under `MURK_STRICT`,
/// and in agent context, asks nothing and leaves the flag. On a terminal,
/// answered no, the trust file is as it was. Answered yes, it shows bob's full
/// pair and the trust file then differs from before only in bob's flag.
/// Answered no again, the flag stays set.
///
/// Mutant: skip the question where the vault already loads, record more than
/// the flag, or let a no clear an existing flag.
#[test]
fn row_pq_t_verified_trust_already_loads() {
    check("PQ-T-verified:trust-already-loads", |p| {
        let mut w = founded(&["bob"])?;
        let bob = w.key("bob");
        w.join("alice", "bob", &Confirm::Yes)?;
        driver::add(w.m("bob"), "BOB_LAST", "last", None).need("bob saves last")?;
        w.commit_push("bob", "bob saves last")?;
        w.machine("nina", "alice")?;
        w.pull("nina")?;
        let nina = w.m("nina");
        driver::trust(nina).need("nina accepts the vault with murk trust --yes")?;
        p.require(
            driver::load(nina).ok && pair_for(nina, &bob).is_some_and(|r| !r.verified),
            "the vault loads on nina's machine and bob's pair is held unverified",
        )?;
        let before = driver::pq_records(nina).ok_or("nina has no trust file")?;
        let trust = args(&["trust"]);

        p.reached();
        let files = driver::trust_files(nina);
        for (what, var) in [
            ("MURK_STRICT", "MURK_STRICT"),
            ("agent context", "MURK_AGENT"),
        ] {
            let ran = Tty::answering(&YES).env(&[(var, "1")]).run(nina, &trust);
            p.note(format!("murk trust under {what}: {}", ran.summary()));
            p.target(
                !verified(nina, &bob),
                format!("murk trust under {what}, on a terminal, asks no verification question: the flag is unset"),
            );
        }
        let moved = oracles::p9_unchanged(
            &files,
            &driver::trust_files(nina),
            "murk trust under MURK_STRICT and in agent context",
        );
        p.target(moved.is_empty(), format!("they write nothing: {moved:?}"));
        let no = Tty::answering(&NO).run(nina, &trust);
        p.note(format!("murk trust, no: {}", no.summary()));
        p.target(
            no.ok && driver::pq_records(nina).as_ref() == Some(&before),
            "murk trust on a vault that already loads, answered no, succeeds and records nothing",
        );
        let yes = Tty::answering(&YES).run(nina, &trust);
        p.note(format!("murk trust, yes: {}", yes.summary()));
        p.target(
            yes.says(&format!("recipient {}", rfp(&bob)))
                && yes.says(&format!("signer {}", sfp(&bob))),
            "it asks the verification question for bob's full pair although the vault loads",
        );
        let mut expected = before.clone();
        for pair in &mut expected.pairs {
            if pair.recipient == rfp(&bob) {
                pair.verified = true;
            }
        }
        p.target(
            yes.ok && driver::pq_records(nina).as_ref() == Some(&expected),
            "a yes sets only that pair's flag: the trust file differs from before in nothing else",
        );
        let again = Tty::answering(&NO).run(nina, &trust);
        p.note(format!("murk trust, no again: {}", again.summary()));
        p.target(
            verified(nina, &bob),
            "a no leaves an existing flag as it was",
        );
        Ok(())
    });
}

/// Where the verification question is not asked, and a yes is ready for every
/// question anyway (SPEC.md line 1372).
#[derive(Clone, Copy)]
enum Quiet {
    NoTerminal,
    Strict,
    Agent,
}

impl Quiet {
    fn name(self) -> &'static str {
        match self {
            Self::NoTerminal => "no terminal, the answers piped",
            Self::Strict => "MURK_STRICT, on a terminal",
            Self::Agent => "agent context, on a terminal",
        }
    }

    fn run(self, m: &Machine, command: &[String]) -> Ran {
        match self {
            Self::NoTerminal => {
                let refs: Vec<&str> = command.iter().map(String::as_str).collect();
                driver::murk_in(m, &refs, &"y\n".repeat(16))
            }
            Self::Strict => Tty::answering(&YES)
                .env(&[("MURK_STRICT", "1")])
                .run(m, command),
            Self::Agent => Tty::answering(&YES)
                .env(&[("MURK_AGENT", "1")])
                .run(m, command),
        }
    }
}

/// SPEC.md line 1372, "with no terminal, in agent context, under
/// `MURK_STRICT`, or under `--yes`, the question is not asked, the recording
/// commands still work, and a pair they record stays unverified, which their
/// output says". Line 1475: "Under `MURK_STRICT` on a terminal, and in agent
/// context, the question is not asked and the pair stays unverified." Line
/// 1378: every question reads "the terminal (`/dev/tty`), never from stdin".
///
/// With a yes ready for every question (piped with no terminal, or typed on a
/// terminal under `MURK_STRICT`, or in agent context), alice runs `circle
/// authorize`, `group add --member` and `group confirm` for three members, one
/// in each condition. Every command works, the pair stays unverified, and the
/// output of the two that record a pair says it is unverified. The control is
/// `group confirm` on a plain terminal, which then verifies all three.
///
/// Mutant: ask the question (or take an answer from stdin) with no terminal,
/// under `MURK_STRICT` or in agent context, or stay silent about the pair
/// being unverified.
#[test]
fn row_pq_t_verified_not_asked() {
    check("PQ-T-verified:not-asked", |p| {
        let mut w = founded(&["bob", "carol", "dave", "erin"])?;
        let alice = w.m("alice").clone();
        let erin = w.key("erin");
        w.join("alice", "erin", &Confirm::Interactive)?;
        p.require(
            verified(&alice, &erin),
            "control: the question asked at a terminal sets the flag",
        )?;
        driver::group_create(&alice, "prod").need("alice creates prod")?;
        let members = [
            ("bob", Quiet::NoTerminal),
            ("carol", Quiet::Strict),
            ("dave", Quiet::Agent),
        ];

        p.reached();
        for (who, how) in members {
            let member = w.key(who);
            let bundle = w.bundle_of(who)?;
            let authorized = how.run(&alice, &authorize_cmd(&bundle, who));
            p.note(format!(
                "circle authorize, {}: {}",
                how.name(),
                authorized.summary()
            ));
            p.target(
                authorized.ok && pair_for(&alice, &member).is_some_and(|r| !r.verified),
                format!(
                    "circle authorize with {} records the pair unverified",
                    how.name()
                ),
            );
            p.target(
                authorized.says(UNVERIFIED_NOTE),
                format!(
                    "circle authorize with {} says the pair is unverified",
                    how.name()
                ),
            );
            let added = how.run(&alice, &group_cmd("add", "prod", Some(who)));
            p.note(format!("group add, {}: {}", how.name(), added.summary()));
            p.target(
                added.ok && !verified(&alice, &member),
                format!(
                    "group add --member with {} leaves the pair unverified",
                    how.name()
                ),
            );
            p.target(
                added.says(UNVERIFIED_NOTE),
                format!(
                    "group add --member with {} says the pair is unverified",
                    how.name()
                ),
            );
            let confirmed = how.run(&alice, &group_cmd("confirm", "prod", None));
            p.note(format!(
                "group confirm, {}: {}",
                how.name(),
                confirmed.summary()
            ));
            p.target(
                confirmed.ok && !verified(&alice, &member),
                format!(
                    "group confirm with {} leaves the pair unverified",
                    how.name()
                ),
            );
        }
        let control = driver::group_confirm(&alice, "prod", &Confirm::Interactive);
        p.note(format!(
            "group confirm, plain terminal: {}",
            control.summary()
        ));
        p.target(
            control.ok
                && ["bob", "carol", "dave"]
                    .iter()
                    .all(|who| verified(&alice, &w.key(who))),
            "control: group confirm on a plain terminal verifies all three, so the conditions were what kept the flag unset",
        );
        Ok(())
    });
}

/// SPEC.md line 1378, "Every question of the definition above, and salvage's
/// commit-prefix question, reads its answer from the terminal (`/dev/tty`),
/// never from stdin; salvage refuses with no terminal. A bundle may be given
/// as `--bundle FILE` or `--bundle -` (stdin)."
///
/// erin's branch is signed by a pair alice holds on carol's word. Salvage
/// with `--bundle -` and erin's bundle on stdin, on a terminal where the
/// comparison is answered yes and the commit prefix typed, shows the revision
/// and sets no flag. With the comparison answered no at the terminal (and a
/// yes behind the bundle on the pipe) it is refused and shows no value. With
/// no terminal (the bundle, a yes and the prefix piped) it is refused.
/// `group confirm prod --bundle -` with no terminal works and leaves the pair
/// unverified, whatever the pipe holds after the bundle; on a terminal,
/// answered yes, it sets the flag.
///
/// Mutant: read an answer from stdin after the bundle, accept `--bundle -`
/// without a terminal for salvage, or refuse a bundle on stdin.
#[test]
fn row_pq_t_verified_bundle_stdin() {
    check("PQ-T-verified:bundle-stdin", |p| {
        let w = scene_erin()?;
        let alice = w.m("alice");
        let erin = w.key("erin");
        let commit = full_commit(&w, "alice", "erin-stale")?;
        let prefix = &commit[..12];
        let line = format!("{}\n", erin.bundle());
        let control = try_salvage(&w, "erin-stale", &Evidence::Bundle(erin.bundle(), true))?;
        p.require(
            control.ok,
            format!(
                "control: the bundle from a file, the comparison answered at the terminal, shows the revision ({})",
                control.summary()
            ),
        )?;
        let salvage = args(&["salvage", "erin-stale", "--bundle", "-"]);

        p.reached();
        let before = freeze(&w, "alice")?;
        let shown = Tty::answering(&["y", prefix])
            .piped(&line)
            .run(alice, &salvage);
        p.note(format!("salvage --bundle -: {}", shown.summary()));
        p.target(
            shown.ok && shown.says("from-erin"),
            "salvage --bundle - with the bundle on stdin and the comparison answered at the terminal shows the revision",
        );
        p.target(
            shown.says(&rfp(&erin)) && shown.says(&sfp(&erin)),
            "the comparison shows the full pair",
        );
        let behind = format!("{line}y\ny\n{prefix}\n");
        let declined = Tty::answering(&["n", prefix])
            .piped(&behind)
            .run(alice, &salvage);
        p.target(
            declined.refused() && !declined.says("from-erin"),
            "the comparison answered no at the terminal refuses, though stdin holds a yes",
        );
        let piped = driver::murk_in(
            alice,
            &["salvage", "erin-stale", "--bundle", "-"],
            &format!("{line}y\n{prefix}\n"),
        );
        p.target(
            piped.refused() && !piped.says("from-erin"),
            "with no terminal salvage --bundle - is refused: the answers on the pipe are never read",
        );
        same(p, "the three salvages", &w, "alice", &before)?;
        p.target(
            !verified(alice, &erin),
            "a bundle on stdin never sets the flag by itself",
        );

        let confirm = args(&["group", "confirm", "prod", "--bundle", "-"]);
        let headless = driver::murk_in(
            alice,
            &["group", "confirm", "prod", "--bundle", "-"],
            &format!("{line}y\ny\n"),
        );
        p.note(format!(
            "group confirm --bundle -, no terminal: {}",
            headless.summary()
        ));
        p.target(
            headless.ok && !verified(alice, &erin),
            "group confirm --bundle - with no terminal works and leaves the pair unverified",
        );
        let on_terminal = Tty::answering(&YES).piped(&line).run(alice, &confirm);
        p.note(format!(
            "group confirm --bundle -, terminal: {}",
            on_terminal.summary()
        ));
        p.target(
            on_terminal.ok && verified(alice, &erin),
            "group confirm --bundle - on a terminal, answered yes, sets the flag",
        );
        Ok(())
    });
}

/// SPEC.md line 1374: `murk trust --unverify` "refuses where that question
/// cannot be asked (no terminal, agent context, `MURK_STRICT`), in the loss
/// state, with a read-only pin directory, with no home directory and under
/// `MURK_NO_SIGNER_PIN`. It takes no other flag." Line 1475 lists the same.
///
/// alice verified erin's pair at a terminal. Each of these is refused and
/// leaves the flag, the trust files and the vault as they were: no terminal
/// (the answer piped); on a terminal, in agent context; on a terminal under
/// `MURK_STRICT`; under `MURK_NO_SIGNER_PIN`; with no `HOME`; with a read-only
/// pin directory; and with `--yes`, `--re-add` or `--print-key` besides. The
/// control is the same command on a plain terminal, which clears the flag. In
/// the loss state (the trust file removed) it is refused too, saying the
/// records are missing.
///
/// Mutant: drop one of those refusals (an `--unverify` that runs where the
/// question cannot be asked, or with another flag).
#[test]
fn row_pq_t_verified_unverify_refusals() {
    check("PQ-T-verified:unverify-refusals", |p| {
        let w = scene_erin()?;
        let alice = w.m("alice");
        let erin = w.key("erin");
        let fp = rfp(&erin);
        with_pair(alice, group_cmd("confirm", "prod", None), &erin, &YES)
            .need("alice verifies erin at a terminal")?;
        p.require(verified(alice, &erin), "erin's pair is verified")?;
        let unverify = args(&["trust", "--unverify", &fp]);
        let with = |extra: &[&str]| {
            let mut command = unverify.clone();
            command.extend(args(extra));
            command
        };
        let yes = Tty::answering(&YES);

        p.reached();
        let before = freeze(&w, "alice")?;
        let mut runs = vec![
            (
                "no terminal, the answer piped",
                driver::trust_unverify_no_terminal(alice, &erin.recipient_fp(), true),
            ),
            (
                "agent context, on a terminal",
                yes.env(&[("MURK_AGENT", "1")]).run(alice, &unverify),
            ),
            (
                "MURK_STRICT, on a terminal",
                yes.env(&[("MURK_STRICT", "1")]).run(alice, &unverify),
            ),
            (
                "MURK_NO_SIGNER_PIN, on a terminal",
                yes.env(&[("MURK_NO_SIGNER_PIN", "1")])
                    .run(alice, &unverify),
            ),
            (
                "no home directory, on a terminal",
                yes.unset(&["HOME"]).run(alice, &unverify),
            ),
            (
                "--yes besides, on a terminal",
                yes.run(alice, &with(&["--yes"])),
            ),
            (
                "--re-add besides, on a terminal",
                yes.run(alice, &with(&["--re-add", &fp])),
            ),
            (
                "--print-key besides, on a terminal",
                yes.run(alice, &with(&["--print-key"])),
            ),
        ];
        // A read-only directory is made with Unix permissions.
        if cfg!(unix) {
            let _guard = ReadOnly::on(&driver::pin_dir(alice))?;
            runs.push((
                "a read-only pin directory, on a terminal",
                yes.run(alice, &unverify),
            ));
        } else {
            p.arm_not_applicable("a read-only pin directory", "needs Unix permissions");
        }
        for (what, ran) in &runs {
            p.note(format!("--unverify, {what}: {}", ran.summary()));
            p.target(ran.refused(), format!("--unverify with {what} is refused"));
        }
        same(p, "the refused --unverify runs", &w, "alice", &before)?;
        p.target(verified(alice, &erin), "the flag is still set after them");

        let control = trust_unverify_tty(alice, &fp, true);
        p.target(
            control.ok && !verified(alice, &erin),
            "control: the same command on a plain terminal clears the flag",
        );
        let pq = driver::pq_file(alice).ok_or("alice has no trust file")?;
        fs::remove_file(&pq).map_err(|e| e.to_string())?;
        let lost = trust_unverify_tty(alice, &fp, true);
        p.target(
            lost.refused() && lost.says(LOSS),
            "in the loss state --unverify is refused, with the loss message",
        );
        Ok(())
    });
}

/// SPEC.md line 1372, "Nothing about this machine's own key is stored as
/// verified. A pair is **own** when it equals the pair derived from the
/// operator key loaded for this run … The stored flag records only a person's
/// comparison. `murk trust --unverify` on the current own pair refuses:
/// nothing is stored to clear." Line 1475: "A headless `murk init --pq` and a
/// headless first record of this machine's own pair store no verified flag".
/// Line 1156: "Every field is always present", so the flag is stored as
/// `false`, never left out, and a stored `true` is left as it is. Line 1376:
/// `murk trust` asks "for the signer's full pair"; an own pair is derived, so
/// the harness assumes the question is skipped for it and that the text says
/// the pair is the machine's own.
///
/// alice's headless `murk init --pq` stores her own pair with `verified:
/// false`, the field present. bob joins; his headless `murk trust --yes`
/// stores his own pair the same way. alice compared bob's pair at a terminal,
/// so her trust file holds it verified; run with bob's key on alice's machine
/// (the pair is then the own pair of that run) a load leaves that stored
/// `true` as it was, and `murk trust --unverify` of it is refused and changes
/// nothing. bob saved last; on a fresh machine of bob's, `murk trust` on a
/// terminal answered yes does not ask the question for the signer's pair, which
/// is his own, and says it is his own: it stays `verified: false`. On a fresh
/// machine of carol's the same vault asks (bob's pair is not hers) and the yes
/// verifies it.
///
/// Mutant: store the own pair as verified (after init, after a first record
/// or after a yes in `murk trust`), overwrite a stored true with false, or let
/// `--unverify` run on the current own pair.
#[test]
fn row_pq_t_verified_own_pair() {
    check("PQ-T-verified:own-pair", |p| {
        let mut w = founded(&["bob", "carol"])?;
        let alice = w.m("alice").clone();
        let (me, bob) = (w.key("alice"), w.key("bob"));
        w.join("alice", "bob", &Confirm::Interactive)?;
        p.require(
            verified(&alice, &bob),
            "alice compared bob's pair: it is stored verified",
        )?;
        w.join("alice", "carol", &Confirm::Yes)?;
        w.pull("bob")?;
        driver::add(w.m("bob"), "BOB_LAST", "last", None).need("bob saves last")?;
        w.commit_push("bob", "bob saves last")?;
        w.machine("bob2", "bob")?;
        w.machine("carol2", "carol")?;
        w.pull("bob2")?;
        w.pull("carol2")?;
        let as_bob = Machine {
            key_file: w.key_file("bob").ok_or("no key file for bob")?,
            ..alice.clone()
        };

        p.reached();
        p.target(
            stored_flag(&alice, &me) == Some(false),
            "a headless murk init --pq stores alice's own pair with verified: false, the field present",
        );
        p.target(
            stored_flag(w.m("bob"), &bob) == Some(false),
            "a headless first record of bob's own pair (murk trust --yes on his machine) stores verified: false",
        );
        let loaded = driver::load(&as_bob);
        p.note(format!(
            "load as bob on alice's machine: {}",
            loaded.summary()
        ));
        p.target(
            loaded.ok && stored_flag(&alice, &bob) == Some(true),
            "run with bob's key, whose pair alice compared, a headless load leaves the stored true as it was",
        );
        let before = freeze(&w, "alice")?;
        let unverify = trust_unverify_tty(&as_bob, &rfp(&bob), true);
        p.note(format!(
            "--unverify of the own pair: {}",
            unverify.summary()
        ));
        p.target(
            unverify.refused(),
            "murk trust --unverify of the current own pair is refused",
        );
        same(p, "the refused --unverify", &w, "alice", &before)?;

        let own = driver::trust_interactive(w.m("bob2"), true);
        p.note(format!(
            "murk trust on bob's fresh machine: {}",
            own.summary()
        ));
        p.target(own.ok, "murk trust on bob's fresh machine runs");
        p.target(
            stored_flag(w.m("bob2"), &bob) == Some(false),
            "murk trust asks no verification question for the signer's pair when it is the current own pair: it stays verified: false though a yes was typed",
        );
        p.target(
            says_word(&own, "own"),
            "murk trust says the signer's pair is the machine's own",
        );
        let other = driver::trust_interactive(w.m("carol2"), true);
        p.target(
            other.ok && verified(w.m("carol2"), &bob),
            "control: on carol's machine the signer's pair is not hers, the question is asked, and the yes verifies it",
        );
        Ok(())
    });
}

/// SPEC.md line 1372, "After a key change, the old own pair is no longer own:
/// to salvage one's own old revisions, verify that old pair once at a
/// terminal or give `--pair`."
///
/// alice authorized a second key of hers, `alice2` (`--yes`), and revoked bob.
/// A revision of hers (signed by her first key, listing bob) is salvaged with
/// no evidence while her first key is the loaded one (the control). With the
/// second key loaded on the same machine, that revision is refused with no
/// evidence and accepted with her old pair as `--pair`. After she compares the
/// old pair at a terminal (`group add --member alice`), it is accepted without
/// `--pair`. `murk trust --unverify` of the second key's own pair is refused;
/// of the first key's pair, which is not own any more, it clears the flag, and
/// salvage then needs evidence again.
///
/// Mutant: keep attributing the old key's revisions as own after a key change,
/// or refuse `--unverify` of a pair that is no longer own.
#[test]
fn row_pq_t_verified_own_key_change() {
    check("PQ-T-verified:own-key-change", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        let (first, bob) = (w.key("alice"), w.key("bob"));
        let second = w.person("alice2")?;
        w.machine("second", "alice2")?;
        w.join("alice", "second", &Confirm::Yes)?;
        w.pull("alice")?;
        driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
        w.commit_push("alice", "revoke bob")?;
        let v = revision(
            &w,
            &[first.clone(), bob.clone(), second.clone()],
            &first,
            |b| b.shared("OLD_KEY_VALUE", "old-key-value"),
        )?;
        commit_revision(&w, "old-key", &v)?;
        let alice = w.m("alice").clone();
        let as_second = Machine {
            key_file: w.key_file("alice2").ok_or("no key file for alice2")?,
            ..alice.clone()
        };
        let control = try_salvage(&w, "old-key", &Evidence::Verified)?;
        p.require(
            control.ok && control.says("old-key-value"),
            format!(
                "control: with her first key loaded, her own old revision needs no evidence ({})",
                control.summary()
            ),
        )?;
        let commit = full_commit(&w, "alice", "old-key")?;
        let salvage_as = |evidence: &Evidence| {
            salvage_tty(
                &as_second,
                "old-key",
                evidence,
                &commit[..12],
                false,
                None,
                &[],
            )
        };

        p.reached();
        let without = salvage_as(&Evidence::Verified);
        p.note(format!("second key, no evidence: {}", without.summary()));
        p.target(
            without.refused() && !without.says("old-key-value"),
            "with the second key loaded, the first key's pair is not own: no evidence is refused",
        );
        let typed_pair = salvage_as(&pair_evidence(&first));
        p.target(
            typed_pair.ok && typed_pair.says("old-key-value"),
            "with the old pair as --pair the revision is accepted",
        );
        driver::group_create(&as_second, "prod").need("the second key creates prod")?;
        let compared = driver::group_add(&as_second, "prod", "alice", &Confirm::Interactive);
        p.note(format!("group add --member alice: {}", compared.summary()));
        p.target(
            compared.ok && verified(&alice, &first),
            "the old pair, compared at a terminal, is verified",
        );
        let verified_old = salvage_as(&Evidence::Verified);
        p.target(
            verified_old.ok && verified_old.says("old-key-value"),
            "after the comparison the old revision is accepted without --pair",
        );
        let own = trust_unverify_tty(&as_second, &rfp(&second), true);
        p.target(
            own.refused(),
            "--unverify of the second key's own pair is refused",
        );
        let old = trust_unverify_tty(&as_second, &rfp(&first), true);
        p.note(format!("--unverify of the old pair: {}", old.summary()));
        p.target(
            old.ok && !verified(&alice, &first),
            "--unverify of the first key's pair, no longer own, clears the flag",
        );
        let again = salvage_as(&Evidence::Verified);
        p.target(
            again.refused(),
            "after that the old revision needs evidence again",
        );
        Ok(())
    });
}

/// SPEC.md line 1372, "A removed or pending-removed key is never own, for any
/// use of the word in this section, even on a stale revision it can still
/// open." Line 1475: "A key this machine recorded as removed, or as pending
/// removal, is never own: salvage and the header diff do not attribute through
/// it, and `--unverify` of it is not refused as own."
///
/// alice compared bob's pair when she authorized him. Run with bob's key on
/// alice's machine, `murk trust --unverify` of his pair is not refused once his
/// key is recorded as removed: it clears the flag, and the pair stays
/// recorded. The same holds when the removal is only pending (alice's revoke
/// stopped after writing the pending record), on a second machine. (While he
/// is a member and his key is the loaded one, the same command is refused as
/// the own pair: the own-pair row.)
///
/// Mutant: let a removed or pending-removed key count as own, so that its
/// pair cannot be unverified or is attributed as own.
#[test]
fn row_pq_t_verified_removed_key_not_own() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-verified:removed-key-not-own",
            "needs test-hooks (the stop hook, to leave a removal pending)",
        );
        return;
    }
    check("PQ-T-verified:removed-key-not-own", |p| {
        let mut committed = founded(&["bob"])?;
        let mut pending = founded(&["bob"])?;
        for w in [&mut committed, &mut pending] {
            w.join("alice", "bob", &Confirm::Interactive)?;
        }
        let bob = committed.key("bob");
        let as_bob = |w: &World| -> Result<Machine, String> {
            Ok(Machine {
                key_file: w.key_file("bob").ok_or("no key file for bob")?,
                ..w.m("alice").clone()
            })
        };
        let (bob_on_committed, bob_on_pending) = (as_bob(&committed)?, as_bob(&pending)?);
        p.require(
            verified(committed.m("alice"), &bob) && verified(pending.m("alice"), &bob),
            "alice compared bob's pair on both machines",
        )?;
        driver::revoke(committed.m("alice"), "bob", &Revoke::default())
            .need("alice revokes bob")?;
        let stopped = driver::revoke_stopped(pending.m("alice"), "bob", StopAt::PendingRemoval);
        p.require(
            stopped.stopped(),
            format!(
                "the second revoke stopped after the pending record ({})",
                stopped.summary()
            ),
        )?;
        p.require(
            driver::pq_records(committed.m("alice"))
                .is_some_and(|r| r.removed.contains(&rfp(&bob)))
                && driver::pq_records(pending.m("alice"))
                    .is_some_and(|r| r.pending_removals.contains(&rfp(&bob))),
            "bob is recorded as removed on one machine and as pending removal on the other",
        )?;

        p.reached();
        for (what, world, machine) in [
            ("recorded as removed", &committed, &bob_on_committed),
            ("a pending removal", &pending, &bob_on_pending),
        ] {
            let ran = trust_unverify_tty(machine, &rfp(&bob), true);
            p.note(format!(
                "--unverify with bob's key, {what}: {}",
                ran.summary()
            ));
            p.target(
                ran.ok && !verified(world.m("alice"), &bob),
                format!("with bob's key loaded and his key {what}, --unverify of his pair is not refused as own: it clears the flag"),
            );
            p.target(
                pair_for(world.m("alice"), &bob).is_some(),
                format!("his pair stays recorded ({what})"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1372, "After a deliberate re-add (`circle authorize`, `murk
/// trust --re-add`), the exact pair is own again on a run that loads that same
/// key; this writes no flag, and it never makes a revision written while the
/// key was removed load or count as current or as history: the load rules
/// alone decide that." Line 1475: "A key re-added on purpose is own again only
/// on runs after the re-add that load it".
///
/// bob was removed and a revision listing him, signed by him, was made while he
/// was removed. alice re-adds him with `circle authorize`. The re-add writes
/// no flag (bob's pair is as unverified as before). With the snapshot of that
/// revision checked out, a load with alice's key and a load with bob's key (his
/// pair is own again on that run) give the same result, whatever it is: own
/// changes no load. On later runs with bob's key loaded, `murk trust
/// --unverify` of his pair is refused as the own pair.
///
/// Mutant: let an own pair change what loads, or write a flag at the re-add.
#[test]
fn row_pq_t_verified_re_add_same_load() {
    check("PQ-T-verified:re-add-same-load", |p| {
        let mut w = founded(&["bob"])?;
        w.join("alice", "bob", &Confirm::Yes)?;
        let alice = w.m("alice").clone();
        let (me, bob) = (w.key("alice"), w.key("bob"));
        let as_bob = Machine {
            key_file: w.key_file("bob").ok_or("no key file for bob")?,
            ..alice.clone()
        };
        driver::revoke(&alice, "bob", &Revoke::default()).need("alice revokes bob")?;
        w.commit_push("alice", "revoke bob")?;
        let signed = revision(&w, &[me, bob.clone()], &bob, |b| {
            b.shared("WHILE_REMOVED", "while-removed")
        })?;
        commit_revision(&w, "while-removed", &signed)?;
        let flag = stored_flag(&alice, &bob);
        let bundle = w.bundle_of("bob")?;
        driver::authorize(&alice, &bundle, "bob", &Confirm::Yes)
            .need("alice authorizes bob again")?;
        w.commit_push("alice", "authorize bob again")?;
        p.require(
            driver::pq_records(&alice).is_some_and(|r| !r.counts_removed(&rfp(&bob))),
            "the re-add lifted the removal",
        )?;

        p.reached();
        p.target(
            stored_flag(&alice, &bob) == flag && flag != Some(true),
            "the re-add writes no flag: bob's pair is as unverified as before",
        );
        w.checkout("alice", "while-removed")?;
        let without_own = driver::load(&alice);
        let with_own = driver::load(&as_bob);
        p.note(format!("load as alice: {}", without_own.summary()));
        p.note(format!("load as bob: {}", with_own.summary()));
        p.target(
            without_own.ok == with_own.ok,
            "the snapshot loads the same with and without an own pair: the load rules alone decide",
        );
        w.checkout("alice", "main")?;
        p.target(
            driver::load(&as_bob).ok,
            "bob's key loads the vault that re-added him",
        );
        let unverify = trust_unverify_tty(&as_bob, &rfp(&bob), true);
        p.target(
            unverify.refused(),
            "after the re-add, with bob's key loaded, his pair is own again: --unverify is refused",
        );
        Ok(())
    });
}

/// SPEC.md line 1372: "A pair is own when it equals the pair derived from the
/// operator key loaded for this run"; line 1383: "When this machine holds a
/// verified pair for the signer's recipient, the revision's `bindings` entry
/// must give exactly that pair … a contradiction refuses". The case of a
/// stored verified pair that contradicts the pair this run derives for the
/// same recipient is not spelled out; the harness assumes the revision is not
/// attributed silently through either pair, the contradiction is named (both
/// signers), `murk trust --unverify <that recipient>` is not refused as own
/// (the stored pair differs from the own pair) and clears the flag, and the
/// own pair attributes afterwards.
///
/// alice compared a pair for carol that is not carol's (her bundle held a
/// signing key of someone else's, and she answered yes): it is stored verified.
/// carol's key derives her real pair. A revision signed by carol under her
/// real key, salvaged with carol's key loaded on alice's machine, is refused
/// (shown as UNKNOWN with `--unattributed`), never confirmed, and the refusal
/// names both signers. `murk trust --unverify` of carol's recipient is not
/// refused and clears the stored flag, leaving the pair recorded; salvage then
/// attributes the revision through the own pair and shows the value.
///
/// Mutant: attribute the revision silently through the own pair or through the
/// stored one, or refuse `--unverify` of a stored pair that is not the own
/// pair.
#[test]
fn row_pq_t_verified_stored_contradicts_own() {
    check("PQ-T-verified:stored-contradicts-own", |p| {
        let mut w = founded(&["bob", "carol"])?;
        w.join("alice", "bob", &Confirm::Yes)?;
        let carol = w.key("carol");
        let rogue = SigningKey::rogue("verified-wrong-for-carol");
        let rogue_fp = rogue.fingerprint().to_string();
        let wrong = keys::bundle(&carol.recipient_str(), &rogue);
        w.pull("alice")?;
        driver::authorize(w.m("alice"), &wrong, "carol", &Confirm::Interactive)
            .need("alice authorizes carol from a bundle that is not hers, and compares it")?;
        w.commit_push("alice", "authorize carol from a wrong bundle")?;
        w.pull("carol")?;
        driver::trust(w.m("carol")).need("carol accepts the vault with murk trust")?;
        let alice = w.m("alice").clone();
        let as_carol = Machine {
            key_file: w.key_file("carol").ok_or("no key file for carol")?,
            ..alice.clone()
        };
        driver::revoke(&alice, "bob", &Revoke::default()).need("alice revokes bob")?;
        w.commit_push("alice", "revoke bob")?;
        let members = [w.key("alice"), w.key("bob"), carol.clone()];
        let v = revision(&w, &members, &carol, |b| {
            b.shared("OWN_CONTRA", "own-contra")
        })?;
        commit_revision(&w, "carols-own", &v)?;
        p.require(
            pair_for(&alice, &carol).is_some_and(|r| r.verified && r.signer == rogue_fp),
            "alice's machine holds the wrong pair for carol, verified",
        )?;
        let commit = full_commit(&w, "alice", "carols-own")?;
        let prefix = &commit[..12];

        p.reached();
        let before = freeze(&w, "alice")?;
        let ran = salvage_tty(
            &as_carol,
            "carols-own",
            &Evidence::Verified,
            prefix,
            false,
            None,
            &[],
        );
        p.note(format!("salvage as carol: {}", ran.summary()));
        p.target(
            !(ran.ok && ran.says("CONFIRMED")) && !ran.says("own-contra"),
            "a stored verified pair that contradicts carol's own pair does not attribute her revision silently, through either pair",
        );
        p.target(
            ran.says(&sfp(&carol)) && ran.says(&rogue_fp),
            "the contradiction is named: both signers",
        );
        let unknown = salvage_tty(
            &as_carol,
            "carols-own",
            &Evidence::Unattributed,
            prefix,
            false,
            None,
            &[],
        );
        p.target(
            unknown.ok && unknown.says("UNKNOWN") && !unknown.says("CONFIRMED"),
            "with --unattributed the revision is shown as UNKNOWN",
        );
        same(p, "the two salvages", &w, "alice", &before)?;
        let cleared = trust_unverify_tty(&as_carol, &rfp(&carol), true);
        p.note(format!(
            "--unverify of carol's recipient: {}",
            cleared.summary()
        ));
        p.target(
            cleared.ok && !verified(&alice, &carol),
            "murk trust --unverify of that recipient is not refused as own (the stored pair differs) and clears the flag",
        );
        p.target(
            pair_for(&alice, &carol).is_some_and(|r| r.signer == rogue_fp),
            "the stored pair is unchanged: only its flag is cleared",
        );
        let after = salvage_tty(
            &as_carol,
            "carols-own",
            &Evidence::Verified,
            prefix,
            false,
            None,
            &[],
        );
        p.note(format!(
            "salvage as carol after --unverify: {}",
            after.summary()
        ));
        p.target(
            after.ok && after.says("own-contra") && says_word(&after, "own"),
            "salvage then attributes the revision through the own pair, which it names as such",
        );
        Ok(())
    });
}

/// SPEC.md line 1223 (step 7) and line 1372: "under `--yes` without a
/// matching `--pair`, refuses when this machine holds an entry for the
/// recipient on another signer's word … With a matching `--pair` under
/// `--yes`, the pair becomes independently confirmed (no `added_by`) and
/// stays unverified." "A `--pair` or `--bundle` that does not match the pair
/// being recorded refuses the command in every case." Line 1475: "`circle
/// authorize --bundle --yes` without `--pair`, for a recipient held on another
/// member's word, is refused (step 7)."
///
/// carol authorized `mallory` from a bundle whose signing key is erin's;
/// alice loaded it (she holds the pair on carol's word) and removed mallory.
/// alice authorizes mallory again from that same bundle. With `--yes` alone it
/// is refused ("cannot vouch for it", naming `--pair`); with a `--pair` that
/// does not match it is refused under `--yes`, on a terminal without `--yes`,
/// and with no terminal; each writes nothing. With `--yes` and the matching
/// `--pair` it goes through: the pair is independently confirmed (no adder),
/// unverified, and the output says it is unverified.
///
/// Mutant: let `--yes` vouch for a pair held on another's word, accept a
/// mismatching `--pair`, or verify the pair under `--yes --pair`.
#[test]
fn row_pq_t_verified_authorize_pair_yes() {
    check("PQ-T-verified:authorize-pair-yes", |p| {
        let w = scene_stolen_key()?;
        let alice = w.m("alice").clone();
        let (erin, mallory) = (Member::new("erin"), Member::new("mallory"));
        let bundle = keys::bundle(&mallory.recipient_str(), &erin.signing_key());
        let authorize = authorize_cmd(&bundle, "mallory");
        let with = |extra: &[&str]| {
            let mut command = authorize.clone();
            command.extend(args(extra));
            command
        };
        let (r, s) = (rfp(&mallory), sfp(&erin));
        let other = SigningKey::rogue("not-mallorys-pair")
            .fingerprint()
            .to_string();
        p.require(
            pair_for(&alice, &mallory)
                .is_some_and(|x| x.signer == s && x.added_by.is_some() && !x.verified),
            "alice holds mallory's pair on carol's word",
        )?;
        p.require(
            driver::pq_records(&alice).is_some_and(|x| x.counts_removed(&r)),
            "mallory is removed",
        )?;

        p.reached();
        let before = freeze(&w, "alice")?;
        let no_pair = run_plain(&alice, &with(&["--yes"]), &[], "");
        p.note(format!("--yes, no --pair: {}", no_pair.summary()));
        p.target(
            no_pair.refused() && no_pair.says("cannot vouch for it") && no_pair.says("--pair"),
            "--yes without --pair is refused for a pair held on another member's word, with the message of step 7",
        );
        let mismatch_yes = run_plain(&alice, &with(&["--yes", "--pair", &r, &other]), &[], "");
        p.target(
            mismatch_yes.refused(),
            "a --pair that does not match is refused under --yes",
        );
        let mismatch_tty = Tty::answering(&YES).run(&alice, &with(&["--pair", &r, &other]));
        p.target(
            mismatch_tty.refused(),
            "a --pair that does not match is refused on a terminal without --yes",
        );
        let mismatch_piped = run_plain(&alice, &with(&["--pair", &r, &other]), &[], "y\ny\n");
        p.target(
            mismatch_piped.refused(),
            "a --pair that does not match is refused with no terminal",
        );
        same(p, "the refused authorizations", &w, "alice", &before)?;

        let matching = run_plain(&alice, &with(&["--yes", "--pair", &r, &s]), &[], "");
        p.note(format!(
            "--yes with the matching --pair: {}",
            matching.summary()
        ));
        p.target(
            matching.ok,
            "with --yes and the matching --pair the authorization goes through",
        );
        p.target(
            pair_for(&alice, &mallory).is_some_and(|x| x.independent && !x.verified),
            "the pair is now independently confirmed (no adder) and unverified",
        );
        p.target(
            matching.says(UNVERIFIED_NOTE),
            "the output says the pair is unverified",
        );
        Ok(())
    });
}

/// SPEC.md line 1475, "An agent run with a grant key never marks any pair
/// verified."
///
/// alice minted a grant `g1`. On a fresh clone, the grant's key runs `murk
/// trust` on a terminal with a yes ready for every question, and again in
/// agent context: whatever those runs do, no pair in the trust file of that
/// machine is marked verified.
///
/// Mutant: let a run with a grant key set the flag.
#[test]
fn row_pq_t_verified_grant_key_never() {
    check("PQ-T-verified:grant-key-never", |p| {
        let mut w = World::team(&["alice", "bob"])?;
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
        w.machine("runner", "alice")?;
        w.pull("runner")?;
        let runner = Machine {
            key_file: w.grant_file("g1"),
            ..w.m("runner").clone()
        };
        let runs: [(&str, &[(&str, &str)]); 2] = [
            ("on a terminal", &[]),
            ("in agent context", &[("MURK_AGENT", "1")]),
        ];

        p.reached();
        for (what, env) in runs {
            let ran = Tty::answering(&YES)
                .env(env)
                .run(&runner, &args(&["trust"]));
            p.note(format!(
                "murk trust with the grant key {what}: {}",
                ran.summary()
            ));
            p.target(
                driver::pq_records(&runner).is_none_or(|r| r.pairs.iter().all(|x| !x.verified)),
                format!("a run with the grant key {what} marks no pair verified"),
            );
        }
        Ok(())
    });
}

// ── Salvage attribution and review (SPEC.md line 1476) ──

/// Push `branch` from alice's clone and make it a local branch of machine `to`.
fn share(w: &World, branch: &str, to: &str) -> Result<(), String> {
    w.git("alice", &["push", "-q", "-f", "origin", branch])?;
    track(w, to, branch)
}

/// SPEC.md line 1476, "A revision whose `bindings` pair contradicts a verified
/// pair (a removed member's included) is refused", and line 1383: "REV is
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
/// nowhere (SPEC.md line 1476).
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

/// SPEC.md line 1476, "A signer whose pair here is unverified (held on
/// someone's word, recorded by `--yes`, or independently confirmed without
/// the check), even one the vouching rule counts, is refused without
/// evidence; a matching `--pair` or `--bundle` is accepted and recorded
/// nowhere, another pair is refused, and a bundle whose self-signature fails
/// is refused." Line 1387.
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

/// SPEC.md line 1476, "An unverified pair that contradicts the revision
/// warns", and line 1385: "this machine holds signer SHA256:… for R,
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
        // dave's own entry goes: one verifying key in two entries fails
        // load-time validation, which comes before any attribution.
        as_carol.drop_binding(&dave.recipient_fp());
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

/// SPEC.md line 1476, "When a removed member's vouched pair claims `X`'s real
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

/// SPEC.md line 1476, "A signer fingerprint verified for another recipient is
/// refused with `--pair`, and shown as UNKNOWN with `--unattributed`, every
/// value marked and nothing recorded", and line 1389: "a signer fingerprint
/// verified for another recipient, a removed member's included, is always
/// refused, and `--pair` never overrides it (`--unattributed` reads it as
/// UNKNOWN, below): "signer SHA256:… is verified on this machine for another
/// recipient (R). One signing key never speaks for two recipients"".
///
/// alice verified carol's and bob's pairs (bob since removed). A revision
/// signed as dave under carol's signing key, and one under bob's, are refused
/// with the matching `--pair` (the message says one key never speaks for two
/// recipients). With `--unattributed` each is accepted as UNKNOWN: it is never
/// shown as confirmed, its value is marked owed rotation, and nothing is
/// recorded.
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
            // The key's owner has no entry of its own here: one verifying key
            // in two entries fails load-time validation, before the verified
            // pairs are checked.
            v.drop_binding(&key_of.recipient_fp());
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
            let ran = attempt(
                p,
                &w,
                "alice",
                &format!("salvage of {rev} with --unattributed"),
                rev,
                &Evidence::Unattributed,
                accepted(&["UNKNOWN", value]),
            )?;
            p.target(
                !ran.says("CONFIRMED by") && marked(&ran, "RULE3_VALUE"),
                format!("{rev} with --unattributed is shown as UNKNOWN, never attributed, and its value is marked owed rotation"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1476, "A revision whose own `bindings` pair one signer
/// fingerprint with two recipients is refused at load-time validation, with
/// `--unattributed` too", and line 996: "`bindings`: … No two entries have the
/// same verifying key."
///
/// dave's revision, signed under a key that is not his, whose `bindings` give
/// that one key to dave and to carol. The control is the same revision with
/// dave's entry alone, accepted with the pair it declares. With both entries,
/// salvage with the pair it declares for dave and with `--unattributed` are
/// refused, and so is `murk add --salvaged-from` with either: nothing is
/// shown or written.
///
/// Mutant: skip the check that no two `bindings` entries share a verifying
/// key when the evidence is `--unattributed` or a typed pair.
#[test]
fn row_pq_t_attr_two_recipients_one_signer() {
    check("PQ-T-attr:two-recipients", |p| {
        let w = revoked_attr_world(&Confirm::Yes)?;
        let (carol, dave) = (w.key("carol"), w.key("dave"));
        let members = all_four(&w);
        let rogue = SigningKey::rogue("one-key-two-recipients");
        let mut v = revision(&w, &members, &dave, |b| b.shared("TWO_VALUE", "two-value"))?;
        claim(&mut v, &dave, &rogue);
        commit_revision(&w, "one-recipient", &v)?;
        v.set_binding(&carol.recipient_fp(), &rogue.verifying_key());
        v.sign_with(&dave.recipient_fp(), &rogue, keys::CTX_VAULT);
        p.require(
            v.signature_verifies(),
            "the revision verifies under its own declared key",
        )?;
        let two = commit_revision(&w, "two-recipients", &v)?;
        let pair = Evidence::Pair(dave.recipient_fp(), rogue.fingerprint());
        let control = try_salvage(&w, "one-recipient", &pair)?;
        p.require(
            control.ok && control.says("two-value"),
            format!(
                "control: with dave's entry alone the revision is accepted with its declared pair ({})",
                control.summary()
            ),
        )?;

        p.reached();
        for (what, evidence) in [
            ("with the pair it declares for dave", &pair),
            ("with --unattributed", &Evidence::Unattributed),
        ] {
            let ran = attempt(
                p,
                &w,
                "alice",
                &format!("salvage of the revision that pairs one key with two recipients, {what}"),
                "two-recipients",
                evidence,
                refusal(&[]),
            )?;
            shows_none(p, what, &ran, &["two-value"]);
            let before = freeze(&w, "alice")?;
            let added = driver::add_salvaged(
                w.m("alice"),
                "TWO_VALUE",
                "two-value",
                &two,
                Some("everyone"),
                evidence,
                Some(".murk"),
            );
            p.note(format!("add --salvaged-from {what}: {}", added.summary()));
            p.target(
                added.refused(),
                format!("murk add --salvaged-from of that revision {what} is refused"),
            );
            same(p, &format!("the refused add {what}"), &w, "alice", &before)?;
        }
        Ok(())
    });
}

/// SPEC.md line 1476, "With no pair, `--unattributed` accepts a revision whose
/// signature verifies under its own declared key, refuses one whose signature
/// does not, shows the UNKNOWN identity line and marks every value; `murk add
/// --salvaged-from --unattributed` checks the same, sets markers and refuses
/// to clear one. `--unattributed` together with `--pair` or `--bundle` is
/// refused." Line 1391.
///
/// alice never recorded zed. His revision (a shared value, one of alice's
/// private values and `OWED_GONE`, which alice's current entry already
/// marks) is refused with no flag; with `--unattributed` it is accepted,
/// shows "anyone with push access could have written this revision" and marks
/// all three values, private one included. A copy whose signature does not
/// verify is refused with the flag, by salvage and by `murk add`. `murk add
/// --salvaged-from --unattributed` of the valid one sets the marker on the
/// private value and leaves the marker of `OWED_GONE` in place. The valid
/// revision with `--unattributed` and zed's matching `--pair`, or his
/// `--bundle`, is refused by salvage and by `murk add`, shows no value and
/// writes nothing.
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
        let prefix = &valid[..12];
        let (r, s) = (rfp(&zed), sfp(&zed));
        let bundle = w.m("alice").home.join("combined-bundle.txt");
        fs::write(&bundle, zed.bundle()).map_err(|e| e.to_string())?;
        let bundle = bundle.display().to_string();
        let before = freeze(&w, "alice")?;
        // What the terminal answers: the prefix alone for `--pair`, which
        // asks no comparison, so a run that took both flags would show the
        // revision; a yes and then the prefix for `--bundle`.
        for (what, extra, answers) in [
            ("--pair", args(&["--pair", &r, &s]), vec![prefix]),
            ("--bundle", args(&["--bundle", &bundle]), vec!["y", prefix]),
        ] {
            let mut salvage = args(&["salvage", "zed-valid", "--unattributed"]);
            salvage.extend(extra.iter().cloned());
            let ran = Tty::answering(&answers).run(w.m("alice"), &salvage);
            p.note(format!(
                "salvage, --unattributed and {what}: {}",
                ran.summary()
            ));
            p.target(
                ran.refused() && !ran.says("unk-shared"),
                format!("salvage with --unattributed and {what} is refused and shows no value"),
            );
            let mut add = args(&[
                "add",
                "UNK_SHARED",
                "--salvaged-from",
                &valid,
                "--vault",
                ".murk",
                "--group",
                "everyone",
                "--unattributed",
            ]);
            add.extend(extra.iter().cloned());
            let ran = run_plain(w.m("alice"), &add, &[], "unk-shared");
            p.note(format!("add, --unattributed and {what}: {}", ran.summary()));
            p.target(
                ran.refused(),
                format!("murk add --salvaged-from with --unattributed and {what} is refused"),
            );
        }
        same(
            p,
            "the runs with --unattributed and another evidence flag",
            &w,
            "alice",
            &before,
        )?;
        Ok(())
    });
}

/// SPEC.md line 1476, "After `murk group confirm G`, a group member's branch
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

/// SPEC.md line 1476, "The banner states identity (with the evidence form),
/// content and time separately", the banner of lines 1397-1409, and line
/// 1382: an own pair "counts as a verified pair here". It is derived from the
/// loaded key and never stored as verified (line 1372), so the harness
/// assumes the banner and `--json` tell it from a pair a person verified.
///
/// alice's own revision is attributed through her loaded key (the identity
/// line says her own key, not a pair verified on this machine); bob's through
/// his pair verified before the removal ("the REMOVED member … This shows that
/// bob signed it, not that bob may"); carol's through the pair a person
/// verified on this machine; dave's, whose pair is unverified, through
/// `--pair` and through `--bundle`; zed's, whom alice never recorded, as
/// UNKNOWN. Each banner has one `Identity:` line with the evidence form, one
/// `Content:` line that says UNTRUSTED and one `Time:` line that says
/// UNPROVEN, kept apart, the commit, the removed member with the full
/// recipient, the signer with the full pair, and the question for the first 12
/// characters. With `--json` the banner and the question go to stderr, and
/// stdout is JSON under `"salvage": true`, which names the own pair apart from
/// a verified one.
///
/// Mutant: fold content or time into the identity line, drop the evidence
/// form, label an own pair as one a person verified, or print the banner on
/// stdout under `--json`.
#[test]
fn row_pq_t_attr_banner() {
    check("PQ-T-attr:banner", |p| {
        let w = revoked_attr_world(&Confirm::Interactive)?;
        let (alice, bob, carol, dave) =
            (w.key("alice"), w.key("bob"), w.key("carol"), w.key("dave"));
        p.require(
            verified(w.m("alice"), &carol) && !verified(w.m("alice"), &dave),
            "carol's pair is verified and dave's is held on carol's word",
        )?;
        let zed = Member::new("zed");
        let members = [
            alice.clone(),
            bob.clone(),
            carol.clone(),
            dave.clone(),
            zed.clone(),
        ];
        for (rev, signer) in [
            ("by-alice", &alice),
            ("by-bob", &bob),
            ("by-carol", &carol),
            ("by-dave", &dave),
            ("by-zed", &zed),
        ] {
            let v = revision(&w, &members, signer, |b| {
                b.shared("BANNER_VALUE", "banner-value")
            })?;
            commit_revision(&w, rev, &v)?;
        }

        p.reached();
        // (revision, signer's name, evidence, signer, what the identity line says, what it does not)
        type Arm<'a> = (
            &'a str,
            &'a str,
            Evidence,
            &'a Member,
            &'a [&'a str],
            &'a [&'a str],
        );
        let arms: [Arm; 6] = [
            (
                "by-alice",
                "alice",
                Evidence::Verified,
                &alice,
                &["own"],
                &["pair verified on this machine"],
            ),
            (
                "by-bob",
                "bob",
                Evidence::Verified,
                &bob,
                &["REMOVED member", "signed it, not that"],
                &[],
            ),
            (
                "by-carol",
                "carol",
                Evidence::Verified,
                &carol,
                &["verified on this machine"],
                &[],
            ),
            (
                "by-dave",
                "dave",
                Evidence::Pair(dave.recipient_fp(), dave.signer_fp()),
                &dave,
                &["--pair (typed)", "for this run only"],
                &[],
            ),
            (
                "by-dave",
                "dave",
                Evidence::Bundle(dave.bundle(), true),
                &dave,
                &["--bundle", "for this run only"],
                &[],
            ),
            (
                "by-zed",
                "zed",
                Evidence::Unattributed,
                &zed,
                &["UNKNOWN", UNKNOWN_IDENTITY],
                &[],
            ),
        ];
        for (rev, name, evidence, signer, identity, never) in &arms {
            let what = format!("the banner of {rev} ({name}) under {evidence:?}");
            let ran = attempt(p, &w, "alice", &what, rev, evidence, accepted(&[]))?;
            let ident = starting(&ran, "Identity:");
            let commit = full_commit(&w, "alice", rev)?;
            p.target(
                ident.len() == 1 && identity.iter().all(|f| line_has(&ident[0], f)),
                format!("{what}: one Identity line, saying {identity:?}: {ident:?}"),
            );
            for text in *never {
                p.target(
                    !ident
                        .first()
                        .is_some_and(|l| l.to_lowercase().contains(&text.to_lowercase())),
                    format!("{what}: the identity line does not say `{text}`"),
                );
            }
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
        let person = salvage_tty(
            w.m("alice"),
            "by-carol",
            &Evidence::Verified,
            &full_commit(&w, "alice", "by-carol")?[..12],
            true,
            None,
            &[],
        );
        p.target(
            person.ok
                && json_of(&json).is_some_and(|v| json_mentions(&v, "own"))
                && !json_of(&person).is_some_and(|v| json_mentions(&v, "own")),
            "--json names an own pair apart from a pair a person verified",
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

/// SPEC.md line 1476, "Salvage refuses outside git, with a grant key (before
/// any slot is opened), in the loss state, under `MURK_STRICT`, in agent
/// context, with no terminal (an unattended export, `--json` included), and
/// with a wrong commit prefix typed." Lines 1370 and 1395: salvage "refuses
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
            driver::salvage_no_terminal(machine, "mine", &Evidence::Verified, &prefix, false, None),
        )?;
        refuse(
            p,
            "salvage with no terminal, --json",
            driver::salvage_no_terminal(machine, "mine", &Evidence::Verified, &prefix, true, None),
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

/// SPEC.md line 1476, "A value holding newlines and terminal escape sequences
/// prints on one escaped line and cannot fake the banner or the owed-rotation
/// label", and line 1411: "escaped as `murk diff --show-values` escapes them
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

// ── The replay command (SPEC.md line 1476) ──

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
    /// What is typed at the terminal: the answer to a bundle comparison.
    /// `murk add --salvaged-from --bundle` asks it on the terminal while the
    /// value comes on a pipe (SPEC.md line 1378).
    terminal: &'static [&'static str],
    json: bool,
}

/// SPEC.md line 1476, "The replay command for a vault path holding spaces,
/// quotes and `$`, run in a shell, and the `--json` argv, both reach the same
/// vault, key and group; the command printed after `--pair`, `--bundle` or
/// `--unattributed` carries it, in both forms, and each, run as emitted, is
/// accepted and sets the marker. It carries the resolved full commit id and
/// `--vault P`." Line 1416: "Every argument … is shell-quoted in POSIX single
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
                terminal: &[],
                json: false,
            },
            Replay {
                rev: "rz",
                evidence: zed_pair.clone(),
                key: "REPLAY_TWO",
                value: "two",
                needles: pair_needles.clone(),
                terminal: &[],
                json: false,
            },
            Replay {
                rev: "rz",
                evidence: Evidence::Bundle(zed.bundle(), true),
                key: "REPLAY_THREE",
                value: "three",
                needles: vec!["--bundle".into()],
                terminal: &["y"],
                json: false,
            },
            Replay {
                rev: "rz",
                evidence: Evidence::Unattributed,
                key: "REPLAY_FOUR",
                value: "four",
                needles: vec!["--unattributed".into()],
                terminal: &[],
                json: false,
            },
            Replay {
                rev: "ra",
                evidence: Evidence::Verified,
                key: "REPLAY_FIVE",
                value: "five",
                needles: vec![],
                terminal: &[],
                json: true,
            },
            Replay {
                rev: "rz",
                evidence: zed_pair,
                key: "REPLAY_SIX",
                value: "six",
                needles: pair_needles,
                terminal: &[],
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
            let stdin = r.value.to_string();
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
                    Some(l) if !r.terminal.is_empty() => {
                        run_sh_on_terminal(alice, &l, &stdin, r.terminal)
                    }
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

/// SPEC.md line 1476, "It carries the resolved full commit id and `--vault P`,
/// also when `REV` was a branch name; `murk add --salvaged-from` refuses a
/// branch name and a short commit id", and line 1418: "`--salvaged-from`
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

/// SPEC.md line 1476, "The printed command for a group value carries `--group
/// G`; `murk add --salvaged-from` without `--group`, with another audience, or
/// for a group the current vault no longer has, is refused and writes
/// nothing. Salvage prints only the `--salvaged-from` command for a marked
/// value." Line 1416.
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

/// SPEC.md line 1476, "A plain `murk add` of a name the current vault lacks
/// warns after a recorded removal", and line 1418: "this machine recorded a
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

/// The scene of the `murk add --salvaged-from` refusals: [`scene_owed`] with a
/// grant alice minted, a revision `old` holding `ADD_CONTROL` and
/// `ADD_REFUSED`, a copy of alice's vault outside git, the grant's key file,
/// and the arguments of an add of `ADD_REFUSED` from `old`.
struct AddRefusals {
    w: World,
    commit: String,
    outside: Machine,
    grant_file: String,
    args: Vec<String>,
}

impl AddRefusals {
    fn new() -> Result<Self, String> {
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
        Ok(Self {
            w,
            commit,
            outside,
            grant_file,
            args,
        })
    }

    /// The add of `ADD_REFUSED` on `machine` with `env`, checked to be
    /// refused saying `why`, and to leave alice's vault, trust files and git
    /// as they were.
    fn refused(
        &self,
        p: &mut Probe,
        what: &str,
        machine: &Machine,
        env: &[(&str, &str)],
        why: &str,
    ) -> Result<(), String> {
        let before = freeze(&self.w, "alice")?;
        let ran = run_plain(machine, &self.args, env, "refused");
        p.note(format!("{what}: {}", ran.summary()));
        p.target(
            ran.refused() && ran.says(why),
            format!("murk add --salvaged-from {what} is refused, saying {why:?}"),
        );
        same(p, &format!("the add {what}"), &self.w, "alice", &before)
    }
}

/// SPEC.md line 1476, "`murk add --salvaged-from` asks for no prefix, and
/// refuses under `MURK_STRICT`, in agent context, outside git, with a grant
/// key and in the loss state", and line 1418: "`murk add --salvaged-from`
/// shows no value of the revision, so it asks for no typed commit prefix: the
/// full commit id on its command line is the confirmation".
///
/// The control adds a value with only the value on a pipe (no terminal, no
/// prefix) and succeeds. Then each of `MURK_STRICT=1`, `MURK_AGENT=1` and,
/// last, the loss state is refused and writes nothing. The refusals outside
/// git and with a grant key are the rows `PQ-T-add-salvaged:outside-git` and
/// `PQ-T-add-salvaged:grant-key`.
///
/// Mutant: ask for a prefix, or drop the refusal under `MURK_STRICT` and in
/// agent context.
#[test]
fn row_pq_t_add_salvaged_refusals() {
    check("PQ-T-add-salvaged:refusals", |p| {
        let s = AddRefusals::new()?;
        let alice = s.w.m("alice");
        p.reached();
        let control = driver::add_salvaged(
            alice,
            "ADD_CONTROL",
            "control",
            &s.commit,
            Some("everyone"),
            &Evidence::Verified,
            Some(".murk"),
        );
        p.note(format!("control add: {}", control.summary()));
        p.target(
            control.ok,
            "murk add --salvaged-from runs with the value on a pipe and no prefix",
        );
        let strict = "refuses under MURK_STRICT and in agent context";
        s.refused(
            p,
            "under MURK_STRICT",
            alice,
            &[("MURK_STRICT", "1")],
            strict,
        )?;
        s.refused(p, "in agent context", alice, &[("MURK_AGENT", "1")], strict)?;
        let pq = driver::pq_file(alice).ok_or("alice has no trust file")?;
        fs::remove_file(&pq).map_err(|e| e.to_string())?;
        let lost = run_plain(alice, &s.args, &[], "refused");
        p.target(
            lost.refused() && lost.says(LOSS),
            "murk add --salvaged-from in the loss state is refused, with the loss message",
        );
        Ok(())
    });
}

/// SPEC.md line 1476: `murk add --salvaged-from` "refuses … outside git".
///
/// A copy of alice's vault outside any git repository: the add of a value
/// from a revision is refused, saying the vault is not inside a git
/// repository, and writes nothing.
///
/// Mutant: drop the check that the vault is inside a git repository.
#[test]
fn row_pq_t_add_salvaged_outside_git() {
    check("PQ-T-add-salvaged:outside-git", |p| {
        let s = AddRefusals::new()?;
        p.reached();
        s.refused(
            p,
            "outside git",
            &s.outside,
            &[],
            "is not inside a git repository",
        )
    });
}

/// SPEC.md line 1476: `murk add --salvaged-from` "refuses … with a grant
/// key".
///
/// alice's vault with the key of a grant she minted as the run's key: the
/// add is refused, saying it needs an operator key, and writes nothing.
///
/// Mutant: drop the refusal of an agent grant's key as the operator key.
#[test]
fn row_pq_t_add_salvaged_grant_key() {
    check("PQ-T-add-salvaged:grant-key", |p| {
        let s = AddRefusals::new()?;
        p.reached();
        s.refused(
            p,
            "with a grant key",
            s.w.m("alice"),
            &[("MURK_KEY_FILE", s.grant_file.as_str())],
            "needs an operator key",
        )
    });
}

// ── Owed rotations after salvage (SPEC.md line 1477) ──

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
/// - `OWED_HIDDEN_GROUP`, in `hidden`, whose wrap opens for alice and carol
///   while its meta lists carol and dave: load-time validation counts a
///   wrap's stanzas, not whose they are, so the revision is valid and alice
///   reads a group whose membership the meta does not show her: marked,
///   counted as readable;
/// - `OWED_PLAIN_PRIVATE`, alice's private value: not marked;
/// - `OWED_REVOKED_PRIVATE`, alice's private value whose entry in the
///   revision carries `revoked_at`: marked;
/// - `OWED_GONE`, alice's private value whose entry in the current vault
///   carries `revoked_at`: marked.
///
/// Returns the commit id.
fn owed_revision(w: &World) -> Result<String, String> {
    owed_revision_on(w, "old", true)
}

/// [`owed_revision`] on `branch`. With `same_count` false the meta of
/// `hidden` drops alice and lists carol alone, so the wrap holds more stanzas
/// than the meta lists members: a revision load-time validation refuses.
fn owed_revision_on(w: &World, branch: &str, same_count: bool) -> Result<String, String> {
    let (alice, bob, carol) = (w.key("alice"), w.key("bob"), w.key("carol"));
    let dave = Member::new("dave");
    let members = [alice.clone(), bob.clone(), carol.clone(), dave.clone()];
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
    let stand_in = rfp(&dave);
    forge::edit_meta(&mut v, &alice, |meta| {
        if let Some(list) = meta
            .pointer_mut("/groups/hidden")
            .and_then(|l| l.as_array_mut())
        {
            list.retain(|x| x.as_str() != Some(me.as_str()));
            if same_count {
                list.push(serde_json::Value::String(stand_in.clone()));
                list.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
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
    commit_revision(w, branch, &v)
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

/// SPEC.md line 1477, "Salvage marks a value whose source or current entry has
/// `revoked_at`, a `shared` value, a value of a group the removed member was
/// in, and one of a group whose membership it cannot see", and the two
/// conditions of line 1414. The mark reads (line 1416) "a removed member could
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
        owed_revision_on(&w, "old-miscount", false)?;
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
        let miscount = attempt(
            p,
            &w,
            "alice",
            "salvage of a revision whose group wrap holds more stanzas than its meta lists members",
            "old-miscount",
            &Evidence::Verified,
            refusal(&["load-time validation", "stanzas"]),
        )?;
        shows_none(
            p,
            "the refused revision",
            &miscount,
            &["owed-hidden", "owed-shared"],
        );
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

/// SPEC.md line 1477, "Adding a marked value again with `murk add
/// --salvaged-from REV` sets `revoked_at`, and `murk doctor` reports it", and
/// line 1418: "sets `revoked_at` when the value equals one salvage marks for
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

/// SPEC.md line 1477, "a plain `murk add` reads no other revision and keeps an
/// existing `revoked_at`; so does a plain `murk add` of a different value",
/// and line 1418: "A plain `murk add KEY`, salvaged or not, keeps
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

/// SPEC.md line 1477, "Only `murk rotate KEY` or `murk add KEY --rotated`
/// clears it … After `--delete-groups` deleted a slot, `murk rotate` refuses
/// and `murk add KEY --rotated` clears it, and `murk doctor` stops reporting
/// it", and line 1418: "`--rotated` also works where `--delete-groups`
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

/// SPEC.md line 1477, "`murk add --salvaged-from REV` for a revision whose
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
        let pairs = driver::pq_records(w.m("alice")).map(|r| r.pairs);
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
        // The add is a save, which records itself as any save does; what it
        // must not record is the pair it was given.
        p.target(
            driver::pq_records(w.m("alice")).map(|r| r.pairs) == pairs,
            "it records no pair: the trust file's pairs are as they were",
        );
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

/// SPEC.md line 1477, "`murk add --salvaged-from` of a value that matches no
/// marked value of that name in the revision is refused and names `--rotated`
/// and a plain add", and line 1418: "this value is not one murk salvage marked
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

const PULLED_SHARED: &str = "PULLED_SHARED";
const PULLED_PROD: &str = "PULLED_PROD_GROUP";
const PULLED_CLEAN: &str = "PULLED_CLEAN_GROUP";
const PULLED_PRIVATE: &str = "PULLED_ALICE_PRIVATE";
/// A shared value and a `prod` value that alice2 removes after the revoke:
/// the current vault holds no schema entry, so no mark of its, for them.
const PULLED_GONE: &str = "PULLED_GONE_SHARED";
const PULLED_PROD_GONE: &str = "PULLED_GONE_PROD_GROUP";

/// alice, bob and carol. alice compared bob's pair at a terminal (it is
/// verified on her machine). She made the group `prod` with bob and the group
/// `clean` with carol, and stored a shared value, a value in each group and a
/// private value of hers, and one more shared and one more `prod` value.
/// `last` (alice or bob) saved last, and alice's machine loaded it. A second
/// machine of alice's, `alice2`, then revoked bob and removed those two
/// values, and alice pulled that by a fast-forward without running murk
/// since: her trust
/// file records no removal of bob, the vault she holds does not list him, and
/// `ORIG_HEAD` is the revision she accepted, which lists him.
fn scene_pulled_revoke(last: &str) -> Result<World, String> {
    let mut w = founded(&["bob", "carol"])?;
    w.join("alice", "bob", &Confirm::Interactive)?;
    w.join("alice", "carol", &Confirm::Yes)?;
    let alice = w.m("alice").clone();
    driver::group_create(&alice, "prod").need("alice creates prod")?;
    driver::group_add(&alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
    driver::group_create(&alice, "clean").need("alice creates clean")?;
    driver::group_add(&alice, "clean", "carol", &Confirm::Yes).need("alice adds carol to clean")?;
    driver::add(&alice, PULLED_SHARED, "pulled-shared", None).need("alice stores a value")?;
    driver::add(&alice, PULLED_PROD, "pulled-prod", Some("prod"))
        .need("alice stores a prod value")?;
    driver::add(&alice, PULLED_CLEAN, "pulled-clean", Some("clean"))
        .need("alice stores a clean value")?;
    driver::add(&alice, PULLED_PRIVATE, "pulled-private", Some("me"))
        .need("alice stores a private value")?;
    driver::add(&alice, PULLED_GONE, "pulled-gone", None).need("alice stores a value")?;
    driver::add(&alice, PULLED_PROD_GONE, "pulled-prod-gone", Some("prod"))
        .need("alice stores a prod value")?;
    w.commit_push("alice", "groups and values")?;
    for who in ["bob", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the groups"))?;
    }
    if last == "bob" {
        driver::add(w.m("bob"), "BOB_SAVED", "bob-saved", None).need("bob saves last")?;
        w.commit_push("bob", "bob saves last")?;
        w.pull("alice")?;
        driver::load(&alice).need("alice loads bob's save")?;
    }
    w.machine("alice2", "alice")?;
    w.pull("alice2")?;
    driver::trust(w.m("alice2")).need("alice2 accepts the vault")?;
    driver::revoke(w.m("alice2"), "bob", &Revoke::default()).need("alice2 revokes bob")?;
    for key in [PULLED_GONE, PULLED_PROD_GONE] {
        driver::rm(w.m("alice2"), key).need(&format!("alice2 removes {key}"))?;
    }
    w.commit_push("alice2", "revoke bob")?;
    w.pull("alice")?;
    Ok(w)
}

/// SPEC.md line 1414, "a removed member could read it in the revision: a
/// `shared` value, or a value of a group the removed member was in …", and
/// line 1384, "removed" for the banner (line 1399: "removed from this vault on
/// this machine"); line 1370: salvage "runs those checks read-only: it commits
/// none of a load's updates", so the removal a pull of a revoke brings is
/// computed and not recorded. A removed member is therefore also one the
/// current vault no longer lists, and one that only the read-only load
/// computes.
///
/// alice pulled alice2's revoke of bob by a fast-forward and has run no murk
/// since. `murk salvage ORIG_HEAD` straight away (her own revision; and, in a
/// second scene, bob's own last save, whose pair she verified) is accepted, its
/// banner names bob's recipient as removed, and it marks the shared value and
/// the value of the group bob was in, and not the group value bob never read
/// nor her private value. The shared and `prod` values alice2 removed after
/// the revoke are marked too, although the current vault has no entry (so
/// no mark) for them: only bob's computed removal marks them. bob's own
/// save is signed by a removed member, so there every value is marked. For
/// bob's save the identity line says the REMOVED
/// member. `murk add --salvaged-from` of the shared value sets `revoked_at`.
///
/// Mutant: count only the removals the trust file already records (or only the
/// recipients the revision lists), so that a salvage after a pull of a revoke
/// leaves the values bob could read unmarked and the banner silent.
#[test]
fn row_pq_t_owed_pulled_revoke() {
    check("PQ-T-owed:pulled-revoke", |p| {
        let own = scene_pulled_revoke("alice")?;
        let theirs = scene_pulled_revoke("bob")?;
        let bob = own.key("bob");
        for (w, last) in [(&own, "alice"), (&theirs, "bob")] {
            p.require(
                driver::pq_records(w.m("alice")).is_some_and(|r| !r.counts_removed(&rfp(&bob))),
                format!("{last} saved last: alice's machine has not recorded bob's removal"),
            )?;
            p.require(
                !w.vault("alice")?.recipient_fps().contains(&rfp(&bob)),
                format!("{last} saved last: the vault alice holds does not list bob"),
            )?;
        }

        p.reached();
        for (w, last) in [(&own, "alice"), (&theirs, "bob")] {
            let ran = attempt(
                p,
                w,
                "alice",
                &format!("salvage of ORIG_HEAD straight after the pull ({last} saved last)"),
                "ORIG_HEAD",
                &Evidence::Verified,
                accepted(&["pulled-shared"]),
            )?;
            p.target(
                ran.says(&rfp(&bob)) && ran.says("removed"),
                format!("{last} saved last: the banner names bob's recipient as removed"),
            );
            // bob's own save is signed by the removed member: every value
            // of it owes a rotation.
            let by_bob = last == "bob";
            for (key, owed) in [
                (PULLED_SHARED, true),
                (PULLED_PROD, true),
                (PULLED_GONE, true),
                (PULLED_PROD_GONE, true),
                (PULLED_CLEAN, by_bob),
                (PULLED_PRIVATE, by_bob),
            ] {
                p.target(
                    value_line(&ran, key).is_some() && marked(&ran, key) == owed,
                    format!(
                        "{last} saved last: {key} is shown and {}marked owed rotation",
                        if owed { "" } else { "not " }
                    ),
                );
            }
            if last == "bob" {
                let ident = starting(&ran, "Identity:");
                p.target(
                    ident.first().is_some_and(|l| l.contains("REMOVED member")),
                    "bob's own save: the identity line says the REMOVED member",
                );
            }
        }
        let commit = full_commit(&own, "alice", "ORIG_HEAD")?;
        let added = driver::add_salvaged(
            own.m("alice"),
            PULLED_SHARED,
            "pulled-shared",
            &commit,
            Some("everyone"),
            &Evidence::Verified,
            Some(".murk"),
        );
        p.note(format!("add --salvaged-from: {}", added.summary()));
        p.target(
            added.ok && own.vault("alice")?.revoked_at(PULLED_SHARED).is_some(),
            "murk add --salvaged-from of the shared value sets revoked_at",
        );
        Ok(())
    });
}

// ── Owed rotations: group removals, removed signers, hidden groups ──

/// alice, bob and carol. alice made `prod` with bob and stored `PROD_A` in
/// it; on `stale` she added `PROD_NEW` to `prod`. On `main` she removed bob
/// from `prod` (which marked `PROD_A`) and rotated `PROD_A` (which cleared
/// the mark). Her machine recorded bob's removal from `prod`, so it refuses
/// to load `stale`, which gives bob `prod`'s key; bob is still a member of
/// the vault.
fn scene_group_removal() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let alice = w.m("alice");
    driver::group_create(alice, "prod").need("alice creates prod")?;
    driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
    driver::add(alice, "PROD_A", "prod-a-old", Some("prod")).need("alice stores PROD_A")?;
    w.commit_push("alice", "prod with bob")?;
    w.branch("alice", "stale")?;
    driver::add(alice, "PROD_NEW", "prod-new-on-stale", Some("prod"))
        .need("alice stores PROD_NEW on stale")?;
    w.commit("alice", "stale")?;
    w.checkout("alice", "main")?;
    driver::group_rm_member(alice, "prod", "bob").need("alice removes bob from prod")?;
    driver::rotate(alice, "PROD_A", "prod-a-rotated").need("alice rotates PROD_A")?;
    w.commit_push("alice", "bob out of prod, PROD_A rotated")?;
    Ok(w)
}

/// SPEC.md, Removed members: a removed member is also "a recipient of REV
/// that the current vault no longer lists", the only way to count a key
/// this machine never trusted.
///
/// alice, bob and carol. A revision of alice's, committed on a branch,
/// lists erin, whom alice's machine never accepted (as when alice
/// fast-forwards over bob's authorizing erin, saving and revoking her), with
/// a shared value and a value of group `eg` (alice and erin). The current
/// vault does not list erin, and no removal of hers is recorded. Salvage
/// with alice's own key says the machine refuses to load the revision
/// because it lists erin, and marks both values owed rotation with their
/// replay commands, in text and in `--json`; it writes nothing.
///
/// Mutant: count only recorded removals and trusted members the current
/// vault dropped, not the revision's recipients the current vault no longer
/// lists.
#[test]
fn row_pq_t_owed_rev_only_member() {
    check("PQ-T-owed:rev-only-member", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        w.machine("erin", "erin")?;
        let (alice, bob, carol, erin) =
            (w.key("alice"), w.key("bob"), w.key("carol"), w.key("erin"));
        p.require(
            driver::pq_records(w.m("alice")).is_some_and(|r| {
                !r.ever_trusted.contains(&rfp(&erin)) && !r.removed.contains(&rfp(&erin))
            }),
            "alice's machine never trusted erin and records no removal of hers",
        )?;
        let v = revision(
            &w,
            &[alice.clone(), bob.clone(), carol.clone(), erin.clone()],
            &alice,
            |b| {
                b.shared("SH_E", "erin-could-read")
                    .group("eg", &[alice.clone(), erin.clone()])
                    .grouped("eg", "G_E", "erin-group")
            },
        )?;
        commit_revision(&w, "outsider", &v)?;
        let commit = full_commit(&w, "alice", "outsider")?;
        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of a revision listing a member this machine never trusted",
            "outsider",
            &Evidence::Verified,
            accepted(&["erin-could-read", "erin-group"]),
        )?;
        p.target(
            ran.says("refuses to load") && ran.says(&rfp(&erin)),
            "the banner says the machine refuses to load it because it lists erin",
        );
        for key in ["SH_E", "G_E"] {
            p.target(
                marked(&ran, key) && replay_line(&ran, key).is_some(),
                format!("{key} is marked owed rotation, with its murk add --salvaged-from command"),
            );
        }
        let before = freeze(&w, "alice")?;
        let json = salvage_tty(
            w.m("alice"),
            "outsider",
            &Evidence::Verified,
            &commit[..12],
            true,
            None,
            &[],
        );
        let values = json_of(&json)
            .and_then(|v| v["values"].as_array().cloned())
            .unwrap_or_default();
        for key in ["SH_E", "G_E"] {
            p.target(
                values.iter().any(|e| {
                    e["name"] == key && e["owed_rotation"] == true && e["replay"].is_array()
                }),
                format!(
                    "with --json {key} is owed rotation, with its replay: {}",
                    json.stdout
                ),
            );
        }
        same(p, "the --json salvage", &w, "alice", &before)?;
        Ok(())
    });
}

/// SPEC.md, Output: salvage marks "a value of a group the removed member was
/// in"; a member this machine recorded as removed from that group counts as
/// removed for it (rule 10 refuses the revision for that removal and names
/// salvage).
///
/// In [`scene_group_removal`], the load of `stale` is refused naming salvage
/// (the control). Salvage of `stale` with alice's own key says the machine
/// refuses to load it because it gives bob `prod`'s key, marks `PROD_A` and
/// `PROD_NEW` owed rotation and prints the `murk add --salvaged-from` command
/// for each. A plain `murk add` of a new name then warns that this machine
/// recorded a removal.
///
/// Mutant: count only removals from the vault, not from a group, when
/// marking a group's values.
#[test]
fn row_pq_t_owed_group_removal() {
    check("PQ-T-owed:group-removal", |p| {
        let w = scene_group_removal()?;
        let alice = w.m("alice");
        w.checkout("alice", "stale")?;
        let refused = driver::load(alice);
        w.checkout("alice", "main")?;
        p.require(
            refused.refused() && refused.says("murk salvage"),
            format!(
                "control: alice's machine refuses to load stale, naming salvage: {}",
                refused.summary()
            ),
        )?;
        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of a revision that gives bob a group he was removed from",
            "stale",
            &Evidence::Verified,
            accepted(&["prod-a-old", "prod-new-on-stale"]),
        )?;
        p.target(
            ran.says("refuses to load") && ran.says("the key of group prod"),
            "the banner says the machine refuses to load it because it gives bob prod's key",
        );
        for key in ["PROD_A", "PROD_NEW"] {
            p.target(
                marked(&ran, key) && replay_line(&ran, key).is_some(),
                format!("{key} is marked owed rotation, with its murk add --salvaged-from command"),
            );
        }
        let plain = driver::add(alice, "PLAIN_AFTER_GROUP", "plain", None);
        p.target(
            plain.ok && plain.says(PLAIN_ADD_WARNING),
            format!(
                "a plain murk add of a new name warns after a removal from a group: {}",
                plain.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, Output: "a member this machine recorded as removed from that
/// group counts as removed too", a pending removal from a group as much as
/// a committed one (rule 12: every read counts a pending removal as
/// committed).
///
/// alice, bob and carol. alice made `prod` with bob, stored `OLD_GROUP` in
/// it and committed that (`stale`); then she removed `OLD_GROUP` and ran
/// `murk group rm prod --member bob`, stopped right after its rename, so her
/// trust file holds the removal as pending. Salvage of `stale` marks
/// `OLD_GROUP` owed rotation, though the current vault has no entry for it,
/// and leaves the pending removal as it was.
///
/// Mutant: count committed removals from a group, not pending ones.
#[test]
fn row_pq_t_owed_pending_group_removal() {
    check("PQ-T-owed:pending-group-removal", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "OLD_GROUP", "old-group-value", Some("prod"))
            .need("alice stores OLD_GROUP")?;
        w.commit_push("alice", "prod with bob")?;
        w.branch("alice", "stale")?;
        w.checkout("alice", "main")?;
        driver::rm(alice, "OLD_GROUP").need("alice removes OLD_GROUP")?;
        let stopped = driver::murk_stopped(
            alice,
            &["group", "rm", "prod", "--member", "bob"],
            StopAt::Rename,
        );
        p.require(
            stopped.code == Some(86),
            format!(
                "alice's removal of bob from prod stops after its rename: {}",
                stopped.summary()
            ),
        )?;
        w.commit("alice", "bob out of prod, pending")?;
        p.require(
            driver::pq_records(alice).is_some_and(|r| !r.pending_group_removals.is_empty()),
            "alice's trust file holds bob's removal from prod as pending",
        )?;
        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of a revision from before a pending removal from a group",
            "stale",
            &Evidence::Verified,
            accepted(&["old-group-value"]),
        )?;
        p.target(
            marked(&ran, "OLD_GROUP") && replay_line(&ran, "OLD_GROUP").is_some(),
            "OLD_GROUP, which only the pending removal from prod makes owed, is marked owed rotation",
        );
        Ok(())
    });
}

/// SPEC.md, Output: "Every argument … is shell-quoted in POSIX single
/// quotes, so a path with spaces or shell characters replays to the same
/// target". A control character is printed raw inside the quotes (a newline
/// splits the command over two lines), so salvage prints no command that
/// holds one and says why.
///
/// In the signed-by-removed scene, salvage of `stale` with bob's bundle in a
/// file whose name holds a newline, answered yes at the terminal, prints no
/// `murk add --salvaged-from` command, and says that an argument holds a
/// control character. A file name with a newline is Unix only, so the row
/// does not apply elsewhere.
///
/// Mutant: print the replay command whatever its arguments hold.
#[test]
fn row_pq_t_salvage_replay_control_char() {
    if !cfg!(unix) {
        not_applicable(
            "PQ-T-salvage:replay-control-char",
            "needs a file name with a newline, which this file system refuses",
        );
        return;
    }
    check("PQ-T-salvage:replay-control-char", |p| {
        let w = scene_signed_by_removed()?;
        let bob = w.key("bob");
        let commit = full_commit(&w, "alice", "stale")?;
        let file = w.m("alice").home.join("bob\nbundle.txt");
        p.reached();
        fs::write(&file, format!("{}\n", bob.bundle())).map_err(|e| e.to_string())?;
        let salvage = args(&["salvage", "stale", "--bundle", &file.display().to_string()]);
        let ran = Tty::answering(&["y", &commit[..12]]).run(w.m("alice"), &salvage);
        p.note(format!(
            "salvage with the odd bundle path: {}",
            ran.summary()
        ));
        p.target(
            ran.ok && ran.says(STALE_SHARED) && !ran.stdout.contains("--salvaged-from"),
            "salvage shows the values and prints no murk add --salvaged-from command",
        );
        p.target(
            ran.says("holds a control character"),
            "it says that an argument of the command holds a control character",
        );
        Ok(())
    });
}

/// SPEC.md, Output: a revision signed by a removed member has every value
/// marked, "because the signer chose each ciphertext or could have, whatever
/// the revision's meta says of the groups".
///
/// In the signed-by-removed scene, bob (removed) signs a revision in which
/// group `ops` is wrapped to alice and bob while its meta lists alice and
/// carol: the same stanza count, so the revision is valid, and the meta hides
/// that bob holds `ops`' key. Salvage with bob's pair typed marks `OPS_K` and
/// the shared value owed rotation.
///
/// Mutant: mark a removed signer's revision by its meta only.
#[test]
fn row_pq_t_owed_removed_signer() {
    check("PQ-T-owed:removed-signer", |p| {
        let w = scene_signed_by_removed()?;
        let (alice, bob, carol) = (w.key("alice"), w.key("bob"), w.key("carol"));
        let mut v = revision(
            &w,
            &[alice.clone(), bob.clone(), carol.clone()],
            &bob,
            |b| {
                b.group("ops", &[alice.clone(), bob.clone()])
                    .grouped("ops", "OPS_K", "bob-knows-ops")
                    .shared("SH_K", "sh-value")
            },
        )?;
        let mut listed = vec![rfp(&alice), rfp(&carol)];
        listed.sort();
        forge::edit_meta(&mut v, &bob, |m| {
            m["groups"]["ops"] = serde_json::json!(listed);
        })?;
        commit_revision(&w, "forged", &v)?;
        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of bob's revision whose meta hides him in ops",
            "forged",
            &pair_evidence(&bob),
            accepted(&["bob-knows-ops"]),
        )?;
        p.target(
            marked(&ran, "OPS_K") && replay_line(&ran, "OPS_K").is_some(),
            "OPS_K, in a group whose meta hides the removed signer, is marked owed rotation",
        );
        p.target(marked(&ran, "SH_K"), "the shared value is marked too");
        Ok(())
    });
}

/// SPEC.md, Output: salvage marks a value "of a group whose membership the
/// revision's meta does not show this key (counted as readable)".
///
/// alice, bob, carol and dave; alice revoked bob. A revision of alice's has
/// `hidden` wrapped to alice and carol while its meta lists carol and dave,
/// both current members and neither removed, and `seen` wrapped and listed
/// as alice and carol. Salvage marks `HIDDEN_K` owed rotation, and not
/// `SEEN_K`: only the meta not showing alice marks it.
///
/// Mutant: drop the rule for a group whose meta does not show this key.
#[test]
fn row_pq_t_owed_hidden_group() {
    check("PQ-T-owed:hidden-group", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
        w.commit_push("alice", "revoke bob")?;
        let (alice, carol, dave) = (w.key("alice"), w.key("carol"), w.key("dave"));
        let mut v = revision(
            &w,
            &[alice.clone(), carol.clone(), dave.clone()],
            &alice,
            |b| {
                b.group("hidden", &[alice.clone(), carol.clone()])
                    .grouped("hidden", "HIDDEN_K", "hidden-value")
                    .group("seen", &[alice.clone(), carol.clone()])
                    .grouped("seen", "SEEN_K", "seen-value")
            },
        )?;
        let mut listed = vec![rfp(&carol), rfp(&dave)];
        listed.sort();
        forge::edit_meta(&mut v, &alice, |m| {
            m["groups"]["hidden"] = serde_json::json!(listed);
        })?;
        commit_revision(&w, "hidden", &v)?;
        p.reached();
        let ran = attempt(
            p,
            &w,
            "alice",
            "salvage of a revision whose meta does not show alice in hidden",
            "hidden",
            &Evidence::Verified,
            accepted(&["hidden-value", "seen-value"]),
        )?;
        p.target(
            marked(&ran, "HIDDEN_K"),
            "HIDDEN_K, in a group whose meta lists only current members but not alice, is marked",
        );
        p.target(
            !marked(&ran, "SEEN_K"),
            "SEEN_K, in a group whose meta shows alice and no removed member, is not marked",
        );
        Ok(())
    });
}

/// SPEC.md, Salvaging a revision from before a revoke: salvage reads only "a
/// revision that is a 4.0 vault with this vault id".
///
/// A vault of another vault id, with alice as a member and signed by her, is
/// committed at `.murk` on a branch. Salvage of that branch is refused,
/// naming both vault ids, and shows no value.
///
/// Mutant: drop the vault id check of the revision.
#[test]
fn row_pq_t_salvage_other_vault_id() {
    check("PQ-T-salvage:other-vault-id", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let other = revision_with_id([7; 16], &[alice.clone(), bob.clone()], &alice, |b| {
            b.shared("OTHER_K", "other-vault-value")
        });
        commit_revision(&w, "other", &other)?;
        p.reached();
        attempt(
            p,
            &w,
            "alice",
            "salvage of a vault with another vault id",
            "other",
            &Evidence::Verified,
            refusal(&["not this vault"]),
        )?;
        Ok(())
    });
}

/// SPEC.md, Output: "a bundle salvage read from stdin, `--bundle -`, is
/// printed as `--bundle FILE` with a note to save the bundle to a file".
///
/// In the signed-by-removed scene, salvage of `stale` with bob's bundle on
/// stdin, answered yes at the terminal, prints each marked value's `murk
/// add --salvaged-from` command with `--bundle FILE` and never `--bundle -`,
/// and a note saying to save the bundle to a file.
///
/// Mutant: replay the run's `--bundle -` as it is.
#[test]
fn row_pq_t_salvage_replay_bundle_stdin() {
    check("PQ-T-salvage:replay-bundle-stdin", |p| {
        let w = scene_signed_by_removed()?;
        let bob = w.key("bob");
        let commit = full_commit(&w, "alice", "stale")?;
        let line = format!("{}\n", bob.bundle());
        let salvage = args(&["salvage", "stale", "--bundle", "-"]);
        p.reached();
        let ran = Tty::answering(&["y", &commit[..12]])
            .piped(&line)
            .run(w.m("alice"), &salvage);
        p.note(format!("salvage --bundle -: {}", ran.summary()));
        let replays: Vec<String> = lines(&ran)
            .into_iter()
            .filter(|l| l.contains("--salvaged-from"))
            .collect();
        p.target(
            ran.ok
                && !replays.is_empty()
                && replays
                    .iter()
                    .all(|l| l.contains("--bundle FILE") && !l.contains("--bundle '-'")),
            format!("each replay names the bundle as --bundle FILE: {replays:?}"),
        );
        p.target(
            ran.says("save the bundle to a file"),
            "a note says to save the bundle to a file",
        );
        Ok(())
    });
}

/// SPEC.md, Output: `murk add` "reads the value from stdin and refuses
/// `--bundle -`".
///
/// In the signed-by-removed scene, `murk add STALE_SHARED_VALUE
/// --salvaged-from <stale> --bundle -` with the value on a pipe is refused,
/// saying to save the bundle to a file, and writes nothing; the same add with
/// the bundle in a file and `--unattributed` controls work.
///
/// Mutant: accept `--bundle -` for `murk add --salvaged-from`.
#[test]
fn row_pq_t_add_salvaged_bundle_stdin() {
    check("PQ-T-add-salvaged:bundle-stdin", |p| {
        let w = scene_signed_by_removed()?;
        let commit = full_commit(&w, "alice", "stale")?;
        let bob = w.key("bob");
        let add = args(&[
            "add",
            STALE_SHARED,
            "--salvaged-from",
            &commit,
            "--vault",
            ".murk",
            "--group",
            "everyone",
            "--bundle",
            "-",
        ]);
        p.reached();
        let before = freeze(&w, "alice")?;
        let ran = run_plain(
            w.m("alice"),
            &add,
            &[],
            &format!("{}\nfrom-bob\n", bob.bundle()),
        );
        p.target(
            ran.refused() && ran.says("save the bundle to a file"),
            format!(
                "murk add --salvaged-from --bundle - is refused, saying to save the bundle to a file: {}",
                ran.summary()
            ),
        );
        same(p, "the refused add", &w, "alice", &before)?;
        Ok(())
    });
}

// ── The header diff (SPEC.md lines 1393, 1476 and 1478) ──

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

/// SPEC.md line 1478, **Diff after a revoke**: "After a fast-forward pull of a
/// revoke, `murk diff ORIG_HEAD` shows recipients with the removed key
/// named, the schema and the changed value slots, labelled "ORIG_HEAD lists a
/// removed member", and opens nothing of `ORIG_HEAD`, neither its meta nor any
/// value. Its `--json` carries `"trusted": false` and the attribution". Line
/// 1393: it "decrypts nothing of REF".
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
        let (json, trusted, attribution) = diff_json(carol, "ORIG_HEAD");
        p.note(format!("diff ORIG_HEAD --json: {}", json.summary()));
        p.target(
            json.ok && trusted == Some(false),
            "its --json carries \"trusted\": false",
        );
        p.target(
            attribution.as_deref() == Some("content-accepted-earlier"),
            "its --json attribution is content-accepted-earlier: carol accepted ORIG_HEAD, and alice's pair is not verified on her machine",
        );
        Ok(())
    });
}

const C_TEXT: &str = "signer contradicts the pair verified on this machine";
const A_TEXT: &str = "content accepted earlier on this machine; signer not attributed";
const U_TEXT: &str = "signer is not verified on this machine";

/// What the header diff labels a revision: the first of these that applies
/// (SPEC.md line 1393; a failed signature is no label, it refuses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    /// (3) the signer's pair is verified on this machine.
    Verified,
    /// (3) the signer's pair is this machine's own, derived from the key
    /// loaded for the run (line 1382 counts it as verified for attribution).
    Own,
    /// (2) REF's `bindings` pair contradicts a verified or own pair.
    Contradicted,
    /// (4) REF's fork fingerprint is one the trust file holds.
    Accepted,
    /// (5) none of those.
    Unattributed,
}

impl Label {
    /// The `"attribution"` values `--json` may carry. SPEC.md line 1393 names
    /// four; the harness assumes an own pair reads `"verified"` or has its
    /// own value, `"own"` (it must be told from a person's comparison).
    fn json(self) -> &'static [&'static str] {
        match self {
            Self::Verified => &["verified"],
            Self::Own => &["verified", "own"],
            Self::Contradicted => &["contradicted"],
            Self::Accepted => &["content-accepted-earlier"],
            Self::Unattributed => &["unattributed"],
        }
    }

    /// What the text must say.
    fn says(self) -> &'static [&'static str] {
        match self {
            Self::Verified => &["verified"],
            Self::Own => &[],
            Self::Contradicted => &[C_TEXT],
            Self::Accepted => &[A_TEXT],
            Self::Unattributed => &[
                "unattributed",
                U_TEXT,
                "murk salvage",
                "--pair",
                "--unattributed",
            ],
        }
    }

    /// The words of the other labels the text must not say.
    fn never(self) -> &'static [&'static str] {
        match self {
            Self::Verified | Self::Own => &[C_TEXT, A_TEXT, U_TEXT],
            Self::Contradicted => &[A_TEXT, U_TEXT],
            Self::Accepted => &[C_TEXT, U_TEXT],
            Self::Unattributed => &[C_TEXT, A_TEXT],
        }
    }
}

/// `murk diff rev --json` on `m`: the run, its `"trusted"` and its
/// `"attribution"`.
fn diff_json(m: &Machine, rev: &str) -> (Ran, Option<bool>, Option<String>) {
    let ran = driver::murk(m, &["diff", rev, "--json"]);
    let doc = json_of(&ran);
    let trusted = doc
        .as_ref()
        .and_then(|d| json_find(d, "trusted"))
        .and_then(serde_json::Value::as_bool);
    let attribution = doc
        .as_ref()
        .and_then(|d| json_find(d, "attribution"))
        .and_then(|v| v.as_str().map(str::to_string));
    (ran, trusted, attribution)
}

/// The first value under `key` in `v`, at any depth.
fn json_find<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    match v {
        serde_json::Value::Object(o) => o
            .get(key)
            .or_else(|| o.values().find_map(|x| json_find(x, key))),
        serde_json::Value::Array(a) => a.iter().find_map(|x| json_find(x, key)),
        _ => None,
    }
}

/// The targets that `murk diff rev` on `m` carries `label`, in text and in
/// `--json` (`"trusted": false` and the `"attribution"`), says none of the
/// other labels, has no "believed, not verified" and writes nothing.
fn diff_labelled(p: &mut Probe, m: &Machine, rev: &str, label: Label) {
    let files = driver::trust_files(m);
    let ran = driver::diff(m, rev);
    p.note(format!("diff {rev}: {}", ran.summary()));
    p.target(
        ran.ok,
        format!("murk diff {rev} shows the header view ({label:?})"),
    );
    for text in label.says() {
        p.target(
            ran.says(text),
            format!("diff {rev} ({label:?}) says `{text}`"),
        );
    }
    if label == Label::Own {
        p.target(
            says_word(&ran, "own"),
            format!("diff {rev} labels the signer's pair as the machine's own"),
        );
    }
    for text in label.never() {
        p.target(
            !ran.says(text),
            format!("diff {rev} ({label:?}) does not say `{text}`"),
        );
    }
    p.target(
        !ran.says(BELIEVED),
        format!("diff {rev} has no \"{BELIEVED}\" label"),
    );
    let (json, trusted, attribution) = diff_json(m, rev);
    p.note(format!("diff {rev} --json: {}", json.summary()));
    p.target(
        json.ok && trusted == Some(false),
        format!("diff {rev} --json carries \"trusted\": false"),
    );
    p.target(
        attribution
            .as_deref()
            .is_some_and(|a| label.json().contains(&a)),
        format!(
            "diff {rev} --json carries \"attribution\" {:?}, not {attribution:?}",
            label.json()
        ),
    );
    let moved = oracles::p9_unchanged(&files, &driver::trust_files(m), &format!("diff {rev}"));
    p.target(
        moved.is_empty(),
        format!("diff {rev} writes no trust record: {moved:?}"),
    );
}

/// alice, bob, carol and dave on one vault; carol's machine is the one under
/// test. carol compared alice's pair at a terminal (it is verified there),
/// bob saved last and carol loaded his save (its fork fingerprint is one her
/// trust file holds), then carol went dormant. alice revoked bob and carol
/// pulled it by a fast-forward without loading it: `ORIG_HEAD` is bob's save,
/// which lists bob. bob authorized dave from his bundle, so bob's save
/// publishes dave's entry (a save publishes the entries its machine
/// confirmed itself, never one held on another signer's word, SPEC.md,
/// Signer registry in a 4.0 vault, What a save writes): `ORIG_HEAD` can be
/// signed by dave too, which the content re-signed by dave needs. dave's
/// pair is held on bob's word at carol, unverified.
fn scene_labels() -> Result<World, String> {
    let mut w = founded(&["bob", "carol", "dave"])?;
    w.join("alice", "bob", &Confirm::Yes)?;
    w.join("alice", "carol", &Confirm::Yes)?;
    // The vault carol pulled is signed by alice, so this is the comparison
    // of alice's pair.
    Tty::answering(&YES)
        .run(w.m("carol"), &args(&["trust"]))
        .need("carol compares alice's pair at a terminal")?;
    if !verified(w.m("carol"), &w.key("alice")) {
        return Err("carol's comparison did not verify alice's pair".into());
    }
    w.join("bob", "dave", &Confirm::Yes)?;
    for who in ["alice", "bob", "carol", "dave"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the team vault"))?;
    }
    driver::add(w.m("bob"), "BOB_LAST", "bob-last", None).need("bob saves last")?;
    w.commit_push("bob", "bob saves last")?;
    w.pull("carol")?;
    driver::load(w.m("carol")).need("carol loads bob's save")?;
    w.pull("alice")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    w.pull("carol")?;
    Ok(w)
}

/// The revisions carol's header diffs read, one branch of her clone each,
/// all listing bob and numbered below the live vault:
/// - `by-alice`, `by-carol`, `by-dave`: new content signed by that member
///   under their own key;
/// - `as-alice`: new content signed as alice under a key that is not hers
///   (its `bindings` pair contradicts the pair carol verified);
/// - `resigned-by-dave`: the content of `ORIG_HEAD` (so its fork fingerprint
///   is one carol holds) signed by dave, another listed key.
fn label_revisions(w: &World) -> Result<(), String> {
    let (alice, carol, dave) = (w.key("alice"), w.key("carol"), w.key("dave"));
    let members = all_four(w);
    let on = |branch: &str, v: &Vault4| commit_revision_on(w, "carol", branch, ".murk", v);
    let make = |signer: &Member, value: &str| {
        revision(w, &members, signer, |b| b.shared("LABEL_VALUE", value))
    };
    let orig = w.git("carol", &["rev-parse", "ORIG_HEAD"])?;
    let mut resigned = Vault4::parse(&w.m("carol").vault_at(&orig))?;
    resigned.sign(&dave);
    on("by-alice", &make(&alice, "by-alice")?)?;
    on("by-carol", &make(&carol, "by-carol")?)?;
    on("by-dave", &make(&dave, "by-dave")?)?;
    let mut contradicted = make(&alice, "as-alice")?;
    claim(
        &mut contradicted,
        &alice,
        &SigningKey::rogue("label-contradiction"),
    );
    on("as-alice", &contradicted)?;
    on("resigned-by-dave", &resigned)?;
    Ok(())
}

/// alice made the vault with bob, then authorized carol from a bundle that
/// holds a signing key of someone else's (so the vault pairs carol with a key
/// that is not hers) and carol accepted that vault with `murk trust`: its
/// fork fingerprint is one her trust file holds, and the pair the vault gives
/// her contradicts her own, derived from her key. alice revoked bob and carol
/// pulled it by a fast-forward without loading it: `ORIG_HEAD` is the
/// vault she accepted.
fn scene_wrong_carol() -> Result<World, String> {
    let mut w = founded(&["bob", "carol"])?;
    w.join("alice", "bob", &Confirm::Yes)?;
    let carol = w.key("carol");
    let bundle = keys::bundle(
        &carol.recipient_str(),
        &SigningKey::rogue("wrong-pair-for-carol"),
    );
    w.pull("alice")?;
    driver::authorize(w.m("alice"), &bundle, "carol", &Confirm::Yes)
        .need("alice authorizes carol under a pair that is not hers")?;
    w.commit_push("alice", "authorize carol under a wrong pair")?;
    w.pull("carol")?;
    driver::trust(w.m("carol")).need("carol accepts the vault with murk trust")?;
    driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
    w.commit_push("alice", "revoke bob")?;
    w.pull("carol")?;
    Ok(w)
}

/// SPEC.md line 1393, **The header diff**: "Its result is the first of these
/// that applies: (1) a signature that does not verify refuses, whatever else
/// holds; (2) REF's `bindings` pair contradicts a verified or own pair:
/// "signer contradicts the pair verified on this machine"; (3) the signer's
/// pair is verified or own: labelled with it; (4) REF's fork fingerprint is
/// one the trust file holds; (5) unattributed. For (4) it says "content
/// accepted earlier on this machine; signer not attributed" … For (5) it
/// labels the view "unattributed: REF's signer is not verified on this
/// machine", and names `murk salvage REF --pair …` or `murk salvage REF
/// --unattributed`. With `--json` the view carries `"trusted": false` and
/// `"attribution"`: `"verified"`, `"contradicted"`, `"content-accepted-earlier"`
/// or `"unattributed"`." Line 1476: "with a fork fingerprint the trust file
/// holds it says "content accepted earlier on this machine; signer not
/// attributed", also for identical content re-signed by another listed key;
/// otherwise it labels the view "unattributed"." Line 1478: "a contradiction
/// is reported before a fork-fingerprint match".
///
/// On carol's machine (alice's pair verified there, her own pair derived from
/// her key, bob and dave held on alice's word): new content signed by alice is
/// labelled verified; by carol, own; signed as alice under another key, a
/// contradiction; `ORIG_HEAD` (carol accepted it; signed by bob, whom she
/// never compared) and its content re-signed by dave, content accepted
/// earlier; new content signed by dave, unattributed, naming both salvage
/// forms. On a second machine, where the vault pairs carol with a key that is
/// not hers, `ORIG_HEAD` is content accepted earlier and the same content
/// signed under that wrong key is a contradiction although its fork
/// fingerprint is held: the contradiction comes first. Each in text and in
/// `--json`; nothing is written.
///
/// Mutant: attribute the header view through a pair that is not verified or
/// own, report a fork-fingerprint match before a contradiction, or leave out
/// `"trusted": false` or the attribution.
#[test]
fn row_pq_t_attr_header_diff() {
    check("PQ-T-attr:header-diff", |p| {
        let w = scene_labels()?;
        label_revisions(&w)?;
        let wrong = scene_wrong_carol()?;
        let rogue = SigningKey::rogue("wrong-pair-for-carol");
        let orig = wrong.git("carol", &["rev-parse", "ORIG_HEAD"])?;
        let mut signed_wrong = Vault4::parse(&wrong.m("carol").vault_at(&orig))?;
        signed_wrong.sign_with(&wrong.key("carol").recipient_fp(), &rogue, keys::CTX_VAULT);
        commit_revision_on(&wrong, "carol", "as-carol-wrong", ".murk", &signed_wrong)?;

        p.reached();
        let carol = w.m("carol");
        for (rev, label) in [
            ("by-alice", Label::Verified),
            ("by-carol", Label::Own),
            ("as-alice", Label::Contradicted),
            ("ORIG_HEAD", Label::Accepted),
            ("resigned-by-dave", Label::Accepted),
            ("by-dave", Label::Unattributed),
        ] {
            diff_labelled(p, carol, rev, label);
        }
        let carol = wrong.m("carol");
        diff_labelled(p, carol, "ORIG_HEAD", Label::Accepted);
        diff_labelled(p, carol, "as-carol-wrong", Label::Contradicted);
        let old = driver::diff(carol, "ORIG_HEAD");
        p.target(
            !old.says("holds no pair for"),
            "the old refusal \"this machine holds no pair for REF's signer\" is gone",
        );
        Ok(())
    });
}

/// SPEC.md, `murk diff`: "every refusal that needs no record of this
/// machine stands: … `MURK_TRUSTED_SIGNERS` and `MURK_EXPECTED_VAULT` when
/// they are set".
///
/// alice's committed vault holds `K`; her working vault adds `SAMPLE`. With
/// `MURK_EXPECTED_VAULT` naming another vault id, her load is refused naming
/// the variable (the control), and so is `murk diff HEAD --show-values`, in
/// text and in `--json`: it prints no value.
///
/// Mutant: let the read for review leave out `MURK_EXPECTED_VAULT`.
#[test]
fn row_pq_t_diff_expected_vault() {
    check("PQ-T-diff:expected-vault", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::add(alice, "K", "k-value", None).need("alice stores K")?;
        w.commit_push("alice", "K")?;
        driver::add(alice, "SAMPLE", "sample-value", None).need("alice stores SAMPLE")?;
        let env = [("MURK_EXPECTED_VAULT", "0123456789abcdef0123456789abcdef:1")];
        let load = driver::murk_env(alice, &["export", "--json"], &env);
        p.require(
            load.refused() && load.says("MURK_EXPECTED_VAULT"),
            format!(
                "control: alice's load is refused naming MURK_EXPECTED_VAULT: {}",
                load.summary()
            ),
        )?;
        p.reached();
        for args in [
            &["diff", "HEAD", "--show-values"][..],
            &["diff", "HEAD", "--show-values", "--json"],
        ] {
            let ran = driver::murk_env(alice, args, &env);
            p.note(format!("{args:?}: {}", ran.summary()));
            p.target(
                ran.refused() && ran.says("MURK_EXPECTED_VAULT") && !ran.says("sample-value"),
                format!("{args:?} is refused naming MURK_EXPECTED_VAULT and prints no value"),
            );
        }
        Ok(())
    });
}

/// SPEC.md, `murk diff`: "every refusal that needs no record of this
/// machine stands: … the vault's own grant tombstones".
///
/// alice mints a grant and commits; her working vault then records that
/// grant's key in its own `revoked_grants` while still holding the grant
/// (her meta edited at the next generation and re-signed by her). Her load refuses it (the
/// control), and so does `murk diff HEAD --show-values`, which prints no
/// value.
///
/// Mutant: report the vault's own tombstones in the read for review instead
/// of refusing them.
#[test]
fn row_pq_t_diff_own_tombstone() {
    check("PQ-T-diff:own-tombstone", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::add(alice, "K", "k-value", None).need("alice stores K")?;
        driver::grant(alice, "ci", &["K"], &w.grant_file("ci"), false).need("alice mints ci")?;
        w.commit_push("alice", "K and a grant")?;
        let gfp = rfp(&w.grant_key("ci").ok_or("no grant key")?);
        let mut v = Vault4::parse(&alice.vault())?;
        let next = v.generation() + 1;
        v.json.set("generation", Json::num(next));
        forge::edit_meta(&mut v, &w.key("alice"), |m| {
            m["revoked_grants"][gfp.as_str()] =
                serde_json::json!(["00112233445566778899aabbccddeeff"]);
        })?;
        w.put("alice", &v.bytes())?;
        let load = driver::load(alice);
        p.require(
            load.refused() && load.says(&gfp),
            format!(
                "control: alice's load refuses a vault that holds a grant it tombstones: {}",
                load.summary()
            ),
        )?;
        p.reached();
        let ran = driver::murk(alice, &["diff", "HEAD", "--show-values"]);
        p.note(format!("diff: {}", ran.summary()));
        p.target(
            ran.refused() && ran.says(&gfp) && !ran.says("k-value"),
            "murk diff refuses the vault whose own tombstone names a grant it holds, and prints no value",
        );
        Ok(())
    });
}

/// SPEC.md, The header diff: "It needs a working vault this machine
/// accepts … when this machine does not accept the vault at the path, the
/// header diff is refused and refers to `murk salvage REF`".
///
/// alice revokes bob; carol pulls and loads, so her machine records bob's
/// removal. With the vault at the path as pulled, `murk diff HEAD~1` (a
/// revision listing bob) gives the header view (the control). With the
/// pre-revoke file put back at the path, a vault her machine refuses, the
/// same diff is refused, names `murk salvage HEAD~1`, and prints no header
/// view.
///
/// Mutant: show the header view against a working vault this machine does
/// not accept.
#[test]
fn row_pq_t_diff_header_needs_accepted() {
    check("PQ-T-diff:header-needs-accepted", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
        w.commit_push("alice", "revoke bob")?;
        w.pull("carol")?;
        let carol = w.m("carol");
        driver::load(carol).need("carol loads the revoke")?;
        let control = driver::diff(carol, "HEAD~1");
        p.require(
            control.ok && control.says(&rfp(&w.key("bob"))),
            format!(
                "control: carol's diff of the revision listing bob gives the header view: {}",
                control.summary()
            ),
        )?;
        w.git("carol", &["checkout", "HEAD~1", "--", ".murk"])?;
        p.reached();
        let ran = driver::diff(carol, "HEAD~1");
        p.note(format!(
            "diff against a refused working vault: {}",
            ran.summary()
        ));
        p.target(
            ran.refused() && ran.says("murk salvage HEAD~1") && ran.stdout.trim().is_empty(),
            "the header diff against a working vault carol's machine refuses is refused, names murk salvage and prints nothing",
        );
        Ok(())
    });
}

/// SPEC.md, The header diff: it runs when REF "gives a key the key of a
/// group from which this machine recorded it removed, committed or
/// pending"; murk reads REF's meta for its group lists, and no value of REF
/// is opened.
///
/// In [`scene_group_removal`], alice's machine refuses to load `stale`,
/// which gives bob `prod`'s key (the control). `murk diff stale
/// --show-values` gives the header view: it names the removal from `prod`
/// and `murk salvage stale`, and prints neither `prod-a-old` nor
/// `prod-new-on-stale`; `--json --show-values` carries the removal under
/// `group_removed` and no value either. Neither writes anything.
///
/// Mutant: skip the check of REF's group lists against this machine's
/// removals from groups, so REF is read in full.
#[test]
fn row_pq_t_diff_group_removal() {
    check("PQ-T-diff:group-removal", |p| {
        let w = scene_group_removal()?;
        let alice = w.m("alice");
        let bob = rfp(&w.key("bob"));
        w.checkout("alice", "stale")?;
        let refused = driver::load(alice);
        w.checkout("alice", "main")?;
        p.require(
            refused.refused() && refused.says("the key of group prod"),
            format!(
                "control: alice's machine refuses to load stale under rule 10: {}",
                refused.summary()
            ),
        )?;
        let before = freeze(&w, "alice")?;
        p.reached();
        let text = driver::murk(alice, &["diff", "stale", "--show-values"]);
        p.note(format!("diff stale: {}", text.summary()));
        p.target(
            text.ok
                && text.stdout.contains("REMOVED FROM A GROUP")
                && text.stdout.contains("murk salvage stale"),
            "the diff gives the header view, naming the removal from prod and murk salvage",
        );
        let json = driver::murk(alice, &["diff", "stale", "--json", "--show-values"]);
        let doc = json_of(&json).unwrap_or_default();
        p.target(
            json.ok
                && doc["header_only"] == true
                && doc["group_removed"].as_array().is_some_and(|a| {
                    a.iter()
                        .any(|e| e["group"] == "prod" && e["key"] == bob.as_str())
                }),
            format!(
                "--json is the header view with bob's removal from prod: {}",
                json.stdout
            ),
        );
        for (what, ran) in [("text", &text), ("--json", &json)] {
            p.target(
                !ran.stdout.contains("prod-a-old") && !ran.stdout.contains("prod-new-on-stale"),
                format!("{what} prints no value of stale"),
            );
        }
        same(p, "the two diffs", &w, "alice", &before)?;
        Ok(())
    });
}

/// SPEC.md, `murk diff`: "The signer line names a signer only when this
/// machine verified that signer's pair …; otherwise it gives the signer's
/// fingerprint labelled unverified".
///
/// alice saves, then bob saves. On bob's machine `murk diff HEAD~1` names
/// bob, his own pair, on the signer line (the control). A fresh clone of
/// carol's, with no trust records and no `MURK_TRUSTED_SIGNERS`, diffs the
/// same revisions: the signer line names neither alice nor bob and labels
/// both unverified, and `--json` gives no `from_name` or `to_name` and both
/// sides unverified.
///
/// Mutant: name the signer whether or not this machine verified it.
#[test]
fn row_pq_t_diff_unverified_signer() {
    check("PQ-T-diff:unverified-signer", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        driver::add(w.m("alice"), "K1", "first", None).need("alice saves")?;
        w.commit_push("alice", "alice saves")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads alice's save")?;
        driver::add(w.m("bob"), "K2", "second", None).need("bob saves")?;
        w.commit_push("bob", "bob saves")?;
        let signer_line = |ran: &Ran| {
            ran.stdout
                .lines()
                .find(|l| l.contains("signer "))
                .unwrap_or_default()
                .to_string()
        };
        let control = driver::diff(w.m("bob"), "HEAD~1");
        p.require(
            control.ok && signer_line(&control).contains("bob ("),
            format!(
                "control: on bob's machine the signer line names bob, his own pair: {}",
                control.summary()
            ),
        )?;
        w.machine("carol-fresh", "carol")?;
        w.pull("carol-fresh")?;
        let fresh = w.m("carol-fresh");
        p.reached();
        let text = driver::murk(fresh, &["diff", "HEAD~1", "--show-values"]);
        let line = signer_line(&text);
        p.note(format!("carol's fresh diff: {}", text.summary()));
        p.target(
            text.ok
                && !line.contains("alice")
                && !line.contains("bob")
                && line.matches("(unverified)").count() == 2,
            format!(
                "the signer line names neither alice nor bob and labels both unverified: {line}"
            ),
        );
        let json = driver::murk(fresh, &["diff", "HEAD~1", "--json"]);
        let doc = json_of(&json).unwrap_or_default();
        let signer = doc["changes"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["kind"] == "signer").cloned())
            .unwrap_or_default();
        p.target(
            json.ok
                && signer["from_verified"] == false
                && signer["to_verified"] == false
                && signer["from_name"].is_null()
                && signer["to_name"].is_null(),
            format!("--json names no unverified signer: {signer}"),
        );
        Ok(())
    });
}

/// SPEC.md, `murk diff`: "It needs an operator key and writes nothing".
///
/// alice's vault id is checked out at a new place whose lineage check fails
/// (a separate vault of that id, in a repository of its own). `murk diff
/// HEAD` there leaves every file of her pin directory as it was, the lineage
/// cache included, and a normal load there afterwards caches the failure
/// (the control).
///
/// Mutant: let `murk diff` cache a failed lineage check.
#[test]
fn row_pq_t_diff_writes_no_lineage_cache() {
    check("PQ-T-diff:writes-no-lineage-cache", |p| {
        let mut far = World::team(&["alice", "bob", "carol"])?;
        let separate = rows_places::separate_vault(&far, "alice", 5, "alice", None)?;
        let elsewhere = rows_places::repo_with(&mut far, "alice", "elsewhere", &separate.bytes())?;
        let id = driver::vault_id_at(&elsewhere.dir.join(".murk")).ok_or("no vault id")?;
        let lineage = driver::pin_dir(&elsewhere).join(format!("pq-{id}.lineage"));
        let pins = rows_places::pins(&elsewhere);
        p.reached();
        let diffed = driver::diff(&elsewhere, "HEAD");
        p.note(format!("diff at a new place: {}", diffed.summary()));
        p.target(
            diffed.ok,
            "murk diff HEAD at a new place whose lineage check fails runs",
        );
        p.target(
            rows_places::pins(&elsewhere) == pins && !lineage.exists(),
            "it leaves every file of the pin directory as it was, and caches no lineage failure",
        );
        let loaded = driver::load(&elsewhere);
        p.target(
            lineage.exists(),
            format!(
                "control: a normal load at that place caches the failed lineage check ({})",
                loaded.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 1393, "(1) a signature that does not verify refuses, whatever
/// else holds", and line 1478: "a REF with a failed signature is refused under
/// every label".
///
/// In the scene of the label row, a copy of each revision with one signature
/// byte flipped (the content, so its fork fingerprint and its signer, stay):
/// verified, own, contradicted, content accepted earlier and unattributed.
/// The genuine revision of each is diffed (the control); every copy is
/// refused, in text and in `--json`, and prints none of the labels.
///
/// Mutant: label a revision whose signature fails, because its signer is
/// verified or its content was accepted, or because it contradicts a pair.
#[test]
fn row_pq_t_diff_signature_refused() {
    check("PQ-T-diff:signature-refused", |p| {
        let w = scene_labels()?;
        label_revisions(&w)?;
        let carol = w.m("carol");
        let arms = [
            ("by-alice", Label::Verified),
            ("by-carol", Label::Own),
            ("as-alice", Label::Contradicted),
            ("resigned-by-dave", Label::Accepted),
            ("by-dave", Label::Unattributed),
        ];
        let mut copies = Vec::new();
        for (rev, label) in arms {
            let genuine = driver::diff(carol, rev);
            p.require(
                genuine.ok,
                format!(
                    "control: the genuine {rev} is diffed: {}",
                    genuine.summary()
                ),
            )?;
            let mut v = Vault4::parse(&carol.vault_at(rev))?;
            corrupt_sig(&mut v);
            p.require(
                !v.signature_verifies(),
                format!("the copy of {rev} does not verify"),
            )?;
            let branch = format!("bad-{rev}");
            commit_revision_on(&w, "carol", &branch, ".murk", &v)?;
            copies.push((branch, label));
        }

        p.reached();
        for (branch, label) in &copies {
            let files = driver::trust_files(carol);
            let text = driver::diff(carol, branch);
            let json = driver::murk(carol, &["diff", branch.as_str(), "--json"]);
            p.note(format!("diff {branch}: {}", text.summary()));
            p.target(
                text.refused() && json.refused(),
                format!("the header diff of {branch} (signature failed, {label:?}) is refused, in text and in --json"),
            );
            p.target(
                ![C_TEXT, A_TEXT, U_TEXT].iter().any(|t| text.says(t)),
                format!("the refusal of {branch} prints none of the labels"),
            );
            let moved = oracles::p9_unchanged(&files, &driver::trust_files(carol), branch);
            p.target(moved.is_empty(), format!("it writes nothing: {moved:?}"));
        }
        Ok(())
    });
}

/// Set `meta[field][key] = value`, as a member's own code editing a meta
/// would (a field or a map that is not there is made).
fn meta_set(meta: &mut serde_json::Value, field: &str, key: &str, value: serde_json::Value) {
    if let Some(top) = meta.as_object_mut() {
        let entry = top
            .entry(field.to_string())
            .or_insert_with(|| serde_json::json!({}));
        if let Some(map) = entry.as_object_mut() {
            map.insert(key.to_string(), value);
        }
    }
}

/// SPEC.md line 1393: the header diff "runs when REF, judged from its header
/// alone, is a 4.0 vault with this vault id that passes the header-level
/// checks of Load-time validation (the recipient types; the header's live
/// references …; `bindings` lengths; epochs; …)", "skips every check made once
/// the meta is open (meta references, group stanza counts, group envelopes,
/// the meta side of the grant split), and judges none of REF's groups, grants
/// or meta". Line 996: "`bindings`: each value exactly 1,312 bytes in
/// canonical padded base64. No two entries have the same verifying key." Line
/// 998: "Historical references are checked by type only" in the meta, which the
/// header diff never opens. Line 1478: "The header diff runs on a REF whose
/// meta would fail its meta-side checks, skipping them".
///
/// On carol's machine, every revision lists bob and is signed by alice (whose
/// pair is verified there). Refused: one whose `bindings` give two recipients
/// one verifying key, one with a binding in non-canonical base64, one of
/// another vault. Diffed and labelled: one whose meta names a key that is no
/// recipient, and one whose meta holds a historical reference of the wrong
/// type. The control is a revision with none of these, diffed. `murk salvage`
/// opens the meta and refuses the last two (load-time validation), where it
/// accepts the control.
///
/// Mutant: skip the duplicate-key or canonical-base64 check of the header
/// diff, or make it open the meta and refuse on a meta-side check.
#[test]
fn row_pq_t_diff_header_only() {
    check("PQ-T-diff:header-only", |p| {
        let w = scene_labels()?;
        let carol = w.m("carol");
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let members = all_four(&w);
        let make = |what: &str| revision(&w, &members, &alice, |b| b.shared("HEADER_VALUE", what));
        let on = |branch: &str, v: &Vault4| commit_revision_on(&w, "carol", branch, ".murk", v);
        let ghost = SigningKey::rogue("a-key-nobody-lists")
            .fingerprint()
            .to_string();

        on("header-ok", &make("control")?)?;
        let mut dup = make("dup")?;
        dup.set_binding(&bob.recipient_fp(), &alice.verifying_key());
        dup.sign(&alice);
        on("dup-key", &dup)?;
        let mut odd = make("odd")?;
        let fp = rfp(&alice);
        let text = odd
            .bindings()
            .get(&fp)
            .cloned()
            .ok_or("no binding for alice")?;
        let changed = non_canonical(&text).ok_or("the binding is not padded")?;
        if let Some(bindings) = odd.json.get_mut("bindings") {
            bindings.set(&fp, Json::str(changed));
        }
        odd.sign(&alice);
        on("non-canonical", &odd)?;
        let other = revision_with_id([7u8; 16], &members, &alice, |b| {
            b.shared("HEADER_VALUE", "other")
        });
        on("other-vault", &other)?;
        let mut named = make("ghost")?;
        forge::edit_meta(&mut named, &alice, |meta| {
            meta_set(meta, "recipients", &ghost, serde_json::json!("ghost"));
        })?;
        on("meta-ghost", &named)?;
        let mut history = make("history")?;
        forge::edit_meta(&mut history, &alice, |meta| {
            meta_set(
                meta,
                "revoked_grants",
                "not-a-fingerprint",
                serde_json::json!("2026-12-05T00:00:00Z"),
            );
        })?;
        on("meta-history", &history)?;
        p.require(
            driver::diff(carol, "header-ok").ok,
            "control: a revision with none of these defects is diffed",
        )?;

        p.reached();
        for (what, rev) in [
            ("two recipients sharing one verifying key", "dup-key"),
            ("a binding in non-canonical base64", "non-canonical"),
            ("another vault id", "other-vault"),
        ] {
            let files = driver::trust_files(carol);
            let text = driver::diff(carol, rev);
            let json = driver::murk(carol, &["diff", rev, "--json"]);
            p.note(format!("diff {rev}: {}", text.summary()));
            p.target(
                text.refused() && json.refused(),
                format!(
                    "the header diff of a revision with {what} is refused, in text and in --json"
                ),
            );
            let moved = oracles::p9_unchanged(&files, &driver::trust_files(carol), rev);
            p.target(moved.is_empty(), format!("it writes nothing: {moved:?}"));
        }
        for rev in ["meta-ghost", "meta-history"] {
            diff_labelled(p, carol, rev, Label::Verified);
        }
        attempt(
            p,
            &w,
            "carol",
            "salvage of the revision with no defect",
            "header-ok",
            &Evidence::Verified,
            accepted(&[]),
        )?;
        for rev in ["meta-ghost", "meta-history"] {
            attempt(
                p,
                &w,
                "carol",
                &format!("salvage of {rev}, whose meta fails a check the header diff skips"),
                rev,
                &Evidence::Verified,
                refusal(&[]),
            )?;
        }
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

/// The terminal runner with a pipe on stdin: the command reads its input from
/// the pipe, `/dev/tty` still reaches the terminal, and the typed answer is
/// what `/dev/tty` reads, never what stdin gives. [`piped_into`] and
/// [`run_on_terminal`] are what the rows use for `--bundle -` and for a
/// command whose value is piped while its question is asked on the terminal.
/// Skipped where no pseudo-terminal can be opened.
#[cfg(unix)]
#[test]
fn terminal_with_a_piped_stdin_keeps_the_pipe_and_the_terminal_apart() {
    let mut cmd = Command::new("sh");
    cmd.args([
        "-c",
        "printf 'question? ' >&2; IFS= read -r piped; IFS= read -r typed < /dev/tty; \
         if test -t 0; then echo stdin-is-tty; else echo stdin-is-pipe; fi; \
         echo \"piped=$piped typed=$typed\"",
    ]);
    let ran = run_on_terminal(
        cmd,
        Some("from-the-pipe\nsecond-line\n"),
        &["from-the-terminal".to_string()],
        None,
    );
    if ran.stderr.contains("openpty failed") || ran.stderr.contains("no pseudo-terminal") {
        eprintln!("no pseudo-terminal here; skipped");
        return;
    }
    assert!(ran.ok, "{ran:?}");
    assert!(ran.stdout.contains("stdin-is-pipe"), "{ran:?}");
    assert!(
        ran.stdout
            .contains("piped=from-the-pipe typed=from-the-terminal"),
        "{ran:?}"
    );
}

/// [`piped_into`] keeps the command's directory and environment, the
/// variables it removes included, and feeds `stdin` to the command.
#[cfg(unix)]
#[test]
fn piped_into_carries_the_environment_and_the_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new("sh");
    cmd.args([
        "-c",
        "IFS= read -r line; echo \"$line $PROBE ${HOME-unset} $(pwd)\"",
    ])
    .current_dir(dir.path())
    .env("PROBE", "set")
    .env_remove("HOME");
    let out = piped_into(&cmd, "hello\n").output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.starts_with("hello set unset "), "{said}");
    let want = fs::canonicalize(dir.path()).unwrap();
    assert_eq!(
        fs::canonicalize(said.trim().rsplit(' ').next().unwrap()).unwrap(),
        want
    );
}

/// A binding in non-canonical base64 is what a strict decoder refuses and a
/// lenient one reads as the same key: the revision `header-only` hands the
/// header diff.
#[test]
fn a_non_canonical_binding_is_refused_by_a_strict_decoder_only() {
    use base64::Engine;
    use base64::engine::{GeneralPurpose, GeneralPurposeConfig};

    let vk = Member::new("probe").verifying_key();
    let canonical = b64(&vk);
    let odd = non_canonical(&canonical).expect("a padded text");
    assert_ne!(canonical, odd);
    assert_eq!(unb64(&canonical).as_deref(), Some(vk.as_slice()));
    assert_eq!(unb64(&odd), None, "padding bits that are not zero");
    let lenient = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    assert_eq!(lenient.decode(&odd).ok().as_deref(), Some(vk.as_slice()));
    assert_eq!(
        non_canonical("AAAA"),
        None,
        "an unpadded text has no spare bits"
    );
}

/// [`corrupt_sig`] breaks the signature and nothing else: the signer, the
/// view and the fork fingerprint (the signed message leaves out `sig`) stay.
#[test]
fn a_corrupted_signature_leaves_the_content_and_the_fork_fingerprint() {
    let (alice, bob) = (Member::new("alice"), Member::new("bob"));
    let v = Build::new(&[alice.clone(), bob])
        .shared("K", "v")
        .file(&alice);
    assert!(v.signature_verifies());
    let mut bad = v.clone();
    corrupt_sig(&mut bad);
    assert!(!bad.signature_verifies());
    assert_eq!(bad.fork_fp(), v.fork_fp());
    assert_eq!(bad.sig().map(|s| (s.0, s.1)), v.sig().map(|s| (s.0, s.1)));
    assert_ne!(bad.sig().map(|s| s.2), v.sig().map(|s| s.2));
}

/// The readers of a diff's JSON and of the trust file: a nested key is found,
/// and an absent `verified` field is not read as `false` (every field is
/// always present, SPEC.md line 1156).
#[test]
fn json_and_trust_file_readers_tell_absent_from_false() {
    let doc = serde_json::json!({"a": [{"b": {"trusted": false}}], "attribution": "verified"});
    assert_eq!(json_find(&doc, "trusted"), Some(&serde_json::json!(false)));
    assert_eq!(
        json_find(&doc, "attribution"),
        Some(&serde_json::json!("verified"))
    );
    assert_eq!(json_find(&doc, "missing"), None);
    let file = br#"{"pairs": [
        {"recipient": "R", "signer": "S", "added_by": null, "verified": false},
        {"recipient": "T", "signer": "U", "added_by": null, "verified": true},
        {"recipient": "V", "signer": "W", "added_by": null}]}"#;
    assert_eq!(stored_flag_in(file, "R"), Some(false));
    assert_eq!(stored_flag_in(file, "T"), Some(true));
    assert_eq!(stored_flag_in(file, "V"), None, "no field is not false");
    assert_eq!(stored_flag_in(file, "X"), None);
}

/// [`line_has`] takes a word whole (`own` is not in `known` or `UNKNOWN`) and
/// a phrase as text, and [`json_mentions`] looks through every string of a
/// JSON document.
#[test]
fn line_readers_take_words_whole_and_phrases_as_text() {
    assert!(line_has(
        "Identity: CONFIRMED by this machine's own key",
        "own"
    ));
    assert!(!line_has("Identity: UNKNOWN, a pair known here", "own"));
    assert!(line_has(
        "Identity: the REMOVED member bob",
        "REMOVED member"
    ));
    assert!(line_has(
        "Identity: CONFIRMED by --pair (typed)",
        "--pair (typed)"
    ));
    assert!(!line_has(
        "Identity: CONFIRMED by --bundle",
        "--pair (typed)"
    ));
    let doc = serde_json::json!({"a": [{"b": "an own pair"}], "c": 3});
    assert!(json_mentions(&doc, "own"));
    assert!(!json_mentions(&doc, "verified"));
    assert!(!json_mentions(
        &serde_json::json!({"own": "unknown"}),
        "own"
    ));
}

/// [`Tty`] runs murk on a terminal as configured: with the variables set, the
/// ones it removes gone, and a pipe on stdin when it has one. Skipped where no
/// pseudo-terminal can be opened.
#[test]
fn tty_runs_murk_with_its_environment_and_its_pipe() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let machine = Machine {
        name: "probe".to_string(),
        dir: root.path().to_path_buf(),
        home,
        key_file: root.path().join("none.key"),
    };
    for tty in [
        Tty::answering(&YES),
        Tty::answering(&YES).piped("from the pipe\n"),
        Tty::answering(&[]).unset(&["HOME"]),
        Tty::answering(&[]).env(&[("MURK_STRICT", "1")]),
    ] {
        let ran = tty.run(&machine, &args(&["--version"]));
        if ran.stderr.contains("openpty failed") || ran.stderr.contains("no pseudo-terminal") {
            eprintln!("no pseudo-terminal here; skipped");
            return;
        }
        assert!(ran.ok && ran.says("murk"), "{ran:?}");
    }
}

/// [`ReadOnly`] blocks writes into a directory until it is dropped (as root,
/// directory permissions do not bind, so the first half is skipped).
#[cfg(unix)]
#[test]
fn read_only_guard_blocks_writes_until_dropped() {
    let dir = tempfile::tempdir().unwrap();
    {
        let _guard = ReadOnly::on(dir.path()).unwrap();
        let blocked = fs::write(dir.path().join("first"), b"x");
        // SAFETY: geteuid has no arguments and cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        assert!(
            root || blocked.is_err(),
            "a read-only directory takes no file"
        );
    }
    fs::write(dir.path().join("second"), b"x").expect("writable again once dropped");
}
