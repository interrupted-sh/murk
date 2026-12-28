// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The agent policy cut of a post-quantum (format 4.0) vault through the
//! CLI: a tighter policy or a tag change takes the keys it shuts out of
//! every grant at the save, says so once, and prints a way back that runs as
//! printed.

use std::fs;
use std::path::Path;

use assert_fs::TempDir;
use murk_cli::pq::MemberSeed;
use murk_cli::vault4::{self, Member, format};

mod common;
use common::{murk, murk_bin};

const VAULT: &str = "pq.murk";

fn pq_key(byte: u8) -> String {
    MemberSeed::from_bytes([byte; 32])
        .identity_string()
        .to_string()
}

struct Ran {
    ok: bool,
    stderr: String,
}

/// `murk ARGS` as `key` in `dir` with `stdin` and `env` on top.
fn run_env(dir: &Path, key: &str, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Ran {
    let mut cmd = murk(dir, key);
    cmd.args(args).envs(env.iter().copied()).write_stdin(stdin);
    let o = cmd.output().unwrap();
    Ran {
        ok: o.status.success(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// `murk ARGS --vault pq.murk` as `key`, with `stdin`; it must succeed.
fn must(dir: &Path, key: &str, args: &[&str], stdin: &str) -> String {
    let mut all = args.to_vec();
    all.extend(["--vault", VAULT]);
    let r = run_env(dir, key, &all, stdin, &[]);
    assert!(r.ok, "{args:?}: {}", r.stderr);
    r.stderr
}

fn vault(dir: &Path, name: &str) -> format::Vault4 {
    format::parse(&fs::read(dir.join(name)).unwrap()).unwrap()
}

/// The fingerprint of the grant key in the key file at `path`.
fn grant_fp(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap();
    Member::new(vault4::seed_from_key_text(&text).unwrap())
        .recipient_fp()
        .to_string()
}

/// What the grant whose key file is `key_file` reads of `key` in `name`.
fn grant_get(dir: &Path, key_file: &Path, key: &str, name: &str) -> Option<String> {
    let o = murk_bin(dir)
        .current_dir(dir)
        .env("MURK_KEY_FILE", key_file)
        .args(["get", key, "--vault", name])
        .output()
        .unwrap();
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// alice's vault `pq.murk`: `A` (tag `a`) and `B` (tag `keep`), and the
/// grant `bot` for both, its key file at `bot.key`.
fn granted() -> (TempDir, String) {
    let dir = TempDir::new().unwrap();
    let d = dir.path();
    let alice = pq_key(1);
    must(d, &alice, &["init", "--pq"], "alice\n");
    must(d, &alice, &["add", "A", "--tag", "a"], "a-1\n");
    must(d, &alice, &["add", "B", "--tag", "keep"], "b-1\n");
    must(
        d,
        &alice,
        &[
            "agent", "grant", "--name", "bot", "--only", "A", "--only", "B", "--out", "bot.key",
        ],
        "",
    );
    (dir, alice)
}

/// The way-back command a cut of grant `name` printed.
fn way_back(stderr: &str, name: &str) -> Option<String> {
    let header = format!("◆ grant {name} lost");
    stderr
        .lines()
        .skip_while(|l| !l.starts_with(&header))
        .skip(1)
        .take_while(|l| !l.starts_with('◆'))
        .find(|l| l.contains("fixing the policy does not give a lost key back"))
        .and_then(|l| l.split('`').nth(1))
        .map(str::to_string)
}

/// Row PQ-AP-policy-set. `murk policy set` that shuts the grant out of `A`
/// takes `A` out of its scope with its copy at once, says so once, marks
/// `A` owed, and a later value of `A` is not sealed to the grant.
#[test]
fn row_pq_ap_policy_set() {
    common::rows::check("PQ-AP-policy-set", |p| {
        let (dir, alice) = granted();
        let d = dir.path();
        let bot = d.join("bot.key");
        let gk = grant_fp(&bot);
        p.require(
            grant_get(d, &bot, "A", VAULT).as_deref() == Some("a-1"),
            "control: the grant reads A",
        )?;
        p.require(
            vault(d, VAULT).body.secrets["A"].private.contains_key(&gk),
            "control: the grant holds a copy of A",
        )?;
        let said = must(d, &alice, &["policy", "set", "--allow-tag", "keep"], "");
        p.note(said.clone());
        p.reached();
        let v = vault(d, VAULT);
        p.target(
            !v.body.secrets["A"].private.contains_key(&gk),
            "the grant's copy of A is gone",
        );
        p.target(
            v.body.secrets["B"].private.contains_key(&gk),
            "the grant keeps its copy of B",
        );
        p.target(
            said.lines()
                .filter(|l| *l == "◆ grant bot lost A: the agent policy does not allow it")
                .count()
                == 1,
            "the save says once that bot lost A",
        );
        p.target(
            said.contains("it could read A — rotate them"),
            "the save says A owes a rotation",
        );
        p.target(
            v.body.schema["A"].revoked_at.is_some(),
            "A is marked as owed a rotation",
        );
        must(d, &alice, &["add", "A"], "a-2\n");
        p.target(
            !vault(d, VAULT).body.secrets["A"].private.contains_key(&gk),
            "a new value of A is not sealed to the grant",
        );
        p.target(
            grant_get(d, &bot, "B", VAULT).as_deref() == Some("b-1"),
            "the grant still reads B",
        );
        Ok(())
    });
}

/// Row PQ-AP-tag. A tag change that leaves `A` with no allowed tag takes
/// `A` out of the grant with its copy at once, and says so.
#[test]
fn row_pq_ap_tag() {
    common::rows::check("PQ-AP-tag", |p| {
        let (dir, alice) = granted();
        let d = dir.path();
        let gk = grant_fp(&d.join("bot.key"));
        must(d, &alice, &["describe", "A", "a", "--tag", "keep"], "");
        must(d, &alice, &["policy", "set", "--allow-tag", "keep"], "");
        p.require(
            vault(d, VAULT).body.secrets["A"].private.contains_key(&gk),
            "control: A tagged keep stays with the grant",
        )?;
        let said = must(d, &alice, &["describe", "A", "a", "--tag", "other"], "");
        p.note(said.clone());
        p.reached();
        p.target(
            !vault(d, VAULT).body.secrets["A"].private.contains_key(&gk),
            "the grant's copy of A is gone",
        );
        p.target(
            said.contains("◆ grant bot lost A: the agent policy does not allow it"),
            "the save says that bot lost A",
        );
        Ok(())
    });
}

/// Rows PQ-AP-way-back:renew and PQ-AP-way-back:new. The way back a cut
/// prints names the vault, so run as printed in a shell whose `MURK_VAULT`
/// names another vault it changes only the cut one, and once the policy
/// allows the keys again it gives the grant its keys back: a renewal for a
/// grant that kept a key, a new grant through `murk agent grant` (a 4.0
/// vault has no `agent init`) for one the cut removed.
fn way_back_row(id: &str, only: &[&str], policy: &str, want: &str) {
    common::rows::check(id, |p| {
        let (dir, alice) = granted();
        let d = dir.path();
        if only != ["A", "B"] {
            let mut args = vec!["agent", "grant", "--name", "bot", "--renew"];
            for k in only {
                args.extend(["--only", k]);
            }
            args.extend(["--out", "bot2.key", "--force"]);
            must(d, &alice, &args, "");
        }
        let r = run_env(
            d,
            &alice,
            &["init", "--pq", "--vault", "other.murk"],
            "alice\n",
            &[],
        );
        p.require(r.ok, format!("other.murk: {}", r.stderr))?;
        let other = fs::read(d.join("other.murk")).unwrap();
        let r = run_env(
            d,
            &alice,
            &["policy", "set", "--allow-tag", policy, "--vault", VAULT],
            "",
            &[("MURK_VAULT", "other.murk")],
        );
        p.require(r.ok, format!("the cut saves: {}", r.stderr))?;
        p.note(r.stderr.clone());
        let line = way_back(&r.stderr, "bot");
        p.reached();
        p.target(
            line.as_deref() == Some(want),
            format!("the way back is {want}: {line:?}"),
        );
        must(
            d,
            &alice,
            &["policy", "set", "--allow-tag", "a", "--allow-tag", "keep"],
            "",
        );
        let ran = common::run_printed(
            line.as_deref().unwrap_or("false"),
            d,
            d,
            &[
                ("MURK_KEY", std::ffi::OsStr::new(&alice)),
                ("MURK_VAULT", std::ffi::OsStr::new("other.murk")),
            ],
        );
        p.target(
            ran.status.success(),
            format!(
                "the way back runs as printed: {}",
                String::from_utf8_lossy(&ran.stderr)
            ),
        );
        p.target(
            fs::read(d.join("other.murk")).unwrap() == other,
            "the vault MURK_VAULT names is unchanged",
        );
        let g = vault(d, VAULT);
        let scope: Vec<&str> = g.body.agents.keys().map(String::as_str).collect::<Vec<_>>();
        p.target(scope.len() == 1, "the vault holds one grant again");
        let stored = fs::read_dir(d.join(".config/murk/agent-keys"))
            .ok()
            .into_iter()
            .flatten()
            .map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().ends_with("-bot"));
        p.target(
            stored
                .as_deref()
                .is_some_and(|k| grant_get(d, k, "A", VAULT).as_deref() == Some("a-1")),
            "the new grant key reads A",
        );
        Ok(())
    });
}

#[test]
fn row_pq_ap_way_back_renew() {
    way_back_row(
        "PQ-AP-way-back:renew",
        &["A", "B"],
        "keep",
        "murk agent grant --name=bot --only B --only A --ttl 2h --renew --vault=pq.murk",
    );
}

#[test]
fn row_pq_ap_way_back_new() {
    way_back_row(
        "PQ-AP-way-back:new",
        &["A"],
        "keep",
        "murk agent grant --name=bot --only A --ttl 2h --vault=pq.murk",
    );
}
