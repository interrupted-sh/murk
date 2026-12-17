// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows for one trust file per vault id (SPEC.md rule 7 under Trust in a
//! 4.0 vault; tested refusals "One trust file for each vault id"; property
//! 9). Every case plays on one machine with several places of a vault: two
//! clones A and B sharing a `HOME`, worktrees, and other git layouts.
//!
//! The rows that answer on a pseudo-terminal run only on Unix; their
//! helpers are unused elsewhere.
#![cfg_attr(not(unix), allow(dead_code))]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::common::machines::Machine;
use crate::common::rows::{check, not_applicable};
use crate::driver::{self, Ran, StopAt};
use crate::forge::Build;
use crate::terminal;
use crate::vault4::Vault4;
use crate::world::World;

// ── helpers ──

/// The files of `dir` by name (not `.git`), with their bytes.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name != ".git"
                && let Ok(bytes) = fs::read(e.path())
            {
                out.insert(name, bytes);
            }
        }
    }
    out
}

/// Every file of `m`'s pin directory.
fn pins(m: &Machine) -> BTreeMap<String, Vec<u8>> {
    tree(&driver::pin_dir(m))
}

/// The 4.0 trust files and loss witnesses of `m`'s pin directory: what a
/// place records.
fn trust_state(m: &Machine) -> BTreeMap<String, Vec<u8>> {
    pins(m)
        .into_iter()
        .filter(|(n, _)| n.starts_with("pq-") && (n.ends_with(".json") || n.ends_with(".witness")))
        .collect()
}

/// The names of the 4.0 trust files in `m`'s pin directory.
fn pq_names(m: &Machine) -> Vec<String> {
    pins(m)
        .into_keys()
        .filter(|n| driver::trust_file_kind(n) == "pq")
        .collect()
}

/// The vault id of `m`'s `.murk`.
fn id_of(m: &Machine) -> String {
    driver::vault_id_at(&m.dir.join(".murk")).unwrap_or_default()
}

/// The trust file of vault `id` on `m`, parsed as JSON.
fn records(m: &Machine, id: &str) -> Option<serde_json::Value> {
    let bytes = fs::read(driver::pq_file_of(m, id)?).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The `places` of vault `id`'s trust file: `(repo, path)`.
fn places(m: &Machine, id: &str) -> Vec<(Option<String>, String)> {
    records(m, id)
        .and_then(|r| r["places"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|p| {
            (
                p["repo"].as_str().map(str::to_string),
                p["path"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// Whether vault `id`'s records on `m` hold `key` as removed (or pending).
fn removed(m: &Machine, id: &str, key: &str) -> bool {
    records(m, id).is_some_and(|r| {
        ["removed", "pending_removals"].iter().any(|f| {
            r[*f]
                .as_array()
                .is_some_and(|a| a.iter().any(|e| e["key"].as_str() == Some(key)))
        })
    })
}

/// The branch marks of vault `id` on `m`.
fn marks(m: &Machine, id: &str) -> BTreeMap<String, u64> {
    records(m, id)
        .and_then(|r| r["branches"].as_object().cloned())
        .unwrap_or_default()
        .into_iter()
        .map(|(b, n)| (b, n.as_u64().unwrap_or_default()))
        .collect()
}

fn noticed(ran: &Ran) -> bool {
    ran.says("is a new place for vault")
}

fn asked(ran: &Ran) -> bool {
    ran.says("[same/different]")
}

/// murk with `args` on a terminal at `m`, typing `answers`.
fn tty(m: &Machine, args: &[&str], env: &[(&str, &str)], answers: &[&str]) -> Ran {
    let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    let answers: Vec<String> = answers.iter().map(|a| (*a).to_string()).collect();
    terminal::on_terminal(m, &args, env, &answers, false)
}

/// murk with `args` and `env` at `m`, no terminal, `v` on stdin.
fn plain(m: &Machine, args: &[&str], env: &[(&str, &str)]) -> Ran {
    let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    terminal::run_plain(m, &args, env, "v\n")
}

/// `git` with `m`'s `HOME`, in `dir`, that must succeed.
fn git_at(m: &Machine, dir: &Path, args: &[&str]) -> Result<(), String> {
    let out = Command::new("git")
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .current_dir(dir)
        .env("HOME", &m.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "git {args:?} in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Commit everything at `m` and push its branch.
fn commit_push_at(m: &Machine, msg: &str) -> Result<(), String> {
    git_at(m, &m.dir, &["add", "-A"])?;
    git_at(m, &m.dir, &["commit", "-qm", msg])?;
    git_at(m, &m.dir, &["push", "-q", "origin", "HEAD"])
}

/// The team alice, bob, carol, and the full recipient fingerprint of carol.
fn team3() -> Result<(World, String), String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let c = w.key("carol").recipient_fp().to_string();
    Ok((w, c))
}

/// A vault with `of`'s vault id and members and no shared history,
/// `ahead` generations past `of`'s working vault, signed by `signer`, with
/// one more member `extra` when given.
fn separate_vault(
    w: &World,
    of: &str,
    ahead: u64,
    signer: &str,
    extra: Option<&str>,
) -> Result<Vault4, String> {
    let v = w.vault(of)?;
    let mut members: Vec<_> = ["alice", "bob", "carol"]
        .iter()
        .filter(|n| {
            v.recipient_fps()
                .contains(&w.key(n).recipient_fp().to_string())
        })
        .map(|n| w.key(n))
        .collect();
    if let Some(e) = extra {
        members.push(w.key(e));
    }
    let mut b = Build::new(&members).shared("OTHER", "separate");
    b.vault_id = v.vault_id().ok_or("no vault id")?;
    b.generation = v.generation() + ahead;
    Ok(b.file(&w.key(signer)))
}

/// A place at `dir` (a new git repository holding `bytes` as `.murk`,
/// committed on `main`) on `of`'s machine, registered as `name`.
fn repo_with(w: &mut World, of: &str, name: &str, bytes: &[u8]) -> Result<Machine, String> {
    let dir = w.root.path().join(name);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let m = w.adopt(
        name,
        Machine {
            dir: dir.clone(),
            ..w.m(of).clone()
        },
    );
    git_at(&m, &dir, &["init", "-q", "-b", "main"])?;
    fs::write(dir.join(".murk"), bytes).map_err(|e| e.to_string())?;
    git_at(&m, &dir, &["add", "-A"])?;
    git_at(&m, &dir, &["commit", "-qm", "a separate vault"])?;
    Ok(m)
}

/// Edit vault `id`'s trust file on `m` as JSON (a fixture: a fact this
/// machine recorded, written where no 4.0 command on this base records
/// it), keeping every list sorted as the strict reader wants it.
fn plant(m: &Machine, id: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Result<(), String> {
    let path = driver::pq_file_of(m, id).ok_or("no trust file")?;
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    let mut v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    edit(&mut v);
    for list in [
        "removed",
        "pending_removals",
        "pairs",
        "trusted",
        "ever_trusted",
        "grants",
    ] {
        if let Some(a) = v[list].as_array_mut() {
            a.sort_by_key(|e| {
                e.get("key")
                    .or_else(|| e.get("recipient"))
                    .unwrap_or(e)
                    .to_string()
            });
        }
    }
    let mut out = serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?;
    out.push(b'\n');
    fs::write(&path, out).map_err(|e| e.to_string())
}

/// Record `key` as removed from vault `id` on `m`, at generation `at`, as a
/// revoke would (a fixture: no 4.0 revoke exists on this base).
fn plant_removal(m: &Machine, id: &str, key: &str, at: u64) -> Result<(), String> {
    plant(m, id, |v| {
        if let Some(t) = v["trusted"].as_array_mut() {
            t.retain(|k| k.as_str() != Some(key));
        }
        if let Some(r) = v["removed"].as_array_mut() {
            r.push(serde_json::json!({ "key": key, "at": at }));
        }
    })
}

/// A git repository at `dir` on `m`'s machine whose `main` has one commit
/// per entry of `revisions`, oldest first, each setting `.murk` to it, made
/// with `git fast-import`; checked out at the newest.
fn history(m: &Machine, dir: &Path, revisions: &[Vec<u8>]) -> Result<(), String> {
    use std::io::Write;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    git_at(m, dir, &["init", "-q", "-b", "main"])?;
    let mut child = Command::new("git")
        .args(["fast-import", "--quiet"])
        .current_dir(dir)
        .env("HOME", &m.home)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    {
        let mut w = std::io::BufWriter::new(child.stdin.take().ok_or("no stdin")?);
        let io = |e: std::io::Error| e.to_string();
        for (i, bytes) in revisions.iter().enumerate() {
            write!(w, "commit refs/heads/main\nmark :{}\ncommitter t <t@example.com> {} +0000\ndata 1\nr\n", i + 1, 1_700_000_000 + i).map_err(io)?;
            if i > 0 {
                writeln!(w, "from :{i}").map_err(io)?;
            }
            write!(w, "M 100644 inline .murk\ndata {}\n", bytes.len()).map_err(io)?;
            w.write_all(bytes).map_err(io)?;
            w.write_all(b"\n").map_err(io)?;
        }
        w.flush().map_err(io)?;
    }
    if !child.wait().map_err(|e| e.to_string())?.success() {
        return Err("git fast-import failed".into());
    }
    git_at(m, dir, &["checkout", "-q", "-f", "main"])
}

/// Whether a load says the vault is read-only at a place that failed the
/// lineage check.
fn read_only(ran: &Ran) -> bool {
    ran.says("murk reads it read-only")
}

/// The modes that cannot ask the place decision, with their environment,
/// and whether they pass `--yes` to a revoke.
const CANNOT_ASK: [(&str, &[(&str, &str)]); 3] = [
    ("in agent context", &[("MURK_AGENT", "1")]),
    ("under MURK_STRICT", &[("MURK_STRICT", "1")]),
    ("without a terminal", &[]),
];

// ── rows ──

/// SPEC.md "One trust file for each vault id", the layouts: after the first
/// trust, a clone with `--separate-git-dir`, a linked worktree made with
/// `--relative-paths`, a submodule whose git dir is absorbed, and a `git mv`
/// of the vault: a load and a save there give the first-use notice, read
/// and write the one `pq-<vault id>.json`, and list the place.
///
/// Mutant: name the trust file by the pin's path hash again.
#[test]
fn row_pq_t_places_layouts() {
    check("PQ-T-places:layouts", |p| layouts(p, false));
}

/// The layouts with a removal: carol, removed before the change, stays
/// removed through every write at the new place (a stale linked worktree
/// never writes fewer facts), a stale fork listing her is refused there,
/// and a revoke at the last place is recorded in the same file.
///
/// Mutant: a load ignores the keys recorded as removed.
#[test]
fn row_pq_t_places_layouts_removed() {
    check("PQ-T-places:layouts-removed", |p| layouts(p, true));
}

fn layouts(p: &mut crate::common::rows::Probe, removal: bool) -> Result<(), String> {
    let (mut w, c) = team3()?;
    let bob = w.m("bob").clone();
    w.branch("bob", "stale")?;
    for i in 1..=3 {
        driver::add(&bob, &format!("F{i}"), "fork", None).need("bob saves on stale")?;
    }
    let stale = bob.vault();
    w.checkout("bob", "main")?;
    let alice = w.m("alice").clone();
    let id = id_of(&alice);
    if removal {
        driver::revoke(&alice, &c, &driver::Revoke::default()).need("alice revokes carol")?;
        w.commit_push("alice", "revoke carol")?;
        p.require(
            removed(&alice, &id, &c),
            "control: carol is recorded as removed",
        )?;
    }
    let root = w.root.path().to_path_buf();
    let origin = root.join("origin.git").display().to_string();

    p.reached();
    for layout in [
        "separate-git-dir",
        "relative-worktree",
        "absorbed",
        "git-mv",
    ] {
        let place = match layout {
            "separate-git-dir" => {
                let gd = root.join("sep-gitdir").display().to_string();
                git_at(
                    &alice,
                    &root,
                    &[
                        "clone",
                        "-q",
                        "--separate-git-dir",
                        &gd,
                        "-b",
                        "main",
                        &origin,
                        "sep",
                    ],
                )?;
                w.adopt(
                    "sep",
                    Machine {
                        dir: root.join("sep"),
                        ..alice.clone()
                    },
                )
            }
            "relative-worktree" => {
                // A linked worktree of a clone murk never ran in: every
                // worktree of one repository is one place, so the first use
                // is at the linked worktree.
                git_at(
                    &alice,
                    &root,
                    &["clone", "-q", "-b", "main", &origin, "relbase"],
                )?;
                let dir = root.join("rel").display().to_string();
                git_at(
                    &alice,
                    &root.join("relbase"),
                    &[
                        "worktree",
                        "add",
                        "-q",
                        "--relative-paths",
                        "-b",
                        "rel",
                        &dir,
                        "origin/main",
                    ],
                )?;
                w.adopt(
                    "rel",
                    Machine {
                        dir: root.join("rel"),
                        ..alice.clone()
                    },
                )
            }
            "absorbed" => {
                let sup = root.join("super");
                fs::create_dir_all(&sup).map_err(|e| e.to_string())?;
                git_at(&alice, &sup, &["init", "-q", "-b", "main"])?;
                git_at(
                    &alice,
                    &sup,
                    &["submodule", "add", "-q", "-b", "main", &origin, "sub"],
                )?;
                git_at(&alice, &sup, &["submodule", "absorbgitdirs"])?;
                w.adopt(
                    "absorbed",
                    Machine {
                        dir: sup.join("sub"),
                        ..alice.clone()
                    },
                )
            }
            _ => {
                git_at(&alice, &alice.dir, &["pull", "-q", "origin", "main"])?;
                fs::create_dir_all(alice.dir.join("moved")).map_err(|e| e.to_string())?;
                git_at(&alice, &alice.dir, &["mv", ".murk", "moved/.murk"])?;
                git_at(&alice, &alice.dir, &["commit", "-qm", "move the vault"])?;
                w.adopt(
                    "moved",
                    Machine {
                        dir: alice.dir.join("moved"),
                        ..alice.clone()
                    },
                )
            }
        };
        let n = places(&alice, &id).len();
        let load = driver::load(&place);
        p.target(
            load.ok && noticed(&load),
            format!(
                "{layout}: a load at the new place goes through with the first-use notice: {}",
                load.summary()
            ),
        );
        let save = driver::add(&place, &format!("L{}", layout.len()), "v", None);
        p.target(
            save.ok,
            format!(
                "{layout}: a save at the new place goes through: {}",
                save.summary()
            ),
        );
        p.target(
            pq_names(&alice) == vec![format!("pq-{id}.json")],
            format!(
                "{layout}: one trust file, pq-<vault id>.json, and no other: {:?}",
                pq_names(&alice)
            ),
        );
        p.target(
            places(&alice, &id).len() == n + 1,
            format!(
                "{layout}: the trust file lists the new place: {:?}",
                places(&alice, &id)
            ),
        );
        if layout != "relative-worktree" {
            commit_push_at(&place, "a save at the new place")?;
        }
        if removal {
            p.target(
                removed(&alice, &id, &c),
                format!("{layout}: the write kept carol's removal"),
            );
            let mine = place.vault();
            fs::write(place.dir.join(".murk"), &stale).map_err(|e| e.to_string())?;
            let before = trust_state(&alice);
            let ran = driver::load(&place);
            p.target(
                ran.refused() && ran.says("--re-add"),
                format!(
                    "{layout}: the stale fork listing carol is refused naming --re-add: {}",
                    ran.summary()
                ),
            );
            p.target(
                trust_state(&alice) == before,
                format!("{layout}: the refusal changed no trust file"),
            );
            fs::write(place.dir.join(".murk"), &mine).map_err(|e| e.to_string())?;
            if layout == "git-mv" {
                let b = w.key("bob").recipient_fp().to_string();
                let ran = driver::revoke(&place, &b, &driver::Revoke::default());
                p.target(ran.ok && removed(&alice, &id, &b) && pq_names(&alice).len() == 1, format!("{layout}: a revoke at the new place records bob's removal in the one trust file: {}", ran.summary()));
            }
        }
    }
    Ok(())
}

/// SPEC.md "One trust file for each vault id": a revoke in A, then a load
/// and a save in B of a revision that lists the key are refused with rule
/// 10's message, naming every place; the same with A stopped at each stop
/// point of rule 12 (the pending removal applies in B), and with A and B
/// swapped.
///
/// Mutant: a load ignores the keys recorded as removed.
#[test]
fn row_pq_t_places_cross_clone_revoke() {
    check("PQ-T-places:cross-clone-revoke", |p| {
        let runs: [(bool, Option<StopAt>); 6] = [
            (false, None),
            (true, None),
            (false, Some(StopAt::PendingRemoval)),
            (false, Some(StopAt::BeforeRename)),
            (false, Some(StopAt::Rename)),
            (false, Some(StopAt::PqJson)),
        ];
        let mut first = true;
        for (swapped, stop) in runs {
            let (mut w, c) = team3()?;
            w.clone_on("alice", "alice-b")?;
            let (x, y) = if swapped {
                ("alice-b", "alice")
            } else {
                ("alice", "alice-b")
            };
            driver::load(w.m("alice-b")).need("control: B loads the pushed vault")?;
            let what = format!(
                "a revoke in {x}{}",
                stop.map_or(String::new(), |s| format!(" stopped at {}", s.name()))
            );
            let ran = match stop {
                Some(s) => driver::revoke_stopped(w.m(x), &c, s),
                None => driver::revoke(w.m(x), &c, &driver::Revoke::default()),
            };
            p.require(
                ran.ok || ran.stopped(),
                format!("control: {what}: {}", ran.summary()),
            )?;
            let m = w.m(y).clone();
            let id = id_of(&m);
            p.require(
                Vault4::parse(&m.vault())?.recipient_fps().contains(&c),
                "control: the other clone's vault lists carol",
            )?;
            if first {
                p.reached();
                first = false;
            }
            let before = trust_state(&m);
            let load = driver::load(&m);
            p.target(
                load.refused() && load.says("recorded as removed") && load.says("at every place of the vault on this machine"),
                format!("after {what}, a load in {y} is refused with rule 10's message naming every place: {}", load.summary()),
            );
            let save = driver::add(&m, "NEW", "v", None);
            p.target(
                save.refused(),
                format!("after {what}, a save in {y} is refused: {}", save.summary()),
            );
            p.target(
                trust_state(&m) == before,
                format!("after {what}, the refusals in {y} changed no trust file"),
            );
            p.target(
                removed(&m, &id, &c),
                format!("after {what}, the one trust file holds carol's removal"),
            );
        }
        Ok(())
    });
}

/// SPEC.md "One trust file for each vault id": a revoke in A, then `murk
/// trust --re-add` in B (a new place, so at a terminal with the place
/// decision answered "same"): the key loads again in A and in B.
///
/// Mutant: `murk trust --re-add` lifts no removal.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_cross_clone_re_add() {
    not_applicable("PQ-T-places:cross-clone-re-add", "needs a pty");
}

#[cfg(unix)]
#[test]
fn row_pq_t_places_cross_clone_re_add() {
    check("PQ-T-places:cross-clone-re-add", |p| {
        let (mut w, c) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        driver::load(&b).need("control: B loads the pushed vault")?;
        let listing = b.vault();
        let a = w.m("alice").clone();
        driver::revoke(&a, &c, &driver::Revoke::default()).need("alice revokes carol in A")?;
        let id = id_of(&a);
        p.require(
            driver::load(&b).refused(),
            "control: B is refused after the revoke in A",
        )?;

        p.reached();
        // B is a new place whose records now refuse its vault, so the
        // re-add there needs the place decision (rule 7), at a terminal.
        let ran = tty(&b, &["trust", "--re-add", &c], &[], &["same", "y", "y"]);
        p.target(
            ran.ok,
            format!(
                "`murk trust --re-add carol` in B, answered as the same vault, goes through: {}",
                ran.summary()
            ),
        );
        p.target(
            !removed(&a, &id, &c),
            "carol is no longer recorded as removed for A and B",
        );
        let ran = driver::load(&b);
        p.target(
            ran.ok,
            format!("B loads the revision listing carol: {}", ran.summary()),
        );
        fs::write(a.dir.join(".murk"), &listing).map_err(|e| e.to_string())?;
        let ran = driver::load(&a);
        p.target(
            !ran.says("recorded as removed"),
            format!("A no longer refuses carol as removed: {}", ran.summary()),
        );
        Ok(())
    });
}

/// SPEC.md "One trust file for each vault id" and property 9: concurrent
/// writers in A and B both hold the vault id lock: with A's save paused
/// holding its locks, B's save waits for it, and the final file holds both
/// branches' marks.
///
/// Mutant: leave the vault id lock out of the lock set.
#[test]
fn row_pq_t_places_concurrent() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-places:concurrent",
            "needs test-hooks (the pause hooks)",
        );
        return;
    }
    check("PQ-T-places:concurrent", |p| {
        let (mut w, _) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        driver::load(&b).need("control: B loads")?;
        w.branch("alice-b", "feat")?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let pause = w.root.path().join("pause");
        fs::create_dir_all(&pause).map_err(|e| e.to_string())?;
        let pause_s = pause.display().to_string();
        let mut first = terminal::std_command(&a, &[("MURK_TEST_PAUSE_AFTER_LOCK", &pause_s)]);
        first
            .args(["add", "FROM_A"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut first = first.spawn().map_err(|e| e.to_string())?;
        {
            use std::io::Write;
            let _ = first.stdin.take().map(|mut s| s.write_all(b"a\n"));
        }
        let t = Instant::now();
        while !pause.join("paused").exists() {
            if t.elapsed() > Duration::from_secs(60) {
                let _ = first.kill();
                return Err("A's save never reached its pause".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut second = terminal::std_command(&b, &[]);
        second
            .args(["add", "FROM_B"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut second = second.spawn().map_err(|e| e.to_string())?;
        {
            use std::io::Write;
            let _ = second.stdin.take().map(|mut s| s.write_all(b"b\n"));
        }

        p.reached();
        std::thread::sleep(Duration::from_millis(1500));
        let waited = second.try_wait().map_err(|e| e.to_string())?.is_none();
        fs::write(pause.join("resume"), b"").map_err(|e| e.to_string())?;
        let a_ok = first.wait().map_err(|e| e.to_string())?.success();
        let b_ok = second.wait().map_err(|e| e.to_string())?.success();
        p.target(
            waited,
            "B's save waits while A's save holds the vault id lock",
        );
        p.target(a_ok && b_ok, "both saves go through, one after the other");
        let m = marks(&a, &id);
        p.target(
            m.contains_key("main") && m.contains_key("feat"),
            format!("the final trust file holds the marks of both writers: {m:?}"),
        );
        Ok(())
    });
}

/// SPEC.md "One trust file for each vault id", marks: B on a branch A
/// marked, below the mark, is refused as rolled back; at the mark with
/// another vault, as a fork. B on a branch with no mark and on a detached
/// HEAD, listing no removed key, loads.
///
/// Mutant: name the trust file by the pin's path hash again.
#[test]
fn row_pq_t_places_marks() {
    check("PQ-T-places:marks", |p| marks_row(p, false));
}

/// The marks with a removal: B on a branch with no mark and on a detached
/// HEAD, listing carol, removed in A, is refused.
#[test]
fn row_pq_t_places_marks_removed() {
    check("PQ-T-places:marks-removed", |p| marks_row(p, true));
}

fn marks_row(p: &mut crate::common::rows::Probe, removal: bool) -> Result<(), String> {
    let (mut w, c) = team3()?;
    let b = w.clone_on("alice", "alice-b")?;
    // B never loads before the decisive step: a fresh place.
    let old = b.vault();
    let a = w.m("alice").clone();
    for i in 1..=2 {
        driver::add(&a, &format!("A{i}"), "a", None).need("A saves")?;
    }
    let id = id_of(&a);
    // bob's fork at A's mark, signed by a trusted member.
    let bob = w.m("bob").clone();
    for i in 1..=2 {
        driver::add(&bob, &format!("B{i}"), "b", None).need("bob saves")?;
    }
    let fork = bob.vault();
    p.require(
        Vault4::parse(&fork)?.generation() == Vault4::parse(&a.vault())?.generation(),
        "control: bob's fork is at A's mark",
    )?;
    if removal {
        let at = Vault4::parse(&a.vault())?.generation();
        plant_removal(&a, &id, &c, at)?;
        p.require(removed(&a, &id, &c), "control: carol is removed")?;
    }

    p.reached();
    if !removal {
        let ran = driver::load(&b);
        p.target(
            ran.refused() && ran.says("rolled back"),
            format!(
                "B on main below A's mark is refused as rolled back: {}",
                ran.summary()
            ),
        );
        fs::write(b.dir.join(".murk"), &fork).map_err(|e| e.to_string())?;
        let ran = driver::load(&b);
        p.target(
            ran.refused() && ran.says("fork"),
            format!(
                "B on main at A's mark with another vault is refused as a fork: {}",
                ran.summary()
            ),
        );
        fs::write(b.dir.join(".murk"), &old).map_err(|e| e.to_string())?;
    }
    git_at(&b, &b.dir, &["checkout", "-q", "-b", "other"])?;
    let ran = driver::load(&b);
    let listing = if removal {
        "listing carol, removed in A, "
    } else {
        ""
    };
    let fine = |r: &Ran| {
        if removal {
            r.refused() && r.says("recorded as removed")
        } else {
            r.ok
        }
    };
    p.target(
        fine(&ran),
        format!(
            "B on a branch with no mark {listing}{}: {}",
            if removal { "is refused" } else { "loads" },
            ran.summary()
        ),
    );
    git_at(&b, &b.dir, &["checkout", "-q", "--detach"])?;
    let ran = driver::load(&b);
    p.target(
        fine(&ran),
        format!(
            "B on a detached HEAD {listing}{}: {}",
            if removal { "is refused" } else { "loads" },
            ran.summary()
        ),
    );
    Ok(())
}

/// SPEC.md T1: a separate vault with A's id and no shared history, ahead of
/// every mark, at B: it loads read-only with the notice and records
/// nothing; a save there needs the place decision: in agent context, under
/// `MURK_STRICT`, without a terminal and with `--yes` it is refused, and
/// answering "different" refuses; each time the trust file is byte for
/// byte unchanged. Answering "same" lists B and the save goes through.
///
/// Mutant: skip the lineage check (a new place is written as a known one).
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_t1() {
    not_applicable("PQ-T-places:t1", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_t1() {
    check("PQ-T-places:t1", |p| {
        let (mut w, _) = team3()?;
        let sep = separate_vault(&w, "alice", 5, "alice", None)?;
        let b = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let before = trust_state(&a);

        p.reached();
        let ran = driver::load(&b);
        p.target(
            ran.ok && noticed(&ran) && ran.says("read-only"),
            format!(
                "the separate vault loads read-only with the notice: {}",
                ran.summary()
            ),
        );
        p.target(
            trust_state(&a) == before,
            "the read-only load recorded nothing",
        );
        for (mode, env) in CANNOT_ASK {
            let ran = plain(&b, &["add", "NEW"], env);
            p.target(
                ran.refused() && ran.says("Run murk at a terminal"),
                format!(
                    "a save {mode} is refused naming the place decision: {}",
                    ran.summary()
                ),
            );
            p.target(
                trust_state(&a) == before,
                format!("the refusal {mode} left the trust file unchanged"),
            );
        }
        let ran = tty(&b, &["trust", "--yes"], &[], &[]);
        p.target(
            ran.refused() && ran.says("Run murk at a terminal"),
            format!("`murk trust --yes` is refused: {}", ran.summary()),
        );
        p.target(
            trust_state(&a) == before,
            "the refusal with --yes left the trust file unchanged",
        );
        let ran = tty(&b, &["add", "NEW"], &[], &["v", "different"]);
        p.target(
            asked(&ran) && ran.refused() && ran.says("is a separate vault"),
            format!("answering \"different\" refuses: {}", ran.summary()),
        );
        p.target(
            trust_state(&a) == before,
            "\"different\" left the trust file byte for byte unchanged",
        );
        let ran = tty(&b, &["add", "NEW"], &[], &["v", "same"]);
        p.target(
            ran.ok,
            format!(
                "answering \"same\" lets the save go through: {}",
                ran.summary()
            ),
        );
        p.target(
            places(&a, &id).iter().any(|(_, path)| path == ".murk") && places(&a, &id).len() >= 2,
            "\"same\" listed B",
        );
        Ok(())
    });
}

/// SPEC.md T2: a separate vault signed by a member the records do not trust
/// (dave): `murk trust` at B asks the place decision before its review, and
/// "different" records nothing.
///
/// Mutant: skip the lineage check (a new place is written as a known one).
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_t2() {
    not_applicable("PQ-T-places:t2", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_t2() {
    check("PQ-T-places:t2", |p| {
        let (mut w, _) = team3()?;
        w.person("dave")?;
        let sep = separate_vault(&w, "alice", 5, "dave", Some("dave"))?;
        let b = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let a = w.m("alice").clone();
        let before = trust_state(&a);

        p.reached();
        let ran = driver::load(&b);
        p.target(
            ran.refused() && ran.says("Run murk at a terminal"),
            format!(
                "a load of the vault signed by dave needs the place decision: {}",
                ran.summary()
            ),
        );
        let ran = tty(&b, &["trust"], &[], &["different"]);
        p.target(
            asked(&ran),
            format!(
                "`murk trust` at B asks the place decision: {}",
                ran.summary()
            ),
        );
        let pos = |t: &str| ran.stdout.to_lowercase().find(t);
        p.target(
            pos("[same/different]").is_some()
                && pos("trust this vault")
                    .is_none_or(|r| pos("[same/different]").is_some_and(|q| q < r)),
            "the place decision comes before the review",
        );
        p.target(
            ran.refused() && trust_state(&a) == before,
            "\"different\" records nothing",
        );
        Ok(())
    });
}

/// SPEC.md T3: A saves (never pushed) and is deleted; a fresh clone B is
/// behind the mark: refused as rolled back; in agent context the refusal
/// writes nothing; the place decision shows A as missing, "same" lists B,
/// and the ordinary `murk trust` review at B accepts the vault, lowers the
/// branch's mark and names A.
///
/// Mutant: skip the lineage check (a new place is written as a known one).
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_t3() {
    not_applicable("PQ-T-places:t3", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_t3() {
    check("PQ-T-places:t3", |p| {
        let (mut w, _) = team3()?;
        let a = w.m("alice").clone();
        driver::add(&a, "UNPUSHED", "a", None).need("A saves")?;
        let id = id_of(&a);
        let mark = marks(&a, &id).get("main").copied().unwrap_or_default();
        fs::remove_dir_all(&a.dir).map_err(|e| e.to_string())?;
        let b = w.clone_on("alice", "alice-b")?;
        let before = trust_state(&a);

        p.reached();
        let ran = plain(&b, &["export", "--json"], &[("MURK_AGENT", "1")]);
        p.target(
            ran.refused() && ran.says("rolled back"),
            format!(
                "B is refused as rolled back in agent context: {}",
                ran.summary()
            ),
        );
        p.target(
            trust_state(&a) == before,
            "the refusal in agent context wrote nothing",
        );
        let ran = tty(&b, &["export", "--json"], &[], &["same"]);
        p.target(
            asked(&ran) && ran.says("(missing)"),
            format!("the place decision shows A as missing: {}", ran.summary()),
        );
        p.target(
            ran.refused() && ran.says("rolled back"),
            "after \"same\" the refusal stands with its way forward",
        );
        p.target(
            places(&a, &id)
                .iter()
                .any(|(r, _)| r.as_deref().is_some_and(|r| r.contains("alice-b"))),
            "\"same\" listed B",
        );
        let ran = driver::trust_interactive(&b, false);
        p.target(
            ran.ok && ran.says("at every place on this machine"),
            format!(
                "the `murk trust` review at B accepts and names A: {}",
                ran.summary()
            ),
        );
        let now = marks(&a, &id).get("main").copied().unwrap_or_default();
        p.target(
            now < mark,
            format!("the branch's shared mark is lowered ({mark} → {now})"),
        );
        Ok(())
    });
}

/// SPEC.md, the separate-vault way forward: after "different", `murk init
/// --pq --from-copy` at B writes it under a new id with every value it
/// opens; the values read back the same, a new trust file and witness
/// exist, and A's trust file is byte for byte unchanged. It is refused in
/// agent context, under `MURK_STRICT` and with `--yes`, and when the key
/// cannot open an audience (naming it); its review says what is not
/// carried. A stop at `witness`, inside the trust file's replace, at
/// `before-rename`, `rename` and `pin` leaves B unchanged or the new vault
/// complete, and A's file unchanged.
///
/// Mutant: compare nothing before the copy's rename (write the new vault
/// whatever the file holds).
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_from_copy() {
    not_applicable("PQ-T-places:from-copy", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_from_copy() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-T-places:from-copy", "needs test-hooks (the stop hook)");
        return;
    }
    check("PQ-T-places:from-copy", |p| {
        let (mut w, _) = team3()?;
        let sep = separate_vault(&w, "alice", 5, "alice", None)?;
        let b = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let a_file = driver::pq_file_of(&a, &id).ok_or("no trust file")?;
        let a_bytes = fs::read(&a_file).map_err(|e| e.to_string())?;
        let ran = tty(&b, &["add", "NEW"], &[], &["v", "different"]);
        p.require(ran.refused(), "control: \"different\" refuses")?;
        let original = b.vault();

        p.reached();
        for (mode, env) in [
            ("in agent context", &[("MURK_AGENT", "1")][..]),
            ("under MURK_STRICT", &[("MURK_STRICT", "1")][..]),
        ] {
            let ran = tty(&b, &["init", "--pq", "--from-copy"], env, &["y"]);
            p.target(
                ran.refused() && b.vault() == original,
                format!("--from-copy {mode} is refused: {}", ran.summary()),
            );
        }
        let ran = tty(&b, &["init", "--pq", "--from-copy", "--yes"], &[], &["y"]);
        p.target(
            ran.refused() && b.vault() == original,
            format!("--from-copy with --yes is refused: {}", ran.summary()),
        );
        for at in [
            "witness",
            "trust.tmp-written",
            "before-rename",
            "rename",
            "pin",
        ] {
            let ran = tty(
                &b,
                &["init", "--pq", "--from-copy"],
                &[(driver::STOP_VAR, at)],
                &["y"],
            );
            let now = b.vault();
            let complete = Vault4::parse(&now).is_ok_and(|v| v.vault_id() != sep.vault_id());
            p.target(
                ran.stopped() && (now == original || complete),
                format!(
                    "a stop at {} leaves B unchanged or the new vault complete",
                    at
                ),
            );
            p.target(
                fs::read(&a_file).ok().as_deref() == Some(a_bytes.as_slice()),
                format!("a stop at {} leaves A's trust file unchanged", at),
            );
            fs::write(b.dir.join(".murk"), &original).map_err(|e| e.to_string())?;
        }
        let ran = tty(&b, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.ok && ran.says("not carried"),
            format!(
                "--from-copy reviews B and says what is not carried: {}",
                ran.summary()
            ),
        );
        let new_id = id_of(&b);
        p.target(new_id != id && !new_id.is_empty(), "B has a new vault id");
        let values = driver::load(&b).values();
        p.target(
            values.get("OTHER").map(String::as_str) == Some("separate"),
            format!("the values read back the same under the new id: {values:?}"),
        );
        p.target(
            driver::pq_file_of(&a, &new_id).is_some_and(|f| f.exists())
                && driver::witness_file_of(&a, &new_id).is_some_and(|f| f.exists()),
            "a trust file and a witness exist for the new id",
        );
        p.target(
            fs::read(&a_file).ok().as_deref() == Some(a_bytes.as_slice()),
            "A's trust file is byte for byte unchanged",
        );

        // A key that cannot open an audience.
        let mut b2 = Build::new(&[w.key("alice"), w.key("bob")])
            .group("ops", &[w.key("bob")])
            .grouped("ops", "K", "v");
        b2.vault_id = sep.vault_id().ok_or("id")?;
        let bytes = b2.file(&w.key("bob")).bytes();
        let c = repo_with(&mut w, "alice", "sep2", &bytes)?;
        let ran = tty(&c, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.refused() && ran.says("group ops"),
            format!(
                "--from-copy refuses when the key cannot open group ops, naming it: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md `--from-copy` and the old records: a copy holding a live agent
/// grant gets a new vault without it, the review lists it, and A's trust
/// file is byte for byte unchanged; a 3.x copy is refused; `--from-copy` in
/// the old id's loss state is refused; the published `bindings` hold only
/// the operator's entry and the pairs the review confirmed.
///
/// Mutant: refuse nothing in the old id's loss state.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_from_copy_records() {
    not_applicable("PQ-T-places:from-copy-records", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_from_copy_records() {
    check("PQ-T-places:from-copy-records", |p| {
        let (mut w, _) = team3()?;
        let listing = w.m("alice").vault();
        let a = w.m("alice").clone();
        let id = id_of(&a);
        w.person("agent")?;
        let mut g = Build::new(&[w.key("alice"), w.key("bob")])
            .shared("S", "v")
            .grant("ci", &w.key("agent"), &["S"], &w.key("alice"));
        g.vault_id = Vault4::parse(&listing)?.vault_id().ok_or("id")?;
        g.generation = 50;
        let bytes = g.file(&w.key("bob")).bytes();
        let gm = repo_with(&mut w, "alice", "granted", &bytes)?;
        let before = trust_state(&a);

        p.reached();
        let ran = tty(&gm, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.ok && ran.says("agent grant ci"),
            format!(
                "the review lists the grant the copy drops: {}",
                ran.summary()
            ),
        );
        let new = Vault4::parse(&gm.vault())?;
        p.target(new.recipients().len() == 2, "the new vault has no grant");
        let mut own: Vec<String> = [w.key("alice"), w.key("bob")]
            .iter()
            .map(|k| k.recipient_fp().to_string())
            .collect();
        own.sort();
        p.target(
            new.bindings().into_keys().collect::<Vec<_>>() == own,
            "the bindings hold the operator's entry and the signer's pair the review confirmed, nothing else",
        );
        p.target(
            trust_state(&a).get(&format!("pq-{id}.json")) == before.get(&format!("pq-{id}.json")),
            "A's trust file is byte for byte unchanged",
        );

        // A 3.x copy.
        let legacy = repo_with(&mut w, "alice", "legacy", b"{\"version\":\"2.0\"}")?;
        let ran = tty(&legacy, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.refused() && ran.says("not a post-quantum vault"),
            format!("a 3.x copy is refused: {}", ran.summary()),
        );

        // The old id's loss state.
        let lost = repo_with(&mut w, "alice", "lost", &listing)?;
        let file = driver::pq_file_of(&a, &id).ok_or("no file")?;
        fs::remove_file(&file).map_err(|e| e.to_string())?;
        let ran = tty(&lost, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.refused() && ran.says("missing or cannot be read") && lost.vault() == listing,
            format!(
                "--from-copy in the old id's loss state is refused: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// `--from-copy --re-add` takes a full recipient fingerprint or a public key,
/// never a name (SPEC.md `--from-copy` and the old records, removals): the
/// names in the copy are its signer's word. carol's machine recorded her
/// removal and the copy lists her, so `--re-add carol` is refused, naming
/// what it takes, and writes nothing: the copy file and the trust files are
/// as they were.
///
/// Mutant: resolve the argument through the names in the copy first.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_from_copy_readd_key_only() {
    not_applicable("PQ-T-places:from-copy-readd-key-only", "needs a pty");
}

// Its decisive step answers on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_from_copy_readd_key_only() {
    check("PQ-T-places:from-copy-readd-key-only", |p| {
        let (mut w, c) = team3()?;
        let listing = w.m("alice").vault();
        let a = w.m("alice").clone();
        let id = id_of(&a);
        plant_removal(&a, &id, &c, Vault4::parse(&listing)?.generation())?;
        let b = repo_with(&mut w, "alice", "stale", &listing)?;
        let before = trust_state(&a);

        p.reached();
        let ran = tty(
            &b,
            &["init", "--pq", "--from-copy", "--re-add", "carol"],
            &[],
            &["y"],
        );
        p.target(
            ran.refused() && ran.says("takes no name") && ran.says("fingerprint"),
            format!(
                "`--re-add carol`, a name, is refused naming what it takes: {}",
                ran.summary()
            ),
        );
        p.target(
            trust_state(&a) == before && b.vault() == listing,
            "the refusal wrote nothing: the copy and the trust files are as they were",
        );
        Ok(())
    });
}

/// The other half: with `--re-add` of carol's full fingerprint the review
/// prints the name the copy gives the key beside the key it keeps, so the
/// person sees what the copy calls it.
///
/// Mutant: print the key without the name the copy gives it.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_from_copy_readd_named() {
    not_applicable("PQ-T-places:from-copy-readd-named", "needs a pty");
}

// Its decisive step answers on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_from_copy_readd_named() {
    check("PQ-T-places:from-copy-readd-named", |p| {
        let (mut w, c) = team3()?;
        let listing = w.m("alice").vault();
        let a = w.m("alice").clone();
        let id = id_of(&a);
        plant_removal(&a, &id, &c, Vault4::parse(&listing)?.generation())?;
        let b = repo_with(&mut w, "alice", "stale", &listing)?;

        p.reached();
        let ran = tty(
            &b,
            &["init", "--pq", "--from-copy", "--re-add", &c],
            &[],
            &["y"],
        );
        p.target(
            ran.ok && ran.says(&format!("{c} (the copy names it \"carol\")")),
            format!(
                "the review shows the name the copy gives the key beside it: {}",
                ran.summary()
            ),
        );
        p.target(
            Vault4::parse(&b.vault())?.recipient_fps().contains(&c),
            "the new vault lists carol",
        );
        Ok(())
    });
}

/// SPEC.md `--from-copy` and the old records, removals: a stale copy
/// listing a key this machine removed is refused, and with `--re-add K` the
/// review shows K and the new vault lists it.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_from_copy_removed() {
    not_applicable("PQ-T-places:from-copy-removed", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_from_copy_removed() {
    check("PQ-T-places:from-copy-removed", |p| {
        let (mut w, c) = team3()?;
        let listing = w.m("alice").vault();
        let a = w.m("alice").clone();
        let id = id_of(&a);
        plant_removal(&a, &id, &c, Vault4::parse(&listing)?.generation())?;
        let b = repo_with(&mut w, "alice", "stale", &listing)?;
        let before = trust_state(&a);

        p.reached();
        let ran = tty(&b, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.refused() && ran.says("A copy does not lift a removal"),
            format!("a stale copy listing carol is refused: {}", ran.summary()),
        );
        p.target(trust_state(&a) == before, "the refusal wrote nothing");
        let ran = tty(
            &b,
            &["init", "--pq", "--from-copy", "--re-add", &c],
            &[],
            &["y"],
        );
        p.target(
            ran.ok && ran.says("--re-add keeps it"),
            format!(
                "with --re-add carol the review shows carol: {}",
                ran.summary()
            ),
        );
        p.target(
            Vault4::parse(&b.vault())?.recipient_fps().contains(&c),
            "the new vault lists carol",
        );
        // A removal still pending (a save stopped before it completed it)
        // counts as committed.
        let carol_listing = Vault4::parse(&listing)?;
        plant(&a, &id, |v| {
            if let Some(r) = v["removed"].as_array_mut() {
                r.retain(|x| x["key"].as_str() != Some(&c));
            }
            if let Some(pend) = v["pending_removals"].as_array_mut() {
                pend.push(serde_json::json!({
                    "key": c, "generation": carol_listing.generation() + 1, "path": "/elsewhere/.murk"
                }));
            }
        })?;
        let pending_copy = repo_with(&mut w, "alice", "pending", &listing)?;
        let ran = tty(&pending_copy, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.refused() && ran.says("A copy does not lift a removal"),
            format!(
                "a copy listing a key whose removal is pending is refused: {}",
                ran.summary()
            ),
        );
        // A copy signed by a removed key (bob), which lists him: refused
        // the same way.
        let b_fp = w.key("bob").recipient_fp().to_string();
        plant_removal(&a, &id, &b_fp, Vault4::parse(&listing)?.generation())?;
        let mut signed = Build::new(&[w.key("alice"), w.key("bob")]).shared("S", "v");
        signed.vault_id = Vault4::parse(&listing)?.vault_id().ok_or("id")?;
        signed.generation = 40;
        let bytes = signed.file(&w.key("bob")).bytes();
        let by_bob = repo_with(&mut w, "alice", "by-bob", &bytes)?;
        let before = trust_state(&a);
        let ran = tty(&by_bob, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.refused() && ran.says("A copy does not lift a removal") && by_bob.vault() == bytes,
            format!(
                "a copy signed by bob, removed, is refused: {}",
                ran.summary()
            ),
        );
        p.target(trust_state(&a) == before, "the refusal wrote nothing");
        Ok(())
    });
}

/// SPEC.md: a clone that passes the lineage check (a fresh clone of a
/// pushed history) loads and saves at once with the notice and no question;
/// the notice is the same in agent context, under `MURK_STRICT` and with
/// `--yes`; a plain load does not rewrite the file; a load under
/// `MURK_TRUSTED_SIGNERS` gives the notice and records nothing; the first
/// write adds the place once.
///
/// Mutant: never list a new place.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_first_use() {
    not_applicable("PQ-T-places:first-use", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_first_use() {
    check("PQ-T-places:first-use", |p| {
        let (mut w, _) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let before = trust_state(&a);

        p.reached();
        let mut texts = Vec::new();
        for (mode, env) in [
            ("interactive", &[][..]),
            ("in agent context", &[("MURK_AGENT", "1")][..]),
            ("under MURK_STRICT", &[("MURK_STRICT", "1")][..]),
        ] {
            let ran = tty(&b, &["export", "--json"], env, &[]);
            p.target(
                ran.ok && noticed(&ran) && !asked(&ran),
                format!(
                    "a load {mode} goes through with the notice and no question: {}",
                    ran.summary()
                ),
            );
            texts.push(
                ran.stdout
                    .lines()
                    .find(|l| l.contains("is a new place"))
                    .map(str::to_string),
            );
        }
        p.target(
            texts.windows(2).all(|t| t[0] == t[1]),
            "the notice is the same in every mode",
        );
        p.target(
            trust_state(&a) == before,
            "a plain load does not rewrite the trust file",
        );
        let pair = w.key("alice").pair_entry();
        let ran = driver::load_trusting(&b, &[pair]);
        p.target(
            noticed(&ran) && trust_state(&a) == before,
            format!(
                "a load under MURK_TRUSTED_SIGNERS gives the notice and records nothing: {}",
                ran.summary()
            ),
        );
        let ran = driver::add(&b, "NEW", "v", None);
        p.target(ran.ok, format!("a save goes through: {}", ran.summary()));
        let n = places(&a, &id).len();
        driver::add(&b, "NEW2", "v", None).need("a second save")?;
        p.target(
            n == 2 && places(&a, &id).len() == 2,
            format!("the first write adds the place once: {:?}", places(&a, &id)),
        );
        Ok(())
    });
}

/// SPEC.md: `murk trust` and `circle authorize` name the other places in
/// their review and output.
///
/// Mutant: leave the other places out of `murk trust`'s and `circle
/// authorize`'s output.
#[test]
fn row_pq_t_places_names_places() {
    check("PQ-T-places:names-places", |p| {
        let (mut w, _) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        driver::add(&b, "NEW", "v", None).need("B saves, listing its place")?;
        let a = w.m("alice").clone();
        w.machine("dave", "dave")?;
        let bundle = w.bundle_of("dave")?;

        p.reached();
        let ran = driver::trust(&a);
        p.target(
            ran.says("at every place on this machine") && ran.says("alice-b"),
            format!("`murk trust` names B: {}", ran.summary()),
        );
        let ran = driver::authorize(&b, &bundle, "dave", &driver::Confirm::Yes);
        p.target(
            ran.ok
                && ran.says("at every place on this machine")
                && ran.says("alice")
                && !ran.says("alice-b"),
            format!("`circle authorize` names A: {}", ran.summary()),
        );
        Ok(())
    });
}

/// SPEC.md: rule 10's refusal and `murk trust --re-add` name the other
/// places.
#[test]
fn row_pq_t_places_names_places_removed() {
    check("PQ-T-places:names-places-removed", |p| {
        let (mut w, c) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        driver::add(&b, "NEW", "v", None).need("B saves, listing its place")?;
        let listing = b.vault();
        let a = w.m("alice").clone();
        let id = id_of(&a);
        plant_removal(&a, &id, &c, Vault4::parse(&listing)?.generation())?;

        p.reached();
        let ran = driver::load(&b);
        let sep = std::path::MAIN_SEPARATOR;
        p.target(
            ran.refused()
                && ran.says("at every place of the vault on this machine")
                && ran.says(&format!("alice{sep}"))
                && ran.says(&format!("alice-b{sep}")),
            format!("rule 10's refusal names the places: {}", ran.summary()),
        );
        fs::write(b.dir.join(".murk"), &listing).map_err(|e| e.to_string())?;
        let ran = driver::trust_re_add(&b, &c);
        p.target(
            ran.ok && ran.says("at every place on this machine"),
            format!("`murk trust --re-add` names A: {}", ran.summary()),
        );
        Ok(())
    });
}

/// SPEC.md: the witness. A crash at each stop point of a first trust
/// (`witness`, the witness's own replace points, and the trust file's
/// replace) leaves the machine fresh, or refused with the loss message,
/// never a load from empty records: while the witness exists without a
/// trust file, even a load under `MURK_TRUSTED_SIGNERS` (which a fresh
/// machine allows) is refused. `murk trust` then makes the first trust
/// decision.
///
/// Mutant: leave the witness out of the loss rule.
#[test]
fn row_pq_t_places_witness() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-T-places:witness", "needs test-hooks (the stop hook)");
        return;
    }
    check("PQ-T-places:witness", |p| {
        let w = World::team(&["alice", "bob"])?;
        let bob = w.m("bob").clone();
        let pair = w.key("alice").pair_entry();
        let mut first = true;
        for at in [
            "witness.tmp-written",
            "witness.renamed",
            "witness",
            "trust.tmp-written",
            "trust.renamed",
        ] {
            w.wipe_trust("bob")?;
            let ran = driver::murk_env(&bob, &["trust", "--yes"], &[(driver::STOP_VAR, at)]);
            p.require(
                ran.stopped(),
                format!("control: the first trust stops at {at}: {}", ran.summary()),
            )?;
            let id = id_of(&bob);
            let witness = driver::witness_file_of(&bob, &id).is_some_and(|f| f.exists());
            let trust = driver::pq_file_of(&bob, &id).is_some_and(|f| f.exists());
            if first {
                p.reached();
                first = false;
            }
            let load = driver::load_trusting(&bob, std::slice::from_ref(&pair));
            if witness && !trust {
                p.target(
                    load.refused() && load.says("are gone"),
                    format!("after a stop at {at}, the witness without a trust file refuses a load with the loss message: {}", load.summary()),
                );
            } else {
                p.target(
                    load.ok,
                    format!(
                        "after a stop at {at}, the machine is fresh or holds its records: {}",
                        load.summary()
                    ),
                );
            }
            let ran = driver::trust(&bob);
            p.target(
                ran.ok,
                format!(
                    "after a stop at {at}, `murk trust` makes the first trust decision: {}",
                    ran.summary()
                ),
            );
            p.target(
                driver::load(&bob).ok,
                format!("after a stop at {at} and `murk trust`, the vault loads"),
            );
        }
        Ok(())
    });
}

/// Property 9: two vault ids never wait on each other's id lock: with a
/// writer of one vault paused holding its locks, a writer of another vault
/// id on the same machine goes through.
///
/// Mutant: one lock for every vault id.
#[test]
fn row_pq_p9_id_lock() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-P9-trust-records:id-lock",
            "needs test-hooks (the pause hooks)",
        );
        return;
    }
    check("PQ-P9-trust-records:id-lock", |p| {
        let (mut w, _) = team3()?;
        let sep = Build::new(&[w.key("alice")])
            .shared("S", "v")
            .file(&w.key("alice"));
        let other = repo_with(&mut w, "alice", "other", &sep.bytes())?;
        let ran = driver::trust(&other);
        p.require(
            ran.ok,
            format!("control: alice trusts the other vault: {}", ran.summary()),
        )?;
        let a = w.m("alice").clone();
        let pause = w.root.path().join("pause");
        fs::create_dir_all(&pause).map_err(|e| e.to_string())?;
        let pause_s = pause.display().to_string();
        let mut first = terminal::std_command(&a, &[("MURK_TEST_PAUSE_AFTER_LOCK", &pause_s)]);
        first
            .args(["add", "FROM_A"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut first = first.spawn().map_err(|e| e.to_string())?;
        {
            use std::io::Write;
            let _ = first.stdin.take().map(|mut s| s.write_all(b"a\n"));
        }
        let t = Instant::now();
        while !pause.join("paused").exists() {
            if t.elapsed() > Duration::from_secs(60) {
                let _ = first.kill();
                return Err("the first save never reached its pause".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        p.reached();
        let start = Instant::now();
        let ran = driver::add(&other, "X", "v", None);
        let quick = start.elapsed() < Duration::from_secs(20);
        fs::write(pause.join("resume"), b"").map_err(|e| e.to_string())?;
        let _ = first.wait();
        p.target(
            ran.ok && quick,
            format!(
                "a writer of another vault id goes through while the first holds its locks: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, the limit of the lineage check: a place listed and then
/// diverged (B's branch rewritten with another vault of the same members
/// and id) is judged as the same vault: it loads at B with no notice, its
/// mark holds at A (A's own older vault is now rolled back), and `murk
/// trust` at A names B.
///
/// Mutant: judge a listed place again by its working file.
#[test]
fn row_pq_t_places_diverged() {
    check("PQ-T-places:diverged", |p| {
        let (mut w, _) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        driver::add(&b, "NEW", "v", None).need("B saves, listing its place")?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let other = separate_vault(&w, "alice-b", 5, "alice", None)?;
        fs::write(b.dir.join(".murk"), other.bytes()).map_err(|e| e.to_string())?;
        git_at(
            &b,
            &b.dir,
            &["commit", "-qam", "another vault of the same members"],
        )?;

        p.reached();
        let ran = driver::load(&b);
        p.target(
            ran.ok && !noticed(&ran),
            format!(
                "the diverged vault loads at B as the same vault, with no notice: {}",
                ran.summary()
            ),
        );
        let mark = marks(&a, &id).get("main").copied().unwrap_or_default();
        p.target(
            mark == other.generation(),
            format!(
                "B's load moved main's mark to {} (now {mark})",
                other.generation()
            ),
        );
        let ran = driver::load(&a);
        p.target(
            ran.refused() && ran.says("rolled back"),
            format!("the mark holds at A: {}", ran.summary()),
        );
        let ran = driver::trust(&a);
        p.target(
            ran.says("at every place on this machine") && ran.says("alice-b"),
            format!("`murk trust` at A names B: {}", ran.summary()),
        );
        Ok(())
    });
}

/// SPEC.md, marks by name, outside git: a copy at B outside git is judged
/// against the highest mark over every place (refused as rolled back, which
/// at a new place needs the place decision), and after "same", `murk trust`
/// there lowers the mark for every place, naming A.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_marks_outside_git() {
    not_applicable("PQ-T-places:marks-outside-git", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_marks_outside_git() {
    check("PQ-T-places:marks-outside-git", |p| {
        let (mut w, _) = team3()?;
        let a = w.m("alice").clone();
        let old = a.vault();
        for i in 1..=2 {
            driver::add(&a, &format!("A{i}"), "a", None).need("A saves")?;
        }
        let id = id_of(&a);
        let high = records(&a, &id)
            .and_then(|r| r["generation"].as_u64())
            .unwrap_or_default();
        let dir = w.root.path().join("plain");
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(dir.join(".murk"), &old).map_err(|e| e.to_string())?;
        let b = w.adopt("plain", Machine { dir, ..a.clone() });

        p.reached();
        let ran = driver::load(&b);
        p.target(
            ran.refused() && ran.says("rolled back") && ran.says("Run murk at a terminal"),
            format!(
                "the copy outside git is judged against the highest mark: {}",
                ran.summary()
            ),
        );
        let ran = tty(&b, &["export", "--json"], &[], &["same"]);
        p.target(
            asked(&ran) && ran.refused() && ran.says("rolled back"),
            format!("after \"same\" the refusal stands: {}", ran.summary()),
        );
        p.target(
            places(&a, &id).iter().any(|(r, _)| r.is_none()),
            "\"same\" listed the place outside git",
        );
        let ran = driver::trust_interactive(&b, false);
        p.target(
            ran.ok && ran.says("at every place on this machine"),
            format!(
                "`murk trust` outside git accepts, naming A: {}",
                ran.summary()
            ),
        );
        let now = records(&a, &id)
            .and_then(|r| r["generation"].as_u64())
            .unwrap_or_default();
        p.target(
            now < high,
            format!("the mark is lowered for every place ({high} → {now})"),
        );
        Ok(())
    });
}

/// SPEC.md, loss at a place without a marker: with the witness and the
/// trust file deleted, a place with the marker (A) refuses with the loss
/// message, and a place without one (B, a clone murk never ran in) is
/// fresh; its first trust starts new records for every place, and A loads
/// again.
///
/// Mutant: let a marker with no trust file count as a fresh machine.
#[test]
fn row_pq_t_places_loss_no_marker() {
    check("PQ-T-places:loss-no-marker", |p| {
        let (mut w, _) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        for f in [
            driver::pq_file_of(&a, &id),
            driver::witness_file_of(&a, &id),
        ]
        .into_iter()
        .flatten()
        {
            fs::remove_file(f).map_err(|e| e.to_string())?;
        }

        p.reached();
        let ran = driver::load(&a);
        p.target(
            ran.refused() && ran.says("are gone"),
            format!(
                "A, with the marker, refuses with the loss message: {}",
                ran.summary()
            ),
        );
        let ran = driver::load(&b);
        p.target(
            !ran.says("are gone"),
            format!("B, without a marker, is fresh: {}", ran.summary()),
        );
        let ran = driver::trust(&b);
        p.target(
            ran.ok,
            format!("B's first trust goes through: {}", ran.summary()),
        );
        let ran = driver::load(&a);
        p.target(
            ran.ok,
            format!("the new records serve A too: {}", ran.summary()),
        );
        Ok(())
    });
}

/// The vault `bytes`' generation-1 copy, distinct per `i`, that is not a
/// 4.0 vault: a revision the lineage walk reads and skips.
fn junk(i: usize, len: usize) -> Vec<u8> {
    let mut b = format!("junk revision {i}\n").into_bytes();
    b.resize(len.max(b.len()), b'a' + u8::try_from(i % 26).unwrap_or(0));
    b
}

/// A history at `name` on alice's machine: A's accepted vault, then
/// `between`, then a separate vault with A's id, `ahead` generations
/// further, at HEAD (not accepted).
fn walk_place(
    w: &mut World,
    name: &str,
    ahead: u64,
    between: Vec<Vec<u8>>,
) -> Result<Machine, String> {
    let accepted = w.m("alice").vault();
    let head = separate_vault(w, "alice", ahead, "alice", None)?.bytes();
    let mut revisions = vec![accepted];
    revisions.extend(between);
    revisions.push(head);
    let dir = w.root.path().join(name);
    let m = w.adopt(
        name,
        Machine {
            dir: dir.clone(),
            ..w.m("alice").clone()
        },
    );
    history(&m, &dir, &revisions)?;
    Ok(m)
}

/// SPEC.md, the lineage walk: an accepted revision 1,000 revisions back
/// (HEAD counted) passes; 1,001 back fails, and the vault loads read-only.
///
/// Mutant: walk 1,001 revisions.
#[test]
fn row_pq_t_places_lineage_revisions() {
    check("PQ-T-places:lineage-revisions", |p| {
        let (mut w, _) = team3()?;
        let near = walk_place(&mut w, "near", 5, (0..998).map(|i| junk(i, 0)).collect())?;
        let far = walk_place(&mut w, "far", 6, (0..999).map(|i| junk(i, 0)).collect())?;

        p.reached();
        let ran = driver::load(&near);
        p.target(
            ran.ok && noticed(&ran) && !read_only(&ran),
            format!("the 1,000th revision is walked: {}", ran.summary()),
        );
        let ran = driver::load(&far);
        p.target(
            ran.ok && read_only(&ran),
            format!(
                "the 1,001st is not, and the vault loads read-only: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, the lineage walk: at most 64 MiB of revisions are read: an
/// accepted revision behind 60 MiB of others passes, one behind 67.5 MiB
/// fails.
///
/// Mutant: read 128 MiB.
#[test]
fn row_pq_t_places_lineage_bytes() {
    check("PQ-T-places:lineage-bytes", |p| {
        let (mut w, _) = team3()?;
        let size = 7 * 1024 * 1024 + 512 * 1024;
        let near = walk_place(&mut w, "near", 5, (0..8).map(|i| junk(i, size)).collect())?;
        let far = walk_place(&mut w, "far", 6, (0..9).map(|i| junk(i, size)).collect())?;

        p.reached();
        let ran = driver::load(&near);
        p.target(
            ran.ok && !read_only(&ran),
            format!("60 MiB of revisions are read: {}", ran.summary()),
        );
        let ran = driver::load(&far);
        p.target(
            ran.ok && read_only(&ran),
            format!("past 64 MiB the walk fails: {}", ran.summary()),
        );
        // One revision over the 8 MiB history limit ends the walk, not
        // definitively: nothing is cached.
        let big = walk_place(&mut w, "big", 7, vec![junk(99, 9 * 1024 * 1024)])?;
        let id = id_of(w.m("alice"));
        let cache = driver::pin_dir(w.m("alice")).join(format!("pq-{id}.lineage"));
        let _ = fs::remove_file(&cache);
        let ran = driver::load(&big);
        p.target(
            ran.ok && read_only(&ran) && !cache.exists(),
            format!(
                "a revision over 8 MiB ends the walk and caches nothing: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, the lineage walk: a shallow clone whose accepted revision lies
/// past the boundary fails the check and caches nothing; after `git fetch
/// --unshallow` the next load passes and lists the place.
///
/// Mutant: count a shallow boundary as a definitive failure.
#[test]
fn row_pq_t_places_lineage_shallow() {
    check("PQ-T-places:lineage-shallow", |p| {
        let (mut w, _) = team3()?;
        let src = walk_place(&mut w, "src", 5, (0..2).map(|i| junk(i, 0)).collect())?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let url = format!("file://{}", src.dir.display());
        let root = w.root.path().to_path_buf();
        git_at(&a, &root, &["clone", "-q", "--depth", "1", &url, "shallow"])?;
        let m = w.adopt(
            "shallow",
            Machine {
                dir: root.join("shallow"),
                ..a.clone()
            },
        );
        let cache = driver::pin_dir(&a).join(format!("pq-{id}.lineage"));

        p.reached();
        let ran = driver::load(&m);
        p.target(
            ran.ok && read_only(&ran),
            format!("the shallow clone fails the check: {}", ran.summary()),
        );
        p.target(
            !cache.exists(),
            "a failure at a shallow boundary caches nothing",
        );
        git_at(&m, &m.dir, &["fetch", "-q", "--unshallow"])?;
        let n = places(&a, &id).len();
        let ran = driver::load(&m);
        p.target(
            ran.ok && !read_only(&ran),
            format!("after --unshallow the next load passes: {}", ran.summary()),
        );
        p.target(places(&a, &id).len() == n + 1, "the load listed the place");
        // A repository with no commit caches nothing.
        let sep = separate_vault(&w, "alice", 9, "alice", None)?;
        let dir = w.root.path().join("unborn");
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        git_at(&a, &dir, &["init", "-q", "-b", "main"])?;
        fs::write(dir.join(".murk"), sep.bytes()).map_err(|e| e.to_string())?;
        let unborn = w.adopt("unborn", Machine { dir, ..a.clone() });
        let _ = fs::remove_file(&cache);
        let ran = driver::load(&unborn);
        p.target(
            ran.ok && read_only(&ran) && !cache.exists(),
            format!(
                "a repository with no commit fails the check and caches nothing: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, the lineage walk: a 3.x revision and a conflicted one between
/// the accepted revision and HEAD are skipped, and the walk goes on.
///
/// Mutant: end the walk at the first older revision that does not match.
#[test]
fn row_pq_t_places_lineage_skips() {
    check("PQ-T-places:lineage-skips", |p| {
        let (mut w, _) = team3()?;
        let legacy = br#"{"version":"2.0","vault_name":".murk","recipients":[]}"#.to_vec();
        let conflicted = b"<<<<<<< ours\n{}\n=======\n{}\n>>>>>>> theirs\n".to_vec();
        let m = walk_place(&mut w, "skips", 5, vec![legacy, conflicted])?;

        p.reached();
        let ran = driver::load(&m);
        p.target(
            ran.ok && !read_only(&ran),
            format!(
                "the walk skips the 3.x and conflicted revisions: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, first use: at an unlisted place that passes the lineage check,
/// the group rule and a signer pinned to another recipient refuse the
/// vault, which needs the place decision: without a terminal the refusal
/// names it, and nothing is written.
///
/// Mutant: refuse at a new place without the place decision.
#[test]
fn row_pq_t_places_decision_refusals() {
    check("PQ-T-places:decision-refusals", |p| {
        let (mut w, _) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let file = driver::pq_file_of(&a, &id).ok_or("no trust file")?;
        let clean = fs::read(&file).map_err(|e| e.to_string())?;
        let bob = w.key("bob").recipient_fp().to_string();

        // The group rule: this machine holds group ops with bob; the vault,
        // signed by alice, has no ops.
        plant(&a, &id, |v| {
            v["groups"] = serde_json::json!({ "ops": [bob] });
        })?;
        let before = trust_state(&a);
        p.reached();
        let ran = driver::load(&b);
        p.target(
            ran.refused() && ran.says("Run murk at a terminal") && ran.says("group ops"),
            format!(
                "the group rule at a new place needs the place decision: {}",
                ran.summary()
            ),
        );
        p.target(
            trust_state(&a) == before,
            "the group-rule refusal wrote nothing",
        );
        fs::write(&file, &clean).map_err(|e| e.to_string())?;

        // A signer pinned to another recipient: this machine pins a rogue
        // signing key to dave; the vault binds carol to it.
        w.person("dave")?;
        let rogue = crate::keys::SigningKey::rogue("pinned elsewhere");
        let dave = w.key("dave").recipient_fp().to_string();
        let rogue_fp = rogue.fingerprint().to_string();
        plant(&a, &id, |v| {
            if let Some(pairs) = v["pairs"].as_array_mut() {
                pairs.push(serde_json::json!({
                    "recipient": dave, "signer": rogue_fp, "added_by": null, "verified": false
                }));
            }
        })?;
        let mut v = w.vault("alice-b")?;
        crate::forge::plant_entry(
            &mut v,
            &w.key("carol").recipient_fp(),
            &rogue,
            &w.key("alice"),
        );
        fs::write(b.dir.join(".murk"), v.bytes()).map_err(|e| e.to_string())?;
        let before = trust_state(&a);
        let ran = driver::load(&b);
        p.target(
            ran.refused() && ran.says("Run murk at a terminal") && ran.says(&rogue_fp),
            format!(
                "a signer pinned to another recipient at a new place needs the place decision: {}",
                ran.summary()
            ),
        );
        p.target(
            trust_state(&a) == before,
            "the pinned-pair refusal wrote nothing",
        );
        Ok(())
    });
}

/// SPEC.md, the place decision: when the trust records change between the
/// question and the lock set (alice saves at A while the answer "same" at B
/// waits before its lock), the command is refused and writes nothing.
///
/// Mutant: list the place without comparing the facts the question showed.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_decision_race() {
    not_applicable("PQ-T-places:decision-race", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_decision_race() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-places:decision-race",
            "needs test-hooks (the pause hooks)",
        );
        return;
    }
    check("PQ-T-places:decision-race", |p| {
        let (mut w, _) = team3()?;
        let sep = separate_vault(&w, "alice", 5, "alice", None)?;
        let b = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let a = w.m("alice").clone();
        let pause = w.root.path().join("pause");
        fs::create_dir_all(&pause).map_err(|e| e.to_string())?;
        let pause_s = pause.display().to_string();
        let at_b = b.clone();
        let answering = std::thread::spawn(move || {
            tty(
                &at_b,
                &["add", "NEW"],
                &[("MURK_TEST_PAUSE_BEFORE_LOCK", &pause_s)],
                &["v", "same"],
            )
        });
        let t = Instant::now();
        while !pause.join("paused").exists() {
            if t.elapsed() > Duration::from_secs(90) {
                return Err("the answer never reached the lock".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        p.reached();
        let ran = driver::add(&a, "MEANWHILE", "v", None);
        p.require(
            ran.ok,
            format!("control: alice saves at A meanwhile: {}", ran.summary()),
        )?;
        let after = trust_state(&a);
        fs::write(pause.join("resume"), b"").map_err(|e| e.to_string())?;
        let ran = answering
            .join()
            .map_err(|_| "the answering thread panicked")?;
        p.target(
            ran.refused() && ran.says("changed while you were deciding"),
            format!("the decision is refused: {}", ran.summary()),
        );
        p.target(
            trust_state(&a) == after,
            "the refused decision wrote nothing",
        );
        Ok(())
    });
}

/// SPEC.md `--from-copy` and the old records: a copy listing as a plain
/// recipient a key its own meta tombstones, or one the old records hold as
/// a grant, is refused with no override, and nothing is written.
///
/// Mutant: drop the tombstone and grant-reuse checks of `--from-copy`.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_from_copy_grant_reuse() {
    not_applicable("PQ-T-places:from-copy-grant-reuse", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_from_copy_grant_reuse() {
    check("PQ-T-places:from-copy-grant-reuse", |p| {
        let (mut w, _) = team3()?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        w.person("dave")?;
        let dave = w.key("dave").recipient_fp().to_string();
        let vid = w.vault("alice")?.vault_id().ok_or("id")?;
        let mut b = Build::new(&[w.key("alice"), w.key("dave")]).shared("S", "v");
        b.vault_id = vid;
        b.generation = 40;
        // Its own meta tombstones dave.
        let mut tomb = b.file(&w.key("alice"));
        crate::forge::edit_meta(&mut tomb, &w.key("alice"), |m| {
            m["revoked_grants"] =
                serde_json::json!({ dave.clone(): ["0123456789abcdef0123456789abcdef"] });
        })?;
        tomb.sign(&w.key("alice"));
        let tomb_bytes = tomb.bytes();
        let t = repo_with(&mut w, "alice", "tomb", &tomb_bytes)?;
        // The old records hold dave as a grant.
        plant(&a, &id, |v| {
            if let Some(g) = v["grants"].as_array_mut() {
                g.push(serde_json::json!(dave));
            }
        })?;
        let reuse_bytes = b.file(&w.key("alice")).bytes();
        let r = repo_with(&mut w, "alice", "reuse", &reuse_bytes)?;
        let before = trust_state(&a);

        p.reached();
        let ran = tty(&t, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.refused() && ran.says("tombstone") && t.vault() == tomb_bytes,
            format!(
                "a copy listing a key it tombstones is refused: {}",
                ran.summary()
            ),
        );
        let ran = tty(&r, &["init", "--pq", "--from-copy"], &[], &["y"]);
        p.target(
            ran.refused() && ran.says("agent grant key") && r.vault() == reuse_bytes,
            format!(
                "a copy listing a key the old records hold as a grant is refused: {}",
                ran.summary()
            ),
        );
        p.target(trust_state(&a) == before, "the refusals wrote nothing");
        Ok(())
    });
}

/// SPEC.md `--from-copy`: a copy whose file changes between the review and
/// the rename is refused, and the path keeps the new bytes; A's trust file
/// is unchanged.
///
/// Mutant: rename the new vault whatever the file holds.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_from_copy_changed() {
    not_applicable("PQ-T-places:from-copy-changed", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_from_copy_changed() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-places:from-copy-changed",
            "needs test-hooks (the pause hooks)",
        );
        return;
    }
    check("PQ-T-places:from-copy-changed", |p| {
        let (mut w, _) = team3()?;
        let sep = separate_vault(&w, "alice", 5, "alice", None)?;
        let b = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let a_file = driver::pq_file_of(&a, &id).ok_or("no trust file")?;
        let a_bytes = fs::read(&a_file).map_err(|e| e.to_string())?;
        let newer = separate_vault(&w, "alice", 6, "alice", None)?.bytes();
        let pause = w.root.path().join("pause");
        fs::create_dir_all(&pause).map_err(|e| e.to_string())?;
        let pause_s = pause.display().to_string();
        let at_b = b.clone();
        let copying = std::thread::spawn(move || {
            tty(
                &at_b,
                &["init", "--pq", "--from-copy"],
                &[("MURK_TEST_PAUSE_BEFORE_LOCK", &pause_s)],
                &["y"],
            )
        });
        let t = Instant::now();
        while !pause.join("paused").exists() {
            if t.elapsed() > Duration::from_secs(90) {
                return Err("the copy never reached its lock".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        p.reached();
        fs::write(b.dir.join(".murk"), &newer).map_err(|e| e.to_string())?;
        fs::write(pause.join("resume"), b"").map_err(|e| e.to_string())?;
        let ran = copying.join().map_err(|_| "the copying thread panicked")?;
        p.target(
            ran.refused() && ran.says("changed") && ran.says("Nothing was written"),
            format!(
                "the copy is refused: {}",
                ran.stdout.trim().lines().last().unwrap_or_default()
            ),
        );
        p.target(b.vault() == newer, "the path keeps the new bytes");
        p.target(
            fs::read(&a_file).ok().as_deref() == Some(a_bytes.as_slice()),
            "A's trust file is unchanged",
        );
        Ok(())
    });
}

/// SPEC.md: a 3.x writer takes no vault id lock but its own id's, for the
/// handover record (Moving a 3.x vault to 4.0, M3): a 3.x save leaves no
/// `pq-` file in the pin directory but that record and that lock.
///
/// Mutant: let the 3.x pin lock take a vault id lock too.
#[test]
fn row_pq_t_places_legacy_no_id_lock() {
    check("PQ-T-places:legacy-no-id-lock", |p| {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let home = dir.path();
        let out = Command::new("git")
            .args(["init", "-q"])
            .current_dir(home)
            .output()
            .map_err(|e| e.to_string())?;
        p.require(out.status.success(), "control: git init")?;
        let (secret, _) = crate::common::init_vault(home);

        p.reached();
        let out = crate::common::murk_bin(home)
            .args(["add", "K", "--vault", "test.murk"])
            .current_dir(home)
            .env("MURK_KEY", &secret)
            .write_stdin("value\n")
            .output()
            .map_err(|e| e.to_string())?;
        p.target(
            out.status.success(),
            format!(
                "the 3.x save goes through: {}",
                String::from_utf8_lossy(&out.stderr)
            ),
        );
        let id = serde_json::from_slice::<serde_json::Value>(
            &fs::read(home.join("test.murk")).map_err(|e| e.to_string())?,
        )
        .ok()
        .and_then(|v| v["vault_id"].as_str().map(str::to_string))
        .unwrap_or_default();
        let own = [format!("pq-{id}.handovers"), format!("pq-{id}.lock")];
        let pins = tree(&home.join(".config").join("murk").join("signer-pins"));
        p.target(
            !id.is_empty()
                && !pins.is_empty()
                && pins
                    .keys()
                    .all(|n| !n.starts_with("pq-") || own.contains(n)),
            format!(
                "the 3.x writer left no pq- file but its own handover record and lock: {:?}",
                pins.keys().collect::<Vec<_>>()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, first use: a revoked-grant tombstone at an unlisted place asks
/// the place decision: the decision names the tombstone as what refuses the
/// vault, and a load at the known place refuses it with no question.
///
/// Mutant: the tombstone refusal of a load skips the place decision.
#[test]
fn row_pq_t_places_tombstone_at_new_place() {
    check("PQ-T-places:tombstone-at-new-place", |p| {
        let (mut w, _) = team3()?;
        let a = w.m("alice").clone();
        driver::add(&a, "K", "v", None).need("alice stores a shared value")?;
        let key = w.grant_file("ci");
        driver::grant(&a, "ci", &["K"], &key, false).need("alice grants ci")?;
        // The vault that lists the grant as live, before the revoke.
        let live = a.vault();
        driver::grant_revoke(&a, "ci").need("alice revokes the grant")?;
        // A trusted member's code numbers it past the revoke and signs it
        // again, so that no rollback or fork refusal decides the load: only
        // the tombstone does.
        let mut listing = Vault4::parse(&live)?;
        let past = Vault4::parse(&a.vault())?.generation() + 5;
        listing.json.set("generation", crate::json::Json::num(past));
        listing.sign(&w.key("alice"));
        let listing = listing.bytes();
        let b = w.clone_on("alice", "alice-b")?;
        fs::write(b.dir.join(".murk"), &listing).map_err(|e| e.to_string())?;
        // Control: at A, a known place, the tombstone refuses it outright.
        let current = a.vault();
        fs::write(a.dir.join(".murk"), &listing).map_err(|e| e.to_string())?;
        let at_a = driver::load(&a);
        fs::write(a.dir.join(".murk"), &current).map_err(|e| e.to_string())?;
        p.require(
            at_a.refused() && at_a.says("revoked") && !at_a.says("Run murk at a terminal"),
            format!(
                "control: at A the tombstone refuses the vault with no place decision: {}",
                at_a.summary()
            ),
        )?;

        p.reached();
        let ran = driver::load(&b);
        p.target(
            ran.refused() && ran.says("Run murk at a terminal") && ran.says("revoked"),
            format!(
                "the tombstone at a new place needs the place decision: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, marks by name: a branch `main` in B with other content than
/// A's `main` records the members A's `main` listed at its mark as removed
/// when its next state loads, and those removals hold at A.
///
/// Mutant: a next-state load records no removal.
#[test]
fn row_pq_t_places_marks_by_name_removed() {
    check("PQ-T-places:marks-by-name-removed", |p| {
        let (mut w, c) = team3()?;
        let b = w.clone_on("alice", "alice-b")?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let bob = w.m("bob").clone();
        driver::revoke(&bob, &c, &driver::Revoke::default())
            .need("bob revokes carol on his main")?;
        w.commit_push("bob", "revoke carol")?;
        git_at(&b, &b.dir, &["pull", "-q", "origin", "main"])?;

        p.reached();
        let ran = driver::load(&b);
        p.target(ran.ok, format!("B's main loads: {}", ran.summary()));
        p.target(
            removed(&a, &id, &c),
            "the members A's main listed at its mark that B's main drops are recorded as removed",
        );
        let ran = driver::load(&a);
        p.target(
            ran.refused() && ran.says("recorded as removed"),
            format!("the removal holds at A: {}", ran.summary()),
        );
        Ok(())
    });
}

/// Mark `who`'s pair verified in vault `id`'s records on `m` (a fixture,
/// as `murk trust --verify` would).
fn plant_verified(m: &Machine, id: &str, who: &str) -> Result<(), String> {
    plant(m, id, |v| {
        if let Some(pairs) = v["pairs"].as_array_mut() {
            for p in pairs {
                if p["recipient"].as_str() == Some(who) {
                    p["verified"] = serde_json::json!(true);
                }
            }
        }
    })
}

/// SPEC.md rule 7, First use at a place: at a new place that failed the
/// lineage check, no writer lists the place without the place decision.
/// Every command that writes the trust file runs there headless (a load, a
/// save, `murk trust`, `--re-add`, `circle authorize`, `group create`) and
/// `murk trust --unverify` on a terminal; `places` stays as it was after
/// each, and a headless save is still refused at the end.
///
/// Mutant: list the place in every trust-file write again.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_writers_unlisted() {
    not_applicable("PQ-T-places:writers-unlisted", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_writers_unlisted() {
    check("PQ-T-places:writers-unlisted", |p| {
        let (mut w, _) = team3()?;
        let sep = separate_vault(&w, "alice", 5, "alice", None)?;
        let b = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let bob = w.key("bob").recipient_fp().to_string();
        plant_verified(&a, &id, &bob)?;
        w.machine("dave", "dave")?;
        let bundle = w.bundle_of("dave")?;
        let dave = w.key("dave").recipient_fp().to_string();
        let before = places(&a, &id);

        p.reached();
        let headless: [(&str, Vec<&str>); 6] = [
            ("a load", vec!["export", "--json"]),
            ("a save", vec!["add", "NEW"]),
            ("`murk trust --yes`", vec!["trust", "--yes"]),
            (
                "`murk trust --yes --re-add`",
                vec!["trust", "--yes", "--re-add", &dave],
            ),
            (
                "`circle authorize --yes`",
                vec!["circle", "authorize", &bundle, "--name", "dave", "--yes"],
            ),
            ("`group create`", vec!["group", "create", "ops"]),
        ];
        for (what, args) in headless {
            let ran = plain(&b, &args, &[]);
            p.note(format!("{what}: {}", ran.summary()));
            p.target(
                places(&a, &id) == before,
                format!("{what} at the read-only place lists no place"),
            );
        }
        let ran = tty(&b, &["trust", "--unverify", &bob], &[], &["y"]);
        p.note(format!("`murk trust --unverify`: {}", ran.summary()));
        p.target(
            !asked(&ran) && places(&a, &id) == before,
            "`murk trust --unverify` lists no place",
        );
        let ran = plain(&b, &["add", "NEW"], &[]);
        p.target(
            ran.refused() && ran.says("Run murk at a terminal"),
            format!("a headless save is still refused: {}", ran.summary()),
        );
        Ok(())
    });
}

/// The reviewers' repros of `murk trust --unverify` at a separate vault with
/// A's id, in a repository and outside git: the flag is cleared, but the
/// place is not listed, the vault still loads read-only, a headless save is
/// refused, and A keeps loading.
///
/// Mutant: list the place in every trust-file write again.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_unverify_new_place() {
    not_applicable("PQ-T-places:unverify-new-place", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_unverify_new_place() {
    check("PQ-T-places:unverify-new-place", |p| {
        let (mut w, _) = team3()?;
        let sep = separate_vault(&w, "alice", 5, "alice", None)?;
        let in_git = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let dir = w.root.path().join("plain");
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(dir.join(".murk"), sep.bytes()).map_err(|e| e.to_string())?;
        let a = w.m("alice").clone();
        let outside = w.adopt("plain", Machine { dir, ..a.clone() });
        let id = id_of(&a);
        let bob = w.key("bob").recipient_fp().to_string();
        plant_verified(&a, &id, &bob)?;
        let before = places(&a, &id);

        p.reached();
        for (kind, m) in [("in a repository", &in_git), ("outside git", &outside)] {
            plant_verified(&a, &id, &bob)?;
            let ran = tty(m, &["trust", "--unverify", &bob], &[], &["y"]);
            p.note(format!("{kind}: unverify: {}", ran.summary()));
            p.target(
                places(&a, &id) == before,
                format!("{kind}: `--unverify` lists no place"),
            );
            let ran = driver::load(m);
            p.target(
                ran.ok && read_only(&ran),
                format!("{kind}: the vault still loads read-only: {}", ran.summary()),
            );
            let ran = plain(m, &["add", "NEW"], &[]);
            p.target(
                ran.refused() && ran.says("Run murk at a terminal"),
                format!("{kind}: a headless save is refused: {}", ran.summary()),
            );
            let ran = driver::load(&a);
            p.target(
                ran.ok,
                format!("{kind}: A keeps loading: {}", ran.summary()),
            );
        }
        Ok(())
    });
}

/// SPEC.md rule 7: at a new place that passes the lineage check, where the
/// vault already loads, `murk trust --re-add` and a verified-flag write
/// still change the records, so they need the place decision: headless, the
/// re-add is refused naming it, and the place and the removal are as they
/// were; on a terminal, "different" refuses the flag write.
///
/// Mutant: let a `murk trust` that already loads write at a new place
/// without the decision.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_re_add_new_place() {
    not_applicable("PQ-T-places:re-add-new-place", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_places_re_add_new_place() {
    check("PQ-T-places:re-add-new-place", |p| {
        let (mut w, _) = team3()?;
        // The vault at B is signed by bob, so `murk trust` asks to verify
        // his pair; alice's own clone accepted it first.
        driver::add(w.m("bob"), "BY_BOB", "v", None).need("bob saves")?;
        w.commit_push("bob", "bob saves")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice accepts bob's save")?;
        let b = w.clone_on("alice", "alice-b")?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        w.person("dave")?;
        let dave = w.key("dave").recipient_fp().to_string();
        plant_removal(&a, &id, &dave, 1)?;
        let ran = driver::load(&b);
        p.require(
            ran.ok && noticed(&ran),
            format!(
                "control: B passes the lineage check and loads: {}",
                ran.summary()
            ),
        )?;
        let before = trust_state(&a);

        p.reached();
        let ran = plain(&b, &["trust", "--yes", "--re-add", &dave], &[]);
        p.target(
            ran.refused() && ran.says("Run murk at a terminal"),
            format!(
                "`--re-add` at the new place needs the place decision: {}",
                ran.summary()
            ),
        );
        p.target(
            trust_state(&a) == before && removed(&a, &id, &dave),
            "the refused re-add wrote nothing",
        );
        let bob = w.key("bob").recipient_fp().to_string();
        let ran = tty(&b, &["trust"], &[], &["y", "different"]);
        p.note(format!("trust with verify: {}", ran.summary()));
        let verified = records(&a, &id)
            .and_then(|r| r["pairs"].as_array().cloned())
            .unwrap_or_default()
            .iter()
            .any(|x| x["verified"] == serde_json::json!(true));
        p.target(
            !verified && trust_state(&a) == before,
            format!(
                "a verified-flag write at the new place needs the place decision (bob {bob}): {}",
                ran.stdout.trim().lines().last().unwrap_or_default()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 7, The place decision: a keyed merge writes at the vault's
/// place as a save does. At B, a new place whose lineage check failed (a
/// separate vault with A's id), the merge driver without a terminal is
/// refused naming the place decision, leaves git's ours file and the trust
/// file as they were; at a terminal, "different" refuses, and "same" lists
/// B and the merge goes on.
///
/// Mutant: the keyed merge writes unlisted, with no place decision.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_merge_new_place() {
    not_applicable("PQ-T-places:merge-new-place", "needs a pty");
}

#[cfg(unix)]
#[test]
fn row_pq_t_places_merge_new_place() {
    check("PQ-T-places:merge-new-place", |p| {
        let (mut w, _) = team3()?;
        let sep = separate_vault(&w, "alice", 5, "alice", None)?;
        let theirs = separate_vault(&w, "alice", 6, "alice", None)?;
        let b = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let a = w.m("alice").clone();
        let id = id_of(&a);
        let before = trust_state(&a);
        let file = |name: &str| b.home.join(format!("merge-{name}.murk"));
        let write_inputs = || -> Result<(), String> {
            for (name, bytes) in [
                ("base", sep.bytes()),
                ("ours", sep.bytes()),
                ("theirs", theirs.bytes()),
            ] {
                fs::write(file(name), bytes).map_err(|e| e.to_string())?;
            }
            Ok(())
        };
        let args = |f: &dyn Fn(&str) -> std::path::PathBuf| -> Vec<String> {
            vec![
                "merge-driver".into(),
                "--".into(),
                f("base").display().to_string(),
                f("ours").display().to_string(),
                f("theirs").display().to_string(),
                ".murk".into(),
            ]
        };

        p.reached();
        let (ran, merged) =
            driver::merge_driver(&b, &sep.bytes(), &sep.bytes(), &theirs.bytes(), &[])?;
        p.target(
            !ran.ok && ran.says("Run murk at a terminal"),
            format!(
                "the merge driver without a terminal is refused naming the place decision: {}",
                ran.summary()
            ),
        );
        p.target(
            merged == sep.bytes(),
            "the refused merge left git's ours file as it was",
        );
        p.target(
            trust_state(&a) == before,
            "the refused merge left the trust file unchanged",
        );

        write_inputs()?;
        let a_args = args(&file);
        let a_args: Vec<&str> = a_args.iter().map(String::as_str).collect();
        let ran = tty(&b, &a_args, &[], &["different"]);
        p.target(
            asked(&ran) && ran.refused() && ran.says("is a separate vault"),
            format!(
                "answering \"different\" refuses the merge: {}",
                ran.summary()
            ),
        );
        p.target(
            trust_state(&a) == before,
            "\"different\" left the trust file byte for byte unchanged",
        );
        write_inputs()?;
        let ran = tty(&b, &a_args, &[], &["same"]);
        p.note(format!("the merge answered \"same\": {}", ran.summary()));
        p.target(
            asked(&ran),
            "the merge at a terminal asks the place decision",
        );
        p.target(
            places(&a, &id).iter().any(|(_, path)| path == ".murk") && places(&a, &id).len() >= 2,
            "\"same\" listed B",
        );
        Ok(())
    });
}

/// SPEC.md rule 7, The place decision: "never … with `--yes`". At B, a new
/// place whose lineage check failed, `murk circle revoke carol --yes` at a
/// terminal is refused naming the place decision, without asking it, and
/// leaves the trust file unchanged.
///
/// Mutant: `circle revoke --yes` asks the place decision.
#[cfg(not(unix))]
#[test]
fn row_pq_t_places_revoke_yes() {
    not_applicable("PQ-T-places:revoke-yes", "needs a pty");
}

#[cfg(unix)]
#[test]
fn row_pq_t_places_revoke_yes() {
    check("PQ-T-places:revoke-yes", |p| {
        let (mut w, c) = team3()?;
        let sep = separate_vault(&w, "alice", 5, "alice", None)?;
        let b = repo_with(&mut w, "alice", "sep", &sep.bytes())?;
        let a = w.m("alice").clone();
        let before = trust_state(&a);

        p.reached();
        let ran = tty(&b, &["circle", "revoke", &c, "--yes"], &[], &["same"]);
        p.target(
            !asked(&ran),
            format!(
                "`circle revoke --yes` does not ask the place decision: {}",
                ran.summary()
            ),
        );
        p.target(
            ran.refused() && ran.says("Run murk at a terminal"),
            format!("it is refused naming the place decision: {}", ran.summary()),
        );
        p.target(trust_state(&a) == before, "the trust file is unchanged");
        Ok(())
    });
}
