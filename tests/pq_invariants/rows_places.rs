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
use crate::common::rows::check;
#[cfg(not(unix))]
use crate::common::rows::not_applicable;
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
/// Mutant: name the trust file by the pin's path hash again.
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
/// trust --re-add` in B: the key loads again in A and in B.
///
/// Mutant: name the trust file by the pin's path hash again.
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
        let ran = driver::trust_re_add(&b, &c);
        p.target(
            ran.ok,
            format!(
                "`murk trust --re-add carol` in B goes through: {}",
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
        driver::revoke(&a, &c, &driver::Revoke::default()).need("alice revokes carol in A")?;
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
        driver::revoke(&a, &c, &driver::Revoke::default()).need("alice revokes carol")?;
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
        driver::revoke(&a, &c, &driver::Revoke::default()).need("revoke carol")?;

        p.reached();
        let ran = driver::load(&b);
        p.target(
            ran.refused() && ran.says("at every place of the vault on this machine"),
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
