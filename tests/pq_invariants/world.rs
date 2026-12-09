// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The world a 4.0 row or a random sequence plays in: one bare git remote,
//! people with post-quantum keys the harness generated (so the oracles can
//! open every ciphertext with each person's identity), and machines, each a
//! clone with its own `HOME` and so its own trust files.
//!
//! Machine kinds, as SPEC.md line 1313 names them:
//!
//! - **pinned**: a clone that has loaded and so holds trust records;
//! - **dormant**: a pinned clone that stops pulling for a while;
//! - **fresh**: a new clone with an empty `HOME` ([`World::fresh`]);
//! - **CI**: a clone that loads only under `MURK_TRUSTED_SIGNERS`
//!   ([`super::driver::load_trusting`]), its `HOME` reset before each load;
//! - **a murk 0.15.x component sharing `HOME`**: modelled by rewriting the
//!   pin through 0.15's own pin type ([`super::driver::rewrite_pin_as_0_15`]).
//!
//! Every helper returns `Err` instead of panicking, so a pending row whose
//! setup fails today (no `murk init --pq` yet) reports "did not reach its
//! decisive step" and never a harness panic.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::driver::{self, Confirm, Ran};
use super::keys::Member;
use super::vault4::Vault4;
use crate::common::machines::{Machine, git_in};

/// What a `git merge` did.
#[derive(Clone, Debug)]
pub struct Merged {
    /// git's own outcome.
    pub git: Ran,
    /// Whether git reported a conflict (the driver exited 1, or text).
    pub conflicted: bool,
    /// The working vault after the merge, before anything is undone.
    pub file: Vec<u8>,
}

impl Merged {
    pub fn clean(&self) -> bool {
        self.git.ok && !self.conflicted
    }
}

pub struct World {
    pub root: TempDir,
    people: BTreeMap<String, (Member, PathBuf)>,
    machines: BTreeMap<String, Machine>,
}

impl World {
    /// An empty world: a bare remote and nobody.
    pub fn new() -> Result<Self, String> {
        let root = TempDir::new().map_err(|e| e.to_string())?;
        let out = git_in(root.path(), root.path(), None)
            .args(["init", "-q", "--bare", "origin.git"])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "git init --bare: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        fs::create_dir_all(root.path().join("keys")).map_err(|e| e.to_string())?;
        Ok(Self {
            root,
            people: BTreeMap::new(),
            machines: BTreeMap::new(),
        })
    }

    /// A world where `names[0]` made a 4.0 vault and authorized everyone
    /// else (with `--yes`, from their bundles), each on a machine named after
    /// them, every machine synced and trusting the result.
    pub fn team(names: &[&str]) -> Result<Self, String> {
        let mut w = Self::new()?;
        let founder = names.first().ok_or("a team needs a founder")?;
        w.machine(founder, founder)?;
        w.found(founder)?;
        for name in &names[1..] {
            w.machine(name, name)?;
            w.join(founder, name, &Confirm::Yes)?;
        }
        for name in names {
            w.pull(name)?;
            driver::load(w.m(name)).need(&format!("{name} loads the team vault"))?;
        }
        Ok(w)
    }

    /// The key of `person`, made on first use from their name.
    pub fn person(&mut self, person: &str) -> Result<Member, String> {
        if let Some((m, _)) = self.people.get(person) {
            return Ok(m.clone());
        }
        let key = Member::new(person);
        let path = self.root.path().join("keys").join(format!("{person}.key"));
        write_key(&path, &key.identity_string())?;
        self.people.insert(person.to_string(), (key.clone(), path));
        Ok(key)
    }

    /// The key of a person already in the world.
    pub fn key(&self, person: &str) -> Member {
        self.people
            .get(person)
            .map(|(m, _)| m.clone())
            .unwrap_or_else(|| Member::new(person))
    }

    pub fn key_file(&self, person: &str) -> Option<PathBuf> {
        self.people.get(person).map(|(_, p)| p.clone())
    }

    /// A clone named `name`, run as `person`, with the murk merge driver
    /// configured as `murk setup-merge-driver` configures it (git config is
    /// per clone; the founder commits the `.gitattributes` lines).
    pub fn machine(&mut self, name: &str, person: &str) -> Result<Machine, String> {
        self.person(person)?;
        let key_file = self.key_file(person).ok_or("no key file")?;
        let m = Machine::clone(self.root.path(), name, &key_file);
        self.machines.insert(name.to_string(), m.clone());
        self.git(name, &["config", "merge.murk.name", "murk vault merge"])?;
        self.git(
            name,
            &[
                "config",
                "merge.murk.driver",
                "murk merge-driver -- %O %A %B %P",
            ],
        )?;
        Ok(m)
    }

    /// A second clone `name` of the remote on `of`'s machine: it shares
    /// `of`'s person and `HOME`, so its trust records, at another place.
    pub fn clone_on(&mut self, of: &str, name: &str) -> Result<Machine, String> {
        let base = self.m(of).clone();
        let mut m = Machine::clone(self.root.path(), name, &base.key_file);
        m.home = base.home;
        self.machines.insert(name.to_string(), m.clone());
        self.git(name, &["config", "merge.murk.name", "murk vault merge"])?;
        self.git(
            name,
            &[
                "config",
                "merge.murk.driver",
                "murk merge-driver -- %O %A %B %P",
            ],
        )?;
        Ok(m)
    }

    /// Register `m` (a place made by hand: another layout of a checkout)
    /// as `name`.
    pub fn adopt(&mut self, name: &str, m: Machine) -> Machine {
        let m = Machine {
            name: name.to_string(),
            ..m
        };
        self.machines.insert(name.to_string(), m.clone());
        m
    }

    /// A fresh clone with an empty `HOME`, run as `person`: no trust records.
    pub fn fresh(&mut self, name: &str, person: &str) -> Result<Machine, String> {
        self.machine(name, person)
    }

    /// The machine called `name`.
    pub fn m(&self, name: &str) -> &Machine {
        self.machines
            .get(name)
            .unwrap_or_else(|| panic!("harness bug: no machine {name}"))
    }

    /// `git` in `m` that must succeed.
    pub fn git(&self, m: &str, args: &[&str]) -> Result<String, String> {
        let out = self.m(m).git(args);
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(format!(
                "{m}: git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    /// `git` in `m` without a key: the merge driver git starts runs keyless.
    pub fn git_keyless(&self, m: &str, args: &[&str]) -> Result<std::process::Output, String> {
        let mach = self.m(m);
        git_in(&mach.dir, &mach.home, None)
            .args(args)
            .output()
            .map_err(|e| e.to_string())
    }

    /// `name` makes a 4.0 vault on their machine, sets up the merge driver,
    /// commits and pushes `main`.
    pub fn found(&mut self, name: &str) -> Result<Ran, String> {
        let ran = driver::init_pq(self.m(name)).need(&format!("{name}: murk init --pq"))?;
        driver::murk(self.m(name), &["setup-merge-driver"]).need("setup-merge-driver")?;
        self.git(name, &["checkout", "-q", "-B", "main"])?;
        self.commit(name, "init --pq")?;
        self.git(name, &["push", "-q", "-u", "origin", "main"])?;
        Ok(ran)
    }

    /// `newcomer` prints their bundle with `murk init --pq` on their clone,
    /// `by` authorizes it, commits and pushes, and the newcomer pulls and
    /// accepts the vault with `murk trust`.
    pub fn join(&mut self, by: &str, newcomer: &str, confirm: &Confirm) -> Result<Ran, String> {
        let bundle = self.bundle_of(newcomer)?;
        self.pull(by)?;
        let ran = driver::authorize(self.m(by), &bundle, newcomer, confirm)
            .need(&format!("{by} authorizes {newcomer}"))?;
        self.commit_push(by, &format!("authorize {newcomer}"))?;
        self.pull(newcomer)?;
        driver::trust(self.m(newcomer)).need(&format!("{newcomer}: murk trust"))?;
        Ok(ran)
    }

    /// The bundle `murk init --pq` prints on `name`'s machine, checked
    /// against the person's key.
    pub fn bundle_of(&self, name: &str) -> Result<String, String> {
        let m = self.m(name);
        let ran = driver::init_pq(m);
        let bundle = ran.bundle().ok_or_else(|| {
            format!(
                "{name}: murk init --pq printed no bundle ({})",
                ran.summary()
            )
        })?;
        let (recipient, vk, _) = super::keys::parse_bundle(&bundle)
            .ok_or_else(|| format!("{name}: the bundle does not parse"))?;
        let key = self.key(&m.name_person());
        if recipient != key.recipient_str() || vk != key.verifying_key() {
            return Err(format!("{name}: the bundle is not the pair of their key"));
        }
        Ok(bundle)
    }

    /// Commit the vault in `m` (if it changed).
    pub fn commit(&self, m: &str, msg: &str) -> Result<bool, String> {
        self.git(m, &["add", "-A", "."])?;
        Ok(self.m(m).git(&["commit", "-q", "-m", msg]).status.success())
    }

    pub fn push(&self, m: &str) -> Result<(), String> {
        let branch = self.git(m, &["rev-parse", "--abbrev-ref", "HEAD"])?;
        self.git(m, &["push", "-q", "origin", &branch]).map(|_| ())
    }

    pub fn commit_push(&self, m: &str, msg: &str) -> Result<(), String> {
        self.commit(m, msg)?;
        self.push(m)
    }

    /// `git pull` of the current branch: a fast-forward, or a merge through
    /// the murk driver as `m`'s person. A conflict is an error.
    pub fn pull(&self, m: &str) -> Result<(), String> {
        let branch = self.git(m, &["rev-parse", "--abbrev-ref", "HEAD"])?;
        let has = self
            .m(m)
            .git(&["ls-remote", "--exit-code", "origin", &branch]);
        if !has.status.success() {
            return Ok(());
        }
        self.git(m, &["pull", "-q", "--no-rebase", "origin", &branch])
            .map(|_| ())
    }

    /// Fetch without merging: what a dormant machine does at most.
    pub fn fetch(&self, m: &str) -> Result<(), String> {
        self.git(m, &["fetch", "-q", "origin"]).map(|_| ())
    }

    /// Start branch `name` at the current commit of `m`.
    pub fn branch(&self, m: &str, name: &str) -> Result<(), String> {
        self.git(m, &["checkout", "-q", "-B", name]).map(|_| ())
    }

    pub fn checkout(&self, m: &str, rev: &str) -> Result<(), String> {
        self.git(m, &["checkout", "-q", rev]).map(|_| ())
    }

    /// `git merge theirs` in `m` with its key: the murk driver runs as `m`'s
    /// person. The merge is left in place; [`World::abort`] undoes it.
    pub fn merge(&self, m: &str, theirs: &str) -> Merged {
        let out = self.m(m).git(&["merge", "--no-edit", "-q", theirs]);
        self.merged(m, &out)
    }

    /// As [`World::merge`], with no key: the driver runs keyless.
    pub fn merge_keyless(&self, m: &str, theirs: &str) -> Merged {
        match self.git_keyless(m, &["merge", "--no-edit", "-q", theirs]) {
            Ok(out) => self.merged(m, &out),
            Err(e) => Merged {
                git: Ran {
                    ok: false,
                    code: None,
                    stdout: String::new(),
                    stderr: e,
                },
                conflicted: true,
                file: self.m(m).vault(),
            },
        }
    }

    /// A second worktree of `m`'s repository at `path`, on a new branch
    /// `branch` cut from `from`. It shares `m`'s `HOME`, so it shares the
    /// trust files.
    pub fn worktree(
        &self,
        m: &str,
        path: &Path,
        branch: &str,
        from: &str,
    ) -> Result<Machine, String> {
        let dir = path.display().to_string();
        self.git(m, &["worktree", "add", "-q", "-b", branch, &dir, from])?;
        Ok(Machine {
            dir: path.to_path_buf(),
            ..self.m(m).clone()
        })
    }

    fn merged(&self, m: &str, out: &std::process::Output) -> Merged {
        let git = Ran::of(out);
        let unmerged = self.m(m).git(&["diff", "--name-only", "--diff-filter=U"]);
        let conflicted = !git.ok || !String::from_utf8_lossy(&unmerged.stdout).trim().is_empty();
        Merged {
            git,
            conflicted,
            file: self.m(m).vault(),
        }
    }

    /// Undo a merge in progress (or the last merge commit when it went
    /// through), leaving `m` at `rev`.
    pub fn reset_to(&self, m: &str, rev: &str) -> Result<(), String> {
        let _ = self.m(m).git(&["merge", "--abort"]);
        self.git(m, &["reset", "-q", "--hard", rev]).map(|_| ())
    }

    pub fn head(&self, m: &str) -> Result<String, String> {
        self.git(m, &["rev-parse", "HEAD"])
    }

    /// The working vault of `m`, parsed as 4.0.
    pub fn vault(&self, m: &str) -> Result<Vault4, String> {
        let bytes = self.m(m).vault();
        let v = Vault4::parse(&bytes).map_err(|e| format!("{m}: {e}"))?;
        if !v.is_pq() {
            return Err(format!("{m}: the vault is not 4.0 ({:?})", v.version()));
        }
        Ok(v)
    }

    /// Put `bytes` over `m`'s working vault.
    pub fn put(&self, m: &str, bytes: &[u8]) -> Result<(), String> {
        fs::write(self.m(m).dir.join(".murk"), bytes).map_err(|e| e.to_string())
    }

    /// Put `bytes` over `m`'s working vault, commit and push: what a repo
    /// writer (or a member's own code) does.
    pub fn publish(&self, m: &str, bytes: &[u8], msg: &str) -> Result<(), String> {
        self.put(m, bytes)?;
        self.commit_push(m, msg)
    }

    /// Clear `m`'s `HOME` trust files: a CI runner starts from nothing.
    pub fn wipe_trust(&self, m: &str) -> Result<(), String> {
        let dir = driver::pin_dir(self.m(m));
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Where a grant key file for `name` goes.
    pub fn grant_file(&self, name: &str) -> PathBuf {
        self.root
            .path()
            .join("keys")
            .join(format!("grant-{name}.key"))
    }

    /// The grant key in a key file `murk agent grant` wrote.
    pub fn grant_key(&self, name: &str) -> Option<Member> {
        let text = fs::read_to_string(self.grant_file(name)).ok()?;
        let secret = text
            .lines()
            .find(|l| l.starts_with("AGE-SECRET-KEY-PQ-1"))?;
        Member::from_identity(&format!("grant:{name}"), secret)
    }
}

trait PersonOf {
    fn name_person(&self) -> String;
}

impl PersonOf for Machine {
    /// The person a machine acts as: its key file's stem.
    fn name_person(&self) -> String {
        self.key_file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string()
    }
}

/// Write a key file only its owner can read.
pub fn write_key(path: &Path, secret: &str) -> Result<(), String> {
    fs::write(path, format!("{secret}\n")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}
