// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows for moving a 3.x vault to 4.0 (SPEC.md, Post-quantum vaults,
//! "Moving a 3.x vault to 4.0", M1 to M15, and the variants their refusals
//! need).
//!
//! Every row starts from a 3.x team that murk builds and loads today: a
//! founder runs `murk init` with a legacy age key and authorizes the others,
//! each member saves once, and each machine accepts every member's signed
//! save, so no handover is a member's first signed save ([`Team::new`]). A
//! row that needs a pair held on another member's word, or a key a machine
//! never confirmed, builds its team step by step on purpose. Each person
//! also has the post-quantum key the harness made for them
//! (`World::person`), which the rows hand over to with
//! `murk circle migrate --to-key FILE`. So every row reaches its decisive
//! step on today's murk, and its target fails there, because
//! `murk circle migrate` does not exist yet (PQ-M11 and PQ-M11-alt-place
//! fail on what `murk trust --yes` accepts today).
//!
//! The move is the change under test, so it runs after `reached()`: a step of
//! the move that fails is a target that fails, never a broken setup, and the
//! row stops there.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use age::secrecy::ExposeSecret;

use super::driver::{self, Ran, changed_files, every_file};
use super::forge::{self, Build};
use super::json::Json;
use super::keys;
use super::terminal;
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::{World, write_key};
use crate::common::machines::{Machine, copy_dir};
use crate::common::rows::{Probe, check, not_applicable};

/// The handover statement's tag and context string (M3).
const HANDOVER: &str = "murk.handover.v1";
/// Where a later command finds the legacy key for the comparison of M7.
const RETIRING_VAR: &str = "MURK_RETIRING_KEY_FILE";

/// A legacy key: its secret and its recipient string.
#[derive(Clone)]
struct Legacy {
    secret: String,
    pubkey: String,
}

impl Legacy {
    fn generate() -> Self {
        let id = murk_cli::crypto::generate_age_identity();
        Self {
            secret: id.to_string().expose_secret().to_string(),
            pubkey: id.to_public().to_string(),
        }
    }

    /// The Ed25519 verifying key this legacy key signs 3.x saves with.
    fn verifying_key_b64(&self) -> Option<String> {
        murk_cli::crypto::parse_identity(&self.secret)
            .ok()?
            .signing_key()
            .map(|k| k.verifying_key())
    }

    /// A `MURK_TRUSTED_SIGNERS` entry for this key, as 3.x reads it.
    fn trusted_signer_entry(&self) -> Option<String> {
        Some(format!("{}:{}", self.pubkey, self.verifying_key_b64()?))
    }
}

/// A 3.x team on a shared remote, each person with a legacy key on their
/// machine and a post-quantum key on file.
struct Team {
    w: World,
    legacy: BTreeMap<String, Legacy>,
    /// Machines that run with their post-quantum key now.
    moved: BTreeSet<String>,
}

impl Team {
    /// People and legacy keys, no machine yet.
    fn empty(names: &[&str]) -> Result<Self, String> {
        let mut w = World::new()?;
        let mut legacy = BTreeMap::new();
        for name in names {
            w.person(name)?;
            let key = Legacy::generate();
            write_key(&legacy_path(&w, name), &key.secret)?;
            legacy.insert(name.to_string(), key);
        }
        Ok(Self {
            w,
            legacy,
            moved: BTreeSet::new(),
        })
    }

    /// `name` makes a 3.x vault with `murk init`, sets up the merge driver
    /// and pushes `main`.
    fn found(&mut self, name: &str) -> Result<(), String> {
        legacy_machine(&mut self.w, name)?;
        driver::murk_in(self.m(name), &["init"], &format!("{name}\n"))
            .need(&format!("{name}: murk init"))?;
        let _ = std::fs::remove_file(self.m(name).dir.join(".env"));
        driver::murk(self.m(name), &["setup-merge-driver"]).need("setup-merge-driver")?;
        self.w.git(name, &["checkout", "-q", "-B", "main"])?;
        self.w.commit(name, "init")?;
        self.w.git(name, &["push", "-q", "-u", "origin", "main"])?;
        Ok(())
    }

    /// `by` authorizes `name`'s legacy key and pushes; `name` clones and
    /// accepts the vault with `murk trust --yes`.
    fn join(&mut self, by: &str, name: &str) -> Result<(), String> {
        self.join_with(by, name, &[])
    }

    /// [`Self::join`], with `extra` flags for `circle authorize`.
    fn join_with(&mut self, by: &str, name: &str, extra: &[&str]) -> Result<(), String> {
        self.w.pull(by)?;
        let pubkey = self.legacy[name].pubkey.clone();
        let mut args = vec!["circle", "authorize", &pubkey, "--name", name];
        args.extend_from_slice(extra);
        driver::murk(self.m(by), &args).need(&format!("{by} authorizes {name}"))?;
        self.w.commit_push(by, &format!("authorize {name}"))?;
        legacy_machine(&mut self.w, name)?;
        self.w.pull(name)?;
        driver::murk(self.m(name), &["trust", "--yes"]).need(&format!("{name}: murk trust"))?;
        Ok(())
    }

    /// `name` loads what it has checked out; a signer this machine has not
    /// confirmed yet is accepted with `murk trust --yes`, or, where `--yes`
    /// does not confirm a key, with `murk trust` answered at a terminal.
    fn accept(&self, name: &str) -> Result<(), String> {
        if !driver::load(self.m(name)).ok {
            driver::murk(self.m(name), &["trust", "--yes"])
                .need(&format!("{name} accepts the latest signer"))?;
        }
        if !driver::load(self.m(name)).ok {
            driver::trust_interactive(self.m(name), false)
                .need(&format!("{name} confirms the latest signer at a terminal"))?;
        }
        driver::load(self.m(name)).need(&format!("{name} loads the 3.x vault"))?;
        Ok(())
    }

    /// `name` takes the state of `branch` on `main`, a fast-forward: a load
    /// of a branch this machine never accepted is history and accepts no
    /// statement (M3), and `murk trust` leaves a vault that loads as it is,
    /// so a machine takes statements by moving a branch it accepted forward.
    fn follow(&self, name: &str, branch: &str) -> Result<(), String> {
        self.w.fetch(name)?;
        self.w.git(name, &["checkout", "-q", "main"])?;
        self.w.git(
            name,
            &["merge", "-q", "--ff-only", &format!("origin/{branch}")],
        )?;
        self.accept(name)
    }

    /// `name` pulls and [accepts](Self::accept) the result.
    fn settle(&self, name: &str) -> Result<(), String> {
        self.w.pull(name)?;
        self.accept(name)
    }

    /// `name` settles, saves once and pushes.
    fn seed(&self, name: &str) -> Result<(), String> {
        self.settle(name)?;
        let key = format!("SEED_{}", name.to_uppercase());
        driver::add(self.m(name), &key, name, None).need(&format!("{name} saves once"))?;
        self.w.commit_push(name, &format!("{name} saves"))
    }

    /// `names[0]` makes the vault and authorizes the others; each member
    /// saves once, the founder last, so the last member's machine holds the
    /// other members' pairs on the founder's word; every machine then loads
    /// the result.
    fn new(names: &[&str]) -> Result<Self, String> {
        let mut t = Self::empty(names)?;
        let founder = names.first().ok_or("a team needs a founder")?;
        t.found(founder)?;
        for name in &names[1..] {
            t.join(founder, name)?;
        }
        for name in names[1..].iter().rev() {
            t.seed(name)?;
        }
        t.seed(founder)?;
        for name in names {
            t.settle(name)?;
        }
        Ok(t)
    }

    fn m(&self, name: &str) -> &Machine {
        self.w.m(name)
    }

    /// The file of `name`'s post-quantum key, which the harness made.
    fn pq_file(&self, name: &str) -> PathBuf {
        self.w.key_file(name).expect("every team member has a key")
    }

    fn pq(&self, name: &str) -> keys::Member {
        self.w.key(name)
    }

    /// `murk circle migrate --to-key FILE --yes` with `extra`.
    fn hand_over_with(&self, name: &str, extra: &[&str]) -> Ran {
        let file = self.pq_file(name).display().to_string();
        let mut args = vec!["circle", "migrate", "--to-key", &file, "--yes"];
        args.extend_from_slice(extra);
        driver::murk(self.m(name), &args)
    }

    /// `murk circle migrate --to-key FILE --yes`: hand over and stage.
    fn hand_over(&self, name: &str) -> Ran {
        self.hand_over_with(name, &[])
    }

    /// `name` pulls and settles (a signer this machine has not confirmed
    /// yet is accepted with `murk trust`, M2), hands over, commits and
    /// pushes. Returns the run.
    fn hand_over_and_push(&self, name: &str) -> Ran {
        if let Err(e) = self.settle(name) {
            return failed(e);
        }
        let ran = self.hand_over(name);
        if ran.ok
            && let Err(e) = self.w.commit_push(name, &format!("{name} hands over"))
        {
            return failed(e);
        }
        ran
    }

    /// `murk circle migrate --finish --to-key FILE --yes` with `extra`.
    fn finish(&self, name: &str, extra: &[&str]) -> Ran {
        let file = self.pq_file(name).display().to_string();
        let mut args = vec!["circle", "migrate", "--finish", "--to-key", &file, "--yes"];
        args.extend_from_slice(extra);
        driver::murk(self.m(name), &args)
    }

    /// Every member in `names` hands over, then each runs the command again
    /// to stage what the others' handovers made stageable. Every step is a
    /// target; returns whether all ran.
    fn prepare(&self, p: &mut Probe, names: &[&str]) -> bool {
        for round in ["hands over", "stages"] {
            for name in names {
                // Each save of the move is a signed 3.x save: a machine that
                // has not confirmed the saver's key yet accepts it first
                // (M2), as for any 3.x save.
                let ran = match self.settle(name) {
                    Ok(()) => self.hand_over_and_push(name),
                    Err(e) => failed(e),
                };
                p.target(ran.ok, format!("{name} {round}: {}", ran.summary()));
                if !ran.ok {
                    return false;
                }
            }
        }
        true
    }

    /// `by` pulls and switches; the switch is committed, not pushed.
    fn switch(&self, p: &mut Probe, by: &str) -> bool {
        if let Err(e) = self.w.pull(by) {
            p.target(false, format!("{by} pulls before the switch: {e}"));
            return false;
        }
        let ran = self.finish(by, &[]);
        p.target(
            ran.ok,
            format!("{by} switches the vault: {}", ran.summary()),
        );
        ran.ok && self.w.commit(by, "move to post-quantum keys").is_ok()
    }

    /// The whole move: [`Self::prepare`], then `by` switches and pushes.
    fn move_all(&self, p: &mut Probe, names: &[&str], by: &str) -> bool {
        if !self.prepare(p, names) || !self.switch(p, by) {
            return false;
        }
        let pushed = self.w.push(by);
        p.target(pushed.is_ok(), format!("{by} pushes the switch"));
        pushed.is_ok()
    }

    /// [`Self::move_all`] as setup, for a row whose decisive step comes after
    /// the move: a step that fails breaks the scenario instead of failing a
    /// target.
    fn move_setup(&self, names: &[&str], by: &str) -> Result<(), String> {
        self.prepare_setup(names)?;
        self.switch_setup(by)?;
        self.w.push(by)
    }

    /// [`Self::prepare`] as setup: a step that fails breaks the scenario
    /// instead of failing a target.
    fn prepare_setup(&self, names: &[&str]) -> Result<(), String> {
        for round in ["hands over", "stages"] {
            for name in names {
                self.settle(name)?;
                self.hand_over_and_push(name)
                    .need(&format!("{name} {round}"))?;
            }
        }
        Ok(())
    }

    /// [`Self::switch`] as setup: `by` pulls and switches, and the switch is
    /// committed, not pushed.
    fn switch_setup(&self, by: &str) -> Result<(), String> {
        self.w.pull(by)?;
        self.finish(by, &[])
            .need(&format!("{by} switches the vault"))?;
        self.w.commit(by, "move to post-quantum keys")?;
        Ok(())
    }

    /// From now on `name` runs murk with their post-quantum key, as M8 asks,
    /// and passes the legacy key for the comparison of M7.
    fn use_pq(&mut self, name: &str) {
        let mut m = self.m(name).clone();
        m.key_file = self.pq_file(name);
        self.w.adopt(name, m);
        self.moved.insert(name.to_string());
    }

    /// `murk` on `name`'s machine, with the retiring key once moved.
    fn murk(&self, name: &str, args: &[&str]) -> Ran {
        let legacy = legacy_path(&self.w, name).display().to_string();
        let env: Vec<(&str, &str)> = if self.moved.contains(name) {
            vec![(RETIRING_VAR, legacy.as_str())]
        } else {
            Vec::new()
        };
        driver::murk_env(self.m(name), args, &env)
    }

    /// A keyed load on `name`'s machine, with the retiring key once moved.
    fn load(&self, name: &str) -> Ran {
        self.murk(name, &["export", "--json"])
    }

    fn vault(&self, name: &str) -> Result<Vault4, String> {
        Vault4::parse(&self.m(name).vault())
    }

    fn files(&self, name: &str) -> BTreeMap<String, Vec<u8>> {
        driver::trust_files(self.m(name))
    }

    /// Whether `name`'s pin directory holds a post-quantum trust file.
    fn has_pq_records(&self, name: &str) -> bool {
        self.files(name).keys().any(|k| k.starts_with("pq-"))
    }

    /// Put `bytes` on branch `branch`, made from the parent of `by`'s HEAD
    /// (the switch `by` committed), and push it; `by` goes back to `main`.
    fn publish_variant(&self, by: &str, branch: &str, bytes: &[u8]) -> Result<(), String> {
        self.w
            .git(by, &["checkout", "-q", "-B", branch, "HEAD~1"])?;
        self.w.put(by, bytes)?;
        self.w.commit(by, "a variant of the switch")?;
        self.w.git(by, &["push", "-q", "-f", "origin", branch])?;
        self.w.git(by, &["checkout", "-q", "main"])?;
        Ok(())
    }

    /// `name` fetches and checks out `branch` as the remote has it.
    fn checkout(&self, name: &str, branch: &str) -> Result<(), String> {
        self.w.fetch(name)?;
        self.w
            .git(
                name,
                &["checkout", "-q", "-B", branch, &format!("origin/{branch}")],
            )
            .map(|_| ())
    }

    /// `name` checks out `branch` and takes its switch with `murk trust
    /// --yes` (with the legacy key, so every audience is compared): a plain
    /// load of a branch this machine never accepted is history and records
    /// nothing (M6), and `murk trust` records on any branch.
    fn take(&self, name: &str, branch: &str) -> Result<Ran, String> {
        self.checkout(name, branch)?;
        Ok(self.murk(name, &["trust", "--yes"]))
    }

    /// `name` checks out `branch` as the remote has it, then loads. Returns
    /// the load and whether the trust files stayed the same.
    fn judge(&self, name: &str, branch: &str) -> Result<(Ran, bool), String> {
        self.checkout(name, branch)?;
        let before = self.files(name);
        let ran = self.load(name);
        Ok((ran, self.files(name) == before))
    }
}

/// A clone named `name` run with `name`'s legacy key, with the merge driver
/// configured as `murk setup-merge-driver` configures it.
fn legacy_machine(w: &mut World, name: &str) -> Result<(), String> {
    legacy_machine_as(w, name, name)
}

/// A clone named `name`, with its own home directory, run with `person`'s
/// legacy key: a second machine of the same person.
fn legacy_machine_as(w: &mut World, name: &str, person: &str) -> Result<(), String> {
    let m = Machine::clone(w.root.path(), name, &legacy_path(w, person));
    w.adopt(name, m);
    w.git(name, &["config", "merge.murk.name", "murk vault merge"])?;
    w.git(
        name,
        &[
            "config",
            "merge.murk.driver",
            "murk merge-driver -- %O %A %B %P",
        ],
    )
    .map(|_| ())
}

fn legacy_path(w: &World, name: &str) -> PathBuf {
    w.root
        .path()
        .join("keys")
        .join(format!("{name}.legacy.key"))
}

fn failed(stderr: String) -> Ran {
    Ran {
        ok: false,
        code: None,
        stdout: String::new(),
        stderr,
    }
}

fn header_str(v: &Vault4, field: &str) -> Option<String> {
    v.json.get(field)?.as_str().map(str::to_string)
}

/// The fields of a handover statement (M3), parsed from its bytes.
struct Statement {
    vault_id: [u8; 16],
    scheme: String,
    old_recipient: String,
    old_vk: Vec<u8>,
    new_recipient: String,
    new_vk: Vec<u8>,
}

fn take_prefixed<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_at_checked(8)?;
    let n = usize::try_from(u64::from_be_bytes(len.try_into().ok()?)).ok()?;
    let (field, rest) = rest.split_at_checked(n)?;
    *bytes = rest;
    Some(field)
}

fn parse_statement(bytes: &[u8]) -> Option<Statement> {
    let mut rest = bytes
        .strip_prefix(HANDOVER.as_bytes())?
        .strip_prefix(&[0u8])?;
    let (id, after) = rest.split_at_checked(16)?;
    rest = after;
    let scheme = String::from_utf8(take_prefixed(&mut rest)?.to_vec()).ok()?;
    let old_recipient = String::from_utf8(take_prefixed(&mut rest)?.to_vec()).ok()?;
    let old_vk = take_prefixed(&mut rest)?.to_vec();
    let new_recipient = String::from_utf8(take_prefixed(&mut rest)?.to_vec()).ok()?;
    let new_vk = take_prefixed(&mut rest)?.to_vec();
    (rest.len() == 8).then_some(Statement {
        vault_id: id.try_into().ok()?,
        scheme,
        old_recipient,
        old_vk,
        new_recipient,
        new_vk,
    })
}

/// The handovers of a 4.0 vault's `migrated` field: (statement, old_sig,
/// new_sig) bytes.
fn handovers(v: &Vault4) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let Some(list) = v
        .json
        .at(&["migrated", "handovers"])
        .and_then(|h| h.as_array())
    else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|h| {
            let field = |k: &str| h.get(k)?.as_str().and_then(vault4::unb64);
            Some((field("statement")?, field("old_sig")?, field("new_sig")?))
        })
        .collect()
}

/// Flip a bit of the `old_sig` of the statement that hands `old` over, in
/// `migrated`. Returns whether it found one.
fn corrupt_old_sig(v: &mut Vault4, old: &str) -> bool {
    let Some(Json::Arr(list)) = v.json.at_mut(&["migrated", "handovers"]) else {
        return false;
    };
    for h in list.iter_mut() {
        let names_old = h
            .get("statement")
            .and_then(|s| s.as_str())
            .and_then(vault4::unb64)
            .and_then(|s| parse_statement(&s))
            .is_some_and(|s| s.old_recipient == old);
        let sig = h
            .get("old_sig")
            .and_then(|s| s.as_str())
            .and_then(vault4::unb64);
        if let (true, Some(mut sig)) = (names_old, sig)
            && !sig.is_empty()
        {
            sig[0] ^= 1;
            h.set("old_sig", Json::str(vault4::b64(&sig)));
            return true;
        }
    }
    false
}

/// M1: `murk circle migrate` is the one way to 4.0, it keeps the vault id
/// and continues the counter, and `--from-copy` refuses a 3.x vault naming
/// it.
#[test]
fn row_pq_m1_one_way_same_id() {
    check("PQ-M1", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
        t.w.commit_push("alice", "DB")?;
        t.w.pull("bob")?;
        let before = t.vault("bob")?;
        let id = header_str(&before, "vault_id").ok_or("the 3.x vault has an id")?;
        p.require(
            driver::load(t.m("bob"))
                .values()
                .get("DB")
                .map(String::as_str)
                == Some("postgres://one"),
            "bob reads DB from the 3.x vault",
        )?;
        p.reached();
        let copy = driver::murk(t.m("bob"), &["init", "--pq", "--from-copy"]);
        p.note(format!("--from-copy on 3.x: {}", copy.summary()));
        p.target(
            copy.refused() && copy.says("murk circle migrate"),
            "`murk init --pq --from-copy` refuses a 3.x vault and names `murk circle migrate`",
        );
        // The base is the 3.x vault alice switches: the handovers are 3.x
        // saves too, so it is numbered above the vault before them.
        if !t.prepare(p, &["alice", "bob"]) {
            return Ok(());
        }
        t.w.pull("alice")?;
        let generation = t.vault("alice")?.generation();
        if !t.switch(p, "alice") {
            return Ok(());
        }
        let pushed = t.w.push("alice");
        p.target(pushed.is_ok(), "alice pushes the switch");
        let after = t.vault("alice")?;
        p.target(after.is_pq(), "the vault at the path is a 4.0 vault");
        p.target(
            header_str(&after, "vault_id").as_deref() == Some(id.as_str()),
            "the 4.0 vault keeps the 3.x vault id",
        );
        p.target(
            after.generation() == generation + 1,
            format!(
                "the switch is numbered {} (base + 1), not {}",
                generation + 1,
                after.generation()
            ),
        );
        t.use_pq("bob");
        t.w.pull("bob")?;
        let loaded = t.load("bob");
        p.target(
            loaded.ok && loaded.values().get("DB").map(String::as_str) == Some("postgres://one"),
            format!(
                "bob reads DB with his post-quantum key: {}",
                loaded.summary()
            ),
        );
        t.use_pq("alice");
        let again = t.hand_over("alice");
        p.target(
            again.refused() && again.says("already a post-quantum vault"),
            "`murk circle migrate` on a 4.0 vault is refused",
        );
        Ok(())
    });
}

/// M2: any member starts, nothing switches until every member took part, a
/// second run is idempotent, and agent context is refused.
#[test]
fn row_pq_m2_who_takes_part() {
    check("PQ-M2", |p| {
        let t = Team::new(&["alice", "bob"])?;
        let bytes = t.m("alice").vault();
        p.reached();
        let file = t.pq_file("alice").display().to_string();
        let agent = driver::murk_env(
            t.m("alice"),
            &["circle", "migrate", "--to-key", &file, "--yes"],
            &[("MURK_AGENT", "1")],
        );
        p.target(
            agent.refused() && agent.says("binds your identity to a new key"),
            format!("agent context is refused: {}", agent.summary()),
        );
        p.target(
            t.m("alice").vault() == bytes,
            "the refusal leaves the vault byte for byte",
        );
        let started = t.hand_over_and_push("alice");
        p.target(
            started.ok,
            format!("alice starts the move: {}", started.summary()),
        );
        let after = t.m("alice").vault();
        let again = t.hand_over("alice");
        p.target(
            again.ok && t.m("alice").vault() == after,
            format!(
                "a second run with nothing to do writes nothing: {}",
                again.summary()
            ),
        );
        t.w.pull("bob")?;
        let seen = driver::load(t.m("bob"));
        p.target(
            seen.ok && seen.says("1 of 2 members have handed over"),
            format!(
                "bob still loads the 3.x vault and is told the move is under way: {}",
                seen.summary()
            ),
        );
        p.target(
            !t.has_pq_records("bob"),
            "starting writes no post-quantum trust file on bob's machine",
        );
        t.w.pull("alice")?;
        let before = t.m("alice").vault();
        let early = t.finish("alice", &[]);
        p.target(
            early.refused() && early.says("have not handed over") && early.says("bob"),
            format!("the switch waits for bob: {}", early.summary()),
        );
        p.target(
            t.m("alice").vault() == before,
            "the refused switch writes nothing",
        );
        Ok(())
    });
}

/// M3: a judging machine checks each statement in `migrated` (the
/// validator, not the producer): a statement whose legacy signature fails is
/// refused and records nothing, the untouched switch loads; the produced
/// statements follow the encoding; one post-quantum key per legacy key, and
/// `--replace`.
#[test]
fn row_pq_m3_handover_statement() {
    check("PQ-M3", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        p.reached();
        let first = t.hand_over_and_push("alice");
        p.target(first.ok, format!("alice hands over: {}", first.summary()));
        t.w.pull("bob")?;
        let alices = t.pq_file("alice").display().to_string();
        let taken = driver::murk(
            t.m("bob"),
            &["circle", "migrate", "--to-key", &alices, "--yes"],
        );
        p.target(
            taken.refused() && taken.says("already alice's post-quantum key"),
            format!(
                "bob cannot hand over to alice's new key: {}",
                taken.summary()
            ),
        );
        let other = t.w.root.path().join("keys").join("alice-second.key");
        let other = other.display().to_string();
        let replace = driver::murk(
            t.m("alice"),
            &["circle", "migrate", "--to-key", &other, "--yes"],
        );
        p.target(
            replace.refused() && replace.says("--replace"),
            format!("a second handover needs --replace: {}", replace.summary()),
        );
        if !t.prepare(p, &["alice", "bob", "carol"]) || !t.switch(p, "alice") {
            return Ok(());
        }
        let honest = t.m("alice").vault();
        let v = Vault4::parse(&honest)?;
        let id = v.vault_id().ok_or("the 4.0 vault has an id")?;
        let list = handovers(&v);
        p.target(
            list.len() == 3,
            format!("`migrated` holds 3 statements, not {}", list.len()),
        );
        for (statement, old_sig, new_sig) in &list {
            let Some(s) = parse_statement(statement) else {
                p.target(false, "a statement parses by the encoding of M3");
                continue;
            };
            let who = t
                .legacy
                .iter()
                .find(|(_, k)| k.pubkey == s.old_recipient)
                .map(|(n, _)| n.clone())
                .unwrap_or_default();
            p.target(
                !who.is_empty(),
                format!("{} is a member's legacy key", s.old_recipient),
            );
            p.target(
                s.vault_id == id,
                format!("{who}'s statement names the vault id"),
            );
            p.target(
                s.scheme == "ed25519-mldsa44.v1",
                format!("{who}'s scheme is ed25519-mldsa44.v1"),
            );
            if who.is_empty() {
                continue;
            }
            let pq = t.pq(&who);
            p.target(
                s.new_recipient == pq.recipient_str() && s.new_vk == pq.verifying_key(),
                format!("{who}'s statement names their post-quantum key and its verifying key"),
            );
            p.target(
                keys::verify(&s.new_vk, HANDOVER, statement, new_sig),
                format!("{who}'s new key signed the statement with context {HANDOVER}"),
            );
            let old_vk = vault4::b64(&s.old_vk);
            p.target(
                murk_cli::signing::verify(&old_vk, &vault4::b64(old_sig), statement),
                format!("{who}'s legacy key signed the statement"),
            );
        }
        // alice's own code breaks bob's legacy signature in `migrated` and
        // signs the result with her new key.
        let mut forged = v.clone();
        let bobs = t.legacy["bob"].pubkey.clone();
        p.target(
            corrupt_old_sig(&mut forged, &bobs),
            "the switch carries bob's statement",
        );
        forged.sign(&t.pq("alice"));
        t.publish_variant("alice", "forged", &forged.bytes())?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "forged")?;
        p.target(
            ran.refused() && ran.says("hands bob") && ran.says(&bobs),
            format!(
                "carol's machine refuses a statement whose legacy signature fails: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        t.w.push("alice")?;
        let (ran, _) = t.judge("carol", "main")?;
        p.target(
            ran.ok,
            format!(
                "the untouched switch loads on carol's machine: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// M3, current statements: a statement that `--replace` superseded, carried
/// by a switch made on a branch that never saw the replacement, is refused
/// on a machine that saw it.
#[test]
fn row_pq_m3_replay() {
    check("PQ-M3-replay", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol"]) {
            return Ok(());
        }
        t.w.pull("alice")?;
        t.w.git("alice", &["push", "-q", "origin", "HEAD:old"])?;
        t.w.pull("bob")?;
        let second = t.w.root.path().join("keys").join("bob-second.key");
        let second = second.display().to_string();
        let replaced = driver::murk(
            t.m("bob"),
            &[
                "circle",
                "migrate",
                "--to-key",
                &second,
                "--replace",
                "--yes",
            ],
        );
        p.target(
            replaced.ok,
            format!("bob replaces his statement: {}", replaced.summary()),
        );
        if !replaced.ok {
            return Ok(());
        }
        t.w.commit_push("bob", "bob replaces his handover")?;
        t.settle("carol")?;
        // alice never pulled the replacement: she switches `old`.
        t.w.git("alice", &["checkout", "-q", "-B", "old", "origin/old"])?;
        let stale = t.finish("alice", &[]);
        p.target(
            stale.ok,
            format!("alice switches `old`: {}", stale.summary()),
        );
        if !stale.ok {
            return Ok(());
        }
        t.w.commit("alice", "switch old")?;
        t.w.git("alice", &["push", "-q", "-f", "origin", "old"])?;
        let main = t.w.head("carol")?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "old")?;
        p.target(
            ran.refused() && ran.says("not current"),
            format!(
                "carol's machine refuses bob's superseded statement: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        // Until the switch the operator key stays the legacy key (M2): carol
        // switches main with hers.
        let mut carol = t.m("carol").clone();
        carol.key_file = legacy_path(&t.w, "carol");
        t.w.adopt("carol", carol);
        t.moved.remove("carol");
        t.w.git("carol", &["checkout", "-q", "-B", "main", &main])?;
        let done = t.finish("carol", &[]);
        p.target(
            done.ok,
            format!(
                "carol switches main with bob's current statement: {}",
                done.summary()
            ),
        );
        Ok(())
    });
}

/// M3, current statements: a statement made before its key's removal is
/// refused after the key is re-added, also on a branch that still carries
/// it.
#[test]
fn row_pq_m3_readd() {
    check("PQ-M3-readd", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol", "dave"]) {
            return Ok(());
        }
        // dave keeps the state with bob's first statement and pulls no more.
        t.w.pull("dave")?;
        t.w.pull("alice")?;
        driver::murk(t.m("alice"), &["circle", "revoke", "bob"]).need("alice revokes bob")?;
        t.w.commit_push("alice", "revoke bob")?;
        t.settle("carol")?;
        let bobs = t.legacy["bob"].pubkey.clone();
        driver::murk(
            t.m("alice"),
            &["circle", "authorize", &bobs, "--name", "bob"],
        )
        .need("alice authorizes bob again")?;
        t.w.commit_push("alice", "re-add bob")?;
        t.w.pull("carol")?;
        if !driver::load(t.m("carol")).ok {
            driver::murk(t.m("carol"), &["trust", "--re-add", &bobs, "--yes"])
                .need("carol re-adds bob on purpose")?;
        }
        driver::load(t.m("carol")).need("carol loads the re-add")?;
        t.w.git("dave", &["checkout", "-q", "-B", "stale"])?;
        let stale = t.finish("dave", &[]);
        p.target(
            stale.ok,
            format!("dave switches his stale branch: {}", stale.summary()),
        );
        if !stale.ok {
            return Ok(());
        }
        t.w.commit("dave", "switch stale")?;
        t.w.git("dave", &["push", "-q", "-f", "origin", "stale"])?;
        let main = t.w.head("carol")?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "stale")?;
        p.target(
            ran.refused() && ran.says("not current"),
            format!(
                "carol's machine refuses bob's statement from before his removal: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        let bob = t.hand_over_and_push("bob");
        p.target(
            bob.ok,
            format!("bob hands over again after his re-add: {}", bob.summary()),
        );
        // Until the switch the operator key stays the legacy key (M2): carol
        // switches main with hers.
        let mut carol = t.m("carol").clone();
        carol.key_file = legacy_path(&t.w, "carol");
        t.w.adopt("carol", carol);
        t.moved.remove("carol");
        t.w.git("carol", &["checkout", "-q", "-B", "main", &main])?;
        t.w.pull("carol")?;
        let done = t.finish("carol", &[]);
        p.target(
            done.ok,
            format!(
                "carol switches main with bob's new statement: {}",
                done.summary()
            ),
        );
        Ok(())
    });
}

/// M4: a group is staged by its member once its members handed over, a
/// staging goes stale when the group changes, and the switch refuses a stale
/// one.
#[test]
fn row_pq_m4_staging() {
    check("PQ-M4", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        driver::murk(t.m("alice"), &["group", "create", "prod"]).need("alice creates prod")?;
        driver::murk(t.m("alice"), &["group", "add", "prod", "--member", "bob"])
            .need("alice adds bob to prod")?;
        driver::add(t.m("alice"), "P1", "one", Some("prod")).need("alice adds P1 to prod")?;
        t.w.commit_push("alice", "prod")?;
        for who in ["bob", "carol"] {
            t.settle(who)?;
        }
        p.reached();
        for who in ["alice", "bob"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
        }
        // bob runs again once both statements are in the vault, and stages
        // prod (a run that publishes a statement stages no group).
        let staged = t.hand_over_and_push("bob");
        p.target(staged.ok, format!("bob stages prod: {}", staged.summary()));
        t.w.pull("alice")?;
        let changed = driver::add(t.m("alice"), "P1", "two", Some("prod"));
        p.require(
            changed.ok,
            format!("alice changes P1 in 3.x: {}", changed.summary()),
        )?;
        t.w.commit_push("alice", "P1 two")?;
        // bob accepts alice's change of P1 before carol's handover re-signs
        // the vault: carol, outside prod, cannot carry a change of P1 that
        // bob's machine never saw (3.x group values).
        t.settle("bob")?;
        let carol = t.hand_over_and_push("carol");
        p.target(carol.ok, format!("carol hands over: {}", carol.summary()));
        t.w.pull("carol")?;
        let stale = t.finish("carol", &[]);
        p.target(
            stale.refused() && stale.says("group prod"),
            format!(
                "the switch refuses prod's stale staging: {}",
                stale.summary()
            ),
        );
        let restage = t.hand_over_and_push("bob");
        p.target(
            restage.ok,
            format!("bob stages prod again: {}", restage.summary()),
        );
        t.w.pull("carol")?;
        let done = t.finish("carol", &[]);
        p.target(
            done.ok,
            format!(
                "carol, outside prod, switches the vault: {}",
                done.summary()
            ),
        );
        if !done.ok {
            return Ok(());
        }
        t.w.commit_push("carol", "switch")?;
        let v = t.vault("carol")?;
        let by = v
            .json
            .at(&["migrated", "groups", "prod", "by"])
            .and_then(|b| b.as_str())
            .map(str::to_string);
        p.target(
            by.as_deref() == Some(t.legacy["bob"].pubkey.as_str()),
            "`migrated` names bob, a member of prod, as its stager",
        );
        let pq_carol = t.pq("carol");
        p.target(
            v.audience_key(&Aud::Group("prod".into()), &pq_carol)
                .is_none(),
            "carol's new key cannot open prod",
        );
        t.use_pq("alice");
        t.w.pull("alice")?;
        let read = t.load("alice");
        p.target(
            read.values().get("P1").map(String::as_str) == Some("two"),
            format!(
                "alice reads P1's latest value in the 4.0 vault: {}",
                read.summary()
            ),
        );
        Ok(())
    });
}

/// C1 (M4, M6 steps 3 and 4): a stager proves a statement before it wraps a
/// group to the new key. alice holds bob's legacy key only on mallory's word
/// (mallory is outside prod), so her staging of prod under `--yes` is
/// refused, naming bob's pair, and `--pair` lets her go on. carol holds
/// alice's pair only on mallory's word, so the switch, whose prod wrap alice
/// made, is refused on carol's machine until `murk trust` at a terminal.
#[test]
fn row_pq_m4_forged() {
    check("PQ-M4-forged", |p| {
        let mut t = Team::empty(&["alice", "bob", "mallory", "carol"])?;
        t.found("alice")?;
        t.join("alice", "bob")?;
        t.join("alice", "mallory")?;
        t.seed("bob")?;
        t.seed("mallory")?;
        // alice accepts mallory's save: bob's entry reaches her on
        // mallory's word only.
        t.settle("alice")?;
        driver::murk(t.m("alice"), &["group", "create", "prod"]).need("alice creates prod")?;
        driver::murk(t.m("alice"), &["group", "add", "prod", "--member", "bob"])
            .need("alice adds bob to prod")?;
        driver::add(t.m("alice"), "P1", "one", Some("prod")).need("alice adds P1")?;
        t.w.commit_push("alice", "prod")?;
        t.settle("bob")?;
        t.settle("mallory")?;
        // carol joins through mallory: alice and bob reach her on
        // mallory's word.
        t.join("mallory", "carol")?;
        t.seed("carol")?;
        for who in ["alice", "bob", "mallory"] {
            t.settle(who)?;
        }
        p.reached();
        for who in ["carol", "alice", "bob", "mallory"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
            if !ran.ok {
                return Ok(());
            }
        }
        t.w.pull("alice")?;
        let before = t.m("alice").vault();
        let unproven = t.hand_over("alice");
        p.target(
            unproven.refused() && unproven.says("bob") && unproven.says("--pair"),
            format!(
                "alice's staging of prod waits for bob's pair: {}",
                unproven.summary()
            ),
        );
        p.target(t.m("alice").vault() == before, "the refusal writes nothing");
        let bob = t.pq("bob");
        let (r, s) = (bob.recipient_fp().to_string(), bob.signer_fp().to_string());
        let paired = t.hand_over_with("alice", &["--pair", &r, &s]);
        p.target(
            paired.ok,
            format!("with --pair alice stages prod: {}", paired.summary()),
        );
        if !paired.ok {
            return Ok(());
        }
        t.w.commit_push("alice", "alice stages prod")?;
        // mallory saves last, so the base is signed by a key carol
        // confirmed: carol keeps holding alice's pair on mallory's word
        // only, and judges the base without `murk trust` (which would
        // confirm alice's own pair).
        t.settle("mallory")?;
        driver::add(t.m("mallory"), "AFTER", "m", None).need("mallory saves after the staging")?;
        t.w.commit_push("mallory", "mallory saves")?;
        if !t.move_all(p, &[], "mallory") {
            return Ok(());
        }
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "main")?;
        p.target(
            ran.refused() && ran.says("group prod"),
            format!(
                "carol's machine refuses prod's wrap by a stager with no standing in prod here: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.ok,
            format!("`murk trust` at a terminal takes it: {}", review.summary()),
        );
        Ok(())
    });
}

/// M5: the switch waits for every member, carries private values its owner
/// staged, drops grants and is signed by the switcher's new key.
#[test]
fn row_pq_m5_switch() {
    check("PQ-M5", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        driver::add(t.m("alice"), "K", "shared", None).need("alice adds K")?;
        t.w.commit_push("alice", "K")?;
        t.w.pull("bob")?;
        driver::add(t.m("bob"), "K", "bob-own", Some("me")).need("bob adds his own K")?;
        t.w.commit_push("bob", "bob's K")?;
        for who in ["alice", "carol"] {
            t.settle(who)?;
        }
        p.reached();
        for who in ["alice", "carol"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
        }
        t.w.pull("alice")?;
        let before = t.m("alice").vault();
        let early = t.finish("alice", &[]);
        p.target(
            early.refused() && early.says("bob") && early.says("have not handed over"),
            format!("the switch names bob: {}", early.summary()),
        );
        p.target(
            t.m("alice").vault() == before,
            "the refused switch writes nothing",
        );
        let bob = t.hand_over_and_push("bob");
        p.target(
            bob.ok,
            format!(
                "bob hands over and stages his private value: {}",
                bob.summary()
            ),
        );
        if !t.switch(p, "alice") {
            return Ok(());
        }
        t.w.push("alice")?;
        let v = t.vault("alice")?;
        let want: BTreeSet<String> = ["alice", "bob", "carol"]
            .iter()
            .map(|n| t.pq(n).recipient_str())
            .collect();
        let got: BTreeSet<String> = v.recipients().into_iter().collect();
        p.target(got == want, "the recipients are exactly the three new keys");
        p.target(
            v.sig().map(|(s, _, _)| s) == Some(t.pq("alice").recipient_fp().to_string()),
            "the switch is signed by alice's new key",
        );
        p.target(
            v.json.get("agents").is_none(),
            "the switch carries no agent grant",
        );
        p.target(
            v.json.get("migrated").is_some(),
            "the switch has `migrated`",
        );
        t.use_pq("bob");
        t.w.pull("bob")?;
        let read = t.load("bob");
        p.target(
            read.values().get("K").map(String::as_str) == Some("bob-own"),
            format!("bob reads his own K: {}", read.summary()),
        );
        Ok(())
    });
}

/// M6: a machine with 3.x records takes the switch without a review, and
/// each new key gets exactly its legacy key's standing: carol confirmed
/// alice's key herself and holds bob's on alice's word ([`Team::new`]).
#[test]
fn row_pq_m6_continuity() {
    check("PQ-M6", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        let pin = driver::pin_json(t.m("carol")).ok_or("carol has a 3.x pin")?;
        p.note(format!("carol's 3.x added_by: {}", pin["added_by"]));
        p.reached();
        if !t.move_all(p, &["alice", "bob", "carol"], "alice") {
            return Ok(());
        }
        t.use_pq("carol");
        t.w.pull("carol")?;
        let loaded = t.load("carol");
        p.target(
            loaded.ok,
            format!(
                "carol's machine takes the switch with no review: {}",
                loaded.summary()
            ),
        );
        let Some(records) = driver::pq_json(t.m("carol")) else {
            p.target(false, "carol's machine has a post-quantum trust file");
            return Ok(());
        };
        let trusted: Vec<String> = records["trusted"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        for who in ["alice", "bob", "carol"] {
            let fp = t.pq(who).recipient_fp().to_string();
            p.target(
                trusted.contains(&fp),
                format!("{who}'s new key is trusted on carol's machine"),
            );
        }
        let added_by = |who: &str| {
            let fp = t.pq(who).recipient_fp().to_string();
            records["pairs"]
                .as_array()
                .and_then(|a| a.iter().find(|e| e["recipient"] == fp.as_str()))
                .map(|e| e["added_by"].as_str().map(str::to_string))
        };
        p.target(
            added_by("alice") == Some(None),
            "alice's pair is independent on carol's machine, as her legacy entry was",
        );
        p.target(
            added_by("bob") == Some(Some(t.pq("alice").recipient_fp().to_string())),
            "bob's pair is held on alice's new key's word, as his legacy entry was on alice's",
        );
        p.target(
            !records["migration"].is_null(),
            "carol's trust file records the move",
        );
        Ok(())
    });
}

/// Build the team of PQ-M6-unproven and PQ-M6-tombstone: carol joins
/// through mallory and never holds any verifying key of bob's legacy key,
/// and the last 3.x save before the switch is mallory's, which carries no
/// entry for bob. `before_carol` runs after mallory settles and before
/// carol joins.
fn unproven_team(before_carol: impl FnOnce(&Team) -> Result<(), String>) -> Result<Team, String> {
    unproven_team_of(&["carol"], before_carol)
}

/// [`unproven_team`] with each of `joiners` joining through mallory, one
/// after another: none of them holds a key of bob's legacy key.
fn unproven_team_of(
    joiners: &[&str],
    before_carol: impl FnOnce(&Team) -> Result<(), String>,
) -> Result<Team, String> {
    let mut names = vec!["alice", "bob", "mallory"];
    names.extend_from_slice(joiners);
    let mut t = Team::empty(&names)?;
    t.found("alice")?;
    t.join("alice", "bob")?;
    t.join("alice", "mallory")?;
    t.seed("bob")?;
    t.seed("alice")?;
    t.settle("mallory")?;
    before_carol(&t)?;
    for joiner in joiners {
        t.join("mallory", joiner)?;
        t.seed(joiner)?;
        t.settle("mallory")?;
    }
    for who in ["alice", "bob", "mallory"] {
        t.settle(who)?;
    }
    Ok(t)
}

/// What PQ-M6-private-owner's rows run before carol joins: bob adds his own K,
/// and mallory's save carries it to carol.
fn bob_adds_k(t: &Team) -> Result<(), String> {
    t.settle("bob")?;
    driver::add(t.m("bob"), "K", "bob-own", Some("me")).need("bob adds his own K")?;
    t.w.commit_push("bob", "bob's own K")?;
    t.settle("mallory")
}

/// The order of PQ-M6-unproven's move: carol first, so that she never loads
/// a vault bob signed; alice after bob, so that mallory, who never confirmed
/// bob's key, loads alice's save; mallory last, so that the base is hers.
const UNPROVEN_ORDER: [&str; 4] = ["carol", "bob", "alice", "mallory"];

/// The ways a run where no person answers a review: `murk trust --yes`,
/// `murk trust` in agent context, under `MURK_STRICT`, and with no terminal,
/// each with `y` piped on stdin, which never answers a review. Each must
/// refuse a move or an audience that only a person may accept.
fn unattended_trusts(t: &Team, who: &str) -> Vec<(&'static str, Ran)> {
    let legacy = legacy_path(&t.w, who).display().to_string();
    let env = [(RETIRING_VAR, legacy.as_str())];
    let agent = [(RETIRING_VAR, legacy.as_str()), ("MURK_AGENT", "1")];
    let strict = [(RETIRING_VAR, legacy.as_str()), ("MURK_STRICT", "1")];
    let yes = "y\ny\ny\n";
    vec![
        (
            "murk trust --yes",
            driver::murk_env_in(t.m(who), &["trust", "--yes"], &env, yes),
        ),
        (
            "murk trust in agent context",
            driver::murk_env_in(t.m(who), &["trust"], &agent, yes),
        ),
        (
            "murk trust under MURK_STRICT",
            driver::murk_env_in(t.m(who), &["trust"], &strict, yes),
        ),
        (
            "murk trust with no terminal",
            driver::murk_env_in(t.m(who), &["trust"], &env, yes),
        ),
    ]
}

/// What a run of [`unattended_trusts`] named `what` says when it refuses:
/// `murk trust` in agent context is refused before any review, as an agent's
/// trust; the others say `reason`.
fn unattended_reason<'a>(what: &str, reason: &'a str) -> &'a str {
    if what == "murk trust in agent context" {
        AGENT_TRUST_REFUSED
    } else {
        reason
    }
}

/// S4 and C1 (M6 step 4): a statement that no key on carol's machine proves
/// leaves bob's legacy key unresolved there, so the switch is refused
/// there: by a load, which names bob and the ways forward, and by every
/// `murk trust` that no person answers (`--yes`, agent context, no
/// terminal). Each records nothing. Only `murk trust` at a terminal takes
/// it: the review says the statement is unproven and that accepting puts
/// bob's new key in his place; bob's new key is then not trusted, and bob's
/// first signed 4.0 save waits for `murk trust`.
///
/// Mutant: the judgement takes an unproven statement outside the review.
#[test]
fn row_pq_m6_unproven() {
    check("PQ-M6-unproven", |p| {
        let mut t = unproven_team(|_| Ok(()))?;
        p.reached();
        for who in UNPROVEN_ORDER {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
            if !ran.ok {
                return Ok(());
            }
        }
        if !t.move_all(p, &[], "alice") {
            return Ok(());
        }
        t.use_pq("carol");
        t.w.pull("carol")?;
        let before = t.files("carol");
        let refused = t.load("carol");
        p.target(
            refused.refused()
                && refused.says("bob")
                && refused.says("not proven on this machine")
                && refused.says("murk circle revoke")
                && refused.says("murk trust"),
            format!(
                "carol's machine refuses the switch while bob's handover is unproven there, naming bob and the ways forward: {}",
                refused.summary()
            ),
        );
        p.target(t.files("carol") == before, "the refusal records nothing");
        for (what, ran) in unattended_trusts(&t, "carol") {
            p.target(
                ran.refused() && t.files("carol") == before,
                format!(
                    "{what} refuses the unproven statement and records nothing: {}",
                    ran.summary()
                ),
            );
        }
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let review = terminal::on_terminal(
            t.m("carol"),
            &["trust".to_string()],
            &[(RETIRING_VAR, legacy.as_str())],
            &["y", "n"].map(String::from),
            true,
        );
        p.target(
            review.ok,
            format!(
                "`murk trust` at a terminal takes the switch: {}",
                review.summary()
            ),
        );
        p.target(
            review.says("UNPROVEN") && review.says("in bob's place"),
            "the review says bob's handover is unproven and that accepting puts his new key in his place",
        );
        let loaded = t.load("carol");
        p.target(
            loaded.ok,
            format!("the switch then loads: {}", loaded.summary()),
        );
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        let trusted = driver::pq_json(t.m("carol"))
            .and_then(|r| r["trusted"].as_array().cloned())
            .unwrap_or_default();
        p.target(
            !trusted.iter().any(|x| x.as_str() == Some(bob_fp.as_str())),
            "bob's new key is not trusted on carol's machine",
        );
        t.use_pq("bob");
        t.w.pull("bob")?;
        let saved = t.murk("bob", &["describe", "SEED_BOB", "bob writes"]);
        p.target(
            saved.ok,
            format!("bob saves with his new key: {}", saved.summary()),
        );
        t.w.commit_push("bob", "bob's first 4.0 save")?;
        t.w.pull("carol")?;
        let before = t.files("carol");
        let refused = t.load("carol");
        p.target(
            refused.refused() && refused.says("murk trust"),
            format!(
                "bob's signature waits for `murk trust` on carol's machine: {}",
                refused.summary()
            ),
        );
        p.target(t.files("carol") == before, "the refusal records nothing");
        let accepted = t.murk("carol", &["trust", "--yes"]);
        p.target(
            accepted.ok,
            format!("`murk trust` accepts bob's save: {}", accepted.summary()),
        );
        Ok(())
    });
}

/// The world of PQ-M6-unproven:recover-ci: every member hands over on main
/// in PQ-M6-unproven's order; mallory switches a branch `other`, and carol's
/// machine records that switch at a terminal, bob's handover unproven there;
/// then alice switches main, the move the team keeps. Returns the team with
/// carol on main.
fn unproven_recovery_world() -> Result<Team, String> {
    let mut t = unproven_team(|_| Ok(()))?;
    for who in UNPROVEN_ORDER {
        t.hand_over_and_push(who)
            .need(&format!("{who} hands over"))?;
    }
    t.w.pull("mallory")?;
    t.w.git("mallory", &["checkout", "-q", "-B", "other"])?;
    t.finish("mallory", &[]).need("mallory switches `other`")?;
    t.w.commit("mallory", "switch other")?;
    t.w.git("mallory", &["push", "-q", "origin", "other"])?;
    t.use_pq("carol");
    t.checkout("carol", "other")?;
    let legacy = legacy_path(&t.w, "carol").display().to_string();
    terminal::on_terminal(
        t.m("carol"),
        &["trust".to_string()],
        &[(RETIRING_VAR, legacy.as_str())],
        &["y", "n"].map(String::from),
        false,
    )
    .need("carol's machine records `other`'s switch at a terminal")?;
    t.switch_setup("alice")?;
    t.w.push("alice")?;
    t.checkout("carol", "main")?;
    Ok(t)
}

/// M10 and M6 step 4: the review of a recovery runs no person's review under
/// CI either. In [`unproven_recovery_world`], carol's `murk trust` of the
/// kept switch on a pseudo-terminal with `CI=1`, answering yes, refuses it
/// while bob's handover is unproven there, names CI, and writes nothing:
/// every file in carol's home directory and checkout, `.git` included, is as
/// it was, so the dropped move stays the one recorded.
///
/// Mutant: the review of a recovery takes an unproven statement under CI.
#[test]
fn row_pq_m6_unproven_recover_ci() {
    check("PQ-M6-unproven:recover-ci", |p| {
        let t = unproven_recovery_world()?;
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let before = every_file(t.m("carol"));
        p.reached();
        let review = terminal::on_terminal(
            t.m("carol"),
            &["trust".to_string()],
            &[(RETIRING_VAR, legacy.as_str()), ("CI", "1")],
            &["y", "n"].map(String::from),
            false,
        );
        p.target(
            review.refused()
                && review.says("another move than the one this machine recorded")
                && review.says("unproven handover of bob")
                && review.says("under CI"),
            format!(
                "the recovery review on a terminal under CI refuses bob's unproven statement: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            moved.is_empty(),
            format!("the refusal writes nothing: {moved:?}"),
        );
        Ok(())
    });
}

/// M6 step 4 and M14: CI runs no person's review, even with a terminal
/// attached. In the world of PQ-M6-unproven, carol's `murk trust` on a
/// pseudo-terminal with `CI=1`, answering yes, refuses the move whose
/// statement for bob is unproven there, names CI, and writes nothing: every
/// file in carol's home directory and checkout, `.git` included, is as it
/// was, so no trust file records bob's statement.
///
/// Mutant: the review of a move takes an unproven statement under CI.
#[test]
fn row_pq_m6_unproven_ci() {
    check("PQ-M6-unproven:ci", |p| {
        let mut t = unproven_team(|_| Ok(()))?;
        for who in UNPROVEN_ORDER {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.move_setup(&[], "alice")?;
        t.use_pq("carol");
        t.w.pull("carol")?;
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let before = every_file(t.m("carol"));
        p.reached();
        let review = terminal::on_terminal(
            t.m("carol"),
            &["trust".to_string()],
            &[(RETIRING_VAR, legacy.as_str()), ("CI", "1")],
            &["y", "n"].map(String::from),
            false,
        );
        p.target(
            review.refused() && review.says("unproven handover of bob") && review.says("under CI"),
            format!(
                "`murk trust` on a terminal under CI refuses bob's unproven statement: {}",
                review.summary()
            ),
        );
        p.target(
            review.says(
                "CI is set in this environment; if this is not CI, unset CI and run the command again.",
            ),
            format!(
                "the refusal names the CI variable and the way on outside CI: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            moved.is_empty(),
            format!("the refusal writes nothing: {moved:?}"),
        );
        Ok(())
    });
}

/// M6 step 4 and M14, with the values CI systems set: `CI` counts as set for
/// every value but unset, empty, `0`, `false`, `no` and `off`, and so does a
/// value that is not valid text. In the world of PQ-M6-unproven, carol's
/// `murk trust` on a pseudo-terminal, answering yes, with `CI=on`,
/// `CI=enabled` and (on Unix) a `CI` that is not valid text, refuses the move
/// whose statement for bob is unproven there as `CI=1` does, names CI and
/// writes nothing. With `CI=false` the review is not refused under CI (she
/// answers no), and with an empty `CI` she takes the move at the terminal.
///
/// Mutant: read `CI` as only `1`, `true` and `yes`.
#[test]
fn row_pq_m6_unproven_ci_values() {
    check("PQ-M6-unproven:ci-values", |p| {
        let mut t = unproven_team(|_| Ok(()))?;
        for who in UNPROVEN_ORDER {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.move_setup(&[], "alice")?;
        t.use_pq("carol");
        t.w.pull("carol")?;
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let before = every_file(t.m("carol"));
        let review = |ci: &std::ffi::OsStr, answers: &[&str]| {
            let mut cmd = terminal::std_command(t.m("carol"), &[(RETIRING_VAR, legacy.as_str())]);
            cmd.arg("trust")
                .env("CI", ci)
                .env("NO_COLOR", "1")
                .env("TERM", "dumb");
            terminal::run_on_pty(
                cmd,
                &answers.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                None,
            )
        };
        let mut refusing: Vec<(&str, std::ffi::OsString)> =
            vec![("CI=on", "on".into()), ("CI=enabled", "enabled".into())];
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            refusing.push((
                "a CI that is not valid text",
                std::ffi::OsString::from_vec(vec![0xff]),
            ));
        }
        p.reached();
        for (what, ci) in &refusing {
            let ran = review(ci, &["y", "n"]);
            p.target(
                ran.refused() && ran.says("unproven handover of bob") && ran.says("under CI"),
                format!(
                    "`murk trust` on a terminal with {what} refuses bob's unproven statement under CI: {}",
                    ran.summary()
                ),
            );
            let moved = changed_files(&before, &every_file(t.m("carol")));
            p.target(
                moved.is_empty(),
                format!("with {what} the refusal writes nothing: {moved:?}"),
            );
        }
        let declined = review(std::ffi::OsStr::new("false"), &["n", "n"]);
        p.target(
            !declined.says("under CI"),
            format!(
                "with CI=false the review is not refused under CI: {}",
                declined.summary()
            ),
        );
        let taken = review(std::ffi::OsStr::new(""), &["y", "n"]);
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            taken.ok && !taken.says("under CI") && !moved.is_empty(),
            format!(
                "with an empty CI carol takes the move at the terminal: {}",
                taken.summary()
            ),
        );
        Ok(())
    });
}

/// `who`'s `murk trust` with their legacy key on a pseudo-terminal,
/// answering yes, with `MURK_TRUSTED_SIGNERS` set to `signers` (`None`:
/// unset).
fn trust_with_signers(t: &Team, who: &str, signers: Option<&std::ffi::OsStr>) -> Ran {
    let legacy = legacy_path(&t.w, who).display().to_string();
    let mut cmd = terminal::std_command(t.m(who), &[(RETIRING_VAR, legacy.as_str())]);
    cmd.arg("trust").env("NO_COLOR", "1").env("TERM", "dumb");
    if let Some(value) = signers {
        cmd.env("MURK_TRUSTED_SIGNERS", value);
    }
    terminal::run_on_pty(cmd, &["y", "n"].map(String::from), None)
}

/// Rule 8 and M10: `murk trust` refuses a `MURK_TRUSTED_SIGNERS` murk cannot
/// use before the review of a recovery asks or writes anything. In
/// [`unproven_recovery_world`], carol's `murk trust` of the kept switch on a
/// pseudo-terminal, answering yes, with an empty `MURK_TRUSTED_SIGNERS` (a
/// missing CI secret) refuses naming the variable before it shows the
/// recovery (where it could ask which kept pin judges the path), and every
/// file in carol's home directory and checkout, `.git` included, is as it
/// was. Unset, she takes the kept move.
///
/// Mutant: `murk trust` checks the variable only in the review of a vault
/// that is no move.
#[test]
fn row_pq_t_env_recovery() {
    check("PQ-T-env:recovery", |p| {
        let t = unproven_recovery_world()?;
        let before = every_file(t.m("carol"));
        p.reached();
        let refused = trust_with_signers(&t, "carol", Some(std::ffi::OsStr::new("")));
        p.target(
            refused.refused()
                && refused.says("MURK_TRUSTED_SIGNERS is set but names no signer")
                && !refused.says("another move than the one this machine recorded"),
            format!(
                "the recovery review with an empty MURK_TRUSTED_SIGNERS refuses naming it, before it shows the recovery: {}",
                refused.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            moved.is_empty(),
            format!("the refusal writes nothing: {moved:?}"),
        );
        let taken = trust_with_signers(&t, "carol", None);
        p.target(
            taken.ok && taken.says("the kept move replaces the one this machine recorded"),
            format!("unset, carol takes the kept move: {}", taken.summary()),
        );
        Ok(())
    });
}

/// Rule 8 and M6: `murk trust` refuses a `MURK_TRUSTED_SIGNERS` murk cannot
/// use before the review of a move asks or writes anything. In the world of
/// PQ-M6-unproven, carol's `murk trust` of the move on a pseudo-terminal,
/// answering yes, with an empty `MURK_TRUSTED_SIGNERS` refuses naming the
/// variable before it shows the move, and every file in carol's home
/// directory and checkout, `.git` included, is as it was. Unset, she takes
/// the move.
///
/// Mutant: every reader on the path of `murk trust` of a move (the check at
/// its start, the preflight and the judgement) takes a value murk cannot use
/// for unset.
#[test]
fn row_pq_t_env_move() {
    check("PQ-T-env:move", |p| {
        let mut t = unproven_team(|_| Ok(()))?;
        for who in UNPROVEN_ORDER {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.move_setup(&[], "alice")?;
        t.use_pq("carol");
        t.w.pull("carol")?;
        let before = every_file(t.m("carol"));
        p.reached();
        let refused = trust_with_signers(&t, "carol", Some(std::ffi::OsStr::new("")));
        p.target(
            refused.refused()
                && refused.says("MURK_TRUSTED_SIGNERS is set but names no signer")
                && !refused.says("this vault moved from 3.x"),
            format!(
                "the review of the move with an empty MURK_TRUSTED_SIGNERS refuses naming it, before it shows the move: {}",
                refused.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            moved.is_empty(),
            format!("the refusal writes nothing: {moved:?}"),
        );
        let taken = trust_with_signers(&t, "carol", None);
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            taken.ok && !moved.is_empty(),
            format!("unset, carol takes the move: {}", taken.summary()),
        );
        Ok(())
    });
}

/// What `murk trust` says under `MURK_AGENT`, on a vault of either format.
const AGENT_TRUST_REFUSED: &str = "murk trust is refused under MURK_AGENT";

/// One way into `murk trust`: what it is, its arguments and its environment.
type TrustCase<'a> = (&'a str, Vec<&'a str>, Vec<(&'a str, &'a str)>);

/// `murk trust ARGS` on `m` at a pseudo-terminal, answering yes, with `env`.
fn trust_on_terminal(m: &Machine, args: &[&str], env: &[(&str, &str)]) -> Ran {
    let args: Vec<String> = std::iter::once("trust")
        .chain(args.iter().copied())
        .map(String::from)
        .collect();
    terminal::on_terminal(m, &args, env, &["y", "y", "y"].map(String::from), false)
}

/// Rule 6 for agents: under `MURK_AGENT`, `murk trust` of a post-quantum
/// vault, with any flag but `--print-key`, is refused as it is for a 3.x
/// vault, before it takes a lock, shows a review, asks or writes anything.
/// The decisive step is a review on a machine with no trust records for the
/// vault, at a terminal, answering yes. The cases: `--yes`, `--re-add`,
/// `--shares-identity-with`, `--unverify`, `--forget-branch`, an empty
/// `MURK_TRUSTED_SIGNERS` (the agent refusal comes first), a vault file that
/// does not parse, a vault path that is a directory, a FIFO (Unix) or no
/// file at all, `--unverify` and `--forget-branch` on a cut 4.0 file and on a
/// 3.x vault, a move from 3.x whose statements are all proven, and a
/// recovery. Each says the same refusal and leaves every file in the home
/// directory and checkout, `.git` included, as it was. `--print-key` still
/// prints the pair entry.
///
/// Mutant: `murk trust` does not check for agent context before it tells
/// the vault's format.
#[test]
fn row_pq_t_agent_trust() {
    check("PQ-T-agent-trust", |p| {
        let agent = [("MURK_AGENT", "1")];
        let mut w = World::team(&["alice", "bob"])?;
        driver::add(w.m("bob"), "X", "x-1", None).need("bob adds X")?;
        w.commit_push("bob", "bob adds X")?;
        let fresh = w.machine("alice-new", "alice")?;
        let bob_fp = w.key("bob").recipient_fp().to_string();
        let refused_alike = |p: &mut Probe,
                             m: &Machine,
                             what: &str,
                             ran: &Ran,
                             before: &BTreeMap<PathBuf, Vec<u8>>| {
            let moved = changed_files(before, &every_file(m));
            p.target(
                ran.refused()
                    && ran.says(AGENT_TRUST_REFUSED)
                    && ran.says("in a shell without MURK_AGENT"),
                format!("{what} is refused as an agent's trust: {}", ran.summary()),
            );
            p.target(
                moved.is_empty(),
                format!("{what} writes nothing: {moved:?}"),
            );
        };

        let before = every_file(&fresh);
        p.reached();
        let ran = trust_on_terminal(&fresh, &[], &agent);
        refused_alike(
            p,
            &fresh,
            "a review at a terminal under MURK_AGENT",
            &ran,
            &before,
        );
        let cases: [TrustCase; 7] = [
            ("`murk trust --yes`", vec!["trust", "--yes"], agent.to_vec()),
            (
                "`murk trust --re-add`",
                vec!["trust", "--re-add", &bob_fp],
                agent.to_vec(),
            ),
            (
                "`murk trust --shares-identity-with`",
                vec!["trust", "--shares-identity-with", "other.murk"],
                agent.to_vec(),
            ),
            (
                "`murk trust --unverify`",
                vec!["trust", "--unverify", &bob_fp],
                agent.to_vec(),
            ),
            (
                "`murk trust --forget-branch`",
                vec!["trust", "--forget-branch", "gone", "--yes"],
                agent.to_vec(),
            ),
            (
                "`murk trust` with an empty MURK_TRUSTED_SIGNERS",
                vec!["trust", "--yes"],
                vec![("MURK_AGENT", "1"), ("MURK_TRUSTED_SIGNERS", "")],
            ),
            ("a run with no terminal", vec!["trust"], agent.to_vec()),
        ];
        for (what, args, env) in cases {
            let before = every_file(&fresh);
            let ran = driver::murk_env(&fresh, &args, &env);
            refused_alike(p, &fresh, what, &ran, &before);
        }
        let printed = driver::murk_env(&fresh, &["trust", "--print-key"], &agent);
        p.target(
            printed.ok && printed.stdout.starts_with("pq SHA256:"),
            format!(
                "`murk trust --print-key` still prints the pair entry: {}",
                printed.summary()
            ),
        );

        // A vault file that does not parse: half of the real one.
        let bytes = fresh.vault();
        std::fs::write(fresh.dir.join(".murk"), &bytes[..bytes.len() / 2])
            .map_err(|e| format!("cut the vault file: {e}"))?;
        let before_cut = every_file(&fresh);
        let ran = driver::murk_env(&fresh, &["trust", "--yes"], &agent);
        refused_alike(
            p,
            &fresh,
            "`murk trust` of a vault file that does not parse",
            &ran,
            &before_cut,
        );

        // Paths whose format murk cannot tell: the refusal comes first.
        std::fs::create_dir(fresh.dir.join("vault.d")).map_err(|e| format!("mkdir: {e}"))?;
        let flags: [&[&str]; 2] = [&["--unverify", &bob_fp], &["--forget-branch", "gone"]];
        let mut odd: Vec<(String, Vec<&str>)> = vec![
            ("a directory".into(), vec!["trust", "--vault", "vault.d"]),
            (
                "no vault file".into(),
                vec!["trust", "--vault", "missing.murk"],
            ),
        ];
        for flag in flags {
            let mut args = vec!["trust"];
            args.extend_from_slice(flag);
            odd.push((format!("`murk trust {}` of a cut 4.0 file", flag[0]), args));
        }
        for (what, args) in odd {
            let before = every_file(&fresh);
            let ran = driver::murk_env(&fresh, &args, &agent);
            refused_alike(p, &fresh, &what, &ran, &before);
        }
        #[cfg(unix)]
        {
            // Outside the checkout and home, so no snapshot reads it.
            let dir = tempfile::TempDir::new().map_err(|e| e.to_string())?;
            let fifo = dir.path().join("vault.fifo");
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map_err(|e| format!("mkfifo: {e}"))?;
            p.require(made.success(), "mkfifo makes the FIFO")?;
            let fifo = fifo.display().to_string();
            let before = every_file(&fresh);
            let ran = driver::murk_env(&fresh, &["trust", "--yes", "--vault", &fifo], &agent);
            refused_alike(p, &fresh, "a FIFO at the vault path", &ran, &before);
        }

        // A move from 3.x whose statements are all proven.
        let mut t = Team::new(&["alice", "bob"])?;
        // `--unverify` and `--forget-branch` on a 3.x vault.
        for flag in flags {
            let mut args = vec!["trust"];
            args.extend_from_slice(flag);
            let before = every_file(t.m("bob"));
            let ran = driver::murk_env(t.m("bob"), &args, &agent);
            refused_alike(
                p,
                t.m("bob"),
                &format!("`murk trust {}` of a 3.x vault", flag[0]),
                &ran,
                &before,
            );
        }
        for who in ["bob", "alice"] {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.move_setup(&[], "alice")?;
        t.use_pq("bob");
        t.w.pull("bob")?;
        let before_move = every_file(t.m("bob"));
        let legacy = legacy_path(&t.w, "bob").display().to_string();
        let ran = trust_on_terminal(
            t.m("bob"),
            &[],
            &[(RETIRING_VAR, legacy.as_str()), ("MURK_AGENT", "1")],
        );
        refused_alike(
            p,
            t.m("bob"),
            "the review of a proven move under MURK_AGENT",
            &ran,
            &before_move,
        );
        let taken = trust_on_terminal(t.m("bob"), &[], &[(RETIRING_VAR, legacy.as_str())]);
        p.target(
            taken.ok && !changed_files(&before_move, &every_file(t.m("bob"))).is_empty(),
            format!(
                "without MURK_AGENT, bob takes the proven move: {}",
                taken.summary()
            ),
        );

        // A recovery refuses with the same refusal, not one of its own.
        let r = unproven_recovery_world()?;
        let before_recovery = every_file(r.m("carol"));
        let legacy = legacy_path(&r.w, "carol").display().to_string();
        let ran = trust_on_terminal(
            r.m("carol"),
            &[],
            &[(RETIRING_VAR, legacy.as_str()), ("MURK_AGENT", "1")],
        );
        refused_alike(
            p,
            r.m("carol"),
            "the review of a recovery under MURK_AGENT",
            &ran,
            &before_recovery,
        );
        p.target(
            !ran.says("never under agent context"),
            format!(
                "a recovery says one refusal under MURK_AGENT: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// Run `murk ARGS` on `m` with stderr closed (Unix): a warning murk cannot
/// write must not stop the save.
#[cfg(unix)]
fn murk_stderr_closed(m: &Machine, args: &[&str], stdin: &str) -> Ran {
    use std::io::Write as _;
    let base = m.murk();
    let mut cmd = std::process::Command::new("sh");
    terminal::carry_env(&base, &mut cmd);
    cmd.arg("-c")
        .arg("exec 2>&-; exec \"$0\" \"$@\"")
        .arg(base.get_program())
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn sh");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait");
    Ran {
        ok: out.status.success(),
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::new(),
    }
}

/// Set the mode of `m`'s checkout: 0300 lets murk write and rename in it but
/// not open it, so the fsync of the directory after a rename fails.
#[cfg(unix)]
fn checkout_mode(m: &Machine, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&m.dir, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {mode:o} {}: {e}", m.dir.display()))
}

#[cfg(unix)]
const SYNC_WARNING: &str = "could not sync directory .";

/// Durability (SPEC.md, File Format and Publication and locks): when the
/// fsync of the folder after a published vault fails, murk warns that the
/// save may not survive a crash and goes on to record it, for a vault named
/// without a folder (`.murk`). The decisive step is a save of a post-quantum
/// vault in a checkout murk can write but not open. The cases: the same save
/// with stderr closed (no warning can be written, the save still stands), a
/// 3.x save, and the switch of a move from 3.x (`circle migrate --finish`),
/// which the move records. Unix only: murk syncs folders only there.
///
/// Mutant: a failed folder sync says nothing.
#[test]
fn row_pq_t_sync_warning() {
    #[cfg(not(unix))]
    not_applicable("PQ-T-sync-warning", "murk syncs a folder only on Unix");
    #[cfg(unix)]
    check("PQ-T-sync-warning", |p| {
        let w = World::team(&["alice"])?;
        let alice = w.m("alice");
        checkout_mode(alice, 0o300)?;
        p.reached();
        let saved = driver::add(alice, "SYNCED", "s-1", None);
        let closed = murk_stderr_closed(alice, &["add", "SYNCED_QUIET"], "q-1");
        checkout_mode(alice, 0o700)?;
        p.target(
            saved.ok && saved.says(SYNC_WARNING) && saved.says("may not survive a crash"),
            format!(
                "a 4.0 save whose folder sync fails warns and succeeds: {}",
                saved.summary()
            ),
        );
        let values = driver::load(alice).values();
        p.target(
            values.get("SYNCED").map(String::as_str) == Some("s-1"),
            format!("the 4.0 save is recorded: {values:?}"),
        );
        p.target(
            closed.ok && values.get("SYNCED_QUIET").map(String::as_str) == Some("q-1"),
            format!(
                "with stderr closed the 4.0 save still succeeds: {} {values:?}",
                closed.summary()
            ),
        );

        let mut t = Team::new(&["alice", "bob"])?;
        checkout_mode(t.m("bob"), 0o300)?;
        let legacy = t.murk("bob", &["describe", "SEED_BOB", "after the sync"]);
        checkout_mode(t.m("bob"), 0o700)?;
        p.target(
            legacy.ok && legacy.says(SYNC_WARNING),
            format!(
                "a 3.x save whose folder sync fails warns and succeeds: {}",
                legacy.summary()
            ),
        );
        for who in ["bob", "alice"] {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.w.pull("alice")?;
        checkout_mode(t.m("alice"), 0o300)?;
        let switched = t.finish("alice", &[]);
        checkout_mode(t.m("alice"), 0o700)?;
        p.target(
            switched.ok && switched.says(SYNC_WARNING) && t.has_pq_records("alice"),
            format!("the switch of a move warns when its folder sync fails, and the move is recorded: {}", switched.summary()),
        );
        t.use_pq("alice");
        Ok(())
    });
}

/// S4: bob is the only former member of `ops` on carol's machine, and his
/// statement is unproven there, so the switch is refused there; `murk
/// trust` at a terminal takes it, putting bob's new key in his place in the
/// deleted group's standing, so alice's re-creation of `ops` after the move
/// is refused; once alice revokes bob's new key on purpose, it loads.
#[test]
fn row_pq_m6_tombstone() {
    check("PQ-M6-tombstone", |p| {
        let mut t = unproven_team(|t| {
            // bob makes ops; mallory's save carries it to carol.
            t.settle("bob")?;
            driver::murk(t.m("bob"), &["group", "create", "ops"]).need("bob creates ops")?;
            t.w.commit_push("bob", "ops")?;
            t.settle("mallory")?;
            driver::describe(t.m("mallory"), "SEED_MALLORY", "carries ops")
                .need("mallory saves")?;
            t.w.commit_push("mallory", "mallory saves")
        })?;
        // bob deletes ops; mallory's save carries the deletion to carol.
        t.settle("bob")?;
        driver::murk(t.m("bob"), &["group", "rm", "ops"]).need("bob deletes ops")?;
        t.w.commit_push("bob", "ops deleted")?;
        t.settle("mallory")?;
        driver::describe(t.m("mallory"), "SEED_MALLORY", "carries the deletion")
            .need("mallory saves")?;
        t.w.commit_push("mallory", "mallory saves")?;
        t.w.pull("carol")?;
        if !driver::load(t.m("carol")).ok {
            driver::murk(t.m("carol"), &["trust", "--yes"]).need("carol accepts the deletion")?;
        }
        p.require(
            driver::deleted_group_held(t.m("carol"), "ops"),
            "carol's records hold ops as deleted",
        )?;
        for who in ["alice", "bob"] {
            t.settle(who)?;
        }
        p.reached();
        for who in UNPROVEN_ORDER {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
            if !ran.ok {
                return Ok(());
            }
        }
        if !t.move_all(p, &[], "alice") {
            return Ok(());
        }
        t.use_pq("carol");
        t.w.pull("carol")?;
        let refused = t.load("carol");
        p.target(
            refused.refused() && refused.says("bob"),
            format!(
                "carol's machine refuses the switch while bob's handover is unproven there: {}",
                refused.summary()
            ),
        );
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.ok,
            format!(
                "`murk trust` at a terminal takes the switch: {}",
                review.summary()
            ),
        );
        let loaded = t.load("carol");
        p.target(
            loaded.ok,
            format!(
                "carol's machine then loads the switch: {}",
                loaded.summary()
            ),
        );
        t.use_pq("alice");
        let made = t.murk("alice", &["group", "create", "ops"]);
        p.target(
            made.ok,
            format!("alice creates ops again: {}", made.summary()),
        );
        t.w.commit_push("alice", "ops again")?;
        t.w.pull("carol")?;
        let before = t.files("carol");
        let refused = t.load("carol");
        p.target(
            refused.refused() && refused.says("ops"),
            format!(
                "carol's machine refuses the re-creation of ops: {}",
                refused.summary()
            ),
        );
        p.target(t.files("carol") == before, "the refusal records nothing");
        let revoked = t.murk("alice", &["circle", "revoke", "bob"]);
        p.target(
            revoked.ok,
            format!("alice revokes bob's new key: {}", revoked.summary()),
        );
        t.w.commit_push("alice", "revoke bob")?;
        t.w.pull("carol")?;
        let after = t.load("carol");
        p.target(
            after.ok,
            format!("after the deliberate revoke ops loads: {}", after.summary()),
        );
        Ok(())
    });
}

/// The team of the PQ-M6-unresolved rows: alice, bob and carol, carol with
/// a second machine `carol2` (her legacy key, its own home directory), and
/// dave, whose legacy key is never a recipient of main. On a branch `side`,
/// carol2 authorizes dave, makes `ops` with dave in it and deletes it again,
/// so carol2's 3.x records hold `ops` as deleted with dave among its
/// members; it saves on `side` until it is well ahead of main, pushes it and
/// goes back to main. carol2 never saves on main, so main stays below
/// `side`'s counter there and no load of main is newer than every vault
/// carol2 accepted: none records dave as removed (3.x rule 10), and his key
/// stays unresolved there. With `revoke`, carol2 then revokes dave on
/// `side`, so its records hold his removal. Every member then hands over and
/// stages on main. Returns the team and dave's key.
fn unresolved_team_with(revoke: bool) -> Result<(Team, Legacy), String> {
    let mut t = Team::new(&["alice", "bob", "carol"])?;
    legacy_machine_as(&mut t.w, "carol2", "carol")?;
    t.settle("carol2")?;
    let dave = Legacy::generate();
    let c = t.m("carol2");
    t.w.git("carol2", &["checkout", "-q", "-b", "side"])?;
    driver::murk(c, &["circle", "authorize", &dave.pubkey, "--name", "dave"])
        .need("carol2 authorizes dave on side")?;
    driver::murk(c, &["group", "create", "ops"]).need("carol2 creates ops")?;
    driver::murk(c, &["group", "add", "ops", "--member", "dave"])
        .need("carol2 adds dave to ops")?;
    t.w.commit("carol2", "ops with dave")?;
    driver::murk(c, &["group", "rm", "ops"]).need("carol2 deletes ops")?;
    for i in 0..12 {
        driver::add(c, &format!("SIDE_{i}"), "side", None).need("carol2 saves on side")?;
    }
    t.w.commit("carol2", "ops deleted")?;
    t.w.git("carol2", &["push", "-q", "-u", "origin", "side"])?;
    t.w.git("carol2", &["checkout", "-q", "main"])?;
    t.accept("carol2")?;
    if !driver::deleted_group_held(c, "ops") {
        return Err("carol2's 3.x records do not hold ops as deleted".into());
    }
    if revoke {
        t.w.git("carol2", &["checkout", "-q", "side"])?;
        driver::murk(c, &["circle", "revoke", "dave"]).need("carol2 revokes dave on side")?;
        t.w.commit("carol2", "revoke dave")?;
        t.w.git("carol2", &["push", "-q", "origin", "side"])?;
        t.w.git("carol2", &["checkout", "-q", "main"])?;
        t.accept("carol2")?;
    }
    t.prepare_setup(&["alice", "bob", "carol"])?;
    t.settle("carol2")?;
    let removed = driver::pin_json(t.m("carol2"))
        .is_some_and(|p| p["removed"].get(dave.pubkey.as_str()).is_some());
    if removed != revoke {
        return Err(format!("carol2's records hold dave as removed: {removed}"));
    }
    Ok((t, dave))
}

/// [`unresolved_team_with`], dave not revoked.
fn unresolved_team() -> Result<(Team, Legacy), String> {
    unresolved_team_with(false)
}

/// `murk circle migrate --finish --to-key FILE --yes` on carol2, with
/// carol's post-quantum key and `extra`.
fn finish_on_carol2(t: &Team, extra: &[&str]) -> Ran {
    let file = t.pq_file("carol").display().to_string();
    let mut args = vec!["circle", "migrate", "--finish", "--to-key", &file, "--yes"];
    args.extend_from_slice(extra);
    driver::murk(t.m("carol2"), &args)
}

/// carol2 run with carol's post-quantum key, and her legacy key as the
/// retiring key.
fn carol2_pq(t: &Team) -> (Machine, String) {
    let mut m = t.m("carol2").clone();
    m.key_file = t.pq_file("carol");
    (m, legacy_path(&t.w, "carol").display().to_string())
}

/// Whether `ran` is the refusal of a move that leaves dave's legacy key,
/// held only in the deleted group `ops`, unresolved: it names his key, where
/// the records hold it, and both ways forward.
fn names_unresolved_dave(ran: &Ran, dave: &Legacy) -> bool {
    ran.refused()
        && ran.says(&dave.pubkey)
        && ran.says("the deleted group ops")
        && ran.says("hands over")
        && ran.says("murk circle revoke")
}

/// M6 step 4 (ruling: refuse), at the switch: dave's legacy key is only in
/// a deleted-group standing on carol2 (not a recipient of main, the base),
/// with no handover statement and no removal recorded there. carol's
/// `murk circle migrate --finish` on carol2 refuses, naming dave's key, the
/// deleted group and both ways forward, and writes nothing: every file in
/// carol2's home directory and checkout, `.git` included, is as it was.
///
/// Mutant: the check of unresolved legacy keys passes every key.
#[test]
fn row_pq_m6_unresolved_finish() {
    check("PQ-M6-unresolved:finish", |p| {
        let (t, dave) = unresolved_team()?;
        let before = every_file(t.m("carol2"));
        p.reached();
        let ran = finish_on_carol2(&t, &[]);
        p.target(
            names_unresolved_dave(&ran, &dave),
            format!(
                "the switch on carol2 is refused while dave's key is unresolved: {}",
                ran.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol2")));
        p.target(
            moved.is_empty(),
            format!("the refusal writes nothing: {moved:?}"),
        );
        // The pairs PQ-M6-unresolved:revoked gives do not lift it: there,
        // only the revoke differs.
        let pairs = carol2_pairs(&t);
        let args: Vec<&str> = pairs.iter().map(String::as_str).collect();
        let paired = finish_on_carol2(&t, &args);
        p.target(
            names_unresolved_dave(&paired, &dave),
            format!(
                "with alice's and bob's pairs given, the switch on carol2 is still refused: {}",
                paired.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol2")));
        p.target(
            moved.is_empty(),
            format!("that refusal writes nothing either: {moved:?}"),
        );
        Ok(())
    });
}

/// `--pair` for alice's and bob's new pairs: carol2 never loads main as a
/// current load (`side` is ahead), so no recording there accepted their
/// statements, and carol compares their pairs out of band (M4).
fn carol2_pairs(t: &Team) -> Vec<String> {
    let mut args = Vec::new();
    for who in ["alice", "bob"] {
        let k = t.pq(who);
        args.push("--pair".to_string());
        args.push(k.recipient_fp().to_string());
        args.push(k.signer_fp().to_string());
    }
    args
}

/// M6 step 4 (ruling: refuse), the way forward: the world of
/// PQ-M6-unresolved:finish, where carol2 revoked dave on `side` before the
/// handovers, so its records hold his removal: the switch on carol2 goes
/// through. carol2 never loads main as a current load (`side` is ahead), so
/// no recording there accepted alice's and bob's statements: carol compares
/// their pairs and gives them with `--pair`, as M4 asks.
///
/// Mutant: a removal recorded here no longer resolves a legacy key.
#[test]
fn row_pq_m6_unresolved_revoked() {
    check("PQ-M6-unresolved:revoked", |p| {
        let (t, _) = unresolved_team_with(true)?;
        let pairs = carol2_pairs(&t);
        let args: Vec<&str> = pairs.iter().map(String::as_str).collect();
        p.reached();
        let ran = finish_on_carol2(&t, &args);
        p.target(
            ran.ok,
            format!(
                "once dave is revoked, the switch on carol2 goes through: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// bob moves main; carol2 pulls it. Returns the team and dave's key.
fn unresolved_switched() -> Result<(Team, Legacy), String> {
    let (t, dave) = unresolved_team()?;
    t.switch_setup("bob")?;
    t.w.push("bob")?;
    t.w.pull("carol2")?;
    Ok((t, dave))
}

/// M6 step 4 (ruling: refuse), on another machine: bob's switch leaves
/// dave's legacy key, which carol2's 3.x records hold only in the deleted
/// group `ops`, unresolved there. carol2's load refuses it, naming dave's
/// key, the deleted group and both ways forward, and `murk trust --yes`
/// refuses it too; neither records anything.
///
/// Mutant: the migration judgement skips the check of unresolved legacy
/// keys.
#[test]
fn row_pq_m6_unresolved_judge() {
    check("PQ-M6-unresolved:judge", |p| {
        let (t, dave) = unresolved_switched()?;
        let (m, legacy) = carol2_pq(&t);
        let env = [(RETIRING_VAR, legacy.as_str())];
        let before = t.files("carol2");
        p.reached();
        let ran = driver::murk_env(&m, &["export", "--json"], &env);
        p.target(
            names_unresolved_dave(&ran, &dave),
            format!(
                "carol2 refuses bob's switch while dave's key is unresolved: {}",
                ran.summary()
            ),
        );
        p.target(t.files("carol2") == before, "the load records nothing");
        let trusted = driver::murk_env(&m, &["trust", "--yes"], &env);
        p.target(
            names_unresolved_dave(&trusted, &dave),
            format!("`murk trust --yes` refuses it: {}", trusted.summary()),
        );
        p.target(
            t.files("carol2") == before,
            "`murk trust --yes` records nothing",
        );
        Ok(())
    });
}

/// M14, hard refusals: a legacy key with no statement and no removal is no
/// review's to accept. `murk trust` at a terminal on carol2, with carol's
/// legacy key, refuses bob's switch naming dave, whatever is answered, and
/// records nothing.
///
/// Mutant: the review takes an unresolved legacy key as something a person
/// may accept.
#[test]
fn row_pq_m6_unresolved_review() {
    check("PQ-M6-unresolved:review", |p| {
        let (t, dave) = unresolved_switched()?;
        let (m, legacy) = carol2_pq(&t);
        let before = t.files("carol2");
        p.reached();
        let review = terminal::on_terminal(
            &m,
            &["trust".to_string()],
            &[(RETIRING_VAR, legacy.as_str())],
            &["y", "n"].map(String::from),
            true,
        );
        p.target(
            names_unresolved_dave(&review, &dave),
            format!(
                "`murk trust` at a terminal refuses the switch while dave's key is unresolved: {}",
                review.summary()
            ),
        );
        p.target(t.files("carol2") == before, "the review records nothing");
        Ok(())
    });
}

/// S4 and C1 (M6 step 6), for a private value: bob owns a private value K,
/// and his statement is unproven on carol's machine (carol never held a key
/// of his legacy key). The switch carries bob's staging of K, signed by his
/// new key over the statement in `migrated.handovers`; carol cannot check
/// that statement's legacy signature, so nothing on her machine ties the new
/// key to bob, and a switcher with a planted statement could replace bob's
/// private values. The switch loads on bob's machine, which holds his
/// statement proven (control), and is refused on carol's, naming bob and
/// `murk trust`, which records nothing; `murk trust` at a terminal on carol's
/// machine takes it, and it then loads there.
///
/// The one place the guard goes: `makers()` in `src/migration/judge.rs`, the
/// private loop (`for (owner, values) in &migrated.private`): require the
/// owner's statement to be proven (`Stmt::proven`), as G7 does for the
/// members of a group, before the staging is checked.
#[test]
fn row_pq_m6_private_owner() {
    check("PQ-M6-private-owner", |p| {
        let mut t = unproven_team(bob_adds_k)?;
        for who in UNPROVEN_ORDER {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.move_setup(&[], "alice")?;
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        p.require(
            t.vault("alice")?
                .json
                .at(&["migrated", "private", &bob_fp, "K"])
                .is_some(),
            "the switch carries bob's staged K",
        )?;
        t.use_pq("bob");
        let (control, _) = t.judge("bob", "main")?;
        p.require(
            control.ok && control.values().get("K").map(String::as_str) == Some("bob-own"),
            format!(
                "the switch loads on bob's machine, where his statement is proven, and he reads K: {}",
                control.summary()
            ),
        )?;
        t.use_pq("carol");
        p.reached();
        let (ran, same) = t.judge("carol", "main")?;
        // The refusal is the one of the private staging, naming the value
        // it carries, not only that bob's handover is unproven (M6 step 4).
        p.target(
            ran.refused() && ran.says("bob") && ran.says("private values (K)"),
            format!(
                "carol's machine refuses bob's private staging, whose owner is unproven there, naming K: {}",
                ran.summary()
            ),
        );
        p.target(
            ran.says("murk trust"),
            "the refusal tells carol to review the move with `murk trust`",
        );
        p.target(same, "the refusal records nothing");
        // The fix the refusal names: carol reviews the move at a terminal.
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.ok,
            format!(
                "`murk trust` at a terminal takes the switch on carol's machine: {}",
                review.summary()
            ),
        );
        let loaded = t.load("carol");
        p.target(
            loaded.ok,
            format!(
                "the switch then loads on carol's machine: {}",
                loaded.summary()
            ),
        );
        Ok(())
    });
}

/// M6 step 6 for a switcher who compared the owner's pair: dave cannot
/// prove bob's handover either, so he compares bob's pair out of band and
/// switches with `--pair <bob's recipient> <bob's signer>`. The judgement of
/// his own switch before it publishes counts the pair this run compared, so
/// the switch, which carries bob's private K, publishes. That comparison
/// holds for his run only and records nothing: his trust file holds no pair
/// for bob, and carol's machine, which cannot prove bob either, refuses the
/// same switch and takes it only after her own `murk trust` at a terminal.
///
/// The one place the guard goes: the private loop of `makers()` in
/// `src/migration/judge.rs` takes the pairs of this run (`Ctx::compared`) as
/// proof of a statement, besides the records.
#[test]
fn row_pq_m6_private_owner_pair() {
    check("PQ-M6-private-owner:pair", |p| {
        let mut t = unproven_team_of(&["carol", "dave"], bob_adds_k)?;
        for who in ["carol", "dave", "bob", "alice", "mallory"] {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.w.pull("dave")?;
        let bob = t.pq("bob");
        let (recipient, signer) = (bob.recipient_fp().to_string(), bob.signer_fp().to_string());
        p.reached();
        let ran = t.finish("dave", &["--pair", &recipient, &signer]);
        p.target(
            ran.ok,
            format!(
                "dave's switch with bob's pair given by --pair publishes: {}",
                ran.summary()
            ),
        );
        if !ran.ok {
            return Ok(());
        }
        t.w.commit("dave", "move to post-quantum keys")?;
        t.w.push("dave")?;
        p.target(
            t.vault("dave")?
                .json
                .at(&["migrated", "private", &recipient, "K"])
                .is_some(),
            "the switch carries bob's staged K",
        );
        let id = t
            .vault("dave")?
            .vault_id()
            .map(|i| vault4::to_hex(&i))
            .unwrap_or_default();
        p.target(
            driver::pq_records(t.m("dave")).is_some_and(|r| {
                r.vault_id == id && !r.pairs.iter().any(|pair| pair.recipient == recipient)
            }),
            "the comparison recorded nothing: dave's trust file records the move and holds no pair for bob",
        );
        t.use_pq("carol");
        let (judged, same) = t.judge("carol", "main")?;
        p.target(
            judged.refused() && judged.says("bob") && judged.says("murk trust"),
            format!(
                "carol's machine still refuses the switch, naming bob and `murk trust`: {}",
                judged.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.ok,
            format!(
                "`murk trust` at a terminal takes the switch on carol's machine: {}",
                review.summary()
            ),
        );
        let loaded = t.load("carol");
        p.target(
            loaded.ok,
            format!(
                "the switch then loads on carol's machine: {}",
                loaded.summary()
            ),
        );
        Ok(())
    });
}

/// M6 step 6 for a switcher who compares the owner's pair at a terminal:
/// carol cannot prove bob's handover. `--yes` alone is refused, naming the
/// pair to compare; at a terminal she answers the comparison of bob's pair
/// and the switch, which carries bob's private K, publishes.
///
/// The guard is the one of PQ-M6-private-owner:pair: the private loop of
/// `makers()` counts the pairs of this run, whether `--pair` gave them or a
/// terminal compared them.
#[test]
fn row_pq_m6_private_owner_terminal() {
    check("PQ-M6-private-owner:terminal", |p| {
        let t = unproven_team(bob_adds_k)?;
        for who in UNPROVEN_ORDER {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.w.pull("carol")?;
        p.reached();
        let yes = t.finish("carol", &[]);
        p.target(
            yes.refused() && yes.says("--pair"),
            format!(
                "`--finish --yes` alone is refused, naming the pair to compare: {}",
                yes.summary()
            ),
        );
        let file = t.pq_file("carol").display().to_string();
        let args: Vec<String> = ["circle", "migrate", "--finish", "--to-key", &file]
            .iter()
            .map(ToString::to_string)
            .collect();
        let answers = ["y", "y"].map(String::from);
        let ran = terminal::on_terminal(t.m("carol"), &args, &[], &answers, false);
        p.target(
            ran.ok,
            format!(
                "carol compares bob's pair at a terminal and the switch publishes: {}",
                ran.summary()
            ),
        );
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        p.target(
            t.vault("carol")?
                .json
                .at(&["migrated", "private", &bob_fp, "K"])
                .is_some(),
            "the switch at the path carries bob's staged K",
        );
        Ok(())
    });
}

/// The team of PQ-M6-private-owner:pair, with dave as the only joiner: dave
/// cannot prove bob's handover, and everybody handed over. Returns it with
/// bob's recipient and signer fingerprints, the pair dave compares.
fn compared_world() -> Result<(Team, String, String), String> {
    let t = unproven_team_of(&["dave"], bob_adds_k)?;
    for who in ["dave", "bob", "alice", "mallory"] {
        t.hand_over_and_push(who)
            .need(&format!("{who} hands over"))?;
    }
    t.w.pull("dave")?;
    let bob = t.pq("bob");
    let pair = (bob.recipient_fp().to_string(), bob.signer_fp().to_string());
    Ok((t, pair.0, pair.1))
}

/// `murk circle migrate --finish --pair RECIPIENT SIGNER` on dave's machine,
/// with `env`.
fn finish_with_pair(t: &Team, recipient: &str, signer: &str, env: &[(&str, &str)]) -> Ran {
    let file = t.pq_file("dave").display().to_string();
    let args = [
        "circle", "migrate", "--finish", "--to-key", &file, "--yes", "--pair", recipient, signer,
    ];
    driver::murk_env(t.m("dave"), &args, env)
}

/// M6 step 6 with M13: a switch that relied on the pair its own run compared
/// is judged by that run alone, and stops after its rename, before it
/// records the move. The 4.0 file is at the path, uncommitted, and no load
/// counts the comparison: the next load refuses the switch, naming bob and
/// `murk trust`, and writes nothing. Two routes work, and the stop names
/// them: `murk trust` at a terminal on dave's machine records the move, and
/// the vault then loads; `git restore` of the file and `--finish` with the
/// pair again publish and record it.
///
/// The stop is made two ways: the stop hook at `rename` (the process ends
/// with no word, as a kill does), whose load refusal is what dave then reads,
/// and a write that fails after the rename (a trust file past its limit),
/// whose message is the stop's. `--resume` is no way on: it writes back only
/// a move the machine recorded. A control: a switch that relied on no
/// comparison keeps its old message, and its next load judges and records it.
///
/// The one place the guard goes: `after_rename` in `src/migration/publish.rs`
/// names the review and the abandoning only for a switch whose judgement
/// counted a pair its own run compared.
#[test]
fn row_pq_m6_private_owner_stop() {
    const ID: &str = "PQ-M6-private-owner:stop";
    const LIMIT: &str = "MURK_TEST_TRUST_FILE_LIMIT";
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            ID,
            "needs test-hooks (the stop hook and the trust-file limit hook, to stop the switch after its rename)",
        );
        return;
    }
    check(ID, |p| {
        let (mut ended, recipient, signer) = compared_world()?;
        let (mut failed, ..) = compared_world()?;
        // Control: a switch that relied on no comparison.
        let mut plain = Team::new(&["alice", "bob"])?;
        plain.prepare_setup(&["alice", "bob"])?;
        plain.w.pull("alice")?;
        p.reached();
        let ran = finish_with_pair(&ended, &recipient, &signer, &[(driver::STOP_VAR, "rename")]);
        p.target(
            ran.stopped(),
            format!("the switch stops after its rename: {}", ran.summary()),
        );
        p.target(
            Vault4::parse(&ended.m("dave").vault()).is_ok_and(|v| v.is_pq()),
            "the path holds the 4.0 vault",
        );
        p.target(!ended.has_pq_records("dave"), "no trust file records it");
        ended.use_pq("dave");
        let before = ended.files("dave");
        let load = ended.load("dave");
        p.target(
            load.refused() && load.says("bob") && load.says("murk trust"),
            format!(
                "the next load refuses the switch, naming bob and `murk trust`: {}",
                load.summary()
            ),
        );
        p.target(ended.files("dave") == before, "the refusal records nothing");
        // `--resume` brings back only a move this machine recorded.
        let file = ended.pq_file("dave").display().to_string();
        let switch = ended.m("dave").vault();
        let resume = ended.murk(
            "dave",
            &[
                "circle", "migrate", "--finish", "--resume", "--to-key", &file, "--yes",
            ],
        );
        p.target(
            resume.refused() && ended.m("dave").vault() == switch && ended.files("dave") == before,
            format!(
                "--resume is no way on: it is refused and writes nothing: {}",
                resume.summary()
            ),
        );
        // The route the refusal names.
        let review = driver::trust_interactive(ended.m("dave"), false);
        p.target(
            review.ok,
            format!(
                "`murk trust` at a terminal takes the switch on dave's machine: {}",
                review.summary()
            ),
        );
        let loaded = ended.load("dave");
        p.target(
            loaded.ok,
            format!(
                "the vault then loads on dave's machine: {}",
                loaded.summary()
            ),
        );
        p.target(ended.has_pq_records("dave"), "and the move is recorded");

        // A write that fails after the rename says what to do.
        let ran = finish_with_pair(&failed, &recipient, &signer, &[(LIMIT, "1")]);
        p.target(
            ran.refused() && ran.says("did not record the move"),
            format!(
                "a write that fails after the rename is refused: {}",
                ran.summary()
            ),
        );
        p.target(
            ran.says("bob") && ran.says("murk trust") && ran.says("git restore"),
            format!(
                "the message names bob, the review with `murk trust` and `git restore`: {}",
                ran.summary()
            ),
        );
        p.target(
            ran.says("larger than")
                && !ran.says("Nothing was written")
                && !ran.says("--forget-branch"),
            format!(
                "it keeps the cause, and not its claim that nothing was written or its advice to forget branches, which the file at the path contradicts: {}",
                ran.summary()
            ),
        );
        p.target(
            Vault4::parse(&failed.m("dave").vault()).is_ok_and(|v| v.is_pq()),
            "the path holds the 4.0 vault",
        );
        p.target(!failed.has_pq_records("dave"), "no trust file records it");
        // The other route: abandon the move and make it again.
        failed.w.git("dave", &["checkout", "--", ".murk"])?;
        let again = finish_with_pair(&failed, &recipient, &signer, &[]);
        p.target(
            again.ok,
            format!(
                "after `git restore`, `--finish` with the pair publishes again: {}",
                again.summary()
            ),
        );
        failed.w.commit("dave", "move to post-quantum keys")?;
        failed.use_pq("dave");
        let loaded = failed.load("dave");
        p.target(
            loaded.ok,
            format!(
                "the vault then loads on dave's machine: {}",
                loaded.summary()
            ),
        );
        p.target(failed.has_pq_records("dave"), "and the move is recorded");

        // A switch that relied on no comparison keeps its message: the next
        // load judges it and records it.
        let file = plain.pq_file("alice").display().to_string();
        let ran = driver::murk_env(
            plain.m("alice"),
            &["circle", "migrate", "--finish", "--to-key", &file, "--yes"],
            &[(LIMIT, "1")],
        );
        p.target(
            ran.refused()
                && ran.says("did not record the move")
                && ran.says("judges the switch")
                && ran.says("git restore")
                && !ran.says("compar"),
            format!(
                "a write that fails after a switch that compared no pair keeps its message: {}",
                ran.summary()
            ),
        );
        p.target(
            ran.says("larger than")
                && !ran.says("Nothing was written")
                && !ran.says("--forget-branch"),
            format!(
                "and it too keeps the cause without those two sentences: {}",
                ran.summary()
            ),
        );
        plain.use_pq("alice");
        let loaded = plain.load("alice");
        p.target(
            loaded.ok,
            format!("and the next load records the move: {}", loaded.summary()),
        );
        p.target(plain.has_pq_records("alice"), "the move is recorded");
        Ok(())
    });
}

/// A 3.x team of alice and bob, ready for alice's `--finish`, and alice's
/// machine moved to a home directory named `home` under the world's root,
/// copied from her own, so that the path of every file murk writes for the
/// move holds `home`.
fn finish_world(home: &str) -> Result<(Team, Machine), String> {
    let t = Team::new(&["alice", "bob"])?;
    t.prepare_setup(&["alice", "bob"])?;
    t.w.pull("alice")?;
    let alice = t.m("alice");
    let mut moved = alice.clone();
    moved.home = t.w.root.path().join(home);
    copy_dir(&alice.home, &moved.home);
    Ok((t, moved))
}

/// `murk circle migrate --finish --to-key FILE --yes` for alice on `m`, her
/// machine with another home, with `env`.
fn finish_on(t: &Team, m: &Machine, env: &[(&str, &str)]) -> Ran {
    let file = t.pq_file("alice").display().to_string();
    let args = ["circle", "migrate", "--finish", "--to-key", &file, "--yes"];
    driver::murk_env(m, &args, env)
}

/// M13, Each stop: a write that fails after the rename gives its cause whole.
/// alice's switch pauses after its rename (`MURK_TEST_PAUSE_AFTER_RENAME`, a
/// test-hooks point), a directory is put where the kept 3.x records go, and
/// the run goes on: its write of them fails. alice's machine has a home
/// directory named `--forget-branch. Nothing was written. here`, so the path
/// the failing write names holds the words of the closing sentences that a
/// write that changed nothing makes. The message names that path and the error
/// the system gave for it, as they are, says that the move is not recorded,
/// and has no sentence of a write that changed nothing. The control is the
/// same switch on the same home with nothing in the way: it publishes.
///
/// The guard is in `after_rename` in `src/migration/publish.rs`: the cause
/// goes into the message as the write reported it. A cleaning of it for
/// those closing sentences, by their words, takes the path out of it.
#[test]
fn row_pq_m6_private_owner_cause() {
    const ID: &str = "PQ-M6-private-owner:cause";
    if !cfg!(feature = "test-hooks") {
        not_applicable(ID, "needs test-hooks (the pause after the rename)");
        return;
    }
    check(ID, |p| {
        let home = "--forget-branch. Nothing was written. here";
        let (t, m) = finish_world(home)?;
        let (control, c) = finish_world(home)?;
        let id = driver::vault_id_at(&t.m("alice").dir.join(".murk"))
            .ok_or("the 3.x vault has an id")?;
        let legacy = driver::pq_file_of(&m, &id)
            .ok_or("the vault id names files")?
            .with_extension("legacy");
        let pause = tempfile::tempdir().map_err(|e| e.to_string())?;
        let dir = pause.path().display().to_string();
        let file = t.pq_file("alice").display().to_string();
        let at = m.clone();
        let finishing = std::thread::spawn(move || {
            let args = ["circle", "migrate", "--finish", "--to-key", &file, "--yes"];
            driver::murk_env(
                &at,
                &args,
                &[("MURK_TEST_PAUSE_AFTER_RENAME", dir.as_str())],
            )
        });
        let paused = pause.path().join("paused");
        for _ in 0..3000 {
            if paused.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        p.require(
            paused.exists(),
            "alice's switch reaches its pause after the rename",
        )?;
        std::fs::create_dir_all(legacy.join("in-the-way")).map_err(|e| e.to_string())?;
        p.reached();
        std::fs::write(pause.path().join("resume"), b"").map_err(|e| e.to_string())?;
        let ran = finishing
            .join()
            .map_err(|_| "the switching thread panicked".to_string())?;

        let shown = legacy.display().to_string();
        p.target(
            ran.refused() && ran.says("did not record the move"),
            format!(
                "a write that fails after the rename is refused, and says the move is not recorded: {}",
                ran.summary()
            ),
        );
        p.target(
            ran.says(&format!("cannot write {shown}: ")) && ran.says("(os error"),
            format!(
                "it gives the cause whole, the path and the error of the system: {}",
                ran.summary()
            ),
        );
        p.target(
            !ran.says("Nothing was changed")
                && !ran.says("Run `murk trust --forget-branch")
                && ran.stderr.matches("Nothing was written").count() == 1,
            format!(
                "and no sentence of a write that changed nothing: the words are in the path alone: {}",
                ran.summary()
            ),
        );
        p.target(
            Vault4::parse(&t.m("alice").vault()).is_ok_and(|v| v.is_pq()),
            "the path holds the 4.0 vault",
        );

        // Control: nothing in the way, the same home.
        let ran = finish_on(&control, &c, &[]);
        p.target(
            ran.ok,
            format!(
                "control: the same switch on the same home publishes: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// M13, Each stop: a write that fails after the rename for a trust file past
/// its limit gives its cause, "this machine's trust records ... larger than
/// the limit", without the two sentences it adds for a write that changed
/// nothing: that nothing was written, and the advice to forget branches with
/// `murk trust --forget-branch`. The file at the path contradicts both. The
/// same refusal before any rename keeps them (rule 14, The trust file's
/// size: PQ-E9).
///
/// The one place the guard goes: the closing of the size refusal in
/// `src/pqtrust.rs` is left out once the vault file was renamed into place.
#[test]
fn row_pq_m6_private_owner_advice() {
    const ID: &str = "PQ-M6-private-owner:advice";
    const LIMIT: &str = "MURK_TEST_TRUST_FILE_LIMIT";
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            ID,
            "needs test-hooks (the trust-file limit hook, to fail the write after the rename)",
        );
        return;
    }
    check(ID, |p| {
        let (t, m) = finish_world("alice-moved")?;
        p.reached();
        let ran = finish_on(&t, &m, &[(LIMIT, "1")]);
        p.target(
            ran.refused() && ran.says("did not record the move") && ran.says("larger than"),
            format!(
                "a trust file past its limit fails the write after the rename, with its cause: {}",
                ran.summary()
            ),
        );
        p.target(
            !ran.says("Nothing was written") && !ran.says("--forget-branch"),
            format!(
                "without its claim that nothing was written or its advice to forget branches, which the file at the path contradicts: {}",
                ran.summary()
            ),
        );
        p.target(
            Vault4::parse(&t.m("alice").vault()).is_ok_and(|v| v.is_pq()),
            "the path holds the 4.0 vault",
        );
        Ok(())
    });
}

/// M7: a switch whose value differs from its base is refused by a member
/// who opens it, and records nothing.
#[test]
fn row_pq_m7_keys_only() {
    check("PQ-M7", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
        t.w.commit_push("alice", "DB")?;
        t.settle("bob")?;
        p.reached();
        if !t.prepare(p, &["alice", "bob"]) || !t.switch(p, "alice") {
            return Ok(());
        }
        let mut v = t.vault("alice")?;
        if !reseal_shared(p, &mut v, &t.pq("alice"), "DB", b"postgres://evil")? {
            return Ok(());
        }
        t.publish_variant("alice", "forged", &v.bytes())?;
        t.use_pq("bob");
        let (loaded, same) = t.judge("bob", "forged")?;
        p.target(
            loaded.refused() && loaded.says("a move changes keys only"),
            format!("bob's machine refuses the changed DB: {}", loaded.summary()),
        );
        p.target(
            !loaded.stdout.contains("postgres://evil"),
            "the refusal shows no value",
        );
        p.target(same, "the refusal records nothing");
        Ok(())
    });
}

/// Seal `value` as the shared value `key` of `v`, as a member who opens
/// `shared` can, and sign `v` with `who`'s key.
fn reseal_shared(
    p: &mut Probe,
    v: &mut Vault4,
    who: &keys::Member,
    key: &str,
    value: &[u8],
) -> Result<bool, String> {
    let place = Place::Sealed(Aud::Shared, Slot::Secret(key.into()));
    let (Some(k), Some((epoch, _)), Some(binding)) = (
        v.audience_key(&Aud::Shared, who),
        v.envelope(&Aud::Shared),
        v.binding_at(&place),
    ) else {
        p.target(false, "the switch has a shared envelope its signer opens");
        return Ok(false);
    };
    forge::set_place(v, &place, &vault4::seal(&k, &epoch, &binding, value))?;
    v.sign(who);
    Ok(true)
}

/// S5: the first load of a move compares it with its base, which only the
/// legacy key opens. With the post-quantum key alone, before anything was
/// recorded, the load is refused and names `--retiring-key`, for a changed
/// switch and an honest one alike; with the legacy key the changed switch
/// is refused; `murk trust` at a terminal with no legacy key takes the
/// honest one.
#[test]
fn row_pq_m7_pq_only() {
    check("PQ-M7-pq-only", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
        t.w.commit_push("alice", "DB")?;
        t.settle("bob")?;
        p.reached();
        if !t.prepare(p, &["alice", "bob"]) || !t.switch(p, "alice") {
            return Ok(());
        }
        let mut v = t.vault("alice")?;
        if !reseal_shared(p, &mut v, &t.pq("alice"), "DB", b"postgres://evil")? {
            return Ok(());
        }
        t.publish_variant("alice", "forged", &v.bytes())?;
        t.w.push("alice")?;
        t.use_pq("bob");
        for branch in ["forged", "main"] {
            t.checkout("bob", branch)?;
            p.target(
                !t.has_pq_records("bob"),
                format!("{branch}: bob's machine has recorded nothing of the move yet"),
            );
            let before = t.files("bob");
            let alone = driver::load(t.m("bob"));
            p.target(
                alone.refused() && alone.says("--retiring-key"),
                format!(
                    "{branch}: the post-quantum key alone is refused, naming --retiring-key: {}",
                    alone.summary()
                ),
            );
            p.target(
                !alone.stdout.contains("postgres://"),
                format!("{branch}: the refusal shows no value"),
            );
            p.target(
                t.files("bob") == before,
                format!("{branch}: it records nothing"),
            );
        }
        let (forged, same) = t.judge("bob", "forged")?;
        p.target(
            forged.refused() && forged.says("a move changes keys only"),
            format!(
                "with the legacy key the changed DB is refused: {}",
                forged.summary()
            ),
        );
        p.target(same, "and records nothing");
        t.checkout("bob", "main")?;
        let review = driver::trust_interactive(t.m("bob"), false);
        p.target(
            review.ok && review.says("could not compare"),
            format!(
                "`murk trust` at a terminal with no legacy key takes the honest switch, naming what it could not compare: {}",
                review.summary()
            ),
        );
        let after = driver::load(t.m("bob"));
        p.target(
            after.ok && after.values().get("DB").map(String::as_str) == Some("postgres://one"),
            format!("the honest switch then loads: {}", after.summary()),
        );
        Ok(())
    });
}

/// M14, Reviewable: CI runs no person's review, even with a terminal
/// attached. bob's first recording of an honest switch with no legacy key,
/// `murk trust` on a pseudo-terminal with `CI=1` answering yes, refuses
/// what it could not compare, names CI, and writes nothing: every file in
/// bob's home directory and checkout, `.git` included, is as it was, and no
/// move is recorded. The same review with his legacy key, which compares
/// the switch in full and so holds nothing taken on his word, still runs
/// under CI and records the move.
///
/// Mutant: the review takes what it could not compare under CI.
#[test]
fn row_pq_m7_pq_only_ci() {
    check("PQ-M7-pq-only:ci", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
        t.w.commit_push("alice", "DB")?;
        t.settle("bob")?;
        t.move_setup(&["alice", "bob"], "alice")?;
        t.use_pq("bob");
        t.w.pull("bob")?;
        let before = every_file(t.m("bob"));
        p.reached();
        let review = terminal::on_terminal(
            t.m("bob"),
            &["trust".to_string()],
            &[("CI", "1")],
            &["y", "n"].map(String::from),
            false,
        );
        p.target(
            review.refused() && review.says("could not compare") && review.says("under CI"),
            format!(
                "`murk trust` on a terminal under CI refuses what it could not compare: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("bob")));
        p.target(
            moved.is_empty() && !t.has_pq_records("bob"),
            format!("the refusal writes nothing and records no move: {moved:?}"),
        );
        let legacy = legacy_path(&t.w, "bob").display().to_string();
        let compared = terminal::on_terminal(
            t.m("bob"),
            &["trust".to_string()],
            &[(RETIRING_VAR, legacy.as_str()), ("CI", "1")],
            &["y", "n"].map(String::from),
            false,
        );
        p.target(
            compared.ok && t.has_pq_records("bob"),
            format!(
                "with the legacy key the review holds nothing on bob's word and runs under CI: {}",
                compared.summary()
            ),
        );
        Ok(())
    });
}

/// S5: each staged private value is signed by its owner over the base
/// digest of the value it encrypts again. A switch that carries bob's
/// earlier staging of K, from before he changed K, is refused on carol's
/// machine, which cannot open bob's private value.
#[test]
fn row_pq_m7_private() {
    check("PQ-M7-private", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        t.w.pull("bob")?;
        driver::add(t.m("bob"), "K", "one", Some("me")).need("bob adds his own K")?;
        t.w.commit_push("bob", "bob's K")?;
        for who in ["alice", "carol", "dave"] {
            t.settle(who)?;
        }
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol", "dave"]) || !t.switch(p, "dave") {
            return Ok(());
        }
        let early = t.vault("dave")?;
        t.w.git("dave", &["reset", "-q", "--hard", "HEAD~1"])?;
        t.w.pull("bob")?;
        driver::add(t.m("bob"), "K", "two", Some("me")).need("bob changes his own K")?;
        t.w.commit_push("bob", "bob's K two")?;
        let restage = t.hand_over_and_push("bob");
        p.target(
            restage.ok,
            format!("bob stages K again: {}", restage.summary()),
        );
        if !restage.ok || !t.switch(p, "alice") {
            return Ok(());
        }
        let mut v = t.vault("alice")?;
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        let old_blob = early.json.at(&["secrets", "K", "scoped", &bob_fp]).cloned();
        let old_staging = early.json.at(&["migrated", "private", &bob_fp]).cloned();
        let (Some(old_blob), Some(old_staging)) = (old_blob, old_staging) else {
            p.target(false, "the earlier switch carries bob's staged K");
            return Ok(());
        };
        if let Some(scoped) = v.json.at_mut(&["secrets", "K", "scoped"]) {
            scoped.set(&bob_fp, old_blob);
        }
        if let Some(private) = v.json.at_mut(&["migrated", "private"]) {
            private.set(&bob_fp, old_staging);
        }
        v.sign(&t.pq("alice"));
        t.publish_variant("alice", "forged", &v.bytes())?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "forged")?;
        p.target(
            ran.refused() && ran.says("K"),
            format!(
                "carol's machine refuses bob's replayed staging of K: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        t.w.push("alice")?;
        let (ran, _) = t.judge("carol", "main")?;
        p.target(
            ran.ok,
            format!(
                "the honest switch loads on carol's machine: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// The team of the PQ-M7-unchecked rows: alice, bob and carol. `prod` holds
/// alice and bob, with the value P1; with `private`, bob owns a private
/// value K; carol is in no group. Every member hands over, alice (who hands
/// over after bob) stages prod, and alice switches; the switch is committed
/// on alice's machine, not pushed.
fn unchecked_team_with(private: bool) -> Result<Team, String> {
    let t = Team::new(&["alice", "bob", "carol"])?;
    t.settle("alice")?;
    driver::murk(t.m("alice"), &["group", "create", "prod"]).need("alice creates prod")?;
    driver::murk(t.m("alice"), &["group", "add", "prod", "--member", "bob"])
        .need("alice adds bob to prod")?;
    driver::add(t.m("alice"), "P1", UNCHECKED_P1, Some("prod")).need("alice adds P1")?;
    t.w.commit_push("alice", "prod")?;
    t.settle("bob")?;
    if private {
        driver::add(t.m("bob"), "K", "bob-own", Some("me")).need("bob adds his own K")?;
        t.w.commit_push("bob", "bob's K")?;
    }
    for who in ["alice", "carol"] {
        t.settle(who)?;
    }
    t.prepare_setup(&["bob", "alice", "carol"])?;
    t.switch_setup("alice")?;
    Ok(t)
}

/// [`unchecked_team_with`] with no private value.
fn unchecked_team() -> Result<Team, String> {
    unchecked_team_with(false)
}

/// 64 lowercase hex characters as their 32 bytes.
fn hex32(text: &str) -> Option<[u8; 32]> {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    bytes.try_into().ok()
}

/// The value of P1 in prod, which carol never reads before it is compared.
const UNCHECKED_P1: &str = "prod-one-value";

/// carol pulls the switch and loads it for the first time, with her
/// post-quantum key and her legacy key: her machine records the move.
fn carol_first_load(t: &mut Team) -> Result<(), String> {
    t.w.pull("carol")?;
    t.use_pq("carol");
    t.load("carol").need("carol's first load of the move")?;
    Ok(())
}

/// `migration.unchecked` of `who`'s trust file.
fn unchecked_of(t: &Team, who: &str) -> Vec<String> {
    driver::pq_json(t.m(who))
        .and_then(|r| r["migration"]["unchecked"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|l| l.as_str().map(str::to_string))
        .collect()
}

/// bob, loading on carol's machine (her home directory and checkout) with
/// his post-quantum key and his legacy key: another operator of the same
/// home directory, whose keys open prod and his own private values.
fn bob_at_carol(t: &Team, args: &[&str]) -> Ran {
    let (m, legacy) = bob_machine_at_carol(t);
    driver::murk_env(&m, args, &[(RETIRING_VAR, legacy.as_str())])
}

/// carol's machine run with bob's post-quantum key, and the file of bob's
/// legacy key.
fn bob_machine_at_carol(t: &Team) -> (Machine, String) {
    let mut m = t.m("carol").clone();
    m.key_file = t.pq_file("bob");
    (m, legacy_path(&t.w, "bob").display().to_string())
}

/// The world of PQ-M7-unchecked:tampered: alice's switch carries a P1 in
/// prod she re-sealed with `FORGED_P1` and signed as prod's stager; carol's
/// first load cannot open prod and lists it.
fn tampered_team() -> Result<Team, String> {
    let mut t = unchecked_team()?;
    let mut v = t.vault("alice")?;
    forge_prod_value(&mut v, &t, "P1", FORGED_P1.as_bytes())?;
    t.w.put("alice", &v.bytes())?;
    t.w.git("alice", &["commit", "-q", "--amend", "-a", "--no-edit"])?;
    t.w.push("alice")?;
    carol_first_load(&mut t)?;
    if !unchecked_of(&t, "carol").contains(&"group:prod".to_string()) {
        return Err("carol's first load did not list prod".into());
    }
    Ok(t)
}

/// The value alice's forged switch gives P1.
const FORGED_P1: &str = "forged-value";

/// alice, a member of prod and its stager, re-seals prod's value `key` in
/// the switch `v` as `value`, signs a staging of prod over it, and signs the
/// vault. Only a key that opens prod can see the change.
fn forge_prod_value(v: &mut Vault4, t: &Team, key: &str, value: &[u8]) -> Result<(), String> {
    use sha2::Digest;
    let alice = t.pq("alice");
    let aud = Aud::Group("prod".into());
    let place = Place::Sealed(aud.clone(), Slot::Secret(key.into()));
    let k = v.audience_key(&aud, &alice).ok_or("alice opens prod")?;
    let (epoch, wrap) = v.envelope(&aud).ok_or("the switch has prod")?;
    let binding = v.binding_at(&place).ok_or("P1 has a place in prod")?;
    forge::set_place(v, &place, &vault4::seal(&k, &epoch, &binding, value))?;
    // The staging's signed message (SPEC.md, M4, A group G).
    let olds: BTreeSet<String> = ["alice", "bob"]
        .into_iter()
        .map(|w| t.legacy[w].pubkey.clone())
        .collect();
    let mut statements = BTreeMap::new();
    for (st, _, _) in handovers(v) {
        let parsed = parse_statement(&st).ok_or("a statement parses")?;
        if olds.contains(&parsed.old_recipient) {
            statements.insert(parsed.old_recipient, sha2::Sha256::digest(&st).to_vec());
        }
    }
    let mut sh = murk_cli::migration::stage::STATEMENTS_TAG
        .as_bytes()
        .to_vec();
    sh.push(0);
    for (old, digest) in &statements {
        sh.extend_from_slice(&keys::length_prefixed(old.as_bytes()));
        sh.extend_from_slice(digest);
    }
    let sh: [u8; 32] = sha2::Sha256::digest(&sh).into();
    let fps = [t.pq("alice").recipient_fp().0, t.pq("bob").recipient_fp().0];
    let mh = hex32(&murk_cli::vault4::seal::members_hash(fps.iter())).ok_or("a members hash")?;
    let base: [u8; 32] = v
        .json
        .at(&["migrated", "groups", "prod", "base"])
        .and_then(|b| b.as_str())
        .and_then(hex32)
        .ok_or("prod's staging has a base")?;
    let mut values = BTreeMap::new();
    if let Some(secrets) = v.json.get("secrets") {
        for (name, e) in secrets.entries() {
            if let Some(blob) = e.at(&["grouped", "prod"]).and_then(|b| b.as_str()) {
                values.insert(name.clone(), vault4::unb64(blob).ok_or("a blob")?);
            }
        }
    }
    let vid = v.vault_id().ok_or("a vault id")?;
    let msg = murk_cli::migration::stage::group_message(
        &vid,
        "prod",
        &epoch,
        (&mh, &sh),
        &base,
        &wrap,
        &values,
    );
    let sig = alice
        .signing_key()
        .sign(murk_cli::migration::stage::STAGE_TAG, &msg);
    let staged = v
        .json
        .at_mut(&["migrated", "groups", "prod"])
        .ok_or("the switch has prod's staging")?;
    staged.set("by", Json::str(t.legacy["alice"].pubkey.clone()));
    staged.set("sig", Json::str(vault4::b64(&sig)));
    v.sign(&alice);
    Ok(())
}

/// M7 (ruling: record unchecked audiences): carol's first load of the move
/// opens neither prod nor bob's private values with either of her keys, and
/// lists both by label in `migration.unchecked`, sorted, in the write that
/// records the move.
///
/// Mutant: the first recording lists no unchecked audience.
#[test]
fn row_pq_m7_unchecked_listed() {
    check("PQ-M7-unchecked:listed", |p| {
        let mut t = unchecked_team_with(true)?;
        t.w.push("alice")?;
        p.reached();
        carol_first_load(&mut t)?;
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        let listed = unchecked_of(&t, "carol");
        p.target(
            listed == vec!["group:prod".to_string(), format!("private:{bob_fp}")],
            format!(
                "carol's trust file lists prod and bob's private values as unchecked: {listed:?}"
            ),
        );
        Ok(())
    });
}

/// M7: alice's switch carries a P1 in prod that she re-sealed with another
/// value and signed as prod's stager. carol's first load cannot open prod,
/// so it lists it and loads. bob, loading on carol's machine with his keys,
/// opens prod: the load compares it with the 3.x revision first, refuses it
/// naming P1 and prod, shows no value and records nothing.
///
/// Mutant: the comparison of a group's values passes every value.
#[test]
fn row_pq_m7_unchecked_tampered() {
    check("PQ-M7-unchecked:tampered", |p| {
        let t = tampered_team()?;
        let before = t.files("carol");
        p.reached();
        let ran = bob_at_carol(&t, &["export", "--json"]);
        p.target(
            ran.refused() && ran.says("P1") && ran.says("group prod") && ran.says("changes"),
            format!(
                "bob's load on carol's machine refuses the changed P1: {}",
                ran.summary()
            ),
        );
        p.target(
            !ran.stdout.contains("forged-value") && !ran.stdout.contains(UNCHECKED_P1),
            "the refusal shows no value",
        );
        p.target(t.files("carol") == before, "the refusal records nothing");
        Ok(())
    });
}

/// The new value alice gives P1 in prod after the move, and the value of
/// P2, a prod key she adds after it.
const EDITED_P1: &str = "prod-one-edited";
const ADDED_P2: &str = "prod-two-added";

/// The scenario of PQ-M7-unchecked:compared and :against-switch: carol's
/// first load of the honest switch lists prod. alice, a member of prod, then
/// changes P1 and adds P2 in prod in a later 4.0 save, which carol loads.
/// bob, loading on carol's machine with his keys, opens prod: the delayed
/// comparison is of the recorded switch with the recorded 3.x revision, never
/// of the vault at the path, so alice's later edit is no change of the move,
/// and the load shows the new values and takes prod off carol's list.
fn compared_after_edit(p: &mut Probe) -> Result<(), String> {
    let mut t = unchecked_team()?;
    t.w.push("alice")?;
    carol_first_load(&mut t)?;
    p.require(
        unchecked_of(&t, "carol") == vec!["group:prod".to_string()],
        "carol's first load lists prod",
    )?;
    t.use_pq("alice");
    driver::add(t.m("alice"), "P1", EDITED_P1, Some("prod")).need("alice changes P1")?;
    driver::add(t.m("alice"), "P2", ADDED_P2, Some("prod")).need("alice adds P2")?;
    t.w.commit_push("alice", "prod edited after the move")?;
    t.w.pull("carol")?;
    t.load("carol").need("carol loads alice's edit")?;
    p.require(
        unchecked_of(&t, "carol") == vec!["group:prod".to_string()],
        "carol's load of the edit, which cannot open prod, leaves it listed",
    )?;
    p.reached();
    let ran = bob_at_carol(&t, &["export", "--json"]);
    p.target(
        ran.ok,
        format!(
            "bob's load on carol's machine compares prod clean after alice's edit: {}",
            ran.summary()
        ),
    );
    p.target(
        ran.stdout.contains(EDITED_P1)
            && ran.stdout.contains(ADDED_P2)
            && !ran.stdout.contains(UNCHECKED_P1),
        "bob's load shows the values alice wrote after the move",
    );
    let left = unchecked_of(&t, "carol");
    p.target(
        left.is_empty(),
        format!("the comparison takes prod off carol's list: {left:?}"),
    );
    Ok(())
}

/// M7: with the honest switch, bob's later load on carol's machine compares
/// prod with the 3.x revision, shows it, and takes its label off carol's
/// list, also after a member changed and added prod values after the move
/// ([`compared_after_edit`]).
///
/// Mutant: a load that compared an audience leaves its label on the list.
#[test]
fn row_pq_m7_unchecked_compared() {
    check("PQ-M7-unchecked:compared", compared_after_edit);
}

/// M7: the delayed comparison is of the switch this machine recorded, found
/// in the history, with the 3.x revision it was made from; never of the
/// vault at the path, which members change after the move
/// ([`compared_after_edit`]).
///
/// Mutant: the comparison opens the vault at the path in place of the
/// switch.
#[test]
fn row_pq_m7_unchecked_against_switch() {
    check("PQ-M7-unchecked:against-switch", compared_after_edit);
}

/// M7 and `murk init --pq --from-copy`: a copy would carry prod's values
/// under a new vault id, where nothing lists prod any more, so the copy
/// compares every audience its key opens that this machine lists as
/// unchecked, as a load does, before its review. In the world of
/// PQ-M7-unchecked:tampered, bob's copy on carol's machine at a terminal is
/// refused with the load's words, naming P1 and prod, with his legacy key;
/// with none, it is refused as never compared. Neither shows a value, and
/// neither writes anything: every file in carol's home directory and
/// checkout, `.git` included, is as it was.
///
/// Mutant: `--from-copy` skips the comparison of unchecked audiences.
#[test]
fn row_pq_m7_unchecked_from_copy() {
    check("PQ-M7-unchecked:from-copy", |p| {
        let t = tampered_team()?;
        let (m, legacy) = bob_machine_at_carol(&t);
        let args: Vec<String> = ["init", "--pq", "--from-copy"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let answers = ["y", "y", "y", "y"].map(String::from);
        let before = every_file(&m);
        p.reached();
        let with_key = terminal::on_terminal(
            &m,
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &answers,
            false,
        );
        p.target(
            with_key.refused()
                && with_key.says("changes P1 (group prod)")
                && !with_key.says(FORGED_P1)
                && !with_key.says(UNCHECKED_P1),
            format!(
                "the copy with bob's legacy key refuses the changed P1 and shows no value: {}",
                with_key.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(&m));
        p.target(
            moved.is_empty(),
            format!("that refusal writes nothing: {moved:?}"),
        );
        let no_key = terminal::on_terminal(&m, &args, &[], &answers, false);
        p.target(
            no_key.refused()
                && no_key.says("group prod")
                && no_key.says("never compared")
                && !no_key.says(FORGED_P1),
            format!(
                "the copy with no legacy key refuses prod as never compared: {}",
                no_key.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(&m));
        p.target(
            moved.is_empty(),
            format!("that refusal writes nothing either: {moved:?}"),
        );
        Ok(())
    });
}

/// M7: bob, whose key opens prod on carol's machine, loads with his legacy
/// key after `murk trust` there takes prod and his private values: the
/// review compares both with the 3.x revision (his private K included),
/// takes both labels off carol's list, and the next load shows P1 and K.
/// A load alone cannot take the private label off there: rule 14 refuses
/// bob's private value on carol's records first (a value changed in a vault
/// alice signed), so `murk trust`, which accepts that, is the route.
///
/// Mutant: a load and a review never take a private label as one their key
/// opens.
#[test]
fn row_pq_m7_unchecked_private_review() {
    check("PQ-M7-unchecked:private-review", |p| {
        let mut t = unchecked_team_with(true)?;
        t.w.push("alice")?;
        carol_first_load(&mut t)?;
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        p.require(
            unchecked_of(&t, "carol").contains(&format!("private:{bob_fp}")),
            "carol's first load lists bob's private values",
        )?;
        p.reached();
        let review = bob_at_carol(&t, &["trust", "--yes"]);
        p.target(
            review.ok,
            format!(
                "`murk trust` with bob's legacy key compares his private values and prod: {}",
                review.summary()
            ),
        );
        let left = unchecked_of(&t, "carol");
        p.target(
            left.is_empty(),
            format!("the comparison takes both labels off carol's list: {left:?}"),
        );
        let loaded = bob_at_carol(&t, &["export", "--json"]);
        p.target(
            loaded.ok && loaded.stdout.contains("bob-own") && loaded.stdout.contains(UNCHECKED_P1),
            format!("bob's next load there shows K and P1: {}", loaded.summary()),
        );
        Ok(())
    });
}

/// After the move alice adds carol to prod. carol's key now opens prod,
/// which her first load listed as unchecked, and her legacy key was never a
/// member of prod in 3.x: no legacy key she holds opens its 3.x side.
fn carol_joins_prod() -> Result<Team, String> {
    let mut t = unchecked_team()?;
    t.w.push("alice")?;
    carol_first_load(&mut t)?;
    if !unchecked_of(&t, "carol").contains(&"group:prod".to_string()) {
        return Err("carol's first load did not list prod".into());
    }
    t.use_pq("alice");
    t.murk(
        "alice",
        &["group", "add", "prod", "--member", "carol", "--yes"],
    )
    .need("alice adds carol to prod")?;
    t.w.commit_push("alice", "carol joins prod")?;
    t.w.pull("carol")?;
    Ok(t)
}

/// M7, no legacy key: carol's load, with her legacy key and with none,
/// refuses the vault naming group prod, that it was never compared, and
/// `murk trust` at a terminal; it shows no value of prod and records
/// nothing. `murk trust --yes`, in agent context and with no terminal
/// refuses it too, and records nothing.
///
/// Mutant: a load with no legacy key for a listed audience shows it
/// uncompared.
#[test]
fn row_pq_m7_unchecked_no_key() {
    check("PQ-M7-unchecked:no-key", |p| {
        let t = carol_joins_prod()?;
        let before = t.files("carol");
        p.reached();
        for (what, ran) in [
            ("with her legacy key", t.load("carol")),
            ("with no legacy key", driver::load(t.m("carol"))),
        ] {
            p.target(
                ran.refused()
                    && ran.says("group prod")
                    && ran.says("never compared")
                    && ran.says("murk trust"),
                format!(
                    "carol's load {what} refuses prod uncompared: {}",
                    ran.summary()
                ),
            );
            p.target(
                !ran.stdout.contains(UNCHECKED_P1) && !ran.stderr.contains(UNCHECKED_P1),
                format!("carol's load {what} shows no value of prod"),
            );
            p.target(
                t.files("carol") == before,
                format!("carol's load {what} records nothing"),
            );
        }
        for (what, ran) in unattended_trusts(&t, "carol") {
            p.target(
                ran.refused()
                    && ran.says(unattended_reason(what, "never compared"))
                    && t.files("carol") == before,
                format!(
                    "{what} refuses prod uncompared and records nothing: {}",
                    ran.summary()
                ),
            );
        }
        Ok(())
    });
}

/// M7, no legacy key: no run that a person does not answer takes an
/// audience uncompared, whatever is piped in. `murk trust --yes`, under
/// `MURK_STRICT` and with no terminal, each with `y` piped on stdin, refuse
/// prod naming it as never compared; in agent context `murk trust` is
/// refused as an agent's trust. None records anything, and prod stays
/// listed.
///
/// Mutant: the unattended refusal of `murk trust` leaves out an audience
/// that no legacy key compares.
#[test]
fn row_pq_m7_unchecked_no_key_piped() {
    check("PQ-M7-unchecked:no-key-piped", |p| {
        let t = carol_joins_prod()?;
        let before = t.files("carol");
        p.reached();
        for (what, ran) in unattended_trusts(&t, "carol") {
            p.target(
                ran.refused()
                    && ran.says(unattended_reason(what, "never compared"))
                    && t.files("carol") == before,
                format!(
                    "{what}, with y piped in, refuses prod uncompared and records nothing: {}",
                    ran.summary()
                ),
            );
        }
        p.target(
            unchecked_of(&t, "carol").contains(&"group:prod".to_string()),
            "prod stays listed",
        );
        Ok(())
    });
}

/// The world of PQ-M7-unchecked:join-before-first-load: carol never loads
/// the switch; alice adds her to prod after the move, and carol pulls that
/// revision, run from now on with her post-quantum key.
fn joined_before_first_load() -> Result<Team, String> {
    let mut t = unchecked_team()?;
    t.w.push("alice")?;
    t.use_pq("alice");
    t.murk(
        "alice",
        &["group", "add", "prod", "--member", "carol", "--yes"],
    )
    .need("alice adds carol to prod")?;
    t.w.commit_push("alice", "carol joins prod")?;
    t.w.pull("carol")?;
    t.use_pq("carol");
    Ok(t)
}

/// The line of `ran`'s output that holds its refusal under CI.
fn ci_refusal_line(ran: &Ran) -> String {
    format!("{}\n{}", ran.stdout, ran.stderr)
        .lines()
        .find(|l| l.contains("under CI"))
        .unwrap_or_default()
        .to_string()
}

/// The refusal under CI in `ran`'s output: its cause line and the lines
/// after it, which name the route in CI or say there is none.
fn ci_refusal_text(ran: &Ran) -> String {
    let all = format!("{}\n{}", ran.stdout, ran.stderr);
    all.find("under CI")
        .and_then(|i| all[..i].rfind('\n').map(|s| s + 1).or(Some(0)))
        .map(|start| all[start..].to_string())
        .unwrap_or_default()
}

/// Whether `ran`, a review refused under CI, names no load or other route
/// in CI anywhere in its output: the refusal says none is established, and
/// that `murk trust` at a terminal outside CI can accept it, and no line
/// above it says to pull or fetch the history, to load, or to run the
/// command again.
fn names_no_ci_route(ran: &Ran) -> bool {
    let text = ci_refusal_text(ran);
    let all = format!("{}\n{}", ran.stdout, ran.stderr);
    text.contains("No route established under CI.")
        && text.contains("Outside CI, `murk trust` at a terminal can accept it.")
        && [
            "a load",
            "route in CI",
            "Pull the full history",
            "fetch",
            "Run the command again",
        ]
        .iter()
        .all(|advice| !all.contains(advice))
}

/// `who`'s `murk trust` with their legacy key on a pseudo-terminal with
/// `CI=1`, answering yes.
fn trust_under_ci(t: &Team, who: &str) -> Ran {
    let legacy = legacy_path(&t.w, who).display().to_string();
    trust_under_ci_with(t, who, &[(RETIRING_VAR, legacy.as_str())])
}

/// `who`'s `murk trust` on a pseudo-terminal with `CI=1` and `env`,
/// answering yes.
fn trust_under_ci_with(t: &Team, who: &str, env: &[(&str, &str)]) -> Ran {
    let mut env = env.to_vec();
    env.push(("CI", "1"));
    terminal::on_terminal(
        t.m(who),
        &["trust".to_string()],
        &env,
        &["y", "n"].map(String::from),
        false,
    )
}

/// `who`'s load (`murk export --json`) with their legacy key under `CI=1`.
fn load_under_ci(t: &Team, who: &str) -> Ran {
    let legacy = legacy_path(&t.w, who).display().to_string();
    driver::murk_env(
        t.m(who),
        &["export", "--json"],
        &[(RETIRING_VAR, legacy.as_str()), ("CI", "1")],
    )
}

/// M14: a refusal under CI with more than one blocker names no route.
/// Where a statement is unproven (the world of PQ-M6-unproven, where bob
/// adds his own K, so the review also holds an audience neither of carol's
/// keys opens), carol's `murk trust` with her legacy key on a pseudo-terminal
/// under `CI=1` refuses, names the unproven handover and no route; a load
/// with her legacy key under CI refuses too. In a recovery
/// ([`unproven_recovery_world`]) the refusal names no route either. Neither
/// refusal writes a file in carol's home directory or checkout, `.git`
/// included.
///
/// Mutant: with an unproven handover the refusal names a load with this
/// legacy key as the route in CI.
#[test]
fn row_pq_m7_ci_advice_blockers() {
    check("PQ-M7-ci-advice:blockers", |p| {
        let mut t = unproven_team(bob_adds_k)?;
        for who in UNPROVEN_ORDER {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
        t.move_setup(&[], "alice")?;
        t.use_pq("carol");
        t.w.pull("carol")?;
        let recovery = unproven_recovery_world()?;
        let before = every_file(t.m("carol"));
        let before_recovery = every_file(recovery.m("carol"));
        p.reached();
        let review = trust_under_ci(&t, "carol");
        p.target(
            review.refused()
                && ci_refusal_line(&review).contains("unproven handover of bob")
                && names_no_ci_route(&review),
            format!(
                "with bob's handover unproven, the refusal under CI names no route: {}",
                review.summary()
            ),
        );
        let load = load_under_ci(&t, "carol");
        p.target(
            load.refused(),
            format!(
                "a load with carol's legacy key under CI refuses the move too: {}",
                load.summary()
            ),
        );
        let review = trust_under_ci(&recovery, "carol");
        p.target(
            review.refused()
                && review.says("another move than the one this machine recorded")
                && names_no_ci_route(&review),
            format!(
                "in a recovery, the refusal under CI names no route: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol")));
        let moved_recovery = changed_files(&before_recovery, &every_file(recovery.m("carol")));
        p.target(
            moved.is_empty() && moved_recovery.is_empty(),
            format!("the refusals write nothing: {moved:?} {moved_recovery:?}"),
        );
        Ok(())
    });
}

/// sol's world of two audiences: in 3.x alice alone is in prod and bob
/// alone in ops, each with a value; carol is in neither. After the move
/// carol's first load lists both. alice adds bob to prod, and carol loads
/// it; bob takes prod uncompared at a terminal on his own machine, then adds
/// carol to both groups and alice to ops. carol pulls. No one member's
/// legacy key was in both groups in 3.x.
fn two_groups_world() -> Result<Team, String> {
    let mut t = Team::new(&["alice", "bob", "carol"])?;
    t.settle("alice")?;
    driver::murk(t.m("alice"), &["group", "create", "prod"]).need("alice creates prod")?;
    driver::add(t.m("alice"), "P1", UNCHECKED_P1, Some("prod")).need("alice adds P1")?;
    t.w.commit_push("alice", "prod")?;
    t.settle("bob")?;
    driver::murk(t.m("bob"), &["group", "create", "ops"]).need("bob creates ops")?;
    driver::add(t.m("bob"), "O1", "ops-one-value", Some("ops")).need("bob adds O1")?;
    t.w.commit_push("bob", "ops")?;
    for who in ["alice", "carol"] {
        t.settle(who)?;
    }
    t.prepare_setup(&["alice", "bob", "carol"])?;
    t.switch_setup("alice")?;
    t.w.push("alice")?;
    carol_first_load(&mut t)?;
    let listed = unchecked_of(&t, "carol");
    if !listed.contains(&"group:prod".to_string()) || !listed.contains(&"group:ops".to_string()) {
        return Err(format!(
            "carol's first load did not list prod and ops: {listed:?}"
        ));
    }
    t.use_pq("alice");
    t.murk(
        "alice",
        &["group", "add", "prod", "--member", "bob", "--yes"],
    )
    .need("alice adds bob to prod")?;
    t.w.commit_push("alice", "bob joins prod")?;
    t.w.pull("carol")?;
    t.load("carol").need("carol loads bob's membership")?;
    t.w.pull("bob")?;
    t.use_pq("bob");
    let legacy = legacy_path(&t.w, "bob").display().to_string();
    terminal::on_terminal(
        t.m("bob"),
        &["trust".to_string()],
        &[(RETIRING_VAR, legacy.as_str())],
        &["y", "y", "n"].map(String::from),
        false,
    )
    .need("bob takes prod uncompared at a terminal")?;
    for args in [
        &["group", "add", "prod", "--member", "carol", "--yes"][..],
        &["group", "add", "ops", "--member", "carol", "--yes"],
        &["group", "add", "ops", "--member", "alice", "--yes"],
    ] {
        t.murk("bob", args).need(&format!("bob: {args:?}"))?;
    }
    t.w.commit_push("bob", "carol joins prod and ops, alice joins ops")?;
    t.w.pull("carol")?;
    Ok(t)
}

/// M7, an audience carol joined after the move, under CI: her legacy key
/// was never in it, and the refusal names no route. With her legacy key, at
/// her first recording ([`joined_before_first_load`]), on the move already
/// recorded ([`carol_joins_prod`]), and with two such audiences that no one
/// member's legacy key was in ([`two_groups_world`]), her `murk trust` on a
/// pseudo-terminal under `CI=1` refuses each audience as never compared and
/// names no route; a load with her legacy key under CI refuses too. With no
/// legacy key at her first recording the refusal names no route either, and
/// asks for the legacy key the review needs to judge the 3.x revision.
/// Nothing in carol's home directory or checkout, `.git` included, is
/// written.
///
/// Mutant: the refusal names a load with the keys of a member whose legacy
/// key was in the audience as the route in CI.
#[test]
fn row_pq_m7_ci_advice_joined() {
    check("PQ-M7-ci-advice:joined", |p| {
        let first = joined_before_first_load()?;
        let recorded = carol_joins_prod()?;
        let two = two_groups_world()?;
        p.reached();
        for (t, at, audiences) in [
            (&first, "at her first recording", &["group prod"][..]),
            (&recorded, "on the recorded move", &["group prod"][..]),
            (&two, "with two audiences", &["group prod", "group ops"][..]),
        ] {
            let before = every_file(t.m("carol"));
            let review = trust_under_ci(t, "carol");
            let line = ci_refusal_line(&review);
            p.target(
                review.refused()
                    && audiences
                        .iter()
                        .all(|a| line.contains(&format!("{a}, never compared")))
                    && names_no_ci_route(&review),
                format!(
                    "{at}, the refusal under CI names each audience and no route: {}",
                    review.summary()
                ),
            );
            let own = load_under_ci(t, "carol");
            p.target(
                own.refused(),
                format!(
                    "{at}, a load with carol's legacy key under CI refuses: {}",
                    own.summary()
                ),
            );
            let moved = changed_files(&before, &every_file(t.m("carol")));
            p.target(
                moved.is_empty(),
                format!("{at}, the refusal writes nothing: {moved:?}"),
            );
        }
        let before = every_file(first.m("carol"));
        let review = trust_under_ci_with(&first, "carol", &[]);
        p.target(
            review.refused()
                && ci_refusal_text(&review).contains("Without the legacy key you handed over from, the review cannot judge the 3.x revision: run it again with --retiring-key FILE.")
                && names_no_ci_route(&review),
            format!(
                "with no legacy key at her first recording, the refusal asks for it and names no route: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(first.m("carol")));
        p.target(
            moved.is_empty(),
            format!("with no legacy key, the refusal writes nothing: {moved:?}"),
        );
        Ok(())
    });
}

/// A move made from a 3.x revision older than the one bob's machine
/// accepted on main: alice switches her older checkout and force-pushes it
/// over bob's later 3.x save. bob's machine finds that 3.x revision and,
/// with his legacy key, refuses it as rolled back.
fn base_refused_world() -> Result<Team, String> {
    let mut t = Team::new(&["alice", "bob"])?;
    t.prepare_setup(&["alice", "bob"])?;
    t.w.pull("alice")?;
    t.settle("bob")?;
    driver::add(t.m("bob"), "LATER", "later", None).need("bob saves on 3.x")?;
    t.w.commit_push("bob", "bob's later 3.x save")?;
    t.finish("alice", &[])
        .need("alice switches the older revision")?;
    t.w.commit("alice", "move to post-quantum keys")?;
    t.w.git("alice", &["push", "-q", "-f", "origin", "HEAD:main"])?;
    t.w.fetch("bob")?;
    t.w.git("bob", &["reset", "-q", "--hard", "origin/main"])?;
    t.use_pq("bob");
    Ok(t)
}

/// M14, the refusal under CI when the 3.x revision was found and refused
/// ([`base_refused_world`]): bob's `murk trust` with his legacy key on a
/// pseudo-terminal under `CI=1` refuses, shows the 3.x revision as found
/// and refused, and names no route; a load with his legacy key under CI
/// refuses too. With no legacy key the refusal names no route either, and
/// asks for the legacy key the review needs to judge the 3.x revision.
/// When the 3.x revision is not in the history at all (a switch published
/// on a branch with no 3.x history), the refusal names no route, and asks
/// for no key, which could not judge a revision that is not there.
/// Nothing in bob's home directory or checkout, `.git` included, is written.
///
/// Mutant: with the 3.x revision found and refused, the refusal names
/// fetching the full history and a load with the legacy key as the route.
#[test]
fn row_pq_m7_ci_advice_base_refused() {
    check("PQ-M7-ci-advice:base-refused", |p| {
        let t = base_refused_world()?;
        let before = every_file(t.m("bob"));
        p.reached();
        let review = trust_under_ci(&t, "bob");
        p.target(
            review.refused() && review.says("found, and refused") && names_no_ci_route(&review),
            format!(
                "the refusal under CI shows the refused 3.x revision and names no route: {}",
                review.summary()
            ),
        );
        let load = load_under_ci(&t, "bob");
        p.target(
            load.refused() && load.says("cannot judge"),
            format!(
                "a load with bob's legacy key under CI refuses too: {}",
                load.summary()
            ),
        );
        let mut missing = Team::new(&["alice", "bob"])?;
        missing.move_setup(&["alice", "bob"], "alice")?;
        missing
            .w
            .git("alice", &["checkout", "-q", "--orphan", "moved"])?;
        missing.w.commit("alice", "moved")?;
        missing.w.git("alice", &["push", "-q", "origin", "moved"])?;
        missing.use_pq("bob");
        missing.checkout("bob", "moved")?;
        let before_missing = every_file(missing.m("bob"));
        for (env_key, at) in [(true, "with his legacy key"), (false, "with no legacy key")] {
            let legacy = legacy_path(&missing.w, "bob").display().to_string();
            let env: Vec<(&str, &str)> = if env_key {
                vec![(RETIRING_VAR, legacy.as_str())]
            } else {
                Vec::new()
            };
            let review = trust_under_ci_with(&missing, "bob", &env);
            p.target(
                review.refused()
                    && ci_refusal_line(&review).contains("the 3.x revision was not found")
                    && !review.says("--retiring-key")
                    && names_no_ci_route(&review),
                format!(
                    "{at}, with no 3.x revision in the history the refusal names no route and asks for no key: {}",
                    review.summary()
                ),
            );
        }
        let moved_missing = changed_files(&before_missing, &every_file(missing.m("bob")));
        p.target(
            moved_missing.is_empty(),
            format!("with no 3.x revision, the refusals write nothing: {moved_missing:?}"),
        );
        let bare = trust_under_ci_with(&t, "bob", &[]);
        p.target(
            bare.refused()
                && ci_refusal_text(&bare).contains("Without the legacy key you handed over from, the review cannot judge the 3.x revision: run it again with --retiring-key FILE.")
                && names_no_ci_route(&bare),
            format!(
                "with no legacy key, the refusal asks for it and names no route: {}",
                bare.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("bob")));
        p.target(
            moved.is_empty(),
            format!("the refusals write nothing: {moved:?}"),
        );
        Ok(())
    });
}

/// M14: "a review under CI names no route", in what it shows as in its
/// refusal; the refusals of other modes keep their advice. In
/// [`base_refused_world`], bob's machine cannot judge the 3.x revision. The
/// decisive step is bob's `murk trust` with his legacy key on a
/// pseudo-terminal under `CI=1`: it refuses as one that cannot judge the
/// revision and gives none of the advice to pull the history or review at a
/// terminal. A load with his legacy key under CI, which is no review, gives
/// that advice. Nothing in bob's home directory or checkout is written.
///
/// Mutant: give the advice in a review under CI too.
#[test]
fn row_pq_m7_ci_advice_cannot_judge() {
    check("PQ-M7-ci-advice:cannot-judge", |p| {
        let t = base_refused_world()?;
        let routes = [
            "Pull the full history",
            "review the move with `murk trust` at a terminal",
        ];
        let before = every_file(t.m("bob"));
        p.reached();
        let review = trust_under_ci(&t, "bob");
        p.target(
            review.refused() && review.says("from a 3.x revision this machine cannot judge"),
            format!(
                "the review under CI refuses as one that cannot judge the 3.x revision: {}",
                review.summary()
            ),
        );
        for route in routes {
            p.target(
                !review.says(route),
                format!("the review under CI does not advise {route:?}"),
            );
        }
        let load = load_under_ci(&t, "bob");
        for route in routes {
            p.target(
                load.refused() && load.says(route),
                format!(
                    "a load under CI, which is no review, advises {route:?}: {}",
                    load.summary()
                ),
            );
        }
        let moved = changed_files(&before, &every_file(t.m("bob")));
        p.target(
            moved.is_empty(),
            format!("the refusals write nothing: {moved:?}"),
        );
        Ok(())
    });
}

/// M14, a legacy key that does not open the 3.x revision: in an honest
/// move, bob's `murk trust` on a pseudo-terminal under `CI=1` with an
/// unrelated legacy key (one no recipient of the 3.x revision holds) refuses,
/// says that key does not open the revision and asks for the one he handed
/// over from, and does not show the revision as refused; it names no route
/// and writes nothing. A load with his own legacy key under CI then records
/// the move.
///
/// Mutant: a key that does not open the 3.x revision is shown as a
/// revision found and refused.
#[test]
fn row_pq_m7_ci_advice_wrong_key() {
    check("PQ-M7-ci-advice:wrong-key", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        t.move_setup(&["alice", "bob"], "alice")?;
        t.w.pull("bob")?;
        t.use_pq("bob");
        let unrelated = t.w.root.path().join("unrelated.key");
        write_key(&unrelated, &Legacy::generate().secret)?;
        let unrelated = unrelated.display().to_string();
        let before = every_file(t.m("bob"));
        p.reached();
        let review = trust_under_ci_with(&t, "bob", &[(RETIRING_VAR, unrelated.as_str())]);
        p.target(
            review.refused()
                && ci_refusal_text(&review).contains("The legacy key this run holds does not open this 3.x revision: run the review again with the legacy key you handed over from (--retiring-key FILE).")
                && !review.says("found, and refused")
                && names_no_ci_route(&review),
            format!(
                "the refusal says the key does not open the 3.x revision, apart from a refused one: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("bob")));
        p.target(
            moved.is_empty(),
            format!("the refusal writes nothing: {moved:?}"),
        );
        let load = load_under_ci(&t, "bob");
        p.target(
            load.ok && t.has_pq_records("bob"),
            format!(
                "a load with bob's own legacy key under CI records the move: {}",
                load.summary()
            ),
        );
        Ok(())
    });
}

/// The world of a 3.x revision damaged on carol's machine: in the world of
/// [`unchecked_team`], carol rewrites her local history so that the 3.x
/// revision under alice's switch has one shared value's ciphertext changed,
/// its meta untouched, and the switch on top as alice made it.
fn damaged_base_world() -> Result<Team, String> {
    let mut t = unchecked_team()?;
    t.w.push("alice")?;
    t.w.pull("carol")?;
    damage_base_under_switch(&t, "carol")?;
    t.use_pq("carol");
    Ok(t)
}

/// opus's world of a 3.x revision damaged through history: after an honest
/// move by alice and bob, alice rewrites the history so that the 3.x
/// revision under her switch has one shared value's ciphertext changed (its
/// signature, and so the fingerprint `migrated` names, unchanged), commits
/// the same switch on top and force-pushes. bob fetches it.
fn tampered_history_world() -> Result<Team, String> {
    let mut t = Team::new(&["alice", "bob"])?;
    t.move_setup(&["alice", "bob"], "alice")?;
    damage_base_under_switch(&t, "alice")?;
    t.w.git("alice", &["push", "-q", "-f", "origin", "HEAD:main"])?;
    t.w.fetch("bob")?;
    t.w.git("bob", &["reset", "-q", "--hard", "origin/main"])?;
    t.use_pq("bob");
    Ok(t)
}

/// `who` rewrites their local history so that the 3.x revision under the
/// switch at HEAD has one shared value's ciphertext changed, its meta
/// untouched, and the switch on top as it was.
fn damage_base_under_switch(t: &Team, who: &str) -> Result<(), String> {
    let switch = t.w.head(who)?;
    t.w.git(who, &["checkout", "-q", "-B", "main", "HEAD~1"])?;
    let path = t.m(who).dir.join(".murk");
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut vault: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let shared = vault["secrets"]
        .as_object_mut()
        .and_then(|secrets| {
            secrets
                .values_mut()
                .find(|e| e["shared"].as_str().is_some_and(|s| s.len() > 40))
        })
        .ok_or("the 3.x revision has no shared value")?;
    let old = shared["shared"].as_str().unwrap_or_default().to_string();
    let flipped = if old.as_bytes()[20] == b'A' { "B" } else { "A" };
    let damaged = format!("{}{flipped}{}", &old[..20], &old[21..]);
    shared["shared"] = serde_json::Value::String(damaged);
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&vault).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    t.w.git(who, &["commit", "-q", "--amend", "-a", "--no-edit"])?;
    t.w.git(who, &["checkout", "-q", &switch, "--", ".murk"])?;
    t.w.git(who, &["commit", "-q", "-m", "move to post-quantum keys"])?;
    Ok(())
}

/// M14, a 3.x revision the right legacy key reaches but refuses: only a key
/// that is not a recipient is shown as not opening it. With the right
/// legacy key, on a pseudo-terminal under `CI=1`, `murk trust` refuses,
/// shows the revision as found and refused with its failure, does not say
/// the key does not open it, asks for no other key, names no route and
/// writes nothing in the home directory or checkout, `.git` included, for:
/// a revision damaged in carol's local history ([`damaged_base_world`]) and
/// one damaged through force-pushed history on bob's machine
/// ([`tampered_history_world`]), both failing their integrity check; and,
/// a failure that is neither integrity nor access, a revision a 3.x load
/// refuses as rolled back ([`base_refused_world`]).
///
/// Mutant: any refusal of the 3.x revision is shown as a key that does not
/// open it.
#[test]
fn row_pq_m7_ci_advice_damaged_base() {
    check("PQ-M7-ci-advice:damaged-base", |p| {
        let local = damaged_base_world()?;
        let history = tampered_history_world()?;
        let rolled = base_refused_world()?;
        p.reached();
        for (t, who, at, failure) in [
            (
                &local,
                "carol",
                "damaged in carol's local history",
                "tampered",
            ),
            (
                &history,
                "bob",
                "damaged through force-pushed history",
                "tampered",
            ),
            (&rolled, "bob", "refused as rolled back", "rolled back"),
        ] {
            let before = every_file(t.m(who));
            let review = trust_under_ci(t, who);
            p.target(
                review.refused()
                    && review.says("found, and refused")
                    && review.says(failure)
                    && !review.says("does not open")
                    && !review.says("--retiring-key")
                    && names_no_ci_route(&review),
                format!(
                    "a 3.x revision {at}, with the right key, is shown as found and refused, asking for no other key: {}",
                    review.summary()
                ),
            );
            let moved = changed_files(&before, &every_file(t.m(who)));
            p.target(
                moved.is_empty(),
                format!("{at}, the refusal writes nothing: {moved:?}"),
            );
        }
        Ok(())
    });
}

/// M7 and S3: the first recording at a later revision runs no person's
/// review under CI either. In the world of
/// PQ-M7-unchecked:join-before-first-load, carol's `murk trust` with her
/// legacy key, on a pseudo-terminal with `CI=1`, answering yes, refuses
/// prod as never compared, names it once in the refusal, names CI, writes
/// nothing (every file in carol's home directory and checkout, `.git`
/// included), and records no move.
///
/// Mutant: the CI gate leaves out an audience of a later revision no legacy
/// key compares.
#[test]
fn row_pq_m7_unchecked_join_ci() {
    check("PQ-M7-unchecked:join-ci", |p| {
        let t = joined_before_first_load()?;
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let before = every_file(t.m("carol"));
        p.reached();
        let review = terminal::on_terminal(
            t.m("carol"),
            &["trust".to_string()],
            &[(RETIRING_VAR, legacy.as_str()), ("CI", "1")],
            &["y", "n"].map(String::from),
            false,
        );
        let line = ci_refusal_line(&review);
        p.target(
            review.refused()
                && line.contains("group prod, never compared")
                && line.matches("group prod").count() == 1,
            format!(
                "`murk trust` on a terminal under CI refuses prod uncompared, naming it once: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            moved.is_empty() && !t.has_pq_records("carol"),
            format!("the refusal writes nothing and records no move: {moved:?}"),
        );
        Ok(())
    });
}

/// M14 and L1: under CI, a first recording with the legacy key whose only
/// part on the reviewer's word is an audience neither key opens (prod, of
/// which carol is no member) is refused by `murk trust` on a terminal. The
/// refusal says why prod is there, names no load or other route in CI, says
/// none is established and that `murk trust` at a terminal outside CI can
/// accept it. Nothing in carol's home directory or checkout, `.git`
/// included, is written.
///
/// Mutant: the refusal names a load with this legacy key as the route in CI.
#[test]
fn row_pq_m7_unchecked_ci_route() {
    check("PQ-M7-unchecked:ci-route", |p| {
        let mut t = unchecked_team()?;
        t.w.push("alice")?;
        t.w.pull("carol")?;
        t.use_pq("carol");
        let before = every_file(t.m("carol"));
        p.reached();
        let review = trust_under_ci(&t, "carol");
        let line = ci_refusal_line(&review);
        p.target(
            review.refused()
                && line.contains("could not compare group prod: neither key opens it")
                && names_no_ci_route(&review),
            format!(
                "under CI the refusal says why prod is listed and names no route: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            moved.is_empty(),
            format!("the refusal writes nothing: {moved:?}"),
        );
        Ok(())
    });
}

/// M7, a group joined before this machine's first recording: carol never
/// loads the switch; alice adds her to prod after the move, and carol pulls
/// that revision. Her load refuses prod as never compared and names `murk
/// trust` at a terminal, the route that works: `murk trust` at a terminal,
/// with her legacy key (which was not in prod in 3.x), says prod was never
/// compared and takes the move with it uncompared, listing nothing; her
/// next load shows P1.
///
/// Mutant: the first recording's review refuses an audience of the later
/// revision that no legacy key compares.
#[test]
fn row_pq_m7_unchecked_join_before_first_load() {
    check("PQ-M7-unchecked:join-before-first-load", |p| {
        let t = joined_before_first_load()?;
        let before = t.files("carol");
        p.reached();
        let refused = t.load("carol");
        p.target(
            refused.refused()
                && refused.says("never compared")
                && refused.says("murk trust` at a terminal"),
            format!(
                "carol's load refuses prod uncompared, naming `murk trust`: {}",
                refused.summary()
            ),
        );
        p.target(t.files("carol") == before, "the refusal records nothing");
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let review = terminal::on_terminal(
            t.m("carol"),
            &["trust".to_string()],
            &[(RETIRING_VAR, legacy.as_str())],
            &["y", "n"].map(String::from),
            true,
        );
        p.target(
            review.ok && review.says("never compared"),
            format!(
                "`murk trust` at a terminal with her legacy key takes it, saying prod was never compared: {}",
                review.summary()
            ),
        );
        let left = unchecked_of(&t, "carol");
        p.target(left.is_empty(), format!("nothing is listed: {left:?}"));
        let loaded = t.load("carol");
        p.target(
            loaded.ok && loaded.stdout.contains(UNCHECKED_P1),
            format!("her next load shows P1: {}", loaded.summary()),
        );
        Ok(())
    });
}

/// The world of the no-history rows: carol's first load recorded the move
/// and listed prod; then her checkout's history is replaced, so it no longer
/// holds the switch or its 3.x revision (`squashed`: one orphan commit of
/// the switch), or holds the switch on top of a 3.x revision other than the
/// one recorded (`rebased`: an older 3.x vault, then the switch).
fn no_history_world(rebased: bool) -> Result<Team, String> {
    let mut t = unchecked_team()?;
    t.w.push("alice")?;
    carol_first_load(&mut t)?;
    let revs = t.w.git("carol", &["rev-list", "HEAD", "--", ".murk"])?;
    let revs: Vec<&str> = revs.lines().collect();
    let (Some(switch), Some(older)) = (revs.first(), revs.get(2)) else {
        return Err(format!("carol's history of .murk is too short: {revs:?}"));
    };
    if rebased {
        t.w.git("carol", &["checkout", "-q", "--orphan", "rebased"])?;
        t.w.git("carol", &["checkout", older, "--", ".murk"])?;
        t.w.git("carol", &["commit", "-q", "-m", "another 3.x revision"])?;
        t.w.git("carol", &["checkout", switch, "--", ".murk"])?;
        t.w.git("carol", &["commit", "-q", "-m", "the switch"])?;
    } else {
        t.w.git("carol", &["checkout", "-q", "--orphan", "squashed"])?;
        t.w.git("carol", &["commit", "-q", "-m", "squash"])?;
    }
    Ok(t)
}

/// M7, no history: carol's checkout no longer holds the switch or its 3.x
/// revision. bob's `murk trust --yes` there, with his legacy key, cannot
/// compare prod: it refuses, names fetching the full history, says no review
/// takes its place, and does not send him to `murk trust`, which is the
/// command refusing; it records nothing.
///
/// Mutant: the refusal sends the user to `murk trust` again.
#[test]
fn row_pq_m7_unchecked_no_history_advice() {
    check("PQ-M7-unchecked:no-history-advice", |p| {
        let t = no_history_world(false)?;
        let before = t.files("carol");
        p.reached();
        let ran = bob_at_carol(&t, &["trust", "--yes"]);
        p.target(
            ran.refused()
                && ran.says("not in this checkout's history")
                && ran.says("git fetch --unshallow")
                && ran.says("no review accepts it")
                && !ran.says("murk trust` at a terminal"),
            format!(
                "bob's `murk trust` names fetching the full history and no route through a review: {}",
                ran.summary()
            ),
        );
        p.target(t.files("carol") == before, "the refusal records nothing");
        Ok(())
    });
}

/// M7 and M14, Hard refusals: an audience whose switch or 3.x revision is
/// missing from the history, or is not the one this machine recorded, is
/// refused with or without a legacy key. bob, on carol's machine (which
/// lists prod), runs `murk trust` at a terminal with no legacy key and
/// answers yes: with the history squashed, it refuses prod as not in the
/// checkout's history; with an older 3.x revision under the switch, as a
/// revision other than the recorded one; neither offers a review, writes
/// anything (every file in carol's home directory and checkout, `.git`
/// included) or takes prod off the list. With his legacy key, `murk trust
/// --yes` on the squashed history gives the same refusal.
///
/// Mutant: the comparison asks for the legacy key before it judges the
/// history, so a run without one gets the reviewable refusal.
#[test]
fn row_pq_m7_unchecked_no_history() {
    check("PQ-M7-unchecked:no-history", |p| {
        for (rebased, says) in [
            (false, "is not in this checkout's history"),
            (
                true,
                "the 3.x revision in the history is not the one this machine recorded",
            ),
        ] {
            let t = no_history_world(rebased)?;
            let (m, _) = bob_machine_at_carol(&t);
            let before = every_file(&m);
            p.reached();
            if !rebased {
                let keyed = bob_at_carol(&t, &["trust", "--yes"]);
                p.target(
                    keyed.refused() && keyed.says(says),
                    format!("with his legacy key: {}", keyed.summary()),
                );
            }
            let review = terminal::on_terminal(
                &m,
                &["trust".to_string()],
                &[],
                &["y", "y", "y"].map(String::from),
                false,
            );
            p.target(
                review.refused()
                    && review.says(says)
                    && review.says("cannot be compared")
                    && !review.says("Accepting shows its values"),
                format!(
                    "rebased={rebased}: `murk trust` at a terminal with no legacy key refuses prod: {}",
                    review.summary()
                ),
            );
            let moved = changed_files(&before, &every_file(&m));
            p.target(
                moved.is_empty(),
                format!("rebased={rebased}: the refusal writes nothing: {moved:?}"),
            );
            p.target(
                unchecked_of(&t, "carol").contains(&"group:prod".to_string()),
                format!("rebased={rebased}: prod stays listed"),
            );
        }
        Ok(())
    });
}

/// M7: CI runs no person's review, even with a terminal attached. In the
/// world of PQ-M7-unchecked:no-key, carol's `murk trust` on a
/// pseudo-terminal with `CI=1`, answering yes, refuses prod as never
/// compared, names CI, writes nothing (every file in carol's home directory
/// and checkout, `.git` included, is as it was), and prod stays listed.
///
/// Mutant: the review takes an audience never compared under CI.
#[test]
fn row_pq_m7_unchecked_review_ci() {
    check("PQ-M7-unchecked:review-ci", |p| {
        let t = carol_joins_prod()?;
        let before = every_file(t.m("carol"));
        p.reached();
        let review = terminal::on_terminal(
            t.m("carol"),
            &["trust".to_string()],
            &[("CI", "1")],
            &["y", "n"].map(String::from),
            false,
        );
        p.target(
            review.refused() && review.says("never compared") && review.says("under CI"),
            format!(
                "`murk trust` on a terminal under CI refuses prod uncompared: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("carol")));
        p.target(
            moved.is_empty(),
            format!("the refusal writes nothing: {moved:?}"),
        );
        p.target(
            unchecked_of(&t, "carol").contains(&"group:prod".to_string()),
            "prod stays listed",
        );
        Ok(())
    });
}

/// M7, no legacy key: `murk trust` at a terminal says that prod was never
/// compared with its 3.x side, and accepting it takes prod off carol's list
/// in the write that records the acceptance; carol's next load shows P1.
///
/// Mutant: accepting the review leaves the label on the list.
#[test]
fn row_pq_m7_unchecked_review() {
    check("PQ-M7-unchecked:review", |p| {
        let t = carol_joins_prod()?;
        p.reached();
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.ok && review.says("never compared"),
            format!(
                "`murk trust` at a terminal says prod was never compared, and takes it: {}",
                review.summary()
            ),
        );
        let left = unchecked_of(&t, "carol");
        p.target(
            !left.contains(&"group:prod".to_string()),
            format!("accepting takes prod off carol's list: {left:?}"),
        );
        let loaded = t.load("carol");
        p.target(
            loaded.ok && loaded.stdout.contains(UNCHECKED_P1),
            format!("carol's next load shows P1: {}", loaded.summary()),
        );
        Ok(())
    });
}

/// R-M5 (M7): the switch keeps each member's display name. A switch with
/// the same recipients and bob renamed is refused.
#[test]
fn row_pq_m7_names() {
    check("PQ-M7-names", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        p.reached();
        if !t.prepare(p, &["alice", "bob"]) || !t.switch(p, "alice") {
            return Ok(());
        }
        let mut v = t.vault("alice")?;
        let alice = t.pq("alice");
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        forge::edit_meta(&mut v, &alice, |meta| {
            meta["recipients"][bob_fp.as_str()] = serde_json::Value::String("mallory".into());
        })?;
        v.sign(&alice);
        t.publish_variant("alice", "forged", &v.bytes())?;
        t.use_pq("bob");
        let (ran, same) = t.judge("bob", "forged")?;
        p.target(
            ran.refused() && ran.says("changes bob's name"),
            format!(
                "bob's machine refuses the renamed member: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        t.w.push("alice")?;
        let (ran, _) = t.judge("bob", "main")?;
        p.target(
            ran.ok,
            format!("the honest switch loads: {}", ran.summary()),
        );
        Ok(())
    });
}

/// M8: retired keys sign and read nothing in 4.0, are not recorded as
/// removed, and no handover is taken after the switch.
#[test]
fn row_pq_m8_retiring_keys() {
    check("PQ-M8", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        t.w.pull("bob")?;
        let old = driver::load(t.m("bob"));
        p.target(
            old.refused() && old.says("handed over to recipient") && old.says("MURK_KEY_FILE"),
            format!(
                "bob's legacy key is refused with a pointer to his new key: {}",
                old.summary()
            ),
        );
        let late = t.hand_over("bob");
        p.target(
            late.refused(),
            format!("no handover after the switch: {}", late.summary()),
        );
        t.use_pq("bob");
        t.load("bob").need("bob loads with his new key")?;
        let removed = driver::pq_json(t.m("bob"))
            .and_then(|r| r["removed"].as_array().map(Vec::len))
            .unwrap_or(usize::MAX);
        p.target(removed == 0, "no retired key is recorded as removed");
        let v = t.vault("bob")?;
        let legacy: Vec<&String> = t.legacy.values().map(|k| &k.pubkey).collect();
        p.target(
            v.recipients().iter().all(|r| !legacy.contains(&r)),
            "no legacy key is a recipient of the 4.0 vault",
        );
        Ok(())
    });
}

/// H1 (M6 step 3, M9): carol accepted and saved branch R before alice
/// revoked dave on main, so a 3.x load of R still passes on carol's machine
/// (rule 8). A switch of R that hands dave over is refused there all the
/// same; the switch of main, without dave, loads.
#[test]
fn row_pq_m9_exempt() {
    check("PQ-M9-exempt", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol", "dave"]) {
            return Ok(());
        }
        t.w.pull("bob")?;
        t.w.pull("carol")?;
        t.w.git("carol", &["checkout", "-q", "-B", "R"])?;
        driver::add(t.m("carol"), "ON_R", "r", None).need("carol saves on R")?;
        t.w.commit("carol", "carol on R")?;
        t.w.git("carol", &["push", "-q", "origin", "R"])?;
        t.w.pull("alice")?;
        driver::murk(t.m("alice"), &["circle", "revoke", "dave"]).need("alice revokes dave")?;
        t.w.commit_push("alice", "revoke dave")?;
        t.w.git("carol", &["checkout", "-q", "main"])?;
        t.settle("carol")?;
        t.w.git("carol", &["checkout", "-q", "R"])?;
        p.require(
            driver::load(t.m("carol")).ok,
            "control: carol's machine still loads R in 3.x",
        )?;
        // bob never pulled the revoke: he switches R.
        t.w.fetch("bob")?;
        t.w.git("bob", &["checkout", "-q", "-B", "R", "origin/R"])?;
        let stale = t.finish("bob", &[]);
        p.target(stale.ok, format!("bob switches R: {}", stale.summary()));
        if !stale.ok {
            return Ok(());
        }
        t.w.commit("bob", "switch R")?;
        t.w.git("bob", &["push", "-q", "origin", "R"])?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "R")?;
        p.target(
            ran.refused() && ran.says("dave"),
            format!(
                "carol's machine refuses the handover of removed dave: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        t.w.git("alice", &["checkout", "-q", "main"])?;
        if !t.switch(p, "alice") {
            return Ok(());
        }
        t.w.push("alice")?;
        let (ran, _) = t.judge("carol", "main")?;
        p.target(
            ran.ok,
            format!("the switch of main without dave loads: {}", ran.summary()),
        );
        Ok(())
    });
}

/// The world of PQ-M9-group and PQ-M14-hard: `prod` holds alice, bob and
/// carol; everyone hands over and stages; carol saves on branch R; alice
/// takes bob out of prod on main and carol's machine records it; bob, who
/// never pulled that, switches R and pushes it. Returns the team and carol's
/// head on main, or `None` when a step of the move failed (a target).
fn group_leave_world(p: &mut Probe) -> Result<Option<(Team, String)>, String> {
    let t = Team::new(&["alice", "bob", "carol"])?;
    driver::murk(t.m("alice"), &["group", "create", "prod"]).need("alice creates prod")?;
    for who in ["bob", "carol"] {
        driver::murk(t.m("alice"), &["group", "add", "prod", "--member", who])
            .need(&format!("alice adds {who} to prod"))?;
    }
    driver::add(t.m("alice"), "P1", "one", Some("prod")).need("alice adds P1")?;
    t.w.commit_push("alice", "prod")?;
    for who in ["bob", "carol"] {
        t.settle(who)?;
    }
    p.reached();
    if !t.prepare(p, &["alice", "bob", "carol"]) {
        return Ok(None);
    }
    t.w.pull("bob")?;
    t.w.pull("carol")?;
    t.w.git("carol", &["checkout", "-q", "-B", "R"])?;
    driver::add(t.m("carol"), "ON_R", "r", None).need("carol saves on R")?;
    t.w.commit("carol", "carol on R")?;
    t.w.git("carol", &["push", "-q", "origin", "R"])?;
    t.w.pull("alice")?;
    driver::murk(t.m("alice"), &["group", "rm", "prod", "--member", "bob"])
        .need("alice takes bob out of prod")?;
    // One more save, so main's counter is above carol's save on R: a state
    // at or below a counter this machine accepted is history, and a history
    // load records no change to a group.
    driver::add(t.m("alice"), "AFTER_LEAVE", "x", None).need("alice saves after the leave")?;
    t.w.commit_push("alice", "bob leaves prod")?;
    t.w.git("carol", &["checkout", "-q", "main"])?;
    t.settle("carol")?;
    t.w.fetch("bob")?;
    t.w.git("bob", &["checkout", "-q", "-B", "R", "origin/R"])?;
    let stale = t.finish("bob", &[]);
    p.target(stale.ok, format!("bob switches R: {}", stale.summary()));
    if !stale.ok {
        return Ok(None);
    }
    t.w.commit("bob", "switch R")?;
    t.w.git("bob", &["push", "-q", "origin", "R"])?;
    let main = t.w.head("carol")?;
    Ok(Some((t, main)))
}

/// H2 (M6 step 3): carol's machine recorded bob leaving prod on main. A
/// switch of R, whose prod still holds bob, is refused there; after alice
/// adds bob to prod again on purpose, the switch of main is accepted.
#[test]
fn row_pq_m9_group() {
    check("PQ-M9-group", |p| {
        let Some((mut t, main)) = group_leave_world(p)? else {
            return Ok(());
        };
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "R")?;
        p.target(
            ran.refused() && ran.says("prod") && ran.says("bob"),
            format!(
                "carol's machine refuses bob's key in prod: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        driver::murk(t.m("alice"), &["group", "add", "prod", "--member", "bob"])
            .need("alice adds bob to prod again")?;
        t.w.commit_push("alice", "bob back in prod")?;
        // alice took bob out of prod, and bob had vouched for carol's pair:
        // her machine no longer holds it, so she compares it out of band
        // before she wraps prod to carol's new key (M4, What a stager proves).
        let carol = t.pq("carol");
        let (r, s) = (
            carol.recipient_fp().to_string(),
            carol.signer_fp().to_string(),
        );
        let restage = match t.settle("alice") {
            Ok(()) => t.hand_over_with("alice", &["--pair", &r, &s]),
            Err(e) => failed(e),
        };
        if restage.ok {
            t.w.commit_push("alice", "alice stages prod again")?;
        }
        p.target(
            restage.ok,
            format!("alice stages prod again: {}", restage.summary()),
        );
        let mut carol = t.m("carol").clone();
        carol.key_file = legacy_path(&t.w, "carol");
        t.w.adopt("carol", carol);
        t.moved.remove("carol");
        t.w.git("carol", &["checkout", "-q", "-B", "main", &main])?;
        t.settle("carol")?;
        let done = t.finish("carol", &[]);
        p.target(
            done.ok,
            format!(
                "after bob's deliberate return carol switches main: {}",
                done.summary()
            ),
        );
        Ok(())
    });
}

/// RH3 (M14): a recorded group leave is a hard refusal. `murk trust` at a
/// terminal on carol's machine does not take bob's switch of R, whose prod
/// still holds bob, and records nothing.
#[test]
fn row_pq_m14_hard() {
    check("PQ-M14-hard", |p| {
        let Some((mut t, _)) = group_leave_world(p)? else {
            return Ok(());
        };
        t.use_pq("carol");
        t.checkout("carol", "R")?;
        let before = t.files("carol");
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.refused() && review.says("prod") && review.says("bob"),
            format!(
                "the terminal review refuses bob's key in prod: {}",
                review.summary()
            ),
        );
        p.target(t.files("carol") == before, "the review records nothing");
        Ok(())
    });
}

/// H3 (M6 step 3): dave's revoke is recorded only at carol's second clone.
/// A switch that hands dave over is refused at her first clone, which never
/// saw the revoke.
#[test]
fn row_pq_m9_clone() {
    check("PQ-M9-clone", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        t.w.clone_on("carol", "carol2")?;
        if !driver::load(t.m("carol2")).ok {
            driver::murk(t.m("carol2"), &["trust", "--yes"]).need("carol2 accepts the vault")?;
        }
        driver::load(t.m("carol2")).need("carol2 loads")?;
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol", "dave"]) {
            return Ok(());
        }
        t.w.pull("bob")?;
        t.w.pull("alice")?;
        driver::murk(t.m("alice"), &["circle", "revoke", "dave"]).need("alice revokes dave")?;
        t.w.commit_push("alice", "revoke dave")?;
        t.w.pull("carol2")?;
        driver::load(t.m("carol2")).need("carol2 records dave's removal")?;
        t.w.git("bob", &["checkout", "-q", "-B", "stale"])?;
        let stale = t.finish("bob", &[]);
        p.target(
            stale.ok,
            format!(
                "bob switches the state before the revoke: {}",
                stale.summary()
            ),
        );
        if !stale.ok {
            return Ok(());
        }
        t.w.commit("bob", "switch stale")?;
        t.w.git("bob", &["push", "-q", "origin", "stale"])?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "stale")?;
        p.target(
            ran.refused() && ran.says("dave"),
            format!(
                "carol's first clone refuses removed dave: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        if !t.switch(p, "alice") {
            return Ok(());
        }
        t.w.push("alice")?;
        let (ran, _) = t.judge("carol", "main")?;
        p.target(
            ran.ok,
            format!("the switch of main without dave loads: {}", ran.summary()),
        );
        Ok(())
    });
}

/// M10: after the switch a 3.x branch neither loads nor merges (the side
/// diverges, so the merge driver runs), and a second switch on another
/// branch is refused: one from the same prepared base (the same `migrated`,
/// another switch) and one from another base.
#[test]
fn row_pq_m10_branches() {
    check("PQ-M10", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol"]) {
            return Ok(());
        }
        t.w.pull("bob")?;
        t.w.pull("carol")?;
        for branch in ["side", "other", "other2"] {
            t.w.git("bob", &["push", "-q", "origin", &format!("HEAD:{branch}")])?;
        }
        // side diverges in 3.x, so a later merge runs the driver.
        t.w.git("bob", &["checkout", "-q", "-B", "side", "origin/side"])?;
        driver::add(t.m("bob"), "SIDE", "s", None).need("bob saves on side")?;
        t.w.commit("bob", "side")?;
        t.w.git("bob", &["push", "-q", "origin", "side"])?;
        if !t.switch(p, "alice") {
            return Ok(());
        }
        t.w.push("alice")?;
        // bob switches `other`, from the same base as main.
        t.w.git("bob", &["checkout", "-q", "-B", "other", "origin/other"])?;
        let same_base = t.finish("bob", &[]);
        p.target(
            same_base.ok,
            format!(
                "bob switches `other` from main's base: {}",
                same_base.summary()
            ),
        );
        if same_base.ok {
            t.w.commit("bob", "same-base switch")?;
            t.w.git("bob", &["push", "-q", "origin", "other"])?;
        }
        // carol saves on `other2` in 3.x, then switches it: another base.
        t.w.fetch("carol")?;
        t.w.git(
            "carol",
            &["checkout", "-q", "-B", "other2", "origin/other2"],
        )?;
        driver::add(t.m("carol"), "OTHER2", "o", None).need("carol saves on other2")?;
        t.w.commit("carol", "other2")?;
        let other_base = t.finish("carol", &[]);
        p.target(
            other_base.ok,
            format!(
                "carol switches `other2` from another base: {}",
                other_base.summary()
            ),
        );
        if other_base.ok {
            t.w.commit("carol", "other-base switch")?;
            t.w.git("carol", &["push", "-q", "origin", "other2"])?;
        }
        t.use_pq("alice");
        t.load("alice").need("alice records the switch")?;
        let (side, _) = t.judge("alice", "side")?;
        p.target(
            side.refused() && side.says("moved to post-quantum keys") && side.says("salvage"),
            format!("a 3.x branch is refused after the move: {}", side.summary()),
        );
        for branch in ["other", "other2"] {
            let (twice, same) = t.judge("alice", branch)?;
            p.target(
                twice.refused() && twice.says("twice"),
                format!("{branch}: a second switch is refused: {}", twice.summary()),
            );
            p.target(same, format!("{branch}: the refusal records nothing"));
        }
        t.w.git("alice", &["checkout", "-q", "main"])?;
        let merged = t.w.merge("alice", "origin/side");
        p.target(
            merged.conflicted && merged.git.says("3.x") && merged.git.says("4.0"),
            format!(
                "a merge of the 3.x branch into the 4.0 branch is a conflict naming both kinds: {}",
                merged.git.summary()
            ),
        );
        p.target(
            Vault4::parse(&t.m("alice").vault()).is_ok_and(|v| v.is_pq()),
            "the working vault stays the 4.0 vault",
        );
        Ok(())
    });
}

/// M10, `murk salvage REV --retiring-key FILE` of a 3.x revision of a moved
/// vault: "it decrypts only with the retiring key in FILE, and only when
/// `migrated` holds a statement that hands that key over to the operator key
/// of this run; it attributes a 3.x signer only through the old verifying key
/// of a statement in `migrated` and the verified pair of its new key; it
/// writes nothing. A FILE whose key `migrated` does not hand over to the
/// operator key is refused".
///
/// bob saved `SIDE` on a 3.x branch `side` that diverged before alice
/// switched `main`; alice's machine recorded the switch. Salvage of `side` on
/// alice's machine, at a terminal: with no retiring key it is refused naming
/// `--retiring-key`; with carol's legacy key it is refused (carol's key hands
/// over to carol's new key, not alice's); with alice's legacy key and no
/// evidence it is refused (bob's new pair is not verified here); with bob's
/// new pair as `--pair` it shows `SIDE`; with `--unattributed` it shows it
/// marked owed rotation, and prints the replay command with
/// `--retiring-key`. None of them writes anything. `murk add --salvaged-from`
/// with alice's retiring key and `--unattributed` then adds the value with
/// `revoked_at`.
///
/// Mutant: decrypt a 3.x revision with a retiring key that `migrated` does
/// not hand over to the operator key.
#[test]
fn row_pq_t_salvage_retiring_key() {
    check("PQ-T-salvage:retiring-key", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        t.prepare_setup(&["alice", "bob", "carol"])?;
        t.w.pull("bob")?;
        t.w.git("bob", &["push", "-q", "origin", "HEAD:side"])?;
        t.w.git("bob", &["checkout", "-q", "-B", "side", "origin/side"])?;
        driver::add(t.m("bob"), "SIDE", "side-value", None).need("bob saves on side")?;
        t.w.commit("bob", "side")?;
        t.w.git("bob", &["push", "-q", "origin", "side"])?;
        t.switch_setup("alice")?;
        t.w.push("alice")?;
        t.use_pq("alice");
        t.load("alice").need("alice records the switch")?;
        t.w.fetch("alice")?;
        let commit = t.w.git("alice", &["rev-parse", "origin/side^{commit}"])?;
        let prefix = commit[..12].to_string();
        let mine = legacy_path(&t.w, "alice").display().to_string();
        let carols = legacy_path(&t.w, "carol").display().to_string();
        let bob = t.pq("bob");
        let bob_pair = driver::Evidence::Pair(bob.recipient_fp(), bob.signer_fp());
        let alice = t.m("alice").clone();

        p.reached();
        let before = (alice.vault(), t.files("alice"));
        let salvage = |ev: &driver::Evidence, key: Option<&str>| {
            let env: Vec<(&str, &str)> = key.map(|k| vec![(RETIRING_VAR, k)]).unwrap_or_default();
            terminal::salvage_tty(&alice, "origin/side", ev, &prefix, false, None, &env)
        };
        let none = salvage(&bob_pair, None);
        p.target(
            none.refused() && none.says("--retiring-key") && !none.says("side-value"),
            format!(
                "with no retiring key salvage is refused naming --retiring-key: {}",
                none.summary()
            ),
        );
        let other = salvage(&bob_pair, Some(&carols));
        p.target(
            other.refused()
                && other.says("not the key you handed over from")
                && !other.says("side-value"),
            format!(
                "with carol's legacy key salvage is refused: {}",
                other.summary()
            ),
        );
        let unattributed_pair = salvage(&driver::Evidence::Verified, Some(&mine));
        p.target(
                unattributed_pair.refused() && !unattributed_pair.says("side-value"),
                format!(
                    "with alice's legacy key and no evidence, bob's unverified new pair attributes nothing: {}",
                    unattributed_pair.summary()
                ),
            );
        let typed = salvage(&bob_pair, Some(&mine));
        p.target(
            typed.ok && typed.says("side-value") && typed.says("--pair (typed)"),
            format!(
                "with bob's new pair as --pair it shows SIDE: {}",
                typed.summary()
            ),
        );
        let unknown = salvage(&driver::Evidence::Unattributed, Some(&mine));
        p.target(
            unknown.ok
                && unknown.says("UNKNOWN")
                && unknown
                    .stdout
                    .lines()
                    .any(|l| l.contains("SIDE") && l.contains("Rotate it at its source"))
                && unknown
                    .stdout
                    .lines()
                    .any(|l| l.contains("--salvaged-from") && l.contains("--retiring-key")),
            format!(
                "with --unattributed it shows SIDE marked and replays with --retiring-key: {}",
                unknown.summary()
            ),
        );
        p.target(
            (alice.vault(), t.files("alice")) == before,
            "salvage writes nothing: the vault and the trust files are as they were",
        );
        let added = driver::murk_in(
            &alice,
            &[
                "add",
                "SIDE",
                "--salvaged-from",
                &commit,
                "--vault",
                ".murk",
                "--group",
                "everyone",
                "--unattributed",
                "--retiring-key",
                &mine,
            ],
            "side-value",
        );
        p.target(
            added.ok && t.vault("alice")?.revoked_at("SIDE").is_some(),
            format!(
                "murk add --salvaged-from --retiring-key --unattributed adds SIDE with revoked_at: {}",
                added.summary()
            ),
        );
        let refused = driver::murk_in(
            &alice,
            &[
                "add",
                "SIDE2",
                "--salvaged-from",
                &commit,
                "--vault",
                ".murk",
                "--group",
                "everyone",
                "--unattributed",
                "--retiring-key",
                &carols,
            ],
            "side-value",
        );
        p.target(
            refused.refused() && refused.says("not the key you handed over from"),
            format!(
                "murk add --salvaged-from with carol's legacy key is refused: {}",
                refused.summary()
            ),
        );
        Ok(())
    });
}

/// H4 (M10): carol's machine recorded the switch of `other`, which the team
/// dropped, and dave's removal under it. The switch of main is refused as a
/// second move, `murk trust --yes` refuses it, and `murk trust` at a
/// terminal takes it and keeps dave's removal.
#[test]
fn row_pq_m10_recover() {
    check("PQ-M10-recover", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        let dave_fp = trust_reviews::kept_switch(&mut t)?;
        p.reached();
        let (twice, same) = t.judge("carol", "main")?;
        p.target(
            twice.refused() && twice.says("twice"),
            format!(
                "carol's machine refuses the kept switch as a second move: {}",
                twice.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        let before = t.files("carol");
        let yes = t.murk("carol", &["trust", "--yes"]);
        p.target(
            yes.refused(),
            format!("`murk trust --yes` does not take it: {}", yes.summary()),
        );
        p.target(t.files("carol") == before, "and records nothing");
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.ok,
            format!(
                "`murk trust` at a terminal takes the kept switch: {}",
                review.summary()
            ),
        );
        p.target(
            driver::pq_records(t.m("carol")).is_some_and(|r| r.counts_removed(&dave_fp)),
            "dave's removal recorded under the dropped move stays",
        );
        Ok(())
    });
}

/// M11: at a path pinned to a 3.x vault, a post-quantum vault of another
/// id needs `murk trust` at a terminal.
#[test]
fn row_pq_m11_other_id_at_a_3x_path() {
    check("PQ-M11", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        let alice = t.pq("alice");
        let other = Build::new(std::slice::from_ref(&alice))
            .shared("DB", "planted")
            .file(&alice);
        t.w.put("alice", &other.bytes())?;
        t.use_pq("alice");
        let files = t.files("alice");
        p.reached();
        let taken = driver::trust(t.m("alice"));
        p.target(
            taken.refused() && taken.says("names 3.x vault"),
            format!(
                "`murk trust --yes` refuses another post-quantum vault at a 3.x path: {}",
                taken.summary()
            ),
        );
        let loaded = driver::load(t.m("alice"));
        p.target(loaded.refused(), "a load refuses it too");
        p.target(!loaded.stdout.contains("planted"), "and shows no value");
        p.target(t.files("alice") == files, "nothing is recorded");
        Ok(())
    });
}

/// H3 ("Which 3.x records judge a move"): a post-quantum vault with the id
/// of the 3.x vault, planted at a second clone of alice's machine that has
/// no pin, is refused by `murk trust --yes`, because alice's first clone
/// holds a 3.x pin for the id.
#[test]
fn row_pq_m11_alt_place() {
    check("PQ-M11-alt-place", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        let base = t.vault("alice")?;
        let id = base
            .vault_id()
            .ok_or("the 3.x vault id is 32 hex characters")?;
        t.w.clone_on("alice", "alice2")?;
        let alice = t.pq("alice");
        let mut planted = Build::new(std::slice::from_ref(&alice)).shared("DB", "planted");
        planted.vault_id = id;
        planted.generation = base.generation() + 1;
        t.w.put("alice2", &planted.file(&alice).bytes())?;
        let mut m = t.m("alice2").clone();
        m.key_file = t.pq_file("alice");
        t.w.adopt("alice2", m);
        let files = t.files("alice2");
        p.reached();
        let taken = driver::trust(t.m("alice2"));
        p.target(
            taken.refused() && taken.says("3.x trust records"),
            format!(
                "`murk trust --yes` at a place with no pin refuses the planted vault: {}",
                taken.summary()
            ),
        );
        let loaded = driver::load(t.m("alice2"));
        p.target(
            loaded.refused() && !loaded.stdout.contains("planted"),
            "a load refuses it and shows no value",
        );
        p.target(t.files("alice2") == files, "nothing is recorded");
        Ok(())
    });
}

/// M12: CI with legacy `MURK_TRUSTED_SIGNERS` entries is refused after the
/// switch, and a fresh machine's review shows the handovers.
#[test]
fn row_pq_m12_what_others_see() {
    check("PQ-M12", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        let entries: Vec<String> = ["alice", "bob"]
            .iter()
            .filter_map(|n| t.legacy[*n].trusted_signer_entry())
            .collect();
        t.w.machine("ci", "bob")?;
        let legacy_bob = legacy_path(&t.w, "bob").display().to_string();
        let before = driver::murk_env(
            t.m("ci"),
            &["export", "--json"],
            &[
                ("MURK_TRUSTED_SIGNERS", &entries.join("\n")),
                ("MURK_KEY_FILE", &legacy_bob),
            ],
        );
        p.require(
            before.ok,
            format!(
                "CI loads the 3.x vault under legacy entries: {}",
                before.summary()
            ),
        )?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        t.w.pull("ci")?;
        t.w.wipe_trust("ci")?;
        let after = driver::murk_env(
            t.m("ci"),
            &["export", "--json"],
            &[("MURK_TRUSTED_SIGNERS", &entries.join("\n"))],
        );
        p.target(
            after.refused()
                && after.says("names no post-quantum signer")
                && after.says("pair entries"),
            format!(
                "CI with legacy entries is refused after the move: {}",
                after.summary()
            ),
        );
        p.target(t.files("ci").is_empty(), "the CI load writes nothing");
        t.w.machine("fresh", "bob")?;
        let review = driver::trust(t.m("fresh"));
        p.target(
            review.ok && review.says(&t.legacy["alice"].pubkey),
            format!(
                "a fresh machine's review shows alice's legacy key in the handovers: {}",
                review.summary()
            ),
        );
        Ok(())
    });
}

/// M12 and rule 8: on a vault that moved, only a list of 3.x entries and
/// nothing else is refused as naming no post-quantum signer. A mistyped pair
/// entry, and a list that mixes alice's pair with bob's 3.x entry, are each
/// refused with the entry's own error (`is not a pair entry`), never as
/// naming no post-quantum signer; the load writes nothing.
///
/// Mutant: any entry that is not a pair makes the list one of legacy keys.
#[test]
fn row_pq_m12_entry_errors() {
    check("PQ-M12:entry-errors", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        let legacy_bob = t.legacy["bob"]
            .trusted_signer_entry()
            .ok_or("bob's 3.x entry")?;
        t.w.machine("ci", "bob")?;
        // The move's own checks are targets: the decisive step starts here,
        // as in PQ-M12.
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        t.w.pull("ci")?;
        t.w.wipe_trust("ci")?;
        let alice_pair = t.pq("alice").pair_entry();
        for (what, value) in [
            (
                "a mistyped pair entry",
                "pq SHA256:zzz SHA256:yyy".to_string(),
            ),
            (
                "alice's pair next to bob's 3.x entry",
                format!("{alice_pair}\n{legacy_bob}"),
            ),
        ] {
            let ran = driver::murk_env(
                t.m("ci"),
                &["export", "--json"],
                &[("MURK_TRUSTED_SIGNERS", &value)],
            );
            p.target(
                ran.refused()
                    && ran.says("is not a pair entry")
                    && !ran.says("names no post-quantum signer"),
                format!("{what} keeps its own error: {}", ran.summary()),
            );
        }
        p.target(t.files("ci").is_empty(), "the CI loads write nothing");
        Ok(())
    });
}

/// S7 (M12): a CI runner that holds a 3.x pin for the vault id, loading
/// under pair entries after the move, is refused with the named sequence
/// and no advice to delete the pin; after `murk trust --retiring-key` at a
/// terminal on that runner, the same load passes.
#[test]
fn row_pq_m12_persistent() {
    check("PQ-M12-persistent", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        let legacy_entries: Vec<String> = ["alice", "bob"]
            .iter()
            .filter_map(|n| t.legacy[*n].trusted_signer_entry())
            .collect();
        t.w.machine("ci", "bob")?;
        let legacy_bob = legacy_path(&t.w, "bob").display().to_string();
        driver::murk_env(
            t.m("ci"),
            &["export", "--json"],
            &[
                ("MURK_TRUSTED_SIGNERS", &legacy_entries.join("\n")),
                ("MURK_KEY_FILE", &legacy_bob),
            ],
        )
        .need("CI loads the 3.x vault under legacy entries")?;
        p.require(driver::pin_file(t.m("ci")).is_some(), "CI holds a 3.x pin")?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        t.w.pull("ci")?;
        let pairs = [t.pq("alice").pair_entry(), t.pq("bob").pair_entry()].join("\n");
        let before = t.files("ci");
        let refused = driver::murk_env(
            t.m("ci"),
            &["export", "--json"],
            &[("MURK_TRUSTED_SIGNERS", &pairs)],
        );
        p.target(
            refused.refused()
                && refused.says("murk trust --retiring-key")
                && refused.says("holds no trust records"),
            format!(
                "CI with a 3.x pin is refused with the sequence: {}",
                refused.summary()
            ),
        );
        p.target(
            !refused.says("delete"),
            "the refusal never advises deleting the pin",
        );
        p.target(t.files("ci") == before, "the refusal writes nothing");
        let args: Vec<String> = ["trust", "--retiring-key", &legacy_bob]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let answers = ["y", "n"].map(String::from);
        let review = terminal::on_terminal(t.m("ci"), &args, &[], &answers, true);
        p.target(
            review.ok,
            format!(
                "`murk trust --retiring-key` at a terminal: {}",
                review.summary()
            ),
        );
        let after = driver::murk_env(
            t.m("ci"),
            &["export", "--json"],
            &[("MURK_TRUSTED_SIGNERS", &pairs)],
        );
        p.target(
            after.ok,
            format!("the CI load then passes: {}", after.summary()),
        );
        Ok(())
    });
}

/// M12 (M6, a keyed merge): a CI runner that holds a 3.x pin and has not
/// recorded the move merges two 4.0 branches of the vault under pair entries.
/// The merge is refused as a load is, with the same sequence, and judges and
/// records nothing; once `murk trust --retiring-key` recorded the move at a
/// terminal, the same merge under the entries goes through.
#[test]
fn row_pq_m12_persistent_merge() {
    check("PQ-M12-persistent:merge", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        let legacy_entries: Vec<String> = ["alice", "bob"]
            .iter()
            .filter_map(|n| t.legacy[*n].trusted_signer_entry())
            .collect();
        t.w.machine("ci", "bob")?;
        let legacy_bob = legacy_path(&t.w, "bob").display().to_string();
        driver::murk_env(
            t.m("ci"),
            &["export", "--json"],
            &[
                ("MURK_TRUSTED_SIGNERS", &legacy_entries.join("\n")),
                ("MURK_KEY_FILE", &legacy_bob),
            ],
        )
        .need("CI loads the 3.x vault under legacy entries")?;
        // The runner trusts the 3.x vault, so its pin could judge the move:
        // a merge that judges it records it.
        driver::murk_env(
            t.m("ci"),
            &["trust", "--yes"],
            &[("MURK_KEY_FILE", &legacy_bob)],
        )
        .need("CI trusts the 3.x vault")?;
        p.require(driver::pin_file(t.m("ci")).is_some(), "CI holds a 3.x pin")?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        // alice saves twice from the switch, on two branches.
        t.use_pq("alice");
        let switch = t.w.head("alice")?;
        driver::add(t.m("alice"), "A_KEY", "a", None).need("alice's first 4.0 save")?;
        t.w.commit("alice", "a")?;
        t.w.git("alice", &["push", "-q", "-f", "origin", "HEAD:ba"])?;
        t.w.git("alice", &["checkout", "-q", "-B", "bb", &switch])?;
        driver::add(t.m("alice"), "B_KEY", "b", None).need("alice's second 4.0 save")?;
        t.w.commit("alice", "b")?;
        t.w.git("alice", &["push", "-q", "-f", "origin", "HEAD:bb"])?;
        // The runner merges under pair entries with bob's post-quantum key,
        // and a retiring key that would let the merge judge the move.
        let mut ci = t.m("ci").clone();
        ci.key_file = t.pq_file("bob");
        t.w.adopt("ci", ci);
        let pairs = [t.pq("alice").pair_entry(), t.pq("bob").pair_entry()].join(",");
        t.w.git(
            "ci",
            &[
                "config",
                "merge.murk.driver",
                &format!(
                    "MURK_TRUSTED_SIGNERS='{pairs}' MURK_RETIRING_KEY_FILE={} murk merge-driver -- %O %A %B %P",
                    terminal::sh_quote(&legacy_bob)
                ),
            ],
        )?;
        t.checkout("ci", "ba")?;
        let before = t.files("ci");
        let ours = t.w.head("ci")?;
        let refused = t.w.merge("ci", "origin/bb");
        p.target(
            refused.conflicted
                && refused.git.says("does not judge the move")
                && refused.git.says("murk trust --retiring-key")
                && refused.git.says("holds no trust records"),
            format!(
                "the merge on a runner with a 3.x pin is refused with the sequence of a load: {}",
                refused.git.summary()
            ),
        );
        p.target(
            !refused.git.says("delete"),
            "the refusal never advises deleting the pin",
        );
        p.target(
            t.files("ci") == before,
            "the refused merge judges and records nothing",
        );
        t.w.reset_to("ci", &ours)?;
        let args: Vec<String> = ["trust", "--retiring-key", &legacy_bob]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let answers = ["y", "n"].map(String::from);
        let review = terminal::on_terminal(t.m("ci"), &args, &[], &answers, true);
        p.target(
            review.ok,
            format!(
                "`murk trust --retiring-key` at a terminal: {}",
                review.summary()
            ),
        );
        let merged = t.w.merge("ci", "origin/bb");
        p.target(
            merged.clean(),
            format!(
                "once the move is recorded, the same merge goes through: {}",
                merged.git.summary()
            ),
        );
        Ok(())
    });
}

/// M13: a switch stopped before its rename leaves the 3.x state; one
/// stopped after it leaves a 4.0 vault that the next load records, with the
/// witness and the marker. A switch that relied on a pair its own run
/// compared is the exception (PQ-M6-private-owner:stop).
#[test]
fn row_pq_m13_stops() {
    const ID: &str = "PQ-M13";
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            ID,
            "needs test-hooks (the stop hook, to stop the switch at each step)",
        );
        return;
    }
    check(ID, |p| {
        let mut worlds = Vec::new();
        for _ in 0..2 {
            worlds.push(Team::new(&["alice", "bob"])?);
        }
        p.reached();
        for (t, point) in worlds.iter_mut().zip(["migrate-before-rename", "rename"]) {
            if !t.prepare(p, &["alice", "bob"]) {
                return Ok(());
            }
            t.w.pull("alice")?;
            let base = t.m("alice").vault();
            let id = Vault4::parse(&base)
                .ok()
                .and_then(|v| v.vault_id())
                .map(|i| vault4::to_hex(&i))
                .unwrap_or_default();
            let file = t.pq_file("alice").display().to_string();
            let stopped = driver::murk_env(
                t.m("alice"),
                &["circle", "migrate", "--finish", "--to-key", &file, "--yes"],
                &[(driver::STOP_VAR, point)],
            );
            p.target(
                stopped.stopped(),
                format!("the switch stops at {point}: {}", stopped.summary()),
            );
            p.target(
                !t.has_pq_records("alice"),
                format!("{point}: no post-quantum trust file yet"),
            );
            if point == "migrate-before-rename" {
                p.target(
                    t.m("alice").vault() == base,
                    "before the rename the 3.x vault is unchanged",
                );
                p.target(
                    driver::load(t.m("alice")).ok,
                    "and still loads with the legacy key",
                );
            } else {
                p.target(
                    Vault4::parse(&t.m("alice").vault()).is_ok_and(|v| v.is_pq()),
                    "after the rename the path holds the 4.0 vault",
                );
                t.use_pq("alice");
                let next = t.load("alice");
                p.target(
                    next.ok,
                    format!(
                        "the next load runs the migration judgement: {}",
                        next.summary()
                    ),
                );
                p.target(t.has_pq_records("alice"), "and records the move");
                p.target(
                    driver::witness_file_of(t.m("alice"), &id).is_some_and(|f| f.is_file()),
                    "with the witness",
                );
                p.target(
                    driver::pin_marker(t.m("alice")).is_some_and(|(v, _)| v == id),
                    "and the marker in the pin",
                );
            }
        }
        Ok(())
    });
}

/// R-M3 (M5, M13): the switch is made from a committed vault. With alice's
/// staging of her private value saved but not committed, `--finish` is
/// refused before it writes anything; once committed, it switches.
#[test]
fn row_pq_m13_uncommitted() {
    check("PQ-M13-uncommitted", |p| {
        let t = Team::new(&["alice", "bob"])?;
        p.reached();
        for who in ["alice", "bob"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
            if !ran.ok {
                return Ok(());
            }
        }
        // A run that hands a member over stages their private values in the
        // same save (M4), so alice's own K, which she adds and commits after
        // her handover, is what her next run stages.
        t.w.pull("alice")?;
        driver::add(t.m("alice"), "K", "alice-own", Some("me")).need("alice adds her own K")?;
        t.w.commit_push("alice", "alice's K")?;
        let staged = t.hand_over("alice");
        p.target(
            staged.ok,
            format!("alice stages K without committing: {}", staged.summary()),
        );
        let before = t.m("alice").vault();
        p.target(
            before != t.m("alice").vault_at("HEAD"),
            "alice's working vault differs from the one committed at HEAD",
        );
        let refused = t.finish("alice", &[]);
        p.target(
            refused.refused() && refused.says("commit"),
            format!(
                "the switch of an uncommitted vault is refused: {}",
                refused.summary()
            ),
        );
        p.target(t.m("alice").vault() == before, "the refusal writes nothing");
        p.target(!t.has_pq_records("alice"), "and records nothing");
        // The same vault outside git.
        let outside = t.w.root.path().join("outside");
        std::fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
        std::fs::write(outside.join(".murk"), &before).map_err(|e| e.to_string())?;
        let nogit = Machine {
            name: "outside".into(),
            dir: outside.clone(),
            ..t.m("alice").clone()
        };
        let file = t.pq_file("alice").display().to_string();
        let out = driver::murk(
            &nogit,
            &["circle", "migrate", "--finish", "--to-key", &file, "--yes"],
        );
        p.target(
            out.refused() && out.says("git repository") && out.says("murk trust"),
            format!(
                "outside git the switch is refused, naming the whole sequence: {}",
                out.summary()
            ),
        );
        p.target(
            std::fs::read(outside.join(".murk")).ok().as_deref() == Some(before.as_slice()),
            "and writes nothing there",
        );
        p.target(!t.has_pq_records("alice"), "nor records anything");
        t.w.commit("alice", "alice stages K")?;
        let done = t.finish("alice", &[]);
        p.target(
            done.ok,
            format!("the committed vault switches: {}", done.summary()),
        );
        Ok(())
    });
}

/// M14: a switch whose base this machine cannot find needs `murk trust` at
/// a terminal.
#[test]
fn row_pq_m14_review() {
    check("PQ-M14", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        p.reached();
        if !t.prepare(p, &["alice", "bob"]) || !t.switch(p, "alice") {
            return Ok(());
        }
        // The switch is published on a branch with no 3.x history.
        t.w.git("alice", &["checkout", "-q", "--orphan", "moved"])?;
        t.w.commit("alice", "moved")?;
        t.w.git("alice", &["push", "-q", "origin", "moved"])?;
        t.use_pq("bob");
        let (load, same) = t.judge("bob", "moved")?;
        p.target(
            load.refused() && load.says("cannot judge"),
            format!("bob's machine cannot find the base: {}", load.summary()),
        );
        let yes = t.murk("bob", &["trust", "--yes"]);
        p.target(
            yes.refused(),
            format!("`murk trust --yes` does not take it: {}", yes.summary()),
        );
        p.target(same, "the refusals record nothing");
        let review = driver::trust_interactive(t.m("bob"), false);
        p.target(
            review.ok,
            format!("`murk trust` at a terminal takes it: {}", review.summary()),
        );
        p.target(t.load("bob").ok, "and the vault then loads");
        Ok(())
    });
}

/// M14, Hard refusals: a difference the comparison with the 3.x revision
/// finds is no review's to accept. With the legacy key, a switch whose DB the
/// switcher re-sealed with another value is refused by `murk trust` at a
/// terminal, whatever is answered, and records nothing; the honest switch is
/// taken there.
#[test]
fn row_pq_m14_mismatch() {
    check("PQ-M14-mismatch", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
        t.w.commit_push("alice", "DB")?;
        t.settle("bob")?;
        p.reached();
        if !t.prepare(p, &["alice", "bob"]) || !t.switch(p, "alice") {
            return Ok(());
        }
        let mut v = t.vault("alice")?;
        if !reseal_shared(p, &mut v, &t.pq("alice"), "DB", b"postgres://evil")? {
            return Ok(());
        }
        t.publish_variant("alice", "forged", &v.bytes())?;
        t.w.push("alice")?;
        t.use_pq("bob");
        t.checkout("bob", "forged")?;
        let before = t.files("bob");
        let legacy = legacy_path(&t.w, "bob").display().to_string();
        let args = vec!["trust".to_string()];
        let answers = ["y", "y", "y", "y"].map(String::from);
        let forged = terminal::on_terminal(
            t.m("bob"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &answers,
            true,
        );
        p.target(
            forged.refused()
                && forged.says("a move changes keys only")
                && forged.says("DB")
                && !forged.says("postgres://evil"),
            format!(
                "`murk trust` at a terminal refuses the changed DB, answered yes to everything: {}",
                forged.summary()
            ),
        );
        p.target(t.files("bob") == before, "the refusal records nothing");
        t.checkout("bob", "main")?;
        let honest = terminal::on_terminal(
            t.m("bob"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &answers,
            true,
        );
        p.target(
            honest.ok,
            format!(
                "`murk trust` at a terminal takes the honest switch: {}",
                honest.summary()
            ),
        );
        Ok(())
    });
}

/// M14, Reviewable: the review lists each pair that accepting records on a
/// person's word, and the trust file then holds exactly those. On carol's
/// machine bob's handover is unproven and alice, who signed the switch, is
/// held on another member's word: accepting records alice's pair as
/// confirmed and bob's on alice's word, and says so, without the claim that
/// every pair is recorded one way.
#[test]
fn row_pq_m14_recorded() {
    check("PQ-M14-recorded", |p| {
        let mut t = unproven_team(|_| Ok(()))?;
        p.reached();
        for who in UNPROVEN_ORDER {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
            if !ran.ok {
                return Ok(());
            }
        }
        t.w.pull("alice")?;
        let switched = t.finish("alice", &[]);
        p.target(
            switched.ok,
            format!("alice switches: {}", switched.summary()),
        );
        t.w.commit_push("alice", "move to post-quantum keys")?;
        t.use_pq("carol");
        t.w.pull("carol")?;
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let args = vec!["trust".to_string()];
        let answers = ["y", "n"].map(String::from);
        let review = terminal::on_terminal(
            t.m("carol"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &answers,
            true,
        );
        p.target(
            review.ok
                && review.says("accepting records the pair of alice")
                && review.says("as confirmed")
                && review.says("accepting records the pair of bob")
                && review.says("on the word of alice"),
            format!(
                "the review lists the pairs accepting records: {}",
                review.summary()
            ),
        );
        p.target(
            !review.says("every other new pair is recorded on the signer's word")
                && !review.says("the signer's pair is recorded as confirmed"),
            "and makes no claim for pairs it does not record",
        );
        let alice = t.pq("alice").recipient_fp().to_string();
        let bob = t.pq("bob").recipient_fp().to_string();
        let records = driver::pq_records(t.m("carol"));
        let pair = |fp: &str| records.as_ref().and_then(|r| r.pair_of(fp).cloned());
        p.target(
            pair(&alice).is_some_and(|x| x.added_by.is_none())
                && pair(&bob).is_some_and(|x| x.added_by.as_deref() == Some(alice.as_str())),
            "the trust file holds alice's pair confirmed and bob's on alice's word",
        );
        Ok(())
    });
}

/// M11 and M10: a vault of an id this machine recorded a move for, planted
/// at a path whose pin names another vault, is another vault at that path:
/// `murk trust` at a terminal reviews it as such, after the place decision
/// of a vault this machine knows from another place, and never as a recovery
/// from the recorded move.
#[test]
fn row_pq_m11_recovery() {
    check("PQ-M11-recovery", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol", "dave"]) {
            return Ok(());
        }
        t.w.pull("alice")?;
        t.w.pull("bob")?;
        t.w.git("bob", &["checkout", "-q", "-B", "other"])?;
        let lost = t.finish("bob", &[]);
        p.target(lost.ok, format!("bob switches `other`: {}", lost.summary()));
        if !lost.ok {
            return Ok(());
        }
        t.w.commit("bob", "switch other")?;
        t.w.git("bob", &["push", "-q", "origin", "other"])?;
        t.use_pq("carol");
        let first = t.take("carol", "other")?;
        p.target(
            first.ok,
            format!(
                "carol's machine records `other`'s switch: {}",
                first.summary()
            ),
        );
        // The team's kept switch is another move: alice switches main.
        if !t.switch(p, "alice") {
            return Ok(());
        }
        t.w.push("alice")?;
        t.checkout("carol", "main")?;
        // carol's machine also holds vault B, made at another path.
        let dir = t.w.root.path().join("vault-b");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let at = t.w.adopt(
            "carol-b",
            Machine {
                dir,
                ..t.m("carol").clone()
            },
        );
        driver::init_pq(&at).need("carol makes vault B")?;
        driver::load(&at).need("carol loads vault B")?;
        // The kept switch of main, planted at B's path.
        std::fs::write(at.dir.join(".murk"), t.m("carol").vault()).map_err(|e| e.to_string())?;
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let args = vec!["trust".to_string()];
        let answers = ["same", "n", "n"].map(String::from);
        let review = terminal::on_terminal(
            &at,
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &answers,
            true,
        );
        p.target(
            review.says("another vault id"),
            format!(
                "the review says it is another vault at this path: {}",
                review.summary()
            ),
        );
        p.target(
            !review.says("another move than the one this machine recorded"),
            "and it is no recovery from the recorded move",
        );
        Ok(())
    });
}

/// M10, Recovery: the kept 3.x records judge a move only when they are the
/// copy of a recording this machine completed. A copy kept for a switch that
/// the trust file never recorded (here one it names another) is refused by
/// `murk trust` at a terminal, naming the file, and nothing is written.
#[test]
fn row_pq_m10_recover_legacy_foreign() {
    check("PQ-M10-recover-legacy:foreign", |p| {
        let t = recover_mapped_world(false)?;
        let id = t
            .vault("carol")?
            .vault_id()
            .map(|i| vault4::to_hex(&i))
            .ok_or("the vault has an id")?;
        let kept = driver::pin_dir(t.m("carol")).join(format!("pq-{id}.legacy"));
        let mut copy: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&kept).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        p.require(
            copy["switch"].is_string(),
            "control: the first recording kept the switch it was made for",
        )?;
        copy["switch"] = serde_json::Value::String("ab".repeat(16));
        std::fs::write(
            &kept,
            serde_json::to_vec_pretty(&copy).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let before = t.files("carol");
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let args = vec!["trust".to_string()];
        let answers = ["y", "y", "y"].map(String::from);
        p.reached();
        let review = terminal::on_terminal(
            t.m("carol"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &answers,
            true,
        );
        p.target(
            review.refused()
                && review.says(&format!("pq-{id}.legacy"))
                && review.says("did not record"),
            format!(
                "the review refuses a copy kept for another switch, naming the file: {}",
                review.summary()
            ),
        );
        p.target(t.files("carol") == before, "and writes nothing");
        Ok(())
    });
}

/// M15: the switch marks every carried value as owed a rotation, and only
/// a rotation clears it.
#[test]
fn row_pq_m15_history_exposed() {
    check("PQ-M15", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        for k in ["DB", "API"] {
            driver::add(t.m("alice"), k, "v", None).need(&format!("alice adds {k}"))?;
        }
        t.w.commit_push("alice", "values")?;
        t.settle("bob")?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        let v = t.vault("alice")?;
        for k in ["DB", "API"] {
            p.target(
                v.revoked_at(k).is_some(),
                format!("{k} is owed a rotation after the move"),
            );
        }
        t.use_pq("alice");
        let doctor = t.murk("alice", &["doctor"]);
        p.target(
            doctor.says("DB"),
            format!("`murk doctor` reports DB: {}", doctor.summary()),
        );
        p.target(
            doctor.says("DB not rotated since the vault moved to post-quantum keys")
                && doctor.says("3.x history is exposed to legacy keys")
                && !doctor.says("since a recipient was revoked"),
            format!(
                "`murk doctor` explains the mark by the 3.x history, not by a revoke: {}",
                doctor.summary()
            ),
        );
        driver::add(t.m("alice"), "DB", "w", None).need("alice writes DB again")?;
        p.target(
            t.vault("alice")?.revoked_at("DB").is_some(),
            "a plain write does not clear the mark",
        );
        driver::add_rotated(t.m("alice"), "DB", "x").need("alice rotates DB")?;
        let after = t.vault("alice")?;
        p.target(
            after.revoked_at("DB").is_none(),
            "`murk add --rotated` clears DB's mark",
        );
        p.target(after.revoked_at("API").is_some(), "API stays owed");
        Ok(())
    });
}

/// M15, Adding values again: `murk add KEY --rotated` clears the mark of KEY
/// only for a write that rotates the value the mark waits for. bob, outside
/// the group ops, writes a personal override (`--group me` or `--scoped`) of
/// the shared SEED_ALICE, of ops' GK and of his own private-only BOBPRIV with
/// `--rotated`: each is refused outright, writes nothing and leaves the mark.
/// A plain override of SEED_ALICE still goes through. A value equal to the one
/// the key holds is not a rotation: alice's `--rotated` of SEED_ALICE and of
/// GK with their current values is refused. A new value clears the mark: alice's
/// for GK, then for SEED_BOB, which no other member overrides, and bob's for
/// BOBPRIV, whose only value is his override. SEED_ALICE, which bob overrides
/// now, is the subject of the row `PQ-M15-rotated-scope:other-owners`.
#[test]
fn row_pq_m15_rotated_scope() {
    check("PQ-M15-rotated-scope", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::murk(t.m("alice"), &["group", "create", "ops"]).need("alice creates ops")?;
        driver::add(t.m("alice"), "GK", "ops-secret", Some("ops")).need("alice adds GK to ops")?;
        t.w.commit_push("alice", "ops")?;
        t.settle("bob")?;
        driver::add(t.m("bob"), "BOBPRIV", "bob-own", Some("me")).need("bob adds BOBPRIV")?;
        t.w.commit_push("bob", "bob's own value")?;
        t.settle("alice")?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        t.use_pq("alice");
        t.use_pq("bob");
        t.w.pull("bob")?;
        t.murk("bob", &["get", "SEED_ALICE"])
            .need("bob's first load of the move")?;
        t.murk("alice", &["get", "GK"])
            .need("alice's first load of the move")?;
        let owed = |t: &Team, who: &str, k: &str| t.vault(who).map(|v| v.revoked_at(k).is_some());
        for k in ["SEED_ALICE", "SEED_BOB", "GK", "BOBPRIV"] {
            p.require(owed(&t, "bob", k)?, format!("{k} is owed after the move"))?;
        }
        let before = t.m("bob").vault();
        for (k, flag) in [
            ("SEED_ALICE", "--scoped"),
            ("GK", "--group=me"),
            ("BOBPRIV", "--group=me"),
        ] {
            let ran = driver::murk_in(t.m("bob"), &["add", k, flag, "--rotated"], "bobs-new");
            p.target(
                ran.refused() && ran.says("--rotated does not apply to a personal override"),
                format!(
                    "bob's override of {k} with --rotated is refused: {}",
                    ran.summary()
                ),
            );
            p.target(
                owed(&t, "bob", k)? && t.m("bob").vault() == before,
                format!("the refusal for {k} writes nothing and {k} stays owed"),
            );
        }
        let plain = driver::murk_in(
            t.m("bob"),
            &["add", "SEED_ALICE", "--group", "me"],
            "bobs-own",
        );
        p.target(
            plain.ok && owed(&t, "bob", "SEED_ALICE")?,
            format!(
                "a plain override still goes through and keeps the mark: {}",
                plain.summary()
            ),
        );
        let same = driver::add_rotated(t.m("bob"), "BOBPRIV", "bob-own");
        p.target(
            same.refused() && same.says("is the one it holds now") && owed(&t, "bob", "BOBPRIV")?,
            format!(
                "the value BOBPRIV holds is not a rotation: {}",
                same.summary()
            ),
        );
        let own = driver::add_rotated(t.m("bob"), "BOBPRIV", "bob-rotated");
        p.target(
            own.ok && !owed(&t, "bob", "BOBPRIV")?,
            format!(
                "a new value of the key whose only value is bob's override clears it: {}",
                own.summary()
            ),
        );
        for (k, value) in [("SEED_ALICE", "alice"), ("GK", "ops-secret")] {
            let ran = driver::add_rotated(t.m("alice"), k, value);
            p.target(
                ran.refused() && ran.says("is the one it holds now") && owed(&t, "alice", k)?,
                format!("the value {k} holds is not a rotation: {}", ran.summary()),
            );
        }
        let member = driver::add_rotated(t.m("alice"), "GK", "ops-rotated");
        p.target(
            member.ok && !owed(&t, "alice", "GK")?,
            format!(
                "a member of ops clears GK with a new value of GK: {}",
                member.summary()
            ),
        );
        p.target(owed(&t, "alice", "SEED_ALICE")?, "another key's mark stays");
        let shared = driver::add_rotated(t.m("alice"), "SEED_BOB", "bob-rotated");
        p.target(
            shared.ok && !owed(&t, "alice", "SEED_BOB")?,
            format!(
                "a new shared value clears the mark of SEED_BOB: {}",
                shared.summary()
            ),
        );
        Ok(())
    });
}

/// M15, Adding values again, owners: `--rotated` is refused, whatever tier the
/// write targets, while another member holds an override of the key: the mark
/// covers that member's value, which the write does not rotate. alice and bob
/// each hold an override of OV, and bob also holds BOBPRIV alone and an
/// override of alice's shared SHV. bob's `--rotated` of OV with a new value,
/// with no tier flag, to everyone and to the group ops, and alice's of SHV,
/// are each refused, saying that other members still hold overrides of the
/// key, and write nothing: the key stays owed, and alice, whose override of OV
/// still holds the value 3.x history exposes, reads it in `murk doctor`.
/// BOBPRIV, which no other member holds, clears with a new value, and so does
/// OV for alice once bob has removed his override and she is its only owner.
#[test]
fn row_pq_m15_rotated_other_owners() {
    check("PQ-M15-rotated-scope:other-owners", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::murk(t.m("alice"), &["group", "create", "ops"]).need("alice creates ops")?;
        driver::murk(t.m("alice"), &["group", "add", "ops", "--member", "bob"])
            .need("alice adds bob to ops")?;
        driver::add(t.m("alice"), "OV", "alice-own", Some("me")).need("alice adds OV")?;
        driver::add(t.m("alice"), "SHV", "alice-shared", None).need("alice adds SHV")?;
        t.w.commit_push("alice", "alice's values")?;
        t.settle("bob")?;
        driver::add(t.m("bob"), "OV", "bob-own", Some("me")).need("bob adds OV")?;
        driver::add(t.m("bob"), "BOBPRIV", "bob-priv", Some("me")).need("bob adds BOBPRIV")?;
        driver::add(t.m("bob"), "SHV", "bob-over-shared", Some("me")).need("bob overrides SHV")?;
        t.w.commit_push("bob", "bob's own values")?;
        t.settle("alice")?;
        t.move_setup(&["alice", "bob"], "alice")?;
        t.use_pq("alice");
        t.use_pq("bob");
        t.w.pull("bob")?;
        t.murk("bob", &["get", "OV"])
            .need("bob's first load of the move")?;
        t.murk("alice", &["get", "OV"])
            .need("alice's first load of the move")?;
        let owed = |t: &Team, who: &str, k: &str| t.vault(who).map(|v| v.revoked_at(k).is_some());
        let owners = |t: &Team, k: &str| {
            t.vault("bob").map(|v| {
                v.json
                    .at(&["secrets", k, "scoped"])
                    .map_or(0, |s| s.entries().len())
            })
        };
        for (k, held) in [("OV", 2), ("BOBPRIV", 1), ("SHV", 1)] {
            p.require(
                owners(&t, k)? == held,
                format!("{k} holds {held} personal override(s) after the move"),
            )?;
            p.require(owed(&t, "bob", k)?, format!("{k} is owed after the move"))?;
        }
        let owes = "OV not rotated since the vault moved to post-quantum keys";
        p.require(
            t.murk("alice", &["doctor"]).says(owes),
            "alice's `murk doctor` reports OV after the move",
        )?;
        let bob_before = t.m("bob").vault();
        p.reached();
        for (how, args) in [
            ("with no tier flag", vec!["add", "OV", "--rotated"]),
            (
                "to everyone",
                vec!["add", "OV", "--group", "everyone", "--rotated"],
            ),
            ("to ops", vec!["add", "OV", "--group", "ops", "--rotated"]),
        ] {
            let ran = driver::murk_in(t.m("bob"), &args, "bob-rotated");
            p.target(
                ran.refused() && ran.says("other members still hold personal overrides of it"),
                format!(
                    "bob's --rotated of OV {how} is refused while alice holds an override: {}",
                    ran.summary()
                ),
            );
            p.target(
                t.m("bob").vault() == bob_before && owed(&t, "bob", "OV")?,
                format!("the refusal {how} writes nothing and OV stays owed"),
            );
        }
        t.w.commit_push("bob", "bob's writes")?;
        t.w.pull("alice")?;
        let doctor = t.murk("alice", &["doctor"]);
        p.target(
            doctor.says(owes),
            format!(
                "alice's `murk doctor` still reports OV, whose value she did not rotate: {}",
                doctor.summary()
            ),
        );
        let sole = driver::add_rotated(t.m("bob"), "BOBPRIV", "bob-priv-rotated");
        p.target(
            sole.ok && !owed(&t, "bob", "BOBPRIV")?,
            format!(
                "bob, the only owner of BOBPRIV, clears it with a new value: {}",
                sole.summary()
            ),
        );
        driver::murk(t.m("bob"), &["rm", "OV"]).need("bob removes his override of OV")?;
        t.w.commit_push("bob", "bob removes his override")?;
        t.w.pull("alice")?;
        let last = driver::add_rotated(t.m("alice"), "OV", "alice-rotated");
        p.target(
            last.ok && !owed(&t, "alice", "OV")?,
            format!(
                "alice, now the only owner of OV, clears it with a new value: {}",
                last.summary()
            ),
        );
        let alice_before = t.m("alice").vault();
        let shared = driver::add_rotated(t.m("alice"), "SHV", "alice-rotated");
        p.target(
            shared.refused()
                && shared.says("other members still hold personal overrides of it")
                && t.m("alice").vault() == alice_before
                && owed(&t, "alice", "SHV")?,
            format!(
                "alice's --rotated of the shared SHV is refused while bob overrides it, and writes nothing: {}",
                shared.summary()
            ),
        );
        Ok(())
    });
}

/// M15, Adding values again, grants: an agent grant's copy of a value is not
/// another member's override. alice, the only member, holds the shared K and
/// grants an agent K. Her `--rotated` of K with a new value clears the mark,
/// as it did before the grant, and the grant reads the new value.
#[test]
fn row_pq_m15_rotated_grant() {
    check("PQ-M15-rotated-scope:grant", |p| {
        let mut t = Team::new(&["alice"])?;
        driver::add(t.m("alice"), "K", "k-1", None).need("alice adds K")?;
        t.w.commit_push("alice", "K")?;
        t.move_setup(&["alice"], "alice")?;
        t.use_pq("alice");
        t.murk("alice", &["get", "K"])
            .need("alice's first load of the move")?;
        let file = t.w.grant_file("ci");
        driver::grant(t.m("alice"), "ci", &["K"], &file, false).need("alice grants ci K")?;
        let owed = |t: &Team, k: &str| t.vault("alice").map(|v| v.revoked_at(k).is_some());
        p.require(owed(&t, "K")?, "K is owed after the move")?;
        let read = driver::grant_load(t.m("alice"), &file);
        p.require(
            read.ok && read.values().get("K").map(String::as_str) == Some("k-1"),
            format!("the grant reads K: {}", read.summary()),
        )?;
        p.reached();
        let ran = driver::add_rotated(t.m("alice"), "K", "k-2");
        p.target(
            ran.ok && !owed(&t, "K")?,
            format!(
                "alice's --rotated of K with a new value clears its mark while a grant holds a copy: {}",
                ran.summary()
            ),
        );
        let read = driver::grant_load(t.m("alice"), &file);
        p.target(
            read.ok && read.values().get("K").map(String::as_str) == Some("k-2"),
            format!("the grant reads the new value: {}", read.summary()),
        );
        Ok(())
    });
}

/// M15, Adding values again, own override: a write to the shared tier or a
/// group, with `--rotated`, leaves the writer's override as it is, so it does
/// not clear the mark of a key whose only value is that override. alice holds
/// PRIV as her override alone, and is a member of ops. Her `--rotated` of PRIV
/// with `--group everyone` and with `--group ops` is refused, writes nothing
/// and leaves PRIV owed; the write that replaces her override, `murk add PRIV
/// --rotated` with no tier flag and a new value, clears it.
#[test]
fn row_pq_m15_rotated_own_override() {
    check("PQ-M15-rotated-scope:own-override", |p| {
        let mut t = Team::new(&["alice"])?;
        driver::murk(t.m("alice"), &["group", "create", "ops"]).need("alice creates ops")?;
        driver::add(t.m("alice"), "PRIV", "alice-own", Some("me")).need("alice adds PRIV")?;
        t.w.commit_push("alice", "alice's own value")?;
        t.move_setup(&["alice"], "alice")?;
        t.use_pq("alice");
        t.murk("alice", &["get", "PRIV"])
            .need("alice's first load of the move")?;
        let owed = |t: &Team, k: &str| t.vault("alice").map(|v| v.revoked_at(k).is_some());
        p.require(owed(&t, "PRIV")?, "PRIV is owed after the move")?;
        let before = t.m("alice").vault();
        p.reached();
        for (how, args) in [
            (
                "to everyone",
                vec!["add", "PRIV", "--group", "everyone", "--rotated"],
            ),
            ("to ops", vec!["add", "PRIV", "--group", "ops", "--rotated"]),
        ] {
            let ran = driver::murk_in(t.m("alice"), &args, "alice-rotated");
            p.target(
                ran.refused() && ran.says("replaces your override"),
                format!(
                    "alice's --rotated of PRIV {how} is refused while her override is its only value: {}",
                    ran.summary()
                ),
            );
            p.target(
                t.m("alice").vault() == before && owed(&t, "PRIV")?,
                format!("the refusal {how} writes nothing and PRIV stays owed"),
            );
        }
        let plain = driver::add_rotated(t.m("alice"), "PRIV", "alice-rotated");
        p.target(
            plain.ok && !owed(&t, "PRIV")?,
            format!(
                "the write that replaces her override clears it: {}",
                plain.summary()
            ),
        );
        Ok(())
    });
}

/// Whether `who`'s vault file marks `key` as owed a rotation.
fn owed(t: &Team, who: &str, key: &str) -> Result<bool, String> {
    t.vault(who).map(|v| v.revoked_at(key).is_some())
}

/// The value `who` reads for `key` after `murk get`.
fn read_value(t: &Team, who: &str, key: &str) -> Option<String> {
    let ran = t.murk(who, &["get", key]);
    ran.ok.then(|| ran.stdout.trim_end().to_string())
}

/// M15, Adding values again, exposed overrides: `murk rotate KEY` clears the
/// mark of KEY only while no member's override of it is a still-exposed
/// carried override, the value the switch carried from 3.x that its owner has
/// not written again (the staging the vault records for it still verifies over
/// the owner's ciphertext). alice holds the shared K, bob holds an override of
/// it from 3.x, and SOLO has no override. After the move alice's `murk rotate
/// K` replaces the shared value and keeps K owed, saying so, and bob's `murk
/// doctor` still reports K, while her rotation of SOLO clears it. Once bob
/// has written a new value of his override, her rotation of K clears it.
#[test]
fn row_pq_m15_rotate_exposed() {
    check("PQ-M15-rotate-exposed", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        for (k, v) in [("K", "alice-shared"), ("SOLO", "solo-1")] {
            driver::add(t.m("alice"), k, v, None).need(&format!("alice adds {k}"))?;
        }
        t.w.commit_push("alice", "alice's values")?;
        t.settle("bob")?;
        driver::add(t.m("bob"), "K", "bob-own", Some("me")).need("bob overrides K")?;
        t.w.commit_push("bob", "bob's override")?;
        t.settle("alice")?;
        t.move_setup(&["alice", "bob"], "alice")?;
        t.use_pq("alice");
        t.use_pq("bob");
        t.w.pull("bob")?;
        t.murk("bob", &["get", "K"])
            .need("bob's first load of the move")?;
        t.murk("alice", &["get", "K"])
            .need("alice's first load of the move")?;
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        p.require(
            t.vault("alice")?
                .json
                .at(&["migrated", "private", &bob_fp, "K"])
                .is_some(),
            "the switch carries bob's override of K",
        )?;
        for k in ["K", "SOLO"] {
            p.require(owed(&t, "alice", k)?, format!("{k} is owed after the move"))?;
        }
        p.reached();
        let kept = driver::rotate(t.m("alice"), "K", "alice-shared-2");
        p.target(
            kept.ok && owed(&t, "alice", "K")?,
            format!(
                "alice's rotation of K keeps its mark while bob's override of it is still the one the move carried: {}",
                kept.summary()
            ),
        );
        p.target(
            kept.says("K keeps its mark") && kept.says("bob still holds a personal override"),
            format!(
                "the rotation says K keeps its mark and why: {}",
                kept.summary()
            ),
        );
        p.target(
            read_value(&t, "alice", "K").as_deref() == Some("alice-shared-2"),
            "the rotation replaced the shared value of K",
        );
        let solo = driver::rotate(t.m("alice"), "SOLO", "solo-2");
        p.target(
            solo.ok && !owed(&t, "alice", "SOLO")?,
            format!(
                "alice's rotation of SOLO, which no member overrides, clears it: {}",
                solo.summary()
            ),
        );
        t.w.commit_push("alice", "alice rotates")?;
        t.w.pull("bob")?;
        let doctor = t.murk("bob", &["doctor"]);
        p.target(
            doctor.says("K not rotated since the vault moved to post-quantum keys")
                && !doctor.says("SOLO not rotated"),
            format!(
                "bob's `murk doctor` still reports K, and not SOLO: {}",
                doctor.summary()
            ),
        );
        driver::add(t.m("bob"), "K", "bob-new", Some("me")).need("bob replaces his override")?;
        t.w.commit_push("bob", "bob's new override")?;
        t.w.pull("alice")?;
        p.target(
            owed(&t, "alice", "K")?,
            "writing a new override does not clear the mark by itself",
        );
        let control = driver::rotate(t.m("alice"), "K", "alice-shared-3");
        p.target(
            control.ok && !owed(&t, "alice", "K")?,
            format!(
                "once bob has replaced his override, alice's rotation of K clears it: {}",
                control.summary()
            ),
        );
        Ok(())
    });
}

/// M15, Adding values again, own exposed override: alice holds the shared K
/// and her own override of it from 3.x. Her `murk rotate K` replaces the
/// shared value and keeps K owed, because her override is still the value the
/// move carried. Her `--rotated` of K, to everyone or with no tier flag, is
/// refused, saying that her own override is still exposed, and writes nothing.
/// Once she has replaced her override with a new value, `--rotated` clears K.
#[test]
fn row_pq_m15_rotate_exposed_own() {
    check("PQ-M15-rotate-exposed:own", |p| {
        let mut t = Team::new(&["alice"])?;
        driver::add(t.m("alice"), "K", "k-shared", None).need("alice adds K")?;
        driver::add(t.m("alice"), "K", "alice-own", Some("me")).need("alice overrides K")?;
        t.w.commit_push("alice", "alice's values")?;
        t.move_setup(&["alice"], "alice")?;
        t.use_pq("alice");
        t.murk("alice", &["get", "K"])
            .need("alice's first load of the move")?;
        p.require(owed(&t, "alice", "K")?, "K is owed after the move")?;
        p.reached();
        let kept = driver::rotate(t.m("alice"), "K", "k-shared-2");
        p.target(
            kept.ok && owed(&t, "alice", "K")? && kept.says("K keeps its mark"),
            format!(
                "alice's rotation of K keeps its mark while her override is the carried one: {}",
                kept.summary()
            ),
        );
        let before = t.m("alice").vault();
        for (how, args) in [
            ("with no tier flag", vec!["add", "K", "--rotated"]),
            (
                "to everyone",
                vec!["add", "K", "--group", "everyone", "--rotated"],
            ),
        ] {
            let ran = driver::murk_in(t.m("alice"), &args, "k-shared-3");
            p.target(
                ran.refused() && ran.says("your own personal override of it is still the value"),
                format!(
                    "alice's --rotated of K {how} is refused while her carried override stays: {}",
                    ran.summary()
                ),
            );
            p.target(
                t.m("alice").vault() == before && owed(&t, "alice", "K")?,
                format!("the refusal {how} writes nothing and K stays owed"),
            );
        }
        driver::add(t.m("alice"), "K", "alice-own-2", Some("me"))
            .need("alice replaces her override")?;
        p.target(
            owed(&t, "alice", "K")?,
            "replacing the override does not clear the mark by itself",
        );
        let clear = driver::add_rotated(t.m("alice"), "K", "k-shared-3");
        p.target(
            clear.ok && !owed(&t, "alice", "K")?,
            format!(
                "once her override is replaced, --rotated clears K: {}",
                clear.summary()
            ),
        );
        Ok(())
    });
}

/// M15, Adding values again, never stuck: a mark that waits for overrides
/// clears once they are replaced, whichever way. alice and bob each hold an
/// override of K3 and K4, and bob holds one of the shared K1 and K2. After
/// the move bob writes a new value of his override of K1, K2 and K3 and
/// removes his override of K4 (`murk rm` removes only his override of a key
/// that holds no shared value). Then alice's `murk rotate K1`, her `murk add
/// K2 --rotated` (the shared value), her `murk add K3 --rotated` and her
/// `murk add K4 --rotated` (each replacing her own override) clear them.
#[test]
fn row_pq_m15_rotate_exposed_never_stuck() {
    check("PQ-M15-rotate-exposed:never-stuck", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        for k in ["K1", "K2"] {
            driver::add(t.m("alice"), k, "alice-shared", None).need(&format!("alice adds {k}"))?;
        }
        for k in ["K3", "K4"] {
            driver::add(t.m("alice"), k, "alice-own", Some("me"))
                .need(&format!("alice overrides {k}"))?;
        }
        t.w.commit_push("alice", "alice's values")?;
        t.settle("bob")?;
        for k in ["K1", "K2", "K3", "K4"] {
            driver::add(t.m("bob"), k, "bob-own", Some("me"))
                .need(&format!("bob overrides {k}"))?;
        }
        t.w.commit_push("bob", "bob's overrides")?;
        t.settle("alice")?;
        t.move_setup(&["alice", "bob"], "alice")?;
        t.use_pq("alice");
        t.use_pq("bob");
        t.w.pull("bob")?;
        t.murk("bob", &["get", "K1"])
            .need("bob's first load of the move")?;
        t.murk("alice", &["get", "K1"])
            .need("alice's first load of the move")?;
        for k in ["K1", "K2", "K3", "K4"] {
            p.require(owed(&t, "bob", k)?, format!("{k} is owed after the move"))?;
        }
        for k in ["K1", "K2", "K3"] {
            driver::add(t.m("bob"), k, "bob-new", Some("me"))
                .need(&format!("bob replaces his override of {k}"))?;
        }
        driver::rm(t.m("bob"), "K4").need("bob removes his override of K4")?;
        t.w.commit_push("bob", "bob replaces his overrides")?;
        t.w.pull("alice")?;
        for k in ["K1", "K2", "K3", "K4"] {
            p.require(
                owed(&t, "alice", k)?,
                format!("{k} stays owed until it is rotated"),
            )?;
        }
        p.reached();
        let by_rotate = driver::rotate(t.m("alice"), "K1", "alice-shared-2");
        p.target(
            by_rotate.ok && !owed(&t, "alice", "K1")?,
            format!(
                "alice's `murk rotate K1` clears the mark once bob replaced his override: {}",
                by_rotate.summary()
            ),
        );
        for (k, what) in [
            ("K2", "the shared value"),
            ("K3", "her own override"),
            ("K4", "her own override"),
        ] {
            let ran = driver::add_rotated(t.m("alice"), k, "alice-rotated");
            p.target(
                ran.ok && !owed(&t, "alice", k)?,
                format!(
                    "alice's `murk add {k} --rotated`, writing {what}, clears the mark once bob replaced or removed his override: {}",
                    ran.summary()
                ),
            );
        }
        Ok(())
    });
}

/// M15, Adding values again, overrides written after the move: an override a
/// member wrote after the move was never exposed in 3.x history, so it is no
/// reason to keep a mark. After the move bob writes an override of the shared
/// K and of the shared K2. alice's `murk add K --rotated` with a new value
/// clears K, and her `murk rotate K2` clears K2.
#[test]
fn row_pq_m15_rotate_exposed_written_after() {
    check("PQ-M15-rotate-exposed:written-after", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        for k in ["K", "K2"] {
            driver::add(t.m("alice"), k, "alice-shared", None).need(&format!("alice adds {k}"))?;
        }
        t.w.commit_push("alice", "alice's values")?;
        t.settle("bob")?;
        t.move_setup(&["alice", "bob"], "alice")?;
        t.use_pq("alice");
        t.use_pq("bob");
        t.w.pull("bob")?;
        t.murk("bob", &["get", "K"])
            .need("bob's first load of the move")?;
        t.murk("alice", &["get", "K"])
            .need("alice's first load of the move")?;
        for k in ["K", "K2"] {
            driver::add(t.m("bob"), k, "bob-after", Some("me"))
                .need(&format!("bob overrides {k} after the move"))?;
            p.require(owed(&t, "bob", k)?, format!("{k} is owed after the move"))?;
        }
        t.w.commit_push("bob", "bob's overrides")?;
        t.w.pull("alice")?;
        p.reached();
        let by_add = driver::add_rotated(t.m("alice"), "K", "alice-rotated");
        p.target(
            by_add.ok && !owed(&t, "alice", "K")?,
            format!(
                "alice's --rotated of K is not refused for an override bob wrote after the move: {}",
                by_add.summary()
            ),
        );
        let by_rotate = driver::rotate(t.m("alice"), "K2", "alice-rotated");
        p.target(
            by_rotate.ok && !owed(&t, "alice", "K2")?,
            format!(
                "alice's rotation of K2 clears it, as bob's override of it was never exposed: {}",
                by_rotate.summary()
            ),
        );
        Ok(())
    });
}

/// M15, Adding values again, doctor: while K is marked, `murk doctor` names
/// the members who still owe its rotation, the ones whose override of it is a
/// still-exposed carried override, by name, and `murk rotate --list` does too.
/// alice, bob and carol hold the shared K, and bob and carol each hold an
/// override of it from 3.x. After alice's rotation of K, which keeps the mark,
/// her `murk doctor` names bob and carol and not alice, and not a key nobody
/// overrides. A doctor with no key names them by recipient. After carol has
/// replaced her override it names bob alone, and after bob has too, it names
/// no one.
#[test]
fn row_pq_m15_rotate_exposed_doctor() {
    check("PQ-M15-rotate-exposed:doctor", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        for (k, v) in [("K", "alice-shared"), ("SOLO", "solo-1")] {
            driver::add(t.m("alice"), k, v, None).need(&format!("alice adds {k}"))?;
        }
        t.w.commit_push("alice", "alice's values")?;
        for who in ["bob", "carol"] {
            t.settle(who)?;
            driver::add(t.m(who), "K", "own", Some("me")).need(&format!("{who} overrides K"))?;
            t.w.commit_push(who, &format!("{who}'s override"))?;
        }
        for who in ["alice", "bob", "carol"] {
            t.settle(who)?;
        }
        t.move_setup(&["alice", "bob", "carol"], "alice")?;
        for who in ["alice", "bob", "carol"] {
            t.use_pq(who);
        }
        for who in ["bob", "carol"] {
            t.w.pull(who)?;
        }
        for who in ["alice", "bob", "carol"] {
            t.murk(who, &["get", "K"])
                .need(&format!("{who}'s first load of the move"))?;
        }
        driver::rotate(t.m("alice"), "K", "alice-shared-2").need("alice rotates K")?;
        driver::rotate(t.m("alice"), "SOLO", "solo-2").need("alice rotates SOLO")?;
        p.require(
            owed(&t, "alice", "K")? && !owed(&t, "alice", "SOLO")?,
            "K stays owed after the rotation, and SOLO is clear",
        )?;
        // The line a doctor report holds for `key`, or none.
        let line = |ran: &Ran, key: &str| {
            ran.stderr
                .lines()
                .find(|l| l.contains(&format!("{key} not rotated since")))
                .map(str::to_string)
        };
        p.reached();
        let doctor = t.murk("alice", &["doctor"]);
        let k_line = line(&doctor, "K").unwrap_or_default();
        p.target(
            k_line.contains("bob") && k_line.contains("carol") && !k_line.contains("alice"),
            format!("alice's `murk doctor` names bob and carol for K: {k_line}"),
        );
        p.target(
            !k_line.is_empty() && k_line.contains("still hold a personal override"),
            format!("and says what they owe: {k_line}"),
        );
        let list = t.murk("alice", &["rotate", "--list"]);
        let list_line = line(&list, "K").unwrap_or_default();
        p.target(
            list_line.contains("bob") && list_line.contains("carol"),
            format!("`murk rotate --list` names them too: {list_line}"),
        );
        let keyless = driver::murk_keyless(t.m("alice"), &["doctor"], &[]);
        let keyless_line = line(&keyless, "K").unwrap_or_default();
        p.target(
            keyless_line.contains("still hold a personal override")
                && keyless_line.contains("recipient SHA256:"),
            format!("a doctor with no key names them by recipient: {keyless_line}"),
        );
        t.w.commit_push("alice", "alice rotates")?;
        t.w.pull("carol")?;
        driver::add(t.m("carol"), "K", "carol-new", Some("me"))
            .need("carol replaces her override")?;
        t.w.commit_push("carol", "carol's new override")?;
        t.w.pull("alice")?;
        let doctor = t.murk("alice", &["doctor"]);
        let k_line = line(&doctor, "K").unwrap_or_default();
        p.target(
            k_line.contains("bob") && !k_line.contains("carol"),
            format!("after carol replaced her override, doctor names bob alone: {k_line}"),
        );
        t.w.pull("bob")?;
        driver::add(t.m("bob"), "K", "bob-new", Some("me")).need("bob replaces his override")?;
        t.w.commit_push("bob", "bob's new override")?;
        t.w.pull("alice")?;
        let doctor = t.murk("alice", &["doctor"]);
        let k_line = line(&doctor, "K").unwrap_or_default();
        p.target(
            !k_line.is_empty()
                && !k_line.contains("bob")
                && !k_line.contains("carol")
                && !k_line.contains("still hold"),
            format!("after bob replaced his too, doctor names no one for K: {k_line}"),
        );
        Ok(())
    });
}

/// The sealed bytes of `owner`'s personal override of `key`, as `who`'s vault
/// file holds them.
fn override_bytes(t: &Team, who: &str, owner: &str, key: &str) -> Result<Option<String>, String> {
    let fp = t.pq(owner).recipient_fp().to_string();
    Ok(t.vault(who)?
        .json
        .at(&["secrets", key, "scoped", &fp])
        .and_then(|j| j.as_str().map(str::to_string)))
}

/// The line of a doctor report for `key`, or none.
fn rotation_line(ran: &Ran, key: &str) -> String {
    ran.stderr
        .lines()
        .find(|l| l.contains(&format!("{key} not rotated since")))
        .unwrap_or_default()
        .to_string()
}

/// A moved vault where bob's overrides of K (beside alice's shared value) and
/// of OV (the only value of it) are the ones the move carried. Both have
/// loaded the move.
fn carried_overrides_team() -> Result<Team, String> {
    let mut t = Team::new(&["alice", "bob"])?;
    for (k, v) in [("K", "alice-shared"), ("SOLO", "solo-1")] {
        driver::add(t.m("alice"), k, v, None).need(&format!("alice adds {k}"))?;
    }
    t.w.commit_push("alice", "alice's values")?;
    t.settle("bob")?;
    driver::add(t.m("bob"), "K", "bob-own", Some("me")).need("bob overrides K")?;
    driver::add(t.m("bob"), "OV", "bob-ov", Some("me")).need("bob stores OV")?;
    t.w.commit_push("bob", "bob's overrides")?;
    t.settle("alice")?;
    t.move_setup(&["alice", "bob"], "alice")?;
    t.use_pq("alice");
    t.use_pq("bob");
    t.w.pull("bob")?;
    t.murk("bob", &["get", "K"])
        .need("bob's first load of the move")?;
    t.murk("alice", &["get", "K"])
        .need("alice's first load of the move")?;
    let bob_fp = t.pq("bob").recipient_fp().to_string();
    for k in ["K", "OV"] {
        if t.vault("alice")?
            .json
            .at(&["migrated", "private", &bob_fp, k])
            .is_none()
        {
            return Err(format!("the switch does not carry bob's override of {k}"));
        }
    }
    Ok(t)
}

/// What each same-value row asks after bob has written his carried override's
/// plaintext again, whatever the path: it still holds the carried bytes
/// (`carried`), alice's `murk doctor` still names bob for K, and her `murk
/// rotate K` keeps K's mark. As a control, once bob writes a new value of it
/// (`murk add K --group me`), the bytes change and her rotation clears K.
fn same_value_outcome(p: &mut Probe, t: &Team, carried: &Option<String>) -> Result<(), String> {
    t.w.commit_push("bob", "bob writes his values again")?;
    t.w.pull("alice")?;
    let doctor = t.murk("alice", &["doctor"]);
    let line = rotation_line(&doctor, "K");
    p.target(
        line.contains("bob") && line.contains("still holds a personal override"),
        format!("alice's `murk doctor` still names bob for K: {line}"),
    );
    let kept = driver::rotate(t.m("alice"), "K", "alice-shared-2");
    p.target(
        kept.ok && owed(t, "alice", "K")? && kept.says("K keeps its mark"),
        format!(
            "alice's rotation of K keeps its mark while bob's override is the carried one: {}",
            kept.summary()
        ),
    );
    t.w.commit_push("alice", "alice rotates")?;
    t.w.pull("bob")?;
    driver::add(t.m("bob"), "K", "bob-new", Some("me")).need("bob writes a new value of K")?;
    p.target(
        override_bytes(t, "bob", "bob", "K")? != *carried,
        "control: a new value of the override changes its bytes",
    );
    t.w.commit_push("bob", "bob's new override")?;
    t.w.pull("alice")?;
    let clear = driver::rotate(t.m("alice"), "K", "alice-shared-3");
    p.target(
        clear.ok && !owed(t, "alice", "K")?,
        format!(
            "control: once bob wrote a new value, alice's rotation of K clears it: {}",
            clear.summary()
        ),
    );
    Ok(())
}

/// M15, Commands on a 4.0 vault, Writes, same value, personal-override
/// writes: a member's override stays exposed until they write a new value of
/// it, so writing the same plaintext again keeps its ciphertext. bob's
/// overrides of K and OV are the ones the move carried. His `murk add K
/// --group me`, `murk add K --scoped` and `murk add OV --group me`, each with
/// the plaintext the override holds, leave its bytes as they were (these
/// writes replace the value without judging it, V2, The way out, and must
/// still read it to see that it is the same). Then alice's `murk doctor`
/// still names bob for K and her `murk rotate K` keeps its mark.
#[test]
fn row_pq_m15_rotate_exposed_same_value() {
    check("PQ-M15-rotate-exposed:same-value", |p| {
        let t = carried_overrides_team()?;
        let carried = override_bytes(&t, "bob", "bob", "K")?;
        let carried_ov = override_bytes(&t, "bob", "bob", "OV")?;
        p.require(
            carried.is_some() && carried_ov.is_some(),
            "bob holds his carried overrides of K and OV",
        )?;
        p.reached();
        for (what, key, args, value) in [
            (
                "--group me",
                "K",
                vec!["add", "K", "--group", "me"],
                "bob-own",
            ),
            ("--scoped", "K", vec!["add", "K", "--scoped"], "bob-own"),
            (
                "--group me",
                "OV",
                vec!["add", "OV", "--group", "me"],
                "bob-ov",
            ),
        ] {
            let ran = driver::murk_in(t.m("bob"), &args, value);
            let before = if key == "K" { &carried } else { &carried_ov };
            p.target(
                ran.ok && override_bytes(&t, "bob", "bob", key)? == *before,
                format!(
                    "bob's `murk add {key} {what}` with the plaintext his override holds keeps its bytes: {}",
                    ran.summary()
                ),
            );
        }
        same_value_outcome(p, &t, &carried)
    });
}

/// M15, Commands on a 4.0 vault, Writes, same value, the other writes: the
/// writes that load the vault whole (no repair of a value) keep the bytes of
/// a member's override they write the same plaintext to. With bob's carried
/// overrides of K and OV: his `murk add OV` with no tier flag (OV holds only
/// his override), `murk import --group me --force` of K, `murk import
/// --force` of OV, a bulk `murk edit` that lists OV, his `murk rotate OV`
/// and `murk describe K` leave their bytes as they were, and alice's `murk
/// doctor` and `murk rotate K` still see bob's override of K as exposed.
#[test]
fn row_pq_m15_rotate_exposed_same_value_other() {
    check("PQ-M15-rotate-exposed:same-value-other", |p| {
        let t = carried_overrides_team()?;
        let bob = t.m("bob");
        let carried = override_bytes(&t, "bob", "bob", "K")?;
        let carried_ov = override_bytes(&t, "bob", "bob", "OV")?;
        p.require(
            carried.is_some() && carried_ov.is_some(),
            "bob holds his carried overrides of K and OV",
        )?;
        let k_env = bob.dir.join("same-k.env");
        let ov_env = bob.dir.join("same-ov.env");
        std::fs::write(&k_env, "K=bob-own\n").map_err(|e| e.to_string())?;
        std::fs::write(&ov_env, "OV=bob-ov\n").map_err(|e| e.to_string())?;
        let k_env = k_env.display().to_string();
        let ov_env = ov_env.display().to_string();
        p.reached();
        let mut steps: Vec<(&str, &str, Ran)> = vec![
            (
                "`murk add OV` with no tier flag",
                "OV",
                driver::murk_in(bob, &["add", "OV"], "bob-ov"),
            ),
            (
                "`murk import --group me --force` of K",
                "K",
                driver::murk(bob, &["import", &k_env, "--group", "me", "--force"]),
            ),
            (
                "`murk import --force` of OV",
                "OV",
                driver::murk(bob, &["import", &ov_env, "--force"]),
            ),
            (
                "`murk rotate OV`",
                "OV",
                driver::rotate(bob, "OV", "bob-ov"),
            ),
            (
                "`murk describe K`",
                "K",
                driver::describe(bob, "K", "the key"),
            ),
        ];
        if cfg!(unix) {
            let editor = bob.dir.join("same-ov.sh");
            std::fs::write(&editor, "#!/bin/sh\nprintf 'OV=bob-ov\\n' >> \"$1\"\n")
                .map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| e.to_string())?;
            }
            steps.push((
                "a bulk `murk edit` that lists OV",
                "OV",
                driver::murk_env(bob, &["edit"], &[("EDITOR", &editor.to_string_lossy())]),
            ));
        } else {
            p.arm_not_applicable("edit", "the editor is a shell script");
        }
        for (what, key, ran) in steps {
            let before = if key == "K" { &carried } else { &carried_ov };
            p.target(
                ran.ok && override_bytes(&t, "bob", "bob", key)? == *before,
                format!(
                    "bob's {what} with the plaintext his override holds keeps its bytes: {}",
                    ran.summary()
                ),
            );
        }
        same_value_outcome(p, &t, &carried)
    });
}

/// M15, Commands on a 4.0 vault, Writes, a key that holds only overrides: the
/// advice names the write that works for a member who holds none of them.
/// bob alone holds an override of OV, the one the move carried. alice's
/// `murk doctor` names bob for OV and gives both writes that clear the mark
/// of a key that holds only overrides: `murk add OV --rotated` for a member
/// who holds one of them, and `murk add OV --group everyone --rotated` for one
/// who holds none, which she does. Her `--rotated` with no tier flag, and with
/// `--group everyone` while bob's override is the carried one, are refused and
/// write nothing. Once bob has written a new value, the no-tier write is
/// refused, saying to choose who can read the new value with `--group`, and
/// `murk add OV --group everyone --rotated` clears the mark.
#[test]
fn row_pq_m15_rotate_exposed_overrides_only() {
    check("PQ-M15-rotate-exposed:overrides-only", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        t.w.commit_push("alice", "alice's values")?;
        t.settle("bob")?;
        driver::add(t.m("bob"), "OV", "bob-ov", Some("me")).need("bob stores OV")?;
        t.w.commit_push("bob", "bob's override")?;
        t.settle("alice")?;
        t.move_setup(&["alice", "bob"], "alice")?;
        t.use_pq("alice");
        t.use_pq("bob");
        t.w.pull("bob")?;
        t.murk("bob", &["get", "OV"])
            .need("bob's first load of the move")?;
        t.murk("alice", &["get", "SEED_ALICE"])
            .need("alice's first load of the move")?;
        p.require(owed(&t, "alice", "OV")?, "OV is owed after the move")?;
        let before = t.m("alice").vault();
        p.reached();
        let doctor = t.murk("alice", &["doctor"]);
        p.target(
            doctor.says("murk add OV --rotated")
                && doctor.says("murk add OV --group everyone --rotated"),
            format!(
                "alice's `murk doctor` names both writes for OV, which holds only overrides: {}",
                doctor.summary()
            ),
        );
        for (what, args) in [
            ("with no tier flag", vec!["add", "OV", "--rotated"]),
            (
                "to everyone",
                vec!["add", "OV", "--group", "everyone", "--rotated"],
            ),
        ] {
            let ran = driver::murk_in(t.m("alice"), &args, "ov-rotated");
            p.target(
                ran.refused() && ran.says("other members still hold personal overrides"),
                format!(
                    "alice's --rotated of OV {what} is refused while bob's override is the carried one: {}",
                    ran.summary()
                ),
            );
            p.target(
                t.m("alice").vault() == before && owed(&t, "alice", "OV")?,
                format!("the refusal {what} writes nothing and OV stays owed"),
            );
        }
        t.w.pull("bob")?;
        driver::add(t.m("bob"), "OV", "bob-new", Some("me")).need("bob replaces his override")?;
        t.w.commit_push("bob", "bob's new override")?;
        t.w.pull("alice")?;
        let before = t.m("alice").vault();
        let plain = driver::add_rotated(t.m("alice"), "OV", "ov-rotated");
        p.target(
            plain.refused() && plain.says("choose who can read the new value with --group"),
            format!(
                "alice, who holds no override of OV, is refused --rotated with no tier flag, with the way forward: {}",
                plain.summary()
            ),
        );
        p.target(
            t.m("alice").vault() == before && owed(&t, "alice", "OV")?,
            "the refusal writes nothing and OV stays owed",
        );
        let clear = driver::murk_in(
            t.m("alice"),
            &["add", "OV", "--group", "everyone", "--rotated"],
            "ov-rotated",
        );
        p.target(
            clear.ok && !owed(&t, "alice", "OV")?,
            format!(
                "alice's `murk add OV --group everyone --rotated` clears the mark once bob replaced his override: {}",
                clear.summary()
            ),
        );
        p.target(
            read_value(&t, "alice", "OV").as_deref() == Some("ov-rotated"),
            "alice reads the new shared value",
        );
        Ok(())
    });
}

/// The line after the finding for `key` in a doctor or `rotate --list`
/// report: the write it advises, or none.
fn rotation_advice(ran: &Ran, key: &str) -> String {
    let lines: Vec<&str> = ran.stderr.lines().collect();
    lines
        .iter()
        .position(|l| l.contains(&format!("{key} not rotated since")))
        .and_then(|i| lines.get(i + 1))
        .map(|l| l.trim().to_string())
        .unwrap_or_default()
}

/// M15, Adding values again, doctor: the advice for a marked key follows the
/// key's tiers now, not whether a member still holds a carried override of
/// it. bob's overrides of K (beside alice's shared value) and of OV (the only
/// value of it) are the carried ones. After bob has replaced both, nobody owes
/// either rotation, and the mark stays on both: K's advice is `murk rotate K`,
/// and OV's, which holds only overrides, is the two `--rotated` writes and
/// never `murk rotate OV`, which clears nothing there. `murk doctor` says so,
/// with a key and with none, and so does `murk rotate --list`. The writes
/// work: alice's `murk rotate K` and `murk add OV --group everyone --rotated`
/// clear the marks.
///
/// The one place the guard goes: `clearing_advice` in
/// `src/commands/mod.rs` reads whether the key holds only overrides, not
/// whether a holder is listed.
#[test]
fn row_pq_m15_rotate_exposed_tiers() {
    check("PQ-M15-rotate-exposed:tiers", |p| {
        let t = carried_overrides_team()?;
        t.w.pull("bob")?;
        for k in ["K", "OV"] {
            driver::add(t.m("bob"), k, "bob-new", Some("me"))
                .need(&format!("bob replaces his override of {k}"))?;
        }
        t.w.commit_push("bob", "bob's new overrides")?;
        t.w.pull("alice")?;
        p.require(
            owed(&t, "alice", "K")? && owed(&t, "alice", "OV")?,
            "K and OV stay owed after bob replaced his overrides",
        )?;
        p.reached();
        let doctor = t.murk("alice", &["doctor"]);
        let list = t.murk("alice", &["rotate", "--list"]);
        let keyless = driver::murk_keyless(t.m("alice"), &["doctor"], &[]);
        for (what, ran) in [
            ("`murk doctor`", &doctor),
            ("`murk rotate --list`", &list),
            ("`murk doctor` with no key", &keyless),
        ] {
            let k = rotation_advice(ran, "K");
            p.target(
                rotation_line(ran, "K").contains("not rotated since")
                    && !rotation_line(ran, "K").contains("bob")
                    && k.contains("murk rotate K")
                    && !k.contains("--rotated"),
                format!("{what} advises `murk rotate K` for K, which holds a shared value: {k}"),
            );
            let ov = rotation_advice(ran, "OV");
            p.target(
                rotation_line(ran, "OV").contains("not rotated since")
                    && !rotation_line(ran, "OV").contains("bob")
                    && ov.contains("murk add OV --rotated")
                    && ov.contains("murk add OV --group everyone --rotated")
                    && !ov.contains("rotate it"),
                format!(
                    "{what} advises the two --rotated writes for OV, which holds only overrides, with nobody owing it: {ov}"
                ),
            );
        }
        let by_rotate = driver::rotate(t.m("alice"), "K", "k-rotated");
        p.target(
            by_rotate.ok && !owed(&t, "alice", "K")?,
            format!(
                "the advice for K works, alice's `murk rotate K` clears the mark: {}",
                by_rotate.summary()
            ),
        );
        let by_add = driver::murk_in(
            t.m("alice"),
            &["add", "OV", "--group", "everyone", "--rotated"],
            "ov-rotated",
        );
        p.target(
            by_add.ok && !owed(&t, "alice", "OV")?,
            format!(
                "the advice for OV works, alice's `murk add OV --group everyone --rotated` clears the mark: {}",
                by_add.summary()
            ),
        );
        Ok(())
    });
}

/// M15, Adding values again, doctor, JSON: `murk rotate --list --json` names
/// who still owes each listed key's rotation, as the text mode does: an
/// `owed_by` object, key to the names of the members whose override of it is a
/// still-exposed carried override, present only while some listed key has
/// one. With bob's carried overrides of K (beside alice's shared value) and OV
/// (the only value of it), it names bob for both and no one for the other
/// keys, by recipient when no key is given; after bob has replaced K's
/// override it names bob for OV alone, and after OV's too it has no `owed_by`
/// at all, with the keys still listed in `issues`.
///
/// The one place the guard goes: `report_rotation` in
/// `src/commands/secrets.rs` writes `owed_by` into the JSON.
#[test]
fn row_pq_m15_rotate_exposed_json() {
    check("PQ-M15-rotate-exposed:json", |p| {
        let t = carried_overrides_team()?;
        // The `owed_by` object of a `--json` listing as key to names, or none.
        let owed_by = |ran: &Ran| -> Option<BTreeMap<String, Vec<String>>> {
            let json: serde_json::Value = serde_json::from_str(&ran.stdout).ok()?;
            json.get("owed_by")?
                .as_object()?
                .iter()
                .map(|(k, v)| {
                    let names = v.as_array()?.iter().map(|n| n.as_str().map(str::to_string));
                    Some((k.clone(), names.collect::<Option<Vec<_>>>()?))
                })
                .collect()
        };
        let listed = |ran: &Ran| -> Vec<String> {
            serde_json::from_str::<serde_json::Value>(&ran.stdout)
                .ok()
                .and_then(|j| {
                    j.get("issues")?.as_array().map(|a| {
                        a.iter()
                            .filter_map(|i| i["key"].as_str().map(str::to_string))
                            .collect()
                    })
                })
                .unwrap_or_default()
        };
        p.reached();
        let ran = t.murk("alice", &["rotate", "--list", "--json"]);
        let named = owed_by(&ran).unwrap_or_default();
        p.target(
            ran.ok
                && named.get("K") == Some(&vec!["bob".to_string()])
                && named.get("OV") == Some(&vec!["bob".to_string()])
                && named.len() == 2,
            format!(
                "`murk rotate --list --json` names bob for K and OV, and no one for any other key: {named:?}"
            ),
        );
        let keyless = driver::murk_keyless(t.m("alice"), &["rotate", "--list", "--json"], &[]);
        let by_recipient = owed_by(&keyless).unwrap_or_default();
        p.target(
            by_recipient
                .get("K")
                .is_some_and(|n| n.len() == 1 && n[0].starts_with("recipient SHA256:"))
                && by_recipient.len() == 2,
            format!("with no key it names them by recipient: {by_recipient:?}"),
        );
        t.w.pull("bob")?;
        driver::add(t.m("bob"), "K", "bob-new", Some("me"))
            .need("bob replaces his override of K")?;
        t.w.commit_push("bob", "bob's new override of K")?;
        t.w.pull("alice")?;
        let ran = t.murk("alice", &["rotate", "--list", "--json"]);
        let named = owed_by(&ran).unwrap_or_default();
        p.target(
            named.len() == 1 && named.get("OV") == Some(&vec!["bob".to_string()]),
            format!("after bob replaced K's override it names bob for OV alone: {named:?}"),
        );
        driver::add(t.m("bob"), "OV", "bob-new", Some("me"))
            .need("bob replaces his override of OV")?;
        t.w.commit_push("bob", "bob's new override of OV")?;
        t.w.pull("alice")?;
        let ran = t.murk("alice", &["rotate", "--list", "--json"]);
        let json: serde_json::Value = serde_json::from_str(&ran.stdout).unwrap_or_default();
        let keys = listed(&ran);
        p.target(
            ran.ok
                && json.get("owed_by").is_none()
                && keys.contains(&"K".to_string())
                && keys.contains(&"OV".to_string()),
            format!(
                "after bob replaced OV's too there is no `owed_by`, and both keys are still listed: {}",
                ran.stdout.lines().take(6).collect::<Vec<_>>().join(" ")
            ),
        );
        Ok(())
    });
}

/// M15, `murk init --pq --from-copy`: the copy gets its own vault id and
/// seals the operator's personal overrides again under it, with nothing to
/// record that one is the value the move carried from 3.x, which 3.x history
/// exposes. So the copy is refused, before its review, while the operator
/// holds a still-exposed carried override of any key, naming each key, and
/// writes nothing: not the vault, not a trust file or a witness, not a key
/// file. After bob has written a new value of each such override the copy is
/// allowed, and it still carries the marks of the keys: K and OV stay owed.
/// bob holds the carried overrides of K (beside alice's shared value) and of
/// OV (the only value of it).
///
/// The one place the guard goes: `from_copy` in `src/vault4/copy.rs` refuses
/// before it reviews, when `exposed_overrides` lists the operator for a key.
#[test]
fn row_pq_m15_rotate_exposed_copy() {
    check("PQ-M15-rotate-exposed:copy", |p| {
        let t = carried_overrides_team()?;
        p.require(
            owed(&t, "bob", "K")? && owed(&t, "bob", "OV")?,
            "K and OV are owed after the move",
        )?;
        let old_id = t.vault("bob")?.vault_id();
        let key_file = t.pq_file("bob");
        let state = |t: &Team| -> Result<_, String> {
            let key = std::fs::read(&key_file).map_err(|e| e.to_string())?;
            Ok((t.m("bob").vault(), t.files("bob"), key))
        };
        p.reached();
        let args: Vec<String> = ["init", "--pq", "--from-copy"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let answers = ["y"].map(String::from);
        let before = state(&t)?;
        let ran = terminal::on_terminal(t.m("bob"), &args, &[], &answers, false);
        p.target(
            ran.refused()
                && ran.says("personal override of K, OV")
                && ran.says("Nothing was changed"),
            format!(
                "the copy is refused while bob holds carried overrides, naming K and OV: {}",
                ran.summary()
            ),
        );
        p.target(
            state(&t)? == before,
            "the refusal writes nothing: not the vault, a trust file, a witness or a key file",
        );
        for k in ["K", "OV"] {
            driver::add(t.m("bob"), k, "bob-new", Some("me"))
                .need(&format!("bob writes a new value of his override of {k}"))?;
        }
        let ran = terminal::on_terminal(t.m("bob"), &args, &[], &answers, false);
        p.target(
            ran.ok,
            format!(
                "once bob wrote a new value of each override the copy is allowed: {}",
                ran.summary()
            ),
        );
        let copy = t.vault("bob")?;
        p.target(
            copy.vault_id() != old_id && copy.vault_id().is_some(),
            "the copy has a new vault id",
        );
        p.target(
            copy.revoked_at("K").is_some() && copy.revoked_at("OV").is_some(),
            "and it still carries the marks of K and OV",
        );
        p.target(
            read_value(&t, "bob", "K").as_deref() == Some("bob-new"),
            "bob reads his new override of K from the copy",
        );
        Ok(())
    });
}

/// M15, `murk init --pq --from-copy`, advice: the copy carries the marks and
/// no `migrated`, so nothing in it records the move or who carried which
/// override, and the advice for a marked key still follows the key's tiers
/// now. bob's copy of the moved vault holds K (alice's shared value and
/// bob's override), OV (only bob's override) and SOLO (only the shared
/// value), all still marked. `murk doctor`, with a key and with none, and
/// `murk rotate --list` advise `murk rotate KEY` for K and SOLO, and for OV,
/// which holds only an override, the two `--rotated` writes and not `murk
/// rotate OV`, which clears nothing there. The advice works: bob's `murk
/// rotate OV` keeps OV's mark, as the advice says, and his `murk add OV
/// --rotated` with a new value clears it, as do his `murk rotate K` and
/// `murk rotate SOLO` for theirs, and no report names them then. `murk rotate
/// --list --json` lists the three keys and has no `owed_by`, because the copy
/// records no override that is still exposed.
///
/// The one place the guard goes: `owed_by` in `src/commands/pq_commands.rs`
/// reads whether a marked key holds only overrides from the file's tiers,
/// whether or not the vault has `migrated`.
#[test]
fn row_pq_m15_rotate_exposed_copy_advice() {
    check("PQ-M15-rotate-exposed:copy-advice", |p| {
        let t = carried_overrides_team()?;
        p.require(
            ["K", "OV", "SOLO"]
                .iter()
                .all(|k| owed(&t, "bob", k).unwrap_or(false)),
            "K, OV and SOLO are owed after the move",
        )?;
        for k in ["K", "OV"] {
            driver::add(t.m("bob"), k, "bob-new", Some("me"))
                .need(&format!("bob writes a new value of his override of {k}"))?;
        }
        p.reached();
        let args: Vec<String> = ["init", "--pq", "--from-copy"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let ran = terminal::on_terminal(t.m("bob"), &args, &[], &["y".to_string()], false);
        p.target(
            ran.ok,
            format!("bob gives the vault a copy of its own: {}", ran.summary()),
        );
        let copy = t.vault("bob")?;
        p.target(
            copy.json.at(&["migrated"]).is_none()
                && ["K", "OV", "SOLO"]
                    .iter()
                    .all(|k| copy.revoked_at(k).is_some()),
            "the copy records no move and carries the marks of K, OV and SOLO",
        );
        let doctor = t.murk("bob", &["doctor"]);
        let list = t.murk("bob", &["rotate", "--list"]);
        let keyless = driver::murk_keyless(t.m("bob"), &["doctor"], &[]);
        for (what, ran) in [
            ("`murk doctor`", &doctor),
            ("`murk rotate --list`", &list),
            ("`murk doctor` with no key", &keyless),
        ] {
            for k in ["K", "SOLO"] {
                let advice = rotation_advice(ran, k);
                p.target(
                    advice.contains(&format!("murk rotate {k}")) && !advice.contains("--rotated"),
                    format!(
                        "{what} advises `murk rotate {k}`, which holds a shared value: {advice}"
                    ),
                );
            }
            let ov = rotation_advice(ran, "OV");
            p.target(
                    ov.contains("murk add OV --rotated")
                        && ov.contains("murk add OV --group everyone --rotated")
                        && !ov.contains("rotate it"),
                    format!(
                        "{what} advises the two --rotated writes for OV, which holds only an override: {ov}"
                    ),
                );
        }
        let json = t.murk("bob", &["rotate", "--list", "--json"]);
        let json: serde_json::Value = serde_json::from_str(&json.stdout).unwrap_or_default();
        let listed: Vec<&str> = json["issues"]
            .as_array()
            .map(|a| a.iter().filter_map(|i| i["key"].as_str()).collect())
            .unwrap_or_default();
        p.target(
            json.get("owed_by").is_none() && ["K", "OV", "SOLO"].iter().all(|k| listed.contains(k)),
            format!(
                "`murk rotate --list --json` lists K, OV and SOLO, with no `owed_by`: {listed:?}"
            ),
        );
        // The advice works.
        let rotated = driver::rotate(t.m("bob"), "OV", "bob-rotated");
        p.target(
            rotated.ok && owed(&t, "bob", "OV")?,
            format!(
                "bob's `murk rotate OV` keeps OV's mark, as the advice says: {}",
                rotated.summary()
            ),
        );
        let clear = driver::add_rotated(t.m("bob"), "OV", "ov-rotated");
        p.target(
            clear.ok && !owed(&t, "bob", "OV")?,
            format!(
                "the advice for OV works, bob's `murk add OV --rotated` clears the mark: {}",
                clear.summary()
            ),
        );
        for k in ["K", "SOLO"] {
            let by_rotate = driver::rotate(t.m("bob"), k, "k-rotated");
            p.target(
                by_rotate.ok && !owed(&t, "bob", k)?,
                format!(
                    "the advice for {k} works, bob's `murk rotate {k}` clears the mark: {}",
                    by_rotate.summary()
                ),
            );
        }
        let after = t.murk("bob", &["doctor"]);
        p.target(
            ["K", "OV", "SOLO"]
                .iter()
                .all(|k| rotation_line(&after, k).is_empty()),
            "after the three writes no report names K, OV or SOLO",
        );
        Ok(())
    });
}

/// RH6 (M3, Current, not merely valid): bob hands over from one revision on
/// two sibling branches, on two of his machines (one home directory cannot
/// save twice at one generation), to two keys, so both statements have one
/// generation and different digests. carol's machine accepted the first; a
/// switch that carries the second is refused there until bob hands over
/// again with `--replace`.
#[test]
fn row_pq_m3_tie() {
    check("PQ-M3-tie", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        legacy_machine_as(&mut t.w, "bob2", "bob")?;
        t.settle("bob2")?;
        p.reached();
        for who in ["alice", "carol"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
            if !ran.ok {
                return Ok(());
            }
        }
        t.w.pull("bob")?;
        let base = t.w.head("bob")?;
        t.w.git("bob", &["checkout", "-q", "-B", "b1"])?;
        let first = t.hand_over("bob");
        p.target(
            first.ok,
            format!("bob hands over on b1: {}", first.summary()),
        );
        if !first.ok {
            return Ok(());
        }
        t.w.commit("bob", "bob on b1")?;
        t.w.git("bob", &["push", "-q", "origin", "b1"])?;
        t.w.fetch("bob2")?;
        t.w.git("bob2", &["checkout", "-q", "-B", "b2", &base])?;
        // carol's handover is a signed save bob2's machine has not seen.
        t.accept("bob2")?;
        let second = t.w.root.path().join("keys").join("bob-second.key");
        let second = second.display().to_string();
        let other = driver::murk(
            t.m("bob2"),
            &["circle", "migrate", "--to-key", &second, "--yes"],
        );
        p.target(
            other.ok,
            format!(
                "bob's second machine hands over on b2 to another key: {}",
                other.summary()
            ),
        );
        t.w.commit("bob2", "bob on b2")?;
        t.w.git("bob2", &["push", "-q", "origin", "b2"])?;
        let (b1, b2) = (t.m("bob").vault(), t.m("bob2").vault());
        let generation = |b: &[u8]| Vault4::parse(b).map(|v| v.generation()).unwrap_or(0);
        p.target(
            generation(&b1) == generation(&b2) && b1 != b2,
            "the two handovers are saves of one generation with different contents",
        );
        // carol's machine accepts b1 by moving main forward to it. A load of
        // a branch it never accepted would be history and accept no statement.
        t.follow("carol", "b1")?;
        // bob2's save and carol's handover are signed saves alice's machine
        // has not accepted yet: she takes them the same way, then switches
        // from a branch of b2's name.
        t.follow("alice", "b2")?;
        t.w.git("alice", &["checkout", "-q", "-B", "b2"])?;
        let done = t.finish("alice", &[]);
        p.target(done.ok, format!("alice switches b2: {}", done.summary()));
        if !done.ok {
            return Ok(());
        }
        t.w.commit("alice", "switch b2")?;
        t.w.git("alice", &["push", "-q", "-f", "origin", "b2"])?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "b2")?;
        p.target(
            ran.refused() && ran.says("same generation") && ran.says("--replace"),
            format!(
                "carol's machine refuses bob's tied statement: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        Ok(())
    });
}

/// M5, `--drop-private`: a drop is for private values no one staged. bob
/// staged BOBONLY, which only he holds, so alice's switch with
/// `--drop-private bob` is refused naming bob and the value and writes
/// nothing; the switch without it carries BOBONLY and bob reads it on his new
/// key.
#[test]
fn row_pq_m5_drop_private_switch() {
    check("PQ-M5-drop-private:switch", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::add(t.m("bob"), "BOBONLY", "secret-of-bob", Some("me")).need("bob adds BOBONLY")?;
        t.w.commit_push("bob", "bob's own value")?;
        t.settle("alice")?;
        p.reached();
        if !t.prepare(p, &["alice", "bob"]) {
            return Ok(());
        }
        t.w.pull("alice")?;
        let before = t.m("alice").vault();
        let dropped = t.finish("alice", &["--drop-private", "bob"]);
        p.target(
            dropped.refused()
                && dropped.says("--drop-private bob")
                && dropped.says("bob staged BOBONLY"),
            format!(
                "the switch refuses to drop bob's staged value: {}",
                dropped.summary()
            ),
        );
        p.target(t.m("alice").vault() == before, "the refusal writes nothing");
        if !t.switch(p, "alice") || t.w.push("alice").is_err() {
            return Ok(());
        }
        t.use_pq("bob");
        t.w.pull("bob")?;
        let read = t.load("bob");
        p.target(
            read.ok && read.values().get("BOBONLY").map(String::as_str) == Some("secret-of-bob"),
            format!("bob reads BOBONLY after the move: {}", read.summary()),
        );
        Ok(())
    });
}

/// M5, `--drop-private`, judged: a switch that drops bob's private values
/// although the base's meta holds a current staging of them, carried by a
/// switch whose `migrated.drop_private` names bob, is refused on carol's
/// machine, which holds the legacy key, naming bob and the value; it records
/// nothing, and the honest switch loads.
#[test]
fn row_pq_m5_drop_private_judge() {
    check("PQ-M5-drop-private:judge", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        driver::add(t.m("bob"), "BOBONLY", "secret-of-bob", Some("me")).need("bob adds BOBONLY")?;
        t.w.commit_push("bob", "bob's own value")?;
        for who in ["alice", "carol"] {
            t.settle(who)?;
        }
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol"]) || !t.switch(p, "alice") {
            return Ok(());
        }
        let mut v = t.vault("alice")?;
        let bob_fp = t.pq("bob").recipient_fp().to_string();
        let bob_old = t.legacy["bob"].pubkey.clone();
        p.require(
            v.json
                .at_mut(&["secrets"])
                .and_then(|s| s.remove("BOBONLY"))
                .is_some()
                && v.json
                    .at_mut(&["migrated", "private"])
                    .and_then(|s| s.remove(&bob_fp))
                    .is_some(),
            "the switch carries bob's staged BOBONLY",
        )?;
        let Some(migrated) = v.json.at_mut(&["migrated"]) else {
            return Err("the switch has `migrated`".into());
        };
        migrated.set("drop_private", Json::Arr(vec![Json::str(bob_old)]));
        v.sign(&t.pq("alice"));
        t.publish_variant("alice", "forged", &v.bytes())?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "forged")?;
        p.target(
            ran.refused() && ran.says("bob's staged private value BOBONLY"),
            format!(
                "carol's machine refuses the drop of bob's staged value: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        t.w.push("alice")?;
        let (ran, _) = t.judge("carol", "main")?;
        p.target(
            ran.ok,
            format!(
                "the honest switch loads on carol's machine: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// RH7 (M3, M5): a member whose legacy key cannot sign (erin, ssh-rsa)
/// takes no part. Her handover is refused, the switch names her and the
/// revoke-then-authorize way, and after alice revokes her in 3.x the switch
/// runs with the other members only.
#[test]
fn row_pq_m5_nonsigning() {
    check("PQ-M5-nonsigning", |p| {
        let mut t = Team::empty(&["alice", "bob", "erin"])?;
        let path = legacy_path(&t.w, "erin");
        std::fs::remove_file(&path).map_err(|e| e.to_string())?;
        let made = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "rsa", "-b", "3072", "-N", "", "-f"])
            .arg(&path)
            .output()
            .map_err(|e| format!("ssh-keygen: {e}"))?;
        p.require(made.status.success(), "ssh-keygen makes erin's ssh-rsa key")?;
        let secret = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let pubkey = murk_cli::crypto::parse_identity(&secret)
            .map_err(|e| e.to_string())?
            .pubkey_string()
            .map_err(|e| e.to_string())?;
        t.legacy.insert("erin".into(), Legacy { secret, pubkey });
        t.found("alice")?;
        t.join("alice", "bob")?;
        t.join_with("alice", "erin", &["--allow-ssh-rsa"])?;
        t.seed("bob")?;
        t.seed("alice")?;
        for who in ["bob", "erin"] {
            t.settle(who)?;
        }
        // erin keeps a private value; her key cannot sign, so alice accepts
        // and re-signs her save.
        driver::add(t.m("erin"), "SEED_ALICE", "erin-own", Some("me"))
            .need("erin adds her own SEED_ALICE")?;
        t.w.commit_push("erin", "erin's private value")?;
        t.settle("alice")?;
        t.w.commit_push("alice", "alice accepts erin's save")?;
        t.settle("bob")?;
        p.reached();
        for who in ["alice", "bob"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
            if !ran.ok {
                return Ok(());
            }
        }
        t.w.pull("erin")?;
        let erin = t.hand_over("erin");
        p.target(
            erin.refused() && erin.says("cannot sign"),
            format!("erin's key cannot hand over: {}", erin.summary()),
        );
        t.w.pull("alice")?;
        let before = t.m("alice").vault();
        let early = t.finish("alice", &[]);
        p.target(
            early.refused() && early.says("erin") && early.says("revoke"),
            format!("the switch names erin and the revoke: {}", early.summary()),
        );
        p.target(t.m("alice").vault() == before, "the refusal writes nothing");
        let revoke = driver::murk(t.m("alice"), &["circle", "revoke", "erin", "--yes"]);
        p.target(
            revoke.ok && revoke.says("SEED_ALICE") && revoke.says("cannot move"),
            format!(
                "the revoke names erin's private value it deletes before it writes: {}",
                revoke.summary()
            ),
        );
        if !revoke.ok {
            return Ok(());
        }
        let erins = t.legacy["erin"].pubkey.clone();
        p.target(
            !String::from_utf8_lossy(&t.m("alice").vault()).contains(&erins),
            "erin's private value is gone after the 3.x revoke",
        );
        t.w.commit_push("alice", "revoke erin")?;
        if !t.switch(p, "alice") {
            return Ok(());
        }
        let v = t.vault("alice")?;
        let want: BTreeSet<String> = ["alice", "bob"]
            .iter()
            .map(|n| t.pq(n).recipient_str())
            .collect();
        let got: BTreeSet<String> = v.recipients().into_iter().collect();
        p.target(
            got == want,
            "the switch lists alice's and bob's new keys only",
        );
        Ok(())
    });
}

/// RH5 ("Which 3.x records judge a move", Deleted groups): only carol's
/// second clone saw bob create and delete `ops`; her first clone never
/// loaded a revision that held it. After the move at her first clone,
/// alice's re-creation of `ops` is refused there; after alice revokes bob on
/// purpose, it loads.
#[test]
fn row_pq_m9_tombstone_clone() {
    check("PQ-M9-tombstone-clone", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        t.w.clone_on("carol", "carol2")?;
        t.accept("carol2")?;
        t.w.pull("bob")?;
        driver::murk(t.m("bob"), &["group", "create", "ops"]).need("bob creates ops")?;
        t.w.commit_push("bob", "ops")?;
        t.settle("carol2")?;
        t.w.pull("bob")?;
        driver::murk(t.m("bob"), &["group", "rm", "ops"]).need("bob deletes ops")?;
        t.w.commit_push("bob", "ops deleted")?;
        t.settle("carol2")?;
        // carol's two clones share her pin directory, one pin (and sidecar)
        // for each place: exactly one of those files holds ops as deleted.
        let holders = std::fs::read_dir(driver::pin_dir(t.m("carol")))
            .map_err(|e| e.to_string())?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
            .filter_map(|e| std::fs::read(e.path()).ok())
            .filter_map(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .filter(|v| v["deleted_groups"].get("ops").is_some())
            .count();
        p.require(
            holders == 1,
            format!("one place on carol's machine holds ops as deleted, not {holders}"),
        )?;
        p.reached();
        if !t.move_all(p, &["alice", "bob", "carol"], "alice") {
            return Ok(());
        }
        t.use_pq("carol");
        t.w.pull("carol")?;
        let loaded = t.load("carol");
        p.target(
            loaded.ok,
            format!("carol's first clone takes the switch: {}", loaded.summary()),
        );
        t.use_pq("alice");
        let made = t.murk("alice", &["group", "create", "ops"]);
        p.target(made.ok, format!("alice creates ops: {}", made.summary()));
        t.w.commit_push("alice", "ops again")?;
        t.w.pull("carol")?;
        let before = t.files("carol");
        let refused = t.load("carol");
        p.target(
            refused.refused() && refused.says("ops"),
            format!(
                "carol's first clone refuses the re-creation of ops: {}",
                refused.summary()
            ),
        );
        p.target(t.files("carol") == before, "the refusal records nothing");
        let revoked = t.murk("alice", &["circle", "revoke", "bob"]);
        p.target(
            revoked.ok,
            format!("alice revokes bob's new key: {}", revoked.summary()),
        );
        t.w.commit_push("alice", "revoke bob")?;
        t.w.pull("carol")?;
        let after = t.load("carol");
        p.target(
            after.ok,
            format!("after the deliberate revoke ops loads: {}", after.summary()),
        );
        Ok(())
    });
}

/// The world of `PQ-M10-recover-mapped`: carol's machine recorded the switch
/// of `other` and dave's removal under it; the kept move on main maps dave
/// to a new key Q (dave handed over again with `--replace` on main), and
/// `other`'s branch is gone. With `hostile`, the kept switch is published as
/// a branch `hostile` whose meta names Q "bob" and bob's key "bobby", made by
/// alice, a trusted signer. Returns the team with carol on the kept branch.
fn recover_mapped_world(hostile: bool) -> Result<Team, String> {
    let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
    t.prepare_setup(&["alice", "bob", "carol", "dave"])?;
    t.w.pull("alice")?;
    t.w.pull("bob")?;
    t.w.git("bob", &["checkout", "-q", "-B", "other"])?;
    t.finish("bob", &[]).need("bob switches `other`")?;
    t.w.commit("bob", "switch other")?;
    t.w.git("bob", &["push", "-q", "origin", "other"])?;
    t.use_pq("carol");
    t.take("carol", "other")?
        .need("carol's machine records `other`'s switch")?;
    t.use_pq("bob");
    t.murk("bob", &["circle", "revoke", "dave"])
        .need("bob revokes dave on `other`")?;
    t.w.commit("bob", "revoke dave")?;
    t.w.git("bob", &["push", "-q", "origin", "other"])?;
    let (removal, _) = t.judge("carol", "other")?;
    removal.need("carol's machine records dave's removal")?;
    t.w.pull("dave")?;
    let q = t.w.root.path().join("keys").join("dave-q.key");
    let q = q.display().to_string();
    driver::murk(
        t.m("dave"),
        &["circle", "migrate", "--to-key", &q, "--replace", "--yes"],
    )
    .need("dave hands over to Q on main")?;
    t.w.commit_push("dave", "dave hands over to Q")?;
    t.switch_setup("alice")?;
    let branch = if hostile {
        let alice = t.pq("alice");
        let mut v = t.vault("alice")?;
        forge::edit_meta(&mut v, &alice, |meta| {
            if let Some(names) = meta["recipients"].as_object_mut() {
                for name in names.values_mut() {
                    match name.as_str() {
                        Some("dave") => *name = "bob".into(),
                        Some("bob") => *name = "bobby".into(),
                        _ => {}
                    }
                }
            }
        })?;
        t.publish_variant("alice", "hostile", &v.bytes())?;
        "hostile"
    } else {
        "main"
    };
    t.w.push("alice")?;
    t.checkout("carol", branch)?;
    // The dropped move's branch is gone before the review.
    t.w.git("bob", &["push", "-q", "origin", "--delete", "other"])?;
    t.w.git("carol", &["branch", "-q", "-D", "other"])?;
    t.w.git("carol", &["fetch", "-q", "--prune", "origin"])?;
    Ok(t)
}

/// RH2 (M10): as PQ-M10-recover, but the kept move maps dave to a new key
/// Q (dave handed over again with `--replace` on main). carol's machine
/// keeps dave's removal under the dropped move on Q, so the terminal review
/// of the kept switch, which lists Q, is refused and records nothing.
#[test]
fn row_pq_m10_recover_mapped() {
    check("PQ-M10-recover-mapped", |p| {
        let t = recover_mapped_world(false)?;
        let before = t.files("carol");
        p.reached();
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.refused() && review.says("dave"),
            format!(
                "the review of the kept switch refuses dave's key Q: {}",
                review.summary()
            ),
        );
        p.target(t.files("carol") == before, "the review records nothing");
        Ok(())
    });
}

/// M10, Recovery: `murk trust --re-add` of dave's legacy key lifts his
/// recorded removal and the cut on his legacy key, and the review says so
/// before it asks: the key and the legacy key it lifts for, the name the kept
/// switch gives it, the removal, and the chain of the move the cut was
/// recorded under; it no longer says it keeps every removal and cut, and the
/// question names the lift. Declined, it writes nothing; accepted, the kept
/// switch, which lists Q, loads and dave's removal is gone.
#[test]
fn row_pq_m10_recover_readd() {
    check("PQ-M10-recover-readd", |p| {
        let t = recover_mapped_world(false)?;
        let dave_old = t.legacy["dave"].pubkey.clone();
        let dave_fp = t.pq("dave").recipient_fp().to_string();
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let args: Vec<String> = ["trust", "--re-add", &dave_old]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let before = t.files("carol");
        p.reached();
        let declined = terminal::on_terminal(
            t.m("carol"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &["n".to_string()],
            true,
        );
        p.target(
            declined.refused()
                && declined.says(&format!("recipient {dave_fp}"))
                && declined.says("the kept switch names it dave")
                && declined.says("its removal from the vault")
                && declined.says("lifts the cut on")
                && declined.says("your --re-add lifts it")
                && declined.says("lift the removals and cuts listed above"),
            format!(
                "the review shows what --re-add lifts, by key and name, and asks about it: {}",
                declined.summary()
            ),
        );
        p.target(
            !declined.says("keeps every removal and cut"),
            "and no longer says it keeps every removal and cut",
        );
        p.target(
            t.files("carol") == before,
            "declined, the review records nothing",
        );
        let accepted = terminal::on_terminal(
            t.m("carol"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &["y".to_string()],
            true,
        );
        p.target(
            accepted.ok,
            format!("accepted, the review succeeds: {}", accepted.summary()),
        );
        // An independent load: a new process, with no `--re-add`, of the
        // working vault, the kept switch, which lists Q.
        let loaded = t.load("carol");
        p.target(
            loaded.ok,
            format!(
                "accepted, an independent load of the kept switch succeeds: {}",
                loaded.summary()
            ),
        );
        p.target(
            driver::pq_records(t.m("carol")).is_some_and(|r| !r.counts_removed(&dave_fp)),
            "dave's removal is lifted",
        );
        Ok(())
    });
}

/// M10, Recovery: a name is no argument of `murk trust --re-add` in a
/// recovery. Alice, a trusted signer, publishes the kept switch with dave's
/// new key named "bob" and bob's named "bobby", so that `--re-add bob`,
/// resolved through the names of the switch, would lift dave's removal and
/// cut: it is refused instead, naming the keys it takes, and writes nothing;
/// dave's removal stays.
#[test]
fn row_pq_m10_recover_readd_name() {
    check("PQ-M10-recover-readd-name", |p| {
        let t = recover_mapped_world(true)?;
        let dave_fp = t.pq("dave").recipient_fp().to_string();
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let args: Vec<String> = ["trust", "--re-add", "bob"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let before = t.files("carol");
        p.reached();
        let named = terminal::on_terminal(
            t.m("carol"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &["y".to_string(), "y".to_string(), "y".to_string()],
            true,
        );
        p.target(
            named.refused() && named.says("a name is not taken"),
            format!(
                "`--re-add bob` is refused, though the kept switch names a key bob: {}",
                named.summary()
            ),
        );
        p.target(t.files("carol") == before, "and records nothing");
        p.target(
            driver::pq_records(t.m("carol")).is_some_and(|r| r.counts_removed(&dave_fp)),
            "dave's removal stays",
        );
        Ok(())
    });
}

/// M10, Recovery: what `--re-add` lifts is what the review showed. carol's
/// review of the kept switch, with `--re-add` of dave's legacy key, shows
/// what it lifts from the records it read, then waits
/// (`MURK_TEST_PAUSE_AFTER_REVIEW_READ`, a test-hooks point) before it reads
/// them again under the vault lock. Meanwhile another place of her machine,
/// which shares the trust file, records a removal of dave's key from the group
/// `prod`. The records the lock sees are not those the review read, so the run
/// is refused, saying that the records changed while she reviewed, and writes
/// nothing: the removal, which the review never showed, is not lifted.
///
/// Mutant: lift from the records read under the lock without comparing them
/// with those the review read.
#[test]
fn row_pq_m10_recover_readd_snapshot() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-M10-recover-readd:snapshot",
            "needs test-hooks (the pause hooks)",
        );
        return;
    }
    check("PQ-M10-recover-readd:snapshot", |p| {
        let t = recover_mapped_world(false)?;
        let dave_old = t.legacy["dave"].pubkey.clone();
        let dave_fp = t.pq("dave").recipient_fp().to_string();
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let args: Vec<String> = ["trust", "--re-add", &dave_old]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let carol = t.m("carol").clone();
        let pause = tempfile::tempdir().map_err(|e| e.to_string())?;
        let dir = pause.path().display().to_string();
        let at = carol.clone();
        let reviewing = std::thread::spawn(move || {
            terminal::on_terminal(
                &at,
                &args,
                &[
                    (RETIRING_VAR, legacy.as_str()),
                    ("MURK_TEST_PAUSE_AFTER_REVIEW_READ", dir.as_str()),
                ],
                &["y".to_string()],
                true,
            )
        });
        let paused = pause.path().join("paused");
        for _ in 0..3000 {
            if paused.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        p.require(
            paused.exists(),
            "carol's review reaches its pause after it read the records",
        )?;
        // Another place of carol's machine records a removal of dave's key
        // from `prod` (the trust file is the machine's, shared by its places).
        let file = driver::pq_file(&carol).ok_or("carol's trust file")?;
        let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
        let empty = "\"group_removals\": [],";
        p.require(
            text.matches(empty).count() == 1,
            "carol's trust file holds no group removal",
        )?;
        let removal = format!(
            "\"group_removals\": [\n    {{\n      \"group\": \"prod\",\n      \"key\": \"{dave_fp}\",\n      \"at\": 99\n    }}\n  ],"
        );
        std::fs::write(&file, text.replace(empty, &removal)).map_err(|e| e.to_string())?;
        let other_place = t.files("carol");
        p.reached();
        std::fs::write(pause.path().join("resume"), b"").map_err(|e| e.to_string())?;
        let ran = reviewing
            .join()
            .map_err(|_| "the reviewing thread panicked".to_string())?;
        p.target(
            ran.refused() && ran.says("the records changed while you reviewed"),
            format!(
                "the review is refused: the records changed while it reviewed: {}",
                ran.summary()
            ),
        );
        p.target(
            t.files("carol") == other_place,
            "and writes nothing: the trust files are as the other place left them",
        );
        p.target(
            driver::pq_records(t.m("carol")).is_some_and(|r| r.counts_removed(&dave_fp)),
            "dave's removal stands",
        );
        Ok(())
    });
}

/// RH1 ("Which 3.x records judge a move", A place with no anchor): the
/// checkout that holds alice's 3.x pin is deleted. At a new clone on her
/// machine, which has no pin, `murk trust --yes` refuses the move;
/// `murk trust` at a terminal takes it with the pin she chooses and keeps
/// that pin's records.
#[test]
fn row_pq_m11_gone_place() {
    check("PQ-M11-gone-place", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "bob") {
            return Ok(());
        }
        t.w.clone_on("alice", "alice2")?;
        std::fs::remove_dir_all(&t.m("alice").dir).map_err(|e| e.to_string())?;
        let mut m = t.m("alice2").clone();
        m.key_file = t.pq_file("alice");
        t.w.adopt("alice2", m);
        let id = t
            .vault("alice2")?
            .vault_id()
            .map(|i| vault4::to_hex(&i))
            .unwrap_or_default();
        let before = t.files("alice2");
        let yes = driver::trust(t.m("alice2"));
        p.target(
            yes.refused() && yes.says("3.x trust records") && yes.says("murk trust"),
            format!(
                "`murk trust --yes` refuses at the place with no pin: {}",
                yes.summary()
            ),
        );
        p.target(t.files("alice2") == before, "the refusal records nothing");
        let legacy = legacy_path(&t.w, "alice").display().to_string();
        let args: Vec<String> = ["trust", "--retiring-key", &legacy]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let answers = ["1", "y", "n"].map(String::from);
        let review = terminal::on_terminal(t.m("alice2"), &args, &[], &answers, true);
        p.target(
            review.ok,
            format!(
                "`murk trust` at a terminal takes the move with the chosen pin: {}",
                review.summary()
            ),
        );
        p.target(
            driver::pin_dir(t.m("alice2"))
                .join(format!("pq-{id}.legacy"))
                .is_file(),
            "the 3.x records it judged by are kept",
        );
        Ok(())
    });
}

/// The three merge inputs written as files in `m`'s home, as git hands them
/// to the driver, and the driver's arguments for them.
fn merge_inputs(
    m: &Machine,
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
) -> Result<[String; 3], String> {
    let path = |name: &str| m.home.join(format!("merge-{name}.murk"));
    for (name, bytes) in [("base", base), ("ours", ours), ("theirs", theirs)] {
        std::fs::write(path(name), bytes).map_err(|e| e.to_string())?;
    }
    Ok(["base", "ours", "theirs"].map(|n| path(n).display().to_string()))
}

/// H3 and M11 ("Which 3.x records judge a move"), for a keyed merge: the
/// scene of `PQ-M11-gone-place`. The checkout that holds alice's 3.x pin is
/// deleted, and at a new clone on her machine, which has no pin, she runs
/// the merge driver with her post-quantum key over the moved vault. A merge
/// judges a move as a load does (M6), so it refuses, naming the pins of the
/// id, and writes nothing.
///
/// Mutant: let a keyed merge at a place with no pin go on as if this
/// machine held no 3.x records for the id.
#[test]
fn row_pq_m11_gone_place_merge() {
    check("PQ-M11-gone-place:merge", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        t.move_setup(&["alice", "bob"], "bob")?;
        t.w.clone_on("alice", "alice2")?;
        std::fs::remove_dir_all(&t.m("alice").dir).map_err(|e| e.to_string())?;
        let mut m = t.m("alice2").clone();
        m.key_file = t.pq_file("alice");
        let m = t.w.adopt("alice2", m);
        let ours = m.vault();
        p.require(
            Vault4::parse(&ours).is_ok_and(|v| v.json.get("migrated").is_some()),
            "the vault at the new clone is the moved one",
        )?;
        let [b, o, th] = merge_inputs(&m, &ours, &ours, &ours)?;
        let before = every_file(&m);
        p.reached();
        let ran = driver::murk(&m, &["merge-driver", "--", &b, &o, &th, ".murk"]);
        p.note(format!("the merge at the new clone: {}", ran.summary()));
        p.target(
            ran.refused()
                && ran.says("has 3.x trust records on this machine (")
                && ran.says("but none for .murk. Nothing was changed"),
            "the keyed merge at a place with no pin is refused, naming the 3.x records of the id",
        );
        let moved = changed_files(&before, &every_file(&m));
        p.target(
            moved.is_empty(),
            format!("the refused merge writes nothing: {moved:?}"),
        );
        Ok(())
    });
}

/// M6 and M13, for a keyed merge: a merge on a machine that holds the 3.x
/// records of the id and none for 4.0 judges the move and records it first,
/// as a load would. With `MURK_NO_SIGNER_PIN` set, nothing can be recorded,
/// so the merge stops there and says why. bob moves the vault; alice pulls
/// it and runs the merge driver with her post-quantum key and her legacy key
/// under `MURK_NO_SIGNER_PIN=1`.
///
/// Mutant: let the merge go on when it could not record the move.
#[test]
fn row_pq_m6_merge_unrecorded() {
    check("PQ-M6-merge:unrecorded", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        t.move_setup(&["alice", "bob"], "bob")?;
        t.w.pull("alice")?;
        t.use_pq("alice");
        let m = t.m("alice").clone();
        p.require(
            !t.has_pq_records("alice"),
            "alice's machine holds no 4.0 records yet",
        )?;
        let ours = m.vault();
        let [b, o, th] = merge_inputs(&m, &ours, &ours, &ours)?;
        let legacy = legacy_path(&t.w, "alice").display().to_string();
        let before = every_file(&m);
        p.reached();
        let ran = driver::murk_env(
            &m,
            &["merge-driver", "--", &b, &o, &th, ".murk"],
            &[(RETIRING_VAR, legacy.as_str()), ("MURK_NO_SIGNER_PIN", "1")],
        );
        p.note(format!(
            "the merge under MURK_NO_SIGNER_PIN: {}",
            ran.summary()
        ));
        p.target(
            ran.refused()
                && ran.says("the merge records the move to post-quantum keys first, and this machine could not record it (")
                && ran.says("MURK_NO_SIGNER_PIN is set"),
            "the merge stops because it could not record the move, and names the cause",
        );
        let moved = changed_files(&before, &every_file(&m));
        p.target(
            moved.is_empty(),
            format!("the refused merge writes nothing: {moved:?}"),
        );
        Ok(())
    });
}

/// SPEC.md, Publication and locks: a write never replaces a file that
/// changed since it was read. bob moves the vault and then saves `X`; alice
/// pulls the move and runs the merge driver over it and bob's save, with
/// her post-quantum key and her legacy key. Her merge records the move
/// first; while it waits at the trust lock (a test-hooks pause), another
/// writer replaces the working file. The decisive step is the rest of the
/// merge: it refuses, naming the changed file, and leaves the other writer's
/// bytes in place. The move's first recording is written, the vault file is
/// not.
///
/// Mutant: drop the comparison of the working file with the ours the merge
/// read, so the merge writes its result over the other writer's file.
#[test]
fn row_pq_t_merge_refusal_target_changed() {
    const ID: &str = "PQ-T-merge-refusal:target-changed";
    if !cfg!(feature = "test-hooks") {
        not_applicable(ID, "needs test-hooks (the pause before the trust lock)");
        return;
    }
    check(ID, |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        t.move_setup(&["alice", "bob"], "bob")?;
        t.use_pq("bob");
        t.w.pull("alice")?;
        t.use_pq("alice");
        let m = t.m("alice").clone();
        let ours = m.vault();
        driver::add(t.m("bob"), "X", "x", None).need("bob saves after the move")?;
        let theirs = t.m("bob").vault();
        let [b, o, th] = merge_inputs(&m, &ours, &ours, &theirs)?;
        let legacy = legacy_path(&t.w, "alice").display().to_string();
        let pause = tempfile::tempdir().map_err(|e| e.to_string())?;
        let dir = pause.path().display().to_string();
        let at = m.clone();
        let (b2, o2, th2) = (b.clone(), o.clone(), th.clone());
        let merging = std::thread::spawn(move || {
            driver::murk_env(
                &at,
                &["merge-driver", "--", &b2, &o2, &th2, ".murk"],
                &[
                    (RETIRING_VAR, legacy.as_str()),
                    ("MURK_TEST_PAUSE_BEFORE_LOCK", dir.as_str()),
                ],
            )
        });
        let paused = pause.path().join("paused");
        for _ in 0..3000 {
            if paused.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        p.require(
            paused.exists(),
            "alice's merge reaches its pause before the trust lock",
        )?;
        let other = b"another writer's file\n";
        std::fs::write(&o, other).map_err(|e| e.to_string())?;
        p.reached();
        std::fs::write(pause.path().join("resume"), b"").map_err(|e| e.to_string())?;
        let ran = merging
            .join()
            .map_err(|_| "the merging thread panicked".to_string())?;
        p.note(format!("the merge: {}", ran.summary()));
        p.target(
            ran.refused() && ran.says("changed while murk was merging, so murk did not overwrite it. Nothing was written."),
            "the merge refuses, naming the working file that changed",
        );
        p.target(
            std::fs::read(&o).is_ok_and(|now| now == other),
            "the working file still holds the other writer's bytes",
        );
        Ok(())
    });
}

/// RH4 (M10, M13): a switch recorded and then lost before its commit is
/// written back byte for byte by `--resume`, which makes no new switch; once
/// a later 4.0 revision was accepted, `--resume` is refused, naming it.
#[test]
fn row_pq_m13_resume() {
    const ID: &str = "PQ-M13-resume";
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            ID,
            "needs test-hooks (the stop hook, to stop the switch after its trust file)",
        );
        return;
    }
    check(ID, |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        p.reached();
        if !t.prepare(p, &["alice", "bob"]) {
            return Ok(());
        }
        t.w.pull("alice")?;
        let file = t.pq_file("alice").display().to_string();
        let stopped = driver::murk_env(
            t.m("alice"),
            &["circle", "migrate", "--finish", "--to-key", &file, "--yes"],
            &[(driver::STOP_VAR, "pq-json")],
        );
        p.target(
            stopped.stopped(),
            format!(
                "the switch stops after its trust file: {}",
                stopped.summary()
            ),
        );
        let switch = t.m("alice").vault();
        p.target(t.has_pq_records("alice"), "the move is recorded");
        t.w.git("alice", &["checkout", "--", ".murk"])?;
        t.use_pq("alice");
        let fresh = t.finish("alice", &[]);
        p.target(
            fresh.refused(),
            format!(
                "a new --finish after the recorded move is refused: {}",
                fresh.summary()
            ),
        );
        let resume = [
            "circle", "migrate", "--finish", "--resume", "--to-key", &file, "--yes",
        ];
        // Another place of alice's machine: a second clone at the base.
        t.w.clone_on("alice", "alice2")?;
        let elsewhere_before = t.m("alice2").vault();
        let legacy = legacy_path(&t.w, "alice").display().to_string();
        let mut elsewhere = t.m("alice2").clone();
        elsewhere.key_file = t.pq_file("alice");
        let wrong_place = driver::murk_env(&elsewhere, &resume, &[(RETIRING_VAR, legacy.as_str())]);
        p.target(
            wrong_place.refused() && wrong_place.says("made at"),
            format!(
                "--resume at another place is refused: {}",
                wrong_place.summary()
            ),
        );
        p.target(
            t.m("alice2").vault() == elsewhere_before,
            "and leaves that place's file byte for byte",
        );
        // The same place with HEAD moved on.
        let base = t.m("alice").vault();
        t.w.git(
            "alice",
            &["commit", "-q", "--allow-empty", "-m", "moved on"],
        )?;
        let moved = t.murk("alice", &resume);
        p.target(
            moved.refused(),
            format!(
                "--resume with HEAD past the base commit is refused: {}",
                moved.summary()
            ),
        );
        p.target(
            t.m("alice").vault() == base,
            "and leaves the file byte for byte",
        );
        t.w.git("alice", &["reset", "-q", "--hard", "HEAD~1"])?;
        let resumed = t.murk("alice", &resume);
        p.target(
            resumed.ok,
            format!("--resume writes the switch back: {}", resumed.summary()),
        );
        p.target(
            t.m("alice").vault() == switch,
            "byte for byte the switch that was recorded",
        );
        t.w.commit("alice", "the switch")?;
        let later = t.murk("alice", &["describe", "SEED_ALICE", "later"]);
        p.target(later.ok, format!("a later 4.0 save: {}", later.summary()));
        t.w.commit("alice", "later")?;
        t.w.git("alice", &["checkout", "HEAD~2", "--", ".murk"])?;
        let refused = t.murk("alice", &resume);
        p.target(
            refused.refused() && refused.says("restore"),
            format!(
                "--resume after a later accepted revision is refused, naming it: {}",
                refused.summary()
            ),
        );
        Ok(())
    });
}

/// T1 (M10): cuts by legacy identity survive a chain of recoveries. carol's
/// machine records move A (dave mapped to P) and P's removal; then accepts,
/// at a terminal, move B, which omits dave; then the branch of A is deleted;
/// move C maps dave to Q, and the terminal review of C is refused.
#[test]
fn row_pq_m10_recover_chain() {
    check("PQ-M10-recover-chain", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        t.prepare_setup(&["alice", "bob", "carol", "dave"])?;
        for who in ["alice", "bob", "dave"] {
            t.w.pull(who)?;
        }
        let base = t.w.head("alice")?;
        // Move A, by bob, maps dave to P; bob then revokes P.
        t.w.git("bob", &["checkout", "-q", "-B", "a"])?;
        t.finish("bob", &[]).need("bob makes move A")?;
        t.w.commit("bob", "move A")?;
        t.w.git("bob", &["push", "-q", "origin", "a"])?;
        t.use_pq("carol");
        t.take("carol", "a")?
            .need("carol's machine records move A")?;
        t.use_pq("bob");
        t.murk("bob", &["circle", "revoke", "dave"])
            .need("bob revokes dave's key P")?;
        t.w.commit("bob", "revoke P")?;
        t.w.git("bob", &["push", "-q", "origin", "a"])?;
        let (cut, _) = t.judge("carol", "a")?;
        cut.need("carol's machine records P's removal")?;
        // Move B, by alice, omits dave (revoked in 3.x first).
        t.w.git("alice", &["checkout", "-q", "-B", "b", &base])?;
        driver::murk(t.m("alice"), &["circle", "revoke", "dave"])
            .need("alice revokes dave in 3.x")?;
        t.w.commit("alice", "revoke dave")?;
        t.finish("alice", &[])
            .need("alice makes move B without dave")?;
        t.w.commit("alice", "move B")?;
        t.w.git("alice", &["push", "-q", "origin", "b"])?;
        t.checkout("carol", "b")?;
        driver::trust_interactive(t.m("carol"), false)
            .need("carol's machine takes move B at a terminal")?;
        // A's branch is gone.
        t.w.git("bob", &["push", "-q", "origin", "--delete", "a"])?;
        t.w.git("carol", &["branch", "-q", "-D", "a"])?;
        t.w.git("carol", &["fetch", "-q", "--prune", "origin"])?;
        // Move C, by dave, maps dave to Q.
        t.w.git("dave", &["checkout", "-q", "-B", "c", &base])?;
        let q = t.w.root.path().join("keys").join("dave-q.key");
        let q = q.display().to_string();
        driver::murk(
            t.m("dave"),
            &["circle", "migrate", "--to-key", &q, "--replace", "--yes"],
        )
        .need("dave hands over to Q on c")?;
        t.w.commit("dave", "dave hands over to Q")?;
        driver::murk(
            t.m("dave"),
            &["circle", "migrate", "--finish", "--to-key", &q, "--yes"],
        )
        .need("dave makes move C")?;
        t.w.commit("dave", "move C")?;
        t.w.git("dave", &["push", "-q", "origin", "c"])?;
        t.checkout("carol", "c")?;
        let before = t.files("carol");
        p.reached();
        let review = driver::trust_interactive(t.m("carol"), false);
        p.target(
            review.refused() && review.says("dave"),
            format!(
                "the review of move C refuses dave's key Q: {}",
                review.summary()
            ),
        );
        p.target(t.files("carol") == before, "the review records nothing");
        Ok(())
    });
}

/// The handover record of `m`'s machine for vault id `id`.
fn handover_record(m: &Machine, id: &str) -> Option<serde_json::Value> {
    let path = driver::pin_dir(m).join(format!("pq-{id}.handovers"));
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// T3 (M3, The record is serialized and fails closed): carol's two clones
/// share her machine. At once, one records bob's replacement statement and
/// the other the deliberate re-add of dave; the handover record keeps both.
#[test]
fn row_pq_m3_race() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-M3-race", "needs test-hooks");
        return;
    }
    check("PQ-M3-race", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        t.w.clone_on("carol", "carol2")?;
        t.accept("carol2")?;
        let id = t
            .vault("carol")?
            .vault_id()
            .map(|i| vault4::to_hex(&i))
            .ok_or("the 3.x vault id is 32 hex characters")?;
        t.settle("bob")?;
        let bob = t.hand_over_and_push("bob");
        p.require(bob.ok, format!("bob hands over: {}", bob.summary()))?;
        t.settle("alice")?;
        driver::murk(t.m("alice"), &["circle", "revoke", "dave"]).need("alice revokes dave")?;
        t.w.commit_push("alice", "revoke dave")?;
        t.settle("carol")?;
        t.settle("carol2")?;
        let base = t.w.head("alice")?;
        // x: bob replaces his statement. y: alice re-adds dave.
        t.settle("bob")?;
        t.w.git("bob", &["checkout", "-q", "-B", "x"])?;
        let second = t.w.root.path().join("keys").join("bob-second.key");
        let second = second.display().to_string();
        let replaced = driver::murk(
            t.m("bob"),
            &[
                "circle",
                "migrate",
                "--to-key",
                &second,
                "--replace",
                "--yes",
            ],
        );
        p.require(
            replaced.ok,
            format!("bob replaces his statement on x: {}", replaced.summary()),
        )?;
        t.w.commit("bob", "replace")?;
        t.w.git("bob", &["push", "-q", "origin", "x"])?;
        let replaced_at = t.vault("bob")?.generation();
        t.w.git("alice", &["checkout", "-q", "-B", "y", &base])?;
        let daves = t.legacy["dave"].pubkey.clone();
        driver::murk(
            t.m("alice"),
            &["circle", "authorize", &daves, "--name", "dave"],
        )
        .need("alice re-adds dave on y")?;
        t.w.commit("alice", "re-add dave")?;
        t.w.git("alice", &["push", "-q", "origin", "y"])?;
        let readded_at = t.vault("alice")?.generation();
        // Each clone takes its branch as the next state of its `main`, so
        // carol's load and carol2's `murk trust --re-add` both record as
        // current (a load of a branch never accepted here records nothing).
        for (clone, branch) in [("carol", "x"), ("carol2", "y")] {
            t.w.fetch(clone)?;
            t.w.git(
                clone,
                &["checkout", "-q", "-B", "main", &format!("origin/{branch}")],
            )?;
        }
        p.reached();
        // carol's recording stops after it read the handover record and
        // before it writes it (`MURK_TEST_PAUSE_HANDOVER_RECORD`, a
        // test-hooks point), holding its locks, while carol2 records. Under
        // the vault id lock carol2 waits for carol; without it, carol2
        // writes first and carol's write, from her earlier read, drops
        // carol2's re-add.
        let pause = tempfile::tempdir().map_err(|e| e.to_string())?;
        let dir = pause.path().display().to_string();
        let (c1, c2) = (t.m("carol").clone(), t.m("carol2").clone());
        let one = std::thread::spawn(move || {
            driver::murk_env(
                &c1,
                &["export", "--json"],
                &[("MURK_TEST_PAUSE_HANDOVER_RECORD", dir.as_str())],
            )
        });
        let paused = pause.path().join("paused");
        for _ in 0..3000 {
            if paused.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        p.target(
            paused.exists(),
            "carol's recording reaches its handover record write",
        );
        let two =
            std::thread::spawn(move || driver::murk(&c2, &["trust", "--re-add", &daves, "--yes"]));
        for _ in 0..300 {
            if two.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::fs::write(pause.path().join("resume"), b"").map_err(|e| e.to_string())?;
        let (one, two) = (
            one.join().map_err(|_| "a thread panicked")?,
            two.join().map_err(|_| "a thread panicked")?,
        );
        p.target(one.ok, format!("carol loads x: {}", one.summary()));
        p.target(
            two.ok,
            format!("carol2 re-adds dave from y: {}", two.summary()),
        );
        let record = handover_record(t.m("carol"), &id);
        let bobs = t.legacy["bob"].pubkey.clone();
        let dave_key = t.legacy["dave"].pubkey.clone();
        let has = |who: &str, field: &str, g: u64| {
            record.as_ref().is_some_and(|r| {
                r["keys"][who][field].as_array().is_some_and(|a| {
                    a.iter()
                        .any(|e| e.as_u64() == Some(g) || e["generation"].as_u64() == Some(g))
                })
            })
        };
        p.target(
            has(&bobs, "statements", replaced_at),
            "the handover record keeps bob's replacement",
        );
        p.target(has(&dave_key, "readded", readded_at), "and dave's re-add");
        Ok(())
    });
}

/// T3 (M3, The record is serialized and fails closed): carol's handover
/// record cannot be written while her machine accepts bob's replacement
/// statement. The 3.x load still succeeds and moves the pin. With the
/// record back as it was, a switch that carries bob's superseded statement
/// is refused on carol's machine as not covered, naming `--replace`.
#[test]
fn row_pq_m3_gap() {
    check("PQ-M3-gap", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        let id = t
            .vault("carol")?
            .vault_id()
            .map(|i| vault4::to_hex(&i))
            .ok_or("the 3.x vault id is 32 hex characters")?;
        p.reached();
        if !t.prepare(p, &["alice", "bob", "carol", "dave"]) {
            return Ok(());
        }
        // alice keeps the state with bob's first statement and pulls no more.
        t.w.pull("alice")?;
        t.w.git("alice", &["push", "-q", "origin", "HEAD:old"])?;
        t.settle("carol")?;
        let record = driver::pin_dir(t.m("carol")).join(format!("pq-{id}.handovers"));
        let saved = std::fs::read(&record);
        p.target(saved.is_ok(), "carol's machine holds a handover record");
        let Ok(saved) = saved else {
            return Ok(());
        };
        // The record cannot be replaced: a directory stands at its name.
        std::fs::remove_file(&record).map_err(|e| e.to_string())?;
        std::fs::create_dir(&record).map_err(|e| e.to_string())?;
        t.w.pull("bob")?;
        let second = t.w.root.path().join("keys").join("bob-second.key");
        let second = second.display().to_string();
        let replaced = driver::murk(
            t.m("bob"),
            &[
                "circle",
                "migrate",
                "--to-key",
                &second,
                "--replace",
                "--yes",
            ],
        );
        p.target(
            replaced.ok,
            format!("bob replaces his statement: {}", replaced.summary()),
        );
        t.w.commit_push("bob", "replace")?;
        t.w.pull("carol")?;
        let loaded = driver::load(t.m("carol"));
        p.target(
            loaded.ok,
            format!(
                "the 3.x load succeeds although the record cannot be written: {}",
                loaded.summary()
            ),
        );
        std::fs::remove_dir(&record).map_err(|e| e.to_string())?;
        std::fs::write(&record, &saved).map_err(|e| e.to_string())?;
        t.w.git("alice", &["checkout", "-q", "-B", "old", "origin/old"])?;
        let stale = t.finish("alice", &[]);
        p.target(
            stale.ok,
            format!("alice switches `old`: {}", stale.summary()),
        );
        if !stale.ok {
            return Ok(());
        }
        t.w.commit("alice", "switch old")?;
        t.w.git("alice", &["push", "-q", "-f", "origin", "old"])?;
        t.use_pq("carol");
        let (ran, same) = t.judge("carol", "old")?;
        p.target(
            ran.refused() && ran.says("does not cover") && ran.says("--replace"),
            format!(
                "carol's machine refuses the statement its record cannot decide: {}",
                ran.summary()
            ),
        );
        p.target(same, "the refusal records nothing");
        Ok(())
    });
}

/// One arm of PQ-M3-gap-sticky. carol's handover record cannot be written
/// while her machine records bob's replacement statement: with
/// `branch_only`, on a branch below the highest mark (a recording that moves
/// only that branch's mark), else on main. With the record back as it was,
/// her next successful recording is of another branch whose vault carries
/// no `migration`. alice's switch carrying bob's superseded statement is
/// still refused on carol's machine, naming `--replace`; after bob hands
/// over again with `--replace`, carol's own switch runs.
fn gap_sticky_arm(p: &mut Probe, branch_only: bool) -> Result<(), String> {
    let arm = if branch_only { "branch" } else { "main" };
    let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
    let id = t
        .vault("carol")?
        .vault_id()
        .map(|i| vault4::to_hex(&i))
        .ok_or("the 3.x vault id is 32 hex characters")?;
    let before_move = t.w.head("dave")?;
    p.reached();
    if !t.prepare(p, &["alice", "bob", "carol", "dave"]) {
        return Ok(());
    }
    t.w.pull("alice")?;
    t.w.git("alice", &["push", "-q", "origin", "HEAD:old"])?;
    t.settle("carol")?;
    if branch_only {
        // carol gives branch r a mark now, so that bob's replacement on r
        // later moves only r's mark. bob's save on r is a revision carol has
        // not seen; then main moves on above both.
        t.w.pull("bob")?;
        t.w.git("bob", &["checkout", "-q", "-B", "r", "HEAD~1"])?;
        driver::add(t.m("bob"), "ON_R", "r", None).need("bob saves on r")?;
        t.w.commit("bob", "save on r")?;
        t.w.git("bob", &["push", "-q", "origin", "r"])?;
        t.checkout("carol", "r")?;
        // Neither a load nor `murk trust` of a vault that loads gives a 3.x
        // branch its first mark (history never does, and `murk trust`
        // leaves such a vault as it is); carol's own save on r does.
        driver::add(t.m("carol"), "ON_R_CAROL", "r", None).need("carol saves on r")?;
        t.w.commit("carol", "carol saves on r")?;
        t.w.git("carol", &["push", "-q", "origin", "r"])?;
        let marks = driver::pin_json(t.m("carol")).ok_or("carol has a 3.x pin")?;
        p.require(
            marks["branches"].get("r").is_some(),
            format!(
                "{arm}: carol's pin holds a mark for r: {}",
                marks["branches"]
            ),
        )?;
        t.w.git("carol", &["checkout", "-q", "main"])?;
        t.w.pull("alice")?;
        for k in ["MAIN_ONE", "MAIN_TWO", "MAIN_THREE", "MAIN_FOUR"] {
            driver::add(t.m("alice"), k, "m", None).need("alice saves on main")?;
        }
        t.w.commit_push("alice", "main moves on")?;
        t.settle("carol")?;
    }
    let record = driver::pin_dir(t.m("carol")).join(format!("pq-{id}.handovers"));
    let saved = std::fs::read(&record);
    p.target(
        saved.is_ok(),
        format!("{arm}: carol's machine holds a handover record"),
    );
    let Ok(saved) = saved else {
        return Ok(());
    };
    std::fs::remove_file(&record).map_err(|e| e.to_string())?;
    std::fs::create_dir(&record).map_err(|e| e.to_string())?;
    if branch_only {
        t.w.fetch("bob")?;
        t.w.git("bob", &["merge", "-q", "--ff-only", "origin/r"])?;
    } else {
        t.w.pull("bob")?;
    }
    let second = t.w.root.path().join("keys").join("bob-second.key");
    let second = second.display().to_string();
    let replaced = driver::murk(
        t.m("bob"),
        &[
            "circle",
            "migrate",
            "--to-key",
            &second,
            "--replace",
            "--yes",
        ],
    );
    p.target(
        replaced.ok,
        format!("{arm}: bob replaces his statement: {}", replaced.summary()),
    );
    t.w.commit("bob", "replace")?;
    if branch_only {
        t.w.git("bob", &["push", "-q", "origin", "r"])?;
        t.checkout("carol", "r")?;
        let marked = driver::load(t.m("carol"));
        p.target(
            marked.ok,
            format!(
                "{arm}: carol records r below the highest mark: {}",
                marked.summary()
            ),
        );
        t.w.git("carol", &["checkout", "-q", "main"])?;
    } else {
        t.w.push("bob")?;
        t.w.pull("carol")?;
        let loaded = driver::load(t.m("carol"));
        p.target(
            loaded.ok,
            format!(
                "{arm}: carol's load succeeds although the record cannot be written: {}",
                loaded.summary()
            ),
        );
    }
    std::fs::remove_dir(&record).map_err(|e| e.to_string())?;
    std::fs::write(&record, &saved).map_err(|e| e.to_string())?;
    // A successful recording that does not see bob's replacement: dave's
    // save on a branch from before the move, which carries no `migration`.
    t.w.git("dave", &["checkout", "-q", "-B", "side", &before_move])?;
    driver::add(t.m("dave"), "SIDE", "s", None).need("dave saves on side")?;
    t.w.commit("dave", "side")?;
    t.w.git("dave", &["push", "-q", "origin", "side"])?;
    t.w.git("dave", &["checkout", "-q", "main"])?;
    t.checkout("carol", "side")?;
    t.accept("carol")?;
    t.w.git("carol", &["checkout", "-q", "main"])?;
    t.w.git("alice", &["checkout", "-q", "-B", "old", "origin/old"])?;
    let stale = t.finish("alice", &[]);
    p.target(
        stale.ok,
        format!("{arm}: alice switches `old`: {}", stale.summary()),
    );
    if !stale.ok {
        return Ok(());
    }
    t.w.commit("alice", "switch old")?;
    t.w.git("alice", &["push", "-q", "-f", "origin", "old"])?;
    t.use_pq("carol");
    let (ran, same) = t.judge("carol", "old")?;
    p.target(
        ran.refused() && ran.says("does not cover") && ran.says("--replace"),
        format!(
            "{arm}: after an intervening recording carol's machine still refuses bob's superseded statement: {}",
            ran.summary()
        ),
    );
    p.target(same, format!("{arm}: the refusal records nothing"));
    // bob hands over again on main; carol, with her legacy key, switches.
    t.w.git("bob", &["checkout", "-q", "main"])?;
    t.w.pull("bob")?;
    let third = t.w.root.path().join("keys").join("bob-third.key");
    let third = third.display().to_string();
    let fresh = driver::murk(
        t.m("bob"),
        &[
            "circle",
            "migrate",
            "--to-key",
            &third,
            "--replace",
            "--yes",
        ],
    );
    p.target(
        fresh.ok,
        format!("{arm}: bob hands over again: {}", fresh.summary()),
    );
    t.w.commit_push("bob", "fresh handover")?;
    let mut carol = t.m("carol").clone();
    carol.key_file = legacy_path(&t.w, "carol");
    t.w.adopt("carol", carol);
    t.moved.remove("carol");
    t.w.git("carol", &["checkout", "-q", "main"])?;
    t.settle("carol")?;
    // M3, A gap stays: bob's fresh handover clears the gap for his key
    // alone; it "stays for every other key", whose statements carol's
    // machine could not see superseded while it recorded nothing.
    let before = t.files("carol");
    let bytes = t.m("carol").vault();
    let partial = t.finish("carol", &[]);
    let others = ["alice", "carol", "dave"];
    p.target(
        partial.refused()
            && others
                .iter()
                .all(|n| partial.says(&format!("{n} (recipient")))
            && !partial.says("bob (recipient")
            && partial.says("--replace"),
        format!(
            "{arm}: after bob's fresh handover alone carol's switch is still refused, naming alice, carol and dave and not bob: {}",
            partial.summary()
        ),
    );
    p.target(
        t.files("carol") == before && t.m("carol").vault() == bytes,
        format!("{arm}: that refusal records nothing and leaves the vault as it was"),
    );
    // Each of the others hands over again with `--replace`. alice's machine
    // recorded the move when she switched `old`, so it no longer loads the
    // 3.x vault: she hands over from a second machine with her legacy key.
    legacy_machine_as(&mut t.w, "alice2", "alice")?;
    for name in others {
        let (machine, file) = if name == "alice" {
            ("alice2", t.pq_file("alice"))
        } else {
            t.w.git(name, &["checkout", "-q", "main"])?;
            (name, t.pq_file(name))
        };
        t.settle(machine)?;
        let file = file.display().to_string();
        let again = driver::murk(
            t.m(machine),
            &["circle", "migrate", "--to-key", &file, "--replace", "--yes"],
        );
        p.target(
            again.ok,
            format!("{arm}: {name} hands over again: {}", again.summary()),
        );
        if !again.ok {
            return Ok(());
        }
        t.w.commit_push(machine, &format!("{name} hands over again"))?;
    }
    t.settle("carol")?;
    let done = t.finish("carol", &[]);
    p.target(
        done.ok,
        format!(
            "{arm}: once every member whose statement the gap covered handed over again, carol's switch runs: {}",
            done.summary()
        ),
    );
    Ok(())
}

/// T3 (M3, A gap stays): a gap in carol's handover record is not erased by
/// her next successful recording. Two arms: the missed recording is a load
/// on main, or a recording that moves only a branch's mark.
#[test]
fn row_pq_m3_gap_sticky() {
    check("PQ-M3-gap-sticky", |p| {
        for branch_only in [false, true] {
            gap_sticky_arm(p, branch_only)?;
        }
        Ok(())
    });
}

// ── The handover stage ──
//
// `murk circle migrate --to-key FILE` and `--status`, and the handover
// record, before any switch exists. Each row reaches its decisive step
// without `--finish`.

impl Team {
    /// `murk circle migrate --status` on `name`'s machine. Writes nothing.
    fn status(&self, name: &str) -> Ran {
        self.murk(name, &["circle", "migrate", "--status"])
    }

    /// `name` accepts what the remote holds, then hands over and pushes.
    fn settle_and_hand_over(&self, name: &str) -> Ran {
        if let Err(e) = self.settle(name) {
            return failed(e);
        }
        self.hand_over_and_push(name)
    }
}

/// The `--status` line of the member named `name`.
fn status_line(ran: &Ran, name: &str) -> String {
    let needle = format!(" {name} (");
    ran.stdout
        .lines()
        .find(|l| l.contains(&needle))
        .unwrap_or_default()
        .to_string()
}

/// A stored handover: (statement, old_sig, new_sig) bytes.
type Signed = (Vec<u8>, Vec<u8>, Vec<u8>);

/// The `migration.handovers` of the 3.x vault checked out on `m`, read with
/// `legacy`'s key: legacy recipient → (statement, old_sig, new_sig).
fn meta_handovers(m: &Machine, legacy: &Legacy) -> Result<BTreeMap<String, Signed>, String> {
    let vault: murk_cli::types::Vault =
        serde_json::from_slice(&m.vault()).map_err(|e| format!("the 3.x vault: {e}"))?;
    let id = murk_cli::crypto::parse_identity(&legacy.secret).map_err(|e| e.to_string())?;
    let meta = murk_cli::decrypt_meta(&vault, &id)?.ok_or("the 3.x vault has a meta")?;
    let b = |s: &str| vault4::unb64(s).unwrap_or_default();
    Ok(meta
        .migration
        .map(|m| m.handovers)
        .unwrap_or_default()
        .into_iter()
        .map(|(k, h)| (k, (b(&h.statement), b(&h.old_sig), b(&h.new_sig))))
        .collect())
}

/// Row PQ-HO-kinds (M1): `murk circle migrate` refuses a 2.x vault and a
/// 3.x vault with no vault id a post-quantum vault can keep, naming why, and
/// `murk init --pq --from-copy` refuses a 3.x vault naming `murk circle
/// migrate`. Each refusal leaves the files as they were.
#[test]
fn row_pq_ho_kinds() {
    check("PQ-HO-kinds", |p| {
        let t = Team::new(&["alice", "bob"])?;
        let dir = t.m("bob").dir.clone();
        let mut json: serde_json::Value =
            serde_json::from_slice(&t.m("bob").vault()).map_err(|e| e.to_string())?;
        let mut older = json.clone();
        older["version"] = serde_json::Value::from("2.0");
        std::fs::write(dir.join("older.murk"), older.to_string()).map_err(|e| e.to_string())?;
        json.as_object_mut()
            .ok_or("the vault is an object")?
            .remove("vault_id");
        std::fs::write(dir.join("noid.murk"), json.to_string()).map_err(|e| e.to_string())?;
        let bytes = t.m("bob").vault();
        let file = t.pq_file("bob").display().to_string();
        let migrate = |vault: &str| {
            driver::murk(
                t.m("bob"),
                &[
                    "circle", "migrate", "--to-key", &file, "--yes", "--vault", vault,
                ],
            )
        };
        p.reached();
        let ran = migrate("older.murk");
        p.target(
            ran.refused() && ran.says("format 2.x vault"),
            format!("a 2.x vault is refused: {}", ran.summary()),
        );
        let ran = migrate("noid.murk");
        p.target(
            ran.refused() && ran.says("no vault id that a post-quantum vault can keep"),
            format!("a 3.x vault with no vault id is refused: {}", ran.summary()),
        );
        let copy = driver::murk(t.m("bob"), &["init", "--pq", "--from-copy"]);
        p.target(
            copy.refused() && copy.says("is a 3.x vault") && copy.says("murk circle migrate"),
            format!("--from-copy refuses a 3.x vault: {}", copy.summary()),
        );
        p.target(
            t.m("bob").vault() == bytes,
            "the refusals leave the vault byte for byte",
        );
        Ok(())
    });
}

/// Row PQ-HO-agent (M2): `murk circle migrate` in agent context is refused
/// and writes nothing, neither the vault, the key file nor a trust record;
/// without a terminal it needs `--yes`.
#[test]
fn row_pq_ho_agent() {
    check("PQ-HO-agent", |p| {
        let t = Team::new(&["alice", "bob"])?;
        let bytes = t.m("alice").vault();
        let files = t.files("alice");
        let fresh = t.w.root.path().join("keys").join("alice-new.key");
        let file = fresh.display().to_string();
        p.reached();
        let agent = driver::murk_env(
            t.m("alice"),
            &["circle", "migrate", "--to-key", &file, "--yes"],
            &[("MURK_AGENT", "1")],
        );
        p.target(
            agent.refused() && agent.says("binds your identity to a new key"),
            format!("agent context is refused: {}", agent.summary()),
        );
        p.target(
            t.m("alice").vault() == bytes && !fresh.exists() && t.files("alice") == files,
            "the refusal writes nothing",
        );
        let no_yes = driver::murk(t.m("alice"), &["circle", "migrate", "--to-key", &file]);
        p.target(
            no_yes.refused() && no_yes.says("needs --yes") && t.m("alice").vault() == bytes,
            format!("without a terminal it needs --yes: {}", no_yes.summary()),
        );
        Ok(())
    });
}

/// Row PQ-HO-idempotent (M2): any member starts; run again with nothing to
/// do, `murk circle migrate` says so and writes nothing; the other member
/// still loads the 3.x vault, is told how many members handed over, and
/// gets no post-quantum trust file.
#[test]
fn row_pq_ho_idempotent() {
    check("PQ-HO-idempotent", |p| {
        let t = Team::new(&["alice", "bob"])?;
        let started = t.hand_over_and_push("alice");
        p.require(
            started.ok,
            format!("alice starts the move: {}", started.summary()),
        )?;
        let after = t.m("alice").vault();
        let files = t.files("alice");
        p.reached();
        let again = t.hand_over("alice");
        p.target(
            again.ok && again.says("nothing to do"),
            format!(
                "a second run says there is nothing to do: {}",
                again.summary()
            ),
        );
        p.target(
            t.m("alice").vault() == after && t.files("alice") == files,
            "a second run writes nothing",
        );
        t.w.pull("bob")?;
        let seen = driver::load(t.m("bob"));
        p.target(
            seen.ok && seen.says("1 of 2 members have handed over"),
            format!(
                "bob loads the 3.x vault and is told of the move: {}",
                seen.summary()
            ),
        );
        p.target(
            !t.has_pq_records("bob"),
            "bob's machine gets no post-quantum trust file",
        );
        Ok(())
    });
}

/// Row PQ-HO-replace (M3): the statements in the 3.x meta follow the M3
/// encoding and verify under both keys, the legacy one being the member's
/// registered verifying key; one post-quantum key takes over one legacy
/// key; a member replaces their own statement only with `--replace`, and
/// carol's machine then counts the replacement.
#[test]
fn row_pq_ho_replace() {
    check("PQ-HO-replace", |p| {
        let t = Team::new(&["alice", "bob", "carol"])?;
        let first = t.hand_over_and_push("alice");
        p.require(first.ok, format!("alice hands over: {}", first.summary()))?;
        t.settle("bob")?;
        let before = t.m("bob").vault();
        let alices = t.pq_file("alice").display().to_string();
        p.reached();
        let taken = driver::murk(
            t.m("bob"),
            &["circle", "migrate", "--to-key", &alices, "--yes"],
        );
        p.target(
            taken.refused()
                && taken.says("already alice's post-quantum key")
                && t.m("bob").vault() == before,
            format!(
                "bob cannot hand over to alice's new key: {}",
                taken.summary()
            ),
        );
        let bob = t.settle_and_hand_over("bob");
        p.target(bob.ok, format!("bob hands over: {}", bob.summary()));
        let second = t.w.root.path().join("keys").join("bob-second.key");
        let second = second.display().to_string();
        let before = t.m("bob").vault();
        let plain = driver::murk(
            t.m("bob"),
            &["circle", "migrate", "--to-key", &second, "--yes"],
        );
        p.target(
            plain.refused() && plain.says("--replace") && t.m("bob").vault() == before,
            format!(
                "a second handover to another key needs --replace: {}",
                plain.summary()
            ),
        );
        let replaced = driver::murk(
            t.m("bob"),
            &[
                "circle",
                "migrate",
                "--to-key",
                &second,
                "--replace",
                "--yes",
            ],
        );
        p.target(
            replaced.ok,
            format!(
                "with --replace bob hands over again: {}",
                replaced.summary()
            ),
        );
        t.w.commit_push("bob", "bob replaces his handover")?;
        t.settle("carol")?;
        let list = meta_handovers(t.m("carol"), &t.legacy["carol"])?;
        p.target(
            list.len() == 2,
            format!(
                "the meta holds one statement per legacy key, 2 in all, not {}",
                list.len()
            ),
        );
        let id = t
            .vault("carol")?
            .vault_id()
            .ok_or("the vault id is 32 hex")?;
        for who in ["alice", "bob"] {
            let key = &t.legacy[who];
            let Some((statement, old_sig, new_sig)) = list.get(&key.pubkey) else {
                p.target(false, format!("the meta holds {who}'s statement"));
                continue;
            };
            let Some(s) = parse_statement(statement) else {
                p.target(
                    false,
                    format!("{who}'s statement parses by the encoding of M3"),
                );
                continue;
            };
            p.target(
                s.vault_id == id
                    && s.scheme == "ed25519-mldsa44.v1"
                    && s.old_recipient == key.pubkey
                    && Some(vault4::b64(&s.old_vk)) == key.verifying_key_b64(),
                format!("{who}'s statement names the vault, the scheme and their legacy key"),
            );
            p.target(
                keys::verify(&s.new_vk, HANDOVER, statement, new_sig)
                    && murk_cli::signing::verify(
                        &vault4::b64(&s.old_vk),
                        &vault4::b64(old_sig),
                        statement,
                    ),
                format!("both of {who}'s keys signed the statement"),
            );
        }
        let bobs = list
            .get(&t.legacy["bob"].pubkey)
            .and_then(|(s, _, _)| parse_statement(s));
        let second_key =
            std::fs::read_to_string(t.w.root.path().join("keys").join("bob-second.key"))
                .ok()
                .and_then(|text| keys::Member::from_identity("bob", &text));
        p.target(
            bobs.zip(second_key)
                .is_some_and(|(s, k)| s.new_recipient == k.recipient_str()),
            "bob's statement now names the key in bob-second.key",
        );
        let status = t.status("carol");
        p.target(
            status_line(&status, "bob").contains("handed over at generation"),
            format!(
                "carol's machine counts bob's replacement: {}",
                status_line(&status, "bob")
            ),
        );
        Ok(())
    });
}

/// Row PQ-HO-record-fails (M3, The record is serialized and fails closed):
/// while carol's handover record cannot be written, her 3.x load, her own
/// save and `murk trust` all succeed and move her pin, and the record's
/// place is left as it was.
#[test]
fn row_pq_ho_record_fails() {
    check("PQ-HO-record-fails", |p| {
        let t = Team::new(&["alice", "bob", "carol"])?;
        let id = t
            .vault("carol")?
            .vault_id()
            .map(|i| vault4::to_hex(&i))
            .ok_or("the 3.x vault id is 32 hex characters")?;
        let record = driver::pin_dir(t.m("carol")).join(format!("pq-{id}.handovers"));
        p.require(record.is_file(), "carol's machine holds a handover record")?;
        std::fs::remove_file(&record).map_err(|e| e.to_string())?;
        std::fs::create_dir(&record).map_err(|e| e.to_string())?;
        let bob = t.settle_and_hand_over("bob");
        p.require(bob.ok, format!("bob hands over: {}", bob.summary()))?;
        let pins = |t: &Team| {
            t.files("carol")
                .into_iter()
                .filter(|(k, _)| !k.starts_with("pq-"))
                .collect::<BTreeMap<_, _>>()
        };
        p.reached();
        let before = pins(&t);
        t.w.pull("carol")?;
        let loaded = driver::load(t.m("carol"));
        p.target(
            loaded.ok && loaded.says("handover record"),
            format!("carol's load succeeds and warns: {}", loaded.summary()),
        );
        p.target(pins(&t) != before, "the load moves carol's pin");
        let before = pins(&t);
        let saved = driver::add(t.m("carol"), "AFTER", "v", None);
        p.target(
            saved.ok,
            format!("carol's own save succeeds: {}", saved.summary()),
        );
        p.target(pins(&t) != before, "the save moves carol's pin");
        let trusted = driver::murk(t.m("carol"), &["trust", "--yes"]);
        p.target(
            trusted.ok,
            format!("murk trust succeeds: {}", trusted.summary()),
        );
        p.target(record.is_dir(), "the record's place is left as it was");
        Ok(())
    });
}

/// Row PQ-HO-lock-fails (M3, The record is serialized and fails closed):
/// with no move under way, carol's `pq-<id>.lock` will not open (a
/// directory in its place; on Unix also a file of mode 000). Her 3.x
/// save and load still succeed under the pin lock, warn that the handover
/// record is not updated, and move her pin; the record, which is written
/// only under the id lock, is left byte for byte.
#[test]
fn row_pq_ho_lock_fails() {
    lock_fails("PQ-HO-lock-fails");
}

/// Row PQ-HO-lock-fails:record, the same scenario: the handover record is
/// never written without the id lock.
#[test]
fn row_pq_ho_lock_fails_record() {
    lock_fails("PQ-HO-lock-fails:record");
}

/// The scenario of rows PQ-HO-lock-fails and PQ-HO-lock-fails:record.
fn lock_fails(row: &str) {
    check(row, |p| {
        let t = Team::new(&["alice", "bob", "carol"])?;
        let id = t
            .vault("carol")?
            .vault_id()
            .map(|i| vault4::to_hex(&i))
            .ok_or("the 3.x vault id is 32 hex characters")?;
        let dir = driver::pin_dir(t.m("carol"));
        let record = dir.join(format!("pq-{id}.handovers"));
        let lock = dir.join(format!("pq-{id}.lock"));
        p.require(record.is_file(), "carol's machine holds a handover record")?;
        let pins = |t: &Team| {
            t.files("carol")
                .into_iter()
                .filter(|(k, _)| !k.starts_with("pq-"))
                .collect::<BTreeMap<_, _>>()
        };
        type BreakLock<'a> = Box<dyn Fn() -> Result<(), String> + 'a>;
        let mut arms: Vec<(&str, BreakLock)> = vec![(
            "a directory",
            Box::new(|| {
                let _ = std::fs::remove_file(&lock);
                std::fs::create_dir(&lock).map_err(|e| e.to_string())
            }),
        )];
        #[cfg(unix)]
        arms.push((
            "mode 000",
            Box::new(|| {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::remove_dir(&lock);
                std::fs::write(&lock, b"").map_err(|e| e.to_string())?;
                std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000))
                    .map_err(|e| e.to_string())
            }),
        ));
        #[cfg(not(unix))]
        p.arm_not_applicable("mode 000", "file modes are Unix permissions");
        for (n, (arm, break_lock)) in arms.iter().enumerate() {
            break_lock()?;
            let opens = std::fs::OpenOptions::new().write(true).open(&lock).is_ok();
            if opens {
                // Root opens a mode-000 file: nothing to show here.
                p.arm_not_applicable(arm, "this user opens a mode-000 file");
                continue;
            }
            let record_bytes = std::fs::read(&record).map_err(|e| e.to_string())?;
            let before = pins(&t);
            p.reached();
            let saved = driver::add(t.m("carol"), &format!("K{n}"), "v", None);
            p.target(
                saved.ok && saved.says("handover record"),
                format!(
                    "with the id lock {arm}, carol's 3.x save succeeds and warns: {}",
                    saved.summary()
                ),
            );
            p.target(
                pins(&t) != before,
                format!("the save moves carol's pin ({arm})"),
            );
            let loaded = driver::load(t.m("carol"));
            p.target(
                loaded.ok,
                format!("carol's load succeeds ({arm}): {}", loaded.summary()),
            );
            p.target(
                std::fs::read(&record).ok() == Some(record_bytes),
                format!("the handover record is not written without the id lock ({arm})"),
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    });
}

/// Row PQ-HO-revoke (M3, A legacy key that cannot sign takes no part):
/// while a move is under way, a 3.x revoke names each private value it
/// deletes and, without a terminal, writes nothing unless `--yes`.
#[test]
fn row_pq_ho_revoke() {
    check("PQ-HO-revoke", |p| {
        let t = Team::new(&["alice", "bob"])?;
        // With no move under way, `--yes` is refused before any load, as
        // before the move existed: even with no key to load with.
        let files = t.files("alice");
        let early = driver::murk_env(
            t.m("alice"),
            &["circle", "revoke", "bob", "--yes"],
            &[("MURK_KEY_FILE", "/nonexistent/murk.key")],
        );
        p.require(
            early.refused()
                && early.says("are for post-quantum vaults")
                && t.files("alice") == files,
            format!(
                "revoke --yes with no move is refused before any load: {}",
                early.summary()
            ),
        )?;
        t.settle("bob")?;
        let mine = driver::add(t.m("bob"), "MINE", "bob's", Some("me"));
        p.require(
            mine.ok,
            format!("bob adds a private value: {}", mine.summary()),
        )?;
        t.w.commit_push("bob", "bob's private value")?;
        let started = t.settle_and_hand_over("alice");
        p.require(
            started.ok,
            format!("alice hands over: {}", started.summary()),
        )?;
        let before = t.m("alice").vault();
        p.reached();
        let asked = driver::murk(t.m("alice"), &["circle", "revoke", "bob"]);
        p.target(
            asked.refused() && asked.says("private values (MINE)") && asked.says("--yes"),
            format!(
                "the revoke names bob's private value and asks: {}",
                asked.summary()
            ),
        );
        p.target(t.m("alice").vault() == before, "the refusal writes nothing");
        let done = driver::murk(t.m("alice"), &["circle", "revoke", "bob", "--yes"]);
        p.target(
            done.ok,
            format!("with --yes the revoke runs: {}", done.summary()),
        );
        Ok(())
    });
}

/// `by`'s own code plants, in the vault checked out on `by`'s machine, a
/// statement for `victim`'s legacy key whose legacy verifying key is `by`'s
/// own and whose new key is a fresh post-quantum key, both signing it, and
/// re-signs the 3.x vault one generation on. Returns the planted new key.
fn plant_statement(t: &Team, by: &str, victim: &str) -> Result<String, String> {
    use murk_cli::{handover, pq, types};
    let path = t.m(by).dir.join(".murk");
    let mut vault = murk_cli::vault::read(&path).map_err(|e| e.to_string())?;
    let me = murk_cli::crypto::parse_identity(&t.legacy[by].secret).map_err(|e| e.to_string())?;
    let old = me.signing_key().ok_or("the planter can sign")?;
    let old_vk: [u8; 32] = vault4::unb64(&old.verifying_key())
        .and_then(|v| v.try_into().ok())
        .ok_or("a 32-byte legacy key")?;
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b =
            u8::from_str_radix(&vault.vault_id[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    vault.generation += 1;
    let seed = pq::MemberSeed::generate();
    let statement = handover::Statement {
        vault_id: id,
        old_recipient: t.legacy[victim].pubkey.clone(),
        old_vk,
        new_recipient: seed.recipient().to_string(),
        new_vk: seed.signing_key().verifying_key().to_bytes(),
        generation: vault.generation,
    }
    .encode();
    let stored = types::StoredHandover {
        new_sig: vault4::b64(
            &seed
                .signing_key()
                .sign(pq::SignatureContext::HANDOVER, &statement)
                .map_err(str::to_string)?,
        ),
        old_sig: old.sign(&statement),
        statement: vault4::b64(&statement),
    };
    let victim_key = t.legacy[victim].pubkey.clone();
    vault.sig = None;
    crate::common::forgery::rewrite_meta(&mut vault, &me, |meta| {
        meta.migration
            .get_or_insert_with(types::Migration::default)
            .handovers
            .insert(victim_key, stored);
    });
    murk_cli::vault::write(&path, &vault).map_err(|e| e.to_string())?;
    Ok(seed.recipient().to_string())
}

/// Row PQ-HO-proven (M3, M4 What a stager proves): mallory plants a
/// statement for alice signed by mallory's own legacy key. No machine counts
/// it as alice's handover, it never blocks alice's own handover without
/// `--replace`, and a planted statement that replaces alice's genuine one
/// counts nowhere either.
#[test]
fn row_pq_ho_proven() {
    check("PQ-HO-proven", |p| {
        let t = Team::new(&["alice", "bob", "mallory"])?;
        // mallory saves once, so the vault's registry holds her key.
        t.settle("mallory")?;
        driver::add(t.m("mallory"), "M0", "m", None).need("mallory saves")?;
        plant_statement(&t, "mallory", "alice")?;
        t.w.commit_push("mallory", "a planted handover")?;
        t.settle("alice")?;
        t.settle("bob")?;
        p.reached();
        for who in ["alice", "bob"] {
            let status = t.status(who);
            let line = status_line(&status, "alice");
            p.target(
                status.ok
                    && !line.contains("handed over at generation")
                    && line.contains("does not count"),
                format!("{who}'s machine does not count the planted statement: {line}"),
            );
            p.target(
                status.says("0 of 3 members have handed over"),
                format!("{who}'s machine counts no handover"),
            );
        }
        let own = t.hand_over_and_push("alice");
        p.target(
            own.ok,
            format!("alice hands over without --replace: {}", own.summary()),
        );
        t.settle("bob")?;
        let status = t.status("bob");
        p.target(
            status_line(&status, "alice").contains("handed over at generation"),
            format!(
                "bob's machine counts alice's own statement: {}",
                status_line(&status, "alice")
            ),
        );
        // mallory saves once, then plants again over alice's statement.
        t.settle("mallory")?;
        driver::add(t.m("mallory"), "M", "m", None).need("mallory saves")?;
        plant_statement(&t, "mallory", "alice")?;
        t.w.commit_push("mallory", "a second planted handover")?;
        t.settle("bob")?;
        t.settle("alice")?;
        for who in ["alice", "bob"] {
            let status = t.status(who);
            let line = status_line(&status, "alice");
            p.target(
                !line.contains("handed over at generation"),
                format!(
                    "{who}'s machine does not count the statement that replaced alice's: {line}"
                ),
            );
        }
        let again = t.hand_over_and_push("alice");
        p.target(
            again.ok,
            format!(
                "alice hands over again without --replace: {}",
                again.summary()
            ),
        );
        t.settle("bob")?;
        let status = t.status("bob");
        p.target(
            status_line(&status, "alice").contains("handed over at generation"),
            "bob's machine counts alice's statement again",
        );
        Ok(())
    });
}

// ── What a stager decides by is read after the states its publish checks ──

/// Row PQ-M4-stale-mid-run (M4, What a stager proves; Which 3.x records judge
/// a move): a stager wraps a group only to statements that are current when
/// it publishes. alice, bob and carol form a team; prod is {alice, carol}.
/// alice replaced her statement on branch `b2` after carol's machine accepted
/// her first one. While carol's stager is paused right after it judged (the
/// window a retry's confirmation prompt leaves open), carol's other clone, at
/// `b2`, records alice's newer statement. The stager's publish sees the
/// records change, it reads and judges them again, finds the statement stale,
/// wraps prod to no one and writes nothing.
#[test]
fn row_pq_m4_stale_mid_run() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-M4-stale-mid-run", "needs test-hooks");
        return;
    }
    check("PQ-M4-stale-mid-run", |p| {
        let t = Team::new(&["alice", "bob", "carol"])?;
        driver::murk(t.m("alice"), &["group", "create", "prod"]).need("create prod")?;
        driver::murk(t.m("alice"), &["group", "add", "prod", "--member", "carol"])
            .need("add carol to prod")?;
        driver::add(t.m("alice"), "P1", "one", Some("prod")).need("add P1")?;
        t.w.commit_push("alice", "prod")?;
        t.settle("bob")?;
        t.settle("carol")?;
        t.hand_over_and_push("alice").need("alice hands over")?;
        t.hand_over_and_push("carol").need("carol hands over")?;
        // alice replaces her statement on branch b2 only.
        t.settle("alice")?;
        t.w.git("alice", &["checkout", "-q", "-b", "b2"])?;
        let other = t.m("alice").home.join("other-pq.key").display().to_string();
        let replace = [
            "circle",
            "migrate",
            "--to-key",
            &other,
            "--replace",
            "--yes",
        ];
        driver::murk(t.m("alice"), &replace).need("alice replaces on b2")?;
        t.w.commit("alice", "replace")?;
        t.w.git("alice", &["push", "-q", "origin", "b2"])?;
        t.w.git("alice", &["checkout", "-q", "main"])?;
        // carol's second clone, at b2, is another place of her machine.
        t.w.pull("carol")?;
        t.w.fetch("carol")?;
        let at_b2 = t.m("carol").dir.with_file_name("carol-b2");
        let url = t.w.git("carol", &["remote", "get-url", "origin"])?;
        let clone = [
            "clone",
            "-q",
            "-b",
            "b2",
            &url,
            &at_b2.display().to_string(),
        ];
        t.w.git("carol", &clone)?;
        let mut side = t.m("carol").clone();
        side.dir = at_b2;

        // carol's stager, paused right after it judged.
        let before = t.m("carol").vault();
        let pause = tempfile::tempdir().map_err(|e| e.to_string())?;
        let (main, file) = (
            t.m("carol").clone(),
            t.pq_file("carol").display().to_string(),
        );
        let dir = pause.path().display().to_string();
        let stager = std::thread::spawn(move || {
            driver::murk_env(
                &main,
                &["circle", "migrate", "--to-key", &file, "--yes"],
                &[("MURK_TEST_PAUSE_AFTER_JUDGE", &dir)],
            )
        });
        for _ in 0..3000 {
            if pause.path().join("paused").exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        p.require(
            pause.path().join("paused").exists(),
            "the stager reaches its pause",
        )?;
        // carol's other place accepts b2, where alice's newer statement is.
        driver::murk(&side, &["trust", "--yes"]).need("carol trusts b2 at the other place")?;
        driver::load(&side).need("carol loads b2 at the other place")?;
        p.reached();
        std::fs::write(pause.path().join("resume"), b"").map_err(|e| e.to_string())?;
        let ran = stager
            .join()
            .map_err(|_| "the stager panicked".to_string())?;

        let said = format!("{}{}", ran.stdout, ran.stderr);
        p.target(
            !ran.says("staged group prod"),
            format!("carol never stages prod to a statement her machine knows is stale: {said}"),
        );
        p.target(
            t.m("carol").vault() == before,
            "the stager wrote nothing: prod holds no wrap to alice's superseded key",
        );
        // The publish saw the records change and sent the stager back; it
        // read and judged them again, and ended without staging.
        p.target(
            ran.ok && ran.says("Reading them again"),
            format!("the stager decides again and ends: {said}"),
        );
        Ok(())
    });
}

/// Row PQ-M4-private-cover (M4, What a decision rests on): a stager that
/// stages only private values decides by the same records as one that stages
/// a group (the handover record says which statements are current), so its
/// save publishes only while they are as it read them. alice changed her
/// private value MINE after she staged it; her next run stages only MINE.
/// While it is paused right after it judged, her machine's handover record
/// changes. The publish sees that, writes nothing, and the run reads the
/// records again and stages MINE in its second attempt.
#[test]
fn row_pq_m4_private_cover() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-M4-private-cover", "needs test-hooks");
        return;
    }
    check("PQ-M4-private-cover", |p| {
        let t = Team::new(&["alice"])?;
        driver::add(t.m("alice"), "MINE", "first", Some("me")).need("add MINE")?;
        t.w.commit_push("alice", "values")?;
        t.hand_over("alice").need("alice hands over")?;
        driver::add(t.m("alice"), "MINE", "second", Some("me")).need("alice changes MINE")?;
        let status = t.status("alice");
        p.require(
            !status.says("private values staged and current: MINE"),
            format!(
                "the staging of MINE is stale: {}{}",
                status.stdout, status.stderr
            ),
        )?;
        let id = t
            .vault("alice")?
            .vault_id()
            .map(|i| vault4::to_hex(&i))
            .ok_or("the 3.x vault id is 32 hex characters")?;
        let record = driver::pin_dir(t.m("alice")).join(format!("pq-{id}.handovers"));
        let bytes = std::fs::read(&record).map_err(|e| format!("alice's handover record: {e}"))?;

        // alice's stager, paused right after it judged.
        let pause = tempfile::tempdir().map_err(|e| e.to_string())?;
        let (main, file) = (
            t.m("alice").clone(),
            t.pq_file("alice").display().to_string(),
        );
        let dir = pause.path().display().to_string();
        let stager = std::thread::spawn(move || {
            driver::murk_env(
                &main,
                &["circle", "migrate", "--to-key", &file, "--yes"],
                &[("MURK_TEST_PAUSE_AFTER_JUDGE", &dir)],
            )
        });
        for _ in 0..3000 {
            if pause.path().join("paused").exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        p.require(
            pause.path().join("paused").exists(),
            "the stager reaches its pause",
        )?;
        // Another recording of the machine rewrites the handover record: the
        // same statements, other bytes.
        let mut other = bytes.clone();
        other.push(b'\n');
        std::fs::write(&record, &other).map_err(|e| e.to_string())?;
        p.reached();
        std::fs::write(pause.path().join("resume"), b"").map_err(|e| e.to_string())?;
        let ran = stager
            .join()
            .map_err(|_| "the stager panicked".to_string())?;

        let said = format!("{}{}", ran.stdout, ran.stderr);
        p.target(
            ran.ok && ran.says("Reading them again"),
            format!("the publish saw the record change and the stager read again: {said}"),
        );
        p.target(
            ran.says("staged private value MINE"),
            format!("the second attempt stages MINE: {said}"),
        );
        let status = t.status("alice");
        p.target(
            status.says("private values staged and current: MINE"),
            format!(
                "MINE is staged for its latest value: {}{}",
                status.stdout, status.stderr
            ),
        );
        Ok(())
    });
}

/// The `migration` of the 3.x vault checked out on `m`, read with `legacy`'s
/// key.
fn meta_migration(m: &Machine, legacy: &Legacy) -> Result<murk_cli::types::Migration, String> {
    let vault: murk_cli::types::Vault =
        serde_json::from_slice(&m.vault()).map_err(|e| format!("the 3.x vault: {e}"))?;
    let id = murk_cli::crypto::parse_identity(&legacy.secret).map_err(|e| e.to_string())?;
    let meta = murk_cli::decrypt_meta(&vault, &id)?.ok_or("the 3.x vault has a meta")?;
    meta.migration
        .ok_or_else(|| "the meta has no migration".into())
}

/// Row PQ-M4-replace-stale (M4, The members a staging names): a staging is
/// made for the statements it names, so `--replace` with the same key, a new
/// statement with the same pair, makes the stagings made for the old one
/// stale, a group's and a private value's. alice is the only member of her
/// team. After the same-key replace her group staging is dropped and named,
/// her private value is staged again for the new statement in the same save,
/// and the next run stages the group again.
#[test]
fn row_pq_m4_replace_stale() {
    check("PQ-M4-replace-stale", |p| {
        let t = Team::new(&["alice"])?;
        let owner = t.legacy["alice"].pubkey.clone();
        driver::murk(t.m("alice"), &["group", "create", "prod"]).need("create prod")?;
        driver::add(t.m("alice"), "P1", "one", Some("prod")).need("add P1")?;
        driver::add(t.m("alice"), "MINE", "secret", Some("me")).need("add MINE")?;
        t.w.commit_push("alice", "values")?;
        t.hand_over("alice").need("alice hands over")?;
        let staged = t.hand_over("alice").need("alice stages prod")?;
        let status = t.status("alice");
        p.require(
            staged.says("staged group prod")
                && status.says("group prod: staged by alice, current")
                && status.says("private values staged and current: MINE"),
            format!(
                "the stagings are current: {}{}",
                status.stdout, status.stderr
            ),
        )?;
        let first = meta_migration(t.m("alice"), &t.legacy["alice"])?;
        let pair = t.pq("alice").recipient_fp().to_string();
        p.require(status.says(&format!("recipient {pair}")), "alice's pair")?;

        p.reached();
        let replaced = t
            .hand_over_with("alice", &["--replace"])
            .need("alice replaces")?;
        let status = t.status("alice");
        let now = meta_migration(t.m("alice"), &t.legacy["alice"])?;
        let said = format!(
            "{}{}\n{}{}",
            replaced.stdout, replaced.stderr, status.stdout, status.stderr
        );
        p.target(
            status.says(&format!("recipient {pair}")),
            format!("the replacement names the same pair: {said}"),
        );
        p.target(
            !status.says("group prod: staged by alice, current")
                && !now.groups.contains_key("prod"),
            format!(
                "the staging of prod, made for the old statement, is no longer current: {said}"
            ),
        );
        p.target(
            replaced.says("group prod changed after it was staged"),
            format!("the save names the group staging it dropped: {said}"),
        );
        let mine = |m: &murk_cli::types::Migration| {
            m.private.get(&owner).and_then(|v| v.get("MINE")).cloned()
        };
        p.target(
            replaced.says("staged private value MINE")
                && mine(&now).is_some()
                && mine(&now) != mine(&first),
            format!("the private value is staged again, for the new statement: {said}"),
        );
        p.target(
            status.says("private values staged and current: MINE"),
            format!("the restaged private value is current: {said}"),
        );

        let again = t.hand_over("alice").need("alice stages prod again")?;
        p.target(
            again.says("staged group prod"),
            format!(
                "the next run stages prod again: {}{}",
                again.stdout, again.stderr
            ),
        );
        let status = t.status("alice");
        p.target(
            status.says("group prod: staged by alice, current"),
            format!("prod is current again: {}{}", status.stdout, status.stderr),
        );
        Ok(())
    });
}

// What `--finish` does with `--delete-groups` and `--drop-private`: no row.
#[path = "switch_options.rs"]
mod switch_options;

// What the judgement of a move refuses beyond the rows: no row of its own.
#[path = "switch_judgement.rs"]
mod switch_judgement;

// What a machine does with a move it records or recovers: no row of its own.
#[path = "recorded_moves.rs"]
mod recorded_moves;

// What `murk trust` shows and asks before it records a move.
#[path = "trust_reviews.rs"]
mod trust_reviews;

/// A member who left before the move (SPEC.md, M10): alice, bob and dave
/// share a 3.x vault with `ops` (alice and dave) and `prod` (alice and bob),
/// a shared value, a value in each group and a private value of alice's and
/// of dave's; bob saves last (`REV`). alice then revokes dave in 3.x, alice
/// and bob hand over, and alice switches. dave pulls the 4.0 vault and runs
/// `murk salvage` on `REV` with his legacy key, which no statement in
/// `migrated` hands over.
struct Left {
    t: Team,
    /// The full commit id of `REV`.
    rev: String,
}

/// The vault bytes, every file of the pin directory and git's state.
type Frozen = (Vec<u8>, BTreeMap<String, Vec<u8>>, String);

impl Left {
    fn new() -> Result<Self, String> {
        let t = Team::new(&["alice", "bob", "dave"])?;
        let alice = t.m("alice");
        for args in [
            &["group", "create", "ops"][..],
            &["group", "add", "ops", "--member", "dave"],
            &["group", "create", "prod"],
            &["group", "add", "prod", "--member", "bob"],
        ] {
            driver::murk(alice, args).need(&format!("alice: {args:?}"))?;
        }
        for (key, value, group) in [
            ("SHARED", "shared-1", None),
            ("OPS", "ops-1", Some("ops")),
            ("PROD", "prod-1", Some("prod")),
            ("MINE", "alice-mine", Some("me")),
        ] {
            driver::add(alice, key, value, group).need(&format!("alice adds {key}"))?;
        }
        t.w.commit_push("alice", "values")?;
        t.settle("dave")?;
        driver::add(t.m("dave"), "MINE", "dave-mine", Some("me")).need("dave adds MINE")?;
        t.w.commit_push("dave", "dave's own value")?;
        t.settle("bob")?;
        driver::add(t.m("bob"), "NOTE", "bob-note", None).need("bob adds NOTE")?;
        t.w.commit_push("bob", "bob's note")?;
        let rev = t.w.git("bob", &["rev-parse", "HEAD"])?.trim().to_string();
        t.settle("alice")?;
        driver::murk(t.m("alice"), &["circle", "revoke", "dave"]).need("alice revokes dave")?;
        t.w.commit_push("alice", "revoke dave")?;
        t.prepare_setup(&["alice", "bob"])?;
        t.switch_setup("alice")?;
        t.w.push("alice")?;
        t.w.pull("dave")?;
        t.w.pull("bob")?;
        Ok(Self { t, rev })
    }

    /// `murk salvage REV` on `who`'s machine at a terminal, with `ev`, as
    /// `--json` when `json`, with `env`.
    fn salvage(&self, who: &str, ev: &driver::Evidence, json: bool, env: &[(&str, &str)]) -> Ran {
        terminal::salvage_tty(
            self.t.m(who),
            &self.rev,
            ev,
            &self.rev[..12],
            json,
            None,
            env,
        )
    }

    /// What dave's machine holds that salvage must leave alone: the vault
    /// bytes, every file of the pin directory and git's state.
    fn frozen(&self) -> Result<Frozen, String> {
        let m = self.t.m("dave");
        let mut git = String::new();
        for args in [
            &["rev-parse", "HEAD"][..],
            &["status", "--porcelain"],
            &["count-objects", "-v"],
        ] {
            git.push_str(&self.t.w.git("dave", args)?);
        }
        Ok((m.vault(), super::rows_places::pins(m), git))
    }
}

/// SPEC.md, M10: `murk salvage REV` run with a legacy operator key that has
/// no statement in `migrated` "decrypts only what that key's own 3.x wraps
/// in REV open … and writes nothing", with its own checks of the current
/// vault: an integrity check that proves the file intact, not who signed it.
///
/// In the [`Left`] scene, dave's salvage of `REV` with `--unattributed`
/// shows the shared value, `OPS` and his own `MINE`, and nothing of `PROD` or
/// of alice's `MINE`; its review says his key is not a member and that the
/// current vault was checked for integrity only; it prints no replay command
/// and compares nothing with the current vault. With alice's legacy key as
/// `--retiring-key` it is refused and shows nothing. No run writes anything.
///
/// Mutant: decrypt with the `--retiring-key` file instead of the operator's
/// own legacy key.
#[test]
fn row_pq_t_salvage_left_key_wraps() {
    check("PQ-T-salvage:left-key-wraps", |p| {
        let s = Left::new()?;
        let before = s.frozen()?;
        let alices = legacy_path(&s.t.w, "alice").display().to_string();
        p.reached();
        let ran = s.salvage("dave", &driver::Evidence::Unattributed, false, &[]);
        p.note(format!("dave's salvage: {}", ran.summary()));
        p.target(
            ran.ok
                && ran.says("shared-1")
                && ran.says("ops-1")
                && ran.says("dave-mine")
                && ran.says("bob-note"),
            "dave's salvage with --unattributed shows the shared values, OPS and his own MINE",
        );
        p.target(
            !ran.says("prod-1") && !ran.says("alice-mine"),
            "it shows nothing of prod or of alice's private value: only dave's own 3.x wraps open",
        );
        p.target(
            ran.says("not a member of the post-quantum vault")
                && ran.says("proves the file is intact, not who signed it"),
            "the review says dave's key is not a member and that the current vault was checked for integrity only",
        );
        p.target(
            !ran.says("--salvaged-from") && ran.says("not compared"),
            "it prints no replay command and compares nothing with the current vault",
        );
        let retiring = s.salvage(
            "dave",
            &driver::Evidence::Unattributed,
            false,
            &[(RETIRING_VAR, &alices)],
        );
        p.target(
            retiring.refused() && !retiring.says("prod-1") && !retiring.says("alice-mine"),
            format!(
                "with alice's legacy key as --retiring-key it is refused and shows nothing: {}",
                retiring.summary()
            ),
        );
        p.target(
            s.frozen()? == before,
            "no run wrote anything: the vault, every file of the pin directory and git are as they were",
        );
        Ok(())
    });
}

/// SPEC.md, M10: the same salvage "attributes no signer through `migrated`,
/// shows every signer as salvage does with no verified pair": a pair cannot
/// attribute a 3.x signer, so only `--unattributed` shows values; and a
/// legacy key that a statement in `migrated` does hand over reads only as
/// the member it became, with `--retiring-key`.
///
/// In the [`Left`] scene `REV` is signed by bob, who handed over. dave's
/// salvage with no evidence, with bob's new pair as `--pair`, and with bob's
/// bundle as `--bundle` answered yes, are each refused and show nothing, the
/// first naming `--unattributed`. bob's salvage with his own legacy key and
/// `--unattributed` is refused with the advice to run with his new key and
/// `--retiring-key`. No run writes anything on dave's machine.
///
/// Mutant: let `--pair` or `--bundle` stand for `--unattributed`, attributing
/// a 3.x signer without `migrated`.
#[test]
fn row_pq_t_salvage_left_key_no_attribution() {
    check("PQ-T-salvage:left-key-no-attribution", |p| {
        let s = Left::new()?;
        let before = s.frozen()?;
        let bob = s.t.pq("bob");
        p.reached();
        let none = s.salvage("dave", &driver::Evidence::Verified, false, &[]);
        p.target(
            none.refused() && none.says("--unattributed") && !none.says("shared-1"),
            format!(
                "with no evidence it is refused naming --unattributed: {}",
                none.summary()
            ),
        );
        let pair = s.salvage(
            "dave",
            &driver::Evidence::Pair(bob.recipient_fp(), bob.signer_fp()),
            false,
            &[],
        );
        p.target(
            pair.refused() && !pair.says("shared-1"),
            format!(
                "with bob's new pair as --pair it is refused and shows nothing: {}",
                pair.summary()
            ),
        );
        let bundle = s.salvage(
            "dave",
            &driver::Evidence::Bundle(bob.bundle(), true),
            false,
            &[],
        );
        p.target(
            bundle.refused() && !bundle.says("shared-1"),
            format!(
                "with bob's bundle as --bundle it is refused and shows nothing: {}",
                bundle.summary()
            ),
        );
        let handed = s.salvage("bob", &driver::Evidence::Unattributed, false, &[]);
        p.target(
            handed.refused() && handed.says("--retiring-key") && !handed.says("shared-1"),
            format!(
                "bob's legacy key, which a statement hands over, is refused with the --retiring-key advice: {}",
                handed.summary()
            ),
        );
        p.target(
            s.frozen()? == before,
            "no run wrote anything on dave's machine",
        );
        Ok(())
    });
}

/// SPEC.md, M10: `murk salvage REV --retiring-key FILE` "marks every value
/// it shows owed rotation, because a 3.x revision is encrypted to legacy keys
/// (M15), and its review says that it reads a 3.x revision with the retiring
/// key".
///
/// bob saved `SIDE` on a 3.x branch `side` that diverged before alice
/// switched `main`. Salvage of `side` on alice's machine, with her retiring
/// key and bob's new pair typed (attributed, so nothing else marks it),
/// marks `SIDE` owed rotation and prints its `murk add --salvaged-from`
/// command; the review says it reads a 3.x revision with the retiring key.
///
/// The same holds for the other way to read a 3.x revision (M10, a legacy
/// operator key that has no statement in `migrated`): in the [`Left`]
/// scene, dave's salvage of `REV` with `--unattributed` marks each value it
/// shows (the team's seed values among them) owed rotation, in text and in
/// `--json`, where each value has no replay and is not compared with the
/// current vault; nothing is written on his machine.
///
/// Mutant: mark a 3.x revision's values by their schema entries only.
#[test]
fn row_pq_t_salvage_retiring_key_owed() {
    check("PQ-T-salvage:retiring-key-owed", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        t.prepare_setup(&["alice", "bob", "carol"])?;
        t.w.pull("bob")?;
        t.w.git("bob", &["push", "-q", "origin", "HEAD:side"])?;
        t.w.git("bob", &["checkout", "-q", "-B", "side", "origin/side"])?;
        driver::add(t.m("bob"), "SIDE", "side-value", None).need("bob saves on side")?;
        t.w.commit("bob", "side")?;
        t.w.git("bob", &["push", "-q", "origin", "side"])?;
        t.switch_setup("alice")?;
        t.w.push("alice")?;
        t.use_pq("alice");
        t.load("alice").need("alice records the switch")?;
        t.w.fetch("alice")?;
        let commit = t.w.git("alice", &["rev-parse", "origin/side^{commit}"])?;
        let mine = legacy_path(&t.w, "alice").display().to_string();
        let bob = t.pq("bob");
        let bob_pair = driver::Evidence::Pair(bob.recipient_fp(), bob.signer_fp());
        let left = Left::new()?;
        let before = left.frozen()?;
        p.reached();
        let ran = terminal::salvage_tty(
            t.m("alice"),
            "origin/side",
            &bob_pair,
            &commit[..12],
            false,
            None,
            &[(RETIRING_VAR, mine.as_str())],
        );
        p.note(format!("salvage of the 3.x branch: {}", ran.summary()));
        let side = ran
            .stdout
            .lines()
            .find(|l| l.contains("SIDE") && l.contains(" = "))
            .unwrap_or_default();
        p.target(
            ran.ok && side.contains("side-value") && side.contains("Rotate it at its source"),
            format!("SIDE, a value only the 3.x branch holds, is marked owed rotation: {side}"),
        );
        p.target(
            ran.stdout
                .lines()
                .any(|l| l.contains("--salvaged-from") && l.contains("SIDE")),
            "its murk add --salvaged-from command is printed",
        );
        p.target(
            ran.says("3.x revision of this vault, read with the retiring key"),
            "the review says it reads a 3.x revision with the retiring key",
        );

        let ran = left.salvage("dave", &driver::Evidence::Unattributed, false, &[]);
        let lines: Vec<&str> = ran.stdout.lines().filter(|l| l.contains(" = ")).collect();
        p.note(format!("dave's salvage: {}", ran.summary()));
        p.target(
            ran.ok
                && ["SHARED", "OPS", "MINE", "NOTE"]
                    .iter()
                    .all(|k| lines.iter().any(|l| l.contains(&format!("{k} ("))))
                && lines.iter().all(|l| l.contains("Rotate it at its source")),
            format!(
                "with a legacy operator key each value shown is marked owed rotation: {lines:?}"
            ),
        );
        let json = left.salvage("dave", &driver::Evidence::Unattributed, true, &[]);
        let doc: serde_json::Value = serde_json::from_str(&json.stdout).unwrap_or_default();
        let values = doc["values"].as_array().cloned().unwrap_or_default();
        p.target(
            json.ok
                && values.len() == lines.len()
                && values.iter().all(|v| {
                    v["owed_rotation"] == true
                        && v["replay"].is_null()
                        && v["current"] == "not-compared"
                }),
            format!(
                "with --json each value is owed rotation, with no replay and not compared: {}",
                json.stdout
            ),
        );
        p.target(
            left.frozen()? == before,
            "no run wrote anything on dave's machine",
        );
        Ok(())
    });
}

/// SPEC.md, M10, the checks that replace the load for a legacy key with no
/// statement in `migrated`: "Where this machine holds 4.0 records for the
/// vault id, the identity gate and rule 10 apply as in a load, and any
/// mismatch refuses."
///
/// In the [`Left`] scene, dave's machine is given alice's 4.0 trust file for
/// the vault id: dave's salvage of `REV` with `--unattributed` still shows
/// his values (the control). Then the file records bob, whom the current
/// vault lists, as removed: the same salvage is refused, naming bob as a key
/// this machine recorded as removed, shows no value and writes nothing.
///
/// Mutant: drop rule 10's check of the recipients the current vault lists
/// for a legacy key.
#[test]
fn row_pq_t_salvage_left_key_rule10() {
    check("PQ-T-salvage:left-key-rule10", |p| {
        let s = Left::new()?;
        let dave = s.t.m("dave");
        let alices = driver::pq_file(s.t.m("alice")).ok_or("alice has no trust file")?;
        let name = alices.file_name().ok_or("no file name")?.to_owned();
        let daves = driver::pin_dir(dave).join(&name);
        std::fs::copy(&alices, &daves).map_err(|e| e.to_string())?;
        let control = s.salvage("dave", &driver::Evidence::Unattributed, false, &[]);
        p.require(
            control.ok && control.says("dave-mine"),
            format!(
                "control: with 4.0 records for the vault id dave's salvage still shows his values: {}",
                control.summary()
            ),
        )?;
        let bob = s.t.pq("bob").recipient_fp().to_string();
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&daves).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let at = v["generation"].as_u64().unwrap_or(1);
        if let Some(trusted) = v["trusted"].as_array_mut() {
            trusted.retain(|k| k.as_str() != Some(bob.as_str()));
        }
        if let Some(removed) = v["removed"].as_array_mut() {
            removed.push(serde_json::json!({ "key": bob, "at": at }));
            removed.sort_by_key(|e| e["key"].to_string());
        }
        let mut out = serde_json::to_vec_pretty(&v).map_err(|e| e.to_string())?;
        out.push(b'\n');
        std::fs::write(&daves, out).map_err(|e| e.to_string())?;
        let before = s.frozen()?;
        p.reached();
        let ran = s.salvage("dave", &driver::Evidence::Unattributed, false, &[]);
        p.target(
            ran.refused()
                && ran.says(&format!("lists {bob}, which this machine recorded as removed"))
                && !ran.says("dave-mine"),
            format!(
                "with bob recorded as removed, the salvage is refused by rule 10 and shows nothing: {}",
                ran.summary()
            ),
        );
        p.target(s.frozen()? == before, "the refused salvage wrote nothing");
        Ok(())
    });
}

/// SPEC.md, `murk diff`: "The vault at the path is read by the 4.0 keyed
/// load of this key", which judges a switch this machine has not recorded
/// by the migration judgement (M6); and the diff "writes nothing".
///
/// alice, bob and carol move to post-quantum keys: alice switches and
/// pushes, loads the switch, adds `AFTER` and pushes. bob pulls both. With
/// his post-quantum key and no retiring key, `murk diff HEAD~1`, in text and
/// in `--json`, is refused with the load's own reason, which names
/// `--retiring-key` and never tells him to delete his pin; with carol's
/// legacy key as his retiring key the diff gives the same refusal as his
/// load. With his own retiring key, `murk diff HEAD~1 --show-values` before
/// any load shows `AFTER`. Across every run, every file of
/// bob's home and of his checkout, `.git` included, hashes as before (git's
/// own background maintenance is off in his clone, so nothing else writes
/// there); his 3.x pin is still in place, and he holds no post-quantum
/// records.
///
/// Mutant: read the working vault for review before the keyed load, or
/// after a refused pending move, so the 3.x pin's refusal replaces the
/// load's.
#[test]
fn row_pq_t_diff_pending_switch() {
    check("PQ-T-diff:pending-switch", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        t.move_setup(&["alice", "bob", "carol"], "alice")?;
        t.use_pq("alice");
        t.load("alice").need("alice records the switch")?;
        driver::add(t.m("alice"), "AFTER", "after-the-move", None).need("alice adds AFTER")?;
        t.w.commit_push("alice", "after the move")?;
        t.w.pull("bob")?;
        t.use_pq("bob");
        let bob = t.m("bob").clone();
        for (key, value) in [("gc.auto", "0"), ("maintenance.auto", "false")] {
            t.w.git("bob", &["config", key, value])?;
        }
        let pin = driver::pin_file(&bob).ok_or("bob has no 3.x pin for the vault")?;
        let before = hashed(&[&bob.home, &bob.dir]);
        p.require(
            !t.has_pq_records("bob"),
            "bob's machine holds only its 3.x records for the vault",
        )?;
        p.reached();
        let carols = legacy_path(&t.w, "carol").display().to_string();
        for (what, env) in [
            ("with no retiring key", vec![]),
            (
                "with carol's legacy key as the retiring key",
                vec![(RETIRING_VAR, carols.as_str())],
            ),
        ] {
            let load = driver::murk_env(&bob, &["export", "--json"], &env);
            let first = |r: &Ran| {
                r.stderr
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or_default()
                    .to_string()
            };
            for args in [&["diff", "HEAD~1"][..], &["diff", "HEAD~1", "--json"]] {
                let ran = driver::murk_env(&bob, args, &env);
                p.note(format!("{what}, {args:?}: {}", ran.summary()));
                p.target(
                    ran.refused()
                        && !load.ok
                        && first(&ran) == first(&load)
                        && !ran.says("Delete the pin")
                        && ran.stdout.trim().is_empty(),
                    format!("{what}, {args:?} is refused with the load's own reason and never says to delete the pin"),
                );
            }
            if env.is_empty() {
                p.target(
                    load.says("--retiring-key"),
                    "with no retiring key the reason names --retiring-key",
                );
            }
        }
        let ran = t.murk("bob", &["diff", "HEAD~1", "--show-values"]);
        p.note(format!("bob's diff: {}", ran.summary()));
        p.target(
            ran.ok && ran.says("AFTER") && ran.says("after-the-move"),
            "bob's murk diff of the pulled, not yet loaded move shows AFTER",
        );
        let after = hashed(&[&bob.home, &bob.dir]);
        let moved: Vec<&String> = before
            .keys()
            .chain(after.keys())
            .filter(|k| before.get(*k) != after.get(*k))
            .collect();
        p.target(
            moved.is_empty(),
            format!("the diff writes nothing in bob's home or checkout, .git included: {moved:?}"),
        );
        p.target(
            pin.exists() && !t.has_pq_records("bob"),
            "bob's 3.x pin is still in place, and he holds no post-quantum records",
        );
        Ok(())
    });
}

/// SPEC.md, `murk diff`: a pulled switch's refusal "is given as the load
/// gives it", with no fallback to the review read. Under
/// `MURK_TRUSTED_SIGNERS` with pair entries, the keyed load refuses the
/// switch before it judges it (M12: a load under that variable does not
/// judge a move), so the diff falls back to the review read, which refuses
/// the vault id this machine holds as 3.x; the load's reason is the one
/// given.
///
/// The scene of `PQ-T-diff:pending-switch`: bob pulls alice's switch and
/// her `AFTER`, and holds his own retiring key. With
/// `MURK_TRUSTED_SIGNERS` naming alice's and bob's pairs, `murk diff
/// HEAD~1`, in text and in `--json`, is refused with the first line of his
/// load under the same variable, which names `MURK_TRUSTED_SIGNERS`, never
/// tells him to delete his pin, and prints nothing on stdout. Without the
/// variable the same diff shows `AFTER`. Nothing in bob's home or checkout,
/// `.git` included, changes; his 3.x pin is still in place.
///
/// Mutant: give the review read's refusal instead of the load's when both
/// refuse.
#[test]
fn row_pq_t_diff_pending_switch_under_env() {
    check("PQ-T-diff:pending-switch-under-env", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        t.move_setup(&["alice", "bob", "carol"], "alice")?;
        t.use_pq("alice");
        t.load("alice").need("alice records the switch")?;
        driver::add(t.m("alice"), "AFTER", "after-the-move", None).need("alice adds AFTER")?;
        t.w.commit_push("alice", "after the move")?;
        t.w.pull("bob")?;
        t.use_pq("bob");
        let bob = t.m("bob").clone();
        for (key, value) in [("gc.auto", "0"), ("maintenance.auto", "false")] {
            t.w.git("bob", &["config", key, value])?;
        }
        let pin = driver::pin_file(&bob).ok_or("bob has no 3.x pin for the vault")?;
        let before = hashed(&[&bob.home, &bob.dir]);
        let mine = legacy_path(&t.w, "bob").display().to_string();
        let pairs = format!(
            "{},{}",
            t.pq("alice").pair_entry(),
            t.pq("bob").pair_entry()
        );
        let env = [
            (RETIRING_VAR, mine.as_str()),
            ("MURK_TRUSTED_SIGNERS", pairs.as_str()),
        ];
        let load = driver::murk_env(&bob, &["export", "--json"], &env);
        p.note(format!("bob's load under the variable: {}", load.summary()));
        p.require(
            !load.ok && load.says("MURK_TRUSTED_SIGNERS"),
            "bob's load under MURK_TRUSTED_SIGNERS refuses the move, naming the variable",
        )?;
        let first = |r: &Ran| {
            r.stderr
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or_default()
                .to_string()
        };
        p.reached();
        for args in [&["diff", "HEAD~1"][..], &["diff", "HEAD~1", "--json"]] {
            let ran = driver::murk_env(&bob, args, &env);
            p.note(format!("{args:?}: {}", ran.summary()));
            p.target(
                ran.refused()
                    && first(&ran) == first(&load)
                    && !ran.says("Delete the pin")
                    && ran.stdout.trim().is_empty(),
                format!("{args:?} under MURK_TRUSTED_SIGNERS is refused with the load's own reason and never says to delete the pin"),
            );
        }
        let ran = t.murk("bob", &["diff", "HEAD~1", "--show-values"]);
        p.note(format!(
            "bob's diff without the variable: {}",
            ran.summary()
        ));
        p.target(
            ran.ok && ran.says("AFTER") && ran.says("after-the-move"),
            "without the variable bob's diff shows AFTER",
        );
        let after = hashed(&[&bob.home, &bob.dir]);
        let moved: Vec<&String> = before
            .keys()
            .chain(after.keys())
            .filter(|k| before.get(*k) != after.get(*k))
            .collect();
        p.target(
            moved.is_empty(),
            format!("the diffs write nothing in bob's home or checkout, .git included: {moved:?}"),
        );
        p.target(
            pin.exists() && !t.has_pq_records("bob"),
            "bob's 3.x pin is still in place, and he holds no post-quantum records",
        );
        Ok(())
    });
}

/// The SHA-256 of every file under `roots`, and every directory, by path.
fn hashed(roots: &[&std::path::Path]) -> BTreeMap<String, Option<String>> {
    fn walk(p: &std::path::Path, out: &mut BTreeMap<String, Option<String>>) {
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            return;
        };
        let key = p.display().to_string();
        if meta.is_dir() {
            out.insert(key, None);
            if let Ok(entries) = std::fs::read_dir(p) {
                for e in entries.flatten() {
                    walk(&e.path(), out);
                }
            }
        } else {
            use sha2::Digest;
            let digest = sha2::Sha256::digest(std::fs::read(p).unwrap_or_default());
            out.insert(
                key,
                Some(digest.iter().map(|b| format!("{b:02x}")).collect()),
            );
        }
    }
    let mut out = BTreeMap::new();
    for root in roots {
        walk(root, &mut out);
    }
    out
}

// ── The fields a switch must keep, and the base it names (M7, M6 step 2) ──

/// The world of the PQ-M7-compare-fields rows: alice and bob, with a shared
/// DB, both hand over and alice switches, committed and not pushed. From
/// here on bob runs with his post-quantum key.
fn fields_world() -> Result<Team, String> {
    let mut t = Team::new(&["alice", "bob"])?;
    driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
    t.w.commit_push("alice", "DB")?;
    t.settle("bob")?;
    t.prepare_setup(&["alice", "bob"])?;
    t.switch_setup("alice")?;
    t.use_pq("bob");
    Ok(t)
}

/// `murk trust` at a terminal on `name`'s machine, with `env`, answering yes
/// to every question it asks.
fn trust_answering_yes(t: &Team, name: &str, env: &[(&str, &str)]) -> Ran {
    let args = vec!["trust".to_string()];
    let answers = ["y", "y", "y", "y"].map(String::from);
    terminal::on_terminal(t.m(name), &args, env, &answers, false)
}

/// Publish `forged`, a variant of alice's switch, on branch `forged` and
/// alice's honest switch on `main`, then judge the variant on bob's machine:
/// his load with the legacy key, and `murk trust` at a terminal with and
/// without it, answering yes to every question. Each must refuse it and name
/// `what` as a change of the move (a difference the comparison finds is no
/// review's to accept, also with no legacy key: SPEC.md, M7 and M14), and
/// none may write a file in bob's home directory or checkout. The honest
/// switch then loads.
fn refuses_change(p: &mut Probe, t: &Team, forged: &Vault4, what: &str) -> Result<(), String> {
    t.publish_variant("alice", "forged", &forged.bytes())?;
    t.w.push("alice")?;
    t.checkout("bob", "forged")?;
    let before = every_file(t.m("bob"));
    let says = format!("changes {what} against its 3.x revision");
    p.reached();
    let load = t.load("bob");
    p.target(
        load.refused() && load.says(&says),
        format!(
            "bob's load with his legacy key refuses the switch that changes {what}: {}",
            load.summary()
        ),
    );
    let legacy = legacy_path(&t.w, "bob").display().to_string();
    let with_key = [(RETIRING_VAR, legacy.as_str())];
    for (how, env) in [("with", &with_key[..]), ("without", &[][..])] {
        let review = trust_answering_yes(t, "bob", env);
        p.target(
            review.refused() && review.says(&says),
            format!(
                "`murk trust` at a terminal {how} the legacy key refuses the switch that changes {what}, answered yes to everything: {}",
                review.summary()
            ),
        );
    }
    let moved = changed_files(&before, &every_file(t.m("bob")));
    p.target(
        moved.is_empty(),
        format!("the refusals write nothing: {moved:?}"),
    );
    let (honest, _) = t.judge("bob", "main")?;
    p.target(
        honest.ok,
        format!(
            "alice's honest switch loads on bob's machine: {}",
            honest.summary()
        ),
    );
    Ok(())
}

/// M7, the recipients: a switch that lists a key no statement hands over to
/// (mallory's, wrapped into `shared` and named in the meta by the switcher)
/// is refused, with and without the legacy key.
///
/// Mutant: the check that the recipients are exactly the statements' new
/// keys, in the comparison that needs no legacy key, passes every list.
#[test]
fn row_pq_m7_compare_fields_recipients() {
    check("PQ-M7-compare-fields:recipients", |p| {
        let t = fields_world()?;
        let alice = t.pq("alice");
        let mallory = keys::Member::new("mallory-compare-fields");
        let mut v = t.vault("alice")?;
        let id = v.vault_id().ok_or("the switch has an id")?;
        let mallory_fp = mallory.recipient_fp().to_string();
        forge::edit_meta(&mut v, &alice, |meta| {
            meta["recipients"][mallory_fp.as_str()] = serde_json::Value::String("mallory".into());
        })?;
        let key = v
            .audience_key(&Aud::Shared, &alice)
            .ok_or("alice opens shared")?;
        let (epoch, _) = v.envelope(&Aud::Shared).ok_or("the switch has shared")?;
        let to: Vec<age::pq::Recipient> = [&alice, &t.pq("bob"), &mallory]
            .iter()
            .map(|m| m.recipient())
            .collect();
        forge::set_place(
            &mut v,
            &Place::Wrap(Aud::Shared),
            &vault4::wrap(&to, &id, &Aud::Shared, &epoch, &key),
        )?;
        if let Some(Json::Arr(list)) = v.json.get_mut("recipients") {
            list.push(Json::str(mallory.recipient_str()));
        }
        v.sign(&alice);
        refuses_change(p, &t, &v, "the recipients")
    });
}

/// M7, the repository: a switch whose `repo` is not its base's is refused,
/// with and without the legacy key.
///
/// Mutant: the comparison of `repo` with the base's passes every value.
#[test]
fn row_pq_m7_compare_fields_repo() {
    check("PQ-M7-compare-fields:repo", |p| {
        let t = fields_world()?;
        let mut v = t.vault("alice")?;
        v.json
            .set("repo", Json::str("https://example.com/mallory/vault"));
        v.sign(&t.pq("alice"));
        refuses_change(p, &t, &v, "the repository")
    });
}

/// M7, the creation time: a switch whose `created` is not its base's is
/// refused, with and without the legacy key.
///
/// Mutant: the comparison of `created` with the base's passes every value.
#[test]
fn row_pq_m7_compare_fields_created() {
    check("PQ-M7-compare-fields:created", |p| {
        let t = fields_world()?;
        let mut v = t.vault("alice")?;
        v.json.set("created", Json::str("2001-01-01T00:00:00Z"));
        v.sign(&t.pq("alice"));
        refuses_change(p, &t, &v, "the creation time")
    });
}

/// M7, a group's staging: a switch that holds a group `ops` its base never
/// had, with an envelope the switcher made and no staging in `migrated`, is
/// refused, with and without the legacy key.
///
/// Mutant: the check that every group of the switch has a staging in
/// `migrated`, and nothing else has one, passes every switch.
#[test]
fn row_pq_m7_compare_fields_group_staging() {
    check("PQ-M7-compare-fields:group-staging", |p| {
        let t = fields_world()?;
        let alice = t.pq("alice");
        let mut v = t.vault("alice")?;
        let id = v.vault_id().ok_or("the switch has an id")?;
        let alice_fp = alice.recipient_fp().to_string();
        forge::edit_meta(&mut v, &alice, |meta| {
            meta["groups"] = serde_json::json!({ "ops": [alice_fp] });
        })?;
        let aud = Aud::Group("ops".into());
        let (key, epoch): ([u8; 32], [u8; 16]) = (rand::random(), rand::random());
        let mut envelope = Json::obj();
        envelope.set("epoch", Json::str(vault4::to_hex(&epoch)));
        envelope.set(
            "wrap",
            Json::str(vault4::b64(&vault4::wrap(
                &[alice.recipient()],
                &id,
                &aud,
                &epoch,
                &key,
            ))),
        );
        let mut groups = Json::obj();
        groups.set("ops", envelope);
        v.json
            .get_mut("envelopes")
            .ok_or("the switch has envelopes")?
            .set("groups", groups);
        v.sign(&alice);
        refuses_change(p, &t, &v, "the members of group ops")
    });
}

/// M7, a private value: a switch that carries a private value of alice's,
/// sealed by her own code, that no staging in `migrated` signed, is
/// refused, with and without the legacy key.
///
/// Mutant: the check that every private value of the switch has its
/// owner's staging passes every value.
#[test]
fn row_pq_m7_compare_fields_private() {
    check("PQ-M7-compare-fields:private", |p| {
        let t = fields_world()?;
        let alice = t.pq("alice");
        let mut v = t.vault("alice")?;
        let id = v.vault_id().ok_or("the switch has an id")?;
        let binding = vault4::binding(
            vault4::FORMAT_DIRECT,
            &id,
            &Aud::Private(alice.recipient_fp()),
            None,
            &Slot::Own("MINE".into()),
        );
        let blob = vault4::own_seal(&alice, &binding, b"unstaged");
        let mut scoped = Json::obj();
        scoped.set(
            &alice.recipient_fp().to_string(),
            Json::str(vault4::b64(&blob)),
        );
        let mut entry = Json::obj();
        entry.set("shared", Json::str(""));
        entry.set("scoped", scoped);
        v.json
            .get_mut("secrets")
            .ok_or("the switch has secrets")?
            .set("MINE", entry);
        v.sign(&alice);
        refuses_change(p, &t, &v, "MINE")
    });
}

/// M6 step 2: the base is the revision the switch's commit replaced, and
/// its fork fingerprint must be `migrated.base`. alice's honest switch,
/// committed over an earlier 3.x revision than the one it names, is refused
/// by bob's load with the legacy key and by `murk trust --yes`, both naming
/// the base that is not the one `migrated` names; the review at a terminal
/// shows that too, and answered no, refuses. None writes a file.
///
/// The earlier revision carries the vault's id, so the row tests the base's
/// generation and fork fingerprint, which both differ from what `migrated`
/// names; the id comparison is not exercised here.
///
/// Mutant: the check that the revision found is the base `migrated` names
/// compares only the vault id, not the generation or fork fingerprint.
#[test]
fn row_pq_m7_compare_fields_base() {
    check("PQ-M7-compare-fields:base", |p| {
        let t = fields_world()?;
        let honest = t.m("alice").vault();
        t.w.git("alice", &["checkout", "-q", "-B", "rebased", "HEAD~2"])?;
        t.w.put("alice", &honest)?;
        t.w.commit("alice", "the switch over an earlier revision")?;
        t.w.git("alice", &["push", "-q", "-f", "origin", "rebased"])?;
        t.w.git("alice", &["checkout", "-q", "main"])?;
        t.w.push("alice")?;
        t.checkout("bob", "rebased")?;
        let before = every_file(t.m("bob"));
        let says = "the revision the switch replaced is not the base its `migrated` names";
        p.reached();
        let load = t.load("bob");
        p.target(
            load.refused() && load.says(says),
            format!(
                "bob's load names the base that is not the one `migrated` names: {}",
                load.summary()
            ),
        );
        let yes = t.murk("bob", &["trust", "--yes"]);
        p.target(
            yes.refused() && yes.says(says),
            format!(
                "`murk trust --yes` refuses it, naming the base: {}",
                yes.summary()
            ),
        );
        let legacy = legacy_path(&t.w, "bob").display().to_string();
        let args = vec!["trust".to_string()];
        let answers = ["n", "n", "n", "n"].map(String::from);
        let review = terminal::on_terminal(
            t.m("bob"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &answers,
            false,
        );
        p.target(
            review.refused() && review.says(says),
            format!(
                "the review at a terminal shows the base that is not the one `migrated` names, and answered no, refuses: {}",
                review.summary()
            ),
        );
        let moved = changed_files(&before, &every_file(t.m("bob")));
        p.target(
            moved.is_empty(),
            format!("the refusals write nothing: {moved:?}"),
        );
        let (ran, _) = t.judge("bob", "main")?;
        p.target(
            ran.ok,
            format!("the switch over the base it names loads: {}", ran.summary()),
        );
        Ok(())
    });
}

// ── The refusals of a handover statement (M3, M6 step 3) ──

/// A handover statement (M3) for vault `id`, from the legacy recipient `old`
/// to `new_recipient` and the post-quantum signing key `new_key`, dated
/// `generation`: its legacy signature by `legacy` and its post-quantum one by
/// `new_key`, so both verify under the keys the statement names. Returns its
/// entry of `migrated.handovers`.
fn signed_statement(
    id: [u8; 16],
    old: &str,
    legacy: &Legacy,
    new_recipient: &str,
    new_key: &keys::SigningKey,
    generation: u64,
) -> Result<Json, String> {
    let identity = murk_cli::crypto::parse_identity(&legacy.secret).map_err(|e| e.to_string())?;
    let signer = identity.signing_key().ok_or("the legacy key signs")?;
    let old_vk: [u8; 32] = vault4::unb64(&signer.verifying_key())
        .and_then(|b| b.try_into().ok())
        .ok_or("a 32-byte legacy verifying key")?;
    let bytes = murk_cli::handover::Statement {
        vault_id: id,
        old_recipient: old.to_string(),
        old_vk,
        new_recipient: new_recipient.to_string(),
        new_vk: new_key.verifying_key(),
        generation,
    }
    .encode();
    let mut entry = Json::obj();
    entry.set("statement", Json::str(vault4::b64(&bytes)));
    entry.set("old_sig", Json::str(signer.sign(&bytes)));
    entry.set(
        "new_sig",
        Json::str(vault4::b64(&new_key.sign(HANDOVER, &bytes))),
    );
    Ok(entry)
}

/// The legacy recipient a `migrated.handovers` entry hands over.
fn statement_old(entry: &Json) -> Option<String> {
    entry
        .get("statement")
        .and_then(|s| s.as_str())
        .and_then(vault4::unb64)
        .and_then(|s| parse_statement(&s))
        .map(|s| s.old_recipient)
}

/// Put `entry` in `migrated.handovers` of `v`, in place of the statement for
/// its legacy key, or in its sorted place when there is none.
fn put_statement(v: &mut Vault4, entry: Json) -> Result<(), String> {
    let old = statement_old(&entry).ok_or("the statement parses")?;
    let Some(Json::Arr(list)) = v.json.at_mut(&["migrated", "handovers"]) else {
        return Err("the switch has `migrated.handovers`".into());
    };
    list.retain(|e| statement_old(e).as_deref() != Some(old.as_str()));
    list.push(entry);
    list.sort_by_key(statement_old);
    Ok(())
}

/// The id and `base_generation` of a switch: what a statement it carries
/// names, and the latest generation it may be dated.
fn move_of(v: &Vault4) -> Result<([u8; 16], u64), String> {
    let id = v.vault_id().ok_or("the switch has an id")?;
    let base = v
        .json
        .at(&["migrated", "base_generation"])
        .and_then(Json::as_u64)
        .ok_or("the switch has `migrated.base_generation`")?;
    Ok((id, base))
}

/// The world of the PQ-M3-statements rows: alice, bob and carol hand over
/// in that order, so each of alice's and bob's statements is dated below the
/// base, and alice switches, committed and not pushed. carol's machine
/// confirmed alice's legacy key and holds bob's on alice's word; from here on
/// carol runs with her post-quantum key.
fn statements_world() -> Result<Team, String> {
    let mut t = Team::new(&["alice", "bob", "carol"])?;
    t.prepare_setup(&["alice", "bob", "carol"])?;
    t.switch_setup("alice")?;
    t.use_pq("carol");
    Ok(t)
}

/// Publish `forged`, a variant of the switch `by` committed, signed by
/// `by`'s new key, on branch `forged`, and judge it on carol's machine with
/// no legacy key, where nothing compares the statements with the base's
/// meta: `murk trust --yes`, and `murk trust` at a terminal answering yes to
/// every question. Each must refuse it, saying `says` (a hard refusal of
/// M14, which no review accepts), and neither may write a file in carol's
/// home directory or checkout.
fn refuses_statement(
    p: &mut Probe,
    t: &Team,
    by: &str,
    mut forged: Vault4,
    says: &[&str],
) -> Result<(), String> {
    forged.sign(&t.pq(by));
    t.publish_variant(by, "forged", &forged.bytes())?;
    t.checkout("carol", "forged")?;
    let before = every_file(t.m("carol"));
    p.reached();
    let yes = driver::murk(t.m("carol"), &["trust", "--yes"]);
    p.target(
        yes.refused() && says.iter().all(|s| yes.says(s)),
        format!(
            "`murk trust --yes` refuses the statement: {}",
            yes.summary()
        ),
    );
    let review = trust_answering_yes(t, "carol", &[]);
    p.target(
        review.refused() && says.iter().all(|s| review.says(s)),
        format!(
            "`murk trust` at a terminal refuses the statement, answered yes to everything: {}",
            review.summary()
        ),
    );
    let moved = changed_files(&before, &every_file(t.m("carol")));
    p.target(
        moved.is_empty(),
        format!("the refusals write nothing: {moved:?}"),
    );
    Ok(())
}

/// The honest switch alice committed loads on carol's machine with her
/// legacy key: the control of a PQ-M3-statements row.
fn honest_switch_loads(p: &mut Probe, t: &Team) -> Result<(), String> {
    t.w.push("alice")?;
    let (ran, _) = t.judge("carol", "main")?;
    p.target(
        ran.ok,
        format!(
            "alice's honest switch loads on carol's machine: {}",
            ran.summary()
        ),
    );
    Ok(())
}

/// M3 and M6 step 3: a statement whose old key is an agent grant of the
/// base is refused. alice minted a 3.x grant before the move; her switch
/// carries a statement, signed with the grant's key, that hands the grant
/// over to a post-quantum key.
///
/// Mutant: the refusal of a statement for an agent grant is gone.
#[test]
fn row_pq_m3_statements_grant() {
    check("PQ-M3-statements:grant", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
        let grant_file = t.w.root.path().join("keys").join("ci-grant.key");
        driver::grant(t.m("alice"), "ci", &["DB"], &grant_file, false)
            .need("alice grants ci DB")?;
        t.w.commit_push("alice", "DB and a grant")?;
        for who in ["bob", "carol"] {
            t.settle(who)?;
        }
        t.prepare_setup(&["alice", "bob", "carol"])?;
        t.switch_setup("alice")?;
        t.use_pq("carol");
        let text = std::fs::read_to_string(&grant_file).map_err(|e| e.to_string())?;
        let secret = text
            .lines()
            .find(|l| l.starts_with("AGE-SECRET-KEY-"))
            .ok_or("the grant file holds a key")?
            .to_string();
        let identity = murk_cli::crypto::parse_identity(&secret).map_err(|e| e.to_string())?;
        let grant = Legacy {
            pubkey: identity.pubkey_string().map_err(|e| e.to_string())?,
            secret,
        };
        let mut v = t.vault("alice")?;
        let (id, base) = move_of(&v)?;
        let new = keys::Member::new("ci-new-key");
        put_statement(
            &mut v,
            signed_statement(
                id,
                &grant.pubkey,
                &grant,
                &new.recipient_str(),
                &new.signing_key(),
                base,
            )?,
        )?;
        refuses_statement(
            p,
            &t,
            "alice",
            v,
            &["it is an agent grant, which takes no part"],
        )?;
        honest_switch_loads(p, &t)
    });
}

/// M3 and M6 step 3: a statement whose old key is not a recipient of the
/// base is refused: mallory, who was never a member, hands her own legacy
/// key over in alice's switch.
///
/// Mutant: the refusal of a statement whose old key is not a recipient of
/// the base is gone.
#[test]
fn row_pq_m3_statements_not_recipient() {
    check("PQ-M3-statements:not-recipient", |p| {
        let t = statements_world()?;
        let mut v = t.vault("alice")?;
        let (id, base) = move_of(&v)?;
        let mallory = Legacy::generate();
        let new = keys::Member::new("mallory-new-key");
        put_statement(
            &mut v,
            signed_statement(
                id,
                &mallory.pubkey,
                &mallory,
                &new.recipient_str(),
                &new.signing_key(),
                base,
            )?,
        )?;
        refuses_statement(
            p,
            &t,
            "alice",
            v,
            &["it is not a recipient of the 3.x revision the move was made from"],
        )?;
        honest_switch_loads(p, &t)
    });
}

/// M3 and M6 step 3: a statement whose old key this machine recorded as
/// removed, with no re-add, is refused, also when the statement is dated
/// after the removal (so the handover record does not show it stale). carol
/// saved twice on branch R, so R's counter is above main's revoke of dave,
/// which carol's machine records; her 3.x load of R still passes (rule 8).
/// bob, who never pulled the revoke, switches R, and his switch carries a
/// statement of dave's dated at the base, above the removal.
///
/// Mutant: the refusal of a statement whose old key this machine recorded
/// as removed is gone.
#[test]
fn row_pq_m3_statements_removed() {
    check("PQ-M3-statements:removed", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        t.prepare_setup(&["alice", "bob", "carol", "dave"])?;
        t.w.pull("bob")?;
        t.w.pull("carol")?;
        t.w.git("carol", &["checkout", "-q", "-B", "R"])?;
        for key in ["ON_R1", "ON_R2"] {
            driver::add(t.m("carol"), key, "r", None).need("carol saves on R")?;
            t.w.commit("carol", key)?;
        }
        t.w.git("carol", &["push", "-q", "origin", "R"])?;
        t.w.pull("alice")?;
        driver::murk(t.m("alice"), &["circle", "revoke", "dave"]).need("alice revokes dave")?;
        t.w.commit_push("alice", "revoke dave")?;
        t.w.git("carol", &["checkout", "-q", "main"])?;
        t.settle("carol")?;
        t.w.git("carol", &["checkout", "-q", "R"])?;
        driver::load(t.m("carol")).need("carol's machine still loads R in 3.x")?;
        t.w.fetch("bob")?;
        t.w.git("bob", &["checkout", "-q", "-B", "R", "origin/R"])?;
        t.finish("bob", &[]).need("bob switches R")?;
        t.w.commit("bob", "switch R")?;
        t.use_pq("carol");
        let mut v = t.vault("bob")?;
        let (id, base) = move_of(&v)?;
        let dave = t.legacy["dave"].clone();
        let new = t.pq("dave");
        put_statement(
            &mut v,
            signed_statement(
                id,
                &dave.pubkey,
                &dave,
                &new.recipient_str(),
                &new.signing_key(),
                base,
            )?,
        )?;
        refuses_statement(p, &t, "bob", v, &["dave", "as removed from the vault"])
    });
}

/// M3 and M6 step 3: a statement whose new key breaks rule 3 against a
/// trust file on this machine is refused. carol's machine pins her own pair
/// for another 4.0 vault; alice's switch carries a statement of bob's that
/// hands his legacy key over to carol's post-quantum recipient under another
/// signing key.
///
/// Mutant: the check of a statement's new pair against this machine's trust
/// files is gone.
#[test]
fn row_pq_m3_statements_pair_conflict() {
    check("PQ-M3-statements:pair-conflict", |p| {
        let t = statements_world()?;
        let mut other = t.m("carol").clone();
        other.dir = t.w.root.path().join("carol-other-vault");
        std::fs::create_dir_all(&other.dir).map_err(|e| e.to_string())?;
        driver::init_pq(&other).need("carol makes another post-quantum vault")?;
        let mut v = t.vault("alice")?;
        let (id, base) = move_of(&v)?;
        let bob = t.legacy["bob"].clone();
        let rogue = keys::Member::new("mallory-pair-conflict");
        put_statement(
            &mut v,
            signed_statement(
                id,
                &bob.pubkey,
                &bob,
                &t.pq("carol").recipient_str(),
                &rogue.signing_key(),
                base,
            )?,
        )?;
        refuses_statement(
            p,
            &t,
            "alice",
            v,
            &["is paired with another signer on this machine. A pinned pair is never replaced"],
        )?;
        honest_switch_loads(p, &t)
    });
}

/// M3 and M6 step 3: the old signature is checked under the verifying key
/// this machine holds for the old key. alice's switch carries a statement
/// for bob's legacy recipient and his own new key whose legacy signature is
/// made, and verifies, under another Ed25519 key that the statement names.
///
/// Mutant: a statement whose legacy key is not the one this machine holds
/// for its old key is taken as unproven instead of refused.
#[test]
fn row_pq_m3_statements_old_sig() {
    check("PQ-M3-statements:old-sig", |p| {
        let t = statements_world()?;
        let mut v = t.vault("alice")?;
        let (id, base) = move_of(&v)?;
        let bob = t.legacy["bob"].pubkey.clone();
        let other = Legacy::generate();
        let new = t.pq("bob");
        put_statement(
            &mut v,
            signed_statement(
                id,
                &bob,
                &other,
                &new.recipient_str(),
                &new.signing_key(),
                base,
            )?,
        )?;
        refuses_statement(
            p,
            &t,
            "alice",
            v,
            &["its legacy signature does not verify under the key this machine holds for it"],
        )?;
        honest_switch_loads(p, &t)
    });
}

/// M3 and M6 step 3: one post-quantum key takes over one legacy key.
/// alice's switch carries her own statement, signed by both her keys, that
/// hands her legacy key over to bob's post-quantum recipient.
///
/// Mutant: the refusal of two statements with one new recipient is gone.
#[test]
fn row_pq_m3_statements_one_key() {
    check("PQ-M3-statements:one-key", |p| {
        let t = statements_world()?;
        let mut v = t.vault("alice")?;
        let (id, base) = move_of(&v)?;
        let alice = t.legacy["alice"].clone();
        put_statement(
            &mut v,
            signed_statement(
                id,
                &alice.pubkey,
                &alice,
                &t.pq("bob").recipient_str(),
                &t.pq("alice").signing_key(),
                base,
            )?,
        )?;
        refuses_statement(
            p,
            &t,
            "alice",
            v,
            &["One post-quantum key takes over one legacy key"],
        )?;
        honest_switch_loads(p, &t)
    });
}

/// M3 and M6 step 3: one signing key never speaks for two recipients.
/// alice, holding bob's legacy key, puts in her switch a statement of bob's
/// to a fresh recipient under her own post-quantum signing key, which her
/// own statement names too.
///
/// Mutant: the refusal of two statements with one new verifying key is
/// gone.
#[test]
fn row_pq_m3_statements_one_signer() {
    check("PQ-M3-statements:one-signer", |p| {
        let t = statements_world()?;
        let mut v = t.vault("alice")?;
        let (id, base) = move_of(&v)?;
        let bob = t.legacy["bob"].clone();
        let fresh = keys::Member::new("bob-fresh-recipient");
        put_statement(
            &mut v,
            signed_statement(
                id,
                &bob.pubkey,
                &bob,
                &fresh.recipient_str(),
                &t.pq("alice").signing_key(),
                base,
            )?,
        )?;
        refuses_statement(
            p,
            &t,
            "alice",
            v,
            &["in this move. One signing key never speaks for two recipients"],
        )?;
        honest_switch_loads(p, &t)
    });
}
