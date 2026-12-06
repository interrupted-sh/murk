// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One row for each of the twelve properties of SPEC.md lines 1315-1326
//! ("Properties the implementation's invariant harness must check").
//!
//! A tested-refusal row shows one refusal. A property row shows a property
//! over a short history: the model of SPEC.md line 1313 (revisions on several
//! branches; pinned, dormant, fresh and CI machines and a murk 0.15.x
//! component sharing a `HOME`; members, group members and non-members,
//! grants, a malicious trusted member and a repo writer with no key), driven
//! through several operations, with the property's oracle
//! ([`super::oracles`]) judging every state the history produces: each save
//! on each branch, each merge, each machine's trust records after each step.
//! A violation an oracle finds is a failed target that carries the oracle's
//! text.
//!
//! Each row names its property's witness (the oracle) and a mutation of the
//! implementation that makes it fail, as SPEC.md line 1313 asks. The
//! decisive step of a row is the first operation of its history on a 4.0
//! vault, after the setup controls. Today every row stops at `murk init --pq`
//! and reports that it did not reach its decisive step.
//!
//! The scenarios only use [`super::driver`] and [`super::world`]. The few
//! generic helpers they add (a checkout of a branch as origin has it, a
//! forgery published on a branch of its own, the revisions of a clone) are
//! listed under "CLI surface to move into driver.rs" at the end of the file.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;

use super::driver::{self, Confirm, PqRecords, Ran, Revoke, StopAt};
use super::forge;
use super::json::Json;
use super::keys::{Member, SigningKey};
use super::oracles::{self, Violations};
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::{Merged, World};
use crate::common::rows::{Probe, check};

// ── What the rows share ──

/// One target from an oracle: the violations it found over one state. No
/// violation: the state holds.
fn judge(p: &mut Probe, what: impl Display, found: &[String]) {
    if found.is_empty() {
        p.target(true, what.to_string());
    } else {
        p.target(false, format!("{what}: {}", found.join("; ")));
    }
}

/// `bytes` as a 4.0 vault. A file that is not one is a failed target: murk
/// wrote (or kept) something that is no 4.0 file where a state was expected.
fn parse4(p: &mut Probe, what: &str, bytes: &[u8]) -> Option<Vault4> {
    match Vault4::parse(bytes) {
        Ok(v) if v.is_pq() => Some(v),
        Ok(v) => {
            p.target(
                false,
                format!(
                    "{what}: the file is not a 4.0 vault (version {:?})",
                    v.version()
                ),
            );
            None
        }
        Err(e) => {
            p.target(false, format!("{what}: the file does not parse: {e}"));
            None
        }
    }
}

/// The names of the secrets of the vault in `bytes` (none when it does not parse).
fn names_of(bytes: &[u8]) -> BTreeSet<String> {
    Vault4::parse(bytes)
        .map(|v| v.secret_names())
        .unwrap_or_default()
}

/// The vault one generation on, for a forgery that must not look like a rollback.
fn bump(v: &mut Vault4) {
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
}

/// The violations of an addition oracle that concern `aud` alone. A member
/// added to a group was added to `shared` earlier and legitimately opens the
/// `shared` values of every revision since.
fn about(found: Violations, aud: &Aud) -> Violations {
    let label = aud.label();
    found.into_iter().filter(|f| f.contains(&label)).collect()
}

/// The signer of `v`, among `people`.
fn signer_of(v: &Vault4, people: &[Member]) -> Result<Member, String> {
    let (signer, _, _) = v.sig().ok_or("the vault is unsigned")?;
    people
        .iter()
        .find(|m| m.recipient_fp().to_string() == signer)
        .cloned()
        .ok_or_else(|| format!("the signer {signer} is nobody the row knows"))
}

/// Every distinct 4.0 revision `m`'s clone knows, on every branch it has
/// fetched, newest first, with its bytes.
fn revision_files(w: &World, m: &str) -> Vec<(Vault4, Vec<u8>)> {
    let mach = w.m(m);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for rev in mach.revisions() {
        let bytes = mach.vault_at(&rev);
        if bytes.is_empty() || !seen.insert(bytes.clone()) {
            continue;
        }
        if let Ok(v) = Vault4::parse(&bytes)
            && v.is_pq()
        {
            out.push((v, bytes));
        }
    }
    out
}

/// A scene: the keys the world holds (people and grants) and one oracle that
/// judges a file on its own. Every file is judged once.
struct Scene {
    people: Vec<Member>,
    grants: Vec<Member>,
    seen: BTreeSet<Vec<u8>>,
    /// The oracle: the scene, the file, its bytes and a member who reads it.
    oracle: fn(&Scene, &Vault4, &[u8], &Member) -> Violations,
}

impl Scene {
    fn new(
        w: &World,
        people: &[&str],
        oracle: fn(&Scene, &Vault4, &[u8], &Member) -> Violations,
    ) -> Self {
        Self {
            people: people.iter().map(|n| w.key(n)).collect(),
            grants: Vec::new(),
            seen: BTreeSet::new(),
            oracle,
        }
    }

    /// Every key the world holds, grants last.
    fn known(&self) -> Vec<Member> {
        self.people.iter().chain(&self.grants).cloned().collect()
    }

    /// Learn the key the key file of grant `name` holds now (a renewed grant
    /// may hold another). A key stays known after its grant is revoked, so
    /// the oracles go on checking that it opens nothing.
    fn take_grant(&mut self, w: &World, name: &str) -> Result<(), String> {
        let key = w
            .grant_key(name)
            .ok_or_else(|| format!("the key file of grant {name} holds no post-quantum key"))?;
        if !self
            .grants
            .iter()
            .any(|g| g.recipient_fp() == key.recipient_fp())
        {
            self.grants.push(key);
        }
        Ok(())
    }

    /// Judge `bytes` (once), read by `insider`.
    fn judge(&mut self, p: &mut Probe, what: &str, bytes: &[u8], insider: &Member) {
        if !self.seen.insert(bytes.to_vec()) {
            return;
        }
        if let Some(v) = parse4(p, what, bytes) {
            let found = (self.oracle)(self, &v, bytes, insider);
            judge(p, what, &found);
        }
    }

    /// `ran` must have succeeded on `m`; then judge `m`'s working vault.
    fn after(
        &mut self,
        p: &mut Probe,
        w: &World,
        m: &str,
        ran: Ran,
        what: &str,
    ) -> Result<(), String> {
        ran.need(what)?;
        let bytes = w.m(m).vault();
        self.judge(p, &format!("{what} ({m})"), &bytes, &w.key(m));
        Ok(())
    }

    /// As [`Scene::after`] for a command that mints or renews grant `grant`:
    /// the scene learns the grant's key before the file is judged.
    fn after_grant(
        &mut self,
        p: &mut Probe,
        w: &World,
        m: &str,
        ran: Ran,
        what: &str,
        grant: &str,
    ) -> Result<(), String> {
        ran.need(what)?;
        self.take_grant(w, grant)?;
        let bytes = w.m(m).vault();
        self.judge(p, &format!("{what} ({m})"), &bytes, &w.key(m));
        Ok(())
    }

    /// Judge every revision of every branch `m`'s clone can see.
    fn sweep(&mut self, p: &mut Probe, w: &World, m: &str, what: &str) -> Result<(), String> {
        w.fetch(m)?;
        for (i, (_, bytes)) in revision_files(w, m).iter().enumerate() {
            self.judge(p, &format!("{what} #{i}"), bytes, &w.key(m));
        }
        Ok(())
    }
}

/// What each machine's 4.0 trust records held after the last step, so each
/// step can be judged against the one before it (property 4).
struct Records {
    last: BTreeMap<String, Option<PqRecords>>,
}

impl Records {
    fn new(w: &World, names: &[&str]) -> Self {
        Self {
            last: names
                .iter()
                .map(|n| (n.to_string(), driver::pq_records(w.m(n))))
                .collect(),
        }
    }

    fn of(&self, m: &str) -> Option<&PqRecords> {
        self.last.get(m)?.as_ref()
    }

    /// Judge every machine's records now against its records at the last step.
    fn step(&mut self, p: &mut Probe, w: &World, what: &str) {
        for (m, before) in &mut self.last {
            let now = driver::pq_records(w.m(m));
            let found = match (before.as_ref(), now.as_ref()) {
                (Some(b), Some(a)) => oracles::p4_pairs(b, a),
                (None, Some(a)) => oracles::p4_pairs(&PqRecords::default(), a),
                (Some(_), None) => vec!["the machine lost its 4.0 trust records".to_string()],
                (None, None) => Vec::new(),
            };
            judge(p, format!("{what} ({m})"), &found);
            *before = now;
        }
    }
}

/// Property 2's judge for one removed member: the keys they held before the
/// removal and the audiences they were removed from.
struct Removal {
    who: Member,
    retained: Vec<[u8; 32]>,
    audiences: Option<Vec<Aud>>,
}

impl Removal {
    /// `who`, removed from `audiences` (`None`: from the vault), held the
    /// audience keys of every revision `m`'s clone knows.
    fn new(w: &World, m: &str, who: &Member, audiences: Option<Vec<Aud>>) -> Result<Self, String> {
        w.fetch(m)?;
        let mut retained: Vec<[u8; 32]> = revision_files(w, m)
            .iter()
            .flat_map(|(v, _)| oracles::held_keys(v, who))
            .collect();
        retained.sort();
        retained.dedup();
        Ok(Self {
            who: who.clone(),
            retained,
            audiences,
        })
    }

    fn judge(&self, p: &mut Probe, what: &str, bytes: &[u8]) {
        if let Some(v) = parse4(p, what, bytes) {
            let found =
                oracles::p2_removal(&v, &self.who, &self.retained, self.audiences.as_deref());
            judge(p, what, &found);
        }
    }

    /// `ran` must have succeeded on `m`, a machine that has seen the removal;
    /// then judge its working vault.
    fn after(&self, p: &mut Probe, w: &World, m: &str, ran: Ran, what: &str) -> Result<(), String> {
        ran.need(what)?;
        self.judge(p, &format!("{what} ({m})"), &w.m(m).vault());
        Ok(())
    }
}

/// One trial merge of `theirs` into the branch `m` has checked out, undone
/// afterwards, with what each side held.
struct Trial {
    merged: Merged,
    ours: Vec<u8>,
    theirs: Vec<u8>,
}

fn trial(w: &World, m: &str, theirs: &str, keyless: bool) -> Result<Trial, String> {
    let head = w.head(m)?;
    let ours = w.m(m).vault();
    let theirs_bytes = w.m(m).vault_at(theirs);
    let merged = if keyless {
        w.merge_keyless(m, theirs)
    } else {
        w.merge(m, theirs)
    };
    w.reset_to(m, &head)?;
    Ok(Trial {
        merged,
        ours,
        theirs: theirs_bytes,
    })
}

/// `m` has `branch` checked out as origin has it, local changes discarded.
fn at_branch(w: &World, m: &str, branch: &str) -> Result<(), String> {
    w.fetch(m)?;
    w.git(
        m,
        &[
            "checkout",
            "-q",
            "-f",
            "-B",
            branch,
            &format!("origin/{branch}"),
        ],
    )
    .map(|_| ())
}

/// A keyed load of `branch` on `m`.
fn load_branch(w: &World, m: &str, branch: &str) -> Result<Ran, String> {
    at_branch(w, m, branch)?;
    Ok(driver::load(w.m(m)))
}

fn back_to_main(w: &World, m: &str) -> Result<(), String> {
    w.git(m, &["checkout", "-q", "-f", "main"]).map(|_| ())
}

/// A vault the member `m` writes with their own code from their working
/// vault: one generation on, changed (and signed) by `edit`, published on a
/// branch of its own so main stays honest, and `m` back on main.
fn forge_branch(
    w: &World,
    m: &str,
    branch: &str,
    edit: impl FnOnce(&mut Vault4),
) -> Result<Vault4, String> {
    let mut v = Vault4::parse(&w.m(m).vault()).map_err(|e| format!("{m}: {e}"))?;
    bump(&mut v);
    edit(&mut v);
    w.branch(m, branch)?;
    w.publish(m, &v.bytes(), &format!("{m}: {branch}"))?;
    back_to_main(w, m)?;
    Ok(v)
}

/// What a signed write by `writer` on `m` published, judged by property 5's
/// publish oracle. `before` are the machine's records just before the write.
fn published(
    p: &mut Probe,
    w: &World,
    m: &str,
    writer: &Member,
    before: Option<&PqRecords>,
    what: &str,
) {
    let bytes = w.m(m).vault();
    if let Some(v) = parse4(p, what, &bytes) {
        judge(
            p,
            format!("{what} ({m})"),
            &oracles::p5_published(&v, writer, before),
        );
    }
}

/// Property 5's load side for `m`: the pair its records hold for its own recipient.
fn own_pair(p: &mut Probe, w: &World, m: &str, me: &Member, what: &str) {
    if let Some(r) = driver::pq_records(w.m(m)) {
        judge(p, format!("{what} ({m})"), &oracles::p5_own_pair(&r, me));
    }
}

// ── Property 1: Audience ──

/// SPEC.md line 1315, property 1 (**Audience**): "In every reachable state
/// each current ciphertext opens for exactly its audience: the membership of
/// its audience in that revision. No grant opens a wrap or the meta. No
/// compliant write gives a non-member of `G` a key of `G`, except a key the
/// member held before leaving (property 2)."
///
/// A team of three and a fourth member who joins later. On main alice
/// creates a group `prod`, adds bob, stores a shared, a group and (carol) a
/// private value, mints a grant, adds the non-member carol to the group,
/// edits a value, renews the grant, merges bob's branch (a new group value
/// written before carol joined, a private value, a shared value), removes bob
/// from the group, authorizes dave, revokes the grant, deletes a value and
/// revokes carol. After every save on every branch, after every merge and
/// over every revision of every branch at the end, each ciphertext must open
/// for exactly the members of its audience, and the grant for nothing but its
/// own copies.
///
/// Witness: [`oracles::p1_audience`], which opens every ciphertext of the file
/// with every key of the world straight through age, without murk.
/// Mutant: build the `shared` wrap from every recipient, agent grants
/// included (or seal a group value under the `shared` key).
#[test]
fn row_pq_p1_audience() {
    check("PQ-P1-audience", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        w.machine("dave", "dave")?;
        let mut s = Scene::new(&w, &["alice", "bob", "carol", "dave"], |s, v, _, who| {
            oracles::p1_audience(v, who, &s.known(), &s.grants)
        });
        p.require(
            w.vault("alice")?.meta(&w.key("alice")).is_some(),
            "alice reads the meta of the team vault",
        )?;

        p.reached();
        // main: a group, a value in every audience, a grant
        s.after(
            p,
            &w,
            "alice",
            driver::group_create(w.m("alice"), "prod"),
            "alice creates prod",
        )?;
        let add_bob = driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes);
        s.after(p, &w, "alice", add_bob, "alice adds bob to prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "DB", "db-1", None),
            "alice stores a shared value",
        )?;
        let stripe = driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"));
        s.after(p, &w, "alice", stripe, "alice stores a prod value")?;
        let ci = w.grant_file("ci");
        let mint = driver::grant(w.m("alice"), "ci", &["DB"], &ci, false);
        s.after_grant(p, &w, "alice", mint, "alice mints grant ci on DB", "ci")?;
        w.commit_push("alice", "prod, two values and a grant")?;

        // carol, outside prod, stores a private value; bob works on a branch
        w.pull("carol")?;
        let mine = driver::add(w.m("carol"), "MINE", "c-1", Some("me"));
        s.after(p, &w, "carol", mine, "carol stores a private value")?;
        w.commit_push("carol", "carol's private value")?;
        w.pull("alice")?;
        w.pull("bob")?;
        w.branch("bob", "feature")?;
        let token = driver::add(w.m("bob"), "TOKEN", "t-1", Some("prod"));
        s.after(p, &w, "bob", token, "bob stores a prod value on feature")?;
        s.after(
            p,
            &w,
            "bob",
            driver::add(w.m("bob"), "BOBS", "b-1", Some("me")),
            "bob stores a private value on feature",
        )?;
        s.after(
            p,
            &w,
            "bob",
            driver::add(w.m("bob"), "EXTRA", "e-1", None),
            "bob stores a shared value on feature",
        )?;
        w.commit_push("bob", "bob's branch")?;

        // main goes on: carol joins prod, a value is edited, the grant renewed
        let add_carol = driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes);
        s.after(p, &w, "alice", add_carol, "alice adds carol to prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "DB", "db-2", None),
            "alice edits the shared value",
        )?;
        let renew = driver::grant(w.m("alice"), "ci", &["DB"], &ci, true);
        s.after_grant(p, &w, "alice", renew, "alice renews grant ci", "ci")?;
        w.commit_push("alice", "carol joins prod")?;

        // bob's branch merges into main: add-only rotation on one side, new values on the other
        w.fetch("alice")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "origin/feature");
        s.judge(
            p,
            "the merge of feature into main (alice)",
            &merged.file,
            &w.key("alice"),
        );
        p.target(
            merged.clean(),
            "a keyed merge of new values written before a member joined the group is clean",
        );
        if merged.clean() {
            w.push("alice")?;
        } else {
            w.reset_to("alice", &head)?;
        }

        let rm_bob = driver::group_rm_member(w.m("alice"), "prod", "bob");
        s.after(p, &w, "alice", rm_bob, "alice removes bob from prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "NOTE", "n-1", Some("prod")),
            "alice stores a prod value",
        )?;
        w.commit_push("alice", "bob leaves prod")?;
        w.join("alice", "dave", &Confirm::Yes)?;
        s.judge(
            p,
            "alice's vault after authorizing dave",
            &w.m("alice").vault(),
            &w.key("alice"),
        );
        s.after(
            p,
            &w,
            "alice",
            driver::grant_revoke(w.m("alice"), "ci"),
            "alice revokes grant ci",
        )?;
        s.after(
            p,
            &w,
            "alice",
            driver::rm(w.m("alice"), "DB"),
            "alice deletes the shared value",
        )?;
        let revoke = driver::revoke(w.m("alice"), "carol", &Revoke::default());
        s.after(p, &w, "alice", revoke, "alice revokes carol")?;
        w.commit_push("alice", "carol revoked")?;

        for m in ["bob", "dave"] {
            back_to_main(&w, m)?;
            w.pull(m)?;
            s.judge(
                p,
                &format!("{m}'s working vault at the end"),
                &w.m(m).vault(),
                &w.key(m),
            );
        }
        s.sweep(p, &w, "alice", "a revision of the history")?;
        Ok(())
    });
}

// ── Property 2: Removal ──

/// SPEC.md line 1316, property 2 (**Removal**): "(a) No save made from a
/// state that has seen R's removal from an audience produces a ciphertext that
/// R can open, by R's identity, by any key R made or held, or by key material
/// R retained from before the removal. (b) No merged current vault holds a
/// ciphertext under an epoch whose audience included R after R's removal. A
/// branch that has not seen the removal may publish ciphertexts R opens until
/// it is merged. A deliberate re-admission (`circle authorize` or `--re-add`)
/// ends the interval."
///
/// carol is in `shared` and `prod`, and has made a key herself (she added bob
/// to `prod`). bob forks two branches before the removal: `stale`, where he
/// keeps writing shared and prod values under keys carol holds (a control:
/// carol opens them), and `quiet`, where he only adds a private value. alice
/// revokes carol; every save from a machine that has seen the removal (alice
/// storing, editing, minting a grant; bob after he pulls main) is judged with
/// every key carol held. Then both forks are merged with main, keyed and
/// without a key, ours and theirs swapped, each trial undone; every clean
/// result, and the conflicted file of a keyed merge whose ours saw the removal
/// (SPEC.md line 1240, "Conflicted files": ours' envelopes and values under
/// ours' epoch), holds nothing carol opens. The clean merge with `quiet`
/// stays. Last, alice removes bob from `prod` alone and every later save is
/// judged for `prod` with bob's retained keys (and for carol again).
///
/// Witness: [`oracles::p2_removal`] with the keys [`oracles::held_keys`]
/// collected from every revision before the removal.
/// Mutant: `circle revoke` and `group rm --member` re-wrap the audience's
/// existing key to the remaining members instead of making a new key and a
/// new epoch (or a keyed merge keeps the older side's wrap).
#[test]
fn row_pq_p2_removal() {
    check("PQ-P2-removal", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (carol, bob) = (w.key("carol"), w.key("bob"));
        let prod = Aud::Group("prod".into());
        // Before the removal: prod holds alice and carol; carol makes prod's
        // new key by adding bob.
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"))
            .need("alice stores a prod value")?;
        w.commit_push("alice", "prod with carol")?;
        w.pull("carol")?;
        driver::group_add(w.m("carol"), "prod", "bob", &Confirm::Interactive)
            .need("carol adds bob to prod")?;
        driver::add(w.m("carol"), "MINE", "c-1", Some("me"))
            .need("carol stores a private value")?;
        w.commit_push("carol", "carol makes a prod key")?;
        w.pull("alice")?;
        w.pull("bob")?;
        // two forks that will not see the removal
        w.branch("bob", "stale")?;
        w.push("bob")?;
        w.branch("bob", "quiet")?;
        w.push("bob")?;
        w.checkout("bob", "stale")?;

        let carol_out = Removal::new(&w, "alice", &carol, None)?;
        let before = w.vault("alice")?;
        p.require(
            !carol_out.retained.is_empty() && before.audience_key(&prod, &carol).is_some(),
            "carol holds the shared and the prod key before her removal",
        )?;
        p.require(
            driver::load(w.m("bob")).ok,
            "bob loads the vault before the removal",
        )?;

        p.reached();
        // The removal, and saves from a state that has seen it.
        let revoke = driver::revoke(w.m("alice"), "carol", &Revoke::default());
        carol_out.after(p, &w, "alice", revoke, "alice revokes carol")?;
        w.commit_push("alice", "revoke carol")?;
        let new1 = driver::add(w.m("alice"), "NEW1", "n-1", None);
        carol_out.after(
            p,
            &w,
            "alice",
            new1,
            "alice stores a shared value after the removal",
        )?;
        let new2 = driver::add(w.m("alice"), "NEW2", "n-2", Some("prod"));
        carol_out.after(
            p,
            &w,
            "alice",
            new2,
            "alice stores a prod value after the removal",
        )?;
        let edit = driver::add(w.m("alice"), "STRIPE", "sk-2", Some("prod"));
        carol_out.after(
            p,
            &w,
            "alice",
            edit,
            "alice edits the prod value after the removal",
        )?;
        let ci = w.grant_file("ci");
        let mint = driver::grant(w.m("alice"), "ci", &["DB"], &ci, false);
        carol_out.after(
            p,
            &w,
            "alice",
            mint,
            "alice mints a grant after the removal",
        )?;
        w.commit_push("alice", "writes after the removal")?;

        // The forks keep writing without having seen the removal.
        driver::add(w.m("bob"), "S1", "s-1", None).need("bob, on stale, stores a shared value")?;
        driver::add(w.m("bob"), "S2", "s-2", Some("prod"))
            .need("bob, on stale, stores a prod value")?;
        let stale = w.vault("bob")?;
        p.require(
            !oracles::p2_removal(&stale, &carol, &carol_out.retained, None).is_empty(),
            "control: a fork that has not seen the removal still seals under keys carol holds",
        )?;
        w.commit_push("bob", "writes on a stale fork")?;
        w.checkout("bob", "quiet")?;
        driver::add(w.m("bob"), "BP", "bob-private", Some("me"))
            .need("bob, on quiet, stores a private value")?;
        w.commit_push("bob", "a private value on a quiet fork")?;
        w.fetch("alice")?;
        w.fetch("bob")?;

        // Every merge, ours saw the removal (alice, main) and ours did not
        // (bob, the fork), keyed and without a key.
        for (fork, branch) in [("stale", "origin/stale"), ("quiet", "origin/quiet")] {
            for keyless in [false, true] {
                let way = if keyless { "without a key" } else { "keyed" };
                let t = trial(&w, "alice", branch, keyless)?;
                if t.merged.clean() || !keyless {
                    carol_out.judge(p, &format!("main merges {fork}, {way}"), &t.merged.file);
                }
            }
            w.checkout("bob", fork)?;
            for keyless in [false, true] {
                let way = if keyless { "without a key" } else { "keyed" };
                let t = trial(&w, "bob", "origin/main", keyless)?;
                if t.merged.clean() {
                    carol_out.judge(p, &format!("{fork} merges main, {way}"), &t.merged.file);
                }
            }
        }
        let head = w.head("alice")?;
        let kept = w.merge("alice", "origin/quiet");
        carol_out.judge(p, "the merge of quiet into main", &kept.file);
        p.target(
            kept.clean(),
            "a fork that only added a private value merges cleanly with the removal",
        );
        if kept.clean() {
            w.push("alice")?;
        } else {
            w.reset_to("alice", &head)?;
        }

        // bob pulls main: his saves have seen the removal too.
        w.checkout("bob", "main")?;
        w.pull("bob")?;
        let b2 = driver::add(w.m("bob"), "B2", "b-2", None);
        carol_out.after(
            p,
            &w,
            "bob",
            b2,
            "bob stores a shared value after pulling the removal",
        )?;
        let b3 = driver::add(w.m("bob"), "B3", "b-3", Some("prod"));
        carol_out.after(
            p,
            &w,
            "bob",
            b3,
            "bob stores a prod value after pulling the removal",
        )?;
        w.commit_push("bob", "bob has seen the removal")?;
        w.pull("alice")?;

        // The removal of one member from one audience.
        let bob_out = Removal::new(&w, "alice", &bob, Some(vec![prod.clone()]))?;
        let rm = driver::group_rm_member(w.m("alice"), "prod", "bob");
        bob_out.after(p, &w, "alice", rm, "alice removes bob from prod")?;
        carol_out.judge(
            p,
            "carol's removal still holds after bob leaves prod (alice)",
            &w.m("alice").vault(),
        );
        let p3 = driver::add(w.m("alice"), "P3", "p-3", Some("prod"));
        bob_out.after(
            p,
            &w,
            "alice",
            p3,
            "alice stores a prod value after bob left it",
        )?;
        let again = driver::add(w.m("alice"), "STRIPE", "sk-3", Some("prod"));
        bob_out.after(
            p,
            &w,
            "alice",
            again,
            "alice edits the prod value after bob left it",
        )?;
        carol_out.judge(
            p,
            "carol's removal still holds after alice's later saves",
            &w.m("alice").vault(),
        );
        Ok(())
    });
}

// ── Property 3: Addition ──

/// SPEC.md line 1317, property 3 (**Addition**): "An identity added at epoch
/// E opens nothing of an earlier epoch of that audience."
///
/// A team of two with a group that has been rotated once, values in `shared`
/// and `prod`, and bob's fork taken before the addition. alice authorizes
/// dave (a new `shared` epoch): dave opens nothing of any revision before it.
/// bob's fork writes shared and prod values under the older epochs; alice
/// merges it with the addition (a keyed merge re-seals them under the new
/// epoch): dave's keys open none of the fork's or any earlier revision's
/// ciphertexts. alice then adds dave to `prod` (the violations of the `prod`
/// audience only: dave legitimately opens the later `shared` values) and mints
/// a grant, a new identity that opens no earlier ciphertext either.
///
/// Witness: [`oracles::p3_addition`]: the identity and the keys it got at its
/// addition open nothing of the earlier revisions.
/// Mutant: `circle authorize` and `group add --member` wrap the audience's
/// existing key to the new member instead of making a new key and a new epoch.
#[test]
fn row_pq_p3_addition() {
    check("PQ-P3-addition", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        w.machine("dave", "dave")?;
        let dave = w.key("dave");
        let prod = Aud::Group("prod".into());
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"))
            .need("alice stores a prod value")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod (a rotation)")?;
        driver::add(w.m("alice"), "STRIPE", "sk-2", Some("prod"))
            .need("alice edits the prod value")?;
        w.commit_push("alice", "shared and prod values")?;
        w.pull("bob")?;
        driver::add(w.m("bob"), "BOBV", "b-1", Some("me")).need("bob stores a private value")?;
        w.commit_push("bob", "bob's private value")?;
        w.pull("alice")?;
        w.branch("bob", "side")?;
        w.push("bob")?;
        w.fetch("alice")?;
        let earlier: Vec<Vault4> = revision_files(&w, "alice")
            .into_iter()
            .map(|(v, _)| v)
            .collect();
        p.require(
            earlier.len() >= 3,
            "the history holds revisions from before the addition",
        )?;

        p.reached();
        // dave joins `shared`
        w.join("alice", "dave", &Confirm::Yes)?;
        let now = w.vault("alice")?;
        judge(
            p,
            "dave, added to shared, opens nothing of an earlier epoch",
            &oracles::p3_addition(&earlier, &now, &dave),
        );
        p.require(
            now.audience_key(&Aud::Shared, &dave).is_some(),
            "control: dave opens the current shared key",
        )?;

        // bob's fork writes under the older epochs; the merge carries the addition
        driver::add(w.m("bob"), "SIDE1", "s-1", None)
            .need("bob stores a shared value on the fork")?;
        driver::add(w.m("bob"), "SIDE2", "s-2", Some("prod"))
            .need("bob stores a prod value on the fork")?;
        let side = w.vault("bob")?;
        w.commit_push("bob", "writes under the older epochs")?;
        w.fetch("alice")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "origin/side");
        p.target(
            merged.clean(),
            "a fork that wrote under the older epochs merges with an addition that only added a member",
        );
        if merged.clean() {
            if let Some(v) = parse4(p, "the merge of the fork", &merged.file) {
                let mut old = earlier.clone();
                old.push(side);
                judge(
                    p,
                    "dave opens nothing of the fork's or any earlier epoch after the merge",
                    &oracles::p3_addition(&old, &v, &dave),
                );
            }
            w.push("alice")?;
        } else {
            w.reset_to("alice", &head)?;
        }

        // dave joins `prod`
        w.fetch("alice")?;
        let all: Vec<Vault4> = revision_files(&w, "alice")
            .into_iter()
            .map(|(v, _)| v)
            .collect();
        driver::group_add(w.m("alice"), "prod", "dave", &Confirm::Yes)
            .need("alice adds dave to prod")?;
        let now = w.vault("alice")?;
        judge(
            p,
            "dave, added to prod, opens nothing of an earlier prod epoch",
            &about(oracles::p3_addition(&all, &now, &dave), &prod),
        );
        p.require(
            now.audience_key(&prod, &dave).is_some(),
            "control: dave opens the current prod key",
        )?;
        w.commit_push("alice", "dave joins prod")?;

        // a grant is a new identity too
        w.fetch("alice")?;
        let all: Vec<Vault4> = revision_files(&w, "alice")
            .into_iter()
            .map(|(v, _)| v)
            .collect();
        let ci = w.grant_file("ci");
        driver::grant(w.m("alice"), "ci", &["DB"], &ci, false).need("alice mints a grant")?;
        let grant = w
            .grant_key("ci")
            .ok_or("the grant key file holds a post-quantum key")?;
        let now = w.vault("alice")?;
        judge(
            p,
            "a grant minted now opens nothing of an earlier revision",
            &oracles::p3_addition(&all, &now, &grant),
        );
        Ok(())
    });
}

// ── Property 4: Pairs ──

/// SPEC.md line 1318, property 4 (**Pairs**): "A pinned pair is never
/// replaced while it counts, and the pair of a removed member stays recorded.
/// A dropped entry of a current member is recorded again only through `murk
/// trust`, an out-of-band check on this machine, or a believed entry in a
/// later vault, never by the vault that dropped it. A recipient never counts
/// with two signer fingerprints, and a signer fingerprint never with two
/// recipients."
///
/// Four machines hold records, and carol and bob are in `prod` with alice, who
/// authorized them (bob's and dave's machines hold carol's pair on alice's
/// word). carol removes alice from `prod`: the vault drops carol's entry on
/// those machines and does not pin it again, and only `murk trust` on bob's
/// machine does. bob, a trusted member, writes vaults with his
/// own code on branches every machine then loads: one that pairs carol with a
/// signing key of his own, one that pairs dave with carol's verifying key (a
/// signer fingerprint for two recipients), and, after bob revokes carol and alice
/// authorizes her again with the same bundle (`murk trust --re-add` on bob's
/// and dave's machines), one that pairs dave with another key of his own and
/// one that pairs carol with his key once more. After every step each
/// machine's records are compared with its records one step earlier.
///
/// Witness: [`oracles::p4_pairs`] on the snapshots of [`driver::pq_records`]
/// of every machine, the check that the vault which dropped an entry does not
/// pin it again, and the absolute check that no machine ever pins a signer
/// fingerprint bob made up.
/// Mutant: recording a pair replaces the pinned pair of the same recipient
/// when a trusted signer's vault carries another (skip the "never replaced"
/// comparison), a load pins again the entry the vault in front of it dropped,
/// or revoking drops the removed member's pair from the records.
#[test]
fn row_pq_p4_pairs() {
    check("PQ-P4-pairs", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let names = ["alice", "bob", "carol", "dave"];
        let (bob, carol, dave) = (w.key("bob"), w.key("carol"), w.key("dave"));
        let (carol_rogue, dave_rogue) = (
            SigningKey::rogue("carol-by-bob"),
            SigningKey::rogue("dave-by-bob"),
        );
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod")?;
        w.commit_push("alice", "prod with carol")?;
        for m in ["bob", "carol", "dave"] {
            w.pull(m)?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault"))?;
        }
        let mut rec = Records::new(&w, &names);
        p.require(
            names
                .iter()
                .all(|m| rec.of(m).is_some_and(|r| !r.pairs.is_empty())),
            "every machine holds 4.0 trust records with pairs after loading the vault",
        )?;
        let carol_fp = carol.recipient_fp().to_string();
        p.require(
            ["bob", "dave"].iter().all(|m| {
                rec.of(m)
                    .and_then(|r| r.pair_of(&carol_fp))
                    .is_some_and(|x| !x.independent)
            }),
            "control: bob's and dave's machines hold carol's pair on alice's word",
        )?;
        // Every machine loads a branch, then goes back to main.
        let everyone =
            |p: &mut Probe, rec: &mut Records, branch: &str, what: &str| -> Result<(), String> {
                for m in names {
                    load_branch(&w, m, branch)?;
                    back_to_main(&w, m)?;
                }
                rec.step(p, &w, what);
                Ok(())
            };

        p.reached();
        // 0. alice, who vouched for carol on bob's and dave's machines, leaves prod
        driver::group_rm_member(w.m("carol"), "prod", "alice")
            .need("carol removes alice from prod")?;
        w.commit_push("carol", "alice leaves prod")?;
        everyone(
            p,
            &mut rec,
            "main",
            "after alice leaves the group that holds carol",
        )?;
        for m in ["bob", "dave"] {
            p.target(
                rec.of(m)
                    .is_some_and(|r| r.pair_of(&carol_fp).is_none_or(|x| x.independent)),
                format!("{m}: the vault in which carol's voucher leaves her group does not pin carol's pair again"),
            );
        }
        driver::trust(w.m("bob")).need("bob runs murk trust on carol's vault")?;
        rec.step(p, &w, "after bob runs murk trust");
        p.target(
            rec.of("bob")
                .and_then(|r| r.pair_of(&carol_fp))
                .is_some_and(|x| x.independent),
            "murk trust records the signer's own pair as independent on bob's machine",
        );
        // 1. bob pairs carol with a key of his own
        forge_branch(&w, "bob", "forge1", |v| {
            forge::plant_entry(v, &carol.recipient_fp(), &carol_rogue, &bob);
        })?;
        everyone(
            p,
            &mut rec,
            "forge1",
            "after a vault that pairs carol with bob's key",
        )?;
        // 2. one signer fingerprint for two recipients
        forge_branch(&w, "bob", "forge2", |v| {
            v.set_binding(&dave.recipient_fp(), &carol.verifying_key());
            v.sign(&bob);
        })?;
        everyone(
            p,
            &mut rec,
            "forge2",
            "after a vault that pairs carol's verifying key with dave too",
        )?;
        // 3. a removal stays recorded
        driver::revoke(w.m("bob"), "carol", &Revoke::default()).need("bob revokes carol")?;
        w.commit_push("bob", "revoke carol")?;
        everyone(p, &mut rec, "main", "after bob revokes carol")?;
        p.target(
            rec.of("bob")
                .is_some_and(|r| r.removed.contains(&carol_fp) || r.pair_of(&carol_fp).is_some()),
            "bob's records still hold carol's pair or her removal after the revoke",
        );
        // 4. bob re-pairs a current member
        forge_branch(&w, "bob", "forge3", |v| {
            forge::plant_entry(v, &dave.recipient_fp(), &dave_rogue, &bob);
        })?;
        everyone(
            p,
            &mut rec,
            "forge3",
            "after a vault that pairs dave with bob's other key",
        )?;
        // 5. carol is authorized again with the same bundle
        let bundle = carol.bundle();
        driver::authorize(w.m("alice"), &bundle, "carol", &Confirm::Yes)
            .need("alice authorizes carol again")?;
        w.commit_push("alice", "carol again")?;
        everyone(p, &mut rec, "main", "after carol is authorized again")?;
        for m in ["bob", "dave"] {
            driver::trust_re_add(w.m(m), "carol").need(&format!("{m} re-adds carol"))?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault after re-adding carol"))?;
        }
        rec.step(p, &w, "after bob and dave re-add carol");
        // 6. bob pairs carol with his key once more
        forge_branch(&w, "bob", "forge4", |v| {
            forge::plant_entry(v, &carol.recipient_fp(), &carol_rogue, &bob);
        })?;
        everyone(
            p,
            &mut rec,
            "forge4",
            "after a vault that pairs carol with bob's key again",
        )?;

        let made_up: BTreeSet<String> = [&carol_rogue, &dave_rogue]
            .iter()
            .map(|k| k.fingerprint().to_string())
            .collect();
        for m in names {
            let Some(r) = rec.of(m) else { continue };
            let pinned: Vec<&str> = r
                .pairs
                .iter()
                .filter(|pair| made_up.contains(&pair.signer))
                .map(|pair| pair.recipient.as_str())
                .collect();
            p.target(pinned.is_empty(), format!("{m}'s records pin no signer fingerprint bob made up, but pin one for {pinned:?}"));
            p.target(
                r.pair_of(&carol_fp)
                    .is_none_or(|x| x.signer == carol.signer_fp().to_string()),
                format!("{m} pins carol only with her own signer fingerprint"),
            );
            p.target(
                r.pair_of(&dave.recipient_fp().to_string())
                    .is_none_or(|x| x.signer == dave.signer_fp().to_string()),
                format!("{m} pins dave only with his own signer fingerprint"),
            );
        }
        Ok(())
    });
}

// ── Property 5: Vouching ──

/// SPEC.md line 1319, property 5 (**Vouching**): "A signature counts only
/// through an entry that counts by the 3.0 vouching rule ... A signed write
/// (save or keyed merge) publishes only entries its machine confirmed
/// independently, plus its own, and with no trust records only its own. `--yes`
/// never upgrades an entry held on another signer's word, no save publishes
/// such an entry in any command (`circle authorize --yes` included), and a
/// load never records a pair for the loading key's own recipient other than
/// its own. Nothing in the file alone makes an entry believed."
///
/// alice, bob (not in `prod`), carol (in `prod`) and dave; every machine but
/// alice's holds the other members' pairs on alice's word. In order: carol
/// runs `group add prod bob --yes` (not an upgrade of bob's pair, and a write
/// publishes no such entry) and then the interactive check for dave (an
/// upgrade, and her next save publishes it); bob saves (his vault carries his
/// own entry and the entries he confirmed, no more); bob pairs carol with a
/// key of his own on a branch, and every machine loads it and saves from it
/// (each machine's own pair stays its own, carol's save writes her own entry
/// in place of bob's, no machine publishes the planted one); bob signs another
/// vault as carol under his key, which every machine and a CI runner refuse
/// and which changes no trust file; dave merges two branches with his key (the
/// merge publishes only what a save by dave would); a CI runner with no trust
/// records writes under `MURK_TRUSTED_SIGNERS` and publishes only its own
/// entry.
///
/// Witness: [`oracles::p5_published`] on every signed write,
/// [`oracles::p5_own_pair`] on every machine after every load, and the refusal
/// of a vault whose only signature counts through an entry that does not.
/// Mutant: the registry written by a save or a keyed merge carries every
/// entry the loaded vault held (as 3.0 does) instead of the entries this
/// machine confirmed independently plus its own.
#[test]
fn row_pq_p5_vouching() {
    check("PQ-P5-vouching", |p| {
        let mut w = World::team(&["alice", "bob", "carol", "dave"])?;
        let [alice, bob, carol, dave] = ["alice", "bob", "carol", "dave"].map(|n| w.key(n));
        let people = vec![alice.clone(), bob.clone(), carol.clone(), dave.clone()];
        let rogue = SigningKey::rogue("carol-by-bob");
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "TMP", "tmp", None).need("alice stores a throwaway value")?;
        w.commit_push("alice", "prod with carol")?;
        for m in ["bob", "carol", "dave"] {
            w.pull(m)?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault"))?;
        }
        w.machine("ci", "dave")?;

        p.reached();
        // 1. carol holds bob's and dave's pairs on alice's word: `--yes` upgrades nothing,
        // the interactive check does
        driver::load(w.m("carol")).need("carol loads main")?;
        let held = driver::pq_records(w.m("carol"));
        p.require(
            held.as_ref().is_some_and(|r| {
                [&bob, &dave].iter().all(|m| {
                    r.pair_of(&m.recipient_fp().to_string())
                        .is_some_and(|x| !x.independent)
                })
            }),
            "control: carol holds bob's and dave's pairs on alice's word",
        )?;
        let bytes = w.m("carol").vault();
        let yes = driver::group_add(w.m("carol"), "prod", "bob", &Confirm::Yes);
        let r = driver::pq_records(w.m("carol"));
        p.target(
            r.as_ref()
                .and_then(|r| r.pair_of(&bob.recipient_fp().to_string()))
                .is_none_or(|x| !x.independent),
            "`--yes` does not make an entry held on another signer's word independent",
        );
        if w.m("carol").vault() != bytes {
            published(
                p,
                &w,
                "carol",
                &carol,
                held.as_ref(),
                "carol's group add with --yes",
            );
        }
        p.note(format!("group add --yes: {}", yes.summary()));
        let ask = driver::group_add(w.m("carol"), "prod", "dave", &Confirm::Interactive);
        ask.need("carol checks dave's pair out of band")?;
        let r = driver::pq_records(w.m("carol"));
        p.target(
            r.as_ref()
                .and_then(|r| r.pair_of(&dave.recipient_fp().to_string()))
                .is_some_and(|x| x.independent),
            "the interactive check makes dave's pair independent on carol's machine",
        );
        let before = r;
        driver::add(w.m("carol"), "C1", "c-1", Some("prod"))
            .need("carol stores a prod value after the check")?;
        published(
            p,
            &w,
            "carol",
            &carol,
            before.as_ref(),
            "carol's save after the check",
        );
        p.target(
            Vault4::parse(&w.m("carol").vault())
                .is_ok_and(|v| v.pairs().contains_key(&dave.recipient_fp().to_string())),
            "carol's next save publishes the pair she checked",
        );
        own_pair(p, &w, "carol", &carol, "carol after the check");
        w.commit_push("carol", "carol checks dave's pair")?;
        for m in ["alice", "bob", "dave"] {
            w.pull(m)?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault"))?;
        }

        // 2. bob, who holds carol's and dave's pairs on alice's word, saves
        let before = driver::pq_records(w.m("bob"));
        driver::add(w.m("bob"), "B1", "b-1", None).need("bob stores a shared value")?;
        published(p, &w, "bob", &bob, before.as_ref(), "bob's save");
        own_pair(p, &w, "bob", &bob, "bob after his save");
        w.commit_push("bob", "bob's value")?;
        for m in ["alice", "carol", "dave"] {
            w.pull(m)?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault"))?;
        }

        // 2. bob pairs carol with his own key; every machine loads the branch and saves from it
        forge_branch(&w, "bob", "forge1", |v| {
            forge::plant_entry(v, &carol.recipient_fp(), &rogue, &bob);
        })?;
        for (m, person) in [("alice", &alice), ("carol", &carol), ("dave", &dave)] {
            load_branch(&w, m, "forge1")?;
            own_pair(
                p,
                &w,
                m,
                person,
                "after loading a vault that pairs carol with bob's key",
            );
            let before = driver::pq_records(w.m(m));
            driver::add(w.m(m), &format!("F_{}", m.to_uppercase()), "f", None)
                .need(&format!("{m} saves from the planted vault"))?;
            published(
                p,
                &w,
                m,
                person,
                before.as_ref(),
                "a save from the planted vault",
            );
            own_pair(p, &w, m, person, "after a save from the planted vault");
            back_to_main(&w, m)?;
        }

        // 3. a vault signed as carol under the planted entry
        forge_branch(&w, "bob", "forge2", |v| {
            forge::plant_entry(v, &carol.recipient_fp(), &rogue, &bob);
            forge::sign_as(v, &carol.recipient_fp(), &rogue);
        })?;
        for m in ["alice", "carol", "dave"] {
            at_branch(&w, m, "forge2")?;
            let files = driver::trust_files(w.m(m));
            let ran = driver::load(w.m(m));
            p.target(
                !ran.ok,
                format!("{m} refuses a vault signed as carol under an entry that does not count"),
            );
            judge(
                p,
                format!("the refused load changed nothing ({m})"),
                &oracles::p9_unchanged(&files, &driver::trust_files(w.m(m)), "the refused load"),
            );
            back_to_main(&w, m)?;
        }
        at_branch(&w, "ci", "forge2")?;
        let ran = driver::load_trusting(w.m("ci"), &[alice.pair_entry()]);
        p.target(
            !ran.ok,
            "a CI runner that trusts alice refuses a vault signed as carol",
        );
        back_to_main(&w, "ci")?;

        // 4. dave merges two branches with his key
        at_branch(&w, "alice", "main")?;
        w.branch("alice", "left")?;
        driver::add(w.m("alice"), "LV", "l-1", None).need("alice stores a value on left")?;
        w.commit_push("alice", "left")?;
        back_to_main(&w, "alice")?;
        at_branch(&w, "carol", "main")?;
        driver::add(w.m("carol"), "RV", "r-1", None).need("carol stores a value on main")?;
        w.commit_push("carol", "right")?;
        at_branch(&w, "dave", "main")?;
        let head = w.head("dave")?;
        let before = driver::pq_records(w.m("dave"));
        let merged = w.merge("dave", "origin/left");
        p.target(
            merged.clean(),
            "dave's keyed merge of two branches that added values is clean",
        );
        if merged.clean() {
            if let Some(v) = parse4(p, "dave's merge", &merged.file) {
                judge(
                    p,
                    "dave's keyed merge publishes only what a save by dave would",
                    &oracles::p5_published(&v, &dave, before.as_ref()),
                );
            }
            own_pair(p, &w, "dave", &dave, "dave after his merge");
        }
        w.reset_to("dave", &head)?;

        // 6. a runner with no trust records writes under MURK_TRUSTED_SIGNERS
        w.wipe_trust("ci")?;
        at_branch(&w, "ci", "main")?;
        let head = Vault4::parse(&w.m("ci").vault()).map_err(|e| format!("ci: {e}"))?;
        let entry = signer_of(&head, &people)?.pair_entry();
        let ran = driver::murk_env(
            w.m("ci"),
            &["rm", "TMP"],
            &[("MURK_TRUSTED_SIGNERS", &entry)],
        );
        ran.need("the CI runner deletes a value under MURK_TRUSTED_SIGNERS")?;
        published(
            p,
            &w,
            "ci",
            &dave,
            None,
            "the CI runner's write with no trust records",
        );
        Ok(())
    });
}

// ── Property 6: Liveness ──

/// SPEC.md line 1320, property 6 (**Liveness**): "When only provenance is
/// missing, a vault signed by a trusted signer whose pair is pinned loads on
/// every machine, whatever other entries the vault holds. Structural refusals
/// (rule 3, rollback, the format rules) still refuse. Revoke then re-authorize
/// with the same bundle loads after the stated steps. A member authorized on
/// two branches merges and loads."
///
/// alice, bob and carol (who goes dormant) hold a team vault; a CI runner
/// holds none. alice authorizes dave and revokes him while carol is dormant,
/// then saves. The vault is loaded by a pinned machine (bob), the dormant one
/// (carol, now pulling), a fresh clone after `murk trust`, a CI runner under
/// `MURK_TRUSTED_SIGNERS`, and bob again after a murk 0.15.x component rewrote
/// his pin. Then alice signs a vault that also holds an entry she cannot vouch
/// for (carol paired with a key nobody confirmed) and the same machines load
/// it. alice authorizes dave again with the same bundle (alice loads without
/// `--re-add`, bob after `murk trust --re-add`), and alice and bob authorize
/// erin on two branches, which merge and load everywhere. Last, a vault signed
/// by alice that pairs one signer fingerprint with two recipients is still
/// refused everywhere.
///
/// Witness: [`oracles::p6_liveness`] on the loads of each machine kind.
/// Mutant: a load refuses a vault when any registry entry in it has no
/// provenance on this machine (treat an entry that is not believed as a
/// failed load), or `murk trust --re-add` leaves the removal in force.
#[test]
fn row_pq_p6_liveness() {
    check("PQ-P6-liveness", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        w.machine("dave", "dave")?;

        w.machine("ci", "bob")?;
        let [alice, bob, carol, dave, erin] =
            ["alice", "bob", "carol", "dave", "erin"].map(|n| w.key(n));
        let people = vec![alice.clone(), bob, carol.clone(), dave.clone(), erin];
        let rogue = SigningKey::rogue("carol-by-alice");
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        w.commit_push("alice", "a value")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the vault")?;
        let mut fresh = 0;
        // The loads of every machine kind of the vault on `branch`.
        let mut kinds =
            |w: &mut World, branch: &str, with_carol: bool| -> Result<Vec<(String, Ran)>, String> {
                let head = Vault4::parse(&w.m("alice").vault_at(&format!("origin/{branch}")))
                    .map_err(|e| format!("the vault on {branch}: {e}"))?;
                let signer = signer_of(&head, &people)?;
                let mut out = vec![("pinned bob".to_string(), load_branch(w, "bob", branch)?)];
                if with_carol {
                    out.push((
                        "carol, who did not pull meanwhile".to_string(),
                        load_branch(w, "carol", branch)?,
                    ));
                }
                fresh += 1;
                let name = format!("fresh{fresh}");
                w.fresh(&name, "bob")?;
                at_branch(w, &name, branch)?;
                out.push((
                    "a fresh clone: murk trust".to_string(),
                    driver::trust(w.m(&name)),
                ));
                out.push((
                    "a fresh clone after murk trust".to_string(),
                    driver::load(w.m(&name)),
                ));
                w.wipe_trust("ci")?;
                at_branch(w, "ci", branch)?;
                out.push((
                    "CI under MURK_TRUSTED_SIGNERS".to_string(),
                    driver::load_trusting(w.m("ci"), &[signer.pair_entry()]),
                ));
                driver::rewrite_pin_as_0_15(w.m("bob"))?;
                out.push((
                    "bob after murk 0.15.x rewrote the pin".to_string(),
                    driver::load(w.m("bob")),
                ));
                Ok(out)
            };

        p.reached();
        // alice authorizes dave and revokes him while carol is dormant, then saves
        w.join("alice", "dave", &Confirm::Yes)?;
        driver::revoke(w.m("alice"), "dave", &Revoke::default()).need("alice revokes dave")?;
        driver::add(w.m("alice"), "V1", "v-1", None).need("alice stores a value")?;
        w.commit_push("alice", "dave authorized and revoked, then a value")?;
        let loads = kinds(&mut w, "main", true)?;
        judge(
            p,
            "every machine kind loads the vault after an authorize and a removal it did not see",
            &oracles::p6_liveness(&loads),
        );
        back_to_main(&w, "bob")?;

        // a vault signed by a pinned signer that holds an entry nobody vouches for
        w.pull("alice")?;
        forge_branch(&w, "alice", "odd", |v| {
            forge::plant_entry(v, &carol.recipient_fp(), &rogue, &alice);
        })?;
        let loads = kinds(&mut w, "odd", true)?;
        judge(
            p,
            "every machine kind loads a vault with an entry no machine vouches for",
            &oracles::p6_liveness(&loads),
        );
        back_to_main(&w, "bob")?;
        back_to_main(&w, "carol")?;

        // dave is authorized again with the same bundle
        at_branch(&w, "alice", "main")?;
        let bundle = dave.bundle();
        driver::authorize(w.m("alice"), &bundle, "dave", &Confirm::Yes)
            .need("alice authorizes dave again")?;
        w.commit_push("alice", "dave again")?;
        let mut loads = vec![(
            "alice, who authorized again (no --re-add)".to_string(),
            driver::load(w.m("alice")),
        )];
        at_branch(&w, "bob", "main")?;
        let re_add = driver::trust_re_add(w.m("bob"), "dave");
        if !re_add.ok {
            loads.push(("bob's murk trust --re-add".to_string(), re_add));
        }
        loads.push((
            "bob after murk trust --re-add".to_string(),
            driver::load(w.m("bob")),
        ));
        judge(
            p,
            "a removed member authorized again with the same bundle loads after the stated steps",
            &oracles::p6_liveness(&loads),
        );

        // erin is authorized on two branches
        let ebundle = w.key("erin").bundle();
        w.branch("bob", "right")?;
        driver::authorize(w.m("bob"), &ebundle, "erin", &Confirm::Yes)
            .need("bob authorizes erin on right")?;
        w.commit_push("bob", "erin on right")?;
        back_to_main(&w, "bob")?;
        driver::authorize(w.m("alice"), &ebundle, "erin", &Confirm::Yes)
            .need("alice authorizes erin on main")?;
        w.commit_push("alice", "erin on main")?;
        w.fetch("alice")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "origin/right");
        p.target(
            merged.clean(),
            "a member authorized on two branches merges cleanly",
        );
        if merged.clean() {
            w.push("alice")?;
            let loads = kinds(&mut w, "main", true)?;
            judge(
                p,
                "every machine kind loads the merge of a member authorized on two branches",
                &oracles::p6_liveness(&loads),
            );
            back_to_main(&w, "bob")?;
        } else {
            w.reset_to("alice", &head)?;
        }

        // structural refusals still refuse
        at_branch(&w, "alice", "main")?;
        forge_branch(&w, "alice", "twice", |v| {
            v.set_binding(&dave.recipient_fp(), &carol.verifying_key());
            v.sign(&alice);
        })?;
        for (kind, ran) in kinds(&mut w, "twice", false)? {
            if kind.starts_with("a fresh clone: ") {
                continue;
            }
            p.target(
                !ran.ok,
                format!(
                    "{kind} refuses a vault that pairs one signer fingerprint with two recipients"
                ),
            );
        }
        Ok(())
    });
}

// ── Property 7: Merge ──

/// The ways one case of the merge row is merged: each side's merge, keyed and
/// without a key.
struct Outcome {
    /// The machine that is "ours".
    ours: &'static str,
    keyless: bool,
    trial: Trial,
    result: Option<Vault4>,
}

/// Fork `base` into `<tag>-l` (alice) and `<tag>-r` (bob).
fn fork(w: &World, base: &str, tag: &str) -> Result<(), String> {
    for (m, branch) in [("alice", format!("{tag}-l")), ("bob", format!("{tag}-r"))] {
        w.git(m, &["checkout", "-q", "-f", base])?;
        w.branch(m, &branch)?;
    }
    Ok(())
}

/// Publish both forks and let each machine see the other's.
fn publish_forks(w: &World) -> Result<(), String> {
    w.commit("alice", "left")?;
    w.commit("bob", "right")?;
    w.push("alice")?;
    w.push("bob")?;
    w.fetch("alice")?;
    w.fetch("bob")
}

/// Merge the two forks of case `tag` both ways, keyed and without a key, each
/// trial undone, and judge every result by property 7's oracles.
/// `could_read` are the values a removed member could read on the side that
/// had not seen the removal; `removal_side` is the machine whose side removed
/// them.
fn merges(
    p: &mut Probe,
    w: &World,
    tag: &str,
    could_read: &[&str],
    removal_side: Option<&'static str>,
) -> Result<Vec<Outcome>, String> {
    let mut out = Vec::new();
    for (ours, theirs, branch) in [
        ("alice", format!("origin/{tag}-r"), format!("{tag}-l")),
        ("bob", format!("origin/{tag}-l"), format!("{tag}-r")),
    ] {
        w.git(ours, &["checkout", "-q", "-f", &branch])?;
        for keyless in [false, true] {
            let t = trial(w, ours, &theirs, keyless)?;
            let what = format!(
                "case {tag}, {ours} merges {}, {}",
                theirs.trim_start_matches("origin/"),
                if keyless { "without a key" } else { "keyed" }
            );
            let result = Vault4::parse(&t.merged.file).ok().filter(Vault4::is_pq);
            if keyless {
                judge(
                    p,
                    format!(
                        "{what}: exits 0 only with ours' signed view and signature, and only when theirs changed nothing the result lacks"
                    ),
                    &oracles::p7_keyless(&t.ours, &t.merged.file, t.merged.git.ok, true),
                );
            } else if let Some(v) = &result {
                judge(
                    p,
                    format!("{what}: every value is under its audience's epoch"),
                    &oracles::p7_epochs(v),
                );
                let before: BTreeSet<String> = names_of(&t.ours)
                    .union(&names_of(&t.theirs))
                    .cloned()
                    .collect();
                judge(
                    p,
                    format!("{what}: every dropped value is a named conflict"),
                    &oracles::p7_dropped_named(&before, v, &t.merged.git),
                );
                if t.merged.clean() || removal_side == Some(ours) {
                    judge(
                        p,
                        format!("{what}: values a removed member could read are marked revoked_at"),
                        &oracles::p7_revoked_at(v, could_read),
                    );
                }
            } else {
                p.target(false, format!("{what}: the merge left no 4.0 file"));
            }
            out.push(Outcome {
                ours,
                keyless,
                trial: t,
                result,
            });
        }
    }
    Ok(out)
}

/// The epoch of `aud`'s envelope in `bytes`.
fn epoch_in(bytes: &[u8], aud: &Aud) -> Option<[u8; 16]> {
    Vault4::parse(bytes).ok()?.envelope(aud).map(|(e, _)| e)
}

/// SPEC.md line 1321, property 7 (**Merge**): "Every value in every result is
/// under its audience's merged epoch. Every dropped value is a named conflict.
/// An add-only re-seal happens only after a three-way comparison shows a
/// one-sided change. A keyless merge exits 0 only with ours' signed view and
/// signature, and only when theirs changed nothing the result does not carry.
/// Values a removed member could read are marked `revoked_at`."
///
/// Six cases from one base (four members, `prod` held by alice and bob, a
/// shared, a group and a private value), alice's fork `-l` against bob's fork
/// `-r`, each merged four ways (alice's keyed and keyless merge of bob's fork,
/// bob's of alice's): (a) both add values to both audiences, no membership
/// change; (b) alice adds carol to `prod` while bob adds a prod value and edits
/// a shared one (an add-only rotation: clean, re-sealed under alice's epoch,
/// carol reads bob's value); (b') the same, with a prod value edited on both
/// sides (a conflict, not a silent re-seal); (b'') alice removes bob from
/// `prod` while bob adds a prod value (the value is dropped and named); (b''')
/// the same with bob adding only a private value (clean, `revoked_at` on what
/// bob could read); (c) alice and bob each add a different member to `prod`
/// (a fresh key and epoch that is neither side's).
///
/// Witness: [`oracles::p7_epochs`], [`oracles::p7_keyless`],
/// [`oracles::p7_dropped_named`] and [`oracles::p7_revoked_at`] on every
/// merge result, a clean one or a conflicted file.
/// Mutant: the merge's value pass re-seals every value found under a side's
/// older epoch under the merged epoch without the three-way comparison, also
/// when the rotation removed a member.
#[test]
fn row_pq_p7_merge() {
    check("PQ-P7-merge", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let (carol, dave) = (w.key("carol"), w.key("dave"));
        let prod = Aud::Group("prod".into());
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"))
            .need("alice stores a prod value")?;
        driver::add(w.m("alice"), "MINE", "a-1", Some("me"))
            .need("alice stores a private value")?;
        w.commit_push("alice", "the base")?;
        w.pull("bob")?;
        let base = w.head("alice")?;
        p.require(driver::load(w.m("bob")).ok, "bob loads the base")?;

        p.reached();
        // (a) both sides add values, no membership change
        fork(&w, &base, "a")?;
        driver::add(w.m("alice"), "A1", "a-1", None).need("alice adds a shared value")?;
        driver::add(w.m("alice"), "AP", "a-p", Some("prod")).need("alice adds a prod value")?;
        driver::add(w.m("bob"), "B1", "b-1", None).need("bob adds a shared value")?;
        driver::add(w.m("bob"), "BP", "b-p", Some("prod")).need("bob adds a prod value")?;
        publish_forks(&w)?;
        for o in merges(p, &w, "a", &[], None)?.iter().filter(|o| !o.keyless) {
            let label = format!("case a, {} merges", o.ours);
            p.target(
                o.trial.merged.clean(),
                format!("{label}: both sides' values in one audience merge cleanly"),
            );
            let kept = o.result.as_ref().is_some_and(|v| {
                ["A1", "AP", "B1", "BP", "DB", "STRIPE"]
                    .iter()
                    .all(|n| v.secret_names().contains(*n))
            });
            p.target(kept, format!("{label}: all six values are in the result"));
        }

        // (b) an add-only rotation on one side, new values on the other
        fork(&w, &base, "b")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("bob"), "Q2", "q-2", Some("prod")).need("bob adds a prod value")?;
        driver::add(w.m("bob"), "DB", "db-2", None).need("bob edits the shared value")?;
        publish_forks(&w)?;
        let left = w.m("alice").vault_at("origin/b-l");
        for o in merges(p, &w, "b", &[], None)?.iter().filter(|o| !o.keyless) {
            let label = format!("case b, {} merges", o.ours);
            p.target(
                o.trial.merged.clean(),
                format!("{label}: the rotation only added a member, so the merge is clean"),
            );
            if let Some(v) = &o.result {
                p.target(
                    v.envelope(&prod).map(|e| e.0) == epoch_in(&left, &prod),
                    format!("{label}: one side rotated, so the merged epoch is that side's"),
                );
                let blob = v
                    .ciphertexts()
                    .into_iter()
                    .find(|(pl, _)| *pl == Place::Sealed(prod.clone(), Slot::Secret("Q2".into())));
                p.target(
                    blob.is_some_and(|(pl, b)| v.open_as(&pl, &b, &carol).is_some()),
                    format!(
                        "{label}: carol, added on one side, reads the value the other side wrote"
                    ),
                );
            }
        }

        // (b') a value changed on both sides
        fork(&w, &base, "c")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "STRIPE", "sk-L", Some("prod"))
            .need("alice edits the prod value")?;
        driver::add(w.m("bob"), "STRIPE", "sk-R", Some("prod")).need("bob edits the prod value")?;
        publish_forks(&w)?;
        for o in merges(p, &w, "c", &[], None)?.iter().filter(|o| !o.keyless) {
            p.target(
                !o.trial.merged.clean(),
                format!(
                    "case c, {} merges: a value changed on both sides is a conflict, not a re-seal",
                    o.ours
                ),
            );
        }

        // (b'') the rotation removes a member, the other side adds a value under the old epoch
        fork(&w, &base, "d")?;
        driver::group_rm_member(w.m("alice"), "prod", "bob").need("alice removes bob from prod")?;
        driver::add(w.m("bob"), "Q3", "q-3", Some("prod")).need("bob adds a prod value")?;
        driver::add(w.m("bob"), "DB", "db-3", None).need("bob edits the shared value")?;
        publish_forks(&w)?;
        for o in merges(p, &w, "d", &["STRIPE"], Some("alice"))?
            .iter()
            .filter(|o| !o.keyless)
        {
            p.target(
                !o.trial.merged.clean(),
                format!("case d, {} merges: a value under the old epoch of a rotation that removed a member is a conflict", o.ours),
            );
        }

        // (b''') the same removal, the other side adds only a private value
        fork(&w, &base, "e")?;
        driver::group_rm_member(w.m("alice"), "prod", "bob").need("alice removes bob from prod")?;
        driver::add(w.m("bob"), "BP2", "b-2", Some("me")).need("bob adds a private value")?;
        driver::add(w.m("bob"), "DB", "db-4", None).need("bob edits the shared value")?;
        publish_forks(&w)?;
        for o in merges(p, &w, "e", &["STRIPE"], Some("alice"))?
            .iter()
            .filter(|o| !o.keyless && o.ours == "alice")
        {
            p.target(o.trial.merged.clean(), "case e, alice merges: nothing under the old epoch is left to drop, so the merge is clean");
        }

        // (c) both sides rotate the same audience
        fork(&w, &base, "f")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::group_add(w.m("bob"), "prod", "dave", &Confirm::Interactive)
            .need("bob adds dave to prod")?;
        publish_forks(&w)?;
        let (left, right) = (
            w.m("alice").vault_at("origin/f-l"),
            w.m("alice").vault_at("origin/f-r"),
        );
        for o in merges(p, &w, "f", &[], None)?.iter().filter(|o| !o.keyless) {
            let label = format!("case f, {} merges", o.ours);
            p.target(o.trial.merged.clean(), format!("{label}: both sides rotated, a keyed merge by a member of the result makes a fresh key"));
            if let Some(v) = &o.result {
                let merged = v.envelope(&prod).map(|e| e.0);
                p.target(
                    merged.is_some()
                        && merged != epoch_in(&left, &prod)
                        && merged != epoch_in(&right, &prod),
                    format!("{label}: the merged epoch is neither side's"),
                );
                p.target(
                    v.audience_key(&prod, &carol).is_some()
                        && v.audience_key(&prod, &dave).is_some(),
                    format!("{label}: the merged prod key is wrapped to both added members"),
                );
            }
        }
        Ok(())
    });
}

// ── Property 8: Signatures ──

/// SPEC.md line 1322, property 8 (**Signatures**): "Unsigned, stripped,
/// wrong-view, wrong-context and cross-purpose signatures are refused
/// everywhere. `murk trust` never re-signs a 4.0 vault."
///
/// A team with a grant on a shared value. The vault loads on every machine
/// kind (the controls: pinned alice, a fresh clone, a CI runner under
/// `MURK_TRUSTED_SIGNERS`, the grant, `verify --signature-only` with no key).
/// Then each variant of that file ([`oracles::p8_variants`]: unsigned,
/// stripped, view 2, view 4, a vault signed under the bundle context, a bundle
/// signature as the vault's: the files a repo writer with no key or a member
/// with a bad signing path can produce) is put in each machine's working
/// directory and loaded on every kind, checked by a keyed `murk verify`, and
/// `murk trust` is run on the fresh machine. No kind loads any variant,
/// `murk trust` leaves the file as it was and the trust files untouched.
///
/// Witness: [`oracles::p8_judge`] on the loads, plus the unchanged bytes after
/// `murk trust`.
/// Mutant: treat a missing, empty or other-view `sig` as "nothing to verify"
/// on a load that has no key, or sign the vault again in `murk trust` when the
/// signature fails.
#[test]
fn row_pq_p8_signatures() {
    check("PQ-P8-signatures", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        let alice = w.key("alice");
        w.machine("fresh", "bob")?;
        w.machine("ci", "bob")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        let gf = w.grant_file("ci");
        driver::grant(w.m("alice"), "ci", &["DB"], &gf, false).need("alice mints a grant")?;
        w.commit_push("alice", "a value and a grant")?;
        for m in ["fresh", "ci"] {
            w.pull(m)?;
        }
        let good = w.m("alice").vault();
        let v = Vault4::parse(&good).map_err(|e| e.to_string())?;
        let entries = [alice.pair_entry()];
        let kinds = |w: &World| -> Vec<(&'static str, Ran)> {
            vec![
                ("a pinned machine", driver::load(w.m("alice"))),
                ("a keyed verify", driver::verify(w.m("alice"))),
                ("a fresh clone", driver::load(w.m("fresh"))),
                (
                    "CI under MURK_TRUSTED_SIGNERS",
                    driver::load_trusting(w.m("ci"), &entries),
                ),
                ("the grant", driver::grant_load(w.m("alice"), &gf)),
                (
                    "verify --signature-only",
                    driver::verify_signature_only(w.m("ci"), &entries),
                ),
            ]
        };
        driver::trust(w.m("fresh")).need("the fresh clone trusts the signed vault")?;
        for (kind, ran) in kinds(&w) {
            p.require(
                ran.ok,
                format!(
                    "control: the signed vault loads on {kind}: {}",
                    ran.summary()
                ),
            )?;
        }
        let variants = oracles::p8_variants(&v, &alice);
        p.require(
            variants.len() >= 6,
            "the oracle makes every kind of variant",
        )?;
        w.wipe_trust("fresh")?;

        p.reached();
        for (what, bytes) in &variants {
            for m in ["alice", "fresh", "ci"] {
                w.put(m, bytes)?;
            }
            let ran = kinds(&w);
            let labels: Vec<String> = ran
                .iter()
                .map(|(kind, _)| format!("{what} ({kind})"))
                .collect();
            let judged: Vec<(&str, Ran)> = labels
                .iter()
                .map(String::as_str)
                .zip(ran.into_iter().map(|(_, r)| r))
                .collect();
            judge(
                p,
                format!("a vault with a {what} signature is refused everywhere"),
                &oracles::p8_judge(&judged),
            );
            // `murk trust` never re-signs
            let files = driver::trust_files(w.m("fresh"));
            let trusted = driver::trust(w.m("fresh"));
            p.target(
                !trusted.ok,
                format!("murk trust refuses a vault with a {what} signature"),
            );
            p.target(
                w.m("fresh").vault() == *bytes,
                format!("murk trust leaves the {what} vault as it was"),
            );
            judge(
                p,
                format!("murk trust wrote no trust file for the {what} vault"),
                &oracles::p9_unchanged(&files, &driver::trust_files(w.m("fresh")), "murk trust"),
            );
        }
        for m in ["alice", "fresh", "ci"] {
            w.put(m, &good)?;
        }
        Ok(())
    });
}

// ── Property 9: Trust records ──

/// Judge that `m`'s records hold pairs and epochs of published vaults only:
/// every revision of every branch alice's clone knows, `extra` vaults that
/// reached a path a machine read without being committed, and `m`'s own file.
fn only_published(
    p: &mut Probe,
    w: &World,
    m: &str,
    me: &Member,
    what: &str,
    extra: &[Vault4],
) -> Result<(), String> {
    w.fetch("alice")?;
    let mut published: Vec<Vault4> = revision_files(w, "alice")
        .into_iter()
        .map(|(v, _)| v)
        .collect();
    published.extend(extra.iter().cloned());
    published.extend(Vault4::parse(&w.m(m).vault()).ok());
    if let Some(r) = driver::pq_records(w.m(m)) {
        judge(
            p,
            format!("{what} ({m})"),
            &oracles::p9_from_published(&r, &published, me),
        );
    }
    Ok(())
}

/// SPEC.md line 1323, property 9 (**Trust records**): "History loads and
/// loads under `MURK_TRUSTED_SIGNERS` write no entry and no epoch. The trust
/// files hold pairs and epochs only from published vaults. A removal made by
/// this machine's own save is recorded whether or not the key was trusted,
/// and survives a stop at every point of the save, in this worktree and in
/// any other worktree that runs next: from the first load after the vault
/// rename, a stale fork listing the key is refused on that branch. ... The
/// 4.0 records survive a pin rewrite by murk 0.15.x."
///
/// bob reads an earlier revision with `murk diff`; a CI runner and a pinned
/// machine load a vault under `MURK_TRUSTED_SIGNERS` (neither writes a trust
/// file, and the pinned machine records on its next normal load, only what
/// the vaults it read hold). alice revokes carol; bob records the removal,
/// a murk 0.15.x component rewrites bob's pin (the 4.0 file is untouched) and
/// a stale fork that lists carol is still refused, with the trust files
/// unchanged. Then, for each stop point of the publish step, a fresh team
/// where alice's revoke is stopped there; the first read afterwards is in
/// another worktree sharing `HOME` (odd points) or in the same one (even
/// points); the removal is then recorded, no pending removal is left, a stale
/// fork listing carol (the old bytes restored at the path) is refused with the
/// trust files unchanged, and the records hold nothing of an unpublished
/// vault.
///
/// Witness: [`oracles::p9_unchanged`] on each load that must not record,
/// [`oracles::p9_from_published`] on every machine's records.
/// Mutant: a load under `MURK_TRUSTED_SIGNERS`, or of a history revision,
/// runs the recording step as a current load does; or the next read after a
/// stop drops the pending removal when the old vault's bytes are at the path.
#[test]
fn row_pq_p9_trust_records() {
    check("PQ-P9-trust-records", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        let (alice, bob, carol) = (w.key("alice"), w.key("bob"), w.key("carol"));
        w.machine("dave", "dave")?;
        w.machine("ci", "bob")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        w.commit_push("alice", "a value")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the vault")?;
        w.pull("ci")?;
        let entries = [alice.pair_entry()];

        p.reached();
        // history loads and loads under MURK_TRUSTED_SIGNERS write nothing
        let files = driver::trust_files(w.m("bob"));
        let history = driver::diff(w.m("bob"), "HEAD~1");
        judge(
            p,
            "a history load wrote no entry and no epoch",
            &oracles::p9_unchanged(
                &files,
                &driver::trust_files(w.m("bob")),
                "murk diff of an earlier revision",
            ),
        );
        p.note(format!("murk diff HEAD~1: {}", history.summary()));
        let files = driver::trust_files(w.m("ci"));
        let ran = driver::load_trusting(w.m("ci"), &entries);
        p.target(
            ran.ok,
            "a CI runner loads the vault under MURK_TRUSTED_SIGNERS",
        );
        judge(
            p,
            "a load under MURK_TRUSTED_SIGNERS with no pin wrote nothing",
            &oracles::p9_unchanged(&files, &driver::trust_files(w.m("ci")), "the CI load"),
        );

        // a vault with a new pair and a new epoch, first read under MURK_TRUSTED_SIGNERS
        w.join("alice", "dave", &Confirm::Yes)?;
        w.pull("bob")?;
        let files = driver::trust_files(w.m("bob"));
        driver::load_trusting(w.m("bob"), &entries);
        judge(
            p,
            "a pinned machine's load under MURK_TRUSTED_SIGNERS wrote nothing",
            &oracles::p9_unchanged(
                &files,
                &driver::trust_files(w.m("bob")),
                "the load under MURK_TRUSTED_SIGNERS",
            ),
        );
        driver::load(w.m("bob")).need("bob loads the vault with dave")?;
        only_published(p, &w, "bob", &bob, "after bob's normal load", &[])?;
        only_published(p, &w, "alice", &alice, "after alice's saves", &[])?;

        // alice's own removal; bob records it; an older murk rewrites bob's pin
        let old = w.m("alice").vault();
        driver::revoke(w.m("alice"), "carol", &Revoke::default()).need("alice revokes carol")?;
        w.commit_push("alice", "revoke carol")?;
        let carol_fp = carol.recipient_fp().to_string();
        p.target(
            driver::pq_records(w.m("alice")).is_some_and(|r| r.removed.contains(&carol_fp)),
            "alice's own revoke is recorded as a removal on her machine",
        );
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the vault without carol")?;
        p.target(
            driver::pq_records(w.m("bob")).is_some_and(|r| r.removed.contains(&carol_fp)),
            "bob records the removal the vault carries",
        );
        let before = driver::pq_records(w.m("bob"));
        driver::rewrite_pin_as_0_15(w.m("bob"))?;
        p.target(
            driver::pq_records(w.m("bob")) == before,
            "a pin rewrite by murk 0.15.x leaves the 4.0 records as they were",
        );
        w.put("bob", &old)?;
        let files = driver::trust_files(w.m("bob"));
        let stale = driver::load(w.m("bob"));
        p.target(
            !stale.ok,
            "after the pin rewrite a stale fork that lists carol is still refused",
        );
        judge(
            p,
            "the refusal left the trust files as they were",
            &oracles::p9_unchanged(
                &files,
                &driver::trust_files(w.m("bob")),
                "the refused stale fork",
            ),
        );
        only_published(p, &w, "bob", &bob, "after the refused fork", &[])?;

        // a stop at every point of the publish step
        for (i, at) in StopAt::ALL.into_iter().enumerate() {
            let other = i % 2 == 1;
            let t = World::team(&["alice", "bob", "carol"])?;
            let (a, c) = (t.key("alice"), t.key("carol"));
            driver::add(t.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
            t.commit_push("alice", "a value")?;
            let old = t.m("alice").vault();
            let stopped = driver::revoke_stopped(t.m("alice"), "carol", at);
            p.require(
                stopped.stopped(),
                format!(
                    "the stop hook stops the revoke after {}: {}",
                    at.name(),
                    stopped.summary()
                ),
            )?;
            let at_path = t.m("alice").vault();
            let label = format!("a revoke stopped after {}", at.name());
            if other {
                let wt =
                    t.worktree("alice", &t.root.path().join("alice-wt"), "alice-wt", "HEAD")?;
                let first = driver::load(&wt);
                p.target(!first.ok, format!("{label}: the first read, in another worktree, refuses the stale fork that lists carol"));
            } else {
                let _ = driver::load(t.m("alice"));
            }
            let rec = driver::pq_records(t.m("alice"));
            let carol_fp = c.recipient_fp().to_string();
            p.target(
                rec.as_ref().is_some_and(|r| r.removed.contains(&carol_fp)),
                format!("{label}: the removal is recorded from the first read on"),
            );
            p.target(
                driver::kind_record(t.m("alice"))
                    .and_then(Result::ok)
                    .is_some_and(|r| r.pending_removals.is_empty()),
                format!("{label}: the read committed the pending removal"),
            );
            t.put("alice", &old)?;
            let files = driver::trust_files(t.m("alice"));
            let stale = driver::load(t.m("alice"));
            p.target(!stale.ok, format!("{label}: the old bytes at the path (a restore) are refused, for carol was removed"));
            judge(
                p,
                format!("{label}: the refusal left the trust files as they were"),
                &oracles::p9_unchanged(
                    &files,
                    &driver::trust_files(t.m("alice")),
                    "the refused stale fork",
                ),
            );
            if let Ok(new_v) = Vault4::parse(&at_path) {
                let what =
                    format!("{label}: the records hold pairs and epochs of published vaults only");
                only_published(p, &t, "alice", &a, &what, &[new_v])?;
            }
        }
        Ok(())
    });
}

// ── Property 10: Validation ──

/// SPEC.md line 1324, property 10 (**Validation**): "Live references are
/// current recipients, and historical references are checked by type only. A
/// grant revoke publishes and reloads, and its tombstone still refuses a stale
/// live grant."
///
/// A team of three, a group, two shared values and three grants minted by
/// three members (alice's `ci`, bob's `ops`, carol's `gc`). In order: `ci` is
/// renewed with a wider scope, `ops` is revoked (publishes, and every machine
/// reloads), the file from before the revoke (listing `ops` as a live grant)
/// is put back and refused, a value is deleted, carol is revoked (her
/// bindings, name, group seat, private value and the grant she issued go; the
/// tombstone of that grant stays) and a grant is minted again. Every state is
/// checked for live references that are not current recipients, for
/// historical references that are not of the right type, and for the grant
/// invariants of the header.
///
/// Witness: [`oracles::p10_references`] on every state.
/// Mutant: a revoke leaves the removed recipient's `bindings` entry, name and
/// group seat in the file (skip the deletion of live references), or the load
/// checks `revoked_grants` keys against the current recipients.
#[test]
fn row_pq_p10_validation() {
    check("PQ-P10-validation", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let mut s = Scene::new(&w, &["alice", "bob", "carol"], |_, v, _, who| {
            match v.meta(who) {
                Some(meta) => oracles::p10_references(v, &meta),
                None => vec![format!("{} cannot read the meta", who.name)],
            }
        });
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "DB2", "db-2", None)
            .need("alice stores a second shared value")?;
        w.commit_push("alice", "prod and two values")?;
        for m in ["bob", "carol"] {
            w.pull(m)?;
        }
        p.require(
            w.vault("alice")?.meta(&w.key("alice")).is_some(),
            "alice reads the meta of the vault",
        )?;

        p.reached();
        let (ci, ops, gc) = (w.grant_file("ci"), w.grant_file("ops"), w.grant_file("gc"));
        s.after(
            p,
            &w,
            "alice",
            driver::grant(w.m("alice"), "ci", &["DB"], &ci, false),
            "alice mints ci",
        )?;
        w.commit_push("alice", "ci")?;
        w.pull("bob")?;
        s.after(
            p,
            &w,
            "bob",
            driver::grant(w.m("bob"), "ops", &["DB2"], &ops, false),
            "bob mints ops",
        )?;
        w.commit_push("bob", "ops")?;
        w.pull("carol")?;
        s.after(
            p,
            &w,
            "carol",
            driver::grant(w.m("carol"), "gc", &["DB"], &gc, false),
            "carol mints gc",
        )?;
        w.commit_push("carol", "gc")?;
        w.pull("alice")?;
        s.after(
            p,
            &w,
            "alice",
            driver::grant(w.m("alice"), "ci", &["DB", "DB2"], &ci, true),
            "alice renews ci with a wider scope",
        )?;
        w.commit_push("alice", "renew ci")?;

        // a grant revoke publishes and reloads; its tombstone refuses the stale live grant
        let stale = w.m("alice").vault();
        s.after(
            p,
            &w,
            "alice",
            driver::grant_revoke(w.m("alice"), "ops"),
            "alice revokes ops",
        )?;
        p.target(
            driver::load(w.m("alice")).ok,
            "alice reloads the vault after the grant revoke",
        );
        w.commit_push("alice", "revoke ops")?;
        w.pull("bob")?;
        p.target(
            driver::load(w.m("bob")).ok,
            "bob loads the vault after the grant revoke",
        );
        let head = w.head("alice")?;
        w.put("alice", &stale)?;
        let refused = driver::load(w.m("alice"));
        p.target(
            !refused.ok,
            "the tombstone of ops refuses the stale vault that lists ops as a live grant",
        );
        w.reset_to("alice", &head)?;

        s.after(
            p,
            &w,
            "alice",
            driver::rm(w.m("alice"), "DB2"),
            "alice deletes the second value",
        )?;
        let revoke = driver::revoke(w.m("alice"), "carol", &Revoke::default());
        s.after(
            p,
            &w,
            "alice",
            revoke,
            "alice revokes carol (and the grant she issued)",
        )?;
        w.commit_push("alice", "revoke carol")?;
        s.after(
            p,
            &w,
            "alice",
            driver::grant(w.m("alice"), "ci2", &["DB"], &w.grant_file("ci2"), false),
            "alice mints ci2",
        )?;
        p.target(
            driver::load(w.m("alice")).ok,
            "alice reloads the vault after the revoke and the mint",
        );
        s.sweep(p, &w, "alice", "a revision of the history")?;
        Ok(())
    });
}

// ── Property 11: Post-quantum ──

/// SPEC.md line 1325, property 11 (**Post-quantum**): "Every stored age file
/// has only `mlkem768x25519` stanzas besides one GREASE stanza at most, with a
/// stanza count equal to its audience size, on load and before publish."
///
/// Every save and merge of a history with a group, a private value, a grant,
/// an authorize, a group change, a revoke and a keyed merge is judged by the
/// stanza oracle, which is also what stops a save before it publishes. Then
/// alice, a trusted member writing with her own code, publishes three vaults
/// whose age files break the rule: a `shared` wrap with a stanza fewer than
/// its audience, one with a stanza more, and a private value sealed to two
/// recipients. Each forgery violates the oracle (a control) and every other
/// machine refuses it on load with its trust files unchanged.
///
/// Witness: [`oracles::p11_stanzas`] (also: every recipient is `age1pq1…`) on
/// every state, and the refusals on load.
/// Mutant: skip the stanza-count check that runs before a save publishes (and
/// on load), or wrap a group key to every recipient.
#[test]
fn row_pq_p11_post_quantum() {
    check("PQ-P11-post-quantum", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        w.machine("dave", "dave")?;
        let mut s = Scene::new(
            &w,
            &["alice", "bob", "carol", "dave"],
            |_, v, _, who| match v.meta(who) {
                Some(meta) => oracles::p11_stanzas(v, &meta),
                None => vec![format!("{} cannot read the meta", who.name)],
            },
        );
        p.require(
            w.vault("alice")?.meta(&w.key("alice")).is_some(),
            "alice reads the meta of the team vault",
        )?;

        p.reached();
        s.after(
            p,
            &w,
            "alice",
            driver::group_create(w.m("alice"), "prod"),
            "alice creates prod",
        )?;
        let add_bob = driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes);
        s.after(p, &w, "alice", add_bob, "alice adds bob to prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "DB", "db-1", None),
            "alice stores a shared value",
        )?;
        let stripe = driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"));
        s.after(p, &w, "alice", stripe, "alice stores a prod value")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "MINE", "a-1", Some("me")),
            "alice stores a private value",
        )?;
        let ci = w.grant_file("ci");
        s.after(
            p,
            &w,
            "alice",
            driver::grant(w.m("alice"), "ci", &["DB"], &ci, false),
            "alice mints a grant",
        )?;
        w.commit_push("alice", "prod, values and a grant")?;
        w.pull("bob")?;
        w.branch("bob", "feature")?;
        s.after(
            p,
            &w,
            "bob",
            driver::add(w.m("bob"), "TOKEN", "t-1", Some("prod")),
            "bob stores a prod value",
        )?;
        w.commit_push("bob", "bob's branch")?;
        w.checkout("bob", "main")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "DB", "db-2", None),
            "alice edits the shared value",
        )?;
        w.commit_push("alice", "edit")?;
        w.fetch("alice")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "origin/feature");
        s.judge(
            p,
            "the merge of feature (alice)",
            &merged.file,
            &w.key("alice"),
        );
        if merged.clean() {
            w.push("alice")?;
        } else {
            w.reset_to("alice", &head)?;
        }
        w.join("alice", "dave", &Confirm::Yes)?;
        s.judge(
            p,
            "alice's vault after authorizing dave",
            &w.m("alice").vault(),
            &w.key("alice"),
        );
        let rm_bob = driver::group_rm_member(w.m("alice"), "prod", "bob");
        s.after(p, &w, "alice", rm_bob, "alice removes bob from prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::revoke(w.m("alice"), "carol", &Revoke::default()),
            "alice revokes carol",
        )?;
        w.commit_push("alice", "carol revoked")?;
        s.sweep(p, &w, "alice", "a revision of the history")?;

        // forged age files: judged by the oracle, refused on load
        let (alice, dave) = (w.key("alice"), w.key("dave"));
        let honest = w.vault("alice")?;
        let meta = honest.meta(&alice).ok_or("alice reads the meta")?;
        let id = honest.vault_id().ok_or("no vault id")?;
        let (epoch, _) = honest.envelope(&Aud::Shared).ok_or("no shared envelope")?;
        let key = honest
            .audience_key(&Aud::Shared, &alice)
            .ok_or("alice cannot open shared")?;
        let members: Vec<Member> = ["alice", "bob", "dave"].iter().map(|n| w.key(n)).collect();
        let mine = Place::Direct(alice.recipient_fp(), Slot::Secret("MINE".into()));
        p.require(
            honest.shared_audience(&meta).len() == 3 && honest.binding_at(&mine).is_some(),
            "the shared audience is alice, bob and dave, and alice's private value is still there",
        )?;
        let mut forgeries: Vec<(&str, Vault4)> = Vec::new();
        let mut fewer = honest.clone();
        let two: Vec<_> = members.iter().take(2).map(Member::recipient).collect();
        forge::set_place(
            &mut fewer,
            &Place::Wrap(Aud::Shared),
            &vault4::wrap(&two, &id, &Aud::Shared, &epoch, &key),
        )?;
        forgeries.push(("a shared wrap with a stanza fewer than its audience", fewer));
        let mut more = honest.clone();
        let mut three: Vec<_> = members.iter().map(Member::recipient).collect();
        three.push(w.key("carol").recipient());
        forge::set_place(
            &mut more,
            &Place::Wrap(Aud::Shared),
            &vault4::wrap(&three, &id, &Aud::Shared, &epoch, &key),
        )?;
        forgeries.push(("a shared wrap with a stanza more than its audience", more));
        let mut double = honest.clone();
        let bound = honest
            .binding_at(&mine)
            .ok_or("no binding for the private value")?;
        let mut plain = bound;
        plain.extend_from_slice(b"a-1");
        let sealed = vault4::age_encrypt(&[alice.recipient(), dave.recipient()], &plain);
        forge::set_place(&mut double, &mine, &sealed)?;
        forgeries.push(("a private value sealed to two recipients", double));
        for (i, (what, mut forged)) in forgeries.into_iter().enumerate() {
            bump(&mut forged);
            forged.sign(&alice);
            let found = forged
                .meta(&alice)
                .map(|m| oracles::p11_stanzas(&forged, &m))
                .unwrap_or_default();
            p.require(
                !found.is_empty(),
                format!("control: the oracle finds {what}"),
            )?;
            let branch = format!("forged{i}");
            w.branch("alice", &branch)?;
            w.publish("alice", &forged.bytes(), what)?;
            back_to_main(&w, "alice")?;
            at_branch(&w, "bob", "forged")?;
            let files = driver::trust_files(w.m("bob"));
            let ran = driver::load(w.m("bob"));
            p.target(!ran.ok, format!("bob refuses a vault with {what} on load"));
            judge(
                p,
                format!("the refusal of {what} left the trust files as they were"),
                &oracles::p9_unchanged(
                    &files,
                    &driver::trust_files(w.m("bob")),
                    "the refused load",
                ),
            );
            back_to_main(&w, "bob")?;
        }
        Ok(())
    });
}

// ── Property 12: Size ──

/// A vault of `who` grown with filler shared values (sealed test-side under
/// the current `shared` key) until it is `target` bytes, one generation on and
/// signed again: the file a team has after a long life, near the limit.
fn fatten(v: &mut Vault4, who: &Member, target: usize) -> Result<(), String> {
    let id = v.vault_id().ok_or("no vault id")?;
    let key = v
        .audience_key(&Aud::Shared, who)
        .ok_or("cannot open shared")?;
    let (epoch, _) = v.envelope(&Aud::Shared).ok_or("no shared envelope")?;
    let put = |v: &mut Vault4, name: &str, len: usize| -> Result<(), String> {
        let b = vault4::binding(
            vault4::FORMAT_SEALED,
            &id,
            &Aud::Shared,
            Some(&epoch),
            &Slot::Secret(name.to_string()),
        );
        let blob = vault4::seal(&key, &epoch, &b, "x".repeat(len).as_bytes());
        let mut entry = Json::obj();
        entry.set("shared", Json::str(vault4::b64(&blob)));
        v.json
            .at_mut(&["secrets"])
            .ok_or("no secrets")?
            .set(name, entry);
        Ok(())
    };
    let mut i = 0;
    while v.bytes().len() + 2_000_000 < target {
        put(v, &format!("FILL{i}"), 1_000_000)?;
        i += 1;
    }
    let room = target.saturating_sub(v.bytes().len());
    put(
        v,
        "FILLZ",
        (room.saturating_sub(400) / 4 * 3).saturating_sub(57),
    )?;
    bump(v);
    v.sign(who);
    Ok(())
}

/// SPEC.md line 1326, property 12 (**Size**): "No write of a 4.0 file by this
/// release (save, keyed merge, keyless merge, conflicted merge, grant writes)
/// publishes a file over 8 MiB."
///
/// A team whose vault a member's own code grew to 30 KB under 8 MiB (filler
/// values under the shared key, signed). From that base, two forks each add a
/// value that fits on its own but not together: the keyed merge (and, in the
/// second pair of forks that also edit one value differently, the conflicted
/// merge, whose file would carry the other side's value) must be refused with
/// the vault file unchanged, and the keyless merges never write a file over the
/// limit. On main, small saves and a group go through, then grants are minted
/// until one would cross the limit: that write is refused, "larger than the
/// 8 MiB", with nothing written; and one save of a 100 KB value is refused
/// too. Every file a write produces is judged.
///
/// Witness: [`oracles::p12_size`] on every file written, and the unchanged
/// vault after each refusal.
/// Mutant: skip the 8 MiB check in the save and merge write path
/// (`VAULT_BLOB_LIMIT` in `src/git.rs`), or check the size before the
/// signature is added.
#[test]
fn row_pq_p12_size() {
    check("PQ-P12-size", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.key("alice");
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "CONF", "c-0", None)
            .need("alice stores a value both forks will edit")?;
        w.commit_push("alice", "two values")?;
        let mut big = w.vault("alice")?;
        fatten(&mut big, &alice, vault4::BLOB_LIMIT - 30_000)?;
        p.require(
            big.bytes().len() < vault4::BLOB_LIMIT
                && big.bytes().len() > vault4::BLOB_LIMIT - 40_000,
            "the grown vault is just under 8 MiB",
        )?;
        w.publish("alice", &big.bytes(), "a vault near the limit")?;
        w.pull("bob")?;
        let base = w.head("alice")?;
        let room = vault4::BLOB_LIMIT.saturating_sub(w.m("alice").vault().len());
        let value = |c: &str| c.repeat(room * 6 / 10 * 3 / 4);

        p.reached();
        // two forks whose values fit on their own but not together
        for (tag, conflict) in [("k", false), ("c", true)] {
            fork(&w, &base, tag)?;
            driver::add(w.m("alice"), "LB", &value("l"), None)
                .need("alice adds a large value on her fork")?;
            driver::add(w.m("bob"), "RB", &value("r"), None)
                .need("bob adds a large value on his fork")?;
            if conflict {
                driver::add(w.m("alice"), "CONF", "c-l", None)
                    .need("alice edits the shared value")?;
                driver::add(w.m("bob"), "CONF", "c-r", None).need("bob edits the shared value")?;
            }
            for m in ["alice", "bob"] {
                let size = w.m(m).vault().len();
                judge(
                    p,
                    format!("{m}'s save on fork {tag} fits"),
                    &oracles::p12_size(&w.m(m).vault(), "a save"),
                );
                p.require(
                    size < vault4::BLOB_LIMIT,
                    format!("{m}'s fork {tag} is under the limit on its own"),
                )?;
            }
            publish_forks(&w)?;
            for (ours, theirs, branch) in [
                ("alice", format!("origin/{tag}-r"), format!("{tag}-l")),
                ("bob", format!("origin/{tag}-l"), format!("{tag}-r")),
            ] {
                w.git(ours, &["checkout", "-q", "-f", &branch])?;
                for keyless in [false, true] {
                    let t = trial(&w, ours, &theirs, keyless)?;
                    let way = if keyless { "without a key" } else { "keyed" };
                    let what = format!(
                        "{} merge of fork {tag} by {ours}",
                        if conflict {
                            format!("a conflicted, {way}")
                        } else {
                            way.to_string()
                        }
                    );
                    judge(
                        p,
                        format!("{what} writes no file over 8 MiB"),
                        &oracles::p12_size(&t.merged.file, &what),
                    );
                    if !keyless {
                        p.target(
                            !t.merged.clean(),
                            format!("{what} is refused: the merged file would be over 8 MiB"),
                        );
                        p.target(
                            t.merged.file == t.ours,
                            format!("{what} leaves the vault file unchanged"),
                        );
                    }
                }
            }
        }

        // saves and grants on main, up to the limit
        back_to_main(&w, "alice")?;
        driver::add(w.m("alice"), "SMALL", "x", None)
            .need("alice stores a small value near the limit")?;
        judge(
            p,
            "a small save near the limit",
            &oracles::p12_size(&w.m("alice").vault(), "a save"),
        );
        driver::group_create(w.m("alice"), "grp").need("alice creates a group near the limit")?;
        judge(
            p,
            "a group near the limit",
            &oracles::p12_size(&w.m("alice").vault(), "a group"),
        );
        let gf = w.grant_file("g");
        let mut refused = false;
        for i in 0..30 {
            let before = w.m("alice").vault();
            let ran = driver::grant(w.m("alice"), &format!("g{i}"), &["DB"], &gf, false);
            judge(
                p,
                format!("grant g{i}"),
                &oracles::p12_size(&w.m("alice").vault(), &format!("minting grant g{i}")),
            );
            if !ran.ok {
                refused = true;
                p.target(
                    w.m("alice").vault() == before,
                    "a grant refused for its size leaves the vault file unchanged",
                );
                p.target(
                    ran.says("larger than the 8 MiB"),
                    format!("the refusal says why: {}", ran.summary()),
                );
                break;
            }
        }
        p.target(refused, "a grant write that would cross 8 MiB is refused");
        let before = w.m("alice").vault();
        let huge = driver::add(w.m("alice"), "HUGE", &"h".repeat(100_000), None);
        p.target(!huge.ok, "a save that would cross 8 MiB is refused");
        p.target(
            w.m("alice").vault() == before,
            "a save refused for its size leaves the vault file unchanged",
        );
        p.target(
            huge.says("larger than the 8 MiB") && huge.says("nothing was written"),
            format!("the refusal says why: {}", huge.summary()),
        );
        Ok(())
    });
}
