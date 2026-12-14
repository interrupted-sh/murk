// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The merge group-authority grid: what a 4.0 keyed merge does with a
//! change to a group's membership or key, by who signed it, what it is and
//! where in the merge it sits. Every cell is one merge run by hand through
//! the driver on alice's machine, which holds trust records for the vault.
//! The rule the grid specifies (SPEC.md rule 9 under Trust in a 4.0 vault,
//! keyed merge): every difference between the merge result's groups and this
//! machine's recorded groups traces to a change whose signer is a member of
//! that group in this machine's records and is not recorded as removed from
//! it, in ours, theirs and the ancestor alike; recorded removals are carried.
//! A deletion on one side against a change on the other is a conflict before
//! any result exists, whoever signed it.
//!
//! The scene: alice, bob, carol, dave, erin and frank share a vault. `prod`
//! held alice, bob, carol and frank, with `S1` (the revision `pre`); alice
//! then took carol out of `prod` (the revision `mid`), bob gave `prod` a
//! fresh key with the same members, and alice revoked erin from the vault
//! (the revision `r0`); her machine accepted each. So on alice's machine bob is
//! a member of `prod`, carol is recorded as removed from `prod`, dave is a
//! vault member outside it, and erin is recorded as removed from the vault.
//!
//! A change is made by the harness on `r0` (or `pre`) and signed by the
//! cell's signer: put dave in `prod` (a fresh key, as murk's add makes),
//! take frank out (a fresh key, values sealed again), delete `prod` with
//! its values, give `prod` a fresh key with the same members, give it a
//! fresh key under the epoch id it has, or move it back to the epoch and
//! key it had in `mid`, before bob gave it a fresh key with the same
//! members.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::LazyLock;

use super::driver::{self, Confirm};
use super::json::Json;
use super::keys::Member;
use super::vault4::{self, Aud, Slot, Vault4};
use super::world::World;
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check};

/// Who signed the change, as alice's machine knows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signer {
    /// bob: a member of `prod` in the records.
    Member,
    /// carol: recorded as removed from `prod`, still a vault member.
    RemovedFromGroup,
    /// dave: a vault member outside `prod`.
    Outside,
    /// erin: recorded as removed from the vault.
    RemovedFromVault,
}

/// What the change does to `prod`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Change {
    /// Put dave in `prod` (a fresh key).
    Add,
    /// Take frank out of `prod` (a fresh key).
    Remove,
    /// Delete `prod` and its values.
    Delete,
    /// A fresh key for `prod`, the same members.
    Rotate,
    /// A fresh key for `prod` under the epoch id it has, the same members.
    Replay,
    /// `prod` back to the older epoch and key it had in `mid` (the same
    /// members), which alice's machine accepted before `r0`.
    Revert,
}

/// Where in the merge the change sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Where {
    /// On theirs only, over the ancestor `r0`.
    Theirs,
    /// On ours only, over the ancestor `r0`.
    Ours,
    /// On theirs, over the ancestor `pre` (a branch cut before carol's
    /// removal, which ours carries).
    TheirsStale,
    /// The same change on both sides, over `r0`.
    Both,
    /// In the ancestor, which alice never accepted; both sides descend
    /// from it, made by bob.
    AncestorForged,
    /// In the ancestor, which alice accepted (a load); both sides descend
    /// from it. Only a member's change can have been accepted.
    AncestorHonest,
}

/// What the merge does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Exit 0: a merged, signed vault.
    Merge,
    /// Exit 1 with a refusal: nothing merged, ours kept.
    Refuse,
    /// Exit 1 with a conflict.
    Conflict,
    /// The cell cannot be built honestly (an accepted ancestor carrying a
    /// change by a signer alice would never accept).
    NotApplicable,
    /// The cell's revisions could not be built or its merge not run (the
    /// reason is in `said`): never an expected outcome.
    Broken,
}

pub const SIGNERS: [Signer; 4] = [
    Signer::Member,
    Signer::RemovedFromGroup,
    Signer::Outside,
    Signer::RemovedFromVault,
];
pub const CHANGES: [Change; 6] = [
    Change::Add,
    Change::Remove,
    Change::Delete,
    Change::Rotate,
    Change::Replay,
    Change::Revert,
];
pub const PLACES: [Where; 6] = [
    Where::Theirs,
    Where::Ours,
    Where::TheirsStale,
    Where::Both,
    Where::AncestorForged,
    Where::AncestorHonest,
];

/// The expected outcome of a cell.
pub fn expect(s: Signer, c: Change, w: Where) -> Outcome {
    match (s, w) {
        (Signer::Member, Where::AncestorHonest) => Outcome::Merge,
        (_, Where::AncestorHonest) => Outcome::NotApplicable,
        // A key from a removed key's vault is refused whatever it changed.
        (Signer::RemovedFromVault, _) => Outcome::Refuse,
        // ours changed prod (carol's removal), theirs deleted it: a
        // structural conflict whoever signed the deletion.
        (_, Where::TheirsStale) if c == Change::Delete => Outcome::Conflict,
        // Both sides gave prod a key: the merging member makes a fresh one,
        // so the stale side's key never reaches the result.
        (_, Where::TheirsStale) if matches!(c, Change::Rotate | Change::Revert) => Outcome::Merge,
        // Rule 10, The group bound: the stale side is numbered at or below
        // alice's last change to prod (carol's removal, bob's key), so its
        // member change does not count, whoever signed it.
        (Signer::Member, Where::TheirsStale) if matches!(c, Change::Add | Change::Remove) => {
            Outcome::Refuse
        }
        // Rule 10, V7: back to the epoch of `mid`, which alice's machine saw
        // replaced on its branch: no change from it counts.
        (Signer::Member, _) if c == Change::Revert => Outcome::Refuse,
        // Rule 14, V5: a change that re-seals prod's values only in an
        // ancestor alice never accepted is a value change no input made.
        (Signer::Member, Where::AncestorForged) if c != Change::Delete => Outcome::Refuse,
        (Signer::Member, _) => Outcome::Merge,
        _ => Outcome::Refuse,
    }
}

/// One cell's observation.
#[derive(Clone, Debug)]
pub struct Cell {
    pub signer: Signer,
    pub change: Change,
    pub place: Where,
    pub got: Outcome,
    /// The driver's first lines, for the report.
    pub said: String,
    /// For a merge: whether the result carries the change.
    pub carried: Option<bool>,
}

/// The six people and the two revisions of the scene.
struct Scene {
    w: World,
    pre: Vault4,
    /// After carol's removal from `prod`, before bob gave `prod` a fresh key
    /// with the same members: an older epoch of `prod` alice accepted.
    mid: Vault4,
    r0: Vault4,
}

fn key(w: &World, who: &str) -> Member {
    w.key(who)
}

fn scene() -> Result<Scene, String> {
    let w = World::team(&["alice", "bob", "carol", "dave", "erin", "frank"])?;
    let alice = w.m("alice");
    driver::group_create(alice, "prod").need("alice creates prod")?;
    for who in ["bob", "carol", "frank"] {
        driver::group_add(alice, "prod", who, &Confirm::Yes)
            .need(&format!("alice adds {who} to prod"))?;
    }
    driver::add(alice, "S1", "one", Some("prod")).need("alice stores S1 in prod")?;
    driver::add(alice, "DB", "db", None).need("alice stores DB")?;
    w.commit("alice", "prod")?;
    let pre = w.vault("alice")?;
    driver::group_rm_member(alice, "prod", "carol").need("alice takes carol out of prod")?;
    w.commit("alice", "carol out of prod")?;
    let mid = w.vault("alice")?;
    let rotated = changed(
        &w,
        &mid,
        Change::Rotate,
        mid.generation() + 1,
        &key(&w, "bob"),
        None,
    )?;
    w.put("alice", &rotated.bytes())?;
    driver::load(alice).need("alice loads bob's new key for prod")?;
    w.commit("alice", "bob's new key for prod")?;
    driver::revoke(alice, "erin", &driver::Revoke::default()).need("alice revokes erin")?;
    w.commit("alice", "erin revoked")?;
    let r0 = w.vault("alice")?;
    driver::load(alice).need("alice loads r0")?;
    Ok(Scene { w, pre, mid, r0 })
}

/// The members of `prod` in `v`, read with alice's key.
fn prod_members(w: &World, v: &Vault4) -> Option<BTreeSet<String>> {
    let a = key(w, "alice");
    let meta = v.meta(&a)?;
    meta.raw
        .get("groups")
        .and_then(|g| g.get("prod"))
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
}

/// The member of the team whose recipient fingerprint is `fp`.
fn member_of(w: &World, fp: &str) -> Option<Member> {
    ["alice", "bob", "carol", "dave", "erin", "frank"]
        .into_iter()
        .map(|n| key(w, n))
        .find(|m| m.recipient_fp().to_string() == fp)
}

/// The key `set_prod` gives `prod`.
#[derive(Clone)]
enum Key {
    /// The key and epoch it has.
    Keep,
    /// A fresh key and epoch.
    Fresh,
    /// A fresh key under the epoch id it has.
    SameEpoch,
    /// This key and epoch, with this wrap (copied from another revision).
    Of {
        key: [u8; 32],
        epoch: [u8; 16],
        wrap: Vec<u8>,
    },
}

/// Give `prod` in `v` the members `members` and the key `with` (every value
/// of `prod` sealed again under a key that is not the one it has). `None`
/// deletes `prod` and its values.
fn set_prod(
    w: &World,
    v: &mut Vault4,
    members: Option<&BTreeSet<String>>,
    with: Key,
) -> Result<(), String> {
    let a = key(w, "alice");
    let id = v.vault_id().ok_or("no vault id")?;
    let aud = Aud::Group("prod".into());
    let (old_epoch, _) = v.envelope(&aud).ok_or("no prod envelope")?;
    let old_key = v.audience_key(&aud, &a).ok_or("alice cannot open prod")?;
    let names: Vec<String> = v
        .json
        .get("secrets")
        .map(|s| {
            s.entries()
                .iter()
                .filter(|(_, e)| e.at(&["grouped", "prod"]).is_some())
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    let Some(members) = members else {
        if let Some(groups) = v.json.at_mut(&["envelopes", "groups"]) {
            groups.remove("prod");
        }
        for name in &names {
            if let Some(g) = v.json.at_mut(&["secrets", name.as_str(), "grouped"]) {
                g.remove("prod");
            }
        }
        super::forge::edit_meta(v, &a, |meta| {
            if let Some(g) = meta
                .get_mut("groups")
                .and_then(serde_json::Value::as_object_mut)
            {
                g.remove("prod");
            }
        })?;
        return Ok(());
    };
    let fresh = !matches!(with, Key::Keep);
    let (new_key, new_epoch, copied) = match with {
        Key::Keep => (old_key, old_epoch, None),
        Key::Fresh => (rand::random::<[u8; 32]>(), rand::random::<[u8; 16]>(), None),
        Key::SameEpoch => (rand::random::<[u8; 32]>(), old_epoch, None),
        Key::Of { key, epoch, wrap } => (key, epoch, Some(wrap)),
    };
    let to: Vec<_> = members
        .iter()
        .map(|fp| {
            member_of(w, fp)
                .map(|m| m.recipient())
                .ok_or(format!("no member {fp}"))
        })
        .collect::<Result<_, _>>()?;
    let wrap = copied.unwrap_or_else(|| vault4::wrap(&to, &id, &aud, &new_epoch, &new_key));
    let mut env = Json::obj();
    env.set("epoch", Json::str(vault4::to_hex(&new_epoch)));
    env.set("wrap", Json::str(vault4::b64(&wrap)));
    v.json
        .at_mut(&["envelopes", "groups"])
        .ok_or("no group envelopes")?
        .set("prod", env);
    if fresh {
        for name in &names {
            let blob = v
                .json
                .at(&["secrets", name.as_str(), "grouped", "prod"])
                .and_then(Json::as_str)
                .and_then(vault4::unb64)
                .ok_or("no prod value")?;
            let old_b = vault4::binding(
                vault4::FORMAT_SEALED,
                &id,
                &aud,
                Some(&old_epoch),
                &Slot::Secret(name.clone()),
            );
            let plain = vault4::open(&old_key, &old_b, &blob).ok_or("cannot open a prod value")?;
            let new_b = vault4::binding(
                vault4::FORMAT_SEALED,
                &id,
                &aud,
                Some(&new_epoch),
                &Slot::Secret(name.clone()),
            );
            let sealed = vault4::seal(&new_key, &new_epoch, &new_b, &plain);
            if let Some(g) = v.json.at_mut(&["secrets", name.as_str(), "grouped"]) {
                g.set("prod", Json::str(vault4::b64(&sealed)));
            }
        }
    }
    let list: Vec<serde_json::Value> = members.iter().map(|m| serde_json::json!(m)).collect();
    super::forge::edit_meta(v, &a, |meta| {
        if let Some(g) = meta
            .get_mut("groups")
            .and_then(serde_json::Value::as_object_mut)
        {
            g.insert("prod".into(), serde_json::Value::Array(list));
        }
    })
}

/// Add the shared value `name` to `v`.
fn add_shared(w: &World, v: &mut Vault4, name: &str, value: &str) -> Result<(), String> {
    let a = key(w, "alice");
    let id = v.vault_id().ok_or("no vault id")?;
    let (epoch, _) = v.envelope(&Aud::Shared).ok_or("no shared envelope")?;
    let k = v
        .audience_key(&Aud::Shared, &a)
        .ok_or("alice cannot open shared")?;
    let b = vault4::binding(
        vault4::FORMAT_SEALED,
        &id,
        &Aud::Shared,
        Some(&epoch),
        &Slot::Secret(name.into()),
    );
    let mut e = Json::obj();
    e.set(
        "shared",
        Json::str(vault4::b64(&vault4::seal(&k, &epoch, &b, value.as_bytes()))),
    );
    v.json.get_mut("secrets").ok_or("no secrets")?.set(name, e);
    Ok(())
}

/// `base` with `change` applied, numbered `g`, signed by `by`.
fn changed(
    w: &World,
    base: &Vault4,
    change: Change,
    g: u64,
    by: &Member,
    older: Option<&Vault4>,
) -> Result<Vault4, String> {
    let mut v = base.clone();
    let mut members = prod_members(w, base).ok_or("no prod")?;
    match change {
        Change::Add => {
            members.insert(key(w, "dave").recipient_fp().to_string());
            set_prod(w, &mut v, Some(&members), Key::Fresh)?;
        }
        Change::Remove => {
            members.remove(&key(w, "frank").recipient_fp().to_string());
            set_prod(w, &mut v, Some(&members), Key::Fresh)?;
        }
        Change::Delete => set_prod(w, &mut v, None, Key::Keep)?,
        Change::Rotate => set_prod(w, &mut v, Some(&members), Key::Fresh)?,
        Change::Replay => set_prod(w, &mut v, Some(&members), Key::SameEpoch)?,
        Change::Revert => {
            let older = older.ok_or("no older revision")?;
            let aud = Aud::Group("prod".into());
            let (epoch, wrap) = older.envelope(&aud).ok_or("no older prod")?;
            let k = older
                .audience_key(&aud, &key(w, "alice"))
                .ok_or("alice cannot open the older prod key")?;
            let members = prod_members(w, older).ok_or("no older prod members")?;
            set_prod(
                w,
                &mut v,
                Some(&members),
                Key::Of {
                    key: k,
                    epoch,
                    wrap,
                },
            )?;
        }
    }
    renumber(&mut v, g, by);
    Ok(v)
}

/// `base` plus the shared value `name`, numbered `g`, signed by `by`.
fn plus(w: &World, base: &Vault4, name: &str, g: u64, by: &Member) -> Result<Vault4, String> {
    let mut v = base.clone();
    add_shared(w, &mut v, name, name)?;
    renumber(&mut v, g, by);
    Ok(v)
}

fn renumber(v: &mut Vault4, g: u64, by: &Member) {
    v.json.set("generation", Json::num(g));
    v.sign(by);
}

fn signer_name(s: Signer) -> &'static str {
    match s {
        Signer::Member => "bob",
        Signer::RemovedFromGroup => "carol",
        Signer::Outside => "dave",
        Signer::RemovedFromVault => "erin",
    }
}

/// Copy alice's trust files and vault, to put them back after a cell.
struct Saved {
    files: BTreeMap<String, Vec<u8>>,
    vault: Vec<u8>,
}

fn save_state(s: &Scene) -> Saved {
    let alice = s.w.m("alice");
    Saved {
        files: driver::trust_files(alice),
        vault: alice.vault(),
    }
}

fn restore_state(s: &Scene, saved: &Saved) -> Result<(), String> {
    let alice = s.w.m("alice");
    let dir = driver::pin_dir(alice);
    if let Ok(entries) = fs::read_dir(&dir) {
        for e in entries.flatten() {
            let _ = fs::remove_file(e.path());
        }
    }
    for (name, bytes) in &saved.files {
        fs::write(dir.join(name), bytes).map_err(|e| e.to_string())?;
    }
    s.w.put("alice", &saved.vault)
}

/// Run one cell on `s`, and put alice's state back.
fn run_cell(s: &Scene, signer: Signer, change: Change, place: Where) -> Result<Cell, String> {
    let w = &s.w;
    let by = key(w, signer_name(signer));
    let (alice, bob) = (key(w, "alice"), key(w, "bob"));
    let g = s.r0.generation();
    let cell = |got, said: String, carried| Cell {
        signer,
        change,
        place,
        got,
        said,
        carried,
    };
    if place == Where::AncestorHonest && signer != Signer::Member {
        return Ok(cell(Outcome::NotApplicable, String::new(), None));
    }
    let saved = save_state(s);
    let (base, ours, theirs, changed_file) = match place {
        Where::Theirs => {
            let t = changed(w, &s.r0, change, g + 1, &by, Some(&s.mid))?;
            let t = plus(w, &t, "THEIRS", g + 1, &by)?;
            let o = plus(w, &s.r0, "OURS", g + 1, &alice)?;
            (s.r0.clone(), o, t.clone(), t)
        }
        Where::Ours => {
            let o = changed(w, &s.r0, change, g + 1, &by, Some(&s.mid))?;
            let o = plus(w, &o, "OURS", g + 1, &by)?;
            let t = plus(w, &s.r0, "THEIRS", g + 1, &bob)?;
            (s.r0.clone(), o.clone(), t, o)
        }
        Where::TheirsStale => {
            let gp = s.pre.generation();
            let t = changed(w, &s.pre, change, gp + 1, &by, Some(&s.mid))?;
            let t = plus(w, &t, "THEIRS", gp + 1, &by)?;
            let o = plus(w, &s.r0, "OURS", g + 1, &alice)?;
            (s.pre.clone(), o, t.clone(), t)
        }
        Where::Both => {
            let c = changed(w, &s.r0, change, g + 1, &by, Some(&s.mid))?;
            let o = plus(w, &c, "OURS", g + 2, &by)?;
            let t = plus(w, &c, "THEIRS", g + 2, &by)?;
            (s.r0.clone(), o, t, c)
        }
        Where::AncestorForged => {
            let c = changed(w, &s.r0, change, g + 1, &by, Some(&s.mid))?;
            let o = plus(w, &c, "OURS", g + 2, &bob)?;
            let t = plus(w, &c, "THEIRS", g + 2, &bob)?;
            (c.clone(), o, t, c)
        }
        Where::AncestorHonest => {
            let c = changed(w, &s.r0, change, g + 1, &by, Some(&s.mid))?;
            w.put("alice", &c.bytes())?;
            let load = driver::load(w.m("alice"));
            if !load.ok {
                restore_state(s, &saved)?;
                return Ok(cell(
                    Outcome::NotApplicable,
                    format!("alice cannot accept the ancestor: {}", load.summary()),
                    None,
                ));
            }
            let o = plus(w, &c, "OURS", g + 2, &alice)?;
            let t = plus(w, &c, "THEIRS", g + 2, &bob)?;
            (c.clone(), o, t, c)
        }
    };
    w.put("alice", &ours.bytes())?;
    let (ran, merged) = driver::merge_driver(
        w.m("alice"),
        &base.bytes(),
        &ours.bytes(),
        &theirs.bytes(),
        &[],
    )?;
    let said = ran.summary();
    let got = if ran.ok {
        Outcome::Merge
    } else if ran.says("conflict") && !ran.says("refused") && !ran.says("not an authority") {
        Outcome::Conflict
    } else {
        Outcome::Refuse
    };
    // A stale side's change lands without carol, whom ours took out.
    let mut want = prod_members(w, &changed_file);
    if place == Where::TheirsStale
        && let Some(m) = want.as_mut()
    {
        m.remove(&key(w, "carol").recipient_fp().to_string());
    }
    let carried = (got == Outcome::Merge).then(|| {
        Vault4::parse(&merged)
            .ok()
            .is_some_and(|m| prod_members(w, &m) == want)
    });
    restore_state(s, &saved)?;
    Ok(cell(got, said, carried))
}

/// Every cell, run once per test binary and shared by the rows.
pub fn grid() -> &'static Result<Vec<Cell>, String> {
    &GRID
}

static GRID: LazyLock<Result<Vec<Cell>, String>> = LazyLock::new(|| {
    let s = scene()?;
    let mut out = Vec::new();
    for signer in SIGNERS {
        for change in CHANGES {
            for place in PLACES {
                let saved = save_state(&s);
                let cell = run_cell(&s, signer, change, place);
                if cell.is_err() {
                    restore_state(&s, &saved)?;
                }
                out.push(cell.unwrap_or_else(|e| Cell {
                    signer,
                    change,
                    place,
                    got: Outcome::Broken,
                    said: e,
                    carried: None,
                }));
            }
        }
    }
    Ok(out)
});

fn label(c: &Cell) -> String {
    format!("{:?}/{:?}/{:?}", c.signer, c.change, c.place)
}

/// The grid against `expect`.
fn grid_row(id: &str, expect: fn(Signer, Change, Where) -> Outcome, only: Option<Change>) {
    check(id, |p: &mut Probe| {
        // The scene is the setup; the cells' merges are the decisive step: a
        // cell that cannot be built or run is `Broken`, a failed target.
        let cells = grid().as_ref().map_err(Clone::clone)?;
        p.reached();
        for c in cells.iter().filter(|c| only.is_none_or(|o| c.change == o)) {
            let want = expect(c.signer, c.change, c.place);
            if want == Outcome::NotApplicable {
                continue;
            }
            p.note(format!("{}: {:?} ({})", label(c), c.got, c.said));
            p.target(
                c.got == want,
                format!("{}: expected {want:?}, got {:?}", label(c), c.got),
            );
        }
        Ok(())
    });
}

/// The merge group-authority grid (see the module comment): every cell of
/// signer × change × place, by the table in `expect`.
///
/// Mutant: the keyed merge does not judge its result's group changes.
#[test]
fn row_pq_t_merge_groups_grid_p() {
    grid_row("PQ-T-merge-groups:grid-p", expect, None);
}

/// The grid's "same epoch id, new key" cells (`Change::Replay`): another
/// key under the epoch id `prod` has, by each signer at each place.
///
/// Mutant: compare epoch ids only, not the keys bound to them.
#[test]
fn row_pq_t_merge_groups_grid_replay() {
    grid_row(
        "PQ-T-merge-groups:grid-replay",
        expect,
        Some(Change::Replay),
    );
}

/// The grid's "back to an older epoch" cells (`Change::Revert`): `prod`
/// back to the epoch and key it had in `mid`, by each signer at each place.
///
/// Mutant: count every epoch the records hold as known, not only the
/// current one.
#[test]
fn row_pq_t_merge_groups_grid_revert() {
    grid_row(
        "PQ-T-merge-groups:grid-revert",
        expect,
        Some(Change::Revert),
    );
}

/// Print the grid as a table, for the report: `cargo test --test
/// pq_invariants -- grid_table --ignored --nocapture`.
#[test]
#[ignore = "prints the grid for the report"]
fn grid_table() {
    match grid() {
        Ok(cells) => {
            println!("GRID signer | change | place | got | expected | carried | said");
            for c in cells {
                println!(
                    "GRID {:?} | {:?} | {:?} | {:?} | {:?} | {:?} | {}",
                    c.signer,
                    c.change,
                    c.place,
                    c.got,
                    expect(c.signer, c.change, c.place),
                    c.carried,
                    c.said.replace('|', "/")
                );
            }
        }
        Err(e) => println!("GRID failed: {e}"),
    }
}

/// dave's rotation of `prod` in `r0`: a fresh key and epoch he made,
/// wrapped to `prod`'s unchanged members, signed by him. He cannot open
/// `prod`'s values, so he keeps them as they are or drops them. Returns the
/// file and the key he made.
fn outside_rotation(s: &Scene, drop: bool) -> Result<(Vault4, [u8; 32]), String> {
    let w = &s.w;
    let mut v = s.r0.clone();
    let id = v.vault_id().ok_or("no vault id")?;
    let aud = Aud::Group("prod".into());
    let members = prod_members(w, &v).ok_or("no prod")?;
    let to: Vec<_> = members
        .iter()
        .filter_map(|fp| member_of(w, fp).map(|m| m.recipient()))
        .collect();
    let (k, e) = (rand::random::<[u8; 32]>(), rand::random::<[u8; 16]>());
    let mut env = Json::obj();
    env.set("epoch", Json::str(vault4::to_hex(&e)));
    env.set(
        "wrap",
        Json::str(vault4::b64(&vault4::wrap(&to, &id, &aud, &e, &k))),
    );
    v.json
        .at_mut(&["envelopes", "groups"])
        .ok_or("no group envelopes")?
        .set("prod", env);
    if drop && let Some(secrets) = v.json.get_mut("secrets") {
        secrets.remove("S1");
    }
    renumber(&mut v, s.r0.generation() + 1, &key(w, "dave"));
    Ok((v, k))
}

/// Whether `blob`, the value `name` of `prod` in `v`, opens with `k`.
fn opens_with(v: &Vault4, name: &str, k: &[u8; 32]) -> bool {
    v.json
        .at(&["secrets", name, "grouped", "prod"])
        .and_then(Json::as_str)
        .and_then(vault4::unb64)
        .is_some_and(|blob| {
            let place = vault4::Place::Sealed(Aud::Group("prod".into()), Slot::Secret(name.into()));
            vault4::opens_with_retained(v, &place, &blob, k)
        })
}

/// SPEC.md rule 9 under Trust in a 4.0 vault: "A new key for a group is a
/// change to the group: only a member of the group as recorded here, and
/// not recorded as removed from it, makes one". dave, a vault member
/// outside `prod`, gives `prod` a fresh key with its members unchanged:
/// whoever makes a group's key reads every value stored in it after it.
///
/// - **Load:** alice's load of dave's rotation is refused, whether he kept
///   `prod`'s values (their epoch gives it away) or dropped them.
/// - **Save on top:** alice's `murk add --group prod` on dave's rotation is
///   refused, and the vault holds no value that opens with dave's key.
/// - **Merge side:** a keyed merge whose theirs is dave's rotation is
///   refused (the grid's `Outside/Rotate` and `RemovedFromGroup/Rotate`
///   cells cover the other places).
/// - **Honest:** bob, a member of `prod`, gives it a fresh key with its
///   members unchanged, and alice's load goes through.
/// - **Values only:** dave deletes `prod`'s value and leaves the key; the
///   row notes what alice's load does (no key of his reaches `prod`).
///
/// Mutant: drop the new-key judgement from `check_group_changes`.
#[test]
fn row_pq_t_group_authority_outside_rotation() {
    check("PQ-T-group-authority:outside-rotation", |p| {
        let s = scene()?;
        let w = &s.w;
        let alice = w.m("alice");
        let saved = save_state(&s);
        p.reached();

        for drop in [false, true] {
            let how = if drop { "drops S1" } else { "keeps S1" };
            let (v, k) = outside_rotation(&s, drop)?;
            w.put("alice", &v.bytes())?;
            let load = driver::load(alice);
            p.note(format!(
                "alice loads dave's rotation ({how}): {}",
                load.summary()
            ));
            p.target(
                !load.ok,
                format!("alice's load of dave's rotation that {how} is refused"),
            );
            if drop {
                p.target(
                    load.says("new key"),
                    format!(
                        "the refusal says dave gave prod a new key: {}",
                        load.summary()
                    ),
                );
            }
            let add = driver::add(alice, "NEW", "after", Some("prod"));
            let after = w.vault("alice")?;
            p.note(format!(
                "alice adds NEW to prod on it ({how}): {}",
                add.summary()
            ));
            p.target(
                !add.ok,
                format!("alice's save on dave's rotation that {how} is refused"),
            );
            p.target(
                !opens_with(&after, "NEW", &k),
                format!("no value alice stores after dave's rotation ({how}) opens with his key"),
            );
            restore_state(&s, &saved)?;
        }

        let (theirs, _) = outside_rotation(&s, true)?;
        let g = s.r0.generation();
        let ours = plus(w, &s.r0, "OURS", g + 1, &key(w, "alice"))?;
        let theirs = plus(w, &theirs, "THEIRS", g + 1, &key(w, "dave"))?;
        w.put("alice", &ours.bytes())?;
        let (ran, _) =
            driver::merge_driver(alice, &s.r0.bytes(), &ours.bytes(), &theirs.bytes(), &[])?;
        p.target(
            !ran.ok && ran.says("new key"),
            format!(
                "a merge whose theirs is dave's rotation is refused: {}",
                ran.summary()
            ),
        );
        restore_state(&s, &saved)?;

        let honest = changed(w, &s.r0, Change::Rotate, g + 1, &key(w, "bob"), None)?;
        w.put("alice", &honest.bytes())?;
        let load = driver::load(alice);
        p.target(
            load.ok,
            format!(
                "alice loads bob's rotation of prod, members unchanged: {}",
                load.summary()
            ),
        );
        restore_state(&s, &saved)?;

        let mut values_only = s.r0.clone();
        if let Some(secrets) = values_only.json.get_mut("secrets") {
            secrets.remove("S1");
        }
        renumber(&mut values_only, g + 1, &key(w, "dave"));
        w.put("alice", &values_only.bytes())?;
        let load = driver::load(alice);
        p.note(format!(
            "dave deletes prod's value S1 and keeps its key; alice's load: {}",
            load.summary()
        ));
        if load.ok {
            driver::add(alice, "NEW", "after", Some("prod")).need("alice stores NEW in prod")?;
            let after = w.vault("alice")?;
            p.target(
                after.envelope(&Aud::Group("prod".into())).map(|e| e.0)
                    == s.r0.envelope(&Aud::Group("prod".into())).map(|e| e.0),
                "after dave's deletion, NEW goes under the key alice already held",
            );
        }
        restore_state(&s, &saved)?;
        Ok(())
    });
}

/// `v` with a fresh key for `aud` under the epoch id `aud` has, wrapped to
/// its members, numbered `g` and signed by `by`. The values of a group are
/// dropped (a signer outside it cannot open them); the meta and the values
/// of `shared` are sealed again (a member of `shared` can). Returns the file
/// and the key.
fn same_epoch_swap(
    s: &Scene,
    v: &Vault4,
    aud: &Aud,
    g: u64,
    by: &Member,
) -> Result<(Vault4, [u8; 32]), String> {
    let w = &s.w;
    let a = key(w, "alice");
    let mut v = v.clone();
    let id = v.vault_id().ok_or("no vault id")?;
    let (epoch, _) = v.envelope(aud).ok_or("no envelope")?;
    let old = v.audience_key(aud, &a).ok_or("alice cannot open it")?;
    let meta = v.meta(&a).ok_or("cannot read the meta")?;
    let members = v.audience_members(aud, &meta);
    let to: Vec<_> = members
        .iter()
        .filter_map(|fp| member_of(w, fp).map(|m| m.recipient()))
        .collect();
    let k = rand::random::<[u8; 32]>();
    let mut env = Json::obj();
    env.set("epoch", Json::str(vault4::to_hex(&epoch)));
    env.set(
        "wrap",
        Json::str(vault4::b64(&vault4::wrap(&to, &id, aud, &epoch, &k))),
    );
    let reseal = |slot: Slot, blob: &[u8]| -> Result<String, String> {
        let b = vault4::binding(vault4::FORMAT_SEALED, &id, aud, Some(&epoch), &slot);
        let plain = vault4::open(&old, &b, blob).ok_or("cannot open a sealed value")?;
        Ok(vault4::b64(&vault4::seal(&k, &epoch, &b, &plain)))
    };
    let names: Vec<String> = v
        .json
        .get("secrets")
        .map(|s| s.entries().iter().map(|(n, _)| n.clone()).collect())
        .unwrap_or_default();
    match aud {
        Aud::Group(gname) => {
            v.json
                .at_mut(&["envelopes", "groups"])
                .ok_or("no group envelopes")?
                .set(gname, env);
            for n in &names {
                if let Some(gr) = v.json.at_mut(&["secrets", n.as_str(), "grouped"]) {
                    gr.remove(gname);
                }
            }
        }
        _ => {
            let meta_blob = v
                .json
                .get("meta")
                .and_then(Json::as_str)
                .and_then(vault4::unb64)
                .ok_or("no meta")?;
            let meta_new = reseal(Slot::Meta, &meta_blob)?;
            for n in &names {
                let blob = v
                    .json
                    .at(&["secrets", n.as_str(), "shared"])
                    .and_then(Json::as_str)
                    .filter(|b| !b.is_empty())
                    .and_then(vault4::unb64);
                if let Some(blob) = blob {
                    let sealed = reseal(Slot::Secret(n.clone()), &blob)?;
                    if let Some(e) = v.json.at_mut(&["secrets", n.as_str()]) {
                        e.set("shared", Json::str(sealed));
                    }
                }
            }
            v.json.set("meta", Json::str(meta_new));
            v.json
                .get_mut("envelopes")
                .ok_or("no envelopes")?
                .set("shared", env);
        }
    }
    renumber(&mut v, g, by);
    Ok((v, k))
}

/// SPEC.md rule 5 and rule 9 under Trust in a 4.0 vault: "this machine
/// records, with each epoch it accepts, a commitment to the epoch's key …
/// another key under an epoch this machine accepted is a new key". dave, a
/// vault member outside `prod`, gives `prod` a key he made under the epoch
/// id `prod` has (its values dropped, as he cannot open them):
///
/// - **Load and save:** alice's load is refused, and so is her save on it;
///   no value she stores opens with dave's key.
/// - **Merge sides and ancestor:** a keyed merge with dave's revision as
///   theirs, and one with it as the ancestor that bob's sides descend from,
///   are refused (exit 1).
/// - **An older epoch:** the same with the epoch id `prod` had in `mid`,
///   which alice accepted before, is refused.
/// - **A next-state load:** dave's swap as the next state of a branch alice
///   marked is refused.
/// - **The `shared` audience:** dave, a member of `shared`, gives it a new
///   key under its epoch id: a new key by a member, which loads, and the
///   trust file then binds the epoch to the new key.
/// - **Honest:** bob, a member of `prod`, does the same and alice's load
///   goes through.
///
/// Mutant: compare epoch ids only, not the keys bound to them.
#[test]
fn row_pq_t_group_key_same_epoch() {
    check("PQ-T-group-key:same-epoch", |p| {
        let s = scene()?;
        let w = &s.w;
        let alice = w.m("alice");
        let (dave, bob) = (key(w, "dave"), key(w, "bob"));
        let prod = Aud::Group("prod".into());
        let g = s.r0.generation();
        let saved = save_state(&s);
        p.reached();

        let (swap, k) = same_epoch_swap(&s, &s.r0, &prod, g + 1, &dave)?;
        w.put("alice", &swap.bytes())?;
        let load = driver::load(alice);
        p.target(
            !load.ok && load.says("another key"),
            format!(
                "alice's load of dave's key under prod's epoch id is refused: {}",
                load.summary()
            ),
        );
        let add = driver::add(alice, "NEW", "after", Some("prod"));
        p.target(
            !add.ok,
            format!("alice's save on it is refused: {}", add.summary()),
        );
        p.target(
            !opens_with(&w.vault("alice")?, "NEW", &k),
            "no value alice stores opens with dave's key",
        );
        restore_state(&s, &saved)?;

        let ours = plus(w, &s.r0, "OURS", g + 1, &key(w, "alice"))?;
        let theirs = plus(w, &swap, "THEIRS", g + 1, &dave)?;
        w.put("alice", &ours.bytes())?;
        let (ran, merged) =
            driver::merge_driver(alice, &s.r0.bytes(), &ours.bytes(), &theirs.bytes(), &[])?;
        p.target(
            !ran.ok && merged == ours.bytes(),
            format!(
                "a merge with dave's swap as theirs is refused and leaves ours: {}",
                ran.summary()
            ),
        );
        restore_state(&s, &saved)?;
        let o = plus(w, &swap, "OURS", g + 2, &bob)?;
        let t = plus(w, &swap, "THEIRS", g + 2, &bob)?;
        w.put("alice", &o.bytes())?;
        let (ran, _) = driver::merge_driver(alice, &swap.bytes(), &o.bytes(), &t.bytes(), &[])?;
        p.target(
            !ran.ok,
            format!(
                "a merge over dave's swap as the ancestor is refused: {}",
                ran.summary()
            ),
        );
        restore_state(&s, &saved)?;

        let mut older = s.r0.clone();
        let mid_env = s
            .mid
            .json
            .at(&["envelopes", "groups", "prod"])
            .cloned()
            .ok_or("no mid prod")?;
        older
            .json
            .at_mut(&["envelopes", "groups"])
            .ok_or("no group envelopes")?
            .set("prod", mid_env);
        if let Some(secrets) = older.json.get_mut("secrets") {
            secrets.remove("S1");
        }
        let (older_swap, _) = same_epoch_swap(&s, &older, &prod, g + 1, &dave)?;
        w.put("alice", &older_swap.bytes())?;
        let load = driver::load(alice);
        p.target(
            !load.ok,
            format!(
                "dave's key under prod's older epoch id is refused: {}",
                load.summary()
            ),
        );
        restore_state(&s, &saved)?;

        let (shared_swap, _) = same_epoch_swap(&s, &s.r0, &Aud::Shared, g + 1, &dave)?;
        w.put("alice", &shared_swap.bytes())?;
        let before = driver::pq_records(alice).and_then(|r| {
            r.epochs
                .iter()
                .find(|e| e.audience == "shared" && e.current)
                .map(|e| e.key_hash.clone())
        });
        let load = driver::load(alice);
        let after = driver::pq_records(alice).and_then(|r| {
            r.epochs
                .iter()
                .find(|e| e.audience == "shared" && e.current)
                .map(|e| e.key_hash.clone())
        });
        p.target(
            load.ok && before.is_some() && after.is_some() && before != after,
            format!(
                "dave's new shared key under the shared epoch id loads (he is a member of shared) and the trust file binds the epoch to it: {}",
                load.summary()
            ),
        );
        restore_state(&s, &saved)?;

        let (honest, _) = same_epoch_swap(&s, &s.r0, &prod, g + 1, &bob)?;
        w.put("alice", &honest.bytes())?;
        let load = driver::load(alice);
        p.target(
            load.ok,
            format!(
                "bob's new prod key under its epoch id loads: {}",
                load.summary()
            ),
        );
        restore_state(&s, &saved)?;

        w.branch("alice", "feat")?;
        driver::add(alice, "F", "f", None).need("alice saves on feat")?;
        w.commit("alice", "feat")?;
        let feat = w.vault("alice")?;
        w.git("alice", &["checkout", "-q", "main"])?;
        for i in 1..=2 {
            driver::add(alice, &format!("M{i}"), "m", None).need("alice saves on main")?;
            w.commit("alice", &format!("main {i}"))?;
        }
        w.git("alice", &["checkout", "-q", "feat"])?;
        let (next, _) = same_epoch_swap(&s, &feat, &prod, feat.generation() + 1, &dave)?;
        w.put("alice", &next.bytes())?;
        let load = driver::load(alice);
        p.target(
            !load.ok,
            format!(
                "dave's swap as feat's next state is refused: {}",
                load.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 5: "A machine outside an audience … records the epoch with
/// no commitment … A record with no commitment never vouches for a key a
/// member opens". Two operator keys on one HOME: `ci` holds the vault and
/// first loads it as dave, outside `prod`, so its trust file records
/// `prod`'s epoch with no commitment. dave then gives `prod` a key he made
/// under that epoch id (its values dropped). bob, a member of `prod`, uses
/// the same HOME: his load of dave's revision is refused, his `murk add
/// --group prod` on it is refused, and no value opens with dave's key. The
/// honest control: on another such HOME, bob's load of the honest revision
/// passes and records the commitment.
///
/// Mutant: a record with no commitment matches any key.
#[test]
fn row_pq_t_group_key_outsider_record() {
    check("PQ-T-group-key:outsider-record", |p| {
        let mut s = scene()?;
        s.w.push("alice")?;
        let mut home = |name: &str| -> Result<Machine, String> {
            s.w.machine(name, "dave")?;
            s.w.pull(name)?;
            let m = s.w.m(name).clone();
            driver::trust(&m).need("dave trusts the vault")?;
            driver::load(&m).need("dave loads the vault")?;
            Ok(m)
        };
        let (ci, honest) = (home("ci")?, home("honest")?);
        let w = &s.w;
        let bob_file = w.key_file("bob").ok_or("no key file for bob")?;
        let bob_file = bob_file.to_string_lossy().to_string();
        let as_bob = [("MURK_KEY_FILE", bob_file.as_str())];
        let prod_record = |m: &Machine| {
            driver::pq_records(m).and_then(|r| {
                r.epochs
                    .iter()
                    .find(|e| e.audience == "group:prod" && e.current)
                    .map(|e| e.key_hash.clone())
            })
        };
        p.require(
            prod_record(&ci).is_some_and(|k| k.is_empty()),
            "control: dave's load records prod's epoch with no commitment",
        )?;
        let (forged, k) = same_epoch_swap(
            &s,
            &s.r0,
            &Aud::Group("prod".into()),
            s.r0.generation() + 1,
            &key(w, "dave"),
        )?;
        w.put("ci", &forged.bytes())?;

        p.reached();
        let load = driver::murk_env(&ci, &["export", "--json"], &as_bob);
        p.target(
            !load.ok,
            format!(
                "bob's load of dave's key under prod's epoch id on that HOME is refused: {}",
                load.summary()
            ),
        );
        let mut cmd = ci.murk();
        cmd.env("MURK_KEY_FILE", &bob_file)
            .args(["add", "NEW", "--group", "prod"])
            .write_stdin("after-swap");
        let out = cmd.output().map_err(|e| e.to_string())?;
        p.target(
            !out.status.success(),
            "bob's save of a prod value on it is refused",
        );
        p.target(
            !opens_with(&w.vault("ci")?, "NEW", &k),
            "no value bob stores opens with dave's key",
        );

        let load = driver::murk_env(&honest, &["export", "--json"], &as_bob);
        p.target(
            load.ok,
            format!(
                "on the other HOME, bob's load of the honest revision passes: {}",
                load.summary()
            ),
        );
        p.target(
            prod_record(&honest).is_some_and(|k| !k.is_empty()),
            "and records prod's key commitment",
        );
        Ok(())
    });
}

/// SPEC.md rule 9: "a load on a branch also knows the key of the audience
/// at that branch's mark". alice accepts main's tip, signed by dave
/// (outside `prod`) with `prod`'s key; on branch B, bob gives `prod` a
/// fresh key and alice loads it. Back on main, her load and a save of the
/// tip she accepted before go through.
///
/// Mutant: a load knows only each audience's current epoch.
#[test]
fn row_pq_t_group_key_branch_switch() {
    check("PQ-T-group-key:branch-switch", |p| {
        let s = scene()?;
        let w = &s.w;
        let alice = w.m("alice");
        let g = s.r0.generation();
        let v_main = plus(w, &s.r0, "DMAIN", g + 1, &key(w, "dave"))?;
        w.put("alice", &v_main.bytes())?;
        driver::load(alice).need("alice loads dave's main tip")?;
        w.commit("alice", "dave on main")?;
        w.git("alice", &["checkout", "-q", "-b", "B"])?;
        driver::add(alice, "ONB", "b", None).need("alice saves on B")?;
        w.commit("alice", "alice on B")?;
        let v_onb = w.vault("alice")?;
        let v_b = changed(
            w,
            &v_onb,
            Change::Rotate,
            v_onb.generation() + 1,
            &key(w, "bob"),
            None,
        )?;
        w.put("alice", &v_b.bytes())?;
        driver::load(alice).need("alice loads bob's new prod key on B")?;
        w.commit("alice", "bob's new prod key on B")?;
        w.git("alice", &["checkout", "-q", "main"])?;

        p.reached();
        let load = driver::load(alice);
        p.target(
            load.ok,
            format!(
                "back on main, alice's load of the tip she accepted goes through: {}",
                load.summary()
            ),
        );
        let add = driver::add(alice, "M2", "m2", None);
        p.target(add.ok, format!("and her save there: {}", add.summary()));
        Ok(())
    });
}
