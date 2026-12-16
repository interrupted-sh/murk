// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about who reads and
//! who writes each ciphertext: audiences, writers outside the audience,
//! bound ciphertexts, removal (with every merge case), self-removal and
//! outside revokes, epochs and the add-only re-seal.
//!
//! Each row builds its world through the CLI ([`super::driver`]), so today
//! it stops at `murk init --pq` and reports that it did not reach its
//! decisive step. Ground truth comes from [`super::vault4`], which opens the
//! files without murk.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::driver::{self, Confirm, Ran, Revoke};
use super::forge::{self, Build};
use super::json::Json;
use super::keys::Member;
use super::oracles;
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::{Merged, World};
use crate::common::machines::Machine;
#[cfg(not(unix))]
use crate::common::rows::not_applicable;
use crate::common::rows::{Probe, check};

/// SPEC.md line 1281, **Audiences**: "A member outside group `G` cannot
/// unwrap `G`'s envelope or decrypt a `grouped` value of `G`. A member cannot
/// decrypt another recipient's `scoped` value. A grant cannot unwrap the
/// `shared` envelope, the meta or any group." alice makes `prod` with bob,
/// stores a `prod` value, carol stores a private value, alice mints a grant
/// on a shared value. The decisive step is the read of each ciphertext by
/// someone outside its audience, through murk and straight through age.
///
/// Mutant: wrap every group envelope to the `shared` audience (every
/// recipient but grants) in the function that makes a group's envelope.
#[test]
fn row_pq_t_audiences() {
    check("PQ-T-audiences", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice, bob, carol) = (w.m("alice"), w.m("bob"), w.m("carol"));
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "STRIPE", "sk-prod", Some("prod")).need("alice stores a prod value")?;
        driver::add(alice, "DB", "db-shared", None).need("alice stores a shared value")?;
        let grant_file = w.grant_file("ci");
        driver::grant(alice, "ci", &["DB"], &grant_file, false)
            .need("alice mints a grant on DB")?;
        w.commit_push("alice", "prod, DB, grant")?;
        // bob accepts alice's vault, which made prod, before a vault that
        // carol, outside prod, signs: a group change is judged by its signer.
        w.pull("bob")?;
        driver::load(bob).need("bob loads the vault that made prod")?;
        w.pull("carol")?;
        driver::add(carol, "MINE", "carol-only", Some("me"))
            .need("carol stores a private value")?;
        w.commit_push("carol", "carol's private value")?;
        w.pull("alice")?;
        w.pull("bob")?;
        let v = w.vault("alice")?;
        let grant = w
            .grant_key("ci")
            .ok_or("the grant key file holds a post-quantum key")?;
        let prod = Aud::Group("prod".into());
        // Controls: each audience opens for its own members.
        p.require(
            v.audience_key(&prod, &w.key("bob")).is_some(),
            "bob, in prod, unwraps prod",
        )?;
        p.require(
            driver::murk(bob, &["get", "STRIPE"]).ok,
            "bob reads the prod value through murk",
        )?;
        p.require(
            driver::grant_load(alice, &grant_file)
                .values()
                .contains_key("DB"),
            "the grant loads its shared value",
        )?;

        p.reached();
        p.target(
            v.audience_key(&prod, &w.key("carol")).is_none(),
            "carol, outside prod, cannot unwrap prod's envelope",
        );
        let stripe = Place::Sealed(prod.clone(), Slot::Secret("STRIPE".into()));
        let blob = v
            .ciphertexts()
            .into_iter()
            .find(|(pl, _)| *pl == stripe)
            .map(|(_, b)| b);
        p.target(
            blob.is_some_and(|b| v.open_as(&stripe, &b, &w.key("carol")).is_none()),
            "carol cannot decrypt the prod value",
        );
        let read = driver::murk(carol, &["get", "STRIPE"]);
        p.target(
            !read.ok || !read.stdout.contains("sk-prod"),
            "murk shows carol no prod value",
        );
        let mine = Place::Direct(w.key("carol").recipient_fp(), Slot::Secret("MINE".into()));
        let seal = v
            .ciphertexts()
            .into_iter()
            .find(|(pl, _)| *pl == mine)
            .map(|(_, b)| b);
        p.target(
            seal.is_some_and(|s| {
                ["alice", "bob"]
                    .iter()
                    .all(|n| v.open_as(&mine, &s, &w.key(n)).is_none())
            }),
            "neither alice nor bob decrypts carol's private value",
        );
        p.target(
            v.audience_key(&Aud::Shared, &grant).is_none() && v.meta(&grant).is_none(),
            "the grant cannot unwrap the shared envelope or read the meta",
        );
        p.target(
            v.audience_key(&prod, &grant).is_none(),
            "the grant cannot unwrap prod",
        );
        Ok(())
    });
}

// ── Shared helpers of these rows ──

/// The branch every merge row merges from, as a remote ref on the merging
/// machine.
const THEIRS: &str = "origin/theirs";

fn group(g: &str) -> Aud {
    Aud::Group(g.to_string())
}

fn prod() -> Aud {
    group("prod")
}

/// The place of a `shared` value.
fn shared_value(k: &str) -> Place {
    Place::Sealed(Aud::Shared, Slot::Secret(k.to_string()))
}

/// The place of a `grouped` value of group `g`.
fn group_value(g: &str, k: &str) -> Place {
    Place::Sealed(group(g), Slot::Secret(k.to_string()))
}

/// The place of the direct seal `who` reads for secret `k`.
fn private_value(who: &Member, k: &str) -> Place {
    Place::Direct(who.recipient_fp(), Slot::Secret(k.to_string()))
}

/// The ciphertext at `place` in `v`.
fn blob_at(v: &Vault4, place: &Place) -> Option<Vec<u8>> {
    v.ciphertexts()
        .into_iter()
        .find(|(p, _)| p == place)
        .map(|(_, b)| b)
}

/// Whether `who` opens the ciphertext at `place` of `v`, without murk.
fn opens(v: &Vault4, place: &Place, who: &Member) -> bool {
    blob_at(v, place).is_some_and(|b| v.open_as(place, &b, who).is_some())
}

/// What `who` reads at `place` of `v`, without murk.
fn plain(v: &Vault4, place: &Place, who: &Member) -> Option<String> {
    let blob = blob_at(v, place)?;
    String::from_utf8(v.open_as(place, &blob, who)?).ok()
}

/// The current epoch of an audience in `v`.
fn epoch_of(v: &Vault4, aud: &Aud) -> Option<[u8; 16]> {
    v.envelope(aud).map(|(e, _)| e)
}

/// The epoch the blob at `place` names in its first 17 bytes.
fn blob_epoch_at(v: &Vault4, place: &Place) -> Option<[u8; 16]> {
    vault4::blob_epoch(&blob_at(v, place)?)
}

/// A setup command that must succeed.
fn done(ran: Ran, what: &str) -> Result<(), String> {
    ran.need(what).map(|_| ())
}

/// What a refused command must leave alone: the vault file and the trust
/// files (SPEC.md line 1279: "writes nothing"; line 1308).
struct Snapshot {
    vault: Vec<u8>,
    trust: BTreeMap<String, Vec<u8>>,
}

fn snapshot(m: &Machine) -> Snapshot {
    Snapshot {
        vault: m.vault(),
        trust: driver::trust_files(m),
    }
}

/// Whether `m`'s vault file and trust files are as `before` has them.
fn untouched(m: &Machine, before: &Snapshot) -> bool {
    m.vault() == before.vault
        && oracles::p9_unchanged(&before.trust, &driver::trust_files(m), "a refusal").is_empty()
}

/// A refusal target: `ran` failed, said every text of `says`, and left `m`
/// as `before` has it.
fn refusal(p: &mut Probe, m: &Machine, before: &Snapshot, ran: &Ran, says: &[&str], what: &str) {
    let ok = ran.refused() && untouched(m, before) && says.iter().all(|s| ran.says(s));
    if !ok {
        p.note(format!("{what}: {}", ran.summary()));
    }
    p.target(ok, what);
}

/// A malicious trusted member's save: `edit` a copy of `base`, bump the
/// generation as a real save does, and sign as `by` with their own key.
/// Only the checks of the loader stand between this file and a load.
fn forged(
    base: &Vault4,
    by: &Member,
    edit: impl FnOnce(&mut Vault4) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let mut v = base.clone();
    edit(&mut v)?;
    v.json.set("generation", Json::num(base.generation() + 1));
    v.sign(by);
    Ok(v.bytes())
}

/// `base` with the ciphertext at `place` replaced by `blob`, signed by `by`.
fn moved(base: &Vault4, by: &Member, place: &Place, blob: &[u8]) -> Result<Vec<u8>, String> {
    forged(base, by, |v| forge::set_place(v, place, blob))
}

/// Put `bytes` over `victim`'s vault, load it there, and put the original
/// back: what the load did, and whether it left the trust files alone.
fn load_forged(
    w: &World,
    victim: &str,
    original: &[u8],
    bytes: &[u8],
) -> Result<(Ran, bool), String> {
    let m = w.m(victim);
    let before = driver::trust_files(m);
    w.put(victim, bytes)?;
    let ran = driver::load(m);
    let after = driver::trust_files(m);
    w.put(victim, original)?;
    Ok((
        ran,
        oracles::p9_unchanged(&before, &after, "the load").is_empty(),
    ))
}

/// The signed vault a keyed merge wrote, when it wrote one that verifies.
fn signed_result(merged: &Merged) -> Option<Vault4> {
    Vault4::parse(&merged.file)
        .ok()
        .filter(Vault4::signature_verifies)
}

/// Whether the file a merge wrote carries a signature that `ours` did not
/// have: a merge with a conflict "signs nothing" (SPEC.md line 1240).
fn freshly_signed(written: &[u8], ours: &Vault4) -> bool {
    Vault4::parse(written)
        .ok()
        .and_then(|r| r.sig())
        .is_some_and(|s| Some(s) != ours.sig())
}

/// Two branches off one commit, ready to merge on `merger`'s machine: `ours`
/// is what that machine has checked out, `theirs` is [`THEIRS`].
struct Merge {
    w: World,
    merger: &'static str,
    /// The commit the merger has checked out before the merge.
    ours: String,
    /// The ancestor's vault.
    base: Vault4,
    ours_file: Vault4,
    theirs_file: Vault4,
}

impl Merge {
    fn machine(&self) -> &Machine {
        self.w.m(self.merger)
    }

    fn keyed(&self) -> Merged {
        self.w.merge(self.merger, THEIRS)
    }

    fn keyless(&self) -> Merged {
        self.w.merge_keyless(self.merger, THEIRS)
    }

    /// Leave the merge, back at `ours`.
    fn undo(&self) -> Result<(), String> {
        self.w.reset_to(self.merger, &self.ours)
    }

    /// The same merge, keyed, on another machine, undone afterwards: what
    /// a different key makes of the same two branches.
    fn on(&self, other: &str) -> Result<(Merged, Ran), String> {
        self.w.fetch(other)?;
        self.w
            .git(other, &["checkout", "-q", "-B", "merging", "origin/ours"])?;
        let back = self.w.head(other)?;
        let merged = self.w.merge(other, THEIRS);
        let loaded = driver::load(self.w.m(other));
        self.w.reset_to(other, &back)?;
        Ok((merged, loaded))
    }
}

/// Run `work` on a new branch of `by`'s machine, commit it and push it.
fn work_on_branch(
    w: &World,
    by: &str,
    branch: &str,
    work: impl FnOnce(&Machine) -> Result<(), String>,
) -> Result<(), String> {
    w.branch(by, branch)?;
    work(w.m(by))?;
    if !w.commit(by, &format!("{branch} work"))? {
        return Err(format!("{by}: the work on {branch} changed nothing"));
    }
    w.push(by)
}

/// Everyone is on `main` at the ancestor. `ours_by` does `ours_work` on
/// branch `ours`, `theirs_by` does `theirs_work` on branch `theirs`, and
/// `merger` (a machine that has pulled `main`) checks out `ours` and is
/// ready to merge `theirs`.
fn fork(
    w: World,
    merger: &'static str,
    (ours_by, ours_work): (&str, impl FnOnce(&Machine) -> Result<(), String>),
    (theirs_by, theirs_work): (&str, impl FnOnce(&Machine) -> Result<(), String>),
) -> Result<Merge, String> {
    let base = w.vault(merger)?;
    work_on_branch(&w, ours_by, "ours", ours_work)?;
    work_on_branch(&w, theirs_by, "theirs", theirs_work)?;
    w.fetch(merger)?;
    w.git(merger, &["checkout", "-q", "-B", "merging", "origin/ours"])?;
    let ours = w.head(merger)?;
    let ours_file = Vault4::parse(&w.m(merger).vault()).map_err(|e| format!("ours: {e}"))?;
    let theirs_file =
        Vault4::parse(&w.m(merger).vault_at(THEIRS)).map_err(|e| format!("theirs: {e}"))?;
    Ok(Merge {
        w,
        merger,
        ours,
        base,
        ours_file,
        theirs_file,
    })
}

/// The targets of a keyed merge that SPEC.md line 1240 makes a
/// conflict: git reports a conflict, nothing is signed afresh, the file keeps
/// ours' envelope for `aud` (no fresh key), and it does not load unless
/// nothing of theirs got through (SPEC.md, Conflicted files: "When nothing
/// of theirs got through, its signed view is ours', and the driver writes
/// ours' bytes unchanged, so it loads as ours").
fn conflict_targets(
    p: &mut Probe,
    label: &str,
    am: &Merge,
    merged: &Merged,
    loaded: &Ran,
    aud: &Aud,
) {
    if !merged.conflicted {
        p.note(format!("{label}: {}", merged.git.summary()));
    }
    p.target(
        merged.conflicted,
        format!("{label}: the keyed merge is a conflict"),
    );
    p.target(
        !freshly_signed(&merged.file, &am.ours_file),
        format!("{label}: the conflicted file carries no fresh signature"),
    );
    p.target(
        Vault4::parse(&merged.file).is_ok_and(|r| r.envelope(aud) == am.ours_file.envelope(aud)),
        format!(
            "{label}: the conflicted file keeps ours' envelope for {}, made no fresh key",
            aud.label()
        ),
    );
    p.target(
        merged.file == am.ours_file.bytes() || !loaded.ok,
        format!("{label}: the conflicted file does not load, unless it is ours' bytes unchanged"),
    );
}

/// The first target of a clean keyed merge: git reports no conflict, the
/// result verifies as signed and loads. Returns the result.
fn clean_signed(p: &mut Probe, label: &str, merged: &Merged, loaded: &Ran) -> Option<Vault4> {
    let result = signed_result(merged);
    let ok = merged.clean() && result.is_some() && loaded.ok;
    if !ok {
        p.note(format!(
            "{label}: {} / {}",
            merged.git.summary(),
            loaded.summary()
        ));
    }
    p.target(
        ok,
        format!("{label}: the keyed merge is clean, signed, and loads"),
    );
    result
}

fn value_of(loaded: &Ran, k: &str) -> Option<String> {
    loaded.values().get(k).cloned()
}

// ── Writers outside the audience ──

/// SPEC.md line 1282, **Writers outside the audience**: "An operator who
/// changes a shared value in a grant's scope refreshes the grant's copy, and
/// the new copy decrypts with the grant's key. The operator's key, and every
/// other member's, fails to decrypt that copy and the grant's record. A
/// member outside `G` cannot write any `grouped` value of `G`. `agent grant`
/// refuses a key with only a group value." alice makes `prod` with bob, a
/// shared value `DB` and a grant on it; bob, an operator who did not mint
/// the grant, changes `DB`. The decisive step is that change. Afterwards
/// every member's key is tried on the grant's copy and record, carol (outside
/// `prod`) tries to write a `prod` value, and alice tries to mint a grant on
/// a key that has only a group value.
///
/// Mutant: encrypt the refreshed grant copy to the `shared` audience key
/// (`resync_grant_private`), or drop the group-membership refusal of
/// `add_grouped_secret`, or let `agent grant` take a key with no shared value.
#[test]
fn row_pq_t_writers() {
    check("PQ-T-writers", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice, bob, carol) = (w.m("alice"), w.m("bob"), w.m("carol"));
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(alice, "STRIPE", "sk-1", Some("prod")).need("alice stores a prod value")?;
        let grant_file = w.grant_file("ci");
        driver::grant(alice, "ci", &["DB"], &grant_file, false)
            .need("alice mints a grant on DB")?;
        w.commit_push("alice", "prod, DB, grant")?;
        w.pull("bob")?;
        w.pull("carol")?;
        driver::add(bob, "STRIPE2", "sk-2", Some("prod"))
            .need("bob, in prod, writes a prod value")?;
        let grant = w
            .grant_key("ci")
            .ok_or("the grant key file holds a post-quantum key")?;
        let copy = private_value(&grant, "DB");
        let record = Place::Direct(grant.recipient_fp(), Slot::GrantRecord);
        // Controls: the grant reads the first version through its key and through murk.
        let first = w.vault("bob")?;
        p.require(
            plain(&first, &copy, &grant).as_deref() == Some("db-1"),
            "the grant's copy opens with the grant's key before the change",
        )?;
        p.require(
            value_of(&driver::grant_load(bob, &grant_file), "DB").as_deref() == Some("db-1"),
            "the grant loads db-1 before the change",
        )?;

        p.reached();
        driver::add(bob, "DB", "db-2", None)
            .need("bob changes the shared value in the grant's scope")?;
        let v = w.vault("bob")?;
        p.target(
            plain(&v, &copy, &grant).as_deref() == Some("db-2"),
            "the refreshed copy decrypts with the grant's key",
        );
        p.target(
            value_of(&driver::grant_load(bob, &grant_file), "DB").as_deref() == Some("db-2"),
            "a grant load reads the refreshed value through murk",
        );
        let alone =
            |place: &Place| blob_at(&v, place).is_some_and(|b| vault4::stanzas_ok(&b, 1).is_ok());
        p.target(
            alone(&copy) && alone(&record),
            "the copy and the record are age files to the grant alone (one stanza)",
        );
        p.target(opens(&v, &record, &grant), "the grant opens its record");
        for who in ["alice", "bob", "carol"] {
            let key = w.key(who);
            p.target(
                !opens(&v, &copy, &key) && !opens(&v, &record, &key),
                format!("{who}'s key cannot decrypt the grant's copy or record"),
            );
        }

        w.commit_push("bob", "bob changes DB")?;
        w.pull("carol")?;
        w.pull("alice")?;
        for k in ["STRIPE", "NEWPROD"] {
            let before = snapshot(carol);
            let ran = driver::add(carol, k, "evil", Some("prod"));
            refusal(
                p,
                carol,
                &before,
                &ran,
                &[],
                &format!("carol, outside prod, cannot write {k} to prod (refused, file unchanged)"),
            );
        }
        let before = snapshot(alice);
        let ran = driver::grant(alice, "g2", &["STRIPE"], &w.grant_file("g2"), false);
        refusal(
            p,
            alice,
            &before,
            &ran,
            &[],
            "agent grant refuses a key with only a group value (refused, file unchanged)",
        );
        Ok(())
    });
}

// ── Bound ciphertexts ──

/// One forged file, and who loads it.
struct Attack {
    what: &'static str,
    victim: &'static str,
    /// The place of the ciphertext the attack puts in the file.
    place: Place,
    bytes: Vec<u8>,
}

/// The files of `PQ-T-bound`, all read by `b`: `a`, a trusted member, writes
/// each ciphertext into `base` with her own code and signs the file as herself.
/// A sealed value gets the key and header epoch of the place it lands in and
/// the binding of another place; a direct seal is written to `b`'s public key
/// with one binding field changed; a plain copy is a byte copy; a wrap's
/// plaintext names another audience, vault or epoch.
fn bound_attacks(base: &Vault4, a: &Member, b: &Member, c: &Member) -> Result<Vec<Attack>, String> {
    let id = base.vault_id().ok_or("the vault has no id")?;
    let (shared_epoch, _) = base.envelope(&Aud::Shared).ok_or("no shared envelope")?;
    let (prod_epoch, prod_wrap) = base.envelope(&prod()).ok_or("no prod envelope")?;
    let shared_key = base
        .audience_key(&Aud::Shared, a)
        .ok_or("alice cannot unwrap the shared envelope")?;
    let prod_key = base
        .audience_key(&prod(), a)
        .ok_or("alice cannot unwrap prod")?;
    let other_id: [u8; 16] = rand::random();
    let other_epoch: [u8; 16] = rand::random();
    let (db, stripe, mine) = (
        Slot::Secret("DB".into()),
        Slot::Secret("STRIPE".into()),
        Slot::Secret("MINE".into()),
    );
    let (sealed, direct) = (vault4::FORMAT_SEALED, vault4::FORMAT_DIRECT);
    let bob = Aud::Private(b.recipient_fp());
    let need = |place: &Place| {
        blob_at(base, place).ok_or_else(|| format!("no ciphertext at {}", place.label()))
    };
    let seal_shared = |bind: Vec<u8>| vault4::seal(&shared_key, &shared_epoch, &bind, b"forged");
    let seal_prod = |bind: Vec<u8>| vault4::seal(&prod_key, &prod_epoch, &bind, b"forged");
    let to_bob = |bind: Vec<u8>| vault4::direct_seal(&b.recipient(), &bind, b"forged");
    let all: Vec<age::pq::Recipient> = [a, b, c].iter().map(|m| m.recipient()).collect();
    let db_blob = need(&shared_value("DB"))?;
    let mut flipped = db_blob.clone();
    if let Some(first) = flipped.first_mut() {
        *first = direct;
    }
    let attack = |what: &'static str, place: Place, blob: Vec<u8>| -> Result<Attack, String> {
        Ok(Attack {
            what,
            victim: "bob",
            bytes: moved(base, a, &place, &blob)?,
            place,
        })
    };
    let (shared_db, mine_place) = (shared_value("DB"), private_value(b, "MINE"));
    Ok(vec![
        // Sealed values.
        attack(
            "a shared value copied to another secret name",
            shared_value("API"),
            db_blob,
        )?,
        attack(
            "a shared value written for the prod audience",
            shared_db.clone(),
            seal_shared(vault4::binding(
                sealed,
                &id,
                &prod(),
                Some(&shared_epoch),
                &db,
            )),
        )?,
        attack(
            "a prod value written for the shared audience",
            group_value("prod", "STRIPE"),
            seal_prod(vault4::binding(
                sealed,
                &id,
                &Aud::Shared,
                Some(&prod_epoch),
                &stripe,
            )),
        )?,
        attack(
            "a shared value under another epoch, its epoch bytes changed to match",
            shared_db.clone(),
            seal_shared(vault4::binding(
                sealed,
                &id,
                &Aud::Shared,
                Some(&other_epoch),
                &db,
            )),
        )?,
        attack(
            "a shared value from another vault with the same audience",
            shared_db.clone(),
            seal_shared(vault4::binding(
                sealed,
                &other_id,
                &Aud::Shared,
                Some(&shared_epoch),
                &db,
            )),
        )?,
        attack(
            "a shared value with its format byte changed",
            shared_db.clone(),
            flipped,
        )?,
        attack(
            "a shared value bound to the direct-seal format",
            shared_db.clone(),
            seal_shared(vault4::binding(
                direct,
                &id,
                &Aud::Shared,
                Some(&shared_epoch),
                &db,
            )),
        )?,
        attack(
            "the meta copied into a value's slot",
            shared_db,
            need(&Place::Sealed(Aud::Shared, Slot::Meta))?,
        )?,
        // Direct seals.
        attack(
            "a private value copied to another secret name",
            private_value(b, "MINE2"),
            need(&mine_place)?,
        )?,
        attack(
            "a direct seal to bob that names another recipient",
            mine_place.clone(),
            to_bob(vault4::binding(
                direct,
                &id,
                &Aud::Private(c.recipient_fp()),
                None,
                &mine,
            )),
        )?,
        attack(
            "a direct seal to bob that names the shared audience",
            mine_place.clone(),
            to_bob(vault4::binding(direct, &id, &Aud::Shared, None, &mine)),
        )?,
        attack(
            "a direct seal to bob under an epoch",
            mine_place.clone(),
            to_bob(vault4::binding(
                direct,
                &id,
                &bob,
                Some(&other_epoch),
                &mine,
            )),
        )?,
        attack(
            "a direct seal to bob from another vault",
            mine_place.clone(),
            to_bob(vault4::binding(direct, &other_id, &bob, None, &mine)),
        )?,
        attack(
            "a direct seal to bob with its format byte changed",
            mine_place.clone(),
            to_bob(vault4::binding(sealed, &id, &bob, None, &mine)),
        )?,
        attack(
            "a direct seal to bob bound to the grant-record slot",
            mine_place,
            to_bob(vault4::binding(direct, &id, &bob, None, &Slot::GrantRecord)),
        )?,
        // Wraps.
        attack(
            "prod's wrap moved into dev's place (same members)",
            Place::Wrap(group("dev")),
            prod_wrap,
        )?,
        attack(
            "a shared-sized wrap whose plaintext names the prod audience",
            Place::Wrap(Aud::Shared),
            vault4::wrap(&all, &id, &prod(), &shared_epoch, &shared_key),
        )?,
        attack(
            "a shared wrap whose plaintext names another vault",
            Place::Wrap(Aud::Shared),
            vault4::wrap(&all, &other_id, &Aud::Shared, &shared_epoch, &shared_key),
        )?,
        attack(
            "a shared wrap whose plaintext names another epoch",
            Place::Wrap(Aud::Shared),
            vault4::wrap(&all, &id, &Aud::Shared, &other_epoch, &shared_key),
        )?,
    ])
}

/// SPEC.md line 1283, **Bound ciphertexts**: "A sealed value or direct seal
/// copied to another secret name, to another audience or recipient, under
/// another epoch (with the epoch bytes changed to match), into another vault
/// with the same audience, and with its format byte changed fails to decrypt
/// or fails its binding check, and the load reports tampering. So does a
/// `wrap` moved to another audience's place." alice, a trusted member, builds
/// each file with her own code and signs it as herself, so that only the
/// binding check stands between the file and a load: a sealed value written
/// with the key and header epoch of the place it lands in and the binding of
/// another place (so the AEAD and the epoch comparison pass and only one
/// binding field differs), a direct seal written to bob's public key with
/// one binding field changed (SPEC.md line 1059: anyone with the public key
/// can), a plain byte copy where that is the attack (a value to another
/// name, the meta as a value, one group's wrap into another's place), and
/// wraps whose plaintext names another audience, vault or epoch. A re-signed
/// copy with no change loads on carol's machine (the control). The decisive
/// step is each load on the machine of the one the ciphertext was written
/// for; each must be refused, say "tamper", and leave the trust files alone.
///
/// Mutant: leave the binding out of the AEAD associated data and skip the
/// comparison of a direct seal's binding with its place, or skip the vault id,
/// audience and epoch comparison after an unwrap.
#[test]
fn row_pq_t_bound() {
    check("PQ-T-bound", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        let a = w.key("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::group_create(alice, "dev").need("alice creates dev")?;
        driver::group_add(alice, "dev", "bob", &Confirm::Yes).need("alice adds bob to dev")?;
        for (k, v, g) in [
            ("DB", "db-1", None),
            ("API", "api-1", None),
            ("STRIPE", "sk-1", Some("prod")),
            ("CI", "ci-1", Some("dev")),
        ] {
            driver::add(alice, k, v, g).need(&format!("alice stores {k}"))?;
        }
        w.commit_push("alice", "groups and values")?;
        w.pull("bob")?;
        for k in ["MINE", "MINE2"] {
            driver::add(bob, k, "bob-only", Some("me")).need(&format!("bob stores {k}"))?;
        }
        w.commit_push("bob", "bob's private values")?;
        w.pull("alice")?;
        w.pull("carol")?;
        for who in ["alice", "bob", "carol"] {
            driver::load(w.m(who)).need(&format!("{who} loads the vault"))?;
        }

        let base = w.vault("alice")?;
        let attacks = bound_attacks(&base, &a, &w.key("bob"), &w.key("carol"))?;

        // Control: a re-signed copy with nothing changed loads.
        let control = forged(&base, &a, |_| Ok(()))?;
        w.put("carol", &control)?;
        p.require(
            driver::load(w.m("carol")).ok,
            "carol loads a copy alice re-signed with nothing changed",
        )?;

        p.reached();
        for atk in &attacks {
            let original = w.m(atk.victim).vault();
            let (ran, kept) = load_forged(&w, atk.victim, &original, &atk.bytes)?;
            let ok = ran.refused() && ran.says("tamper") && kept;
            if !ok {
                p.note(format!("{}: {}", atk.what, ran.summary()));
            }
            p.target(
                ok,
                format!("{}: the load is refused and reports tampering", atk.what),
            );
        }
        Ok(())
    });
}

// ── Removal ──

/// alice, bob and carol (the one removed) in `prod`, a shared value `DB`
/// and a prod value `STRIPE`, every machine synced.
fn removal_world() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let alice = w.m("alice");
    driver::group_create(alice, "prod").need("alice creates prod")?;
    driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
    driver::group_add(alice, "prod", "carol", &Confirm::Yes).need("alice adds carol to prod")?;
    driver::add(alice, "DB", "db-1", None).need("alice stores a shared value")?;
    driver::add(alice, "STRIPE", "sk-1", Some("prod")).need("alice stores a prod value")?;
    w.commit_push("alice", "prod and its values")?;
    w.pull("bob")?;
    w.pull("carol")?;
    Ok(w)
}

/// The targets of SPEC.md line 1284, first two sentences, on the vault `v`
/// a save wrote after `removed` left the `audiences` (`None`: the vault):
/// no wrap of an affected audience has a stanza the removed member's
/// identity opens, and a value written afterwards (`later`) does not decrypt
/// with their key or with a key they held before (`held`).
fn removal_targets(
    p: &mut Probe,
    v: &Vault4,
    removed: &Member,
    held: &[[u8; 32]],
    audiences: Option<&[Aud]>,
    later: &[Place],
) {
    let affected = |a: &Aud| audiences.is_none_or(|list| list.contains(a));
    let wraps_clean = v
        .envelopes()
        .iter()
        .filter(|(a, _, _)| affected(a))
        .all(|(_, _, wrap)| vault4::unwrap(&removed.identity(), wrap).is_none());
    p.target(
        wraps_clean,
        format!(
            "no wrap of an affected audience has a stanza {}'s identity opens",
            removed.name
        ),
    );
    let later_clean = later.iter().all(|place| {
        blob_at(v, place).is_some_and(|b| {
            v.open_as(place, &b, removed).is_none()
                && !held
                    .iter()
                    .any(|k| vault4::opens_with_retained(v, place, &b, k))
        })
    });
    p.target(
        later_clean,
        format!(
            "a value written afterwards does not decrypt with {}'s key or a key they held before",
            removed.name
        ),
    );
    let found = oracles::p2_removal(v, removed, held, audiences);
    if !found.is_empty() {
        p.note(found.join("; "));
    }
    p.target(
        found.is_empty(),
        format!("the removal oracle finds nothing {} can open", removed.name),
    );
}

/// SPEC.md line 1284, **Removal**, after `circle revoke R`: "After `circle
/// revoke R` … no wrap of an affected audience has a stanza that `R`'s
/// identity opens, and a value written afterwards does not decrypt with `R`'s
/// key." alice, bob and carol share `prod`; alice revokes carol, then stores
/// a shared and a prod value. The keys carol held before are taken from the
/// vault first. The decisive step is the revoke.
///
/// Mutant: keep `R`'s stanza in the rewrapped `shared` or group envelope (wrap
/// the new key to the old member set) in the revoke's rotation.
#[test]
fn row_pq_t_removal_revoke() {
    check("PQ-T-removal:revoke", |p| {
        let w = removal_world()?;
        let carol = w.key("carol");
        let before = w.vault("alice")?;
        let held = oracles::held_keys(&before, &carol);
        p.require(
            held.len() >= 2,
            "carol holds the shared key and the prod key before the removal",
        )?;
        p.require(
            opens(&before, &shared_value("DB"), &carol)
                && opens(&before, &group_value("prod", "STRIPE"), &carol),
            "carol reads a shared and a prod value before the removal",
        )?;

        p.reached();
        let alice = w.m("alice");
        driver::revoke(alice, "carol", &Revoke::default()).need("alice revokes carol")?;
        driver::add(alice, "LATER", "later-1", None)
            .need("alice stores a shared value after the revoke")?;
        driver::add(alice, "LATER_PROD", "later-2", Some("prod"))
            .need("alice stores a prod value after the revoke")?;
        let v = w.vault("alice")?;
        removal_targets(
            p,
            &v,
            &carol,
            &held,
            None,
            &[shared_value("LATER"), group_value("prod", "LATER_PROD")],
        );
        Ok(())
    });
}

/// SPEC.md line 1284, **Removal**, after `group rm --member R`: "After …
/// `group rm --member R`, no wrap of an affected audience has a stanza that
/// `R`'s identity opens, and a value written afterwards does not decrypt with
/// `R`'s key." alice removes carol from `prod` (carol stays a member of the
/// vault, so only `prod` is affected) and then stores a prod value. The
/// decisive step is the group removal.
///
/// Mutant: keep `R`'s stanza in the group's new wrap, or seal the next group
/// value under the old epoch's key, in the rotation of `group rm --member`.
#[test]
fn row_pq_t_removal_group_rm() {
    check("PQ-T-removal:group-rm", |p| {
        let w = removal_world()?;
        let carol = w.key("carol");
        let before = w.vault("alice")?;
        let held = oracles::held_keys(&before, &carol);
        p.require(
            held.len() >= 2,
            "carol holds the shared key and the prod key before the removal",
        )?;
        p.require(
            opens(&before, &group_value("prod", "STRIPE"), &carol),
            "carol reads the prod value before the removal",
        )?;

        p.reached();
        let alice = w.m("alice");
        driver::group_rm_member(alice, "prod", "carol").need("alice removes carol from prod")?;
        driver::add(alice, "LATER_PROD", "later-2", Some("prod"))
            .need("alice stores a prod value after the removal")?;
        let v = w.vault("alice")?;
        removal_targets(
            p,
            &v,
            &carol,
            &held,
            Some(&[prod()]),
            &[group_value("prod", "LATER_PROD")],
        );
        Ok(())
    });
}

// ── Removal through each merge case ──

/// What took carol out of her audiences on the branch that saw the removal.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Removal {
    /// `group rm prod --member carol`: only `prod` rotates.
    GroupRm,
    /// `circle revoke carol`: `shared` and every group that held her rotate.
    Revoke,
}

/// SPEC.md's merge cases, lines 1234-1236.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    /// Both sides change values in an audience nobody changes the members of
    /// (`shared`), while the removal rotates `prod` on one side only.
    A,
    /// The removal rotates an audience, and the other side adds a value under
    /// the old epoch, which carol holds.
    B,
    /// Both sides rotate `prod`: one removes carol, the other adds dave and
    /// changes a value, under an epoch carol holds.
    C,
}

/// What the branch that saw the removal does.
fn removal_work(m: &Machine, case: Case, removal: Removal) -> Result<(), String> {
    match removal {
        Removal::GroupRm => done(
            driver::group_rm_member(m, "prod", "carol"),
            "a prod member removes carol from prod",
        )?,
        Removal::Revoke => done(
            driver::revoke(m, "carol", &Revoke::default()),
            "a prod member revokes carol",
        )?,
    }
    // Case (c): the removal branch saves once more, so that it is numbered
    // above the other branch's change to `prod` (rule 10, The group bound:
    // two branches that each change a group at one number conflict).
    if matches!(case, Case::A | Case::C) {
        done(
            driver::add(m, "DB", "db-rm", None),
            "the removal branch changes the shared value DB",
        )?;
    }
    Ok(())
}

/// What the branch that had not seen the removal does.
fn stale_work(m: &Machine, case: Case, removal: Removal) -> Result<(), String> {
    match case {
        Case::A => done(
            driver::add(m, "API", "api-st", None),
            "the other branch adds a shared value",
        ),
        Case::B if removal == Removal::GroupRm => done(
            driver::add(m, "STALEKEY", "new-st", Some("prod")),
            "the other branch adds a prod value",
        ),
        Case::B => done(
            driver::add(m, "STALEKEY", "new-st", None),
            "the other branch adds a shared value",
        ),
        Case::C => {
            done(
                driver::group_add(m, "prod", "dave", &Confirm::Interactive),
                "the other branch adds dave to prod",
            )?;
            done(
                driver::add(m, "STRIPE", "sk-st", Some("prod")),
                "the other branch changes the prod value",
            )
        }
    }
}

/// The value the stale branch wrote that carol can read, with its place.
fn stale_value(case: Case, removal: Removal) -> Option<(&'static str, Place)> {
    match (case, removal) {
        (Case::A, _) => None,
        (Case::B, Removal::GroupRm) => Some(("STALEKEY", group_value("prod", "STALEKEY"))),
        (Case::B, Removal::Revoke) => Some(("STALEKEY", shared_value("STALEKEY"))),
        (Case::C, _) => Some(("STRIPE", group_value("prod", "STRIPE"))),
    }
}

/// One removal merge, set up and ready to run on alice's machine.
struct RemovalMerge {
    m: Merge,
    label: String,
    case: Case,
    removal: Removal,
    ours_removes: bool,
    /// The keys carol held in the ancestor.
    held: Vec<[u8; 32]>,
}

impl RemovalMerge {
    /// The audiences the removal took carol out of (`None`: the vault).
    fn affected(&self) -> Option<Vec<Aud>> {
        match self.removal {
            Removal::GroupRm => Some(vec![prod()]),
            Removal::Revoke => None,
        }
    }
}

/// alice, bob, carol (removed) and dave; `prod` is alice, bob and carol;
/// `DB` is shared and `STRIPE` is in `prod`. `alice` merges, `ours` is her
/// branch and `theirs` is bob's. Either alice's branch (`ours_removes`) or
/// bob's saw the removal and the other did not.
fn prepare_removal_merge(
    p: &Probe,
    case: Case,
    removal: Removal,
    ours_removes: bool,
) -> Result<RemovalMerge, String> {
    let label = format!(
        "case ({}) by {removal:?}, removal on {}",
        match case {
            Case::A => "a",
            Case::B => "b",
            Case::C => "c",
        },
        if ours_removes { "ours" } else { "theirs" }
    );
    let w = World::team(&["alice", "bob", "carol", "dave"])?;
    let alice = w.m("alice");
    driver::group_create(alice, "prod").need("alice creates prod")?;
    driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
    driver::group_add(alice, "prod", "carol", &Confirm::Yes).need("alice adds carol to prod")?;
    driver::add(alice, "DB", "db-0", None).need("alice stores DB")?;
    driver::add(alice, "STRIPE", "sk-0", Some("prod")).need("alice stores STRIPE in prod")?;
    w.commit_push("alice", "base")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the base")?;
    let carol = w.key("carol");
    let held = oracles::held_keys(&w.vault("alice")?, &carol);
    p.require(
        !held.is_empty(),
        format!("{label}: carol holds keys in the ancestor"),
    )?;
    let m = if ours_removes {
        fork(
            w,
            "alice",
            ("alice", |m: &Machine| removal_work(m, case, removal)),
            ("bob", |m: &Machine| stale_work(m, case, removal)),
        )?
    } else {
        fork(
            w,
            "alice",
            ("alice", |m: &Machine| stale_work(m, case, removal)),
            ("bob", |m: &Machine| removal_work(m, case, removal)),
        )?
    };
    let rm = RemovalMerge {
        m,
        label,
        case,
        removal,
        ours_removes,
        held,
    };
    // Controls: the removal worked on its branch, and what the other branch
    // wrote is readable by carol, so the merge has something to get wrong.
    let (rm_file, st_file) = if ours_removes {
        (&rm.m.ours_file, &rm.m.theirs_file)
    } else {
        (&rm.m.theirs_file, &rm.m.ours_file)
    };
    let affected = rm.affected();
    p.require(
        oracles::p2_removal(rm_file, &carol, &rm.held, affected.as_deref()).is_empty(),
        format!(
            "{}: on the removal branch carol opens nothing of her old audiences",
            rm.label
        ),
    )?;
    if let Some((name, place)) = stale_value(case, removal) {
        p.require(
            opens(st_file, &place, &carol),
            format!(
                "{}: carol opens {name} on the branch that had not seen the removal",
                rm.label
            ),
        )?;
    }
    Ok(rm)
}

/// Run one prepared merge keyed, then keyless, and judge each against SPEC.md
/// lines 1226-1246.
fn judge_removal_merge(p: &mut Probe, rm: &RemovalMerge) -> Result<(), String> {
    let label = rm.label.as_str();
    let am = &rm.m;
    let machine = am.machine();
    let (carol, dave) = (am.w.key("carol"), am.w.key("dave"));
    let affected = rm.affected();

    let merged = am.keyed();
    let loaded = driver::load(machine);
    match rm.case {
        Case::A | Case::C => {
            let result = clean_signed(p, label, &merged, &loaded);
            let r = result.as_ref();
            p.target(
                r.is_some_and(|r| {
                    oracles::p2_removal(r, &carol, &rm.held, affected.as_deref()).is_empty()
                }),
                format!(
                    "{label}: nothing carol can open is left in the audiences she was removed from"
                ),
            );
            p.target(
                r.is_some_and(|r| oracles::p7_epochs(r).is_empty()),
                format!("{label}: every value is under its audience's current epoch"),
            );
            if rm.case == Case::A {
                p.target(
                    r.is_some_and(|r| {
                        epoch_of(r, &Aud::Shared) == epoch_of(&am.base, &Aud::Shared)
                    }),
                    format!("{label}: shared keeps the one epoch both sides had"),
                );
                p.target(
                    value_of(&loaded, "DB").as_deref() == Some("db-rm")
                        && value_of(&loaded, "API").as_deref() == Some("api-st"),
                    format!("{label}: both sides' values are merged"),
                );
            } else {
                let fresh = r.and_then(|r| epoch_of(r, &prod()));
                p.target(
                    fresh.is_some()
                        && fresh != epoch_of(&am.base, &prod())
                        && fresh != epoch_of(&am.ours_file, &prod())
                        && fresh != epoch_of(&am.theirs_file, &prod()),
                    format!("{label}: prod gets a fresh epoch, never one side's"),
                );
                let members = r.and_then(|r| {
                    let meta = r.meta(&am.w.key("alice"))?;
                    Some(r.audience_members(&prod(), &meta))
                });
                let expected: BTreeSet<String> = ["alice", "bob", "dave"]
                    .iter()
                    .map(|n| am.w.key(n).recipient_fp().to_string())
                    .collect();
                p.target(
                    members.as_ref() == Some(&expected),
                    format!("{label}: the merged prod is alice, bob and dave, without carol"),
                );
                p.target(
                    value_of(&loaded, "STRIPE").as_deref() == Some("sk-st"),
                    format!("{label}: the value changed on the branch that had not seen the removal takes that side"),
                );
                p.target(
                    r.is_some_and(|r| r.revoked_at("STRIPE").is_some()),
                    format!(
                        "{label}: that value gets revoked_at, carol could read it on her branch"
                    ),
                );
                p.target(
                    r.is_some_and(|r| opens(r, &group_value("prod", "STRIPE"), &dave)),
                    format!(
                        "{label}: dave, added on one side, reads the value the other side wrote"
                    ),
                );
            }
        }
        Case::B => {
            let Some((name, place)) = stale_value(rm.case, rm.removal) else {
                return Err(format!("{label}: case (b) has a stale value"));
            };
            let aud = place.audience();
            let removal_side = if rm.ours_removes {
                &am.ours_file
            } else {
                &am.theirs_file
            };
            let result = clean_signed(p, label, &merged, &loaded);
            let r = result.as_ref();
            p.target(
                r.is_some_and(|r| {
                    oracles::p2_removal(r, &carol, &rm.held, affected.as_deref()).is_empty()
                }),
                format!(
                    "{label}: nothing carol can open is left in the audiences she was removed from"
                ),
            );
            p.target(
                r.is_some_and(|r| oracles::p7_epochs(r).is_empty()),
                format!("{label}: every value is under its audience's current epoch"),
            );
            p.target(
                r.is_some_and(|r| {
                    epoch_of(r, &aud).is_some() && epoch_of(r, &aud) == epoch_of(removal_side, &aud)
                }),
                format!(
                    "{label}: {} takes the removal side's rotated epoch, no key is made",
                    aud.label()
                ),
            );
            p.target(
                value_of(&loaded, name).as_deref() == Some("new-st"),
                format!("{label}: {name}, written under the epoch carol holds, is sealed again under the merged epoch and loads"),
            );
            p.target(
                r.is_some_and(|r| r.revoked_at(name).is_some()),
                format!("{label}: {name} gets revoked_at, carol could read it on its branch"),
            );
        }
    }
    am.undo()?;

    // Without a key: exits 1 in every case, and what it writes never loads
    // as a merge. SPEC.md, Without a key: "when its signed view differs from
    // ours', ours' signature does not verify over it and it does not load;
    // when nothing of theirs got through, it is ours' bytes and loads as
    // ours" (a stale side whose every change is under an epoch ours rotated
    // has nothing that gets through).
    let merged = am.keyless();
    let loaded = driver::load(machine);
    let kept_ours = merged.file == am.ours_file.bytes();
    p.target(
        merged.conflicted,
        format!("{label}: the merge without a key exits 1"),
    );
    p.target(
        kept_ours || !Vault4::parse(&merged.file).is_ok_and(|v| v.signature_verifies()),
        format!("{label}: the file it writes does not verify, or is ours' bytes unchanged, so no merged vault is served"),
    );
    p.target(
        kept_ours || !loaded.ok,
        format!("{label}: the file it writes does not load, unless it is ours' bytes unchanged"),
    );
    p.target(
        oracles::p7_keyless(&am.ours_file.bytes(), &merged.file, merged.git.ok, true).is_empty(),
        format!("{label}: a keyless merge exits 0 only with ours' signed view and signature"),
    );
    am.undo()
}

fn removal_merge_row(p: &mut Probe, case: Case, removals: &[Removal]) -> Result<(), String> {
    let mut merges = Vec::new();
    for removal in removals {
        for ours_removes in [true, false] {
            merges.push(prepare_removal_merge(p, case, *removal, ours_removes)?);
        }
    }
    p.reached();
    for rm in &merges {
        judge_removal_merge(p, rm)?;
    }
    Ok(())
}

/// SPEC.md line 1284, **Removal**, merge case (a), lines 1234 and 1242: "This
/// holds for the result of each merge case, (a), (b) and (c), keyed and
/// without a key, with the removal on ours and on theirs." Case (a): "Both
/// sides change values in one audience, no membership change … Clean, as in
/// 3.0: one epoch, values merged slot by slot by ciphertext, then signed";
/// without a key it "Exits 1". carol is removed from `prod` on one branch;
/// both branches change shared values (nobody changes who is in `shared`).
/// Two worlds: the removal on ours, and on theirs. The decisive step is the
/// merge, keyed and then without a key.
///
/// Mutant: let the keyed merge keep the ancestor's `prod` envelope or the
/// stale side's `prod` values when only the other side rotated.
#[test]
fn row_pq_t_removal_merge_a() {
    check("PQ-T-removal-merge:a", |p| {
        removal_merge_row(p, Case::A, &[Removal::GroupRm])
    });
}

/// SPEC.md, **Removal**, merge case (b): "(b) One side rotates the audience,
/// the other adds or changes values under the old epoch … A value changed
/// only on the old-epoch side is re-sealed under the new epoch, when the
/// merging key opens both epochs and the old-epoch side did not change the
/// audience's members itself. When the rotation removed a member, the
/// re-sealed value gets `revoked_at`", and Removed members in a 4.0 merge:
/// "the other side's values for that audience are re-sealed under it as in
/// case (b), with `revoked_at`". Both removals (`group rm --member` and
/// `circle revoke`), on ours and on theirs: the other branch adds a value
/// carol can read under the old epoch. alice merges with her key: the
/// result is clean and signed, takes the removal side's epoch, re-seals the
/// value without carol and marks it `revoked_at`. Without a key every one
/// exits 1. The decisive step is the merge.
///
/// Mutant: carry the stale side's value under the epoch carol holds, or
/// re-seal it without `revoked_at`.
#[test]
fn row_pq_t_removal_merge_b() {
    check("PQ-T-removal-merge:b", |p| {
        removal_merge_row(p, Case::B, &[Removal::GroupRm, Removal::Revoke])
    });
}

/// SPEC.md line 1284, **Removal**, merge case (c), lines 1236 and 1238:
/// "(c) Both sides rotate the same audience: A fresh key and epoch for the
/// merged members … A value changed on one side takes that side", and "A
/// value carried from a side whose audience held a member that the merged
/// audience does not hold gets `revoked_at` in the result". One branch
/// removes carol from `prod`; the other adds dave to `prod` and changes
/// `STRIPE` under an epoch that carol still holds. alice merges with her
/// key (she is in every epoch and in the merged audience): the result has a
/// fresh `prod` epoch for alice, bob and dave, `STRIPE` re-sealed without
/// carol and marked `revoked_at`. On ours and on theirs; without a key every
/// merge exits 1. The decisive step is the merge.
///
/// Mutant: carry the stale side's `prod` values byte for byte into the merged
/// result, or wrap the fresh `prod` key to the union of both sides' members.
#[cfg(not(unix))]
#[test]
fn row_pq_t_removal_merge_c() {
    not_applicable("PQ-T-removal-merge:c", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_removal_merge_c() {
    check("PQ-T-removal-merge:c", |p| {
        removal_merge_row(p, Case::C, &[Removal::GroupRm])
    });
}

// ── Self-removal and outside revokes ──

/// SPEC.md line 1285, **Self-removal and outside revokes**, the first three
/// refusals: "`group rm G --member` naming the saving key is refused and
/// names a remaining member. `circle revoke R` by a member who cannot open a
/// group that holds `R` is refused; after `group rm G --member R` by a member
/// of `G` it goes through". The refusal texts are SPEC.md lines 1080 and
/// 1082. alice is in `prod` (with bob and dave); bob made `ops` (with carol),
/// which alice cannot open. Control: alice removes dave from `prod`. The
/// decisive step is alice removing herself from `prod`; then she revokes
/// carol, who is in `ops` (refused, naming `ops` and bob); then bob removes
/// carol from `ops` and alice's revoke goes through. Each refusal leaves
/// the vault file and the trust files as they were.
///
/// Mutant: let `group rm G --member` name the saving key, or let `circle
/// revoke` keep the old key of a group its saving key cannot open.
#[cfg(not(unix))]
#[test]
fn row_pq_t_self_removal_refusals() {
    not_applicable("PQ-T-self-removal:refusals", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_self_removal_refusals() {
    check("PQ-T-self-removal:refusals", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::group_add(alice, "prod", "dave", &Confirm::Yes).need("alice adds dave to prod")?;
        w.commit_push("alice", "prod")?;
        w.pull("bob")?;
        driver::group_create(bob, "ops").need("bob creates ops")?;
        // carol's entry left the vault with bob's own save, which publishes
        // only the pairs bob confirmed, and carol signed no revision: her
        // bundle is the source of her verifying key (SPEC.md, Key bytes for
        // a confirmation).
        driver::group_add(
            bob,
            "ops",
            "carol",
            &Confirm::Bundle(w.key("carol").bundle()),
        )
        .need("bob adds carol to ops")?;
        driver::add(bob, "OPSKEY", "ops-1", Some("ops")).need("bob stores an ops value")?;
        w.commit_push("bob", "ops")?;
        w.pull("alice")?;
        let carol = w.key("carol");
        p.require(
            w.vault("alice")?
                .audience_key(&group("ops"), &w.key("alice"))
                .is_none(),
            "alice cannot open ops",
        )?;
        // Control: another member's removal from prod passes where the self-removal is refused.
        driver::group_rm_member(alice, "prod", "dave").need("alice removes dave from prod")?;
        w.commit_push("alice", "dave leaves prod")?;
        w.pull("bob")?;
        let held = oracles::held_keys(&w.vault("bob")?, &carol);
        p.require(
            held.len() >= 2,
            "carol holds the shared key and the ops key before her removal",
        )?;

        p.reached();
        let before = snapshot(alice);
        let ran = driver::group_rm_member(alice, "prod", "alice");
        p.target(
            ran.says("bob"),
            "the refusal names bob, a remaining member of prod",
        );
        refusal(
            p,
            alice,
            &before,
            &ran,
            &["you cannot remove yourself from group prod"],
            "alice cannot remove herself from prod (refused, file unchanged)",
        );

        let before = snapshot(alice);
        let ran = driver::revoke(alice, "carol", &Revoke::default());
        refusal(
            p,
            alice,
            &before,
            &ran,
            &[
                "you are not a member of group ops",
                "bob",
                "--delete-groups ops",
            ],
            "alice cannot revoke carol while ops holds her (refused naming ops and bob, file unchanged)",
        );

        driver::group_rm_member(bob, "ops", "carol").need("bob removes carol from ops")?;
        w.commit_push("bob", "carol leaves ops")?;
        w.pull("alice")?;
        let ran = driver::revoke(alice, "carol", &Revoke::default());
        if !ran.ok {
            p.note(ran.summary());
        }
        p.target(
            ran.ok,
            "alice's revoke goes through after a member of ops removed carol from it",
        );
        let v = w.vault("alice")?;
        p.target(
            !v.recipient_fps()
                .contains(&carol.recipient_fp().to_string())
                && oracles::p2_removal(&v, &carol, &held, None).is_empty(),
            "carol is out of the vault and opens nothing in it",
        );
        Ok(())
    });
}

/// SPEC.md line 1285, **Self-removal and outside revokes**, `--delete-groups`:
/// "`--delete-groups G` deletes `G` and its values and marks them
/// `revoked_at`. … Another machine refuses a `--delete-groups` revoke under
/// rule 7 and accepts it after `murk trust`." (lines 1084 and 1181, Trust in a
/// 4.0 vault rule 9). bob made `lead` with carol and stored `LEADKEY` in it;
/// alice is outside `lead`. The decisive step is alice's `circle revoke
/// carol --delete-groups lead`: it goes through without a key for `lead`,
/// lists the values it deletes, removes `lead`'s envelope, meta entry and
/// values, and marks `LEADKEY` `revoked_at`. bob's machine, a member of
/// `lead` still in the vault, then pulls it: the load is refused (the files
/// untouched) and succeeds after `murk trust`.
///
/// Mutant: let `--delete-groups` leave the group's envelope or its values in
/// the file, skip the `revoked_at` marker, or let a keyed load accept the
/// deletion by a non-member without `murk trust`.
#[cfg(not(unix))]
#[test]
fn row_pq_t_self_removal_delete_groups() {
    not_applicable("PQ-T-self-removal:delete-groups", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_self_removal_delete_groups() {
    check("PQ-T-self-removal:delete-groups", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::group_create(bob, "lead").need("bob creates lead")?;
        // carol's bundle is the source of her verifying key: bob's own save
        // publishes only the pairs he confirmed, and carol signed nothing.
        driver::group_add(
            bob,
            "lead",
            "carol",
            &Confirm::Bundle(w.key("carol").bundle()),
        )
        .need("bob adds carol to lead")?;
        driver::add(bob, "LEADKEY", "lead-1", Some("lead")).need("bob stores a lead value")?;
        w.commit_push("bob", "lead")?;
        w.pull("alice")?;
        w.pull("carol")?;
        let carol = w.key("carol");
        let lead = group("lead");
        let before = w.vault("alice")?;
        p.require(
            before.audience_key(&lead, &w.key("alice")).is_none(),
            "alice cannot open lead",
        )?;
        p.require(
            blob_at(&before, &group_value("lead", "LEADKEY")).is_some(),
            "lead holds LEADKEY before the revoke",
        )?;
        let held = oracles::held_keys(&w.vault("bob")?, &carol);

        p.reached();
        let opts = Revoke {
            delete_groups: vec!["lead".to_string()],
            ..Revoke::default()
        };
        let ran = driver::revoke(alice, "carol", &opts);
        if !ran.ok {
            p.note(ran.summary());
        }
        p.target(
            ran.ok,
            "alice revokes carol and deletes lead without being in it",
        );
        p.target(ran.says("LEADKEY"), "murk lists the values it deletes");
        let v = w.vault("alice")?;
        p.target(v.envelope(&lead).is_none(), "lead's envelope is deleted");
        p.target(
            v.meta(&w.key("alice"))
                .is_some_and(|m| !m.groups.contains_key("lead")),
            "lead is out of the meta",
        );
        p.target(
            blob_at(&v, &group_value("lead", "LEADKEY")).is_none(),
            "lead's values are deleted",
        );
        p.target(
            v.revoked_at("LEADKEY").is_some(),
            "LEADKEY's schema entry is marked revoked_at",
        );
        p.target(
            !v.recipient_fps()
                .contains(&carol.recipient_fp().to_string())
                && oracles::p2_removal(&v, &carol, &held, None).is_empty(),
            "carol is out of the vault and opens nothing in it",
        );

        w.commit_push("alice", "revoke carol, delete lead")?;
        w.pull("bob")?;
        let before = snapshot(bob);
        let ran = driver::load(bob);
        refusal(
            p,
            bob,
            &before,
            &ran,
            &[],
            "another machine (bob, a member of lead) refuses the deletion by a non-member (files unchanged)",
        );
        let trusted = driver::trust(bob);
        p.target(
            trusted.ok && driver::load(bob).ok,
            "after murk trust the vault loads on that machine",
        );
        Ok(())
    });
}

/// SPEC.md line 1285, **Self-removal and outside revokes**, orphans: "A revoke
/// that orphans a group is refused without `--allow-orphan`." With it (line
/// 1085): "murk deletes the group and its values, which makes no key, and
/// marks their schema entries `revoked_at`". bob alone is in `solo` with
/// `SOLOKEY`. The decisive step is alice's `circle revoke bob`: refused with
/// the files untouched; the same revoke with `--allow-orphan` (and no
/// `--delete-groups`) goes through and deletes `solo` and its value and
/// marks `SOLOKEY` `revoked_at`.
///
/// Mutant: let `circle revoke` of the only member of a group go through
/// without `--allow-orphan`, or keep the group's values after `--allow-orphan`.
#[test]
fn row_pq_t_self_removal_orphan() {
    check("PQ-T-self-removal:orphan", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::group_create(bob, "solo").need("bob creates solo")?;
        driver::add(bob, "SOLOKEY", "solo-1", Some("solo")).need("bob stores a solo value")?;
        w.commit_push("bob", "solo")?;
        w.pull("alice")?;
        let solo = group("solo");
        let before = w.vault("alice")?;
        p.require(
            before.audience_key(&solo, &w.key("alice")).is_none(),
            "alice cannot open solo",
        )?;
        p.require(
            blob_at(&before, &group_value("solo", "SOLOKEY")).is_some(),
            "solo holds SOLOKEY before the revoke",
        )?;

        p.reached();
        let before = snapshot(alice);
        let ran = driver::revoke(alice, "bob", &Revoke::default());
        refusal(
            p,
            alice,
            &before,
            &ran,
            &[],
            "a revoke that orphans solo is refused without --allow-orphan (file unchanged)",
        );
        let opts = Revoke {
            allow_orphan: true,
            ..Revoke::default()
        };
        let ran = driver::revoke(alice, "bob", &opts);
        if !ran.ok {
            p.note(ran.summary());
        }
        p.target(ran.ok, "with --allow-orphan the revoke goes through");
        let v = w.vault("alice")?;
        p.target(
            v.envelope(&solo).is_none() && blob_at(&v, &group_value("solo", "SOLOKEY")).is_none(),
            "solo and its values are deleted",
        );
        p.target(
            v.revoked_at("SOLOKEY").is_some(),
            "SOLOKEY's schema entry is marked revoked_at",
        );
        p.target(
            !v.recipient_fps()
                .contains(&w.key("bob").recipient_fp().to_string()),
            "bob is out of the vault",
        );
        Ok(())
    });
}

// ── Epochs ──

/// The files of `PQ-T-epochs:forged`, all loaded by alice: `b`, a trusted
/// member, signs the current file `cur` with one value under an epoch that is
/// not its audience's current epoch: the blobs of the `old` revision (before
/// `shared` and `prod` rotated), and a blob properly sealed under an epoch the
/// vault has no envelope for.
fn stale_epoch_files(cur: &Vault4, old: &Vault4, b: &Member) -> Result<Vec<Attack>, String> {
    let id = cur.vault_id().ok_or("the vault has no id")?;
    let shared_key = cur
        .audience_key(&Aud::Shared, b)
        .ok_or("bob cannot unwrap the shared envelope")?;
    let other_epoch: [u8; 16] = rand::random();
    let old_blob = |place: &Place| {
        blob_at(old, place).ok_or_else(|| format!("no old ciphertext at {}", place.label()))
    };
    let attack = |what: &'static str, place: Place, blob: Vec<u8>| -> Result<Attack, String> {
        Ok(Attack {
            what,
            victim: "alice",
            bytes: moved(cur, b, &place, &blob)?,
            place,
        })
    };
    let db = Slot::Secret("DB".into());
    let unknown = vault4::binding(
        vault4::FORMAT_SEALED,
        &id,
        &Aud::Shared,
        Some(&other_epoch),
        &db,
    );
    Ok(vec![
        attack(
            "the old revision's shared value in the current file",
            shared_value("DB"),
            old_blob(&shared_value("DB"))?,
        )?,
        attack(
            "the old revision's prod value in the current file",
            group_value("prod", "STRIPE"),
            old_blob(&group_value("prod", "STRIPE"))?,
        )?,
        attack(
            "a shared value sealed under an epoch the vault has no envelope for",
            shared_value("DB"),
            vault4::seal(&shared_key, &other_epoch, &unknown, b"forged"),
        )?,
    ])
}

/// The name of the secret at `place`.
fn secret_name(place: &Place) -> String {
    match place {
        Place::Sealed(_, Slot::Secret(n)) | Place::Direct(_, Slot::Secret(n)) => n.clone(),
        _ => String::new(),
    }
}

/// The file of `PQ-T-epochs:reused`: `b`, a member of `prod`, adds `c` to
/// `prod` the lazy way, with no rotation. The same key is wrapped under the
/// same epoch to `a`, `b` and `c`, and the meta lists `c` in the group. The
/// file is signed by `b` and compliant in everything else.
fn add_without_rotation(
    base: &Vault4,
    a: &Member,
    b: &Member,
    c: &Member,
) -> Result<Vec<u8>, String> {
    let id = base.vault_id().ok_or("the vault has no id")?;
    let (epoch, _) = base.envelope(&prod()).ok_or("no prod envelope")?;
    let key = base
        .audience_key(&prod(), b)
        .ok_or("bob cannot unwrap prod")?;
    let to: Vec<age::pq::Recipient> = [a, b, c].iter().map(|m| m.recipient()).collect();
    forged(base, b, |v| {
        forge::edit_meta(v, b, |meta| {
            if let Some(list) = meta
                .get_mut("groups")
                .and_then(|g| g.get_mut("prod"))
                .and_then(Value::as_array_mut)
            {
                list.push(Value::String(c.recipient_fp().to_string()));
            }
        })?;
        forge::set_place(
            v,
            &Place::Wrap(prod()),
            &vault4::wrap(&to, &id, &prod(), &epoch, &key),
        )
    })
}

/// SPEC.md line 1286, **Epochs**, the load: "A file in which a value's epoch
/// is not its audience's current epoch fails the load." The message is SPEC.md
/// line 998: "secret K (audience A) is sealed under epoch E, which is not the
/// audience's current epoch: the vault may have been tampered with". alice
/// makes `prod` with bob, stores `DB` and `STRIPE`, and commits; carol then
/// joins (rotating `shared`) and is added to `prod` (rotating `prod`). bob,
/// a trusted member, signs three files: the current one with the old
/// revision's `DB` blob, the same with the old `STRIPE` blob, and one with
/// `DB` properly sealed under an epoch the vault has no envelope for. A copy
/// re-signed with no change loads on carol's machine (the control). The
/// decisive step is alice loading each forged file.
///
/// Mutant: skip the comparison of a sealed blob's epoch with its audience's
/// envelope epoch before decrypting, in the load.
#[test]
fn row_pq_t_epochs_forged() {
    check("PQ-T-epochs:forged", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        w.machine("carol", "carol")?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
        driver::add(alice, "STRIPE", "sk-1", Some("prod")).need("alice stores STRIPE in prod")?;
        w.commit_push("alice", "before the rotations")?;
        let rev1 = w.head("alice")?;
        w.join("alice", "carol", &Confirm::Yes)?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        w.commit_push("alice", "carol joins prod")?;
        w.pull("bob")?;
        w.pull("carol")?;
        for who in ["alice", "bob", "carol"] {
            driver::load(w.m(who)).need(&format!("{who} loads the vault"))?;
        }

        let b = w.key("bob");
        let old = Vault4::parse(&w.m("alice").vault_at(&rev1))
            .map_err(|e| format!("the old revision: {e}"))?;
        let cur = w.vault("bob")?;
        p.require(
            epoch_of(&old, &Aud::Shared).is_some()
                && epoch_of(&old, &Aud::Shared) != epoch_of(&cur, &Aud::Shared)
                && epoch_of(&old, &prod()).is_some()
                && epoch_of(&old, &prod()) != epoch_of(&cur, &prod()),
            "carol's arrival rotated shared and prod",
        )?;
        let attacks = stale_epoch_files(&cur, &old, &b)?;
        w.put("carol", &forged(&cur, &b, |_| Ok(()))?)?;
        p.require(
            driver::load(w.m("carol")).ok,
            "carol loads a copy bob re-signed with nothing changed",
        )?;

        p.reached();
        let original = w.m("alice").vault();
        for atk in &attacks {
            let (ran, kept) = load_forged(&w, atk.victim, &original, &atk.bytes)?;
            let name = secret_name(&atk.place);
            let ok = ran.refused()
                && ran.says("not the audience's current epoch")
                && ran.says(&name)
                && kept;
            if !ok {
                p.note(format!("{}: {}", atk.what, ran.summary()));
            }
            p.target(
                ok,
                format!("{}: the load fails, naming {name} and its epoch", atk.what),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1286, **Epochs**, reuse: "A vault that reuses an epoch with
/// another member set is refused on a machine that recorded that epoch."
/// (Trust in a 4.0 vault rule 5, line 1177: "refused as tampering".) alice,
/// bob and carol are in the vault; `prod` is alice and bob; every machine
/// loaded it, so alice's `<hash>.pq.json` holds `prod`'s epoch with its
/// member set. bob, a trusted member of `prod`, adds carol to `prod` the lazy
/// way: he re-wraps the same key under the same epoch to all three and
/// edits the meta, with no rotation, and signs. Everything else about the
/// file is compliant (three stanzas for three members, one epoch per
/// envelope), so only the record of the epoch stands in the way. A copy
/// re-signed with the member set unchanged loads on carol's machine (the
/// control). The decisive step is alice loading the forged file.
///
/// Mutant: skip the comparison of an envelope's epoch with the epochs this
/// machine recorded (rule 5), in the load.
#[test]
fn row_pq_t_epochs_reused() {
    check("PQ-T-epochs:reused", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
        driver::add(alice, "STRIPE", "sk-1", Some("prod")).need("alice stores STRIPE in prod")?;
        w.commit_push("alice", "prod and its values")?;
        w.pull("bob")?;
        w.pull("carol")?;
        for who in ["alice", "bob", "carol"] {
            driver::load(w.m(who)).need(&format!("{who} loads the vault"))?;
        }
        let (a, b, c) = (w.key("alice"), w.key("bob"), w.key("carol"));
        let base = w.vault("bob")?;
        let (epoch, _) = base.envelope(&prod()).ok_or("no prod envelope")?;
        let lazy_add = add_without_rotation(&base, &a, &b, &c)?;
        w.put("carol", &forged(&base, &b, |_| Ok(()))?)?;
        p.require(
            driver::load(w.m("carol")).ok,
            "carol loads a copy bob re-signed with the member set unchanged",
        )?;
        p.require(
            driver::pq_records(alice)
                .is_some_and(|r| r.epochs.iter().any(|e| e.epoch == vault4::to_hex(&epoch))),
            "alice's machine recorded prod's epoch",
        )?;

        p.reached();
        let original = alice.vault();
        let (ran, kept) = load_forged(&w, "alice", &original, &lazy_add)?;
        let ok = ran.refused() && ran.says("tamper") && kept;
        if !ok {
            p.note(ran.summary());
        }
        p.target(
            ok,
            "alice refuses prod's epoch with carol added and no rotation, as tampering (files unchanged)",
        );
        Ok(())
    });
}

/// alice, bob and dave; `prod` is alice and bob; `DBPASS` is `v0` in `prod`.
/// The branch that adds dave to `prod` rotates it (and, with
/// `adder_sets_value`, also sets `DBPASS` to `v1`); the other branch sets
/// `DBPASS` to `v2` under the old epoch. alice merges; her branch is `ours`.
fn add_only_world(p: &Probe, ours_adds: bool, adder_sets_value: bool) -> Result<Merge, String> {
    let w = World::team(&["alice", "bob", "dave"])?;
    let alice = w.m("alice");
    driver::group_create(alice, "prod").need("alice creates prod")?;
    driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
    driver::add(alice, "DBPASS", "v0", Some("prod")).need("alice stores DBPASS in prod")?;
    w.commit_push("alice", "prod and DBPASS")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the ancestor")?;
    let adder = |m: &Machine| -> Result<(), String> {
        done(
            driver::group_add(m, "prod", "dave", &Confirm::Interactive),
            "a prod member adds dave to prod",
        )?;
        if adder_sets_value {
            done(
                driver::add(m, "DBPASS", "v1", Some("prod")),
                "the adding branch sets DBPASS to v1",
            )?;
        }
        Ok(())
    };
    let stale = |m: &Machine| {
        done(
            driver::add(m, "DBPASS", "v2", Some("prod")),
            "the other branch sets DBPASS to v2 under the old epoch",
        )
    };
    let am = if ours_adds {
        fork(w, "alice", ("alice", adder), ("bob", stale))?
    } else {
        fork(w, "alice", ("alice", stale), ("bob", adder))?
    };
    let (rotated, old) = if ours_adds {
        (&am.ours_file, &am.theirs_file)
    } else {
        (&am.theirs_file, &am.ours_file)
    };
    let base_epoch = epoch_of(&am.base, &prod());
    p.require(
        base_epoch.is_some()
            && epoch_of(rotated, &prod()) != base_epoch
            && epoch_of(old, &prod()) == base_epoch
            && blob_epoch_at(old, &group_value("prod", "DBPASS")) == base_epoch,
        "the adding branch rotated prod and the other branch's DBPASS is under the old epoch",
    )?;
    Ok(am)
}

/// SPEC.md line 1286, **Epochs**, merges: "A merge result never holds one.
/// … Two branches that each add a first value to a group that the ancestor
/// already had merge cleanly with a key." (Line 909: "Two branches that each
/// add values to an existing audience, with no membership change, merge
/// cleanly"; line 1235: a value changed only on the old-epoch side "is
/// re-sealed under the new epoch when the rotation only added members".)
/// First world: `prod` exists with no value; alice and bob each add a first
/// value to it. Second world: alice adds dave to `prod` while bob sets
/// `DBPASS` under the old epoch. alice merges each with her key: the result
/// is clean, signed, loads, and `oracles::p7_epochs` finds every value under
/// its audience's current epoch; the first merge keeps the ancestor's `prod`
/// epoch, the second takes the rotating side's epoch and dave reads `DBPASS`.
/// The decisive step is the two merges.
///
/// Mutant: let a keyed merge carry a value under the old epoch into a result
/// whose envelope is the new epoch (or fresh-key an audience neither side
/// rotated).
#[cfg(not(unix))]
#[test]
fn row_pq_t_epochs_merge() {
    not_applicable("PQ-T-epochs:merge", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_epochs_merge() {
    check("PQ-T-epochs:merge", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        w.commit_push("alice", "prod, no values yet")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the ancestor")?;
        let first = fork(
            w,
            "alice",
            ("alice", |m: &Machine| {
                done(
                    driver::add(m, "A1", "a-1", Some("prod")),
                    "alice adds the first prod value",
                )
            }),
            ("bob", |m: &Machine| {
                done(
                    driver::add(m, "B1", "b-1", Some("prod")),
                    "bob adds a first prod value",
                )
            }),
        )?;
        let base_epoch = epoch_of(&first.base, &prod());
        p.require(
            base_epoch.is_some()
                && blob_epoch_at(&first.ours_file, &group_value("prod", "A1")) == base_epoch
                && blob_epoch_at(&first.theirs_file, &group_value("prod", "B1")) == base_epoch,
            "each branch's first prod value is under the epoch both branches share",
        )?;
        let reseal = add_only_world(p, true, false)?;

        p.reached();
        let merged = first.keyed();
        let loaded = driver::load(first.machine());
        let label = "two first prod values";
        let result = clean_signed(p, label, &merged, &loaded);
        let r = result.as_ref();
        p.target(
            r.is_some_and(|r| oracles::p7_epochs(r).is_empty()),
            format!("{label}: the result holds no value under another epoch than its audience's"),
        );
        p.target(
            r.is_some_and(|r| epoch_of(r, &prod()) == base_epoch),
            format!("{label}: prod keeps the one epoch both branches had"),
        );
        p.target(
            value_of(&loaded, "A1").as_deref() == Some("a-1")
                && value_of(&loaded, "B1").as_deref() == Some("b-1"),
            format!("{label}: both values are in the result"),
        );
        first.undo()?;

        let merged = reseal.keyed();
        let loaded = driver::load(reseal.machine());
        let label = "dave added on one side, DBPASS changed on the other";
        let result = clean_signed(p, label, &merged, &loaded);
        let r = result.as_ref();
        p.target(
            r.is_some_and(|r| oracles::p7_epochs(r).is_empty()),
            format!("{label}: the result holds no value under another epoch than its audience's"),
        );
        p.target(
            r.is_some_and(|r| epoch_of(r, &prod()) == epoch_of(&reseal.ours_file, &prod())),
            format!("{label}: prod takes the epoch of the side that rotated it"),
        );
        p.target(
            value_of(&loaded, "DBPASS").as_deref() == Some("v2"),
            format!("{label}: DBPASS is the changed value, re-sealed under the new epoch"),
        );
        let dave = reseal.w.key("dave");
        p.target(
            r.is_some_and(|r| opens(r, &group_value("prod", "DBPASS"), &dave)),
            format!("{label}: dave reads the re-sealed value"),
        );
        reseal.undo()
    });
}

// ── Add-only re-seal ──

/// SPEC.md line 1287, **Add-only re-seal**: "With `K=v0` in the ancestor,
/// ours adding a member and setting `K=v1`, and theirs setting `K=v2` under
/// the old epoch, the keyed merge is a conflict for `K`, with ours and
/// theirs swapped too." (Lines 1235 and 1240: "a value changed on both sides
/// … is a conflict"; "A keyed merge with a conflict makes no fresh key and
/// signs nothing … A conflicted file does not load.") `K` is `DBPASS` in
/// `prod`; the adder adds dave to `prod`. Control: when the adding branch
/// does not touch `DBPASS`, the merge is clean (the value changed on one side
/// is re-sealed). The decisive step is the keyed merge in each orientation:
/// a three-way value conflict for `secrets.DBPASS`, with no fresh signature,
/// ours' envelope kept, and a file that does not load unless it is ours' bytes unchanged
/// (nothing of theirs fits ours' envelopes: SPEC.md, Conflicted files, "When
/// nothing of theirs got through, its signed view is ours', and the driver
/// writes ours' bytes unchanged, so it loads as ours").
///
/// Mutant: re-seal the old-epoch side's value under the new epoch without
/// comparing it with the ancestor and the other side (skip the three-way
/// comparison of values changed on both sides).
#[cfg(not(unix))]
#[test]
fn row_pq_t_add_only_k_conflict() {
    not_applicable("PQ-T-add-only:k-conflict", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_add_only_k_conflict() {
    check("PQ-T-add-only:k-conflict", |p| {
        let control = add_only_world(p, true, false)?;
        let ours_adds = add_only_world(p, true, true)?;
        let theirs_adds = add_only_world(p, false, true)?;
        let merged = control.keyed();
        let loaded = driver::load(control.machine());
        p.require(
            merged.clean()
                && signed_result(&merged).is_some()
                && value_of(&loaded, "DBPASS").as_deref() == Some("v2"),
            "control: a rotation on one side and a change on the other merge cleanly",
        )?;
        control.undo()?;

        p.reached();
        for (label, am) in [
            ("ours adds dave and sets v1, theirs sets v2", &ours_adds),
            ("theirs adds dave and sets v1, ours sets v2", &theirs_adds),
        ] {
            let merged = am.keyed();
            let loaded = driver::load(am.machine());
            conflict_targets(p, label, am, &merged, &loaded, &prod());
            p.target(
                merged
                    .git
                    .says("secrets.DBPASS (group:prod): changed on both sides"),
                format!("{label}: DBPASS has a three-way value conflict"),
            );
            am.undo()?;
        }
        Ok(())
    });
}

/// SPEC.md line 1287, **Add-only re-seal**: "A merging key that cannot open
/// the ancestor's epoch gets a conflict, not a fresh key." (Line 1230: "A
/// keyed merge makes a fresh key only when the merging key is in the merged
/// audience and can open the ancestor's epoch and both sides' epochs.
/// Otherwise the audience is a conflict.") `prod` is alice and bob; alice
/// adds carol to `prod` on one branch, bob adds carol and dave on the other,
/// so both sides rotate and carol opens both sides' epochs but not the
/// ancestor's. Control: alice, who opens all three, merges the same
/// branches cleanly with a fresh epoch. The decisive step is carol's keyed
/// merge: a conflict, ours' envelope kept (no fresh key), nothing signed,
/// and a file that does not load unless it is ours' bytes unchanged (SPEC.md,
/// Conflicted files).
///
/// Mutant: make the fresh key whenever the merging key is in the merged
/// audience, without requiring that it open the ancestor's epoch.
#[cfg(not(unix))]
#[test]
fn row_pq_t_add_only_no_ancestor_key() {
    not_applicable("PQ-T-add-only:no-ancestor-key", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_add_only_no_ancestor_key() {
    check("PQ-T-add-only:no-ancestor-key", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "DBPASS", "v0", Some("prod")).need("alice stores DBPASS in prod")?;
        w.commit_push("alice", "prod and DBPASS")?;
        w.pull("bob")?;
        w.pull("carol")?;
        done(
            driver::murk(w.m("carol"), &["setup-merge-driver"]),
            "carol sets up the merge driver",
        )?;
        // dave's entry left the vault with bob's save that confirmed carol:
        // a save publishes only the pairs its machine confirmed, so dave's
        // bundle is the source of his verifying key (SPEC.md, Key bytes for a
        // confirmation).
        let dave_bundle = w.key("dave").bundle();
        let am = fork(
            w,
            "carol",
            ("alice", |m: &Machine| {
                done(
                    driver::group_add(m, "prod", "carol", &Confirm::Interactive),
                    "alice adds carol to prod",
                )
            }),
            ("bob", |m: &Machine| {
                done(
                    driver::group_add(m, "prod", "carol", &Confirm::Interactive),
                    "bob adds carol to prod",
                )?;
                done(
                    driver::group_add(m, "prod", "dave", &Confirm::Bundle(dave_bundle)),
                    "bob adds dave to prod",
                )
            }),
        )?;
        let carol = am.w.key("carol");
        p.require(
            am.base.audience_key(&prod(), &carol).is_none(),
            "carol cannot open the ancestor's prod epoch",
        )?;
        p.require(
            am.ours_file.audience_key(&prod(), &carol).is_some()
                && am.theirs_file.audience_key(&prod(), &carol).is_some(),
            "carol opens both sides' prod epochs",
        )?;
        let (merged, loaded) = am.on("alice")?;
        let fresh = signed_result(&merged).and_then(|r| epoch_of(&r, &prod()));
        p.require(
            merged.clean()
                && loaded.ok
                && fresh.is_some()
                && fresh != epoch_of(&am.base, &prod())
                && fresh != epoch_of(&am.ours_file, &prod())
                && fresh != epoch_of(&am.theirs_file, &prod()),
            "control: alice, who opens all three epochs, merges the branches with a fresh prod epoch",
        )?;

        p.reached();
        let merged = am.keyed();
        let loaded = driver::load(am.machine());
        conflict_targets(
            p,
            "carol cannot open the ancestor's epoch",
            &am,
            &merged,
            &loaded,
            &prod(),
        );
        am.undo()
    });
}

// ── Self-checks of the forgeries ──
//
// A pending row cannot run today, so these show on test-built vaults, without
// murk, that each forged file is signed and really breaks the rule it is
// aimed at, and that the same ciphertext in its own place opens. A forgery
// that did not break its rule would let a row pass for the wrong reason.

fn three() -> (Member, Member, Member) {
    (
        Member::new("alice"),
        Member::new("bob"),
        Member::new("carol"),
    )
}

/// Every forged file of `PQ-T-bound` is signed by alice, differs from the
/// compliant file only at the attacked place, and no longer opens for bob
/// there, where the unforged ciphertext does.
#[test]
fn every_bound_forgery_is_signed_and_opens_nowhere() {
    let (a, b, c) = three();
    let base = Build::new(&[a.clone(), b.clone(), c.clone()])
        .group("prod", &[a.clone(), b.clone()])
        .group("dev", &[a.clone(), b.clone()])
        .shared("DB", "db-1")
        .shared("API", "api-1")
        .grouped("prod", "STRIPE", "sk-1")
        .grouped("dev", "CI", "ci-1")
        .private(&b, "MINE", "bob-only")
        .private(&b, "MINE2", "bob-only")
        .file(&a);
    let attacks = bound_attacks(&base, &a, &b, &c).expect("the forgeries build");
    assert!(attacks.len() >= 15, "{} forgeries", attacks.len());
    for atk in &attacks {
        let blob = blob_at(&base, &atk.place).expect("the compliant file holds the place");
        assert!(
            base.open_as(&atk.place, &blob, &b).is_some(),
            "{}: control: bob opens it in its own place",
            atk.what
        );
        let forged = Vault4::parse(&atk.bytes).expect("a forged file parses");
        assert!(forged.signature_verifies(), "{}: not signed", atk.what);
        assert_eq!(forged.generation(), base.generation() + 1, "{}", atk.what);
        let moved = blob_at(&forged, &atk.place).expect("the forged file holds the place");
        assert_ne!(moved, blob, "{}: the place is unchanged", atk.what);
        assert!(
            forged.open_as(&atk.place, &moved, &b).is_none(),
            "{}: still opens in its place",
            atk.what
        );
    }
}

/// Every forged file of `PQ-T-epochs:forged` is signed and holds a value
/// under an epoch other than its audience's current one (the oracle sees it),
/// while the file it was built from does not.
#[test]
fn every_stale_epoch_file_is_signed_and_holds_a_stale_value() {
    let (a, b, c) = three();
    let old_vault = Build::new(&[a.clone(), b.clone()])
        .group("prod", &[a.clone(), b.clone()])
        .shared("DB", "db-1")
        .grouped("prod", "STRIPE", "sk-1");
    let mut cur_vault = Build::new(&[a.clone(), b.clone(), c.clone()])
        .group("prod", &[a.clone(), b.clone(), c.clone()])
        .shared("DB", "db-2")
        .grouped("prod", "STRIPE", "sk-2");
    cur_vault.vault_id = old_vault.vault_id;
    let (old, cur) = (old_vault.file(&a), cur_vault.file(&a));
    assert!(oracles::p7_epochs(&cur).is_empty());
    let files = stale_epoch_files(&cur, &old, &b).expect("the files build");
    assert_eq!(files.len(), 3);
    for atk in &files {
        let f = Vault4::parse(&atk.bytes).expect("a forged file parses");
        assert!(f.signature_verifies(), "{}: not signed", atk.what);
        assert!(
            !oracles::p7_epochs(&f).is_empty(),
            "{}: every value is under its current epoch",
            atk.what
        );
    }
}

/// The file of `PQ-T-epochs:reused` is signed, keeps `prod`'s epoch, lists
/// carol in `prod` with three stanzas for three members, and so gives her the
/// old key: the addition oracle sees it, the stanza oracle does not.
#[test]
fn the_lazy_add_reuses_the_epoch_and_hands_carol_the_old_key() {
    let (a, b, c) = three();
    let base = Build::new(&[a.clone(), b.clone(), c.clone()])
        .group("prod", &[a.clone(), b.clone()])
        .shared("DB", "db-1")
        .grouped("prod", "STRIPE", "sk-1")
        .file(&a);
    let bytes = add_without_rotation(&base, &a, &b, &c).expect("the file builds");
    let f = Vault4::parse(&bytes).expect("the forged file parses");
    assert!(f.signature_verifies(), "not signed");
    assert_eq!(epoch_of(&f, &prod()), epoch_of(&base, &prod()));
    let meta = f.meta(&a).expect("alice reads the meta");
    assert!(
        f.audience_members(&prod(), &meta)
            .contains(&c.recipient_fp().to_string())
    );
    assert!(
        oracles::p11_stanzas(&f, &meta).is_empty(),
        "the file is compliant otherwise"
    );
    assert!(oracles::p7_epochs(&f).is_empty());
    let stripe = group_value("prod", "STRIPE");
    assert!(!opens(&base, &stripe, &c) && opens(&f, &stripe, &c));
    assert!(!oracles::p3_addition(std::slice::from_ref(&base), &f, &c).is_empty());
}
