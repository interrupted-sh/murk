// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of the value protections of a 4.0 vault: SPEC.md, Value encryption
//! (V2, the owner tag), Trust in a 4.0 vault rule 7 (another vault id at a
//! pinned path), rule 10 (the group bound and V7) and rule 14 (V3 to V6, the
//! value record, its size), and the 4.0 forms of the 3.x value rows (R-GA-A3,
//! A8, A9, A14, A18, A19, recommit, dates, bound).
//!
//! Each row reaches its decisive step (the load, save, merge or review of
//! the changed vault, after a control in which the same machine loads the
//! vault before the change) and checks the target. Each fails at its own
//! decision: a row meant for V3 puts back a value in a vault that a member
//! of the group (or the owner of the private value) signs, so V4 cannot
//! refuse it first. "Target unmet today" in a row's comment names what murk
//! did before these rules were built.
//!
//! The scenes: `alice` and `carol` are members of `prod`, `bob` is a member
//! of the vault outside it. `alice` stores `S1 = s1-one` in `prod`, then
//! changes it to `s1-two` under the same epoch; `carol` loads each. The
//! branch `old` is pushed while `S1` is still `s1-one`. A forgery is a vault
//! built from the current file with one edit, numbered one above it and
//! signed by a member's own key, as that member's own code would write it.

use std::path::PathBuf;

use super::driver::{self, Confirm, Ran};
use super::forge;
use super::json::Json;
use super::keys::{self, Member};
use super::rows_branches::{driver_stops, judge_conflict, merge_stops};
use super::vault4::{self, Aud, FORMAT_DIRECT, Place, SEAL_TAG, Slot, Vault4};
use super::world::World;
use crate::common::machines::{Machine, git_in};
use crate::common::rows::{Probe, check, not_applicable};

const G: &str = "prod";
const ONE: &str = "s1-one";
const TWO: &str = "s1-two";
const BOBS: &str = "bob-wrote-this";

/// The slot kind of a member's own private value (V2).
const SLOT_OWN: u8 = 0x04;
/// The slot kind of a secret value.
const SLOT_SECRET: u8 = 0x01;

/// The refusal fragments of the rules under test.
const REPLACED: &str = "saw replaced";
const NOT_MEMBER: &str = "not a member of";
const NOT_BY_YOU: &str = "not by you";
const NOT_YOURS: &str = "not written with your key";
const MERGE_REPLACED: &str = "put back a value of";
const MERGE_UNMADE: &str = "no input that holds the change";
const BOUND: &str = "numbered after this machine's last change";
const OTHER_ID: &str = "names vault";
const TOO_LARGE: &str = "larger than";

/// The place of `name`'s value in `prod`.
fn grouped(name: &str) -> Place {
    Place::Sealed(Aud::Group(G.into()), Slot::Secret(name.into()))
}

/// The place of `who`'s private value of `name`.
fn private(who: &Member, name: &str) -> Place {
    Place::Direct(who.recipient_fp(), Slot::Secret(name.into()))
}

fn blob_at(v: &Vault4, place: &Place) -> Result<Vec<u8>, String> {
    v.ciphertexts()
        .into_iter()
        .find(|(p, _)| p == place)
        .map(|(_, b)| b)
        .ok_or_else(|| format!("the file has no {}", place.label()))
}

/// The binding of SPEC.md (Value encryption, Encodings) of a direct seal to
/// `owner`, with the slot kind given as a byte.
fn private_binding(
    v: &Vault4,
    owner: &Member,
    slot_kind: u8,
    name: &str,
) -> Result<Vec<u8>, String> {
    let id = v.vault_id().ok_or("the file has no vault id")?;
    let mut out = SEAL_TAG.as_bytes().to_vec();
    out.push(0);
    out.push(FORMAT_DIRECT);
    out.extend_from_slice(&id);
    out.extend(Aud::Private(owner.recipient_fp()).encode());
    out.extend(keys::length_prefixed(&[]));
    out.push(slot_kind);
    out.extend(keys::length_prefixed(name.as_bytes()));
    Ok(out)
}

/// A direct seal to `owner` of `name` in the layout of V2: the binding with
/// `slot_kind`, then, when `tag_key` is given, the owner tag made with it,
/// then the value.
fn private_seal(
    v: &Vault4,
    owner: &Member,
    name: &str,
    slot_kind: u8,
    tag_key: Option<&[u8; 32]>,
    value: &[u8],
) -> Result<Vec<u8>, String> {
    let binding = private_binding(v, owner, slot_kind, name)?;
    let mut plain = binding.clone();
    if let Some(k) = tag_key {
        let mut tagged = binding;
        tagged.extend_from_slice(value);
        plain.extend_from_slice(blake3::keyed_hash(k, &tagged).as_bytes());
    }
    plain.extend_from_slice(value);
    Ok(vault4::age_encrypt(
        std::slice::from_ref(&owner.recipient()),
        &plain,
    ))
}

/// `owner`'s own value of `name` sealed by `owner`'s own code in the layout
/// of V2, with a valid owner tag.
fn own_seal(v: &Vault4, owner: &Member, name: &str, value: &str) -> Result<Vec<u8>, String> {
    private_seal(
        v,
        owner,
        name,
        SLOT_OWN,
        Some(&owner.owner_key()),
        value.as_bytes(),
    )
}

/// The value of `owner`'s private value of `name` in `blob`, when it has the
/// layout of V2 and its owner tag verifies under `owner`'s key.
fn owner_value(v: &Vault4, owner: &Member, name: &str, blob: &[u8]) -> Option<Vec<u8>> {
    let plain = vault4::age_decrypt(&owner.identity(), blob)?;
    let binding = private_binding(v, owner, SLOT_OWN, name).ok()?;
    (plain.get(..binding.len())? == binding.as_slice()).then_some(())?;
    let tag = plain.get(binding.len()..binding.len() + 32)?;
    let value = plain.get(binding.len() + 32..)?.to_vec();
    let mut tagged = binding;
    tagged.extend_from_slice(&value);
    (blake3::keyed_hash(&owner.owner_key(), &tagged).as_bytes() == tag).then_some(value)
}

/// A `prod` blob of `name` that `who`, a member of `prod`, seals with the
/// current key of `v` in today's layout: a genuine new value.
fn group_seal(v: &Vault4, who: &Member, name: &str, value: &str) -> Result<Vec<u8>, String> {
    let aud = Aud::Group(G.into());
    let key = v.audience_key(&aud, who).ok_or("the member opens prod")?;
    let (epoch, _) = v.envelope(&aud).ok_or("prod has an envelope")?;
    let id = v.vault_id().ok_or("the file has no vault id")?;
    let b = vault4::binding(
        vault4::FORMAT_SEALED,
        &id,
        &aud,
        Some(&epoch),
        &Slot::Secret(name.into()),
    );
    Ok(vault4::seal(&key, &epoch, &b, value.as_bytes()))
}

/// `bytes` with `edit`, numbered one above it and signed by `signer`'s own
/// key, with the signer's own registry entry, as every signed save writes it.
fn forge_bytes(
    bytes: &[u8],
    signer: &Member,
    edit: impl FnOnce(&mut Vault4) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let mut v = Vault4::parse(bytes)?;
    if !v
        .recipient_fps()
        .contains(&signer.recipient_fp().to_string())
    {
        return Err(format!("{} is not a recipient of the file", signer.name));
    }
    v.set_binding(&signer.recipient_fp(), &signer.verifying_key());
    edit(&mut v)?;
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
    v.sign(signer);
    Ok(v.bytes())
}

/// `m`'s working file with `edit`, numbered one above it and signed by
/// `signer`'s own key.
fn forge_from(
    w: &World,
    m: &str,
    signer: &Member,
    edit: impl FnOnce(&mut Vault4) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    forge_bytes(&w.m(m).vault(), signer, edit)
}

/// Remove `name`'s secret and schema entries from `v`.
fn drop_secret(v: &mut Vault4, name: &str) -> Result<(), String> {
    for field in ["secrets", "schema"] {
        v.json
            .get_mut(field)
            .and_then(|o| o.remove(name))
            .ok_or_else(|| format!("no {field} entry {name}"))?;
    }
    Ok(())
}

/// The secret and schema entries of `name` in `v`, to put back later.
fn entries_of(v: &Vault4, name: &str) -> Result<(Json, Json), String> {
    let get = |field: &str| {
        v.json
            .at(&[field, name])
            .cloned()
            .ok_or_else(|| format!("no {field} entry {name}"))
    };
    Ok((get("secrets")?, get("schema")?))
}

fn put_entries(v: &mut Vault4, name: &str, (secret, schema): &(Json, Json)) -> Result<(), String> {
    v.json
        .get_mut("secrets")
        .ok_or("no secrets")?
        .set(name, secret.clone());
    v.json
        .get_mut("schema")
        .ok_or("no schema")?
        .set(name, schema.clone());
    Ok(())
}

/// `m` pulls and its keyed load reads `want` for `key`: a control.
fn reads(w: &World, m: &str, key: &str, want: &str) -> Result<(), String> {
    w.pull(m)?;
    let ran = driver::load(w.m(m)).need(&format!("{m} loads"))?;
    match ran.values().get(key) {
        Some(v) if v == want => Ok(()),
        other => Err(format!("{m} reads {key} = {other:?}, not {want:?}")),
    }
}

/// `m` pulls, then [`refused_here`].
fn refused_on(
    p: &mut Probe,
    w: &World,
    m: &str,
    what: &str,
    says: &[&str],
    hidden: &str,
) -> Result<Ran, String> {
    w.pull(m)?;
    Ok(refused_here(
        p,
        w.m(m),
        what,
        says,
        hidden,
        &["export", "--json"],
    ))
}

/// `args` on `m` (a keyed load unless said otherwise) is refused, says each
/// of `says`, shows no `hidden` and writes nothing: the decisive step.
fn refused_here(
    p: &mut Probe,
    m: &Machine,
    what: &str,
    says: &[&str],
    hidden: &str,
    args: &[&str],
) -> Ran {
    let before = m.vault();
    let trust = driver::trust_files(m);
    p.reached();
    let ran = driver::murk(m, args);
    judge(p, &ran, what, says, hidden);
    p.target(
        driver::trust_files(m) == trust && m.vault() == before,
        format!("{what} writes nothing"),
    );
    ran
}

fn judge(p: &mut Probe, ran: &Ran, what: &str, says: &[&str], hidden: &str) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    for s in says {
        p.target(ran.says(s), format!("{what}: the refusal says {s:?}"));
    }
    p.target(
        !ran.stdout.contains(hidden) && !ran.stderr.contains(hidden),
        format!("{what} shows no {hidden:?}"),
    );
}

/// A keyed merge by `m` over three files is a conflict that says each of
/// `says` and leaves the working file as `ours`.
fn merge_refused(
    p: &mut Probe,
    m: &Machine,
    what: &str,
    (base, ours, theirs): (&[u8], &[u8], &[u8]),
    says: &[&str],
) -> Result<(), String> {
    p.reached();
    let (ran, merged) = driver::merge_driver(m, base, ours, theirs, &[])?;
    p.note(format!("{what}: {}", ran.summary()));
    p.target(!ran.ok, format!("{what} is a conflict"));
    for s in says {
        p.target(ran.says(s), format!("{what}: the conflict says {s:?}"));
    }
    p.target(
        merged == ours,
        format!("{what} leaves the working file as ours"),
    );
    Ok(())
}

/// The working tree of `m` committed with author and committer dates of
/// 2001, earlier than every commit before it, then pushed.
fn commit_dated(w: &World, m: &str, msg: &str) -> Result<(), String> {
    w.git(m, &["add", "-A", "."])?;
    let mach = w.m(m);
    let out = git_in(&mach.dir, &mach.home, Some(mach.key_file.as_path()))
        .args(["commit", "-q", "-m", msg])
        .env("GIT_AUTHOR_DATE", "1000000000 +0000")
        .env("GIT_COMMITTER_DATE", "1000000000 +0000")
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "the dated commit: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    w.push(m)
}

/// The trust file of `m`, read loosely (the strict reader of the harness
/// knows today's fields only), and its path.
fn trust_json(m: &Machine) -> Result<(PathBuf, serde_json::Value), String> {
    let path = driver::pq_file(m).ok_or("no trust file")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let v = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    Ok((path, v))
}

/// The rotation scene.
struct Scene {
    w: World,
    /// The blob of `S1 = s1-one`, and of `s1-two`.
    one: Vec<u8>,
    two: Vec<u8>,
    /// alice's whole file with `S1 = s1-one`, and with `s1-two`.
    first: Vec<u8>,
    second: Vec<u8>,
}

/// alice, bob, carol and `more`; `prod` holds alice and carol; `S1` is
/// `s1-one` and then `s1-two` in `prod`, under one epoch; carol loads each,
/// and bob loads the last. `old` is pushed at `s1-one`. With `dated`, the
/// change to `s1-two` is committed with a date before its parent's.
fn rotated_with(more: &[&str], dated: bool) -> Result<Scene, String> {
    let mut names = vec!["alice", "bob", "carol"];
    names.extend_from_slice(more);
    let w = World::team(&names)?;
    let alice = w.m("alice");
    driver::group_create(alice, G).need("alice creates prod")?;
    driver::group_add(alice, G, "carol", &Confirm::Yes).need("alice adds carol to prod")?;
    driver::add(alice, "S1", ONE, Some(G)).need("alice stores S1 in prod")?;
    w.commit_push("alice", "S1 = s1-one")?;
    w.git("alice", &["push", "-q", "origin", "main:old"])?;
    let first = alice.vault();
    let v1 = Vault4::parse(&first)?;
    let one = blob_at(&v1, &grouped("S1"))?;
    reads(&w, "carol", "S1", ONE)?;
    driver::add(alice, "S1", TWO, None).need("alice changes S1")?;
    if dated {
        commit_dated(&w, "alice", "S1 = s1-two, dated 2001")?;
    } else {
        w.commit_push("alice", "S1 = s1-two")?;
    }
    let second = alice.vault();
    let v2 = Vault4::parse(&second)?;
    let epoch = |v: &Vault4| v.envelope(&Aud::Group(G.into())).map(|e| e.0);
    if epoch(&v1) != epoch(&v2) {
        return Err("a value change rotated prod".into());
    }
    let two = blob_at(&v2, &grouped("S1"))?;
    reads(&w, "carol", "S1", TWO)?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads")?;
    Ok(Scene {
        w,
        one,
        two,
        first,
        second,
    })
}

fn rotated(dated: bool) -> Result<Scene, String> {
    rotated_with(&[], dated)
}

/// bob's file with the earlier `S1` blob put back, signed by `signer`.
fn put_back(s: &Scene, signer: &Member) -> Result<Vec<u8>, String> {
    forge_from(&s.w, "bob", signer, |v| {
        forge::set_place(v, &grouped("S1"), &s.one)
    })
}

/// alice, bob and carol (and `more`); alice's private `P1` is `p-one`, then
/// `p-two`; alice loads each, and the others pull and load the last.
fn private_scene_with(more: &[&str]) -> Result<World, String> {
    let mut names = vec!["alice", "bob", "carol"];
    names.extend_from_slice(more);
    let w = World::team(&names)?;
    driver::add(w.m("alice"), "P1", "p-one", Some("me")).need("alice stores P1 for herself")?;
    w.commit_push("alice", "P1 = p-one")?;
    reads(&w, "alice", "P1", "p-one")?;
    driver::add(w.m("alice"), "P1", "p-two", Some("me")).need("alice changes P1")?;
    w.commit_push("alice", "P1 = p-two")?;
    reads(&w, "alice", "P1", "p-two")?;
    for who in names.iter().skip(1) {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads"))?;
    }
    Ok(w)
}

fn private_scene() -> Result<World, String> {
    private_scene_with(&[])
}

/// The blob of alice's `P1` at the revision `rev` of `m`.
fn private_blob_at(w: &World, m: &str, rev: &str) -> Result<Vec<u8>, String> {
    let v = Vault4::parse(&w.m(m).vault_at(rev))?;
    blob_at(&v, &private(&w.key("alice"), "P1"))
}

// ── V2: the owner tag ──

/// SPEC.md, Value encryption, V2: "A direct seal in a member's `scoped`
/// slot with another slot kind than `0x04`, or with a tag that does not
/// verify, fails the owner's load … `murk trust` does not accept such a
/// vault … The owner's `murk add K --group me` is the one write that goes on
/// over this refusal". The case: alice's private value `P1`; bob, a member,
/// writes `P1` for alice with her public key with slot kind 0x01 (the layout
/// murk reads today) and with slot kind 0x04 and a tag made with his own
/// key, and signs. alice's load refuses each; carol's loads; `murk trust`
/// refuses; alice's `murk add P1 --group me` replaces it. Target unmet
/// today: alice reads bob's value.
///
/// Mutant: skip the owner tag check on the owner's load.
#[test]
fn row_pq_v2_private_owner() {
    check("PQ-V2-private-owner", |p| {
        let w = private_scene()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        for (what, slot, tag) in [
            ("a direct seal with slot kind 0x01", SLOT_SECRET, None),
            (
                "a direct seal tagged with bob's key",
                SLOT_OWN,
                Some(bob.owner_key()),
            ),
        ] {
            let bytes = forge_from(&w, "bob", &bob, |v| {
                let blob = private_seal(v, &alice, "P1", slot, tag.as_ref(), BOBS.as_bytes())?;
                forge::set_place(v, &private(&alice, "P1"), &blob)
            })?;
            w.publish("bob", &bytes, what)?;
            refused_on(
                p,
                &w,
                "alice",
                &format!("alice's load of {what}"),
                &["P1", NOT_YOURS],
                BOBS,
            )?;
            w.pull("carol")?;
            let carol = driver::load(w.m("carol"));
            p.target(
                carol.ok,
                format!("carol's load of {what} goes on: {}", carol.summary()),
            );
        }
        let trust = driver::trust(w.m("alice"));
        judge(
            p,
            &trust,
            "murk trust of bob's tagged value",
            &["P1", NOT_YOURS],
            BOBS,
        );
        let again = driver::add(w.m("alice"), "P1", "p-three", Some("me"));
        p.target(
            again.ok,
            format!(
                "alice's murk add P1 --group me goes on over the refusal: {}",
                again.summary()
            ),
        );
        let read = driver::load(w.m("alice"));
        p.target(
            read.values().get("P1").map(String::as_str) == Some("p-three"),
            format!("alice then reads her own P1: {}", read.summary()),
        );
        Ok(())
    });
}

/// SPEC.md, `murk diff`: "every refusal that needs no record of this
/// machine stands: … a private value of this key that fails its owner tag
/// (V2)".
///
/// bob writes alice's private `P1` tagged with his own key and publishes;
/// alice pulls. Her load refuses it (the control), and `murk diff HEAD~1
/// --show-values` refuses too, naming `P1`, and prints neither bob's value
/// nor hers.
///
/// Mutant: skip a private value that fails its owner tag in the read for
/// review instead of refusing it.
#[test]
fn row_pq_t_diff_owner_tag() {
    check("PQ-T-diff:owner-tag", |p| {
        let w = private_scene()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let bytes = forge_from(&w, "bob", &bob, |v| {
            let blob = private_seal(
                v,
                &alice,
                "P1",
                SLOT_OWN,
                Some(&bob.owner_key()),
                BOBS.as_bytes(),
            )?;
            forge::set_place(v, &private(&alice, "P1"), &blob)
        })?;
        w.publish("bob", &bytes, "bob tags alice's P1")?;
        w.pull("alice")?;
        let load = driver::load(w.m("alice"));
        p.require(
            load.refused() && load.says(NOT_YOURS),
            format!("control: alice's load refuses bob's P1: {}", load.summary()),
        )?;
        p.reached();
        let ran = driver::murk(w.m("alice"), &["diff", "HEAD~1", "--show-values"]);
        p.note(format!("diff: {}", ran.summary()));
        p.target(
            ran.refused() && ran.says("P1") && ran.says(NOT_YOURS),
            "murk diff refuses the vault whose private value fails alice's owner tag, naming P1",
        );
        p.target(
            !ran.says(BOBS) && !ran.says("p-one"),
            "it prints neither bob's value nor alice's",
        );
        Ok(())
    });
}

/// SPEC.md, Value encryption, V2, In the owner's keyed merge: "an
/// ancestor's private value that fails V2 is an unusable base … When ours
/// and theirs hold the same valid value … the result keeps it. When they
/// differ, two valid repairs included, that name is a conflict". The case:
/// the ancestor holds bob's tagged `P1` for alice; ours and theirs each
/// repair it with alice's own code, with the same stored bytes (theirs also
/// changes a description), then with different bytes. alice merges both;
/// the first result loads on her machine. Target unmet today: the merged
/// file's `P1`, in the V2 layout, does not load.
///
/// Mutant: refuse the merge on an ancestor whose private value fails V2, or
/// read that value as an absent one.
#[test]
fn row_pq_v2_owner_merge() {
    check("PQ-V2-owner-merge", |p| {
        let w = private_scene()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let place = private(&alice, "P1");
        let base = forge_from(&w, "bob", &bob, |v| {
            let blob = private_seal(
                v,
                &alice,
                "P1",
                SLOT_OWN,
                Some(&bob.owner_key()),
                BOBS.as_bytes(),
            )?;
            forge::set_place(v, &place, &blob)
        })?;
        let fixed = own_seal(&Vault4::parse(&base)?, &alice, "P1", "fixed")?;
        let ours = forge_bytes(&base, &alice, |v| forge::set_place(v, &place, &fixed))?;
        let theirs_same = forge_bytes(&base, &alice, |v| {
            forge::set_place(v, &place, &fixed)?;
            v.json
                .at_mut(&["schema", "P1"])
                .ok_or("a schema entry for P1")?
                .set("description", Json::str("repaired"));
            Ok(())
        })?;
        let other = own_seal(&Vault4::parse(&base)?, &alice, "P1", "fixed-too")?;
        let theirs_other = forge_bytes(&base, &alice, |v| forge::set_place(v, &place, &other))?;
        p.reached();
        let (ran, merged) = driver::merge_driver(w.m("alice"), &base, &ours, &theirs_same, &[])?;
        p.note(format!("the same repair: {}", ran.summary()));
        p.target(
            ran.ok,
            "two sides repaired with the same bytes merge cleanly",
        );
        p.target(
            Vault4::parse(&merged).is_ok_and(|v| blob_at(&v, &place).is_ok_and(|b| b == fixed)),
            "the result keeps the repaired value",
        );
        w.git("alice", &["checkout", "-q", "-B", "repaired"])?;
        w.put("alice", &merged)?;
        w.commit("alice", "the merged repair")?;
        let read = driver::load(w.m("alice"));
        p.target(
            read.values().get("P1").map(String::as_str) == Some("fixed"),
            format!("alice loads the merged repair: {}", read.summary()),
        );
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        merge_refused(
            p,
            w.m("alice"),
            "two different repairs",
            (&base, &ours, &theirs_other),
            &["P1"],
        )?;
        let theirs_absent = forge_bytes(&base, &alice, |v| drop_secret(v, "P1"))?;
        merge_refused(
            p,
            w.m("alice"),
            "a removal against a repair, over an unusable base",
            (&base, &ours, &theirs_absent),
            &["P1"],
        )?;
        Ok(())
    });
}

/// SPEC.md, Value encryption, V2, The way out: the owner's `murk add K
/// --group me` goes on "for exactly the keys the command names"; "a second
/// invalid slot, or any other refusal, still refuses it". bob writes alice's
/// `P1` and `P2` with slot kind 0x01 and signs: alice's `murk add P1 --group
/// me` is refused for `P2`, her `murk add P2 --group me` for `P1`, and her
/// `murk add P1` with no `--group me` for `P1`; none writes anything.
#[test]
fn v2_repair_skips_only_the_slot_it_names() {
    let run = || -> Result<(), String> {
        let w = private_scene()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        driver::add(w.m("alice"), "P2", "p2-one", Some("me")).need("alice stores P2")?;
        w.commit_push("alice", "P2 = p2-one")?;
        w.pull("bob")?;
        let bytes = forge_from(&w, "bob", &bob, |v| {
            for name in ["P1", "P2"] {
                let blob = private_seal(v, &alice, name, SLOT_SECRET, None, BOBS.as_bytes())?;
                forge::set_place(v, &private(&alice, name), &blob)?;
            }
            Ok(())
        })?;
        w.publish("bob", &bytes, "bob writes both of alice's values")?;
        w.pull("alice")?;
        let before = w.m("alice").vault();
        for (key, group, refused_for) in [
            ("P1", Some("me"), "P2"),
            ("P2", Some("me"), "P1"),
            ("P1", None, "P1"),
        ] {
            let ran = driver::add(w.m("alice"), key, "x", group);
            if !(ran.refused()
                && ran.says(NOT_YOURS)
                && ran.says(&format!("private value of {refused_for} in"))
                && !ran.stdout.contains(BOBS)
                && !ran.stderr.contains(BOBS))
            {
                return Err(format!(
                    "murk add {key} ({group:?}) is not refused for {refused_for}: {}",
                    ran.summary()
                ));
            }
            if w.m("alice").vault() != before {
                return Err(format!("murk add {key} ({group:?}) wrote the vault"));
            }
        }
        Ok(())
    };
    run().unwrap();
}

// ── V3: no replaced value comes back ──

/// SPEC.md rule 14, V3: "A load or a save on a branch with a mark refuses,
/// whoever signed the vault, a value it judges whose blob is in the
/// `retired` set of that branch's record". The case: after carol loaded
/// `S1 = s1-two`, a vault signed by alice, a member of `prod`, puts the blob
/// of `s1-one` back on `main`. Its signer is a member, so only the retired
/// digest refuses it. Target unmet today: carol reads `s1-one`.
///
/// Mutant: judge a retired blob by the signer rule (V4) only.
#[test]
fn row_pq_v3_put_back() {
    check("PQ-V3-put-back", |p| {
        let s = rotated(false)?;
        let bytes = put_back(&s, &s.w.key("alice"))?;
        s.w.publish("bob", &bytes, "alice's file with S1 = s1-one again")?;
        refused_on(
            p,
            &s.w,
            "carol",
            "a member-signed put-back on main",
            &["S1", REPLACED],
            ONE,
        )?;
        Ok(())
    });
}

/// SPEC.md rule 14, The record: "the digests of the blobs that recordings
/// on that branch replaced or removed". The case: alice stores `S2` in
/// `prod`, carol loads it, alice removes it, carol loads that; then a vault
/// alice signs puts `S2` back. Target unmet today: carol reads it.
///
/// Mutant: retire only replaced blobs, not removed ones.
#[test]
fn row_pq_v3_gone() {
    check("PQ-V3-gone", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        driver::add(w.m("alice"), "S2", "s2-old", Some(G)).need("alice stores S2 in prod")?;
        w.commit_push("alice", "S2")?;
        reads(w, "carol", "S2", "s2-old")?;
        let saved = entries_of(&w.vault("alice")?, "S2")?;
        driver::rm(w.m("alice"), "S2").need("alice removes S2")?;
        w.commit_push("alice", "no S2")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads the removal")?;
        w.pull("bob")?;
        let bytes = forge_from(w, "bob", &w.key("alice"), |v| put_entries(v, "S2", &saved))?;
        w.publish("bob", &bytes, "alice's file with S2 again")?;
        refused_on(
            p,
            w,
            "carol",
            "a removed prod value put back",
            &["S2", REPLACED],
            "s2-old",
        )?;
        Ok(())
    });
}

/// SPEC.md rule 14, V3, for a private value: the loading key's own private
/// values are judged too ("your private value of K"). The case: alice's
/// `P1` was `p-one`, then `p-two`; a vault that alice signs, so V4 passes,
/// puts the blob of `p-one` back. Target unmet today: alice reads `p-one`.
///
/// Mutant: judge only group audiences in the value record.
#[test]
fn row_pq_v3_private() {
    check("PQ-V3-private", |p| {
        let w = private_scene()?;
        let one = private_blob_at(&w, "alice", "HEAD~1")?;
        let alice = w.key("alice");
        let bytes = forge_from(&w, "bob", &alice, |v| {
            forge::set_place(v, &private(&alice, "P1"), &one)
        })?;
        w.publish("bob", &bytes, "alice's earlier P1 put back")?;
        refused_on(
            p,
            &w,
            "alice",
            "alice's earlier private value put back",
            &["P1", "your private value", REPLACED],
            "p-one",
        )?;
        Ok(())
    });
}

/// SPEC.md rule 14, V3, identity by digest: two blobs written at the same
/// generation on two branches are two values. The case: alice on `p` and
/// carol on `q` each change `S1` at the same generation; carol's machine
/// accepts `p`'s on `main`, then `q`'s blob in a vault alice signs; then
/// `p`'s blob put back, signed by alice, is refused. Target unmet today:
/// carol reads `p`'s value again.
///
/// Mutant: identify a retired value by the generation that wrote it.
#[test]
fn row_pq_v3_sibling() {
    check("PQ-V3-sibling", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let alice = w.key("alice");
        w.branch("alice", "p")?;
        driver::add(w.m("alice"), "S1", "s1-p", None).need("alice changes S1 on p")?;
        w.commit_push("alice", "S1 on p")?;
        w.branch("carol", "q")?;
        driver::add(w.m("carol"), "S1", "s1-q", None).need("carol changes S1 on q")?;
        w.commit_push("carol", "S1 on q")?;
        let (vp, vq) = (w.vault("alice")?, w.vault("carol")?);
        p.require(
            vp.generation() == vq.generation(),
            format!(
                "both are written at one generation ({} and {})",
                vp.generation(),
                vq.generation()
            ),
        )?;
        let (bp, bq) = (blob_at(&vp, &grouped("S1"))?, blob_at(&vq, &grouped("S1"))?);
        w.git("carol", &["checkout", "-q", "-f", "main"])?;
        w.fetch("carol")?;
        w.git("carol", &["merge", "-q", "--ff-only", "origin/p"])?;
        driver::load(w.m("carol")).need("carol loads p's S1 on main")?;
        w.push("carol")?;
        let bytes = forge_from(w, "carol", &alice, |v| {
            forge::set_place(v, &grouped("S1"), &bq)
        })?;
        w.publish("carol", &bytes, "q's S1 on main, signed by alice")?;
        reads(w, "carol", "S1", "s1-q")?;
        let bytes = forge_from(w, "carol", &alice, |v| {
            forge::set_place(v, &grouped("S1"), &bp)
        })?;
        w.put("carol", &bytes)?;
        w.commit("carol", "p's S1 again")?;
        refused_here(
            p,
            w.m("carol"),
            "p's blob put back after q's replaced it",
            &["S1", REPLACED],
            "s1-p",
            &["export", "--json"],
        );
        Ok(())
    });
}

/// SPEC.md rule 14, The record: "at most 256 for each name, the oldest
/// dropped first. A name's entries never leave because of other names".
/// The case: alice's `P1` was `p-one`, then `p-two`; her `P2` was removed;
/// then 257 changes to her private `X` follow. A vault alice signs that puts
/// `p-one` back, and one that puts `P2` back, are refused. Target unmet
/// today: alice reads them.
///
/// Mutant: bound the retired digests for each audience instead of each name.
#[test]
fn row_pq_v3_churn() {
    check("PQ-V3-churn", |p| {
        let w = private_scene()?;
        let alice = w.key("alice");
        let one = private_blob_at(&w, "alice", "HEAD~1")?;
        driver::add(w.m("alice"), "P2", "p2-old", Some("me")).need("alice stores P2")?;
        let saved = entries_of(&w.vault("alice")?, "P2")?;
        driver::rm(w.m("alice"), "P2").need("alice removes P2")?;
        for i in 0..=257 {
            driver::add(w.m("alice"), "X", &format!("x-{i}"), Some("me"))
                .need(&format!("alice's change {i} of X"))?;
        }
        driver::load(w.m("alice")).need("alice loads after the churn")?;
        w.commit_push("alice", "the churn")?;
        w.pull("bob")?;
        let bytes = forge_from(&w, "bob", &alice, |v| {
            forge::set_place(v, &private(&alice, "P1"), &one)
        })?;
        w.publish("bob", &bytes, "alice's p-one again")?;
        refused_on(
            p,
            &w,
            "alice",
            "a replaced private value after the churn",
            &["P1", REPLACED],
            "p-one",
        )?;
        let bytes = forge_from(&w, "bob", &alice, |v| put_entries(v, "P2", &saved))?;
        w.publish("bob", &bytes, "alice's P2 again")?;
        refused_on(
            p,
            &w,
            "alice",
            "a removed private value after the churn",
            &["P2", REPLACED],
            "p2-old",
        )?;
        Ok(())
    });
}

/// SPEC.md rule 14, Recording: "Retired and absent entries survive the
/// owner's revoke and a same-key re-add". The case: alice's `P1` was
/// `p-one`, then `p-two`; bob revokes alice and authorizes her again with
/// the same bundle; alice loads that. A vault alice signs that puts `P1 =
/// p-one` back is refused. Target unmet today: alice reads it.
///
/// Mutant: clear a recipient's value records when the recipient is removed
/// or added again.
#[test]
fn row_pq_v3_readd() {
    check("PQ-V3-readd", |p| {
        let w = private_scene()?;
        let alice = w.key("alice");
        let one = private_blob_at(&w, "alice", "HEAD~1")?;
        let saved = entries_of(&w.vault("alice")?, "P1")?;
        driver::revoke(w.m("bob"), "alice", &driver::Revoke::default())
            .need("bob revokes alice")?;
        w.commit_push("bob", "alice leaves")?;
        let bundle = w.bundle_of("alice")?;
        driver::authorize(w.m("bob"), &bundle, "alice", &Confirm::Yes)
            .need("bob adds alice again")?;
        w.commit_push("bob", "alice is back")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads her re-add")?;
        let bytes = forge_from(&w, "bob", &alice, |v| {
            put_entries(v, "P1", &saved)?;
            forge::set_place(v, &private(&alice, "P1"), &one)
        })?;
        w.publish("bob", &bytes, "alice's p-one again")?;
        refused_on(
            p,
            &w,
            "alice",
            "a value from before the revoke put back",
            &["P1", REPLACED],
            "p-one",
        )?;
        Ok(())
    });
}

// ── V4: who changes a value ──

/// SPEC.md rule 14, V4: "For group G: the vault's signer is a member of G
/// as recorded here …, or the change is a removal and G has no member who is
/// a recipient". The case: bob, outside `prod`, deletes `S1`; carol's load
/// refuses it. The same deletion signed by alice then loads. Target unmet
/// today: carol loads bob's deletion.
///
/// Mutant: skip the signer check for a value that is gone.
#[test]
fn row_pq_v4_non_member() {
    check("PQ-V4-non-member", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let bytes = forge_from(w, "bob", &w.key("bob"), |v| drop_secret(v, "S1"))?;
        w.publish("bob", &bytes, "bob deletes S1")?;
        refused_on(
            p,
            w,
            "carol",
            "bob's deletion of a prod value",
            &["S1", NOT_MEMBER],
            TWO,
        )?;
        let bytes = forge_from(w, "bob", &w.key("alice"), |_| Ok(()))?;
        w.publish("bob", &bytes, "the deletion, signed by alice")?;
        w.pull("carol")?;
        let ran = driver::load(w.m("carol"));
        p.target(
            ran.ok,
            format!(
                "the same deletion signed by alice, a member, loads: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 14, V4, for a private value: "the vault's signer is its
/// owner … This holds on every path: on the mark, off the mark, at a
/// detached HEAD, on a history load and outside git". The case: bob puts
/// alice's own earlier `P1` blob back; alice loads it at a detached HEAD and
/// on a branch with no mark. Target unmet today: alice reads `p-one`.
///
/// Mutant: judge private values only on a branch with a mark.
#[test]
fn row_pq_v4_private_off_mark() {
    check("PQ-V4-private-off-mark", |p| {
        let w = private_scene()?;
        let alice = w.key("alice");
        let one = private_blob_at(&w, "alice", "HEAD~1")?;
        let bytes = forge_from(&w, "bob", &w.key("bob"), |v| {
            forge::set_place(v, &private(&alice, "P1"), &one)
        })?;
        w.publish("bob", &bytes, "bob puts alice's p-one back")?;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "--detach", "origin/main"])?;
        refused_here(
            p,
            w.m("alice"),
            "at a detached HEAD",
            &["P1", NOT_BY_YOU],
            "p-one",
            &["export", "--json"],
        );
        w.git(
            "alice",
            &["checkout", "-q", "-B", "unmarked", "origin/main"],
        )?;
        refused_here(
            p,
            w.m("alice"),
            "on a branch with no mark",
            &["P1", NOT_BY_YOU],
            "p-one",
            &["export", "--json"],
        );
        Ok(())
    });
}

/// SPEC.md rule 14, The fallback ("with its absent names") and V4 off the
/// mark. The case: alice stores `S2` in `prod` and removes it; carol loads
/// each, on `main` and once outside git; bob, outside `prod`, puts `S2`
/// back. carol refuses it at a detached HEAD, on a branch with no mark and
/// outside git. Target unmet today: carol reads it.
///
/// Mutant: keep no absent names in the fallback.
#[test]
fn row_pq_v4_gone_off_mark() {
    check("PQ-V4-gone-off-mark", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        driver::add(w.m("alice"), "S2", "s2-old", Some(G)).need("alice stores S2")?;
        w.commit_push("alice", "S2")?;
        reads(w, "carol", "S2", "s2-old")?;
        let saved = entries_of(&w.vault("alice")?, "S2")?;
        driver::rm(w.m("alice"), "S2").need("alice removes S2")?;
        w.commit_push("alice", "no S2")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads the removal")?;
        let outside = w.root.path().join("outside");
        std::fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
        let file = outside.join(".murk");
        std::fs::write(&file, w.m("carol").vault()).map_err(|e| e.to_string())?;
        let path = file.display().to_string();
        let args = ["export", "--json", "--vault", path.as_str()];
        driver::murk(w.m("carol"), &args).need("carol loads the vault outside git")?;
        w.pull("bob")?;
        let bytes = forge_from(w, "bob", &w.key("bob"), |v| put_entries(v, "S2", &saved))?;
        w.publish("bob", &bytes, "bob puts S2 back")?;
        w.fetch("carol")?;
        w.git("carol", &["checkout", "-q", "--detach", "origin/main"])?;
        refused_here(
            p,
            w.m("carol"),
            "at a detached HEAD",
            &["S2", NOT_MEMBER],
            "s2-old",
            &["export", "--json"],
        );
        w.git(
            "carol",
            &["checkout", "-q", "-B", "unmarked", "origin/main"],
        )?;
        refused_here(
            p,
            w.m("carol"),
            "on a branch with no mark",
            &["S2", NOT_MEMBER],
            "s2-old",
            &["export", "--json"],
        );
        std::fs::write(&file, &bytes).map_err(|e| e.to_string())?;
        refused_here(
            p,
            w.m("carol"),
            "outside git",
            &["S2", NOT_MEMBER],
            "s2-old",
            &args,
        );
        Ok(())
    });
}

// ── V5: merges ──

/// SPEC.md rule 14, V5: "A source blob in the record's `retired` set is a
/// conflict, unless ours holds it and ours is accepted". The case: carol's
/// keyed merge, on `main` at `s1-two`, of a theirs that alice, a member,
/// signed with the blob of `s1-one` put back. Target unmet today: the merge
/// takes theirs' `S1`.
///
/// Mutant: drop the retired check from the keyed merge's value judgement.
#[test]
fn row_pq_v5_retired() {
    check("PQ-V5-retired", |p| {
        let s = rotated(false)?;
        let theirs = put_back(&s, &s.w.key("alice"))?;
        let ours = s.w.m("carol").vault();
        merge_refused(
            p,
            s.w.m("carol"),
            "a theirs with a retired blob",
            (&ours, &ours, &theirs),
            &["S1", MERGE_REPLACED],
        )
    });
}

/// SPEC.md rule 14, V5: "It never judges against ours. Ours counts as
/// accepted only when it is the vault this machine accepted at the branch's
/// mark". The case: ours is a vault that bob signed with `s1-one` put back,
/// which carol's machine never accepted; theirs is alice's genuine new
/// shared value. Target unmet today: the merge keeps ours' `S1`.
///
/// Mutant: judge the result's values against ours instead of the record.
#[test]
fn row_pq_v5_unaccepted_ours() {
    check("PQ-V5-unaccepted-ours", |p| {
        let s = rotated(false)?;
        let ours = put_back(&s, &s.w.key("bob"))?;
        driver::add(s.w.m("alice"), "X", "x", None).need("alice stores X")?;
        let theirs = s.w.m("alice").vault();
        merge_refused(
            p,
            s.w.m("carol"),
            "an unaccepted ours with a retired blob",
            (&s.second, &ours, &theirs),
            &["S1", MERGE_REPLACED],
        )
    });
}

/// SPEC.md rule 14, V5: "the merge judges the source blob in the input it
/// comes from, before any re-seal … A re-seal never makes a value pass that
/// its source would fail". The case: alice adds dave to `prod` (ours, which
/// carol loads); theirs changes `S1` under the old epoch, so the merge
/// re-seals it. With a genuine new value from alice it merges cleanly; with
/// the retired blob of `s1-one` it is a conflict. Target unmet today: the
/// merge re-seals `s1-one`.
///
/// Mutant: judge the re-sealed result value instead of its source blob.
#[test]
fn row_pq_v5_reseal() {
    check("PQ-V5-reseal", |p| {
        let s = rotated_with(&["dave"], false)?;
        let w = &s.w;
        let (alice, carol) = (w.key("alice"), w.key("carol"));
        let base = s.second.clone();
        let fresh = group_seal(&Vault4::parse(&base)?, &alice, "S1", "s1-three")?;
        let good = forge_bytes(&base, &alice, |v| {
            forge::set_place(v, &grouped("S1"), &fresh)
        })?;
        let bad = forge_bytes(&base, &alice, |v| {
            forge::set_place(v, &grouped("S1"), &s.one)
        })?;
        driver::group_add(w.m("alice"), G, "dave", &Confirm::Yes).need("alice adds dave")?;
        w.commit_push("alice", "dave in prod")?;
        reads(w, "carol", "S1", TWO)?;
        let ours = w.m("carol").vault();
        p.reached();
        let (ran, merged) = driver::merge_driver(w.m("carol"), &base, &ours, &good, &[])?;
        p.note(format!("a genuine change re-sealed: {}", ran.summary()));
        let opened = Vault4::parse(&merged).ok().and_then(|v| {
            let b = blob_at(&v, &grouped("S1")).ok()?;
            v.open_as(&grouped("S1"), &b, &carol)
        });
        p.target(
            ran.ok && opened.as_deref() == Some(b"s1-three".as_slice()),
            "a member's genuine change merges cleanly through a re-seal",
        );
        merge_refused(
            p,
            w.m("carol"),
            "a retired blob re-sealed",
            (&base, &ours, &bad),
            &["S1", MERGE_REPLACED],
        )
    });
}

/// SPEC.md rule 14, V5: "A group value that the result lacks and the record
/// holds is a deletion. It has no source blob, and needs an input that made
/// the deletion and whose signer has standing in G". The case: carol's keyed
/// merge of a theirs in which bob, outside `prod`, deleted `S1`. Target unmet
/// today: the merge deletes it.
///
/// Mutant: judge only the values the result holds.
#[test]
fn row_pq_v5_deletion() {
    check("PQ-V5-deletion", |p| {
        let s = rotated(false)?;
        let theirs = forge_from(&s.w, "bob", &s.w.key("bob"), |v| drop_secret(v, "S1"))?;
        let ours = s.w.m("carol").vault();
        merge_refused(
            p,
            s.w.m("carol"),
            "a non-member's deletion",
            (&ours, &ours, &theirs),
            &["S1", MERGE_UNMADE],
        )
    });
}

// ── V6: review ──

/// SPEC.md rule 14, V6: "`murk trust` accepts a vault refused by V3 or V4
/// after it shows each changed name, its audience and the signer, never a
/// value". The case: bob's put-back of `s1-one` on `main`; carol runs
/// `murk trust`. Target unmet today: nothing names the change.
///
/// Mutant: show no value lines in `murk trust`'s review.
#[test]
fn row_pq_v6_review() {
    check("PQ-V6-review", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let bytes = put_back(&s, &w.key("bob"))?;
        w.publish("bob", &bytes, "bob puts S1 = s1-one back")?;
        w.pull("carol")?;
        p.reached();
        let ran = driver::trust(w.m("carol"));
        p.note(format!("murk trust: {}", ran.summary()));
        p.target(ran.ok, "murk trust accepts it after the review");
        for s_ in ["S1", G, "bob"] {
            p.target(ran.says(s_), format!("the review says {s_:?}"));
        }
        p.target(
            !ran.stdout.contains(ONE) && !ran.stderr.contains(ONE),
            "the review shows no value",
        );
        let read = driver::load(w.m("carol"));
        p.target(
            read.values().get("S1").map(String::as_str) == Some(ONE),
            format!(
                "after the review, carol's load reads S1 = s1-one: {}",
                read.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 14, V6: "it retires the displaced digest and takes out of
/// `retired` only the digest it accepts". The case: carol reviews bob's
/// put-back of `s1-one` and accepts it; then a vault alice signs puts
/// `s1-two` back. Target unmet today: carol reads it.
///
/// Mutant: let `murk trust` replace the record without retiring the
/// displaced digest.
#[test]
fn row_pq_v6_lowered() {
    check("PQ-V6-lowered", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let bytes = put_back(&s, &w.key("bob"))?;
        w.publish("bob", &bytes, "bob puts S1 = s1-one back")?;
        w.pull("carol")?;
        driver::trust(w.m("carol")).need("carol accepts it with murk trust")?;
        reads(w, "carol", "S1", ONE)?;
        let bytes = forge_from(w, "bob", &w.key("alice"), |v| {
            forge::set_place(v, &grouped("S1"), &s.two)
        })?;
        w.publish("bob", &bytes, "s1-two back, signed by alice")?;
        refused_on(
            p,
            w,
            "carol",
            "the value the review displaced, put back",
            &["S1", REPLACED],
            TWO,
        )?;
        Ok(())
    });
}

/// The rotation scene, then: carol gives `side` its first mark with an own
/// save at `s1-two`, goes back to `main`, restores its earlier revision
/// (`S1 = s1-one`) and accepts it with `murk trust`, which lowers `main`'s
/// mark. Before the review, her fallback holds `s1-one` as retired (main's
/// line replaced it). The review is the decisive step.
fn lowered_on_main(p: &mut Probe) -> Result<Scene, String> {
    let s = rotated(false)?;
    let w = &s.w;
    w.git("carol", &["checkout", "-q", "-B", "side"])?;
    driver::add(w.m("carol"), "Z", "z", None).need("carol saves on side")?;
    w.commit("carol", "carol's save on side")?;
    w.git("carol", &["checkout", "-q", "-f", "main"])?;
    w.git("carol", &["reset", "-q", "--hard", "HEAD~1"])?;
    p.require(
        Vault4::parse(&w.m("carol").vault())
            .is_ok_and(|v| blob_at(&v, &grouped("S1")).is_ok_and(|b| b == s.one)),
        "carol's main holds S1 = s1-one again",
    )?;
    let (_, records) = trust_json(w.m("carol"))?;
    p.require(
        retired_in(&records["values"], "S1").contains(&digest(&s.one)),
        "before the review, carol's fallback holds s1-one as retired",
    )?;
    p.reached();
    driver::trust(w.m("carol")).need("carol accepts the earlier revision with murk trust")?;
    Ok(s)
}

/// SPEC.md rule 14, V6: "A `murk trust` that lowers a branch's mark
/// replaces that branch's value record the same way". The case
/// (`lowered_on_main`): after carol's review of the earlier revision on
/// `main`, her load there reads `s1-one`, and a vault alice signs that puts
/// `s1-two` back, which the review displaced, is refused.
///
/// Mutant: let the review that lowers a mark leave the branch's value
/// record as it was.
#[test]
fn row_pq_v6_lowered_mark() {
    check("PQ-V6-lowered:mark", |p| {
        let s = lowered_on_main(p)?;
        let w = &s.w;
        let read = driver::load(w.m("carol"));
        p.target(
            read.ok && read.values().get("S1").map(String::as_str) == Some(ONE),
            format!(
                "after the review, carol's load of main reads S1 = s1-one: {}",
                read.summary()
            ),
        );
        let bytes = forge_bytes(&w.m("carol").vault(), &w.key("alice"), |v| {
            forge::set_place(v, &grouped("S1"), &s.two)
        })?;
        w.put("carol", &bytes)?;
        let before = driver::every_file(w.m("carol"));
        refused_here(
            p,
            w.m("carol"),
            "s1-two put back after the review",
            &["S1", REPLACED],
            TWO,
            &["export", "--json"],
        );
        let moved = driver::changed_files(&before, &driver::every_file(w.m("carol")));
        p.target(
            moved.is_empty(),
            format!("the refused put-back writes nothing in the home or the checkout: {moved:?}"),
        );
        Ok(())
    });
}

/// SPEC.md rule 14, What takes a digest out: "An entry whose source is a
/// branch leaves only when that same branch's line accepts the digest again
/// (`murk trust` on a branch of that name, V6)". The case
/// (`lowered_on_main`): carol's review of the earlier revision on `main`
/// accepts `s1-one` again, so it leaves her fallback's retired set, and a
/// vault alice signs that puts `s1-one` on `side`, merged into `side` (a
/// branch with a mark whose record never retired it), merges cleanly and
/// keeps that blob.
///
/// Mutant: let the review that lowers a mark leave the fallback as it was.
#[test]
fn row_pq_v6_lowered_fallback() {
    check("PQ-V6-lowered:fallback", |p| {
        let s = lowered_on_main(p)?;
        let w = &s.w;
        w.git("carol", &["checkout", "-q", "-f", "side"])?;
        let ours = w.m("carol").vault();
        let theirs = forge_bytes(&ours, &w.key("alice"), |v| {
            forge::set_place(v, &grouped("S1"), &s.one)
        })?;
        let (ran, merged) = driver::merge_driver(w.m("carol"), &ours, &ours, &theirs, &[])?;
        p.note(format!("s1-one merged into side: {}", ran.summary()));
        p.target(
            ran.ok,
            "after the review on main, s1-one merges into side cleanly",
        );
        p.target(
            Vault4::parse(&merged)
                .is_ok_and(|v| blob_at(&v, &grouped("S1")).is_ok_and(|b| b == s.one)),
            "the merged file holds the blob of s1-one",
        );
        Ok(())
    });
}

/// SPEC.md rule 14, What takes a digest out: "`murk trust --forget-branch`
/// drops the branch's record but keeps its entries ... An entry whose source
/// is a branch leaves only when that same branch's line accepts the digest
/// again (`murk trust` on a branch of that name, V6)". The case: the
/// rotation scene; carol gives `side` its first mark at `s1-two`, then
/// forgets `main`, whose line replaced `s1-one`: her records keep that
/// retirement with `main` as its source. On `main`, bob, who is not in
/// `prod`, puts `s1-one` back; carol's load refuses it (V4), and she
/// accepts it with `murk trust` on `main` (the decisive step), so the
/// digest leaves. A vault alice signs that puts `s1-one` on `side` then
/// merges into `side` cleanly and keeps that blob.
///
/// Mutant: let `murk trust` on a branch keep the retirements its forgotten
/// record holds for the digests it accepts.
#[test]
fn row_pq_v5_forgotten_accepted() {
    check("PQ-V5-forgotten-accepted", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let carol = w.m("carol");
        w.git("carol", &["checkout", "-q", "-B", "side"])?;
        driver::add(carol, "Z", "z", None).need("carol saves on side")?;
        w.commit("carol", "carol's save on side")?;
        let args: Vec<String> = ["trust", "--forget-branch", "main"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let forgot = super::terminal::on_terminal(carol, &args, &[], &["y".to_string()], false);
        p.require(
            forgot.ok,
            format!("carol forgets main: {}", forgot.summary()),
        )?;
        let (_, records) = trust_json(carol)?;
        p.require(
            records["retired_forgotten"]["main"]["group:prod"]["S1"]
                .as_array()
                .is_some_and(|a| {
                    a.iter()
                        .any(|d| d.as_str() == Some(digest(&s.one).as_str()))
                }),
            "carol's records keep main's retirement of s1-one after the forget",
        )?;
        w.git("carol", &["checkout", "-q", "-f", "main"])?;
        let bytes = put_back(&s, &w.key("bob"))?;
        w.publish("bob", &bytes, "bob puts S1 = s1-one back")?;
        w.pull("carol")?;
        let load = driver::load(carol);
        p.require(
            load.refused(),
            format!(
                "carol's load of bob's put-back on main, now a branch with no mark, is refused: {}",
                load.summary()
            ),
        )?;
        p.reached();
        driver::trust(carol).need("carol accepts bob's put-back on main with murk trust")?;
        w.git("carol", &["checkout", "-q", "-f", "side"])?;
        let ours = carol.vault();
        let theirs = forge_bytes(&ours, &w.key("alice"), |v| {
            forge::set_place(v, &grouped("S1"), &s.one)
        })?;
        let (ran, merged) = driver::merge_driver(carol, &ours, &ours, &theirs, &[])?;
        p.note(format!("s1-one merged into side: {}", ran.summary()));
        p.target(
            ran.ok,
            "after murk trust on main accepted it again, s1-one merges into side cleanly",
        );
        p.target(
            Vault4::parse(&merged)
                .is_ok_and(|v| blob_at(&v, &grouped("S1")).is_ok_and(|b| b == s.one)),
            "the merged file holds the blob of s1-one",
        );
        Ok(())
    });
}

/// SPEC.md rule 14, V3 and Recording: "V3 applies to every load and save on
/// a branch with a mark, whether the load is current or a next-state load
/// below the overall mark … A next-state move … updates that branch's mark
/// and its value record together, only after V3 and V4 pass". The case:
/// carol gives `side` its first mark with an own save at `s1-two`; `main`
/// then moves far above it on her machine. A next state of `side` that alice
/// signs with a fresh `S1` loads; then one that puts `s1-two` back, which
/// that load retired on `side`, is refused. Target unmet today: carol reads
/// `s1-two` again.
///
/// Mutant: exempt every history load from V3, or give a branch its first
/// mark without a value record.
#[test]
fn row_pq_v3_next_state() {
    check("PQ-V3-next-state", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let alice = w.key("alice");
        w.git("carol", &["checkout", "-q", "-B", "side"])?;
        driver::add(w.m("carol"), "Z", "z", None).need("carol saves on side")?;
        w.commit("carol", "carol's save on side")?;
        // The first mark of `side`, from an own save, wrote its value record
        // with it: no later step can rebuild it from the fallback.
        let (_, records) = trust_json(w.m("carol"))?;
        p.require(
            records["values_at_mark"]["side"]["group:prod"]["values"]
                .get("S1")
                .is_some_and(|d| d.as_str().is_some_and(|d| !d.is_empty())),
            "carol's own save gave side its first mark with a value record holding S1",
        )?;
        w.git("carol", &["checkout", "-q", "-f", "main"])?;
        // Far enough that the next state of `side` and its put-back are both
        // numbered below the overall mark.
        for i in 0..4 {
            driver::add(w.m("alice"), &format!("A{i}"), "a", None).need("alice saves on main")?;
        }
        w.commit_push("alice", "main moves on")?;
        reads(w, "carol", "S1", TWO)?;
        let overall = w.vault("carol")?.generation();
        w.git("carol", &["checkout", "-q", "-f", "side"])?;
        let side = w.m("carol").vault();
        let fresh = group_seal(&Vault4::parse(&side)?, &alice, "S1", "s1-side")?;
        let next = forge_bytes(&side, &alice, |v| {
            forge::set_place(v, &grouped("S1"), &fresh)
        })?;
        p.require(
            Vault4::parse(&next)?.generation() < overall,
            "the next state of side is numbered below the overall mark",
        )?;
        w.put("carol", &next)?;
        w.commit("carol", "side's next state")?;
        p.reached();
        let read = driver::load(w.m("carol"));
        p.target(
            read.values().get("S1").map(String::as_str) == Some("s1-side"),
            format!("a fresh next state of side loads: {}", read.summary()),
        );
        let back = forge_bytes(&next, &alice, |v| {
            forge::set_place(v, &grouped("S1"), &s.two)
        })?;
        p.require(
            Vault4::parse(&back)?.generation() < overall,
            "the put-back on side is numbered below the overall mark too",
        )?;
        w.put("carol", &back)?;
        w.commit("carol", "s1-two back on side")?;
        refused_here(
            p,
            w.m("carol"),
            "a retired blob in the next state of side",
            &["S1", REPLACED],
            TWO,
            &["export", "--json"],
        );
        Ok(())
    });
}

/// SPEC.md rule 14, The fallback: "Every update of the snapshot … puts the
/// digests it displaces or removes into the fallback's own `retired` …
/// Outside git, a digest that `murk trust` accepted loads at once and is not
/// taken out of any branch's `retired`". The case: dave uses a vault only
/// outside git (no marks): he replaces his private `P` and removes his `Q`;
/// a vault he signs that puts either back is refused by V3. Then carol, on
/// the rotation scene, reviews a put-back of `s1-one` outside git with
/// `murk trust`: it loads there at once, and `main` still refuses it.
/// Target unmet today: every put-back loads.
///
/// Mutant: build the fallback's `retired` only from branch history.
#[test]
fn row_pq_v3_outside_git() {
    check("PQ-V3-outside-git", |p| {
        let s = rotated(false)?;
        let mut w = s.w;
        let alone = w.root.path().join("alone");
        std::fs::create_dir_all(&alone).map_err(|e| e.to_string())?;
        let base = w.machine("dave", "dave")?;
        let dave = w.adopt(
            "dave-alone",
            Machine {
                dir: alone.clone(),
                ..base
            },
        );
        driver::init_pq(&dave).need("dave makes a vault outside git")?;
        let dk = w.key("dave");
        driver::add(&dave, "P", "p-one", Some("me")).need("dave stores P")?;
        let p_one = blob_at(&Vault4::parse(&dave.vault())?, &private(&dk, "P"))?;
        driver::add(&dave, "P", "p-two", Some("me")).need("dave changes P")?;
        driver::add(&dave, "Q", "q-old", Some("me")).need("dave stores Q")?;
        let saved = entries_of(&Vault4::parse(&dave.vault())?, "Q")?;
        driver::rm(&dave, "Q").need("dave removes Q")?;
        driver::load(&dave).need("dave loads")?;
        let now = dave.vault();
        let bytes = forge_bytes(&now, &dk, |v| {
            forge::set_place(v, &private(&dk, "P"), &p_one)
        })?;
        std::fs::write(alone.join(".murk"), &bytes).map_err(|e| e.to_string())?;
        refused_here(
            p,
            &dave,
            "a replaced value outside git",
            &["P", REPLACED],
            "p-one",
            &["export", "--json"],
        );
        // Numbered two above, so that it is no fork of the first put-back.
        let bytes = forge_bytes(
            &forge_bytes(&now, &dk, |v| put_entries(v, "Q", &saved))?,
            &dk,
            |_| Ok(()),
        )?;
        std::fs::write(alone.join(".murk"), &bytes).map_err(|e| e.to_string())?;
        refused_here(
            p,
            &dave,
            "a removed value outside git",
            &["Q", REPLACED],
            "q-old",
            &["export", "--json"],
        );

        let outside = w.root.path().join("outside");
        std::fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
        let file = outside.join(".murk");
        std::fs::write(&file, w.m("carol").vault()).map_err(|e| e.to_string())?;
        let path = file.display().to_string();
        let load = ["export", "--json", "--vault", path.as_str()];
        driver::murk(w.m("carol"), &load).need("carol loads the vault outside git")?;
        let bytes = forge_from(&w, "bob", &w.key("alice"), |v| {
            forge::set_place(v, &grouped("S1"), &s.one)
        })?;
        std::fs::write(&file, &bytes).map_err(|e| e.to_string())?;
        // The place is new and this file matches no vault this machine
        // accepted, so `murk trust` needs the place decision at a terminal
        // (rule 7, First use at a place): the earlier load recorded nothing,
        // so it did not list the place.
        let review = super::terminal::on_terminal(
            w.m("carol"),
            &["trust", "--vault", path.as_str()].map(String::from),
            &[],
            &["same", "y", "n"].map(String::from),
            true,
        );
        p.target(
            review.ok,
            format!("murk trust outside git accepts it: {}", review.summary()),
        );
        let read = driver::murk(w.m("carol"), &load);
        p.target(
            read.values().get("S1").map(String::as_str) == Some(ONE),
            format!(
                "the accepted digest loads outside git at once: {}",
                read.summary()
            ),
        );
        w.publish("bob", &bytes, "s1-one back on main, signed by alice")?;
        refused_on(
            p,
            &w,
            "carol",
            "the same put-back on main",
            &["S1", REPLACED],
            ONE,
        )?;
        Ok(())
    });
}

/// SPEC.md rule 14, V5: "A source blob in the `retired` set of the branch's
/// record **or** of the fallback is a conflict, unless ours holds it and
/// ours is the vault accepted at the branch's mark". The case: carol's
/// machine retired `s1-one` on `main`. On `side3`, marked by carol's own save
/// at `s1-one`, a merge that keeps ours' `s1-one` is clean. On `side2`,
/// marked by carol's own save at `s1-two`, a theirs that alice signs with
/// `s1-one` is a conflict: only the fallback retired it. Target unmet today:
/// the merge takes `s1-one`.
///
/// Mutant: check only the branch's `retired` when the branch has a mark.
#[test]
fn row_pq_v5_fallback_retired() {
    check("PQ-V5-fallback-retired", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let alice = w.key("alice");
        w.fetch("carol")?;
        w.git("carol", &["checkout", "-q", "-B", "side3", "origin/old"])?;
        driver::add(w.m("carol"), "Z", "z", None).need("carol saves on side3")?;
        w.commit("carol", "carol's save on side3")?;
        let ours3 = w.m("carol").vault();
        let theirs3 = forge_bytes(&ours3, &alice, |v| {
            v.json
                .at_mut(&["schema", "Z"])
                .ok_or("a schema entry for Z")?
                .set("description", Json::str("from theirs"));
            Ok(())
        })?;
        p.reached();
        let (ran, merged) = driver::merge_driver(w.m("carol"), &ours3, &ours3, &theirs3, &[])?;
        p.note(format!("an accepted ours with s1-one: {}", ran.summary()));
        p.target(
            ran.ok
                && Vault4::parse(&merged)
                    .is_ok_and(|v| blob_at(&v, &grouped("S1")).is_ok_and(|b| b == s.one)),
            "a merge that keeps an accepted ours' s1-one is clean",
        );
        w.git("carol", &["checkout", "-q", "-f", "-B", "side2", "main"])?;
        driver::add(w.m("carol"), "Z", "z", None).need("carol saves on side2")?;
        w.commit("carol", "carol's save on side2")?;
        let ours2 = w.m("carol").vault();
        let theirs2 = forge_bytes(&ours2, &alice, |v| {
            forge::set_place(v, &grouped("S1"), &s.one)
        })?;
        merge_refused(
            p,
            w.m("carol"),
            "a source only the fallback retired",
            (&ours2, &ours2, &theirs2),
            &["S1", MERGE_REPLACED],
        )
    });
}

/// The values `m`'s keyed load reads, without a pull: a control.
fn reads_now(w: &World, m: &str) -> Result<std::collections::BTreeMap<String, String>, String> {
    Ok(driver::load(w.m(m)).need(&format!("{m} loads"))?.values())
}

/// The digest of a stored blob in the value record (rule 14, Encodings).
fn digest(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    vault4::to_hex(&Sha256::digest(blob)[..16])
}

/// The retired digests of `name` in the record `rec` of `prod` (a
/// `values_at_mark` entry, or `values`).
fn retired_in(rec: &serde_json::Value, name: &str) -> Vec<String> {
    rec["group:prod"]["retired"][name]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// SPEC.md rule 14, The fallback: "A snapshot move changes nothing … So a
/// value that is new or changed on a feature branch, private or in a group,
/// stays mergeable after a current load of `main`, as in 3.x." The case:
/// alice and carol in `prod`, which holds `K`. On `topic` carol stores her
/// private `TOPIC`, a new `prod` value `GTOPIC`, and changes `K`; alice
/// saves on `main`, until it is numbered above `topic` (carol's load of it is
/// current) or at `topic`'s counter (a next-state load); carol checks out
/// `main` and loads it. carol's keyed merge of `topic` is clean, and carol
/// reads all three values. 3.x merges the same shape. Target unmet today:
/// the current load of `main` retires `TOPIC`, `GTOPIC` and the changed `K`
/// in the fallback, and the merge refuses each as a value put back.
///
/// Mutant: on a marked branch, retire in the fallback every digest the
/// snapshot update displaces or removes (a checkout that moved counts as a
/// replacement).
#[test]
fn row_pq_v5_branch_switch() {
    check("PQ-V5-branch-switch", |p| {
        for (what, saves, current) in [("a current load", 4, true), ("a next-state load", 3, false)]
        {
            let w = World::team(&["alice", "carol"])?;
            let alice = w.m("alice");
            driver::group_create(alice, G).need("alice creates prod")?;
            driver::group_add(alice, G, "carol", &Confirm::Yes).need("alice adds carol")?;
            driver::add(alice, "K", "k-main", Some(G)).need("alice stores K in prod")?;
            w.commit_push("alice", "K in prod")?;
            reads(&w, "carol", "K", "k-main")?;
            let carol = w.m("carol");
            w.branch("carol", "topic")?;
            driver::add(carol, "TOPIC", "t-mine", Some("me")).need("carol stores TOPIC")?;
            driver::add(carol, "GTOPIC", "g-new", Some(G)).need("carol stores GTOPIC")?;
            driver::add(carol, "K", "k-topic", None).need("carol changes K")?;
            w.commit_push("carol", "carol's values on topic")?;
            let tip = w.vault("carol")?;
            let topic = tip.generation();
            let ck = w.key("carol");
            for place in [private(&ck, "TOPIC"), grouped("GTOPIC"), grouped("K")] {
                blob_at(&tip, &place).map_err(|e| format!("{what}: topic: {e}"))?;
            }
            for i in 0..saves {
                driver::add(alice, &format!("A{i}"), "a", None).need("alice saves on main")?;
            }
            w.commit_push("alice", "alice saves on main")?;
            w.checkout("carol", "main")?;
            w.pull("carol")?;
            let before = reads_now(&w, "carol")?;
            let main = w.vault("carol")?.generation();
            p.require(
                (main > topic) == current
                    && main >= topic
                    && before.get("K").map(String::as_str) == Some("k-main"),
                format!("{what}: main is at {main}, topic at {topic}, and carol reads K = k-main"),
            )?;
            p.reached();
            let merged = w.merge("carol", "topic");
            p.note(format!(
                "{what}, the merge of topic: {}",
                merged.git.summary()
            ));
            p.target(
                merged.clean(),
                format!("{what}: the merge of topic is clean"),
            );
            let after = driver::load(w.m("carol"));
            p.note(format!(
                "{what}, carol's load after the merge: {}",
                after.summary()
            ));
            for (k, v) in [("TOPIC", "t-mine"), ("GTOPIC", "g-new"), ("K", "k-topic")] {
                p.target(
                    after.ok && after.values().get(k).map(String::as_str) == Some(v),
                    format!("{what}: carol reads {k} = {v} after the merge"),
                );
            }
        }
        Ok(())
    });
}

/// SPEC.md rule 14, The fallback: "On a branch with a mark, it retires in
/// the fallback exactly what the same recording retires in that branch's
/// record", and "A snapshot move … adds no digest to the effective retired
/// set, takes none out of what a branch's record retired, and reorders
/// nothing". The case: the rotation scene, where carol's machine saw `main`
/// replace `s1-one`. carol stores her private `TOPIC` on `topic`, saves on
/// `side2` (cut from `main` at `s1-two`), and loads `main` after alice moved
/// it above both (a current load). `main`'s record retires `s1-one`,
/// `side2`'s does not, and the fallback does. A put-back of `s1-one` that
/// alice signs is a conflict merged into `main` and into `side2`; carol's
/// honest `topic` merges cleanly in the same world; and with 256 retired
/// digests of `S1` in the fallback, a pure snapshot move to `topic` keeps
/// them all, in order. Target unmet today: the merge of `topic` is refused,
/// because the load of `main` retired `TOPIC` in the fallback.
///
/// Mutant: let a recording on a marked branch put none of the branch
/// record's retirements into the fallback (the fix overreaching).
#[test]
fn row_pq_v5_lineage_retired() {
    check("PQ-V5-lineage-retired", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let carol = w.m("carol");
        w.branch("carol", "topic")?;
        driver::add(carol, "TOPIC", "t-mine", Some("me")).need("carol stores TOPIC")?;
        w.commit_push("carol", "TOPIC on topic")?;
        w.git("carol", &["checkout", "-q", "-B", "side2", "main"])?;
        driver::add(carol, "Z", "z", None).need("carol saves on side2")?;
        w.commit("carol", "carol's save on side2")?;
        let ours2 = carol.vault();
        let side2 = Vault4::parse(&ours2)?.generation();
        for i in 0..3 {
            driver::add(w.m("alice"), &format!("A{i}"), "a", None).need("alice saves on main")?;
        }
        w.commit_push("alice", "alice saves on main")?;
        w.checkout("carol", "main")?;
        w.pull("carol")?;
        let before = reads_now(w, "carol")?;
        let ours = carol.vault();
        let main = Vault4::parse(&ours)?.generation();
        p.require(
            main > side2 && before.get("S1").map(String::as_str) == Some(TWO),
            format!(
                "carol's load of main ({main}) is current over side2 ({side2}) and reads s1-two"
            ),
        )?;
        let one = digest(&s.one);
        let (_, records) = trust_json(carol)?;
        let marks = &records["values_at_mark"];
        p.require(
            retired_in(&marks["main"], "S1").contains(&one)
                && !retired_in(&marks["side2"], "S1").contains(&one),
            "main's record retires s1-one and side2's does not",
        )?;
        p.reached();
        p.target(
            retired_in(&records["values"], "S1").contains(&one),
            "the fallback's effective retired set holds s1-one, with main as its source",
        );
        let alice = w.key("alice");
        let theirs = forge_bytes(&ours, &alice, |v| {
            forge::set_place(v, &grouped("S1"), &s.one)
        })?;
        merge_refused(
            p,
            carol,
            "s1-one put back, merged into main",
            (&ours, &ours, &theirs),
            &["S1", MERGE_REPLACED],
        )?;
        let theirs2 = forge_bytes(&ours2, &alice, |v| {
            forge::set_place(v, &grouped("S1"), &s.one)
        })?;
        w.git("carol", &["checkout", "-q", "-f", "side2"])?;
        merge_refused(
            p,
            carol,
            "s1-one put back, merged into side2",
            (&ours2, &ours2, &theirs2),
            &["S1", MERGE_REPLACED],
        )?;
        w.git("carol", &["checkout", "-q", "-f", "main"])?;
        let head = w.head("carol")?;
        let merged = w.merge("carol", "topic");
        p.note(format!("the merge of topic: {}", merged.git.summary()));
        p.target(
            merged.clean(),
            "carol's merge of topic in the same world is clean",
        );
        w.reset_to("carol", &head)?;

        // A pure snapshot move with 256 retired digests of S1.
        let (path, mut file) = trust_json(carol)?;
        let kept = retired_in(&file["values"], "S1");
        let mut full: Vec<String> = (0..256 - kept.len().min(256))
            .map(|i| format!("{:032x}", 0xfeed_0000_u64 + i as u64))
            .collect();
        full.extend(kept);
        file["values"]["group:prod"]["retired"]["S1"] = serde_json::json!(full);
        std::fs::write(&path, serde_json::to_vec(&file).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "-B", "topic", "origin/topic"])?;
        driver::add(w.m("alice"), "T", "t", None).need("alice saves on topic")?;
        w.commit_push("alice", "alice saves on topic")?;
        w.git("carol", &["checkout", "-q", "-f", "topic"])?;
        w.pull("carol")?;
        let moved = driver::load(carol);
        p.note(format!("carol's load of topic: {}", moved.summary()));
        let (_, after) = trust_json(carol)?;
        p.target(
            moved.ok && retired_in(&after["values"], "S1") == full,
            "a pure snapshot move keeps the 256 retired digests of S1, in order",
        );
        Ok(())
    });
}

/// SPEC.md rule 14, The fallback: "An entry whose source is a branch leaves
/// only when that same branch's line accepts the digest again …
/// `murk trust --forget-branch` drops the branch's record but keeps its
/// entries … An entry whose source is the fallback leaves when a current
/// load or `murk trust` records the digest". The case: alice and carol in
/// `prod`, `K = k-x`. carol's machine marks `rot` at `k-x`; alice replaces it
/// with `k-y` on `rot` and carol loads that (`rot`'s record retires `k-x`).
/// carol then loads `main`, which still holds `k-x` (a current load), and
/// saves on `side3`, cut from `rot`. A put-back of `k-x` that alice signs,
/// merged into `side3`, is a conflict; again after a later current load of
/// `rot`; the same file is refused outside git; the merge is a conflict
/// after `murk trust --forget-branch rot`; and after that forget, a current
/// load of `main` (which holds `k-x`) and then of `side3` (a move off it)
/// leave the merge a conflict and the file refused outside git. Control: a
/// `prod` value that carol replaced only outside git is refused there until
/// `murk trust` records it, and then loads. Target unmet today: the load of
/// `main` takes `k-x` out of the fallback's single retired list, so the
/// first merge takes it.
///
/// Mutant: un-retire in the fallback every digest the snapshot holds,
/// another branch's retirements included.
#[test]
fn row_pq_v5_switch_away() {
    check("PQ-V5-switch-away", |p| {
        let mut w = World::team(&["alice", "carol"])?;
        let alice = w.m("alice").clone();
        driver::group_create(&alice, G).need("alice creates prod")?;
        driver::group_add(&alice, G, "carol", &Confirm::Yes).need("alice adds carol")?;
        driver::add(&alice, "K", "k-x", Some(G)).need("alice stores K")?;
        w.commit_push("alice", "K = k-x")?;
        let x = blob_at(&Vault4::parse(&alice.vault())?, &grouped("K"))?;
        reads(&w, "carol", "K", "k-x")?;
        w.branch("alice", "rot")?;
        driver::add(&alice, "R0", "r", None).need("alice saves on rot")?;
        w.commit_push("alice", "rot")?;
        w.fetch("carol")?;
        w.git("carol", &["checkout", "-q", "-B", "rot", "origin/rot"])?;
        driver::add(w.m("carol"), "Z", "z", None).need("carol marks rot at k-x")?;
        w.commit_push("carol", "carol's save on rot")?;
        w.pull("alice")?;
        driver::add(&alice, "K", "k-y", None).need("alice replaces K on rot")?;
        w.commit_push("alice", "K = k-y on rot")?;
        reads(&w, "carol", "K", "k-y")?;
        w.checkout("alice", "main")?;
        driver::add(&alice, "M0", "m", None).need("alice saves on main")?;
        w.commit_push("alice", "alice saves on main")?;
        w.git("carol", &["checkout", "-q", "-f", "main"])?;
        reads(&w, "carol", "K", "k-x")?;
        w.git("carol", &["checkout", "-q", "-B", "side3", "rot"])?;
        driver::add(w.m("carol"), "Z3", "z", None).need("carol saves on side3")?;
        w.commit_push("carol", "carol's save on side3")?;
        let ours3 = w.m("carol").vault();
        let signer = w.key("alice");
        let back =
            |bytes: &[u8]| forge_bytes(bytes, &signer, |v| forge::set_place(v, &grouped("K"), &x));
        let theirs3 = back(&ours3)?;
        merge_refused(
            p,
            w.m("carol"),
            "k-x put back into side3, after a load of main",
            (&ours3, &ours3, &theirs3),
            &["K", MERGE_REPLACED],
        )?;

        w.checkout("alice", "rot")?;
        w.pull("alice")?;
        for i in 0..2 {
            driver::add(&alice, &format!("R{}", i + 1), "r", None).need("alice saves on rot")?;
        }
        w.commit_push("alice", "alice saves on rot")?;
        w.git("carol", &["checkout", "-q", "-f", "rot"])?;
        reads(&w, "carol", "K", "k-y")?;
        let rot = w.m("carol").vault();
        w.git("carol", &["checkout", "-q", "-f", "side3"])?;
        merge_refused(
            p,
            w.m("carol"),
            "k-x put back into side3, after a later load of rot",
            (&ours3, &ours3, &theirs3),
            &["K", MERGE_REPLACED],
        )?;

        let outside = w.root.path().join("outside");
        std::fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
        std::fs::write(outside.join(".murk"), &rot).map_err(|e| e.to_string())?;
        let base = w.m("carol").clone();
        let out = w.adopt(
            "carol-outside",
            Machine {
                dir: outside.clone(),
                ..base
            },
        );
        driver::add(&out, "O", "o", None).need("carol saves outside git")?;
        let forged = back(&out.vault())?;
        std::fs::write(outside.join(".murk"), &forged).map_err(|e| e.to_string())?;
        refused_here(
            p,
            &out,
            "k-x put back outside git",
            &["K", REPLACED],
            "k-x",
            &["export", "--json"],
        );

        let args: Vec<String> = ["trust", "--forget-branch", "rot"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let forgot =
            super::terminal::on_terminal(w.m("carol"), &args, &[], &["y".to_string()], false);
        p.require(
            forgot.ok,
            format!("carol forgets rot: {}", forgot.summary()),
        )?;
        merge_refused(
            p,
            w.m("carol"),
            "k-x put back into side3, after rot's record is forgotten",
            (&ours3, &ours3, &theirs3),
            &["K", MERGE_REPLACED],
        )?;

        // After the forget: a current load that records k-x, then a move
        // off it. The outside-git save moved the overall mark, so alice
        // saves twice for main to be numbered above it.
        w.git("carol", &["checkout", "-q", "-f", "main"])?;
        w.checkout("alice", "main")?;
        w.pull("alice")?;
        for i in 1..3 {
            driver::add(&alice, &format!("M{i}"), "m", None).need("alice saves on main")?;
        }
        w.commit_push("alice", "alice saves on main again")?;
        let overall = trust_json(w.m("carol"))?.1["generation"]
            .as_u64()
            .unwrap_or(0);
        let main = Vault4::parse(&alice.vault())?.generation();
        p.require(
            main > overall,
            format!("main ({main}) is above carol's overall mark ({overall}): her load is current"),
        )?;
        reads(&w, "carol", "K", "k-x")?;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "-B", "side3", "origin/side3"])?;
        driver::add(&alice, "S0", "s", None).need("alice saves on side3")?;
        w.commit_push("alice", "alice saves on side3")?;
        w.git("carol", &["checkout", "-q", "-f", "side3"])?;
        reads(&w, "carol", "K", "k-y")?;
        let ours3b = w.m("carol").vault();
        let theirs3b = back(&ours3b)?;
        merge_refused(
            p,
            w.m("carol"),
            "k-x put back into side3, after the forget, a load of main and a move off it",
            (&ours3b, &ours3b, &theirs3b),
            &["K", MERGE_REPLACED],
        )?;
        // Outside git the overall mark has moved; the put-back is numbered
        // above it, from the vault this machine accepted last.
        std::fs::write(outside.join(".murk"), &theirs3b).map_err(|e| e.to_string())?;
        refused_here(
            p,
            &out,
            "k-x put back outside git, after the forget and the moves",
            &["K", REPLACED],
            "k-x",
            &["export", "--json"],
        );

        // Control: a retirement the fallback made itself clears by its
        // recovery.
        std::fs::write(outside.join(".murk"), &ours3b).map_err(|e| e.to_string())?;
        driver::add(&out, "W", "w-one", Some(G)).need("carol stores W outside git")?;
        let w1 = blob_at(&Vault4::parse(&out.vault())?, &grouped("W"))?;
        driver::add(&out, "W", "w-two", None).need("carol replaces W outside git")?;
        let back_w = forge_bytes(&out.vault(), &signer, |v| {
            forge::set_place(v, &grouped("W"), &w1)
        })?;
        std::fs::write(outside.join(".murk"), &back_w).map_err(|e| e.to_string())?;
        refused_here(
            p,
            &out,
            "w-one put back outside git",
            &["W", REPLACED],
            "w-one",
            &["export", "--json"],
        );
        let review = driver::trust_interactive(&out, false);
        let read = driver::murk(&out, &["export", "--json"]);
        p.target(
            review.ok && read.values().get("W").map(String::as_str) == Some("w-one"),
            format!(
                "after murk trust records it, w-one loads outside git: {} / {}",
                review.summary(),
                read.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 14, The fallback, Whose line: "Whether an update counts as
/// on a branch with a mark is decided by the mark before the recording: a
/// first mark given by an own save or `murk trust`, and the next save on a
/// branch whose record `murk trust --forget-branch` dropped, follow the rule
/// of a place with no mark." The case: alice and carol in `prod`, `K =
/// k-0`, which carol loads. carol's first save on `t1` changes `K` to `k-1`;
/// a put-back of `k-0` that alice signs, merged into `t1`, is a conflict.
/// carol forgets `t1`, and her next save there changes `K` to `k-2`; a
/// put-back of `k-1` merged into `t1` is a conflict. It holds today.
///
/// Mutant: classify a first mark's recording as on a marked branch, so the
/// fallback retires nothing for it.
#[test]
fn row_pq_v5_first_mark() {
    check("PQ-V5-first-mark", |p| {
        let w = World::team(&["alice", "carol"])?;
        let alice = w.m("alice");
        driver::group_create(alice, G).need("alice creates prod")?;
        driver::group_add(alice, G, "carol", &Confirm::Yes).need("alice adds carol")?;
        driver::add(alice, "K", "k-0", Some(G)).need("alice stores K")?;
        w.commit_push("alice", "K = k-0")?;
        reads(&w, "carol", "K", "k-0")?;
        let carol = w.m("carol");
        let k0 = blob_at(&Vault4::parse(&carol.vault())?, &grouped("K"))?;
        w.branch("carol", "t1")?;
        driver::add(carol, "K", "k-1", None).need("carol's first save on t1")?;
        w.commit("carol", "K = k-1 on t1")?;
        let ours = carol.vault();
        let k1 = blob_at(&Vault4::parse(&ours)?, &grouped("K"))?;
        let theirs = forge_bytes(&ours, &w.key("alice"), |v| {
            forge::set_place(v, &grouped("K"), &k0)
        })?;
        merge_refused(
            p,
            carol,
            "k-0 put back into t1 after its first mark",
            (&ours, &ours, &theirs),
            &["K", MERGE_REPLACED],
        )?;
        w.checkout("carol", "main")?;
        let args: Vec<String> = ["trust", "--forget-branch", "t1"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let forgot = super::terminal::on_terminal(carol, &args, &[], &["y".to_string()], false);
        p.require(forgot.ok, format!("carol forgets t1: {}", forgot.summary()))?;
        w.checkout("carol", "t1")?;
        driver::add(carol, "K", "k-2", None).need("carol's save on the forgotten t1")?;
        w.commit("carol", "K = k-2 on t1")?;
        let ours = carol.vault();
        let theirs = forge_bytes(&ours, &w.key("alice"), |v| {
            forge::set_place(v, &grouped("K"), &k1)
        })?;
        merge_refused(
            p,
            carol,
            "k-1 put back into t1 after a save on the forgotten branch",
            (&ours, &ours, &theirs),
            &["K", MERGE_REPLACED],
        )
    });
}

/// SPEC.md, Merges in a 4.0 vault, case (b): "The re-seal never credits a
/// writer: the old-epoch side's change must still pass V5 (rule 14), so a
/// value whose only maker is the member the rotation removed … is a
/// conflict on a machine that recorded the removal". The case: alice, bob
/// and carol, `prod` held by alice and bob. On `l` alice takes bob out of
/// `prod`; on `r`, cut before that, bob adds a `prod` value `P`. alice's
/// keyed merge of `r` into `l` is a conflict that names `P` and the missing
/// maker, and the working file stays ours. 3.x refuses the same shape: it
/// drops the value as a conflict. It holds today.
///
/// Mutant: credit a value written under the old epoch by the member the
/// rotation removed, because he held the group on that branch.
#[test]
fn row_pq_v5_removed_writer() {
    check("PQ-V5-removed-writer", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::group_create(alice, G).need("alice creates prod")?;
        driver::group_add(alice, G, "bob", &Confirm::Yes).need("alice adds bob")?;
        w.commit_push("alice", "prod with bob")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads prod")?;
        w.branch("bob", "r")?;
        driver::add(w.m("bob"), "P", "p-bob", Some(G)).need("bob adds P on r")?;
        w.commit_push("bob", "P on r")?;
        w.branch("alice", "l")?;
        driver::group_rm_member(alice, G, "bob").need("alice takes bob out of prod")?;
        w.commit_push("alice", "bob leaves prod on l")?;
        let ours = alice.vault();
        w.fetch("alice")?;
        p.reached();
        let merged = w.merge("alice", "origin/r");
        p.note(format!("alice's merge of r: {}", merged.git.summary()));
        p.target(
            merged.conflicted && merged.git.says("P") && merged.git.says(MERGE_UNMADE),
            "alice's merge of r is a conflict that names P and its missing maker",
        );
        p.target(merged.file == ours, "the working file stays ours");
        Ok(())
    });
}

/// SPEC.md, Merges in a 4.0 vault, case (b): "A value changed only on the
/// old-epoch side is re-sealed under the new epoch … When the rotation
/// removed a member, the re-sealed value gets `revoked_at`", and V5's only
/// maker is judged per merge input. The case: alice, bob and carol, `prod`
/// held by all three. On `l` alice takes bob out of `prod`; on `r`, cut
/// before that, carol, who stays in `prod`, adds a `prod` value `Q`.
/// alice's keyed merge of `r` into `l` is clean: `Q` is re-sealed under
/// `l`'s epoch, which bob holds no key of, with `revoked_at`, and alice
/// reads it. 3.x drops the value as a conflict.
///
/// Mutant: refuse every value the old-epoch side wrote when the rotation
/// removed a member (3.x's drop).
#[test]
fn row_pq_v5_reseal_stayer() {
    check("PQ-V5-reseal-stayer", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::group_create(alice, G).need("alice creates prod")?;
        driver::group_add(alice, G, "bob", &Confirm::Yes).need("alice adds bob")?;
        driver::group_add(alice, G, "carol", &Confirm::Yes).need("alice adds carol")?;
        w.commit_push("alice", "prod with bob and carol")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads prod")?;
        w.branch("carol", "r")?;
        driver::add(w.m("carol"), "Q", "q-carol", Some(G)).need("carol adds Q on r")?;
        w.commit_push("carol", "Q on r")?;
        w.branch("alice", "l")?;
        driver::group_rm_member(alice, G, "bob").need("alice takes bob out of prod")?;
        w.commit_push("alice", "bob leaves prod on l")?;
        let epoch = w
            .vault("alice")?
            .envelope(&Aud::Group(G.into()))
            .map(|e| e.0);
        w.fetch("alice")?;
        p.reached();
        let merged = w.merge("alice", "origin/r");
        p.note(format!("alice's merge of r: {}", merged.git.summary()));
        p.target(merged.clean(), "alice's merge of carol's r is clean");
        let result = w.vault("alice")?;
        let prod = Aud::Group(G.into());
        p.target(
            result.envelope(&prod).map(|e| e.0) == epoch
                && result.audience_key(&prod, &w.key("bob")).is_none(),
            "the result keeps l's epoch of prod, which bob holds no key of",
        );
        p.target(
            result.revoked_at("Q").is_some(),
            "the re-sealed Q carries revoked_at",
        );
        let after = driver::load(alice);
        p.target(
            after.ok && after.values().get("Q").map(String::as_str) == Some("q-carol"),
            format!(
                "alice reads Q = q-carol after the merge ({})",
                after.summary()
            ),
        );
        Ok(())
    });
}

// ── The group bound and V7 ──

/// alice, carol and dave; `prod` holds all three. alice takes dave out of
/// `prod` and puts him back; carol's machine accepts each vault at `main`'s
/// mark (after `murk trust --re-add dave` for the last). Returns the world
/// and the three files: with dave, without him, with him again.
fn readd_scene() -> Result<(World, [Vec<u8>; 3]), String> {
    let w = World::team(&["alice", "carol", "dave"])?;
    let alice = w.m("alice");
    driver::group_create(alice, G).need("alice creates prod")?;
    for who in ["carol", "dave"] {
        driver::group_add(alice, G, who, &Confirm::Yes).need(&format!("alice adds {who}"))?;
    }
    w.commit_push("alice", "prod with carol and dave")?;
    w.pull("carol")?;
    driver::load(w.m("carol")).need("carol loads prod with dave")?;
    let with = w.m("carol").vault();
    driver::group_rm_member(alice, G, "dave").need("alice takes dave out of prod")?;
    w.commit_push("alice", "dave leaves prod")?;
    w.pull("carol")?;
    driver::load(w.m("carol")).need("carol loads prod without dave")?;
    let without = w.m("carol").vault();
    driver::group_add(alice, G, "dave", &Confirm::Yes).need("alice puts dave back")?;
    w.commit_push("alice", "dave back in prod")?;
    w.pull("carol")?;
    if driver::load(w.m("carol")).refused() {
        let dave = w.key("dave").recipient_fp().to_string();
        driver::trust_re_add(w.m("carol"), &dave).need("carol re-adds dave")?;
    }
    driver::load(w.m("carol")).need("carol loads prod with dave again")?;
    let again = w.m("carol").vault();
    Ok((w, [with, without, again]))
}

/// Set `groups_changed_at[prod]` in `m`'s trust file to `to` (or remove it
/// with `None`), when the file has the field. Any change of the stamp drops
/// `prod`'s fence revision, which names the vault that set the old stamp
/// (Encodings: a fence revision with no stamp is refused).
fn set_stamp(m: &Machine, to: Option<u64>) -> Result<(), String> {
    let (path, mut file) = trust_json(m)?;
    let Some(stamps) = file
        .get_mut("groups_changed_at")
        .and_then(|s| s.as_object_mut())
    else {
        return Ok(());
    };
    match to {
        Some(n) => stamps.insert(G.into(), n.into()),
        None => stamps.remove(G),
    };
    if let Some(fences) = file
        .get_mut("groups_changed_by")
        .and_then(|s| s.as_object_mut())
    {
        fences.remove(G);
    }
    let bytes = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
    std::fs::write(path, bytes).map_err(|e| e.to_string())
}

/// SPEC.md rule 10, V7: "an input's change to G also does not count when its
/// epoch of G is one that this machine recorded as replaced … whatever its
/// number". The case: carol's machine accepted `prod` without dave on
/// `main`, then with him again. alice, on a branch `w` cut from the revision
/// without dave, saves three times after that, so `w` is numbered above
/// carol's stamp for `prod` and the group bound passes it. carol's keyed
/// merge of `w` over the ancestor with dave is a conflict: `w`'s epoch of
/// `prod` is one carol's machine saw replaced on `main`. Target unmet today:
/// the merge takes dave out of `prod` again.
///
/// Mutant: credit an input's group change whatever the `replaced` flag of
/// its epoch.
#[test]
fn row_pq_v7_replaced_epoch() {
    check("PQ-V7-replaced-epoch", |p| {
        let (w, [with, without, again]) = readd_scene()?;
        w.git("alice", &["checkout", "-q", "-B", "w", "HEAD~1"])?;
        for i in 0..3 {
            driver::add(w.m("alice"), &format!("W{i}"), "w", None).need("alice saves on w")?;
        }
        let theirs = w.m("alice").vault();
        let (tg, sg) = (
            Vault4::parse(&theirs)?.generation(),
            Vault4::parse(&again)?.generation(),
        );
        p.require(
            tg > sg,
            format!("w ({tg}) is numbered above carol's last change to prod ({sg})"),
        )?;
        let epoch = |b: &[u8]| {
            Vault4::parse(b)
                .ok()
                .and_then(|v| v.envelope(&Aud::Group(G.into())).map(|e| e.0))
        };
        p.require(
            epoch(&theirs) == epoch(&without),
            "w keeps the epoch of prod without dave",
        )?;
        merge_refused(
            p,
            w.m("carol"),
            "a change from a replaced epoch, numbered above the bound",
            (&with, &again, &theirs),
            &[G, "as it was at epoch"],
        )
    });
}

/// R-GA-bound in its 4.0 form (rule 10, The group bound): dave, a member of
/// `prod` on a machine whose counter is low, adds erin to `prod` on `low`;
/// on `main`, alice saves three times and adds frank to `prod`, and carol's
/// machine accepts that. carol's keyed merge of `low` into `main` is a
/// conflict: `low` is numbered at or below carol's last change to `prod`.
/// With carol's stamp for `prod` removed, the bound is `main`'s mark, so the
/// merge is a conflict again. Target unmet today: the merge adds erin.
///
/// Mutant: drop the bound, or use 0 when a group has no stamp.
#[test]
fn row_pq_ga_bound() {
    check("PQ-GA-bound", |p| {
        let w = World::team(&["alice", "carol", "dave", "erin", "frank"])?;
        driver::group_create(w.m("alice"), G).need("alice creates prod")?;
        for who in ["carol", "dave"] {
            driver::group_add(w.m("alice"), G, who, &Confirm::Yes)
                .need(&format!("alice adds {who}"))?;
        }
        w.commit_push("alice", "prod")?;
        for who in ["carol", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads prod"))?;
        }
        w.branch("dave", "low")?;
        driver::group_add(w.m("dave"), G, "erin", &Confirm::Yes).need("dave adds erin on low")?;
        w.commit_push("dave", "erin in prod on low")?;
        let low = w.vault("dave")?.generation();
        for i in 0..3 {
            driver::add(w.m("alice"), &format!("A{i}"), "a", None).need("alice saves")?;
        }
        driver::group_add(w.m("alice"), G, "frank", &Confirm::Yes).need("alice adds frank")?;
        w.commit_push("alice", "frank in prod")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads frank's join")?;
        let changed = w.vault("carol")?.generation();
        p.require(
            low <= changed,
            format!("low ({low}) is numbered at or below carol's last change to prod ({changed})"),
        )?;
        let head = w.head("carol")?;
        w.fetch("carol")?;
        p.reached();
        for (what, stamp) in [("with the stamp", true), ("with no stamp for prod", false)] {
            if !stamp {
                w.reset_to("carol", &head)?;
                set_stamp(w.m("carol"), None)?;
            }
            let merged = w.merge("carol", "origin/low");
            p.note(format!("{what}: {}", merged.git.summary()));
            p.target(
                merged.conflicted,
                format!("the merge of low, {what}, is a conflict"),
            );
            p.target(
                merged.git.says(BOUND),
                format!("the merge of low, {what}, names the bound"),
            );
        }
        w.reset_to("carol", &head)?;
        Ok(())
    });
}

/// SPEC.md rule 10, The group bound: "When rule 10 credits the authority
/// ancestor as the input that made a change (both sides carry it from
/// there), the bound … judge[s] the ancestor by its own signed generation
/// … A side that only carries the change gives it neither its higher
/// number nor its signature". The case: on `x`, alice admits erin to `prod`
/// (carol's machine never loads it); on `main`, alice later adds frank, which
/// carol accepts. Both sides of carol's merge are alice's later saves on `x`,
/// numbered above carol's stamp, and only carry erin's admission from the
/// ancestor, which is numbered at or below it. The merge is a conflict.
/// Target unmet today: the merge admits erin.
///
/// Mutant: credit an admission because the sides carry it from the
/// ancestor.
#[test]
fn row_pq_ga_bound_ancestor() {
    check("PQ-GA-bound-ancestor", |p| {
        let w = World::team(&["alice", "carol", "erin", "frank"])?;
        driver::group_create(w.m("alice"), G).need("alice creates prod")?;
        driver::group_add(w.m("alice"), G, "carol", &Confirm::Yes).need("alice adds carol")?;
        w.commit_push("alice", "prod")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads prod")?;
        w.branch("alice", "x")?;
        driver::group_add(w.m("alice"), G, "erin", &Confirm::Yes).need("alice adds erin on x")?;
        w.commit_push("alice", "erin in prod on x")?;
        let ancestor = w.m("alice").vault();
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        for i in 0..3 {
            driver::add(w.m("alice"), &format!("A{i}"), "a", None).need("alice saves")?;
        }
        driver::group_add(w.m("alice"), G, "frank", &Confirm::Yes).need("alice adds frank")?;
        w.commit_push("alice", "frank in prod")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads frank's join")?;
        let stamp = w.vault("carol")?.generation();
        w.git("alice", &["checkout", "-q", "-f", "x"])?;
        driver::add(w.m("alice"), "Y1", "y", None).need("alice saves on x")?;
        let ours = w.m("alice").vault();
        // theirs carries ours' content, signed again one higher: the two
        // sides differ from the ancestor only by what they carry from it and
        // by Y1, which both hold alike.
        let theirs = forge_bytes(&ours, &w.key("alice"), |_| Ok(()))?;
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        let number = |b: &[u8]| Vault4::parse(b).map(|v| v.generation());
        p.require(
            number(&ancestor)? <= stamp && number(&ours)? > stamp && number(&theirs)? > stamp,
            "the ancestor is at or below carol's stamp, and both sides above it",
        )?;
        merge_refused(
            p,
            w.m("carol"),
            "an admission only the ancestor made",
            (&ancestor, &ours, &theirs),
            &[G, BOUND],
        )
    });
}

/// Whether `m`'s working vault gives `who` a place in `prod`, as `reader`
/// reads its meta.
fn in_prod(w: &World, m: &str, reader: &str, who: &str) -> bool {
    let fp = w.key(who).recipient_fp().to_string();
    w.vault(m)
        .ok()
        .and_then(|v| v.meta(&w.key(reader)))
        .is_some_and(|meta| meta.groups.get(G).is_some_and(|g| g.contains(&fp)))
}

/// The fork fingerprint `m`'s trust file names as `group`'s fence revision
/// (`groups_changed_by`), if any.
fn fence_of(m: &Machine, group: &str) -> Option<String> {
    let (_, r) = trust_json(m).ok()?;
    r["groups_changed_by"][group].as_str().map(String::from)
}

/// `prod`'s fence revision on `m`, if any.
fn fence(m: &Machine) -> Option<String> {
    fence_of(m, G)
}

/// The fork fingerprint of a 4.0 file, as the trust file writes it.
fn fork_hex(bytes: &[u8]) -> Result<String, String> {
    Ok(vault4::to_hex(&Vault4::parse(bytes)?.fork_fp()))
}

/// Who makes the change to `prod` on `join` in [`own_change_scene`].
#[derive(Clone, Copy)]
enum JoinBy {
    /// carol's own save.
    Carol,
    /// alice's save, which carol's machine accepts by a current load of
    /// `join`.
    Alice,
}

/// alice, carol, erin and frank; `prod` holds alice and carol, and
/// carol's machine loads it. erin joins `prod` on `join`, by `by`. On
/// `main`, alice saves `saves` times and, with `frank`, then adds frank to
/// `prod`. carol checks out `main`, pulls and loads it. Returns the world,
/// `join`'s tip and `main`'s generation.
fn own_change_scene(
    by: JoinBy,
    saves: usize,
    frank: bool,
) -> Result<(World, Vec<u8>, u64), String> {
    let w = World::team(&["alice", "carol", "erin", "frank"])?;
    let alice = w.m("alice");
    driver::group_create(alice, G).need("alice creates prod")?;
    driver::group_add(alice, G, "carol", &Confirm::Yes).need("alice adds carol")?;
    w.commit_push("alice", "prod")?;
    w.pull("carol")?;
    driver::load(w.m("carol")).need("carol loads prod")?;
    let join = match by {
        JoinBy::Carol => {
            w.branch("carol", "join")?;
            driver::group_add(w.m("carol"), G, "erin", &Confirm::Yes)
                .need("carol adds erin on join")?;
            w.commit_push("carol", "erin in prod on join")?;
            w.m("carol").vault()
        }
        JoinBy::Alice => {
            // carol's machine marks `join` first, so that her load of
            // alice's change records it.
            w.branch("alice", "join")?;
            driver::add(alice, "J0", "j", None).need("alice saves on join")?;
            w.commit_push("alice", "join")?;
            w.fetch("carol")?;
            w.git("carol", &["checkout", "-q", "-B", "join", "origin/join"])?;
            driver::add(w.m("carol"), "Z", "z", None).need("carol marks join")?;
            w.commit_push("carol", "carol's save on join")?;
            w.pull("alice")?;
            driver::group_add(alice, G, "erin", &Confirm::Yes).need("alice adds erin on join")?;
            w.commit_push("alice", "erin in prod on join")?;
            w.checkout("alice", "main")?;
            w.pull("carol")?;
            driver::load(w.m("carol")).need("carol loads alice's join")?;
            w.m("carol").vault()
        }
    };
    for i in 0..saves {
        driver::add(alice, &format!("A{i}"), "a", None).need("alice saves on main")?;
    }
    if frank {
        driver::group_add(alice, G, "frank", &Confirm::Yes).need("alice adds frank")?;
    }
    w.commit_push("alice", "alice on main")?;
    w.checkout("carol", "main")?;
    w.pull("carol")?;
    driver::load(w.m("carol")).need("carol loads main")?;
    let main = w.vault("carol")?.generation();
    Ok((w, join, main))
}

/// SPEC.md rule 10, The group bound: "A branch whose tip is this machine's
/// own change to G, or a change to G it accepted by a current load, merges
/// after `main` moved, at the same counter or above it, as in 3.x: that tip
/// is G's fence revision, and `main`'s load does not stamp G", and "Cost,
/// as in 3.x: two branches that each change G conflict when one of them,
/// other than G's fence revision, is numbered at or below this machine's
/// last change to G". The case: erin joins `prod` on `join`, by carol's own
/// save or by alice's save that carol's machine loads; alice saves on `main`
/// (at `join`'s counter, or above it); carol loads `main`. Her machine names
/// `join`'s tip as the fence revision, her keyed merge of `join` is clean,
/// erin is in `prod`, and carol loads the result. When alice instead adds
/// frank to `prod` on `main` after `join` and carol's machine accepts that,
/// the fence revision is `main`'s tip and the merge of `join` is a conflict
/// that names the bound. 3.x merges the honest shapes. Target unmet today:
/// each honest merge is refused as numbered at or below carol's last change
/// to `prod`, and the trust file names no fence revision.
///
/// Mutant: exempt from the bound every input this machine accepted at a
/// branch's mark (the fix overreaching), which lets the stale `join` in
/// after `main`'s later change.
#[test]
fn row_pq_ga_bound_own_change() {
    check("PQ-GA-bound-own-change", |p| {
        for (what, by, saves, same) in [
            (
                "carol's change, main at join's counter",
                JoinBy::Carol,
                1,
                true,
            ),
            ("carol's change, main above join", JoinBy::Carol, 2, false),
            (
                "alice's change carol accepted, main above join",
                JoinBy::Alice,
                1,
                false,
            ),
        ] {
            let (w, join, main) = own_change_scene(by, saves, false)?;
            let at = Vault4::parse(&join)?.generation();
            p.require(
                (main == at) == same && main >= at,
                format!("{what}: join is at {at}, main at {main}"),
            )?;
            let (_, records) = trust_json(w.m("carol"))?;
            p.require(
                records["branches"]["join"].as_u64() == Some(at)
                    && records["branch_heads"]["join"].as_str() == Some(fork_hex(&join)?.as_str()),
                format!("{what}: carol's machine holds join's tip at join's mark"),
            )?;
            p.reached();
            p.target(
                fence(w.m("carol")) == Some(fork_hex(&join)?),
                format!("{what}: carol's machine names join's tip as prod's fence revision"),
            );
            let merged = w.merge("carol", "join");
            p.note(format!("{what}: {}", merged.git.summary()));
            p.target(
                merged.clean(),
                format!("{what}: the merge of join is clean"),
            );
            p.target(
                in_prod(&w, "carol", "carol", "erin"),
                format!("{what}: erin is in prod after the merge"),
            );
            let after = driver::load(w.m("carol"));
            p.target(
                after.ok,
                format!("{what}: carol loads the merge ({})", after.summary()),
            );
        }
        let (w, join, main) = own_change_scene(JoinBy::Carol, 1, true)?;
        let at = Vault4::parse(&join)?.generation();
        p.require(
            main > at && in_prod(&w, "carol", "carol", "frank"),
            format!("main changed prod after join ({main} over {at}) and carol accepted it"),
        )?;
        p.target(
            fence(w.m("carol")) == Some(fork_hex(&w.m("carol").vault())?),
            "after main changed prod, the fence revision is main's tip",
        );
        let head = w.head("carol")?;
        let merged = w.merge("carol", "join");
        p.note(format!("after main changed prod: {}", merged.git.summary()));
        p.target(
            merged.conflicted && merged.git.says(BOUND),
            "after main changed prod, the merge of join is a conflict that names the bound",
        );
        w.reset_to("carol", &head)?;
        Ok(())
    });
}

/// SPEC.md rule 10, The group bound: "A copy of the fence revision's body
/// under another signature has the same fork fingerprint; the exemption is
/// from the bound only, and G1 to G9 standing judges the signer of the
/// copy." A re-signed copy keeps the body, so its signer's registry entry
/// must already be in it. The case: bob makes group `ops` with carol; on
/// `join` bob adds dave to `ops`, and carol's machine accepts that with
/// `murk trust` at a terminal, so `join`'s tip is the fence revision of
/// `ops`; alice saves on `main` and carol loads it. alice, outside `ops`,
/// whose entry bob's vault carries, signs `join`'s body again. carol's
/// keyed merge of that
/// copy is a conflict that says no signer of the change is a member of
/// `ops`, and carol's machine names `join`'s tip as the fence revision of
/// `ops`. Target unmet today: the trust file names no fence revision.
///
/// Mutant: credit the fence revision by its fork fingerprint without
/// judging its signer's standing in the group.
#[test]
fn row_pq_ga_bound_resigned() {
    check("PQ-GA-bound-resigned", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let (bob, carol) = (w.m("bob"), w.m("carol"));
        driver::group_create(bob, "ops").need("bob creates ops")?;
        driver::group_add(bob, "ops", "carol", &Confirm::Yes).need("bob adds carol to ops")?;
        w.commit_push("bob", "ops")?;
        w.pull("carol")?;
        driver::load(carol).need("carol loads ops")?;
        w.branch("bob", "join")?;
        driver::group_add(bob, "ops", "dave", &Confirm::Yes).need("bob adds dave on join")?;
        w.commit_push("bob", "dave in ops on join")?;
        let join = bob.vault();
        w.fetch("carol")?;
        w.git("carol", &["checkout", "-q", "-B", "join", "origin/join"])?;
        driver::trust_interactive(carol, false).need("carol accepts bob's join")?;
        w.pull("alice")?;
        driver::add(w.m("alice"), "A0", "a", None).need("alice saves on main")?;
        w.commit_push("alice", "alice saves on main")?;
        w.checkout("carol", "main")?;
        w.pull("carol")?;
        driver::load(carol).need("carol loads main")?;
        let alice = w.key("alice");
        let mut copy = Vault4::parse(&join)?;
        p.require(
            copy.bindings()
                .contains_key(&alice.recipient_fp().to_string()),
            "bob's join carries alice's registry entry",
        )?;
        copy.sign(&alice);
        let copy = copy.bytes();
        p.require(
            fork_hex(&copy)? == fork_hex(&join)?,
            "the copy has join's fork fingerprint",
        )?;
        let base_rev = w.git("carol", &["merge-base", "main", "join"])?;
        let base = w.m("carol").vault_at(&base_rev);
        let ours = carol.vault();
        merge_refused(
            p,
            carol,
            "join's body signed by alice",
            (&base, &ours, &copy),
            &["ops", "no signer of it is a member"],
        )?;
        p.target(
            fence_of(carol, "ops") == Some(fork_hex(&join)?),
            "carol's machine names join's tip as the fence revision of ops",
        );
        Ok(())
    });
}

/// SPEC.md rule 10, The group bound: "A tie clears it: a recording of
/// another vault that stamps G at the generation the stamp already holds
/// leaves G with no fence revision", and "Nothing else is exempt by its
/// number: a sibling revision at the same counter … is judged by its
/// generation, also when this machine accepted it at a branch's mark". The
/// case: carol saves on `side`; alice continues `side` and adds frank to
/// `prod`; carol adds erin to `prod` on `join`, cut from `main`, at the same
/// counter as alice's change; carol's machine accepts alice's `side` at its
/// mark by a next-state load; alice saves on `main` and
/// carol loads it. The trust file names no fence revision for `prod`, and
/// carol's keyed merges of `side` and of `join` are each a conflict that
/// names the bound. It holds today, which has no fence revision at all.
///
/// Mutant: keep `groups_changed_by` when another revision stamps G at the
/// generation it holds (and, for the `side` merge, exempt an input whose
/// generation equals the stamp and that this machine accepted at a branch's
/// mark).
#[test]
fn row_pq_ga_bound_sibling() {
    check("PQ-GA-bound-sibling", |p| {
        {
            let what = "a next-state load";
            let w = World::team(&["alice", "carol", "erin", "frank"])?;
            let (alice, carol) = (w.m("alice"), w.m("carol"));
            driver::group_create(alice, G).need("alice creates prod")?;
            driver::group_add(alice, G, "carol", &Confirm::Yes).need("alice adds carol")?;
            w.commit_push("alice", "prod")?;
            w.pull("carol")?;
            driver::load(carol).need("carol loads prod")?;
            w.branch("carol", "side")?;
            driver::add(carol, "Z", "z", None).need("carol saves on side")?;
            w.commit_push("carol", "carol's save on side")?;
            w.fetch("alice")?;
            w.git("alice", &["checkout", "-q", "-B", "side", "origin/side"])?;
            driver::group_add(alice, G, "frank", &Confirm::Yes).need("alice adds frank on side")?;
            w.commit_push("alice", "frank in prod on side")?;
            let sibling = Vault4::parse(&alice.vault())?;
            w.git("carol", &["checkout", "-q", "-B", "join", "main"])?;
            driver::group_add(carol, G, "erin", &Confirm::Yes).need("carol adds erin on join")?;
            w.commit_push("carol", "erin in prod on join")?;
            let own = w.vault("carol")?;
            w.checkout("carol", "side")?;
            w.pull("carol")?;
            driver::load(carol).need("carol loads alice's side")?;
            w.checkout("alice", "main")?;
            driver::add(alice, "A0", "a", None).need("alice saves on main")?;
            w.commit_push("alice", "alice saves on main")?;
            w.checkout("carol", "main")?;
            w.pull("carol")?;
            driver::load(carol).need("carol loads main")?;
            p.require(
                sibling.generation() == own.generation() && sibling.fork_fp() != own.fork_fp(),
                format!(
                    "{what}: alice's change on side ({}) and carol's on join ({}) share a counter",
                    sibling.generation(),
                    own.generation()
                ),
            )?;
            let (_, records) = trust_json(carol)?;
            p.require(
                records["branches"]["side"].as_u64() == Some(sibling.generation())
                    && records["branch_heads"]["side"].as_str()
                        == Some(vault4::to_hex(&sibling.fork_fp()).as_str()),
                format!(
                    "{what}: carol's machine accepted alice's change at side's mark: {} {} vs {} {}",
                    records["branches"]["side"],
                    records["branch_heads"]["side"],
                    sibling.generation(),
                    vault4::to_hex(&sibling.fork_fp())
                ),
            )?;
            let head = w.head("carol")?;
            p.reached();
            p.target(
                fence(carol).is_none(),
                format!("{what}: the tie leaves prod with no fence revision"),
            );
            for branch in ["side", "join"] {
                let merged = w.merge("carol", branch);
                p.note(format!(
                    "{what}, the merge of {branch}: {}",
                    merged.git.summary()
                ));
                p.target(
                    merged.conflicted && merged.git.says(BOUND),
                    format!("{what}: the merge of {branch} is a conflict that names the bound"),
                );
                w.reset_to("carol", &head)?;
            }
        }
        Ok(())
    });
}

/// SPEC.md rule 10, The group bound: "A next-state load … that changes G
/// against that branch's mark raises the stamp to its generation when that
/// is higher … Without it, a later current load on that branch would find
/// no change against the moved mark". The case: alice adds erin to `prod`
/// on `y`; carol saves three times on `x`, so her overall mark is above
/// `main`; alice adds frank to `prod` on `main` and carol loads it (a
/// next-state load below the overall mark); alice saves on `main` until it
/// is above carol's overall mark and carol loads it (a current load that
/// finds no change to `prod` against `main`'s mark). `y` is numbered below
/// frank's admission, and carol's keyed merge of `y` is a conflict that
/// names the bound. It holds today, where the current load stamps `prod`
/// against the groups of the last current vault.
///
/// Mutant: let a next-state load that changes G against its branch's mark
/// leave the stamp as it is.
#[test]
fn row_pq_ga_bound_next_state() {
    check("PQ-GA-bound-next-state", |p| {
        let w = World::team(&["alice", "carol", "erin", "frank"])?;
        let (alice, carol) = (w.m("alice"), w.m("carol"));
        driver::group_create(alice, G).need("alice creates prod")?;
        driver::group_add(alice, G, "carol", &Confirm::Yes).need("alice adds carol")?;
        w.commit_push("alice", "prod")?;
        w.pull("carol")?;
        driver::load(carol).need("carol loads prod")?;
        w.branch("alice", "y")?;
        driver::group_add(alice, G, "erin", &Confirm::Yes).need("alice adds erin on y")?;
        w.commit_push("alice", "erin in prod on y")?;
        let y = w.vault("alice")?.generation();
        w.checkout("alice", "main")?;
        w.branch("carol", "x")?;
        for i in 0..3 {
            driver::add(carol, &format!("X{i}"), "x", None).need("carol saves on x")?;
        }
        w.commit("carol", "carol's saves on x")?;
        let overall = w.vault("carol")?.generation();
        w.checkout("carol", "main")?;
        driver::group_add(alice, G, "frank", &Confirm::Yes).need("alice adds frank")?;
        w.commit_push("alice", "frank in prod")?;
        w.pull("carol")?;
        driver::load(carol).need("carol loads frank's admission")?;
        let admitted = w.vault("carol")?.generation();
        for i in 0..2 {
            driver::add(alice, &format!("A{i}"), "a", None).need("alice saves on main")?;
        }
        w.commit_push("alice", "alice saves on main")?;
        w.pull("carol")?;
        driver::load(carol).need("carol loads main")?;
        let main = w.vault("carol")?.generation();
        p.require(
            y < admitted && admitted < overall && main > overall,
            format!(
                "y ({y}) is below frank's admission ({admitted}), a next-state load under carol's overall mark ({overall}), and main ({main}) is above it"
            ),
        )?;
        let head = w.head("carol")?;
        w.fetch("carol")?;
        p.reached();
        let merged = w.merge("carol", "origin/y");
        p.note(format!("the merge of y: {}", merged.git.summary()));
        p.target(
            merged.conflicted && merged.git.says(BOUND),
            "the merge of y is a conflict that names the bound",
        );
        w.reset_to("carol", &head)?;
        Ok(())
    });
}

// ── Rule 7: another vault id at a pinned path ──

/// Add group `prod` with `members` to `v`, with a fresh key and epoch made
/// by `maker`'s own code, and sign as `maker`.
fn create_group(v: &mut Vault4, maker: &Member, members: &[&Member]) -> Result<(), String> {
    let id = v.vault_id().ok_or("no vault id")?;
    let aud = Aud::Group(G.into());
    let key: [u8; 32] = rand::random();
    let epoch: [u8; 16] = rand::random();
    let to: Vec<_> = members.iter().map(|m| m.recipient()).collect();
    let wrap = vault4::wrap(&to, &id, &aud, &epoch, &key);
    let mut env = Json::obj();
    env.set("epoch", Json::str(vault4::to_hex(&epoch)));
    env.set("wrap", Json::str(vault4::b64(&wrap)));
    let envelopes = v.json.get_mut("envelopes").ok_or("no envelopes")?;
    if envelopes.get("groups").is_none() {
        envelopes.set("groups", Json::obj());
    }
    envelopes.get_mut("groups").ok_or("no groups")?.set(G, env);
    let fps: Vec<serde_json::Value> = members
        .iter()
        .map(|m| m.recipient_fp().to_string().into())
        .collect();
    forge::edit_meta(v, maker, |meta| {
        if meta.get("groups").is_none() {
            meta["groups"] = serde_json::json!({});
        }
        meta["groups"][G] = fps.into();
    })
}

/// carol's machine with a second vault B made at `dir`, outside git, by
/// `maker` (carol herself, or bob on his own machine), with the same members
/// as A. Returns the maker's machine there.
fn vault_b(w: &mut World, maker: &str, dir: &str, others: &[&str]) -> Result<Machine, String> {
    let path = w.root.path().join(dir);
    std::fs::create_dir_all(&path).map_err(|e| e.to_string())?;
    let at = w.adopt(
        &format!("{maker}-{dir}"),
        Machine {
            dir: path,
            ..w.m(maker).clone()
        },
    );
    driver::init_pq(&at).need(&format!("{maker} makes vault B"))?;
    for &who in others {
        let bundle = w.bundle_of(who)?;
        driver::authorize(&at, &bundle, who, &Confirm::Yes)
            .need(&format!("{maker} adds {who} to B"))?;
    }
    driver::load(&at).need(&format!("{maker} loads B"))?;
    Ok(at)
}

/// A world where carol's machine knows vault A at `.murk`, with `prod` =
/// alice and carol and a value.
fn pinned_a() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::group_create(w.m("alice"), G).need("alice creates prod")?;
    driver::group_add(w.m("alice"), G, "carol", &Confirm::Yes).need("alice adds carol")?;
    driver::add(w.m("alice"), "S1", ONE, Some(G)).need("alice stores S1")?;
    w.commit_push("alice", "prod")?;
    reads(&w, "carol", "S1", ONE)?;
    Ok(w)
}

/// B at A's path on carol's machine: refused at the identity gate by a load
/// and by `murk trust --yes`; accepted by `murk trust` at a terminal (for an
/// id `known` here from another place, after the place decision "same"),
/// after which it loads cleanly; then a vault of B in which bob, not in A's
/// `prod`, creates `prod` is refused by N1's seeded standing.
fn gate_then_n1(p: &mut Probe, w: &World, b: &[u8], known: bool) -> Result<(), String> {
    w.put("carol", b)?;
    let carol = w.m("carol");
    refused_here(
        p,
        carol,
        "a load of B at A's path",
        &[OTHER_ID],
        "{",
        &["export", "--json"],
    );
    refused_here(
        p,
        carol,
        "murk trust --yes of B at A's path",
        &[OTHER_ID],
        ONE,
        &["trust", "--yes"],
    );
    // A vault id this machine knows from another place is at a new place
    // here, so the review of it asks the place decision first (rule 7, First
    // use at a place); an id with no records here has no places to decide on.
    let review = if known {
        driver::trust_interactive_same_place(carol)
    } else {
        driver::trust_interactive(carol, false)
    };
    p.note(format!("murk trust at a terminal: {}", review.summary()));
    p.target(review.ok, "murk trust at a terminal accepts B at A's path");
    let read = driver::load(carol);
    p.target(
        read.ok,
        format!("B then loads cleanly at A's path: {}", read.summary()),
    );
    let bob = w.key("bob");
    let made = forge_bytes(b, &bob, |v| create_group(v, &bob, &[&bob]))?;
    w.put("carol", &made)?;
    refused_here(
        p,
        carol,
        "B with prod made by bob",
        &[G, "member"],
        "zzz-no-value",
        &["export", "--json"],
    );
    Ok(())
}

/// SPEC.md rule 7, Another vault id at a pinned path, and N1 on every id
/// change: "a vault of a different id loads only after `murk trust` at a
/// terminal … whether or not this machine has records for the new id …
/// a new id this machine already knows keeps its value record". The case:
/// carol's machine knows vault A at `.murk` and, from another place, vault B
/// with the same members and no `prod`, where carol replaced her private
/// `P`. B at `.murk` passes the gate only through `murk trust` at a terminal,
/// then loads; a vault of B in which bob creates `prod` is refused by N1; and
/// at B's own place, `P`'s earlier blob is still refused. Target unmet today:
/// carol loads B at `.murk`.
///
/// Mutant: let a vault of another id at a pinned path load without the
/// review, apply N1 only to ids with no records, or reset a known id's value
/// record.
#[test]
fn row_pq_e7_new_id() {
    check("PQ-E7-new-id", |p| {
        let mut w = pinned_a()?;
        let other = vault_b(&mut w, "carol", "elsewhere", &["alice", "bob"])?;
        let ck = w.key("carol");
        driver::add(&other, "P", "p-one", Some("me")).need("carol stores P in B")?;
        let p_one = blob_at(&Vault4::parse(&other.vault())?, &private(&ck, "P"))?;
        driver::add(&other, "P", "p-two", Some("me")).need("carol changes P in B")?;
        driver::load(&other).need("carol loads B")?;
        let b = other.vault();
        p.require(
            Vault4::parse(&b)?.vault_id() != w.vault("carol")?.vault_id(),
            "B has another vault id than A",
        )?;
        gate_then_n1(p, &w, &b, true)?;
        let back = forge_bytes(&b, &ck, |v| forge::set_place(v, &private(&ck, "P"), &p_one))?;
        std::fs::write(other.dir.join(".murk"), &back).map_err(|e| e.to_string())?;
        refused_here(
            p,
            &other,
            "B's earlier P at B's own place, after the approval",
            &["P", REPLACED],
            "p-one",
            &["export", "--json"],
        );
        Ok(())
    });
}

/// As PQ-E7-new-id, for a new id this machine has no records for: bob makes
/// B on his own machine, with the same members as A.
///
/// Mutant: apply N1 only when the new id is known here, or skip the gate for
/// an id with no records.
#[test]
fn row_pq_e7_fresh_id() {
    check("PQ-E7-fresh-id", |p| {
        let mut w = pinned_a()?;
        let other = vault_b(&mut w, "bob", "bobs", &["alice", "carol"])?;
        let b = other.vault();
        p.require(
            Vault4::parse(&b)?.vault_id() != w.vault("carol")?.vault_id(),
            "B has another vault id than A",
        )?;
        gate_then_n1(p, &w, &b, false)
    });
}

// ── R6: both standings at an id change ──

/// Delete group `prod` from `v` as `maker`'s own code would: its envelope
/// and its meta entry go.
fn delete_group(v: &mut Vault4, maker: &Member) -> Result<(), String> {
    let envelopes = v.json.get_mut("envelopes").ok_or("no envelopes")?;
    if let Some(groups) = envelopes.get_mut("groups") {
        groups.remove(G);
        if groups.entries().is_empty() {
            envelopes.remove("groups");
        }
    }
    forge::edit_meta(v, maker, |meta| {
        if let Some(groups) = meta.get_mut("groups").and_then(|g| g.as_object_mut()) {
            groups.remove(G);
        }
    })
}

/// What each vault holds of `prod` in an R6 scene.
struct Standing<'a> {
    members: &'a [&'a str],
    deleted: bool,
}

/// alice, bob, carol and dave. In vault A at carol's `.murk`, `prod` with
/// `a.members` is made by its first member with murk, and deleted by it when
/// `a.deleted`; then each of `a_revoke` is revoked from A by carol's own save;
/// carol loads each step. Vault B, which carol makes at `elsewhere` with
/// `b_others`, gets `prod` with `b.members` from bob's own code, deleted by it
/// when `b.deleted`; carol loads each step there. B's file then goes to A's
/// path and carol reviews it with `murk trust` at a terminal, answering the
/// place decision for B's new place "same". Returns the
/// world, B's file and the review.
fn r6_scene(
    p: &mut Probe,
    a: Standing,
    a_revoke: &[&str],
    b_others: &[&str],
    b: Standing,
) -> Result<(World, Vec<u8>, Ran), String> {
    let mut w = World::team(&["alice", "bob", "carol", "dave"])?;
    let maker = a.members[0];
    w.pull(maker)?;
    driver::group_create(w.m(maker), G).need(&format!("{maker} creates prod in A"))?;
    for &who in &a.members[1..] {
        driver::group_add(w.m(maker), G, who, &Confirm::Yes)
            .need(&format!("{maker} adds {who}"))?;
    }
    w.commit_push(maker, "prod in A")?;
    w.pull("carol")?;
    driver::load(w.m("carol")).need("carol loads A's prod")?;
    if a.deleted {
        driver::murk(w.m(maker), &["group", "rm", G])
            .need(&format!("{maker} deletes prod in A"))?;
        w.commit_push(maker, "no prod in A")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads A's deletion")?;
    }
    for &who in a_revoke {
        driver::revoke(w.m("carol"), who, &driver::Revoke::default())
            .need(&format!("carol revokes {who} from A"))?;
        w.commit_push("carol", "revoke")?;
    }
    let other = vault_b(&mut w, "carol", "elsewhere", b_others)?;
    let bob = w.key("bob");
    let members: Vec<Member> = b.members.iter().map(|m| w.key(m)).collect();
    let refs: Vec<&Member> = members.iter().collect();
    let made = forge_bytes(&other.vault(), &bob, |v| create_group(v, &bob, &refs))?;
    std::fs::write(other.dir.join(".murk"), &made).map_err(|e| e.to_string())?;
    driver::load(&other).need("carol loads B's prod")?;
    if b.deleted {
        let gone = forge_bytes(&made, &bob, |v| delete_group(v, &bob))?;
        std::fs::write(other.dir.join(".murk"), &gone).map_err(|e| e.to_string())?;
        driver::load(&other).need("carol loads B's deletion")?;
    }
    let file = other.vault();
    w.put("carol", &file)?;
    let review = driver::trust_interactive_same_place(w.m("carol"));
    p.note(format!("murk trust at a terminal: {}", review.summary()));
    Ok((w, file, review))
}

/// A vault of B in which `signer`'s own code makes `prod` with `members` (a
/// creation, or, over a live `prod`, a change of its members and key), put
/// at A's path and loaded by carol: refused, or loaded when `allowed`.
fn r6_attempt(
    p: &mut Probe,
    w: &World,
    base: &[u8],
    signer: &str,
    members: &[&str],
    allowed: bool,
) -> Result<(), String> {
    let who = w.key(signer);
    let keys: Vec<Member> = members.iter().map(|m| w.key(m)).collect();
    let refs: Vec<&Member> = keys.iter().collect();
    let bytes = forge_bytes(base, &who, |v| create_group(v, &who, &refs))?;
    w.put("carol", &bytes)?;
    let what = format!("prod made by {signer} in B at A's path");
    if allowed {
        p.reached();
        let ran = driver::load(w.m("carol"));
        p.target(ran.ok, format!("{what} loads: {}", ran.summary()));
        p.target(
            !ran.says("read-only"),
            format!("{what} loads as an accepted vault, not read-only"),
        );
    } else {
        let ran = refused_here(
            p,
            w.m("carol"),
            &what,
            &[G],
            "zzz-no-value",
            &["export", "--json"],
        );
        p.target(
            !ran.says("read-only") && !ran.says(OTHER_ID),
            format!("{what} is judged by the standings, not by the place or identity gate"),
        );
    }
    Ok(())
}

/// The terminal review of B at A's path went through: it exits 0, names
/// `prod` with its two standings, and leaves B accepted there, not
/// read-only. Every refusal after it is then judged by the standings.
fn r6_reviewed(p: &mut Probe, w: &World, review: &Ran) {
    p.reached();
    p.target(
        review.ok && review.says(G),
        format!(
            "the review accepts B at A's path and shows prod with its two standings: {}",
            review.summary()
        ),
    );
    let read = driver::murk(w.m("carol"), &["export", "--json"]);
    p.target(
        read.ok && !read.says("read-only"),
        format!(
            "after the review, B loads at A's path as accepted: {}",
            read.summary()
        ),
    );
}

/// SPEC.md rule 7, N1 on every id change (R6): "a change to G … is
/// authorized only when it passes both: the old id's standing for G and the
/// new id's standing for G … When both records are non-orphaned and share
/// no eligible member, no signer may change G". The case: A deleted `prod`
/// with {alice}; B, which carol's machine knows, deleted it with {bob}.
/// After the review, bob's and alice's recreations are both refused. Target
/// unmet today: carol loads bob's.
///
/// Mutant: fall back to the new id's list when the two lists share no one.
#[test]
fn row_pq_r6_disjoint() {
    check("PQ-R6-disjoint", |p| {
        let a = Standing {
            members: &["alice"],
            deleted: true,
        };
        let b = Standing {
            members: &["bob"],
            deleted: true,
        };
        let (w, file, review) = r6_scene(p, a, &[], &["alice", "bob"], b)?;
        r6_reviewed(p, &w, &review);
        r6_attempt(p, &w, &file, "bob", &["bob"], false)?;
        r6_attempt(p, &w, &file, "alice", &["alice"], false)
    });
}

/// R6 with a signer in both lists: A deleted `prod` with {alice, dave}, B
/// with {bob, dave}. bob's and alice's recreations are refused; dave's, the
/// positive control, loads. Target unmet today: carol loads bob's.
///
/// Mutant: judge only the record G2 selects.
#[test]
fn row_pq_r6_both() {
    check("PQ-R6-both", |p| {
        let a = Standing {
            members: &["alice", "dave"],
            deleted: true,
        };
        let b = Standing {
            members: &["bob", "dave"],
            deleted: true,
        };
        let (w, file, review) = r6_scene(p, a, &[], &["alice", "bob", "dave"], b)?;
        r6_reviewed(p, &w, &review);
        r6_attempt(p, &w, &file, "bob", &["bob"], false)?;
        r6_attempt(p, &w, &file, "alice", &["alice"], false)?;
        r6_attempt(p, &w, &file, "dave", &["dave"], true)
    });
}

/// R6 with live records: A holds `prod` live with {alice}, B with {bob}.
/// After the review, bob's change of `prod`'s members and key is refused.
/// Target unmet today: carol loads it.
///
/// Mutant: let the live new-id record shadow the old standing through G2.
#[test]
fn row_pq_r6_live() {
    check("PQ-R6-live", |p| {
        let a = Standing {
            members: &["alice"],
            deleted: false,
        };
        let b = Standing {
            members: &["bob"],
            deleted: false,
        };
        let (w, file, review) = r6_scene(p, a, &[], &["alice", "bob"], b)?;
        r6_reviewed(p, &w, &review);
        r6_attempt(p, &w, &file, "bob", &["bob", "carol"], false)
    });
}

/// R6 with an orphaned old record: A deleted `prod` with {alice, dave}, and
/// carol then revoked both, so A's record has no eligible member left; B,
/// whose recipients are carol and bob, deleted `prod` with {bob}. After the
/// review, the new standing alone decides: bob's recreation loads and
/// carol's is refused. Target unmet today: carol loads her own.
///
/// Mutant: show only groups with an inherited standing in the review, so
/// the group whose old record is orphaned leaves no trace there. (G5b drops
/// the emptied deletion record, so no orphaned standing is left to
/// constrain.)
#[test]
fn row_pq_r6_orphaned() {
    check("PQ-R6-orphaned", |p| {
        let a = Standing {
            members: &["alice", "dave"],
            deleted: true,
        };
        let b = Standing {
            members: &["bob"],
            deleted: true,
        };
        let (w, file, review) = r6_scene(p, a, &["alice", "dave"], &["bob"], b)?;
        r6_reviewed(p, &w, &review);
        r6_attempt(p, &w, &file, "carol", &["carol"], false)?;
        r6_attempt(p, &w, &file, "bob", &["bob"], true)?;
        Ok(())
    });
}

/// SPEC.md rule 7, N1 on every id change: "a load of any other signer's
/// revision that changes G … is refused until a person reviews that
/// revision with `murk trust` at a terminal, which accepts it; `--yes` never
/// does … This machine's own saves are not judged by the inherited
/// standings". The case: A holds `prod` live with {alice}; B, which carol's
/// machine knows, with {bob, carol}; carol reviews B at A's path. carol's
/// own `group add` saves; bob's change of `prod` is refused by A's
/// standing; `murk trust --yes` refuses it and writes nothing; `murk trust`
/// at a terminal accepts it, and the load then goes through; carol's own
/// `group add` still saves. The decisive step is the terminal acceptance.
///
/// Mutant: the review judges a new key's maker without the inherited
/// standings, so `--yes` accepts bob's change.
#[test]
fn row_pq_r6_review() {
    check("PQ-R6-review", |p| {
        let a = Standing {
            members: &["alice"],
            deleted: false,
        };
        let b = Standing {
            members: &["bob", "carol"],
            deleted: false,
        };
        let (w, _, review) = r6_scene(p, a, &[], &["alice", "bob"], b)?;
        r6_reviewed(p, &w, &review);
        let carol = w.m("carol");
        let own = driver::group_add(carol, G, "alice", &Confirm::Yes);
        p.target(
            own.ok,
            format!("carol's own group add saves: {}", own.summary()),
        );
        let base = carol.vault();
        let bob = w.key("bob");
        let keys = [w.key("bob"), w.key("carol")];
        let refs: Vec<&Member> = keys.iter().collect();
        let change = forge_bytes(&base, &bob, |v| create_group(v, &bob, &refs))?;
        w.put("carol", &change)?;
        let load = driver::load(carol);
        p.target(
            !load.ok,
            format!("bob's change of prod is refused: {}", load.summary()),
        );
        let before = driver::trust_files(carol);
        let yes = driver::trust(carol);
        p.target(
            !yes.ok && driver::trust_files(carol) == before,
            format!(
                "murk trust --yes refuses bob's change and writes nothing: {}",
                yes.summary()
            ),
        );
        p.reached();
        let accepted = driver::trust_interactive(carol, false);
        p.target(
            accepted.ok,
            format!(
                "murk trust at a terminal accepts bob's change: {}",
                accepted.summary()
            ),
        );
        let after = driver::load(carol);
        p.target(
            after.ok && !after.says("read-only"),
            format!("then bob's change loads: {}", after.summary()),
        );
        let again = driver::group_add(carol, G, "alice", &Confirm::Yes);
        p.target(
            again.ok,
            format!("carol's own group add still saves: {}", again.summary()),
        );
        Ok(())
    });
}

/// carol's vault at `dir`, outside git, with `others` as recipients and
/// `prod` = `members`, made by bob's own code; carol loads it there.
/// Returns its file.
fn vault_with_prod(
    w: &mut World,
    dir: &str,
    others: &[&str],
    members: &[&str],
) -> Result<Vec<u8>, String> {
    let at = vault_b(w, "carol", dir, others)?;
    let bob = w.key("bob");
    let keys: Vec<Member> = members.iter().map(|m| w.key(m)).collect();
    let refs: Vec<&Member> = keys.iter().collect();
    let made = forge_bytes(&at.vault(), &bob, |v| create_group(v, &bob, &refs))?;
    std::fs::write(at.dir.join(".murk"), &made).map_err(|e| e.to_string())?;
    driver::load(&at).need(&format!("carol loads prod at {dir}"))?;
    Ok(made)
}

/// SPEC.md rule 7, N1 on every id change (R7): "every standing of the old
/// id's `inherited_groups[G]` carried into the new id's
/// `inherited_groups[G]` … at this and every later id change". The case:
/// at carol's `.murk`, vault A holds `prod` with {alice}; carol's machine
/// changes the path's id to B (`prod` = {alice, bob}) and then to C (`prod`
/// = {bob, dave}), each after a review at a terminal. bob's change of C's
/// `prod` is refused by A's standing. Once carol revokes alice from C, A's
/// standing is orphaned: dave's change is refused by B's standing (now
/// {bob}), and bob's, the positive control, loads. Target unmet today: the
/// reviews are not accepted and carol loads bob's change.
///
/// Mutant: carry only the old id's groups and deleted groups, store one
/// intersection in place of separate standings, or intersect the inherited
/// standings into one list (which reads as orphaned and lets dave through).
#[test]
fn row_pq_r7_chain() {
    check("PQ-R7-chain", |p| {
        let mut w = World::team(&["alice", "bob", "carol", "dave"])?;
        driver::group_create(w.m("alice"), G).need("alice creates prod in A")?;
        w.commit_push("alice", "prod in A")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads A's prod")?;
        let b = vault_with_prod(&mut w, "vault-b", &["alice", "bob"], &["alice", "bob"])?;
        let c = vault_with_prod(
            &mut w,
            "vault-c",
            &["alice", "bob", "dave"],
            &["bob", "dave"],
        )?;
        w.put("carol", &b)?;
        let to_b = driver::trust_interactive_same_place(w.m("carol"));
        p.note(format!("review A to B: {}", to_b.summary()));
        w.put("carol", &c)?;
        let to_c = driver::trust_interactive_same_place(w.m("carol"));
        p.note(format!("review B to C: {}", to_c.summary()));
        p.reached();
        p.target(
            to_b.ok && to_c.ok && to_c.says(G),
            "both reviews are accepted, and the second shows prod with A's standing",
        );
        r6_attempt(p, &w, &c, "bob", &["bob", "carol"], false)?;
        w.put("carol", &c)?;
        let revoke = driver::revoke(w.m("carol"), "alice", &driver::Revoke::default());
        p.target(
            revoke.ok,
            format!("carol revokes alice from C: {}", revoke.summary()),
        );
        let after = w.m("carol").vault();
        r6_attempt(p, &w, &after, "dave", &["bob", "dave"], false)?;
        r6_attempt(p, &w, &after, "bob", &["bob", "dave"], true)
    });
}

/// Write `standings` (each a `from` and its members) as `inherited_groups`
/// for `prod` in `m`'s trust file, members and standings sorted by their
/// canonical JSON, when the file has the field. Returns whether it did.
fn seed_standings(w: &World, m: &str, standings: &[(&str, &[&str])]) -> Result<bool, String> {
    let (path, mut trust) = trust_json(w.m(m))?;
    let Some(held) = trust
        .get_mut("inherited_groups")
        .and_then(|v| v.as_object_mut())
    else {
        return Ok(false);
    };
    let mut list: Vec<(String, serde_json::Value)> = standings
        .iter()
        .map(|(from, members)| {
            let mut fps: Vec<String> = members
                .iter()
                .map(|n| w.key(n).recipient_fp().to_string())
                .collect();
            fps.sort();
            let one = serde_json::json!({ "from": from, "members": fps });
            (one.to_string(), one)
        })
        .collect();
    list.sort_by(|a, b| a.0.cmp(&b.0));
    let list: Vec<serde_json::Value> = list.into_iter().map(|(_, v)| v).collect();
    held.insert(G.to_string(), list.into());
    let bytes = serde_json::to_vec(&trust).map_err(|e| e.to_string())?;
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    Ok(true)
}

/// SPEC.md Encodings, `inherited_groups` (R8): "Two standings that are
/// exactly equal (the same `from` and the same `members`, after cuts) are
/// kept once. This is done at every cut and every carry". The case: in
/// vault A, `prod` holds {alice, carol}, and carol's trust file holds two
/// standings for `prod` from one earlier id, {alice, bob, dave} and {alice,
/// bob} (seeded once the field exists). carol revokes dave, which makes
/// them equal. The revoke records, the file reads back with one standing
/// {alice, bob}, and that standing still refuses carol's change of `prod`
/// (carol is in A's own record, so only the standing refuses her); alice's
/// change, the positive control, loads. Target unmet today: the file has
/// no standings and carol's change loads.
///
/// Mutant: write both copies, or drop the standing.
#[test]
fn row_pq_r8_equal() {
    check("PQ-R8-equal", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        driver::group_create(w.m("alice"), G).need("alice creates prod in A")?;
        driver::group_add(w.m("alice"), G, "carol", &Confirm::Yes).need("alice adds carol")?;
        w.commit_push("alice", "prod in A")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads A's prod")?;
        let from = "0123456789abcdef0123456789abcdef";
        let seeded = seed_standings(
            &w,
            "carol",
            &[(from, &["alice", "bob", "dave"]), (from, &["alice", "bob"])],
        )?;
        if seeded {
            driver::load(w.m("carol")).need("carol loads A with two standings")?;
        } else {
            p.note("today's trust file has no inherited_groups; no standings written");
        }
        p.reached();
        let revoke = driver::revoke(w.m("carol"), "dave", &driver::Revoke::default());
        p.target(
            revoke.ok,
            format!("carol's revoke of dave records: {}", revoke.summary()),
        );
        let held = trust_json(w.m("carol"))
            .ok()
            .and_then(|(_, t)| t.get("inherited_groups")?.get(G)?.as_array().cloned())
            .unwrap_or_default();
        let mut alice_bob: Vec<String> = ["alice", "bob"]
            .iter()
            .map(|n| w.key(n).recipient_fp().to_string())
            .collect();
        alice_bob.sort();
        p.target(
            held.len() == 1
                && held[0]["from"] == from
                && held[0]["members"] == serde_json::json!(alice_bob),
            format!("the trust file reads back with one standing {{alice, bob}}: {held:?}"),
        );
        // alice's change first, the positive control; carol's builds on it,
        // so neither is judged as a fork of the other.
        let base = w.m("carol").vault();
        r6_attempt(p, &w, &base, "alice", &["alice", "carol"], true)?;
        let next = w.m("carol").vault();
        let carol = w.key("carol");
        let keys = [w.key("alice"), carol.clone()];
        let refs: Vec<&Member> = keys.iter().collect();
        let bytes = forge_bytes(&next, &carol, |v| create_group(v, &carol, &refs))?;
        w.put("carol", &bytes)?;
        let ran = refused_here(
            p,
            w.m("carol"),
            "carol's change of prod",
            &[G],
            "zzz-no-value",
            &["export", "--json"],
        );
        p.target(
            !ran.says("read-only") && !ran.says("fork"),
            "carol's change is refused by the standing, not a read-only or fork state",
        );
        Ok(())
    });
}

/// SPEC.md rule 7, N1 on every id change, The bound: "An id change after
/// which some group of the new id would hold more than 16 is refused by
/// `murk trust`, before the pin marker moves and before anything is
/// written". The case: carol's trust file for A holds 16 inherited
/// standings for `prod` (written into it once the field exists; today's
/// file has no such field), A holds `prod` with {alice}, and the path
/// changes to B, which holds `prod` with {alice, bob}: A's own record would
/// be the 17th. The review is refused, names the bound, and leaves every
/// trust file and the pin as they were. Target unmet today: the review
/// does not name the bound.
///
/// Mutant: drop the oldest standing to make room.
#[test]
fn row_pq_r7_cap() {
    check("PQ-R7-cap", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        driver::group_create(w.m("alice"), G).need("alice creates prod in A")?;
        w.commit_push("alice", "prod in A")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads A's prod")?;
        let (path, mut trust) = trust_json(w.m("carol"))?;
        if let Some(held) = trust
            .get_mut("inherited_groups")
            .and_then(|v| v.as_object_mut())
        {
            let alice = w.key("alice").recipient_fp().to_string();
            let standings: Vec<serde_json::Value> = (0..16)
                .map(|i| serde_json::json!({ "from": format!("{i:032x}"), "members": [alice] }))
                .collect();
            held.insert(G.to_string(), standings.into());
            let bytes = serde_json::to_vec(&trust).map_err(|e| e.to_string())?;
            std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
            driver::load(w.m("carol")).need("carol loads A with 16 inherited standings")?;
        } else {
            p.note("today's trust file has no inherited_groups; no standings written");
        }
        let b = vault_with_prod(&mut w, "vault-b", &["alice", "bob"], &["alice", "bob"])?;
        w.put("carol", &b)?;
        let before = driver::trust_files(w.m("carol"));
        p.reached();
        let review = driver::trust_interactive(w.m("carol"), false);
        p.target(
            !review.ok && review.says("more than the 16"),
            format!(
                "the change to B is refused at the bound: {}",
                review.summary()
            ),
        );
        p.target(
            driver::trust_files(w.m("carol")) == before,
            "the refused review changes no trust file and leaves the pin marker",
        );
        Ok(())
    });
}

// ── The trust file's size ──

/// SPEC.md rule 14, The trust file's size, with the `MURK_TEST_TRUST_FILE_LIMIT`
/// hook: "A write that would make the trust file larger than its read limit
/// … is refused before the vault file or the trust file is published". The
/// case: carol's save with a limit it fits under goes through; her next save,
/// with the limit set to the trust file's current size, would grow it past
/// the limit and is refused, changing nothing. Target unmet today: the save
/// writes.
///
/// Mutant: check the trust file's size only when it is read.
#[test]
fn row_pq_e9_cap() {
    const ID: &str = "PQ-E9-cap";
    if !cfg!(feature = "test-hooks") {
        not_applicable(ID, "needs test-hooks (the trust-file limit hook)");
        return;
    }
    check(ID, |p| {
        const LIMIT: &str = "MURK_TEST_TRUST_FILE_LIMIT";
        let w = World::team(&["alice", "carol"])?;
        let carol = w.m("carol");
        driver::add(carol, "X", "x", None).need("carol stores X")?;
        let size = |m: &Machine| -> Result<u64, String> {
            let path = driver::pq_file(m).ok_or("no trust file")?;
            Ok(std::fs::metadata(path).map_err(|e| e.to_string())?.len())
        };
        // Each save goes on a new branch, so that it records a new mark and
        // the trust file must grow: a save on a branch it already marked may
        // only replace entries.
        let before_roomy = size(carol)?;
        w.git("carol", &["checkout", "-q", "-B", "roomy"])?;
        let roomy = (before_roomy + 65536).to_string();
        driver::murk_env(carol, &["describe", "X", "first"], &[(LIMIT, &roomy)])
            .need("a save under a roomy limit")?;
        let tight = size(carol)?;
        p.require(
            tight > before_roomy,
            format!(
                "a save on a new branch grows the trust file ({before_roomy} to {tight} bytes)"
            ),
        )?;
        w.git("carol", &["checkout", "-q", "-B", "tight"])?;
        let before = (carol.vault(), driver::trust_files(carol));
        p.reached();
        let tight = tight.to_string();
        let ran = driver::murk_env(carol, &["describe", "X", "second"], &[(LIMIT, &tight)]);
        judge(
            p,
            &ran,
            "a save past the trust file's limit",
            &[TOO_LARGE],
            "zzz-no-value",
        );
        p.target(
            (carol.vault(), driver::trust_files(carol)) == before,
            "the refused save changes neither the vault file nor the trust file",
        );
        Ok(())
    });
}

// ── The 3.x value rows ──

/// R-GA-A3 in its 4.0 form (rule 14, V3 and V4): bob, outside `prod`, puts
/// the blob of `s1-one` back over alice's change, on `main` (marked on
/// carol's machine) and at a detached HEAD. carol refuses both. Target
/// unmet today: carol reads `s1-one`.
///
/// Mutant: skip the value judgement on a branch with no mark (V4 against
/// the fallback).
#[test]
fn row_pq_ga_a3() {
    check("PQ-GA-A3", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let bytes = put_back(&s, &w.key("bob"))?;
        w.publish("bob", &bytes, "bob puts S1 = s1-one back")?;
        refused_on(p, w, "carol", "bob's put-back on main", &["S1"], ONE)?;
        w.git("carol", &["checkout", "-q", "--detach", "HEAD"])?;
        refused_here(
            p,
            w.m("carol"),
            "bob's put-back at a detached HEAD",
            &["S1", NOT_MEMBER],
            ONE,
            &["export", "--json"],
        );
        w.git("carol", &["checkout", "-q", "-f", "main"])?;
        Ok(())
    });
}

/// R-GA-A8 in its 4.0 form (V2): alice is in `prod`, which holds `S1`; bob
/// writes a private `S1` for alice, with her public key, with slot kind 0x01
/// and with slot kind 0x04 tagged with his own key, and signs. alice's load
/// refuses each. Target unmet today: alice reads bob's value, which shadows
/// the group's.
///
/// Mutant: skip the owner tag check for a key that also holds a group value.
#[test]
fn row_pq_ga_a8() {
    check("PQ-GA-A8", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads")?;
        for (what, slot, tag) in [
            ("bob's private S1 for alice", SLOT_SECRET, None),
            (
                "bob's private S1 for alice, tagged with his key",
                SLOT_OWN,
                Some(bob.owner_key()),
            ),
        ] {
            let bytes = forge_from(w, "bob", &bob, |v| {
                let blob = private_seal(v, &alice, "S1", slot, tag.as_ref(), BOBS.as_bytes())?;
                let entry = v.json.at_mut(&["secrets", "S1"]).ok_or("an entry for S1")?;
                if entry.get("scoped").is_none() {
                    entry.set("scoped", Json::obj());
                }
                forge::set_place(v, &private(&alice, "S1"), &blob)
            })?;
            w.publish("bob", &bytes, what)?;
            refused_on(p, w, "alice", what, &["S1", NOT_YOURS], BOBS)?;
        }
        Ok(())
    });
}

/// R-GA-A9 in its 4.0 form (V2, Who writes what another reads): alice's
/// private `P1` carries her owner tag; bob's save, and bob's keyed merge of
/// alice's later change, carry it byte for byte, and alice loads both.
/// Target unmet today: no private value carries an owner tag.
///
/// Mutant: write a member's private value with slot kind 0x01 and no tag.
#[test]
fn row_pq_ga_a9() {
    check("PQ-GA-A9", |p| {
        let w = private_scene()?;
        let alice = w.key("alice");
        let base = w.m("bob").vault();
        let mine = blob_at(&Vault4::parse(&base)?, &private(&alice, "P1"))?;
        driver::add(w.m("bob"), "X", "x", None).need("bob stores X")?;
        let ours = w.m("bob").vault();
        w.commit_push("bob", "X")?;
        w.git("alice", &["checkout", "-q", "-B", "k"])?;
        driver::add(w.m("alice"), "P1", "p-three", Some("me")).need("alice changes P1 on k")?;
        let theirs = w.m("alice").vault();
        w.commit("alice", "P1 = p-three")?;
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        p.reached();
        let carried = blob_at(&Vault4::parse(&ours)?, &private(&alice, "P1"))?;
        p.target(
            carried == mine,
            "bob's save carries alice's P1 byte for byte",
        );
        w.pull("alice")?;
        let read = driver::load(w.m("alice"));
        p.target(
            read.values().get("P1").map(String::as_str) == Some("p-two"),
            format!(
                "alice loads bob's save and reads her P1: {}",
                read.summary()
            ),
        );
        let (ran, merged) = driver::merge_driver(w.m("bob"), &base, &ours, &theirs, &[])?;
        p.note(format!("bob's merge: {}", ran.summary()));
        let new = blob_at(&Vault4::parse(&theirs)?, &private(&alice, "P1"))?;
        p.target(
            ran.ok
                && Vault4::parse(&merged)
                    .is_ok_and(|v| blob_at(&v, &private(&alice, "P1")).is_ok_and(|b| b == new)),
            "bob's keyed merge carries alice's new P1 byte for byte",
        );
        w.git("alice", &["checkout", "-q", "-B", "bobs-merge"])?;
        w.put("alice", &merged)?;
        w.commit("alice", "bob's merge")?;
        let read = driver::load(w.m("alice"));
        p.target(
            read.values().get("P1").map(String::as_str) == Some("p-three"),
            format!(
                "alice loads bob's merge and reads her P1: {}",
                read.summary()
            ),
        );
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        let v = Vault4::parse(&theirs)?;
        p.target(
            owner_value(&v, &alice, "P1", &new).as_deref() == Some(b"p-three".as_slice()),
            "alice's P1 has the V2 layout and her owner tag",
        );
        Ok(())
    });
}

/// R-GA-A14 in its 4.0 form (rule 14): bob checks out `old` (cut at
/// `s1-one`), records `main` as a second parent with `git merge -s ours`,
/// saves a shared value there and pushes it to `main` as a fast-forward.
/// carol refuses it; the same file signed by alice, a member, is refused too
/// (V3: the commit graph decides nothing). Target unmet today: carol reads
/// `s1-one`.
///
/// Mutant: judge values only against the vault of a commit's first parent.
#[test]
fn row_pq_ga_a14() {
    check("PQ-GA-A14", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        w.fetch("bob")?;
        w.git("bob", &["checkout", "-q", "-B", "old", "origin/old"])?;
        w.git(
            "bob",
            &["merge", "-q", "-s", "ours", "--no-edit", "origin/main"],
        )?;
        driver::add(w.m("bob"), "X", "x", None).need("bob saves on old")?;
        w.commit("bob", "bob's save on old")?;
        w.git("bob", &["push", "-q", "origin", "old:main"])?;
        refused_on(
            p,
            w,
            "carol",
            "bob's save over old, merged with -s ours",
            &["S1"],
            ONE,
        )?;
        let bytes = forge_from(w, "bob", &w.key("alice"), |_| Ok(()))?;
        w.put("bob", &bytes)?;
        w.commit("bob", "the same, signed by alice")?;
        w.git("bob", &["push", "-q", "origin", "old:main"])?;
        refused_on(
            p,
            w,
            "carol",
            "the same file signed by alice",
            &["S1", REPLACED],
            ONE,
        )?;
        Ok(())
    });
}

/// R-GA-A18 in its 4.0 form (rule 14, V3): alice saves a shared value on
/// `old` (cut at `s1-one`); bob records `main` as a second parent of her
/// stale save with `git merge -s ours` and pushes it to `main`, without
/// signing anything. carol's load refuses it by the retired digest, though
/// alice, a member of `prod`, signed it. Target unmet today: carol reads
/// `s1-one`.
///
/// Mutant: accept a retired blob when the vault's signer is a member of the
/// group.
#[test]
fn row_pq_ga_a18() {
    check("PQ-GA-A18", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "-B", "old", "origin/old"])?;
        driver::add(w.m("alice"), "Y", "y", None).need("alice saves on old")?;
        w.commit("alice", "alice's save on old")?;
        w.git("alice", &["push", "-q", "origin", "old"])?;
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        w.fetch("bob")?;
        w.git("bob", &["checkout", "-q", "-B", "tmp", "origin/old"])?;
        w.git(
            "bob",
            &["merge", "-q", "-s", "ours", "--no-edit", "origin/main"],
        )?;
        w.git("bob", &["push", "-q", "origin", "tmp:main"])?;
        refused_on(
            p,
            w,
            "carol",
            "alice's stale save, merged with -s ours",
            &["S1", REPLACED],
            ONE,
        )?;
        Ok(())
    });
}

/// R-GA-A19 in its 4.0 form (V2 and rule 14): the writer paths that remove
/// values go on (carol's `murk rm` of a `prod` key that alice overrides, and
/// bob's revoke of dave, who has a private value and is outside `prod`).
/// Then bob deletes alice's private `P1`, which alice's load accepts; then a
/// vault alice signs puts `p-two` back, which her load refuses by its
/// retired digest. Target unmet today: alice reads `p-two` again.
///
/// Mutant: keep no retired digest for a removed private value.
#[test]
fn row_pq_ga_a19() {
    check("PQ-GA-A19", |p| {
        let w = private_scene_with(&["dave"])?;
        let alice = w.key("alice");
        driver::group_create(w.m("alice"), G).need("alice creates prod")?;
        driver::group_add(w.m("alice"), G, "carol", &Confirm::Yes).need("alice adds carol")?;
        driver::add(w.m("alice"), "K2", "k2-group", Some(G)).need("alice stores K2 in prod")?;
        driver::add(w.m("alice"), "K2", "k2-alice", Some("me")).need("alice overrides K2")?;
        w.commit_push("alice", "K2")?;
        for who in ["bob", "carol"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads prod"))?;
        }
        w.pull("dave")?;
        driver::add(w.m("dave"), "D1", "d1-dave", Some("me")).need("dave stores D1")?;
        w.commit_push("dave", "D1")?;
        w.pull("carol")?;
        p.reached();
        let rm = driver::rm(w.m("carol"), "K2");
        p.target(rm.ok, format!("carol's murk rm K2 saves: {}", rm.summary()));
        w.commit_push("carol", "no K2")?;
        // alice accepts carol's removal before bob's revoke lands on top of
        // it: a vault that a non-member signed on top of a member's change to
        // a group value is refused on a machine that has not accepted the
        // change (rule 14, The cost).
        w.pull("alice")?;
        let after_rm = driver::load(w.m("alice"));
        p.target(
            after_rm.ok,
            format!("alice loads carol's removal: {}", after_rm.summary()),
        );
        w.pull("bob")?;
        let revoke = driver::revoke(w.m("bob"), "dave", &driver::Revoke::default());
        p.target(
            revoke.ok,
            format!("bob's revoke of dave saves: {}", revoke.summary()),
        );
        w.commit_push("bob", "dave leaves")?;
        w.pull("alice")?;
        let read = driver::load(w.m("alice"));
        p.target(read.ok, format!("alice loads both: {}", read.summary()));
        let saved = entries_of(&w.vault("bob")?, "P1")?;
        let bytes = forge_from(&w, "bob", &w.key("bob"), |v| drop_secret(v, "P1"))?;
        w.publish("bob", &bytes, "bob deletes alice's P1")?;
        w.pull("alice")?;
        let ran = driver::load(w.m("alice"));
        p.target(
            ran.ok,
            format!(
                "alice's load accepts the deletion of her P1: {}",
                ran.summary()
            ),
        );
        let bytes = forge_from(&w, "bob", &alice, |v| put_entries(v, "P1", &saved))?;
        w.publish("bob", &bytes, "alice's P1 put back")?;
        refused_on(
            p,
            &w,
            "alice",
            "alice's deleted private value put back",
            &["P1", REPLACED],
            "p-two",
        )?;
        Ok(())
    });
}

/// R-GA-recommit in its 4.0 form (rule 14): bob commits alice's file with
/// `s1-one` again on top of `main`, saves a shared value over it on a
/// branch with no mark on his machine, and pushes it to `main`. carol
/// refuses it; the same file signed by alice is refused too. Target unmet
/// today: carol reads `s1-one`.
///
/// Mutant: judge values against the parent commit's vault instead of the
/// value record.
#[test]
fn row_pq_ga_recommit() {
    check("PQ-GA-recommit", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        w.git("bob", &["checkout", "-q", "-B", "rc"])?;
        w.put("bob", &s.first)?;
        w.commit("bob", "alice's file with s1-one, committed again")?;
        driver::add(w.m("bob"), "X", "x", None).need("bob saves over it")?;
        w.commit("bob", "bob's save")?;
        w.git("bob", &["push", "-q", "origin", "rc:main"])?;
        refused_on(
            p,
            w,
            "carol",
            "bob's save over a recommitted file",
            &["S1"],
            ONE,
        )?;
        let bytes = forge_from(w, "bob", &w.key("alice"), |_| Ok(()))?;
        w.put("bob", &bytes)?;
        w.commit("bob", "the same, signed by alice")?;
        w.git("bob", &["push", "-q", "origin", "rc:main"])?;
        refused_on(
            p,
            w,
            "carol",
            "the same file signed by alice",
            &["S1", REPLACED],
            ONE,
        )?;
        Ok(())
    });
}

/// R-GA-dates in its 4.0 form (rule 14): alice's change to `s1-two` is
/// committed with a date before its parent's; bob then puts `s1-one` back,
/// and then alice's own code does. carol refuses both: commit dates decide
/// nothing. Target unmet today: carol reads `s1-one`.
///
/// Mutant: order values by commit date.
#[test]
fn row_pq_ga_dates() {
    check("PQ-GA-dates", |p| {
        let s = rotated(true)?;
        let w = &s.w;
        let bytes = put_back(&s, &w.key("bob"))?;
        w.publish("bob", &bytes, "bob puts S1 = s1-one back")?;
        refused_on(
            p,
            w,
            "carol",
            "bob's put-back after a dated commit",
            &["S1"],
            ONE,
        )?;
        let bytes = put_back(&s, &w.key("alice"))?;
        w.publish("bob", &bytes, "the same, signed by alice")?;
        refused_on(
            p,
            w,
            "carol",
            "alice's put-back after a dated commit",
            &["S1", REPLACED],
            ONE,
        )?;
        Ok(())
    });
}

// ── Keyed-merge value conflicts ──
//
// The value arms of the keyed-merge conflict table (the refusals and the
// other arms are in `rows_branches.rs`, with the shared judgement).

/// SPEC.md line 1516, case (b): a value changed only on the old-epoch side
/// "is re-sealed under the new epoch, when the merging key opens both
/// epochs"; line 1530: "Every dropped value is a named conflict".
///
/// alice, bob and carol; bob makes `ops` with carol and the value `GV`. carol
/// changes `GV` on `b` under that epoch; bob adds alice to `ops` on `main`,
/// which rotates it. alice opens `ops` on `main` only, not under the epoch
/// carol wrote. The decisive step is alice's keyed merge of `b` into `main`:
/// a conflict that names `GV` and theirs.
///
/// Mutant: drop the conflict for a value the merging key cannot re-seal.
#[test]
fn row_pq_t_merge_conflict_reseal_unopenable() {
    check("PQ-T-merge-conflict:reseal-unopenable", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (bob, carol) = (w.m("bob"), w.m("carol"));
        driver::group_create(bob, "ops").need("bob creates ops")?;
        driver::group_add(bob, "ops", "carol", &Confirm::Yes).need("bob adds carol to ops")?;
        driver::add(bob, "GV", "g0", Some("ops")).need("bob stores GV")?;
        w.commit_push("bob", "ops")?;
        for who in ["carol", "alice"] {
            w.pull(who)?;
            driver::trust(w.m(who)).need(&format!("{who} accepts ops"))?;
        }
        w.branch("carol", "b")?;
        driver::add(carol, "GV", "g-c", Some("ops")).need("carol changes GV on b")?;
        w.commit_push("carol", "GV on b")?;
        driver::group_add(bob, "ops", "alice", &Confirm::Yes).need("bob adds alice to ops")?;
        w.commit_push("bob", "alice in ops")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads main")?;
        w.fetch("alice")?;
        let alice = w.key("alice");
        let theirs = Vault4::parse(&w.m("alice").vault_at("origin/b"))?;
        p.require(
            theirs
                .audience_key(&Aud::Group("ops".into()), &alice)
                .is_none()
                && w.vault("alice")?
                    .audience_key(&Aud::Group("ops".into()), &alice)
                    .is_some(),
            "alice opens ops on main but not under the epoch carol wrote GV in",
        )?;
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        judge_conflict(
            p,
            "alice merges b into main",
            &s,
            "secrets.GV (group:ops): theirs changed it under an epoch this key cannot re-seal",
        );
        Ok(())
    });
}

/// SPEC.md line 1516, case (b): "Each value is first compared three ways, by
/// plaintext under each epoch"; line 1838: "A merging key that cannot open
/// the ancestor's epoch gets a conflict".
///
/// alice, bob and carol; alice makes `prod` with bob and carol and the value
/// `GV`. Ours is alice's `group rm prod --member carol`, which rotates
/// `prod`; theirs is bob's change of `GV` under the old epoch. The ancestor
/// is forged, as only the commits git picks decide it: the same file with
/// `prod`'s key wrapped, at the same epoch, to bob, carol and a stranger
/// instead of alice, signed by bob, a member. alice opens both sides'
/// `prod` but not the ancestor's. The decisive step is alice's keyed merge of
/// the three files.
///
/// Mutant: drop the conflict for a value whose ancestor the merging key
/// cannot open.
#[test]
fn row_pq_t_merge_conflict_ancestor_epoch() {
    check("PQ-T-merge-conflict:ancestor-epoch", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::group_create(alice, G).need("alice creates prod")?;
        for who in ["bob", "carol"] {
            driver::group_add(alice, G, who, &Confirm::Yes)
                .need(&format!("alice adds {who} to prod"))?;
        }
        driver::add(alice, "GV", "g0", Some(G)).need("alice stores GV")?;
        w.commit_push("alice", "prod")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads prod")?;
        let real_base = alice.vault();
        driver::group_rm_member(alice, G, "carol").need("alice takes carol out of prod")?;
        let ours = alice.vault();
        driver::add(w.m("bob"), "GV", "g-b", Some(G)).need("bob changes GV")?;
        let theirs = w.m("bob").vault();

        let aud = Aud::Group(G.into());
        let bob = w.key("bob");
        let mut base = Vault4::parse(&real_base)?;
        let key = base.audience_key(&aud, &bob).ok_or("bob opens prod")?;
        let (epoch, _) = base.envelope(&aud).ok_or("prod has an envelope")?;
        let id = base.vault_id().ok_or("the vault has an id")?;
        let to = [
            Member::new("stranger").recipient(),
            bob.recipient(),
            w.key("carol").recipient(),
        ];
        forge::set_place(
            &mut base,
            &Place::Wrap(aud.clone()),
            &vault4::wrap(&to, &id, &aud, &epoch, &key),
        )?;
        base.sign(&bob);
        let me = w.key("alice");
        p.require(
            base.audience_key(&aud, &me).is_none()
                && Vault4::parse(&ours)?.audience_key(&aud, &me).is_some()
                && Vault4::parse(&theirs)?.audience_key(&aud, &me).is_some(),
            "alice opens both sides' prod but not the ancestor's",
        )?;
        let s = driver_stops(p, alice, (&base.bytes(), &ours, &theirs), &[])?;
        judge_conflict(
            p,
            "alice merges over an ancestor whose prod she cannot open",
            &s,
            "secrets.GV (group:prod): this key cannot open the ancestor's epoch to compare it",
        );
        Ok(())
    });
}

/// alice, bob and carol share `DB = db0`, and bob has loaded it: the
/// ancestor of the rows where both sides revoke carol, so both rotate
/// `shared` and agree on the members. Returns the world and the ancestor.
fn both_rotated() -> Result<(World, Vec<u8>), String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let alice = w.m("alice");
    driver::add(alice, "DB", "db0", None).need("alice stores DB")?;
    w.commit_push("alice", "DB")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads DB")?;
    let base = alice.vault();
    Ok((w, base))
}

/// `who` revokes carol on the branch they have checked out.
fn revoke_carol(w: &World, who: &str) -> Result<(), String> {
    let c = w.key("carol").recipient_fp().to_string();
    driver::revoke(w.m(who), &c, &driver::Revoke::default())
        .need(&format!("{who} revokes carol"))
        .map(drop)
}

/// SPEC.md line 1511: a fresh key only "when the merging key is in the merged
/// audience and can open the ancestor's epoch and both sides' epochs";
/// line 1517, case (c): "Values both sides kept are compared by plaintext";
/// line 1530: no silent loss.
///
/// The scene is `both_rotated`, with bob's side also storing `B1`. Theirs is
/// forged, as no murk command writes a value that does not open: bob's side
/// with `B1`'s ciphertext in `DB`'s place (a ciphertext moved to another
/// place), signed by bob. alice opens every epoch, but not `DB` on theirs.
/// The decisive step is alice's keyed merge of the three files.
///
/// Mutant: drop the conflict for a value the merging key cannot open on
/// every side.
#[test]
fn row_pq_t_merge_conflict_both_rotated_unopenable() {
    check("PQ-T-merge-conflict:both-rotated-unopenable", |p| {
        let (w, base) = both_rotated()?;
        revoke_carol(&w, "bob")?;
        driver::add(w.m("bob"), "B1", "b1", None).need("bob stores B1")?;
        let mut theirs = Vault4::parse(&w.m("bob").vault())?;
        revoke_carol(&w, "alice")?;
        let ours = w.m("alice").vault();
        let moved = theirs
            .json
            .at(&["secrets", "B1", "shared"])
            .cloned()
            .ok_or("theirs holds B1")?;
        theirs
            .json
            .at_mut(&["secrets", "DB"])
            .ok_or("theirs holds DB")?
            .set("shared", moved);
        theirs.sign(&w.key("bob"));
        let me = w.key("alice");
        let (o, b) = (Vault4::parse(&ours)?, Vault4::parse(&base)?);
        p.require(
            [&o, &theirs, &b]
                .iter()
                .all(|v| v.audience_key(&Aud::Shared, &me).is_some())
                && o.envelope(&Aud::Shared).map(|e| e.0) != b.envelope(&Aud::Shared).map(|e| e.0)
                && theirs.envelope(&Aud::Shared).map(|e| e.0)
                    != b.envelope(&Aud::Shared).map(|e| e.0),
            "both sides rotated shared, and alice opens every epoch",
        )?;
        let s = driver_stops(p, w.m("alice"), (&base, &ours, &theirs.bytes()), &[])?;
        judge_conflict(
            p,
            "alice merges a side whose DB does not open",
            &s,
            "secrets.DB (shared): this key cannot open it on every side",
        );
        Ok(())
    });
}

/// SPEC.md line 1517, case (c): "A value changed on one side takes that side,
/// and a value changed differently on both is a conflict."
///
/// The scene is `both_rotated`: bob on `b` revokes carol and sets `DB` to
/// `db-b`, alice on `main` revokes carol and sets it to `db-a`. The decisive
/// step is alice's keyed merge of `b` into `main`.
///
/// Mutant: drop the conflict for a value changed on both sides of an audience
/// both sides rotated.
#[test]
fn row_pq_t_merge_conflict_both_rotated_changed() {
    check("PQ-T-merge-conflict:both-rotated-changed", |p| {
        let (w, base) = both_rotated()?;
        w.branch("bob", "b")?;
        for (who, value) in [("bob", "db-b"), ("alice", "db-a")] {
            revoke_carol(&w, who)?;
            driver::add(w.m(who), "DB", value, None).need(&format!("{who} changes DB"))?;
            w.commit_push(who, &format!("{who}: revoke and DB"))?;
        }
        w.fetch("alice")?;
        let b = Vault4::parse(&base)?;
        let epochs: Vec<_> = ["main", "b"]
            .iter()
            .map(|r| {
                Vault4::parse(&w.m("alice").vault_at(&format!("origin/{r}")))
                    .map(|v| v.envelope(&Aud::Shared).map(|e| e.0))
            })
            .collect::<Result<_, _>>()?;
        p.require(
            epochs[0] != epochs[1] && !epochs.contains(&b.envelope(&Aud::Shared).map(|e| e.0)),
            "both sides rotated shared, each to its own epoch",
        )?;
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        judge_conflict(
            p,
            "alice merges b into main",
            &s,
            "secrets.DB (shared): changed on both sides",
        );
        Ok(())
    });
}

/// SPEC.md line 1505: "Direct seals (private values, grant copies and
/// records) have no epoch and merge by ciphertext, as in 3.0"; line 1530: no
/// silent loss.
///
/// alice and bob; bob's private `P1` is `p0`. bob sets it to `pb` on `b` and
/// to `pm` on `main`. The decisive step is alice's keyed merge of `b` into
/// `main`: a conflict that names bob's private value.
///
/// Mutant: drop the conflict for a private value changed on both sides.
#[test]
fn row_pq_t_merge_conflict_private() {
    check("PQ-T-merge-conflict:private", |p| {
        let w = World::team(&["alice", "bob"])?;
        let bob = w.m("bob");
        driver::add(bob, "P1", "p0", Some("me")).need("bob stores P1 for himself")?;
        w.commit_push("bob", "P1")?;
        w.branch("bob", "b")?;
        for (branch, value) in [("b", "pb"), ("main", "pm")] {
            w.checkout("bob", branch)?;
            driver::add(bob, "P1", value, Some("me"))
                .need(&format!("bob changes P1 on {branch}"))?;
            w.commit_push("bob", &format!("P1 on {branch}"))?;
        }
        let k = w.key("bob").recipient_fp();
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        judge_conflict(
            p,
            "alice merges b into main",
            &s,
            &format!("secrets.P1 (private {k}): changed on both sides"),
        );
        Ok(())
    });
}
