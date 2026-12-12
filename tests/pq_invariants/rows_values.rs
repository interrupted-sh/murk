// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of the value protections of a 4.0 vault: SPEC.md, Value encryption
//! (V1, the write number; V2, the owner tag), Trust in a 4.0 vault rule 10
//! (V7, a replaced epoch makes no change) and rule 14 (V3 to V6, values this
//! machine accepted), and the 4.0 forms of the 3.x value rows (R-GA-A3, A8,
//! A9, A14, A18, A19, recommit, dates, bound).
//!
//! None of it is built yet, so every row here is pending and reports
//! "target unmet" on today's murk: each reaches its decisive step (the load,
//! merge or review of the changed vault, after a control in which the same
//! machine loads the vault before the change) and checks the target.
//!
//! The scenes: `alice` and `carol` are members of `prod`, `bob` is a member
//! of the vault outside it. `alice` stores `S1 = s1-one` in `prod`, then
//! changes it to `s1-two` under the same epoch; `carol` loads each. The
//! branch `old` is pushed while `S1` is still `s1-one`. A forgery is a vault
//! built from the current file with one edit, numbered one above it and
//! signed by a member's own key, as that member's own code would write it.

use std::path::PathBuf;

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};

use super::driver::{self, Confirm, Ran};
use super::forge;
use super::json::Json;
use super::keys::{self, Member};
use super::vault4::{self, Aud, FORMAT_DIRECT, FORMAT_SEALED, Place, SEAL_TAG, Slot, Vault4};
use super::world::World;
use crate::common::machines::git_in;
use crate::common::rows::{Probe, check};

const G: &str = "prod";
const ONE: &str = "s1-one";
const TWO: &str = "s1-two";
const BOBS: &str = "bob-wrote-this";

/// The slot kind of a member's own private value (V2).
const SLOT_OWN: u8 = 0x04;
/// The slot kind of a secret value.
const SLOT_SECRET: u8 = 0x01;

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

/// The write number of a sealed blob in the layout of V1: the 8 bytes after
/// the format byte and the epoch.
fn write_number(blob: &[u8]) -> Option<u64> {
    (blob.first() == Some(&FORMAT_SEALED)).then_some(())?;
    Some(u64::from_be_bytes(blob.get(17..25)?.try_into().ok()?))
}

/// The binding of SPEC.md (Value encryption, Encodings) with the write
/// number of V1, for a slot kind given as a byte.
fn binding_v1(
    format: u8,
    v: &Vault4,
    aud: &Aud,
    epoch: Option<&[u8; 16]>,
    written: u64,
    slot_kind: u8,
    name: &str,
) -> Result<Vec<u8>, String> {
    let id = v.vault_id().ok_or("the file has no vault id")?;
    let mut out = SEAL_TAG.as_bytes().to_vec();
    out.push(0);
    out.push(format);
    out.extend_from_slice(&id);
    out.extend(aud.encode());
    out.extend(keys::length_prefixed(epoch.map_or(&[][..], |e| &e[..])));
    out.extend_from_slice(&written.to_be_bytes());
    out.push(slot_kind);
    out.extend(keys::length_prefixed(name.as_bytes()));
    Ok(out)
}

/// A sealed blob in the layout of V1: format byte, epoch, write number,
/// nonce, AEAD output, the binding as associated data.
fn seal_v1(
    key: &[u8; 32],
    epoch: &[u8; 16],
    written: u64,
    binding: &[u8],
    value: &[u8],
) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(&vault4::aead_key(key).into());
    let nonce: [u8; 24] = rand::random();
    let ct = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: value,
                aad: binding,
            },
        )
        .expect("XChaCha20-Poly1305 seals a short value");
    let mut out = vec![FORMAT_SEALED];
    out.extend_from_slice(epoch);
    out.extend_from_slice(&written.to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend(ct);
    out
}

/// A direct seal to `owner` of `name` in the layout of V2: the binding with
/// `slot_kind`, then, when `tag_key` is given, the owner tag made with it,
/// then the value.
fn private_seal(
    v: &Vault4,
    owner: &Member,
    name: &str,
    written: u64,
    slot_kind: u8,
    tag_key: Option<&[u8; 32]>,
    value: &[u8],
) -> Result<Vec<u8>, String> {
    let aud = Aud::Private(owner.recipient_fp());
    let binding = binding_v1(FORMAT_DIRECT, v, &aud, None, written, slot_kind, name)?;
    let mut plain = binding.clone();
    if let Some(k) = tag_key {
        let mut tagged = binding.clone();
        tagged.extend_from_slice(value);
        plain.extend_from_slice(blake3::keyed_hash(k, &tagged).as_bytes());
    }
    plain.extend_from_slice(value);
    Ok(vault4::age_encrypt(
        std::slice::from_ref(&owner.recipient()),
        &plain,
    ))
}

/// The write number and value of `owner`'s private value of `name` in `blob`,
/// when it has the layout of V2 and its owner tag verifies under `owner`'s
/// key.
fn owner_value(v: &Vault4, owner: &Member, name: &str, blob: &[u8]) -> Option<(u64, Vec<u8>)> {
    let plain = vault4::age_decrypt(&owner.identity(), blob)?;
    let aud = Aud::Private(owner.recipient_fp());
    let head = binding_v1(FORMAT_DIRECT, v, &aud, None, 0, SLOT_OWN, name).ok()?;
    // The binding up to the write number is fixed; the write number follows.
    let fixed = head.len() - 8 - 1 - 8 - name.len();
    (plain.get(..fixed)? == &head[..fixed]).then_some(())?;
    let written = u64::from_be_bytes(plain.get(fixed..fixed + 8)?.try_into().ok()?);
    let binding = binding_v1(FORMAT_DIRECT, v, &aud, None, written, SLOT_OWN, name).ok()?;
    (plain.get(..binding.len())? == binding.as_slice()).then_some(())?;
    let tag = plain.get(binding.len()..binding.len() + 32)?;
    let value = plain.get(binding.len() + 32..)?.to_vec();
    let mut tagged = binding.clone();
    tagged.extend_from_slice(&value);
    (blake3::keyed_hash(&owner.owner_key(), &tagged).as_bytes() == tag).then_some((written, value))
}

/// `m`'s working file with `edit`, numbered one above it and signed by
/// `signer`'s own key.
fn forge_from(
    w: &World,
    m: &str,
    signer: &Member,
    edit: impl FnOnce(&mut Vault4) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let mut v = w.vault(m)?;
    if !v
        .bindings()
        .contains_key(&signer.recipient_fp().to_string())
    {
        return Err(format!("{m}'s file carries no entry for {}", signer.name));
    }
    edit(&mut v)?;
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
    v.sign(signer);
    Ok(v.bytes())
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

/// `m` pulls, and its keyed load of the changed vault is refused, says each
/// of `says`, prints no `hidden` and writes nothing: the decisive step.
fn refused_on(
    p: &mut Probe,
    w: &World,
    m: &str,
    what: &str,
    says: &[&str],
    hidden: &str,
) -> Result<Ran, String> {
    w.pull(m)?;
    let before = w.m(m).vault();
    let trust = driver::trust_files(w.m(m));
    p.reached();
    let ran = driver::load(w.m(m));
    judge(p, &ran, what, says, hidden);
    p.target(
        driver::trust_files(w.m(m)) == trust && w.m(m).vault() == before,
        format!("{what} writes nothing"),
    );
    Ok(ran)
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

/// The working tree of `m` committed with author and committer dates of 2001, earlier
/// than every commit before it, then pushed.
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

/// The rotation scene.
struct Scene {
    w: World,
    /// The blob of `S1 = s1-one`.
    one: Vec<u8>,
    /// alice's whole file with `S1 = s1-one`.
    first: Vec<u8>,
    /// The generation of that file, and of the file with `s1-two`.
    gen_one: u64,
    gen_two: u64,
}

/// alice, bob and carol; `prod` holds alice and carol; `S1` is `s1-one` and
/// then `s1-two` in `prod`, under one epoch; carol loads each, and bob loads
/// the last. `old` is pushed at `s1-one`. With `dated`, the change to
/// `s1-two` is committed with a date before its parent's.
fn rotated(dated: bool) -> Result<Scene, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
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
    let v2 = w.vault("alice")?;
    if v2.envelope(&Aud::Group(G.into())).map(|e| e.0)
        != v1.envelope(&Aud::Group(G.into())).map(|e| e.0)
    {
        return Err("a value change rotated prod".into());
    }
    reads(&w, "carol", "S1", TWO)?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads")?;
    Ok(Scene {
        gen_one: v1.generation(),
        gen_two: v2.generation(),
        w,
        one,
        first,
    })
}

/// bob's file with the earlier `S1` blob put back, signed by `signer`.
fn put_back(s: &Scene, signer: &Member) -> Result<Vec<u8>, String> {
    forge_from(&s.w, "bob", signer, |v| {
        forge::set_place(v, &grouped("S1"), &s.one)
    })
}

const OLDER: &str = "older than the value this machine accepted";
const NOT_MEMBER: &str = "not a member of";
const NOT_YOURS: &str = "not written with your key";

/// SPEC.md, Value encryption, V1: "Every sealed blob and every direct seal
/// carries a write number: the generation of the write that sealed it …
/// It is in the binding … A load refuses as tampering a value whose write
/// number is 0 or above the vault's generation". The case: alice's change
/// of `S1` at generation N; its blob carries N after the epoch. Then a vault
/// alice signs with that write number edited, and one with a blob she seals
/// under the `prod` key with a write number above the vault's generation:
/// carol's load refuses both. Target unmet today: no blob carries a write
/// number, and no refusal names one.
///
/// Mutant: leave the write number out of the binding, or skip the check of
/// a write number against the vault's generation.
#[test]
fn row_pq_v1_write_number() {
    check("PQ-V1-write-number", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let alice = w.key("alice");
        let v = w.vault("bob")?;
        let two = blob_at(&v, &grouped("S1"))?;
        p.reached();
        p.target(
            write_number(&two) == Some(s.gen_two),
            format!(
                "the blob of S1 carries the generation of its save ({}) as its write number, not {:?}",
                s.gen_two,
                write_number(&two)
            ),
        );
        let mut edited = two.clone();
        edited[17..25].copy_from_slice(&(s.gen_two - 1).to_be_bytes());
        let bytes = forge_from(w, "bob", &alice, |v| {
            forge::set_place(v, &grouped("S1"), &edited)
        })?;
        w.publish("bob", &bytes, "alice's file with an edited write number")?;
        refused_on(
            p,
            w,
            "carol",
            "a blob whose write number was edited",
            &["S1"],
            TWO,
        )?;
        let ahead = w.vault("bob")?.generation() + 1 + 5;
        let bytes = forge_from(w, "bob", &alice, |v| {
            let aud = Aud::Group(G.into());
            let key = v.audience_key(&aud, &alice).ok_or("alice opens prod")?;
            let (epoch, _) = v.envelope(&aud).ok_or("prod has an envelope")?;
            let binding = binding_v1(
                FORMAT_SEALED,
                v,
                &aud,
                Some(&epoch),
                ahead,
                SLOT_SECRET,
                "S1",
            )?;
            let blob = seal_v1(&key, &epoch, ahead, &binding, b"ahead");
            forge::set_place(v, &grouped("S1"), &blob)
        })?;
        w.publish("bob", &bytes, "a value written ahead of its vault")?;
        refused_on(
            p,
            w,
            "carol",
            "a value whose write number is above the vault's generation",
            &["S1", "says it was written at generation"],
            "ahead",
        )?;
        Ok(())
    });
}

/// SPEC.md, Value encryption, V2: "A direct seal in a member's `scoped`
/// slot with another slot kind than `0x04`, or with a tag that does not
/// verify, fails the owner's load … `murk trust` does not accept such a
/// vault … The owner's `murk add K --group me` is the one write that goes on
/// over this refusal". The case: alice's private value `P1`; bob, a member,
/// writes `P1` for alice with her public key three ways (the layout murk
/// reads today, the V2 layout with slot kind 0x01 and no tag, the V2 layout
/// with a tag made with bob's own key) and signs. alice's load refuses each;
/// carol's loads; `murk trust` refuses; alice's `murk add P1 --group me`
/// replaces it. This is wider than 3.x: `P1` holds no group value. Target
/// unmet today: alice reads bob's value.
///
/// Mutant: skip the owner tag check on the owner's load.
#[test]
fn row_pq_v2_private_owner() {
    check("PQ-V2-private-owner", |p| {
        let w = private_scene()?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let place = private(&alice, "P1");
        type Make = fn(&Vault4, &Member, &Member, u64) -> Result<Vec<u8>, String>;
        let forms: [(&str, Make); 3] = [
            ("a direct seal in today's layout", |v, alice, _, _| {
                let b = v
                    .binding_at(&private(alice, "P1"))
                    .ok_or("a binding for alice's P1")?;
                Ok(vault4::direct_seal(&alice.recipient(), &b, BOBS.as_bytes()))
            }),
            (
                "a direct seal with slot kind 0x01 and no tag",
                |v, alice, _, n| {
                    private_seal(v, alice, "P1", n, SLOT_SECRET, None, BOBS.as_bytes())
                },
            ),
            ("a direct seal tagged with bob's key", |v, alice, bob, n| {
                private_seal(
                    v,
                    alice,
                    "P1",
                    n,
                    SLOT_OWN,
                    Some(&bob.owner_key()),
                    BOBS.as_bytes(),
                )
            }),
        ];
        for (i, (what, make)) in forms.iter().enumerate() {
            let n = w.vault("bob")?.generation() + 1;
            let bytes = forge_from(&w, "bob", &bob, |v| {
                let blob = make(v, &alice, &bob, n)?;
                forge::set_place(v, &place, &blob)
            })?;
            w.publish("bob", &bytes, what)?;
            let says: &[&str] = if i == 0 { &["P1"] } else { &["P1", NOT_YOURS] };
            refused_on(
                p,
                &w,
                "alice",
                &format!("alice's load of {what}"),
                says,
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

/// alice, bob and carol; alice's private `P1` is `p-one`, then `p-two`;
/// alice loads each, and bob and carol pull and load the last.
fn private_scene() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), "P1", "p-one", Some("me")).need("alice stores P1 for herself")?;
    w.commit_push("alice", "P1 = p-one")?;
    reads(&w, "alice", "P1", "p-one")?;
    driver::add(w.m("alice"), "P1", "p-two", Some("me")).need("alice changes P1")?;
    w.commit_push("alice", "P1 = p-two")?;
    reads(&w, "alice", "P1", "p-two")?;
    for who in ["bob", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads"))?;
    }
    Ok(w)
}

/// The blob of alice's `P1` at the revision `rev` of `m`.
fn private_blob_at(w: &World, m: &str, rev: &str) -> Result<Vec<u8>, String> {
    let v = Vault4::parse(&w.m(m).vault_at(rev))?;
    blob_at(&v, &private(&w.key("alice"), "P1"))
}

/// SPEC.md rule 14, V3: "A load and a save on a branch with a mark … refuse
/// a vault in which a value they judge has a write number below the recorded
/// one for its name … whoever signed the vault". The case: after carol
/// loaded `S1 = s1-two`, a vault signed by alice, a member of `prod`, puts
/// the blob of `s1-one` back on `main`. Its signer is a member, so only the
/// write number refuses it. Target unmet today: carol reads `s1-one`.
///
/// Mutant: judge an earlier write number by the signer rule (V4) only.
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
            &["S1", OLDER],
            ONE,
        )?;
        Ok(())
    });
}

/// SPEC.md rule 14: "A name that a later recording at that mark no longer
/// holds stays as a gone entry … refuse a vault in which a value … has a
/// write number … at or below that of a gone entry". The case: alice stores
/// `S2` in `prod`, carol loads it, alice removes it, carol loads that; then
/// a vault alice signs puts `S2` back. Target unmet today: carol reads it.
///
/// Mutant: drop gone entries from the value record.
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
            &["S2", OLDER],
            "s2-old",
        )?;
        Ok(())
    });
}

/// SPEC.md rule 14, V3, for a private value: the loading key's own private
/// values are judged too ("your private value of K"). The case: alice's
/// `P1` was `p-one`, then `p-two`; bob puts the blob of `p-one` back, which
/// alice herself wrote, so its owner tag verifies. Target unmet today:
/// alice reads `p-one`.
///
/// Mutant: judge only group audiences in the value record.
#[test]
fn row_pq_v3_private() {
    check("PQ-V3-private", |p| {
        let w = private_scene()?;
        let one = private_blob_at(&w, "alice", "HEAD~1")?;
        let alice = w.key("alice");
        let bytes = forge_from(&w, "bob", &w.key("bob"), |v| {
            forge::set_place(v, &private(&alice, "P1"), &one)
        })?;
        w.publish("bob", &bytes, "alice's earlier P1 put back")?;
        refused_on(
            p,
            &w,
            "alice",
            "alice's earlier private value put back",
            &["P1", "your private value", OLDER],
            "p-one",
        )?;
        Ok(())
    });
}

/// SPEC.md rule 14, V4: "A value of group G that differs from the record …
/// is accepted only when the vault's signer is a member of G as recorded
/// here … A value that is gone is also accepted when G has no member who is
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

/// SPEC.md rule 14, V5: "A value of the result whose write number is below
/// the recorded one … is a conflict unless it is ours' own value". The case:
/// carol's keyed merge, on `main` at `s1-two`, of a theirs that bob signed
/// with the blob of `s1-one` put back. Target unmet today: the merge takes
/// theirs' `S1`.
///
/// Mutant: drop the value judgement from the keyed merge's result check.
#[test]
fn row_pq_v5_merge() {
    check("PQ-V5-merge", |p| {
        let s = rotated(false)?;
        let theirs = put_back(&s, &s.w.key("bob"))?;
        let ours = s.w.m("carol").vault();
        p.reached();
        let (ran, merged) = driver::merge_driver(s.w.m("carol"), &ours, &ours, &theirs, &[])?;
        p.note(format!("the merge: {}", ran.summary()));
        p.target(!ran.ok, "the merge is a conflict");
        p.target(
            ran.says("put back an earlier value"),
            "it names the put-back",
        );
        p.target(ran.says("S1"), "it names S1");
        p.target(merged == ours, "the working file stays ours");
        Ok(())
    });
}

/// SPEC.md rule 14, V6: "`murk trust` accepts a vault refused by V3 or V4
/// after it shows each changed name, its audience, the vault's write number
/// and the recorded one, and the signer, never a value". The case: bob's
/// put-back of `s1-one` on `main`; carol runs `murk trust`. Target unmet
/// today: nothing names the change.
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
        for s_ in [
            "S1".to_string(),
            format!("generation {}", s.gen_one),
            format!("generation {}", s.gen_two),
        ] {
            p.target(ran.says(&s_), format!("the review says {s_:?}"));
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
        driver::trust_re_add(w.m("carol"), "dave").need("carol re-adds dave")?;
    }
    driver::load(w.m("carol")).need("carol loads prod with dave again")?;
    let again = w.m("carol").vault();
    Ok((w, [with, without, again]))
}

/// SPEC.md rule 10, V7: "an input's change to G counts only when its epoch
/// of G is not one that this machine recorded as replaced … so its change
/// is a conflict, whoever signed it". The case: carol's keyed merge, on
/// `main` with dave back in `prod`, of theirs = alice's genuine revision
/// without dave, over the ancestor with him. That revision's epoch held
/// `main`'s mark on carol's machine and was replaced there. Target unmet
/// today: the merge credits alice and takes dave out of `prod` again.
///
/// Mutant: credit an input's group change whatever the `replaced` flag of
/// its epoch.
#[test]
fn row_pq_v7_replaced_epoch() {
    check("PQ-V7-replaced-epoch", |p| {
        let (w, [with, without, again]) = readd_scene()?;
        p.reached();
        let (ran, merged) = driver::merge_driver(w.m("carol"), &with, &again, &without, &[])?;
        p.note(format!("the merge: {}", ran.summary()));
        p.target(!ran.ok, "the merge is a conflict");
        p.target(
            ran.says("saw replaced"),
            "it says the epoch was seen replaced",
        );
        p.target(ran.says(G), "it names prod");
        p.target(merged == again, "the working file stays ours");
        Ok(())
    });
}

/// R-GA-A3 in its 4.0 form (rule 14, V3 and V4): bob, outside `prod`, puts
/// the blob of `s1-one` back over alice's change, on `main` (marked on
/// carol's machine) and at a detached HEAD. carol refuses both. Target
/// unmet today: carol reads `s1-one`.
///
/// Mutant: skip the value judgement on a branch with no mark (V4 against
/// `values`).
#[test]
fn row_pq_ga_a3() {
    check("PQ-GA-A3", |p| {
        let s = rotated(false)?;
        let w = &s.w;
        let bytes = put_back(&s, &w.key("bob"))?;
        w.publish("bob", &bytes, "bob puts S1 = s1-one back")?;
        refused_on(p, w, "carol", "bob's put-back on main", &["S1"], ONE)?;
        w.git("carol", &["checkout", "-q", "--detach", "HEAD"])?;
        refused_on(
            p,
            w,
            "carol",
            "bob's put-back at a detached HEAD",
            &["S1", NOT_MEMBER],
            ONE,
        )?;
        w.git("carol", &["checkout", "-q", "-f", "main"])?;
        Ok(())
    });
}

/// R-GA-A8 in its 4.0 form (V2): alice is in `prod`, which holds `S1`; bob
/// writes a private `S1` for alice, with her public key, in today's layout
/// and in the V2 layout tagged with his own key, and signs. alice's load
/// refuses each. Target unmet today: no owner tag is checked.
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
        for tagged in [false, true] {
            let n = w.vault("bob")?.generation() + 1;
            let bytes = forge_from(w, "bob", &bob, |v| {
                let blob = if tagged {
                    private_seal(
                        v,
                        &alice,
                        "S1",
                        n,
                        SLOT_OWN,
                        Some(&bob.owner_key()),
                        BOBS.as_bytes(),
                    )?
                } else {
                    let b = v
                        .binding_at(&private(&alice, "S1"))
                        .ok_or("a binding for alice's S1")?;
                    vault4::direct_seal(&alice.recipient(), &b, BOBS.as_bytes())
                };
                let entry = v.json.at_mut(&["secrets", "S1"]).ok_or("an entry for S1")?;
                if entry.get("scoped").is_none() {
                    entry.set("scoped", Json::obj());
                }
                forge::set_place(v, &private(&alice, "S1"), &blob)
            })?;
            let what = if tagged {
                "bob's private S1 for alice, tagged with his key"
            } else {
                "bob's private S1 for alice"
            };
            w.publish("bob", &bytes, what)?;
            let says: &[&str] = if tagged { &["S1", NOT_YOURS] } else { &["S1"] };
            refused_on(p, w, "alice", what, says, BOBS)?;
        }
        Ok(())
    });
}

/// R-GA-A9 in its 4.0 form (V2, Who writes what another reads): alice's
/// private `P1` carries her owner tag; bob's save, and bob's keyed merge of
/// alice's later change, carry it byte for byte, and alice loads bob's
/// save. Target unmet today: no private value carries an owner tag.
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
        let read = {
            w.pull("alice")?;
            driver::load(w.m("alice"))
        };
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
        let v = Vault4::parse(&theirs)?;
        let got = owner_value(&v, &alice, "P1", &new);
        p.target(
            got.as_ref().is_some_and(|(n, value)| *n == v.generation() && value == b"p-three"),
            format!(
                "alice's P1 has the V2 layout, her owner tag and the write number of her save ({}): {got:?}",
                v.generation()
            ),
        );
        Ok(())
    });
}

/// R-GA-A14 in its 4.0 form (rule 14, V3 and V4): bob checks out `old`
/// (cut at `s1-one`), records `main` as a second parent with
/// `git merge -s ours`, saves a shared value there and pushes it to `main`
/// as a fast-forward. carol's load refuses it: the commit graph decides
/// nothing. Target unmet today: carol reads `s1-one`.
///
/// Mutant: judge values only against the record of a vault's first parent.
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
        Ok(())
    });
}

/// R-GA-A18 in its 4.0 form (rule 14, V3): alice saves a shared value on
/// `old` (cut at `s1-one`); bob records `main` as a second parent of her
/// stale save with `git merge -s ours` and pushes it to `main`, without
/// signing anything. carol's load refuses it, though alice, a member of
/// `prod`, signed it. Target unmet today: carol reads `s1-one`.
///
/// Mutant: accept an earlier write number when the vault's signer is a
/// member of the group.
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
            &["S1", OLDER],
            ONE,
        )?;
        Ok(())
    });
}

/// R-GA-A19 in its 4.0 form (V2 and rule 14): bob deletes alice's private
/// `P1`; alice's load accepts that (the deletion needs nothing). bob then
/// puts the blob of `p-two` back, alice's own, whose tag verifies: alice's
/// load refuses it by the gone entry. Target unmet today: alice reads
/// `p-two` again.
///
/// Mutant: keep no gone entry for a private value.
#[test]
fn row_pq_ga_a19() {
    check("PQ-GA-A19", |p| {
        let w = private_scene()?;
        let saved = entries_of(&w.vault("bob")?, "P1")?;
        let bytes = forge_from(&w, "bob", &w.key("bob"), |v| drop_secret(v, "P1"))?;
        w.publish("bob", &bytes, "bob deletes alice's P1")?;
        w.pull("alice")?;
        p.reached();
        let ran = driver::load(w.m("alice"));
        p.target(
            ran.ok,
            format!(
                "alice's load accepts the deletion of her P1: {}",
                ran.summary()
            ),
        );
        let bytes = forge_from(&w, "bob", &w.key("bob"), |v| put_entries(v, "P1", &saved))?;
        w.publish("bob", &bytes, "bob puts alice's P1 back")?;
        refused_on(
            p,
            &w,
            "alice",
            "alice's deleted private value put back",
            &["P1", "your private value"],
            "p-two",
        )?;
        Ok(())
    });
}

/// R-GA-recommit in its 4.0 form (rule 14): bob commits alice's file with
/// `s1-one` again on top of `main`, saves a shared value over it on a
/// branch with no mark on his machine, and pushes it to `main`. carol's
/// load refuses it. Target unmet today: carol reads `s1-one`.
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
        Ok(())
    });
}

/// R-GA-dates in its 4.0 form (rule 14): alice's change to `s1-two` is
/// committed with a date before its parent's; bob then puts `s1-one` back.
/// carol's load refuses it: commit dates decide nothing. Target unmet
/// today: carol reads `s1-one`.
///
/// Mutant: order values by commit date.
#[test]
fn row_pq_ga_dates() {
    check("PQ-GA-dates", |p| {
        let s = rotated(true)?;
        let bytes = put_back(&s, &s.w.key("bob"))?;
        s.w.publish("bob", &bytes, "bob puts S1 = s1-one back")?;
        refused_on(
            p,
            &s.w,
            "carol",
            "bob's put-back after a dated commit",
            &["S1"],
            ONE,
        )?;
        Ok(())
    });
}

/// The trust file of `m`, read loosely (the strict reader of the harness
/// knows today's fields only).
fn trust_json(w: &World, m: &str) -> Result<serde_json::Value, String> {
    let path: PathBuf = driver::pq_file(w.m(m)).ok_or("no trust file")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

/// R-GA-bound in its 4.0 form (rule 10, V7, and its stated choice of no
/// counter bound): on `a`, alice saves three times and adds dave to `prod`;
/// on `b`, carol adds erin to `prod`. carol's keyed merge of `a` into `b` is
/// clean (both sides rotated `prod`: a fresh key), whatever the counters.
/// carol's load of the result then records the epoch `b`'s mark held as
/// replaced. Target unmet today: no epoch record has a `replaced` flag.
///
/// Mutant: never set the `replaced` flag, or set it for the epochs of other
/// branches.
#[test]
fn row_pq_ga_bound() {
    check("PQ-GA-bound", |p| {
        let w = World::team(&["alice", "carol", "dave", "erin"])?;
        driver::group_create(w.m("alice"), G).need("alice creates prod")?;
        driver::group_add(w.m("alice"), G, "carol", &Confirm::Yes).need("alice adds carol")?;
        w.commit_push("alice", "prod")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads prod")?;
        w.branch("alice", "a")?;
        for i in 0..3 {
            driver::add(w.m("alice"), &format!("A{i}"), "a", None).need("alice saves on a")?;
        }
        driver::group_add(w.m("alice"), G, "dave", &Confirm::Yes).need("alice adds dave on a")?;
        w.commit_push("alice", "dave in prod on a")?;
        w.branch("carol", "b")?;
        driver::group_add(w.m("carol"), G, "erin", &Confirm::Yes).need("carol adds erin on b")?;
        w.commit_push("carol", "erin in prod on b")?;
        let (a_gen, b_gen) = (
            w.vault("alice")?.generation(),
            w.vault("carol")?.generation(),
        );
        p.require(a_gen != b_gen, "the two sides are numbered differently")?;
        let epoch_b = w
            .vault("carol")?
            .envelope(&Aud::Group(G.into()))
            .map(|(e, _)| vault4::to_hex(&e))
            .ok_or("prod has an envelope on b")?;
        w.fetch("carol")?;
        p.reached();
        let merged = w.merge("carol", "origin/a");
        p.note(format!("the merge: {}", merged.git.summary()));
        p.target(merged.clean(), "carol's merge of a into b is clean");
        let read = driver::load(w.m("carol"));
        p.target(
            read.ok,
            format!("carol loads the merged prod: {}", read.summary()),
        );
        let file = trust_json(&w, "carol")?;
        let replaced = file["epochs"].as_array().is_some_and(|es| {
            es.iter().any(|e| {
                e["audience"] == format!("group:{G}")
                    && e["epoch"] == epoch_b.as_str()
                    && e["replaced"] == true
            })
        });
        p.target(replaced, "the epoch b's mark held is recorded as replaced");
        Ok(())
    });
}
