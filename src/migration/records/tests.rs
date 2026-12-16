// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::crypto::MurkIdentity;
use crate::handover::{self, Unproven};
use crate::pins::MemberSeen;
use crate::pq::MemberSeed;

const ID: &str = "0123456789abcdef0123456789abcdef";

fn pin() -> TrustPin {
    TrustPin {
        v: crate::pins::PIN_VERSION,
        vault_id: ID.to_string(),
        generation: 9,
        ..TrustPin::default()
    }
}

fn removing(keys: &[(&str, u64)]) -> TrustPin {
    let mut p = pin();
    for (k, at) in keys {
        p.removed.insert((*k).to_string(), *at);
    }
    p
}

fn left(group: &str, member: &str, in_group: bool) -> TrustPin {
    let mut p = pin();
    p.sidecar.group_members_seen.insert(
        group.to_string(),
        BTreeMap::from([(
            member.to_string(),
            MemberSeen {
                in_group,
                at: 7,
                on: "main".into(),
            },
        )]),
    );
    p
}

fn places(list: Vec<(&str, TrustPin)>) -> MoveRecords {
    MoveRecords::from_pins(
        None,
        list.into_iter().map(|(f, p)| (f.to_string(), p)).collect(),
    )
}

/// SPEC.md, Which 3.x records judge a move, Cuts: every removal in `removed`
/// of every pin counts, on any branch and whatever `removed_on` says.
#[test]
fn removals_of_every_place_are_unioned() {
    let mut a = removing(&[("age1bob", 4)]);
    // A removal on a branch this checkout is not on still cuts.
    a.removed_on
        .insert("age1bob".into(), BTreeSet::from(["other".to_string()]));
    let b = removing(&[("age1carol", 6)]);
    let r = places(vec![
        ("aaaaaaaaaaaaaaaa.json", a),
        ("bbbbbbbbbbbbbbbb.json", b),
    ]);
    assert_eq!(
        r.removed_at("age1bob"),
        Some(&BTreeSet::from(["aaaaaaaaaaaaaaaa.json".to_string()]))
    );
    assert_eq!(
        r.removed_at("age1carol"),
        Some(&BTreeSet::from(["bbbbbbbbbbbbbbbb.json".to_string()]))
    );
    assert!(r.removed_at("age1dave").is_none());
    assert_eq!(r.places.len(), 2);
}

/// A re-add lifts a removal at the place that made it (the pin no longer
/// holds the entry), and a removal that one place lifted still cuts while
/// another place records it.
#[test]
fn a_re_add_lifts_a_removal_at_its_own_place_only() {
    // Place A re-added bob (its pin holds no entry); place B still records
    // the removal.
    let r = places(vec![
        ("aaaaaaaaaaaaaaaa.json", pin()),
        ("bbbbbbbbbbbbbbbb.json", removing(&[("age1bob", 4)])),
    ]);
    assert_eq!(
        r.removed_at("age1bob"),
        Some(&BTreeSet::from(["bbbbbbbbbbbbbbbb.json".to_string()]))
    );
    assert!(r.cut("prod", "age1bob", "bob").is_some());
    // Lifted at every place: no cut.
    let r = places(vec![
        ("aaaaaaaaaaaaaaaa.json", pin()),
        ("bbbbbbbbbbbbbbbb.json", pin()),
    ]);
    assert!(r.removed_at("age1bob").is_none());
    assert!(r.cut("prod", "age1bob", "bob").is_none());
}

/// A member that `group_members_seen` records leaving a group cuts, at the
/// place that recorded it; a later return there replaced the record.
#[test]
fn a_group_leave_cuts_unless_the_same_place_saw_a_return() {
    let r = places(vec![
        ("aaaaaaaaaaaaaaaa.json", left("prod", "age1bob", false)),
        ("bbbbbbbbbbbbbbbb.json", left("prod", "age1bob", true)),
        ("cccccccccccccccc.json", left("dev", "age1carol", true)),
    ]);
    assert_eq!(
        r.left_at("prod", "age1bob"),
        Some(&BTreeSet::from(["aaaaaaaaaaaaaaaa.json".to_string()]))
    );
    assert!(r.left_at("prod", "age1carol").is_none());
    assert!(r.left_at("dev", "age1carol").is_none());
    let said = r.cut("prod", "age1bob", "bob").unwrap();
    assert!(said.contains("leaving prod"), "{said}");
    assert!(said.contains("Merge the branch"), "{said}");
    // A leave from one group says nothing of another.
    assert!(r.cut("dev", "age1bob", "bob").is_none());
    // Returned at the only place that knows: no cut.
    let back = places(vec![(
        "aaaaaaaaaaaaaaaa.json",
        left("prod", "age1bob", true),
    )]);
    assert!(back.cut("prod", "age1bob", "bob").is_none());
}

#[test]
fn a_removal_names_the_vault_not_a_group() {
    let r = places(vec![("aaaaaaaaaaaaaaaa.json", removing(&[("age1bob", 4)]))]);
    let said = r.cut("prod", "age1bob", "bob (age1bob)").unwrap();
    assert!(said.contains("removed from the vault"), "{said}");
    assert!(said.contains("Nothing was changed"), "{said}");
    // Any group is cut for a removed key.
    assert!(r.cut("dev", "age1bob", "bob").is_some());
}

/// Revoked grants count, less the revocation ids this machine re-admitted.
#[test]
fn revoked_grants_count_unless_every_id_was_readmitted() {
    let mut a = pin();
    a.sidecar.revoked_grants_seen.insert(
        "age1grant".into(),
        BTreeSet::from(["id1".to_string(), "id2".to_string()]),
    );
    a.sidecar
        .revoked_grants_seen
        .insert("age1back".into(), BTreeSet::from(["id3".to_string()]));
    a.sidecar
        .readmitted_grants
        .insert("age1back".into(), BTreeSet::from(["id3".to_string()]));
    a.sidecar
        .readmitted_grants
        .insert("age1grant".into(), BTreeSet::from(["id1".to_string()]));
    let r = places(vec![("aaaaaaaaaaaaaaaa.json", a)]);
    assert_eq!(
        r.revoked_grants,
        BTreeSet::from(["age1grant".to_string()]),
        "id2 of age1grant was not re-admitted; age1back's only id was"
    );
}

/// Deleted groups stay per place, never merged.
#[test]
fn deleted_groups_are_kept_for_each_place() {
    let mut a = pin();
    a.sidecar.deleted_groups.insert(
        "prod".into(),
        BTreeSet::from(["age1alice".to_string(), "age1bob".to_string()]),
    );
    let mut b = pin();
    b.sidecar
        .deleted_groups
        .insert("prod".into(), BTreeSet::from(["age1carol".to_string()]));
    let r = places(vec![
        ("aaaaaaaaaaaaaaaa.json", a),
        ("bbbbbbbbbbbbbbbb.json", b),
    ]);
    let standings = &r.deleted_groups["prod"];
    assert_eq!(standings.len(), 2);
    assert_eq!(standings[0].place, "aaaaaaaaaaaaaaaa.json");
    assert_eq!(standings[0].members.len(), 2);
    assert_eq!(standings[1].place, "bbbbbbbbbbbbbbbb.json");
    assert_eq!(
        standings[1].members,
        BTreeSet::from(["age1carol".to_string()])
    );
}

/// The anchor is the pin given, never one chosen from the others.
#[test]
fn the_anchor_is_the_given_pin() {
    let anchor = removing(&[("age1bob", 4)]);
    let r = MoveRecords::from_pins(
        Some(anchor.clone()),
        vec![("bbbbbbbbbbbbbbbb.json".into(), pin())],
    );
    assert_eq!(r.anchor, Some(anchor));
    assert!(r.removed.is_empty(), "the anchor adds nothing by itself");
    assert!(
        places(vec![("bbbbbbbbbbbbbbbb.json", pin())])
            .anchor
            .is_none()
    );
}

// ── What a stager proves ──

fn legacy() -> MurkIdentity {
    MurkIdentity::Age(crate::crypto::generate_age_identity())
}

fn key_of(id: &MurkIdentity) -> String {
    crate::recipients::canonical_recipient(&id.pubkey_string().unwrap()).into_owned()
}

fn statement(id: &MurkIdentity) -> handover::Handover {
    let stored = handover::sign(ID, 3, id, &MemberSeed::generate()).unwrap();
    handover::verify(&stored, &key_of(id), ID).unwrap()
}

fn vk(id: &MurkIdentity) -> String {
    id.signing_key().unwrap().verifying_key()
}

fn anchored(p: TrustPin) -> MoveRecords {
    MoveRecords::from_pins(Some(p), Vec::new())
}

fn no_groups() -> BTreeMap<String, BTreeSet<String>> {
    BTreeMap::new()
}

/// SPEC.md, M4, What a stager proves: the verifying key the anchor holds for
/// L, independently confirmed; never the statement's own key.
#[test]
fn a_confirmed_key_proves_a_statement() {
    let bob = legacy();
    let h = statement(&bob);
    let mut p = pin();
    p.trusted.insert(key_of(&bob));
    p.signers.insert(key_of(&bob), vk(&bob));
    assert_eq!(handover::prove(&h, &anchored(p), &no_groups()), Ok(()));
}

#[test]
fn the_statements_own_key_alone_proves_nothing() {
    let bob = legacy();
    let h = statement(&bob);
    // The anchor holds no key for bob, or another one.
    assert_eq!(
        handover::prove(&h, &anchored(pin()), &no_groups()),
        Err(Unproven::KeyNotHeld)
    );
    let mut p = pin();
    p.signers.insert(key_of(&bob), vk(&legacy()));
    assert_eq!(
        handover::prove(&h, &anchored(p), &no_groups()),
        Err(Unproven::KeyNotHeld)
    );
    // No anchor at all.
    assert_eq!(
        handover::prove(&h, &MoveRecords::default(), &no_groups()),
        Err(Unproven::NoAnchor)
    );
}

/// A key held on another member's word counts only by the vouching rule: the
/// adder is trusted, not removed, believed themselves, and a member of every
/// group that holds the key.
#[test]
#[allow(clippy::many_single_char_names)] // a, b, m: the keys of alice, bob and mallory
fn a_key_held_on_a_word_counts_by_the_vouching_rule() {
    let (alice, bob, mallory) = (legacy(), legacy(), legacy());
    let (a, b, m) = (key_of(&alice), key_of(&bob), key_of(&mallory));
    let h = statement(&bob);
    let held_by = |adder: &str| {
        let mut p = pin();
        p.trusted.extend([a.clone(), b.clone(), m.clone()]);
        p.signers.insert(a.clone(), vk(&alice));
        p.signers.insert(m.clone(), vk(&mallory));
        p.signers.insert(b.clone(), vk(&bob));
        p.added_by.insert(b.clone(), adder.to_string());
        p
    };
    let prod = BTreeMap::from([("prod".to_string(), BTreeSet::from([a.clone(), b.clone()]))]);

    // alice, a member of prod, vouches for bob: proven.
    assert_eq!(handover::prove(&h, &anchored(held_by(&a)), &prod), Ok(()));
    // mallory is outside prod, which holds bob: not proven.
    assert_eq!(
        handover::prove(&h, &anchored(held_by(&m)), &prod),
        Err(Unproven::NotBelieved)
    );
    // With no group holding bob, mallory's word is enough.
    assert_eq!(
        handover::prove(&h, &anchored(held_by(&m)), &no_groups()),
        Ok(())
    );
    // A removed adder vouches for nothing.
    let mut removed = held_by(&a);
    removed.removed.insert(a.clone(), 4);
    assert_eq!(
        handover::prove(&h, &anchored(removed), &prod),
        Err(Unproven::NotBelieved)
    );
    // Nor one that is not trusted.
    let mut untrusted = held_by(&a);
    untrusted.trusted.remove(&a);
    assert_eq!(
        handover::prove(&h, &anchored(untrusted), &prod),
        Err(Unproven::NotBelieved)
    );
    // Nor one whose own key counts only on a word that does not.
    let mut chain = held_by(&m);
    chain.added_by.insert(m.clone(), b.clone());
    assert_eq!(
        handover::prove(&h, &anchored(chain), &no_groups()),
        Err(Unproven::NotBelieved)
    );
    // A group the anchor kept after deleting it holds bob too.
    let mut deleted = held_by(&m);
    deleted
        .sidecar
        .deleted_groups
        .insert("old".into(), BTreeSet::from([b.clone()]));
    assert_eq!(
        handover::prove(&h, &anchored(deleted), &no_groups()),
        Err(Unproven::NotBelieved)
    );
}
