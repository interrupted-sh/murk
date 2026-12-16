// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::crypto::MurkIdentity;
use crate::pq::MemberSeed;
use stage::{GroupInput, make_group, make_private};

const ID: &str = "0123456789abcdef0123456789abcdef";
const CT1: &str = "Y2lwaGVydGV4dCBvbmU=";
const CT_P: &str = "cHJpdmF0ZSBjaXBoZXJ0ZXh0";

struct Member {
    old: MurkIdentity,
    key: String,
    seed: MemberSeed,
    stored: types::StoredHandover,
}

fn member(generation: u64) -> Member {
    let old = MurkIdentity::Age(crate::crypto::generate_age_identity());
    let seed = MemberSeed::generate();
    Member {
        key: crate::recipients::canonical_recipient(&old.pubkey_string().unwrap()).into_owned(),
        stored: handover::sign(ID, generation, &old, &seed).unwrap(),
        seed,
        old,
    }
}

/// The statement with which `m` hands over again, to a new key.
fn again(m: &Member, generation: u64) -> types::StoredHandover {
    handover::sign(ID, generation, &m.old, &MemberSeed::generate()).unwrap()
}

/// The statement with which `m` hands over again, to the same key.
fn again_to_the_same_key(m: &Member, generation: u64) -> types::StoredHandover {
    handover::sign(ID, generation, &m.old, &m.seed).unwrap()
}

/// A vault of `alice` and `bob`, a group `prod` of both with a value `K1`,
/// and a private value `P` of alice; each handed over.
struct World {
    alice: Member,
    bob: Member,
    vault: types::Vault,
    groups: BTreeMap<String, Vec<String>>,
    names: HashMap<String, String>,
    grants: BTreeMap<String, types::GrantEntry>,
}

impl World {
    fn new() -> Self {
        let (alice, bob) = (member(3), member(3));
        let mut secrets = BTreeMap::new();
        let mut k1 = types::SecretEntry::default();
        k1.grouped.insert("prod".into(), CT1.into());
        secrets.insert("K1".to_string(), k1);
        let mut p = types::SecretEntry::default();
        p.private.insert(alice.key.clone(), CT_P.into());
        secrets.insert("P".to_string(), p);
        let vault = types::Vault {
            version: "3.0".into(),
            created: String::new(),
            vault_name: String::new(),
            repo: String::new(),
            vault_id: ID.into(),
            generation: 4,
            recipients: vec![alice.key.clone(), bob.key.clone()],
            schema: BTreeMap::new(),
            policy: None,
            agents: BTreeMap::new(),
            secrets,
            meta: String::new(),
            sig: None,
        };
        Self {
            groups: BTreeMap::from([(
                "prod".to_string(),
                vec![alice.key.clone(), bob.key.clone()],
            )]),
            names: HashMap::from([
                (alice.key.clone(), "alice".to_string()),
                (bob.key.clone(), "bob".to_string()),
            ]),
            grants: BTreeMap::new(),
            alice,
            bob,
            vault,
        }
    }

    fn view(&self) -> View<'_> {
        View {
            groups: &self.groups,
            names: &self.names,
            grants: &self.grants,
        }
    }

    /// The meta with both statements and every staging made.
    fn staged(&self) -> types::Migration {
        let mut m = types::Migration::default();
        for x in [&self.alice, &self.bob] {
            m.handovers.insert(x.key.clone(), x.stored.clone());
        }
        let members: BTreeMap<String, handover::Handover> = [&self.alice, &self.bob]
            .iter()
            .map(|x| {
                (
                    x.key.clone(),
                    handover::verify(&x.stored, &x.key, ID).unwrap(),
                )
            })
            .collect();
        let values = BTreeMap::from([("K1".to_string(), (CT1, "one"))]);
        m.groups.insert(
            "prod".into(),
            make_group(&GroupInput {
                vault_id: ID,
                group: "prod",
                members: &members,
                stager: (&self.bob.key, &self.bob.seed),
                values: &values,
            })
            .unwrap(),
        );
        m.private.entry(self.alice.key.clone()).or_default().insert(
            "P".into(),
            make_private(
                ID,
                &members[&self.alice.key],
                &self.alice.seed,
                ("P", CT_P, "v"),
            )
            .unwrap(),
        );
        m
    }
}

#[test]
fn a_save_keeps_stagings_that_are_current() {
    let w = World::new();
    let mut m = w.staged();
    let before = m.clone();
    assert_eq!(prune(&mut m, &w.vault, &w.view()), Vec::<String>::new());
    assert_eq!(m, before);
}

/// SPEC.md, M4, Current or stale: the next save drops it, saying "group G
/// changed after it was staged. A member of G (…) must run `murk circle
/// migrate` again".
#[test]
fn a_save_drops_a_stale_group_staging_and_says_so() {
    let mut w = World::new();
    let mut m = w.staged();
    w.vault
        .secrets
        .get_mut("K1")
        .unwrap()
        .grouped
        .insert("prod".into(), "Y2hhbmdlZA==".into());
    let said = prune(&mut m, &w.vault, &w.view());
    assert!(m.groups.is_empty());
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("group prod changed after it was staged. A member of prod ("),
        "{said:?}"
    );
    assert!(
        said[0].contains("alice") && said[0].contains("bob"),
        "{said:?}"
    );
    assert!(said[0].ends_with("must run `murk circle migrate` again"));
    // The private value did not change.
    assert_eq!(m.private.len(), 1);
}

#[test]
fn a_save_drops_what_a_changed_member_set_makes_stale() {
    let mut w = World::new();
    // A member joins the group.
    let mut m = w.staged();
    let carol = member(3);
    w.vault.recipients.push(carol.key.clone());
    w.groups.get_mut("prod").unwrap().push(carol.key.clone());
    m.handovers.insert(carol.key.clone(), carol.stored.clone());
    assert_eq!(prune(&mut m, &w.vault, &w.view()).len(), 1);
    assert!(m.groups.is_empty());

    // A member's statement is replaced (`--replace`): the wrap named the old
    // key.
    let w = World::new();
    let mut m = w.staged();
    m.handovers.insert(w.bob.key.clone(), again(&w.bob, 9));
    assert_eq!(prune(&mut m, &w.vault, &w.view()).len(), 1);
    assert!(m.groups.is_empty());
    assert!(!m.private.is_empty(), "alice's statement did not change");

    // A member's statement is replaced: alice's staged private value named
    // the old key too.
    let w = World::new();
    let mut m = w.staged();
    m.handovers.insert(w.alice.key.clone(), again(&w.alice, 9));
    let said = prune(&mut m, &w.vault, &w.view());
    assert!(m.private.is_empty() && m.groups.is_empty(), "{said:?}");
}

/// SPEC.md, M4, The members a staging names: a statement that replaces
/// another one with the same pair (`--replace` with the same key) makes the
/// stagings made for the old one stale, a group's and a private value's.
#[test]
fn a_save_drops_what_a_statement_with_the_same_pair_makes_stale() {
    let w = World::new();
    let mut m = w.staged();
    m.handovers
        .insert(w.bob.key.clone(), again_to_the_same_key(&w.bob, 9));
    let said = prune(&mut m, &w.vault, &w.view());
    assert!(m.groups.is_empty(), "bob's new statement: {said:?}");
    assert!(!m.private.is_empty(), "alice's statement did not change");
    assert_eq!(said.len(), 1, "{said:?}");

    let w = World::new();
    let mut m = w.staged();
    m.handovers
        .insert(w.alice.key.clone(), again_to_the_same_key(&w.alice, 9));
    let said = prune(&mut m, &w.vault, &w.view());
    assert!(
        m.private.is_empty() && m.groups.is_empty(),
        "alice's new statement: {said:?}"
    );
    assert_eq!(said.len(), 2, "{said:?}");
}

#[test]
fn a_save_drops_a_stale_private_staging() {
    let mut w = World::new();
    let mut m = w.staged();
    w.vault
        .secrets
        .get_mut("P")
        .unwrap()
        .private
        .insert(w.alice.key.clone(), "Y2hhbmdlZA==".into());
    let said = prune(&mut m, &w.vault, &w.view());
    assert!(m.private.is_empty());
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].contains("alice") && said[0].contains('P'),
        "{said:?}"
    );
    assert!(said[0].contains("must run `murk circle migrate` again"));
    assert_eq!(m.groups.len(), 1);

    // The owner left the vault: the staging goes with them.
    let mut w = World::new();
    let mut m = w.staged();
    w.vault.recipients.retain(|r| *r != w.alice.key);
    w.groups
        .get_mut("prod")
        .unwrap()
        .retain(|r| *r != w.alice.key);
    let said = prune(&mut m, &w.vault, &w.view());
    assert!(m.private.is_empty() && m.groups.is_empty());
    assert!(said.iter().any(|s| s.contains("no longer a member")));
}

#[test]
fn a_move_without_stagings_is_left_alone() {
    let w = World::new();
    let mut m = types::Migration::default();
    m.handovers
        .insert(w.alice.key.clone(), w.alice.stored.clone());
    let before = m.clone();
    assert_eq!(prune(&mut m, &w.vault, &w.view()), Vec::<String>::new());
    assert_eq!(m, before);
}

// ── 3.x merges ──

#[test]
fn a_merge_with_no_migration_on_either_side_has_none() {
    let w = World::new();
    let (m, said) = merge((None, None), &w.vault, &w.view());
    assert!(m.is_none() && said.is_empty());
}

/// SPEC.md, M4, 3.x merges: both sides hold the same one, or one side holds
/// it and it is current in the result.
#[test]
fn a_merge_keeps_what_both_sides_hold_or_what_is_current_in_the_result() {
    let w = World::new();
    let full = w.staged();

    let (m, said) = merge((Some(&full), Some(&full)), &w.vault, &w.view());
    assert_eq!(m.as_ref(), Some(&full));
    assert!(said.is_empty(), "{said:?}");

    // One side holds all of it, current in the result.
    let empty = types::Migration::default();
    let (m, said) = merge((Some(&full), Some(&empty)), &w.vault, &w.view());
    assert_eq!(m.as_ref(), Some(&full));
    assert!(said.is_empty(), "{said:?}");
    let (m, _) = merge((None, Some(&full)), &w.vault, &w.view());
    assert_eq!(m.as_ref(), Some(&full));
}

/// SPEC.md, M4, 3.x merges: two sides that hold different stagings of one
/// group or private value hold neither the same one nor only one: the merge
/// keeps neither, in either direction, and names it, though each is current
/// in the result.
#[test]
fn a_merge_drops_and_names_two_different_stagings_of_one_group_or_value() {
    let w = World::new();
    let (a, b) = (w.staged(), w.staged());
    assert_ne!(a.groups["prod"], b.groups["prod"]);
    assert_ne!(
        a.private[&w.alice.key]["P"], b.private[&w.alice.key]["P"],
        "a private staging is a fresh seal each time"
    );
    for (ours, theirs) in [(&a, &b), (&b, &a)] {
        let (m, said) = merge((Some(ours), Some(theirs)), &w.vault, &w.view());
        let m = m.unwrap();
        assert!(m.groups.is_empty(), "no staging of prod stays: {m:?}");
        assert!(m.private.is_empty(), "no staging of P stays: {m:?}");
        assert_eq!(m.handovers.len(), 2, "the statements are the same");
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said.iter()
                .any(|s| s.contains("group prod") && s.contains("different")),
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|s| s.contains("alice") && s.contains('P') && s.contains("different")),
            "{said:?}"
        );
    }
    // One side with one of them, the other with none: it stays.
    let mut only_groups = a.clone();
    only_groups.private.clear();
    let mut only_private = b.clone();
    only_private.groups.clear();
    let (m, said) = merge(
        (Some(&only_groups), Some(&only_private)),
        &w.vault,
        &w.view(),
    );
    let m = m.unwrap();
    assert_eq!(m.groups.get("prod"), a.groups.get("prod"), "{said:?}");
    assert_eq!(m.private, b.private, "{said:?}");
    assert!(said.is_empty(), "{said:?}");
}

#[test]
fn a_merge_drops_and_names_what_is_stale_in_the_result() {
    let mut w = World::new();
    let full = w.staged();
    // The merged vault changed K1 and removed alice's private value.
    w.vault
        .secrets
        .get_mut("K1")
        .unwrap()
        .grouped
        .insert("prod".into(), "Y2hhbmdlZA==".into());
    w.vault.secrets.get_mut("P").unwrap().private.clear();
    let (m, said) = merge((Some(&full), None), &w.vault, &w.view());
    let m = m.unwrap();
    assert!(m.groups.is_empty() && m.private.is_empty());
    assert_eq!(m.handovers.len(), 2, "both statements are still current");
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(said.iter().any(|s| s.contains("group prod changed")));
    assert!(said.iter().any(|s| s.contains("alice") && s.contains('P')));
}

#[test]
fn a_merge_keeps_the_statements_of_the_members_of_the_result_only() {
    let mut w = World::new();
    let full = w.staged();
    // bob is not a member of the merged vault.
    w.vault.recipients.retain(|r| *r != w.bob.key);
    w.groups
        .get_mut("prod")
        .unwrap()
        .retain(|r| *r != w.bob.key);
    let (m, said) = merge((Some(&full), Some(&full)), &w.vault, &w.view());
    let m = m.unwrap();
    assert_eq!(
        m.handovers.keys().collect::<Vec<_>>(),
        vec![&w.alice.key],
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|s| s.contains("bob") && s.contains("handover statement"))
    );
    // The group's members changed, so its staging does not hold up either.
    assert!(m.groups.is_empty());
}

/// Two different statements of one member from two sides: the newer stays,
/// and two of one generation are both dropped (M3: a statement is not
/// current beside a newer one or one of equal generation).
#[test]
fn a_merge_keeps_the_newer_of_two_statements_of_one_member() {
    let w = World::new();
    let key = w.bob.key.clone();
    let side = |s: types::StoredHandover| {
        let mut m = types::Migration::default();
        m.handovers.insert(key.clone(), s);
        m
    };
    let (third, fifth, other_fifth) = (w.bob.stored.clone(), again(&w.bob, 5), again(&w.bob, 5));
    let (m, said) = merge(
        (Some(&side(third.clone())), Some(&side(fifth.clone()))),
        &w.vault,
        &w.view(),
    );
    assert_eq!(m.unwrap().handovers.get(&key), Some(&fifth), "{said:?}");
    // Two of the same generation: neither stays.
    let (m, said) = merge(
        (Some(&side(fifth)), Some(&side(other_fifth))),
        &w.vault,
        &w.view(),
    );
    assert!(m.unwrap().handovers.is_empty());
    assert_eq!(said.len(), 1, "{said:?}");
}
