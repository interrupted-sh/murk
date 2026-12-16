// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::crypto::MurkIdentity;
use crate::handover;
use crate::types::SecretEntry;

const ID: &str = "0123456789abcdef0123456789abcdef";

struct Member {
    old: MurkIdentity,
    key: String,
    seed: MemberSeed,
    h: Handover,
}

fn member(generation: u64) -> Member {
    let old = MurkIdentity::Age(crate::crypto::generate_age_identity());
    let key = crate::recipients::canonical_recipient(&old.pubkey_string().unwrap()).into_owned();
    let seed = MemberSeed::generate();
    let stored = handover::sign(ID, generation, &old, &seed).unwrap();
    let h = handover::verify(&stored, &key, ID).unwrap();
    Member { old, key, seed, h }
}

/// The statement with which `m` hands over again (`--replace`), to a new key.
fn again(m: &Member, generation: u64) -> Handover {
    let stored = handover::sign(ID, generation, &m.old, &MemberSeed::generate()).unwrap();
    handover::verify(&stored, &m.key, ID).unwrap()
}

/// The statement with which `m` hands over again (`--replace`), to the same
/// key: the same pair, another generation.
fn again_to_the_same_key(m: &Member, generation: u64) -> Handover {
    let stored = handover::sign(ID, generation, &m.old, &m.seed).unwrap();
    let h = handover::verify(&stored, &m.key, ID).unwrap();
    assert_eq!((h.new_fp, h.signer_fp), (m.h.new_fp, m.h.signer_fp));
    assert_ne!(h.digest, m.h.digest);
    h
}

/// A vault with a group `prod` of `members`, two values `K1` and `K2` in
/// it, and a private value `P` of the first member.
struct Team {
    members: Vec<Member>,
    secrets: BTreeMap<String, SecretEntry>,
}

const CT1: &str = "Y2lwaGVydGV4dCBvbmU=";
const CT2: &str = "Y2lwaGVydGV4dCB0d28=";
const CT_P: &str = "cHJpdmF0ZSBjaXBoZXJ0ZXh0";

impl Team {
    fn new(n: usize) -> Self {
        let members: Vec<Member> = (0..n).map(|_| member(3)).collect();
        let mut secrets = BTreeMap::new();
        for (name, ct) in [("K1", CT1), ("K2", CT2)] {
            let mut e = SecretEntry::default();
            e.grouped.insert("prod".into(), ct.into());
            secrets.insert(name.to_string(), e);
        }
        let mut p = SecretEntry::default();
        p.private.insert(members[0].key.clone(), CT_P.into());
        secrets.insert("P".into(), p);
        Self { members, secrets }
    }

    fn groups(&self) -> BTreeMap<String, BTreeSet<String>> {
        BTreeMap::from([(
            "prod".to_string(),
            self.members.iter().map(|m| m.key.clone()).collect(),
        )])
    }

    fn statements(&self) -> BTreeMap<String, Handover> {
        self.members
            .iter()
            .map(|m| (m.key.clone(), m.h.clone()))
            .collect()
    }

    /// `stager` stages `prod` for the members as they are now.
    fn stage(&self, stager: usize) -> GroupStaging {
        let members = self.statements();
        let values: BTreeMap<String, (&str, &str)> = [("K1", (CT1, "one")), ("K2", (CT2, "two"))]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        make_group(&GroupInput {
            vault_id: ID,
            group: "prod",
            members: &members,
            stager: (&self.members[stager].key, &self.members[stager].seed),
            values: &values,
        })
        .unwrap()
    }

    fn current(&self, s: &GroupStaging) -> Result<(), String> {
        let (groups, statements) = (self.groups(), self.statements());
        is_current_group(
            &Held {
                vault_id: ID,
                groups: &groups,
                secrets: &self.secrets,
                statements: &statements,
            },
            "prod",
            s,
        )
    }
}

fn prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u64).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

fn raw_id() -> [u8; 16] {
    seal::unhex16(ID).unwrap()
}

/// SPEC.md, M4: the `base` of a group is the SHA-256 of the tag, a zero
/// byte, the length-prefixed group name, the length-prefixed old recipients
/// sorted, and for each value sorted by name its length-prefixed name and the
/// SHA-256 of its 3.x ciphertext.
#[test]
fn the_group_base_is_the_m4_digest() {
    let members: BTreeSet<String> = ["age1bob", "age1alice"].map(String::from).into();
    let values: BTreeMap<String, String> = [("K2", "ct two"), ("K1", "ct one")]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into();
    let mut want = b"murk.migrate.group.v1\0".to_vec();
    want.extend(prefixed(b"prod"));
    want.extend(prefixed(b"age1alice"));
    want.extend(prefixed(b"age1bob"));
    want.extend(prefixed(b"K1"));
    want.extend(Sha256::digest(b"ct one"));
    want.extend(prefixed(b"K2"));
    want.extend(Sha256::digest(b"ct two"));
    assert_eq!(
        group_base("prod", &members, &values),
        <[u8; 32]>::from(Sha256::digest(&want))
    );
    // Any change to the members or values changes it.
    let mut more = members.clone();
    more.insert("age1carol".into());
    assert_ne!(
        group_base("prod", &more, &values),
        group_base("prod", &members, &values)
    );
    let mut other = values.clone();
    other.insert("K1".into(), "ct changed".into());
    assert_ne!(
        group_base("prod", &members, &other),
        group_base("prod", &members, &values)
    );
    assert_ne!(
        group_base("dev", &members, &values),
        group_base("prod", &members, &values)
    );
}

/// SPEC.md, M4: what a stager signs, field by field: raw digests, the epoch's
/// 16 bytes, length prefixes only on names.
#[test]
fn the_staging_message_is_the_m4_encoding() {
    let epoch = [7u8; 16];
    let (hash, statements, base) = ([8u8; 32], [6u8; 32], [9u8; 32]);
    let values: BTreeMap<String, Vec<u8>> = [("B", b"blob b".to_vec()), ("A", b"blob a".to_vec())]
        .map(|(k, v)| (k.to_string(), v))
        .into();
    let got = group_message(
        &raw_id(),
        "prod",
        &epoch,
        (&hash, &statements),
        &base,
        b"the wrap",
        &values,
    );
    let mut want = b"murk.migrate.stage.v1\0".to_vec();
    want.extend(raw_id());
    want.extend(prefixed(b"prod"));
    want.extend(epoch);
    want.extend(hash);
    want.extend(statements);
    want.extend(base);
    want.extend(Sha256::digest(b"the wrap"));
    want.extend(prefixed(b"A"));
    want.extend(Sha256::digest(b"blob a"));
    want.extend(prefixed(b"B"));
    want.extend(Sha256::digest(b"blob b"));
    assert_eq!(got, want);
}

#[test]
fn the_private_message_is_the_m4_encoding() {
    let m = member(3);
    let (r, s) = (m.h.new_fp, m.h.signer_fp);
    let (base, statement) = ([5u8; 32], [4u8; 32]);
    let got = private_message(
        &raw_id(),
        &m.key,
        (&r, &s),
        &statement,
        "K",
        (&base, b"blob"),
    );
    let mut want = b"murk.migrate.private.v1\0".to_vec();
    want.extend(raw_id());
    want.extend(prefixed(m.key.as_bytes()));
    want.extend(r.as_bytes());
    want.extend(s.as_bytes());
    want.extend(statement);
    want.extend(prefixed(b"K"));
    want.extend(base);
    want.extend(Sha256::digest(b"blob"));
    assert_eq!(got, want);
}

/// SPEC.md, M4, The encoding: the statements hash is the SHA-256 of its tag, a
/// zero byte, and for each member's statement, sorted by old recipient, the
/// length-prefixed old recipient and the SHA-256 of the statement; whatever
/// order the statements come in.
#[test]
fn the_statements_hash_is_the_m4_digest() {
    let team = Team::new(3);
    let hs: Vec<&Handover> = team.members.iter().map(|m| &m.h).collect();
    let mut sorted: Vec<&Handover> = hs.clone();
    sorted.sort_by(|a, b| a.old().cmp(b.old()));
    let mut want = b"murk.migrate.statements.v1\0".to_vec();
    for h in &sorted {
        want.extend(prefixed(h.old().as_bytes()));
        want.extend(Sha256::digest(h.statement.encode()));
    }
    let got = statements_hash(hs.iter().copied());
    assert_eq!(got.as_slice(), Sha256::digest(&want).as_slice());
    let mut reversed = hs.clone();
    reversed.reverse();
    assert_eq!(statements_hash(reversed), got);
    // Another statement of one member, with the same pair, is another hash.
    let replaced = again_to_the_same_key(&team.members[1], 9);
    let mut other = hs.clone();
    other[1] = &replaced;
    assert_ne!(statements_hash(other), got);
}

/// The members hash in the message is the raw 32 bytes of the 4.0 members
/// hash of the new keys, whatever order they come in.
#[test]
fn the_members_hash_is_the_four_zero_members_hash_in_raw_bytes() {
    let team = Team::new(3);
    let fps: Vec<pq::Fingerprint> = team.members.iter().map(|m| m.h.new_fp).collect();
    let mut reversed = fps.clone();
    reversed.reverse();
    let want = seal::members_hash(fps.iter().map(pq::Fingerprint::as_bytes));
    assert_eq!(want.len(), 64);
    assert_eq!(hex(&members_hash(&fps)), want);
    assert_eq!(members_hash(&fps), members_hash(&reversed));
}

/// SPEC.md, M4, The members a staging names: a staging made for a statement
/// that `--replace` superseded is stale, also when the later statement names
/// the same pair. The staging's signature binds the statements, not only the
/// keys they name.
#[test]
fn a_staging_is_stale_when_a_member_hands_over_again_to_the_same_key() {
    let team = Team::new(2);
    let s = team.stage(0);
    let held = |statements: &BTreeMap<String, Handover>| {
        let groups = team.groups();
        is_current_group(
            &Held {
                vault_id: ID,
                groups: &groups,
                secrets: &team.secrets,
                statements,
            },
            "prod",
            &s,
        )
    };
    let mut after = team.statements();
    held(&after).unwrap();
    after.insert(
        team.members[1].key.clone(),
        again_to_the_same_key(&team.members[1], 9),
    );
    assert!(held(&after).unwrap_err().contains("statement changed"));
    // The stager's own statement too.
    let mut stager = team.statements();
    stager.insert(
        team.members[0].key.clone(),
        again_to_the_same_key(&team.members[0], 9),
    );
    assert!(held(&stager).is_err());
}

#[test]
fn a_group_staging_is_a_4_0_envelope_that_its_members_open() {
    let team = Team::new(3);
    let s = team.stage(1);
    assert_eq!(s.by, team.members[1].key);
    team.current(&s).unwrap();
    // Every member unwraps the key, and each value opens under the binding
    // of the vault id, the group and the secret name.
    let epoch = seal::unhex16(&s.epoch).unwrap();
    let wrap = BASE64.decode(&s.wrap).unwrap();
    let fps: BTreeSet<[u8; 32]> = team
        .members
        .iter()
        .map(|m| *m.h.new_fp.as_bytes())
        .collect();
    for m in &team.members {
        let key = AudienceKey::unwrap(
            &m.seed.identity(),
            &raw_id(),
            Aud::Group("prod".into()),
            epoch,
            &wrap,
            fps.clone(),
        )
        .unwrap()
        .expect("every member holds a stanza");
        for (name, plain) in [("K1", "one"), ("K2", "two")] {
            let blob = BASE64.decode(&s.values[name]).unwrap();
            let opened = key.open(&raw_id(), &Slot::Secret(name), &blob).unwrap();
            assert_eq!(opened.as_slice(), plain.as_bytes());
            assert!(key.open(&raw_id(), &Slot::Secret("other"), &blob).is_err());
        }
    }
    // A key outside the group holds no stanza.
    let outsider = member(3);
    assert!(
        AudienceKey::unwrap(
            &outsider.seed.identity(),
            &raw_id(),
            Aud::Group("prod".into()),
            epoch,
            &wrap,
            fps
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(hex(&epoch), s.epoch);
    assert_eq!(s.base.len(), 64);
}

/// SPEC.md, M4, Current or stale: any change to the members or values of G
/// makes the staging stale, and anyone sees it without a key.
#[test]
fn a_staging_is_stale_when_the_group_or_its_values_change() {
    let mut team = Team::new(3);
    let s = team.stage(0);
    team.current(&s).unwrap();

    // A value changed (its 3.x ciphertext).
    let saved = team.secrets.clone();
    team.secrets
        .get_mut("K1")
        .unwrap()
        .grouped
        .insert("prod".into(), "Y2hhbmdlZA==".into());
    assert!(team.current(&s).unwrap_err().contains("changed"));
    team.secrets = saved.clone();
    team.current(&s).unwrap();

    // A value added or removed.
    let mut e = SecretEntry::default();
    e.grouped.insert("prod".into(), "bmV3".into());
    team.secrets.insert("K3".into(), e);
    assert!(team.current(&s).is_err());
    team.secrets = saved.clone();
    team.secrets.remove("K2");
    assert!(team.current(&s).is_err());
    team.secrets = saved;

    // A value of another tier is no part of the group.
    team.secrets
        .get_mut("P")
        .unwrap()
        .private
        .insert("age1other".into(), "eA==".into());
    team.current(&s).unwrap();
}

#[test]
fn a_staging_is_stale_when_a_member_joins_leaves_or_hands_over_again() {
    let team = Team::new(3);
    let s = team.stage(0);
    let (statements, secrets) = (team.statements(), &team.secrets);
    let is = |groups: &BTreeMap<String, BTreeSet<String>>,
              statements: &BTreeMap<String, Handover>| {
        is_current_group(
            &Held {
                vault_id: ID,
                groups,
                secrets,
                statements,
            },
            "prod",
            &s,
        )
    };

    // A member leaves the group: the base differs.
    let mut groups = team.groups();
    groups.get_mut("prod").unwrap().remove(&team.members[2].key);
    assert!(is(&groups, &statements).unwrap_err().contains("changed"));

    // A member joins it, with a statement of their own.
    let extra = member(3);
    let mut groups = team.groups();
    groups.get_mut("prod").unwrap().insert(extra.key.clone());
    let mut with_extra = statements.clone();
    with_extra.insert(extra.key.clone(), extra.h.clone());
    assert!(is(&groups, &with_extra).is_err());

    // A member's statement is replaced (`--replace`): same group, same
    // values, other new key, so only the signed members hash differs.
    let mut after = statements.clone();
    after.insert(team.members[2].key.clone(), again(&team.members[2], 9));
    assert!(
        is(&team.groups(), &after)
            .unwrap_err()
            .contains("statement changed")
    );

    // A member with no statement that counts: the group waits for them.
    let mut missing = statements.clone();
    missing.remove(&team.members[1].key);
    assert!(
        is(&team.groups(), &missing)
            .unwrap_err()
            .contains("no statement")
    );

    // The stager must be a member of the group.
    let mut stranger = s.clone();
    stranger.by = extra.key.clone();
    let groups = team.groups();
    assert!(
        is_current_group(
            &Held {
                vault_id: ID,
                groups: &groups,
                secrets,
                statements: &with_extra,
            },
            "prod",
            &stranger
        )
        .unwrap_err()
        .contains("stager")
    );
}

/// The signature covers every field: a staging whose wrap, values, epoch,
/// base, stager or group name is changed does not verify.
#[test]
#[allow(clippy::many_single_char_names)] // a, b, c: statements; s, t: the staging and its variants
fn a_staging_that_is_altered_does_not_verify() {
    let team = Team::new(2);
    let s = team.stage(0);
    let (a, b) = (&team.members[0].h, &team.members[1].h);
    verify_group(ID, "prod", &s, a, &[a, b]).unwrap();
    let verifies = |t: &GroupStaging| verify_group(ID, "prod", t, a, &[a, b]).is_ok();

    let other = team.stage(0);
    let mut t = s.clone();
    t.wrap = other.wrap.clone();
    assert!(!verifies(&t), "another wrap");
    let mut t = s.clone();
    t.epoch = other.epoch.clone();
    assert!(!verifies(&t), "another epoch");
    let mut t = s.clone();
    t.values.insert("K1".into(), other.values["K1"].clone());
    assert!(!verifies(&t), "another sealed value");
    let mut t = s.clone();
    t.base = "00".repeat(32);
    assert!(!verifies(&t), "another base");
    assert!(
        verify_group(ID, "dev", &s, a, &[a, b]).is_err(),
        "another group"
    );
    assert!(
        verify_group(ID, "prod", &s, b, &[a, b]).is_err(),
        "another stager's key"
    );
    assert!(
        verify_group("fedcba9876543210fedcba9876543210", "prod", &s, a, &[a, b]).is_err(),
        "another vault"
    );
    // The members it names: a third key in the hash, or one fewer.
    let c = member(3);
    assert!(verify_group(ID, "prod", &s, a, &[a, b, &c.h]).is_err());
    assert!(verify_group(ID, "prod", &s, a, &[a]).is_err());
    // The form: base64 and hex are canonical.
    let mut t = s.clone();
    t.sig = t.sig.trim_end_matches('=').to_string();
    assert!(!verifies(&t), "unpadded signature");
    let mut t = s.clone();
    t.epoch = t.epoch.to_ascii_uppercase();
    assert!(!verifies(&t), "uppercase epoch");
}

#[test]
fn a_private_staging_is_the_owners_own_seal() {
    let team = Team::new(2);
    let owner = &team.members[0];
    let s = make_private(ID, &owner.h, &owner.seed, ("P", CT_P, "secret value")).unwrap();
    assert_eq!(s.base, hex(&Sha256::digest(CT_P.as_bytes())));
    let (groups, statements) = (team.groups(), team.statements());
    let held = Held {
        vault_id: ID,
        groups: &groups,
        secrets: &team.secrets,
        statements: &statements,
    };
    is_current_private(&held, &owner.key, "P", &s).unwrap();

    // The blob is V2 of the owner: only the owner's key opens it as theirs.
    let blob = BASE64.decode(&s.blob).unwrap();
    let fp = *owner.h.new_fp.as_bytes();
    let opened = seal::open_own(
        &owner.seed.identity(),
        &owner.seed.owner_key(),
        &raw_id(),
        &fp,
        "P",
        &blob,
    )
    .unwrap()
    .unwrap();
    assert!(matches!(opened, seal::Own::Value(v) if v.as_slice() == b"secret value"));
    assert!(
        seal::open_own(
            &owner.seed.identity(),
            &team.members[1].seed.owner_key(),
            &raw_id(),
            &fp,
            "P",
            &blob
        )
        .unwrap()
        .is_some_and(|o| matches!(o, seal::Own::NotYours))
    );

    // Stale: the value changed, the owner handed over again, the owner has no
    // statement, or the private value is gone.
    let mut changed = team.secrets.clone();
    changed
        .get_mut("P")
        .unwrap()
        .private
        .insert(owner.key.clone(), "Y2hhbmdlZA==".into());
    let held_changed = Held {
        secrets: &changed,
        ..held
    };
    assert!(
        is_current_private(&held_changed, &owner.key, "P", &s)
            .unwrap_err()
            .contains("changed")
    );
    let mut after = statements.clone();
    after.insert(owner.key.clone(), again(owner, 9));
    let held_again = Held {
        statements: &after,
        ..held
    };
    assert!(is_current_private(&held_again, &owner.key, "P", &s).is_err());
    let mut none = statements.clone();
    none.remove(&owner.key);
    let held_none = Held {
        statements: &none,
        ..held
    };
    assert!(is_current_private(&held_none, &owner.key, "P", &s).is_err());
    assert!(is_current_private(&held, &owner.key, "Q", &s).is_err());
    assert!(is_current_private(&held, &team.members[1].key, "P", &s).is_err());

    // The owner hands over again to the same key: the staging, signed for
    // the statement it was made with, is stale (SPEC.md, M4, The members a
    // staging names).
    let mut same_pair = statements.clone();
    same_pair.insert(owner.key.clone(), again_to_the_same_key(owner, 9));
    let held_same_pair = Held {
        statements: &same_pair,
        ..held
    };
    assert!(
        is_current_private(&held_same_pair, &owner.key, "P", &s)
            .unwrap_err()
            .contains("statement")
    );

    // Altered: another name, another base or blob.
    assert!(verify_private(ID, &owner.h, "Q", &s).is_err());
    let mut t = s.clone();
    t.base = "11".repeat(32);
    assert!(verify_private(ID, &owner.h, "P", &t).is_err());
    let other = make_private(ID, &owner.h, &owner.seed, ("P", CT_P, "secret value")).unwrap();
    let mut t = s.clone();
    t.blob = other.blob;
    assert!(verify_private(ID, &owner.h, "P", &t).is_err());
}

/// A stager who is not a member under the key in use cannot stage.
#[test]
fn only_a_member_stages_a_group() {
    let team = Team::new(2);
    let outsider = member(3);
    let members = team.statements();
    let values = BTreeMap::new();
    let refused = make_group(&GroupInput {
        vault_id: ID,
        group: "prod",
        members: &members,
        stager: (&outsider.key, &outsider.seed),
        values: &values,
    });
    assert!(refused.unwrap_err().contains("not a member"));
    // The old recipient names the stager, and the new key must be theirs.
    let wrong_seed = make_group(&GroupInput {
        vault_id: ID,
        group: "prod",
        members: &members,
        stager: (&team.members[0].key, &team.members[1].seed),
        values: &values,
    });
    assert!(wrong_seed.is_err());
}

#[test]
fn state_reports_missing_stale_and_current() {
    let team = Team::new(2);
    let s = team.stage(0);
    let (groups, statements) = (team.groups(), team.statements());
    let migration = types::Migration {
        groups: BTreeMap::from([("prod".to_string(), s)]),
        ..types::Migration::default()
    };
    let held = |secrets| Held {
        vault_id: ID,
        groups: &groups,
        secrets,
        statements: &statements,
    };
    assert_eq!(
        group_state(&held(&team.secrets), Some(&migration), "prod"),
        State::Current
    );
    assert_eq!(
        group_state(&held(&team.secrets), None, "prod"),
        State::Missing
    );
    let mut without = team.secrets.clone();
    without.remove("K1");
    assert!(matches!(
        group_state(&held(&without), Some(&migration), "prod"),
        State::Stale(_)
    ));
}
