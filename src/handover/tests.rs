// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::crypto::MurkIdentity;

const ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";

fn legacy() -> MurkIdentity {
    MurkIdentity::Age(crate::crypto::generate_age_identity())
}

fn key_of(id: &MurkIdentity) -> String {
    crate::recipients::canonical_recipient(&id.pubkey_string().unwrap()).into_owned()
}

fn handover(old: &MurkIdentity, seed: &pq::MemberSeed, generation: u64) -> StoredHandover {
    sign(ID, generation, old, seed).unwrap()
}

fn statement_bytes(stored: &StoredHandover) -> Vec<u8> {
    BASE64.decode(&stored.statement).unwrap()
}

/// `stored` with its statement replaced by `bytes`, re-signed by both keys,
/// so only the statement's form decides.
fn resigned(old: &MurkIdentity, seed: &pq::MemberSeed, bytes: &[u8]) -> StoredHandover {
    StoredHandover {
        statement: BASE64.encode(bytes),
        old_sig: old.signing_key().unwrap().sign(bytes),
        new_sig: BASE64.encode(
            seed.signing_key()
                .sign(SignatureContext::HANDOVER, bytes)
                .unwrap(),
        ),
    }
}

/// The statement bytes of `s` with the scheme `scheme`.
fn with_scheme(s: &Statement, scheme: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(TAG.as_bytes());
    out.push(0);
    out.extend_from_slice(&s.vault_id);
    put_prefixed(&mut out, scheme.as_bytes());
    put_prefixed(&mut out, s.old_recipient.as_bytes());
    put_prefixed(&mut out, &s.old_vk);
    put_prefixed(&mut out, s.new_recipient.as_bytes());
    put_prefixed(&mut out, &s.new_vk);
    out.extend_from_slice(&s.generation.to_be_bytes());
    out
}

/// Row PQ-HO-encoding: a handover statement is the M3 encoding (tag, zero
/// byte, vault id, the length-prefixed scheme, recipients and verifying
/// keys, and the 8-byte big-endian generation), and parses back to itself.
#[test]
fn row_pq_ho_encoding() {
    let (old, seed) = (legacy(), pq::MemberSeed::generate());
    let stored = handover(&old, &seed, 7);
    eprintln!("ROW PQ-HO-encoding DECISIVE");
    let h = verify(&stored, &key_of(&old), ID).unwrap();
    assert_eq!(h.generation(), 7);
    assert_eq!(h.old(), key_of(&old));
    assert_eq!(h.statement.new_recipient, seed.recipient().to_string());
    assert_eq!(
        h.statement.new_vk,
        seed.signing_key().verifying_key().to_bytes()
    );
    assert_eq!(h.old_vk_b64(), old.signing_key().unwrap().verifying_key());
    let bytes = statement_bytes(&stored);
    assert!(bytes.starts_with(b"murk.handover.v1\0"));
    assert_eq!(&bytes[17..33], &id_bytes(ID).unwrap());
    assert_eq!(&bytes[33..41], &(SCHEME.len() as u64).to_be_bytes());
    assert_eq!(&bytes[41..41 + SCHEME.len()], SCHEME.as_bytes());
    assert_eq!(&bytes[bytes.len() - 8..], &7u64.to_be_bytes());
    assert_eq!(h.digest, <[u8; 32]>::from(Sha256::digest(&bytes)));
    assert_eq!(Statement::parse(&bytes).unwrap().encode(), bytes);
}

/// Row PQ-HO-scheme. One scheme only: a statement naming any other,
/// `none-mldsa44.v1` (a handover without the legacy key's signature)
/// included, is refused as written by a newer murk, however well both keys
/// sign it.
#[test]
fn row_pq_ho_scheme() {
    let (old, seed) = (legacy(), pq::MemberSeed::generate());
    let s = Statement::parse(&statement_bytes(&handover(&old, &seed, 3))).unwrap();
    eprintln!("ROW PQ-HO-scheme DECISIVE");
    for scheme in [
        "none-mldsa44.v1",
        "ed25519-mldsa44.v2",
        "ed25519-mldsa65.v1",
        "",
    ] {
        let stored = resigned(&old, &seed, &with_scheme(&s, scheme));
        let err = verify(&stored, &key_of(&old), ID).unwrap_err();
        assert!(err.contains("written by a newer murk"), "{scheme}: {err}");
    }
}

#[test]
fn a_statement_whose_fields_are_not_canonical_is_refused() {
    let (old, seed) = (legacy(), pq::MemberSeed::generate());
    let s = Statement::parse(&statement_bytes(&handover(&old, &seed, 3))).unwrap();
    let refused = |bytes: Vec<u8>, what: &str| {
        let err = Statement::parse(&bytes).unwrap_err();
        assert!(err.contains(what), "{err}");
    };
    let mut upper = s.clone();
    upper.old_recipient = upper.old_recipient.to_ascii_uppercase();
    refused(upper.encode(), "form murk prints");
    let mut short_vk = s.clone().encode();
    short_vk.push(0);
    refused(short_vk, "last 8 bytes");
    let mut wrong_len = s.clone();
    wrong_len.new_vk.pop();
    refused(wrong_len.encode(), "1,312-byte");
    let mut not_pq = s.clone();
    not_pq.new_recipient = key_of(&legacy());
    refused(not_pq.encode(), "post-quantum recipient");
    let mut cut = s.encode();
    cut.truncate(cut.len() - 1);
    refused(cut, "last 8 bytes");
    let mut tag = s.encode();
    tag[0] ^= 1;
    refused(tag, "tag");
    let mut weak = s.clone();
    weak.old_vk = [0u8; 32];
    weak.old_vk[0] = 1; // the identity point: small order
    refused(weak.encode(), "old verifying key is refused");
}

/// Row PQ-HO-domain. A statement binds its vault, its generation and its
/// keys: replayed into another vault, re-dated to another generation,
/// stored under another legacy key, or carrying signatures of another
/// statement of the same keys, it is refused.
#[test]
fn row_pq_ho_domain() {
    let (old, seed) = (legacy(), pq::MemberSeed::generate());
    let stored = handover(&old, &seed, 3);
    let key = key_of(&old);
    eprintln!("ROW PQ-HO-domain DECISIVE");
    let err = verify(&stored, &key, OTHER_ID).unwrap_err();
    assert!(err.contains("another vault id"), "{err}");
    let err = verify(&stored, &key_of(&legacy()), ID).unwrap_err();
    assert!(err.contains("another legacy key"), "{err}");
    let mut redated = Statement::parse(&statement_bytes(&stored)).unwrap();
    redated.generation = 4;
    let mut moved = stored.clone();
    moved.statement = BASE64.encode(redated.encode());
    assert!(verify(&moved, &key, ID).is_err(), "a re-dated statement");
    let later = handover(&old, &seed, 9);
    for (old_sig, new_sig) in [
        (later.old_sig.clone(), stored.new_sig.clone()),
        (stored.old_sig.clone(), later.new_sig.clone()),
    ] {
        let swapped = StoredHandover {
            old_sig,
            new_sig,
            ..stored.clone()
        };
        assert!(
            verify(&swapped, &key, ID).is_err(),
            "a signature of another statement"
        );
    }
    let swapped = StoredHandover {
        old_sig: stored.new_sig.clone(),
        new_sig: stored.old_sig.clone(),
        ..stored.clone()
    };
    assert!(
        verify(&swapped, &key, ID).is_err(),
        "the signatures swapped"
    );
}

/// Row PQ-HO-signatures: both keys must sign. A statement whose legacy or
/// post-quantum signature is broken, or whose legacy signature another
/// legacy key made, is refused.
#[test]
fn row_pq_ho_signatures() {
    let (old, seed) = (legacy(), pq::MemberSeed::generate());
    let stored = handover(&old, &seed, 3);
    let key = key_of(&old);
    assert!(verify(&stored, &key, ID).is_ok());
    eprintln!("ROW PQ-HO-signatures DECISIVE");
    let mut broken = stored.clone();
    broken.old_sig = flip(&stored.old_sig);
    let err = verify(&broken, &key, ID).unwrap_err();
    assert!(err.contains("legacy key's signature"), "{err}");
    // Another holder of a legacy key signs for this one: refused.
    let mut foreign = stored.clone();
    foreign.old_sig = legacy()
        .signing_key()
        .unwrap()
        .sign(&statement_bytes(&stored));
    assert!(verify(&foreign, &key, ID).is_err());
}

fn flip(b64: &str) -> String {
    let mut sig = BASE64.decode(b64).unwrap();
    sig[0] ^= 1;
    BASE64.encode(sig)
}

/// Row PQ-HO-new-sig: the post-quantum key must sign too. A statement whose
/// `new_sig` is broken, or made by another post-quantum key, is refused.
#[test]
fn row_pq_ho_new_sig() {
    let (old, seed) = (legacy(), pq::MemberSeed::generate());
    let stored = handover(&old, &seed, 3);
    let key = key_of(&old);
    assert!(verify(&stored, &key, ID).is_ok());
    eprintln!("ROW PQ-HO-new-sig DECISIVE");
    let mut broken = stored.clone();
    broken.new_sig = flip(&stored.new_sig);
    let err = verify(&broken, &key, ID).unwrap_err();
    assert!(err.contains("post-quantum key's signature"), "{err}");
    let bytes = statement_bytes(&stored);
    let mut foreign = stored.clone();
    foreign.new_sig = BASE64.encode(
        pq::MemberSeed::generate()
            .signing_key()
            .sign(SignatureContext::HANDOVER, &bytes)
            .unwrap(),
    );
    assert!(verify(&foreign, &key, ID).is_err());
}

/// Domain separation: `new_sig` made under any other context (a vault
/// signature, a key bundle) does not verify, and a vault signature's message
/// never starts with the statement's tag.
#[test]
fn a_signature_under_another_context_is_refused() {
    let (old, seed) = (legacy(), pq::MemberSeed::generate());
    let stored = handover(&old, &seed, 3);
    let bytes = statement_bytes(&stored);
    for context in [SignatureContext::VAULT, SignatureContext::BUNDLE] {
        let mut other = stored.clone();
        other.new_sig = BASE64.encode(seed.signing_key().sign(context, &bytes).unwrap());
        let err = verify(&other, &key_of(&old), ID).unwrap_err();
        assert!(err.contains("post-quantum key's signature"), "{err}");
    }
    for prefix in [&b"murk.vault.sig.v1\n"[..], b"murk.vault.sig.v2\n"] {
        assert!(!bytes.starts_with(prefix));
    }
}

// ── Currency ──

struct Case {
    record: Record,
    live: Vec<Gap>,
}

impl Case {
    fn new() -> Self {
        Self {
            record: Record::new(ID),
            live: Vec::new(),
        }
    }

    fn judge(&self) -> Judge {
        Judge {
            id: ID.to_string(),
            record: RecordState::Valid(self.record.clone()),
            live: self.live.clone(),
        }
    }

    fn key(&mut self, h: &Handover) -> &mut KeyRecord {
        self.record.keys.entry(h.old().to_string()).or_default()
    }

    fn accept(&mut self, h: &Handover) {
        let seen = Seen {
            sha256: h.digest_hex(),
            generation: h.generation(),
        };
        self.key(h).statements.push(seen);
    }
}

fn verified(old: &MurkIdentity, seed: &pq::MemberSeed, generation: u64) -> Handover {
    verify(&handover(old, seed, generation), &key_of(old), ID).unwrap()
}

#[test]
fn an_accepted_statement_with_nothing_newer_is_current() {
    let old = legacy();
    let h = verified(&old, &pq::MemberSeed::generate(), 5);
    let mut c = Case::new();
    c.accept(&h);
    c.key(&h).removed.push(2);
    c.key(&h).readded.push(4);
    assert_eq!(c.judge().currency(&h), Ok(()));
}

/// SPEC.md, M4, Older murk: a vault whose meta holds no statement of a member
/// whose statement this machine accepted at an earlier generation lost it to
/// a save that dropped it. A removal or re-add of the key since ends a
/// statement for good, and a key outside the vault has none.
#[test]
fn a_statement_accepted_earlier_is_reported_as_dropped() {
    let (alice, bob) = (legacy(), legacy());
    let (a, b) = (key_of(&alice), key_of(&bob));
    let members: BTreeSet<String> = [a.clone(), b.clone()].into();
    let (ha, hb) = (
        verified(&alice, &pq::MemberSeed::generate(), 5),
        verified(&bob, &pq::MemberSeed::generate(), 7),
    );
    let mut c = Case::new();
    c.accept(&ha);
    c.accept(&hb);
    let lost = |c: &Case, generation| -> BTreeSet<String> {
        c.judge()
            .accepted_for(&members, generation)
            .into_iter()
            .collect()
    };
    assert_eq!(lost(&c, 9), members);
    assert_eq!(lost(&c, 6), [a.clone()].into(), "bob's came later");
    assert!(lost(&c, 4).is_empty(), "before either was made");
    c.key(&hb).removed.push(8);
    assert_eq!(lost(&c, 9), [a.clone()].into(), "bob's removal ended his");
    c.key(&ha).readded.push(5);
    assert!(lost(&c, 9).is_empty(), "a re-add at its generation ends it");
    let outside: BTreeSet<String> = [key_of(&legacy())].into();
    assert_eq!(c.judge().accepted_for(&outside, 9), Vec::<String>::new());
    let none = Judge {
        id: ID.to_string(),
        record: RecordState::Missing,
        live: Vec::new(),
    };
    assert_eq!(none.accepted_for(&members, 9), Vec::<String>::new());
}

/// Row PQ-HO-supersede: a statement `--replace` superseded is not current
/// where the replacement was recorded, and two statements for one key of one
/// generation with other bytes are both refused.
#[test]
fn row_pq_ho_supersede() {
    let old = legacy();
    let first = verified(&old, &pq::MemberSeed::generate(), 5);
    let second = verified(&old, &pq::MemberSeed::generate(), 9);
    let mut c = Case::new();
    c.accept(&first);
    c.accept(&second);
    eprintln!("ROW PQ-HO-supersede DECISIVE");
    assert_eq!(c.judge().currency(&first), Err(NotCurrent::Stale { at: 9 }));
    assert_eq!(c.judge().currency(&second), Ok(()));
    let one = verified(&old, &pq::MemberSeed::generate(), 5);
    let two = verified(&old, &pq::MemberSeed::generate(), 5);
    let mut c = Case::new();
    c.accept(&one);
    assert_eq!(c.judge().currency(&two), Err(NotCurrent::Stale { at: 5 }));
    c.accept(&two);
    assert_eq!(c.judge().currency(&one), Err(NotCurrent::Stale { at: 5 }));
}

/// Row PQ-HO-removal: a removal ends every earlier statement, also after a
/// re-add, and a statement of the generation of either is not after it.
#[test]
fn row_pq_ho_removal() {
    let old = legacy();
    let h = verified(&old, &pq::MemberSeed::generate(), 5);
    eprintln!("ROW PQ-HO-removal DECISIVE");
    for (removed, readded, at) in [
        (vec![5], vec![], 5),
        (vec![6], vec![8], 8),
        (vec![3], vec![5], 5),
    ] {
        let mut c = Case::new();
        c.accept(&h);
        c.key(&h).removed = removed;
        c.key(&h).readded = readded;
        assert_eq!(c.judge().currency(&h), Err(NotCurrent::Stale { at }));
    }
}

/// Row PQ-HO-gap, the `incomplete` and `covered` judgement. A pin past its
/// `covered` entry is noted as a gap at its generation, and the gap stays
/// once `covered` moves on; a gap refuses every statement it cannot exclude,
/// and only an accepted statement above its generation passes it, for its
/// own key only.
#[test]
fn row_pq_ho_gap() {
    let pin = |state: u8, generation| PinState {
        name: "0123456789abcdef.json".into(),
        generation: Some(generation),
        fork: String::new(),
        state: [state; 32],
    };
    let mut record = Record::new(ID);
    note_gaps(&mut record, &[pin(1, 7)], false);
    eprintln!("ROW PQ-HO-gap DECISIVE");
    assert_eq!(
        record.incomplete,
        vec![Gap {
            pin: "0123456789abcdef.json".into(),
            generation: 7
        }],
        "a pin the record never covered is a gap"
    );
    assert!(
        live_gaps(&record, vec![pin(1, 7)]).is_empty(),
        "now covered"
    );
    note_gaps(&mut record, &[pin(2, 10)], false);
    note_gaps(&mut record, &[pin(2, 10)], false);
    assert_eq!(
        record
            .incomplete
            .iter()
            .map(|g| g.generation)
            .collect::<Vec<_>>(),
        vec![7, 10],
        "each gap is noted once and stays"
    );
    assert_eq!(live_gaps(&record, vec![pin(3, 11)]).len(), 1);
    let mut fresh = Record::new(ID);
    note_gaps(&mut fresh, &[pin(1, 7)], true);
    assert_eq!(fresh.incomplete.len(), 1, "a new record covers no pin");

    let (alice, bob) = (legacy(), legacy());
    let old_bob = verified(&bob, &pq::MemberSeed::generate(), 5);
    let fresh_bob = verified(&bob, &pq::MemberSeed::generate(), 12);
    let alices = verified(&alice, &pq::MemberSeed::generate(), 4);
    let mut c = Case::new();
    c.accept(&old_bob);
    c.accept(&alices);
    c.record.add_gap("0123456789abcdef.json", 10);
    let uncovered = Err(NotCurrent::Uncovered {
        files: vec!["0123456789abcdef.json".into()],
    });
    assert_eq!(c.judge().currency(&old_bob), uncovered);
    assert_eq!(c.judge().currency(&alices), uncovered);
    // Above the gap but never accepted here: not proven here.
    assert_eq!(c.judge().currency(&fresh_bob), Err(NotCurrent::Unproven));
    c.accept(&fresh_bob);
    assert_eq!(c.judge().currency(&fresh_bob), Ok(()));
    assert_eq!(c.judge().currency(&alices), uncovered);
    assert!(matches!(
        c.judge().currency(&old_bob),
        Err(NotCurrent::Stale { .. })
    ));
    // A pin past its covered entry now is a gap too.
    let mut c = Case::new();
    c.accept(&alices);
    c.live.push(Gap {
        pin: "fedcba9876543210.json".into(),
        generation: 3,
    });
    assert_eq!(c.judge().currency(&alices), Ok(()));
    c.live[0].generation = 4;
    assert!(matches!(
        c.judge().currency(&alices),
        Err(NotCurrent::Uncovered { .. })
    ));
}

/// Row PQ-M4-gap-before-pair, SPEC.md, M3 (A gap stays) and M4 (What a stager
/// proves): a gap that covers a statement refuses it whether or not a
/// recording here accepted it. A statement no recording accepted, below a
/// gap, is `Uncovered`, not `Unproven`: the pair a member compares or gives
/// never stands in for what the record cannot exclude, so a stager never
/// wraps to it. Only a statement that nothing covers asks for a pair.
#[test]
fn row_pq_m4_gap_before_pair() {
    let bob = legacy();
    let h = verified(&bob, &pq::MemberSeed::generate(), 5);
    let wrappable = |judge: &Judge| {
        let standing = match judge.currency(&h) {
            Ok(()) => Standing::HandedOver(h.clone()),
            Err(why) => Standing::NotCurrent(h.clone(), why),
        };
        crate::migration::wrappable(&[(key_of(&bob), String::new(), standing)])
    };
    let gap = "0123456789abcdef.json";
    let uncovered = Err(NotCurrent::Uncovered {
        files: vec![gap.into()],
    });

    // A gap the record noted, and one a pin past its covered entry makes now.
    let mut c = Case::new();
    c.record.add_gap(gap, 10);
    eprintln!("ROW PQ-M4-gap-before-pair DECISIVE");
    assert_eq!(c.judge().currency(&h), uncovered);
    let w = wrappable(&c.judge());
    assert!(w.statements.is_empty() && w.unrecorded.is_empty(), "{w:?}");
    let mut c = Case::new();
    c.live.push(Gap {
        pin: gap.into(),
        generation: 5,
    });
    assert_eq!(c.judge().currency(&h), uncovered, "a gap at its generation");
    assert!(wrappable(&c.judge()).statements.is_empty());

    // Nothing covers it: no recording accepted it, so it needs a pair.
    let mut c = Case::new();
    c.record.add_gap(gap, 4);
    assert_eq!(c.judge().currency(&h), Err(NotCurrent::Unproven));
    let w = wrappable(&c.judge());
    assert!(w.statements.contains_key(&key_of(&bob)));
    assert!(w.unrecorded.contains(&key_of(&bob)));
    // Accepted, and nothing covers it: it counts without one.
    c.accept(&h);
    assert_eq!(c.judge().currency(&h), Ok(()));
    assert!(wrappable(&c.judge()).unrecorded.is_empty());
}

#[test]
fn no_record_or_an_unreadable_one_covers_nothing() {
    let h = verified(&legacy(), &pq::MemberSeed::generate(), 5);
    let judge = |record| Judge {
        id: ID.to_string(),
        record,
        live: Vec::new(),
    };
    assert_eq!(
        judge(RecordState::Missing).currency(&h),
        Err(NotCurrent::NoRecord)
    );
    let unreadable = judge(RecordState::Unreadable("v: 2 is not 1".into()));
    let Err(why) = unreadable.currency(&h) else {
        panic!("an unreadable record covers nothing");
    };
    assert!(matches!(why, NotCurrent::Unreadable { .. }));
    // The way out names the file and moving it aside; a handover alone
    // never helps, since the record never takes it.
    let msg = why.message(ID, &h, "alice");
    assert!(
        msg.contains(&format!("pq-{ID}.handovers")) || record_file(ID).is_none(),
        "{msg}"
    );
    assert!(msg.contains("Move the file aside"), "{msg}");
    assert!(!msg.starts_with("Ask"), "{msg}");
    assert!(
        unreadable
            .record_problem()
            .is_some_and(|p| p.contains("aside"))
    );
    assert!(
        judge(RecordState::Valid(Record::new(ID)))
            .record_problem()
            .is_none()
    );
}

/// A statement counts only once a recording on this machine accepted it
/// under the legacy key it holds for its key. One no recording accepted, a
/// statement another member planted with their own legacy key say, is
/// unproven, newest or not.
#[test]
fn an_unaccepted_statement_is_unproven() {
    let old = legacy();
    let genuine = verified(&old, &pq::MemberSeed::generate(), 5);
    let planted = verified(&old, &pq::MemberSeed::generate(), 8);
    let mut c = Case::new();
    c.accept(&genuine);
    assert_eq!(c.judge().currency(&genuine), Ok(()));
    assert_eq!(c.judge().currency(&planted), Err(NotCurrent::Unproven));
    assert_eq!(
        Case::new().judge().currency(&genuine),
        Err(NotCurrent::Unproven)
    );
}

#[test]
fn the_record_grammar_is_strict() {
    let mut r = Record::new(ID);
    let text = serde_json::to_string(&r).unwrap();
    let back: Record = serde_json::from_str(&text).unwrap();
    assert_eq!(back.check(ID), Ok(()));
    assert!(back.check(OTHER_ID).is_err());
    assert!(serde_json::from_str::<Record>(&text.replace("\"v\"", "\"x\":1,\"v\"")).is_err());
    assert!(serde_json::from_str::<Record>(r#"{"v":1,"vault_id":"x"}"#).is_err());
    r.covered.insert(
        "not-a-pin".into(),
        Covered {
            generation: 1,
            fork: String::new(),
            state_sha256: "0".repeat(64),
        },
    );
    assert!(r.check(ID).is_err());
}

// ── What a recording adds ──

fn pin_with(removed: &[(&str, u64)], signers: &[(&str, String)]) -> TrustPin {
    TrustPin {
        vault_id: ID.to_string(),
        generation: 20,
        removed: removed
            .iter()
            .map(|(k, g)| ((*k).to_string(), *g))
            .collect(),
        signers: signers
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect(),
        ..TrustPin::default()
    }
}

fn observed(generation: u64, members: &[&str], stored: &[(&str, StoredHandover)]) -> Observation {
    Observation {
        current: true,
        generation,
        members: members.iter().map(|m| (*m).to_string()).collect(),
        handovers: Some(types::Migration {
            handovers: stored
                .iter()
                .map(|(k, s)| ((*k).to_string(), s.clone()))
                .collect(),
            ..types::Migration::default()
        }),
    }
}

fn observe_into(record: &mut Record, before: &TrustPin, after: &TrustPin, o: Option<&Observation>) {
    observe(
        record,
        &PinWrite {
            id: ID,
            pin_file: Path::new("0123456789abcdef.json"),
            before: Some(before),
            after,
            after_state: [0; 32],
            observed: o,
        },
    );
}

/// Row PQ-HO-record: a recording adds to the record each removal and re-add
/// of a key it records (the pin's `removed` before and after its write), and
/// each statement it accepts, once.
#[test]
fn row_pq_ho_record() {
    let (bob, carol) = (legacy(), legacy());
    let (b, c) = (key_of(&bob), key_of(&carol));
    let bvk = bob.signing_key().unwrap().verifying_key();
    let stored = handover(&bob, &pq::MemberSeed::generate(), 15);
    let before = pin_with(&[(&c, 9)], &[]);
    let after = pin_with(&[(&b, 14)], &[(&b, bvk.clone())]);
    let mut record = Record::new(ID);
    let o = observed(16, &[&b], &[(&b, stored.clone())]);
    observe_into(&mut record, &before, &after, Some(&o));
    eprintln!("ROW PQ-HO-record DECISIVE");
    assert_eq!(record.keys[&b].removed, vec![14]);
    assert_eq!(record.keys[&c].readded, vec![16]);
    assert_eq!(record.keys[&b].statements.len(), 1);
    // The same recording again adds nothing new.
    let again = record.clone();
    observe_into(&mut record, &after, &after, Some(&o));
    assert_eq!(record, again);
}

/// Row PQ-HO-held: a recording accepts a statement only when this machine
/// holds its legacy verifying key for its key, from a member of the vault
/// it records, never dated after that vault.
#[test]
fn row_pq_ho_held() {
    let bob = legacy();
    let b = key_of(&bob);
    let bvk = bob.signing_key().unwrap().verifying_key();
    let stored = handover(&bob, &pq::MemberSeed::generate(), 15);
    let other_vk = legacy().signing_key().unwrap().verifying_key();
    let held = pin_with(&[], &[(&b, bvk.clone())]);
    let mut record = Record::new(ID);
    observe_into(
        &mut record,
        &held,
        &held,
        Some(&observed(16, &[&b], &[(&b, stored.clone())])),
    );
    assert_eq!(record.keys[&b].statements.len(), 1, "control: the held key");
    eprintln!("ROW PQ-HO-held DECISIVE");
    let cases = [
        // No key held for bob here.
        (
            pin_with(&[], &[]),
            observed(16, &[&b], &[(&b, stored.clone())]),
        ),
        // Another key held for bob.
        (
            pin_with(&[], &[(&b, other_vk)]),
            observed(16, &[&b], &[(&b, stored.clone())]),
        ),
        // Dated after the vault that carries it.
        (
            pin_with(&[], &[(&b, bvk.clone())]),
            observed(14, &[&b], &[(&b, stored.clone())]),
        ),
        // bob is not a member of the recorded vault.
        (
            pin_with(&[], &[(&b, bvk.clone())]),
            observed(16, &[], &[(&b, stored.clone())]),
        ),
    ];
    for (after, o) in cases {
        let mut record = Record::new(ID);
        observe_into(&mut record, &after, &after, Some(&o));
        assert!(record.keys.get(&b).is_none_or(|k| k.statements.is_empty()));
    }
}

/// Row PQ-HO-history: a history load (a recording that does not take the
/// vault as current) still adds every removal and re-add its pin write
/// records, so `covered` never moves past a removal the record lacks; it
/// accepts no statement.
#[test]
fn row_pq_ho_history() {
    let (bob, carol) = (legacy(), legacy());
    let (b, c) = (key_of(&bob), key_of(&carol));
    let bvk = bob.signing_key().unwrap().verifying_key();
    let stored = handover(&bob, &pq::MemberSeed::generate(), 6);
    let before = pin_with(&[(&c, 4)], &[(&b, bvk.clone())]);
    let after = pin_with(&[(&b, 9)], &[(&b, bvk)]);
    let mut o = observed(10, &[&b], &[(&b, stored)]);
    o.current = false;
    let mut record = Record::new(ID);
    observe_into(&mut record, &before, &after, Some(&o));
    eprintln!("ROW PQ-HO-history DECISIVE");
    assert_eq!(
        record.keys[&b].removed,
        vec![9],
        "the removal the pin records"
    );
    assert_eq!(
        record.keys[&c].readded,
        vec![10],
        "the re-add the pin records"
    );
    assert!(
        record.keys[&b].statements.is_empty(),
        "no statement from history"
    );
}
