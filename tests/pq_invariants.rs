// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The invariant harness of post-quantum vaults (format 4.0), written before
//! any 4.0 code exists so the implementation codes against it.
//!
//! SPEC.md ("Post-quantum vaults (format 4.0)", lines 895-1328) lists the
//! refusals a test must produce ("What must hold: tested refusals") and the
//! twelve properties the harness must check. Every one is a row of
//! `tests/invariant_rows.tsv` in state `pending`, run here through
//! `common::rows::check`: a normal run skips it, `MURK_ROWS=pending` runs it
//! and it reports whether it reached its decisive step and whether its
//! target holds, and never fails. Today every row stops at `murk init --pq`
//! and reports "did not reach its decisive step". When 4.0 lands, a row whose
//! target holds says so; flip it to `enforced` and add the patch its
//! `Mutant:` comment names under `tests/mutants/`.
//!
//! The pieces:
//!
//! - [`driver`]: the command-line surface the rows assume, in one place.
//! - [`keys`]: the key layer on the test side (seeds, ML-DSA-44, fingerprints,
//!   bundles), so the harness does not depend on murk's key module.
//! - [`vault4`]: the 4.0 file, opened without murk (ground truth for who can
//!   read what) and written by a member's own code (forgeries).
//! - [`forge`]: whole test-built 4.0 vaults and the edits of a malicious
//!   member or a keyless repo writer.
//! - [`world`]: the remote, the people and their machines.
//! - [`oracles`]: one oracle per property.
//! - `rows_*`: one row per tested refusal and per property.
//! - [`model`]: the seeded random sequences over the same model, with
//!   shrinking, run as row `PQ-model`.
//!
//! What SPEC.md leaves open, and what this harness assumes instead (each also
//! noted where it is used):
//!
//! - The width of the bundle's length prefix: 8 bytes big-endian, as the
//!   binding's.
//! - Which binding fields are length-prefixed: the audience name, the epoch
//!   and the secret name; the format byte, vault id and the two kind bytes
//!   are written bare.
//! - The signer fingerprint tag: `murk.signer.fp.v1`, the key layer's.
//! - The bundle context: `murk.enroll.bundle.v1` as SPEC.md says, where the
//!   key layer branch has `murk.bundle.v1`.
//! - The signed message's key order: the file's own order (the vault struct's
//!   field order), compact.
//! - The meta's field names and the `<hash>.pq.json` field names (see
//!   [`driver::PqRecords`]).
//! - A test-only stop hook for a save stopped at each publish point
//!   ([`driver::STOP_VAR`]).

mod common;

#[cfg(windows)]
#[path = "pq_invariants/conpty.rs"]
mod conpty;
#[path = "pq_invariants/driver.rs"]
mod driver;
#[path = "pq_invariants/forge.rs"]
mod forge;
#[path = "pq_invariants/forget.rs"]
mod forget;
#[path = "pq_invariants/grants.rs"]
mod grants;
#[path = "pq_invariants/json.rs"]
mod json;
#[path = "pq_invariants/keys.rs"]
mod keys;
#[path = "pq_invariants/model.rs"]
mod model;
#[path = "pq_invariants/oracles.rs"]
mod oracles;
#[path = "pq_invariants/rows_access.rs"]
mod rows_access;
#[path = "pq_invariants/rows_branches.rs"]
mod rows_branches;
#[path = "pq_invariants/rows_durability.rs"]
mod rows_durability;
#[path = "pq_invariants/rows_format.rs"]
mod rows_format;
#[path = "pq_invariants/rows_grid.rs"]
mod rows_grid;
#[path = "pq_invariants/rows_groups.rs"]
mod rows_groups;
#[path = "pq_invariants/rows_migration.rs"]
mod rows_migration;
#[path = "pq_invariants/rows_no_key.rs"]
mod rows_no_key;
#[path = "pq_invariants/rows_places.rs"]
mod rows_places;
#[path = "pq_invariants/rows_policy.rs"]
mod rows_policy;
#[path = "pq_invariants/rows_properties.rs"]
mod rows_properties;
#[path = "pq_invariants/rows_registry.rs"]
mod rows_registry;
#[path = "pq_invariants/rows_salvage.rs"]
mod rows_salvage;
#[path = "pq_invariants/rows_strict.rs"]
mod rows_strict;
#[path = "pq_invariants/rows_trust.rs"]
mod rows_trust;
#[path = "pq_invariants/rows_trustfile.rs"]
mod rows_trustfile;
#[path = "pq_invariants/rows_values.rs"]
mod rows_values;
#[path = "pq_invariants/selfcheck.rs"]
mod selfcheck;
#[path = "pq_invariants/strict.rs"]
mod strict;
#[path = "pq_invariants/terminal.rs"]
mod terminal;
#[path = "pq_invariants/vault4.rs"]
mod vault4;
#[path = "pq_invariants/world.rs"]
mod world;

use forge::Build;
use keys::Member;
use vault4::{Aud, Place, Slot, Vault4};

// ── The harness's own checks ──
//
// These run in every build: they need no 4.0 murk. Each shows that an
// oracle or a test-side primitive can fail, on a 4.0 file the harness built
// itself, so a pending row that reports a held target is not a vacuous one.

fn alice() -> Member {
    Member::new("alice")
}
fn bob() -> Member {
    Member::new("bob")
}
fn carol() -> Member {
    Member::new("carol")
}

/// A team vault with a group, a private value and a grant, as compliant
/// murk would write it.
fn built() -> (Vault4, Member) {
    let grant = Member::new("grant:ci");
    let v = Build::new(&[alice(), bob(), carol()])
        .group("prod", &[alice(), bob()])
        .shared("DB", "db-1")
        .grouped("prod", "STRIPE", "sk-1")
        .private(&carol(), "MINE", "c-1")
        .grant("ci", &grant, &["DB"], &alice())
        .file(&alice());
    (v, grant)
}

/// The key layer follows SPEC.md: one recipient has one verifying key, the
/// fingerprints round-trip, a bundle verifies only under the bundle context,
/// and a vault signature only under the vault context.
#[test]
fn key_layer_matches_the_spec() {
    let a = alice();
    assert_eq!(a.verifying_key().len(), keys::VK_LEN);
    assert_eq!(a.verifying_key(), Member::new("alice").verifying_key());
    assert_ne!(a.signer_fp(), bob().signer_fp());
    assert_eq!(
        keys::Fp::parse(&a.recipient_fp().to_string()),
        Some(a.recipient_fp())
    );
    let (recipient, vk, sig) = keys::parse_bundle(&a.bundle()).expect("a bundle parses");
    assert_eq!(recipient, a.recipient_str());
    let msg = keys::bundle_message(&recipient, &vk);
    assert!(keys::verify(&vk, keys::CTX_BUNDLE, &msg, &sig));
    assert!(
        !keys::verify(&vk, keys::CTX_VAULT, &msg, &sig),
        "a bundle signature verifies as a vault's"
    );
    let grant = Member::from_identity("again", &a.identity_string()).expect("an identity parses");
    assert_eq!(grant.recipient_fp(), a.recipient_fp());
}

/// The state oracles pass on a vault built as SPEC.md says, and its
/// signature verifies under its own `bindings`.
#[test]
fn state_oracles_accept_a_compliant_build() {
    let (v, grant) = built();
    let known = [alice(), bob(), carol(), grant.clone()];
    assert!(v.signature_verifies());
    let found = oracles::state(&v, &v.bytes(), &alice(), &known, &[grant]);
    assert!(found.is_empty(), "{found:#?}");
}

/// murk and the harness read each other's 4.0 files. A vault murk wrote
/// through `murk init --pq` and two saves passes every state oracle and the
/// strict grammar, its signature verifies on the test side, and its bytes
/// are the canonical file. A team vault the harness built (a group, a
/// private value of another member and a grant) loads in murk for alice,
/// who reads the shared and the group value and not carol's private one.
/// This check needs the 4.0 murk, unlike the others in this file.
#[test]
fn murk_and_the_harness_read_each_other_s_files() {
    let w = world::World::team(&["alice"]).expect("murk init --pq");
    let m = w.m("alice");
    driver::add(m, "DB", "db-1", None).need("add DB").unwrap();
    driver::add(m, "MINE", "mine-1", Some("me"))
        .need("add MINE")
        .unwrap();
    let bytes = m.vault();
    let v = Vault4::parse(&bytes).unwrap();
    assert!(v.signature_verifies());
    assert_eq!(v.bytes(), bytes, "murk writes the canonical file");
    let found = oracles::state(&v, &bytes, &w.key("alice"), &[w.key("alice")], &[]);
    assert!(found.is_empty(), "{found:#?}");

    let (built, _) = built();
    assert_eq!(alice().recipient_fp(), w.key("alice").recipient_fp());
    // Another vault id at this path: a fresh machine for it.
    w.wipe_trust("alice").unwrap();
    w.put("alice", &built.bytes()).unwrap();
    let ran = driver::load(m);
    assert!(ran.ok, "{}", ran.summary());
    let values = ran.values();
    assert_eq!(values.get("DB").map(String::as_str), Some("db-1"));
    assert_eq!(values.get("STRIPE").map(String::as_str), Some("sk-1"));
    assert!(!values.contains_key("MINE"), "carol's private value");
}

/// Property 1's oracle fails when a group value is sealed under the shared
/// key, and when a grant gets a stanza in the shared wrap.
#[test]
fn audience_oracle_fails_on_a_widened_value_and_a_grant_stanza() {
    let (v, grant) = built();
    let known = [alice(), bob(), carol(), grant.clone()];
    let id = v.vault_id().unwrap();
    let (epoch, _) = v.envelope(&Aud::Shared).unwrap();
    let key = v.audience_key(&Aud::Shared, &alice()).unwrap();

    // The prod value moved under the shared key: carol reads it.
    let mut widened = v.clone();
    let place = Place::Sealed(Aud::Group("prod".into()), Slot::Secret("STRIPE".into()));
    let b = vault4::binding(
        vault4::FORMAT_SEALED,
        &id,
        &Aud::Shared,
        Some(&epoch),
        &Slot::Secret("STRIPE".into()),
    );
    forge::set_place(
        &mut widened,
        &place,
        &vault4::seal(&key, &epoch, &b, b"sk-1"),
    )
    .unwrap();
    assert!(
        !oracles::p1_audience(&widened, &alice(), &known, std::slice::from_ref(&grant)).is_empty()
    );
    assert!(
        !oracles::p7_epochs(&widened).is_empty(),
        "a value under another audience's epoch"
    );

    // The grant in the shared wrap.
    let mut leaked = v.clone();
    let to: Vec<_> = [alice(), bob(), carol(), grant.clone()]
        .iter()
        .map(Member::recipient)
        .collect();
    let wrap = vault4::wrap(&to, &id, &Aud::Shared, &epoch, &key);
    forge::set_place(&mut leaked, &Place::Wrap(Aud::Shared), &wrap).unwrap();
    let found = oracles::p1_audience(&leaked, &alice(), &known, std::slice::from_ref(&grant));
    assert!(
        found.iter().any(|f| f.contains("a grant opens")),
        "{found:#?}"
    );
    let meta = leaked.meta(&alice()).unwrap();
    assert!(
        !oracles::p11_stanzas(&leaked, &meta).is_empty(),
        "four stanzas for three members"
    );
}

/// Property 2's oracle fails when a removed member keeps a stanza, and when
/// a value is written under a key they held.
#[test]
fn removal_oracle_fails_on_a_kept_stanza_and_a_retained_key() {
    let (v, _) = built();
    let retained = oracles::held_keys(&v, &carol());
    assert!(!retained.is_empty());
    // carol is still in the shared wrap: her removal did not rotate.
    let found = oracles::p2_removal(&v, &carol(), &retained, Some(&[Aud::Shared]));
    assert!(!found.is_empty());
    // A rotated vault without carol passes.
    let after = Build::new(&[alice(), bob()])
        .shared("DB", "db-2")
        .file(&alice());
    assert!(oracles::p2_removal(&after, &carol(), &retained, None).is_empty());
}

/// Property 3's oracle fails when a new member's key opens an older value.
#[test]
fn addition_oracle_fails_when_an_old_epoch_opens() {
    let (old, _) = built();
    let fresh = Build::new(&[alice(), bob(), carol(), Member::new("dave")])
        .shared("DB", "db-2")
        .file(&alice());
    assert!(
        oracles::p3_addition(std::slice::from_ref(&old), &fresh, &Member::new("dave")).is_empty()
    );
    // dave added by re-wrapping the old key (no rotation): he opens the old value.
    let id = old.vault_id().unwrap();
    let (epoch, _) = old.envelope(&Aud::Shared).unwrap();
    let key = old.audience_key(&Aud::Shared, &alice()).unwrap();
    let mut lazy = old.clone();
    let to: Vec<_> = [alice(), bob(), carol(), Member::new("dave")]
        .iter()
        .map(Member::recipient)
        .collect();
    forge::set_place(
        &mut lazy,
        &Place::Wrap(Aud::Shared),
        &vault4::wrap(&to, &id, &Aud::Shared, &epoch, &key),
    )
    .unwrap();
    assert!(!oracles::p3_addition(&[old], &lazy, &Member::new("dave")).is_empty());
}

/// Bound ciphertexts: a value moved to another name, or into another vault,
/// does not open there.
#[test]
fn a_moved_ciphertext_does_not_open() {
    let (v, _) = built();
    let place = Place::Sealed(Aud::Shared, Slot::Secret("DB".into()));
    let blob = v
        .ciphertexts()
        .into_iter()
        .find(|(p, _)| *p == place)
        .unwrap()
        .1;
    assert!(v.open_as(&place, &blob, &alice()).is_some());
    let other = Place::Sealed(Aud::Shared, Slot::Secret("OTHER".into()));
    assert!(v.open_as(&other, &blob, &alice()).is_none());
    let scoped = Place::Direct(carol().recipient_fp(), Slot::Secret("MINE".into()));
    let seal = v
        .ciphertexts()
        .into_iter()
        .find(|(p, _)| *p == scoped)
        .unwrap()
        .1;
    assert!(v.open_as(&scoped, &seal, &carol()).is_some());
    let moved = Place::Direct(carol().recipient_fp(), Slot::Secret("DB".into()));
    assert!(v.open_as(&moved, &seal, &carol()).is_none());
}

/// Property 5's publish oracle fails on an entry the writer holds on
/// another's word, and Property 4's on a replaced pair.
#[test]
fn registry_oracles_fail_on_a_vouched_entry_and_a_replaced_pair() {
    let (mut v, _) = built();
    let rogue = keys::SigningKey::rogue("carol-by-bob");
    forge::plant_entry(&mut v, &carol().recipient_fp(), &rogue, &bob());
    let records = driver::PqRecords {
        kind: "4.0".into(),
        pairs: vec![driver::PairRecord {
            recipient: carol().recipient_fp().to_string(),
            signer: carol().signer_fp().to_string(),
            independent: true,
            added_by: None,
            verified: true,
        }],
        ..Default::default()
    };
    assert!(!oracles::p5_published(&v, &bob(), Some(&records)).is_empty());
    let mut replaced = records.clone();
    replaced.pairs[0].signer = rogue.fingerprint().to_string();
    assert!(!oracles::p4_pairs(&records, &replaced).is_empty());
    assert!(oracles::p4_pairs(&records, &records).is_empty());
}

/// Property 8's variants are each refused by the test-side check of a vault
/// signature, and the original verifies; a re-signed copy keeps the fork
/// fingerprint.
#[test]
fn signature_variants_fail_the_test_side_check() {
    let (v, _) = built();
    for (what, bytes) in oracles::p8_variants(&v, &alice()) {
        let parsed = Vault4::parse(&bytes).unwrap();
        assert!(!parsed.signature_verifies(), "{what} verifies");
    }
    let mut again = v.clone();
    again.sign(&alice());
    assert_ne!(again.sig(), v.sig(), "ML-DSA signs hedged");
    assert_eq!(again.fork_fp(), v.fork_fp());
}

/// Property 12's oracle fails above 8 MiB.
#[test]
fn size_oracle_fails_above_eight_mib() {
    assert!(oracles::p12_size(&vec![b' '; vault4::BLOB_LIMIT], "x").is_empty());
    assert!(!oracles::p12_size(&vec![b' '; vault4::BLOB_LIMIT + 1], "x").is_empty());
}
