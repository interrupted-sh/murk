// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::seal::FORMAT_DIRECT;
use super::writing::new_vault;
use super::*;
use age::secrecy::ExposeSecret;
use std::io::Write;

#[test]
fn key_text_must_be_post_quantum() {
    let seed = MemberSeed::from_bytes([3; 32]);
    let text = format!("# murk-grant-id: ci\n{}\n", seed.identity_string().as_str());
    let back = seed_from_key_text(&text).unwrap();
    assert_eq!(back.as_bytes(), seed.as_bytes());
    let legacy = crate::crypto::generate_age_identity();
    let err = seed_from_key_text(legacy.to_string().expose_secret())
        .err()
        .unwrap();
    assert!(err.contains("not post-quantum"), "{err}");
}

/// The bundle line parses as SPEC.md says and its signature verifies
/// only under the bundle context.
#[test]
fn bundle_is_signed_under_the_bundle_context() {
    let me = Member::new(MemberSeed::from_bytes([5; 32]));
    let line = me.bundle().unwrap();
    let body = STANDARD
        .decode(line.strip_prefix(BUNDLE_PREFIX).unwrap())
        .unwrap();
    let r = me.recipient.to_string();
    let len = usize::try_from(u64::from_be_bytes(body[..8].try_into().unwrap())).unwrap();
    assert_eq!(len, r.len());
    assert_eq!(&body[8..8 + len], r.as_bytes());
    let vk_end = 8 + len + crate::pq::PqVerifyingKey::LEN;
    assert_eq!(&body[8 + len..vk_end], me.verifying_key.as_slice());
    let sig = &body[vk_end..];
    assert_eq!(sig.len(), format::SIG_LEN);
    let mut msg = SignatureContext::BUNDLE.as_str().as_bytes().to_vec();
    msg.push(0);
    msg.extend_from_slice(&body[..vk_end]);
    let vk = crate::pq::PqVerifyingKey::from_bytes(&me.verifying_key).unwrap();
    assert!(vk.verify(SignatureContext::BUNDLE, &msg, sig));
    assert!(!vk.verify(SignatureContext::VAULT, &msg, sig));
}

const GA: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const GB: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
const GC: &str = "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA";
const GD: &str = "SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA";

fn gsig(n: char) -> String {
    format!("SHA256:{}", n.to_string().repeat(42) + "A")
}

/// Records where A, B, C and D are trusted, A's pair is confirmed here
/// and the others' are on A's word.
fn group_records() -> PqTrust {
    let mut r = PqTrust::fresh("0123456789abcdef0123456789abcdef");
    r.trusted = [GA, GB, GC, GD].into_iter().map(String::from).collect();
    r.record_pair(GA, &gsig('a'), None).unwrap();
    for (k, c) in [(GB, 'b'), (GC, 'c'), (GD, 'd')] {
        r.record_pair(k, &gsig(c), Some(GA)).unwrap();
    }
    r
}

fn gset(keys: &[&str]) -> BTreeSet<String> {
    keys.iter().map(|k| (*k).to_string()).collect()
}

/// Whether the load's group judgement on `branch` accepts a revision
/// signed by `signer` whose `g` is `members` under a key this machine
/// never saw.
fn load_accepts(r: &PqTrust, branch: &str, g: &str, signer: &str, members: &[&str]) -> bool {
    let env = |e: &str| format::Envelope {
        epoch: e.repeat(32),
        wrap: String::new(),
    };
    let envelopes = format::Envelopes {
        shared: env("1"),
        groups: BTreeMap::from([(g.to_string(), env("2"))]),
    };
    let groups = registry::GroupMap::from([(g.to_string(), gset(members))]);
    let commits = BTreeMap::new();
    let listed = gset(&[GA, GB, GC, GD]);
    let input = Input {
        name: "the vault",
        signer: signer.to_string(),
        groups: Some(&groups),
        envelopes: &envelopes,
        commits: &commits,
        generation: None,
        fork: None,
        accepted: false,
        makers: BTreeMap::new(),
    };
    check_group_changes(
        &GroupRecords::of(r, Some(branch)),
        Some((r, None)),
        &groups,
        &envelopes,
        &commits,
        &KnownKeys::of(Some(r), &[], Some(branch)),
        &[input],
        None,
        &listed,
        Path::new(".murk"),
        "on this machine",
        None,
    )
    .is_ok()
}

/// One row of the G9 table: what, the records, the branch, the group, the
/// maker and the judged group's members.
type Case<'a> = (&'a str, PqTrust, &'a str, &'a str, &'a str, Vec<&'a str>);

/// Row PQ-T-group-mark-only:g9-table. `murk trust`'s review asks
/// [`GroupRecords::is_member`] whether a new key's maker is a member of
/// its group; for every case the answer is the load's verdict on that
/// maker's new key (rule 9 under Trust in a 4.0 vault, G9): a group held
/// only at a mark, a key listed only at another branch's mark of a group
/// the recorded groups hold, a maker recorded as removed from the group,
/// and a pair vouched from outside the group, each with a member who
/// loads beside it.
#[test]
fn row_pq_t_group_mark_only_g9_table() {
    let mut cases: Vec<Case<'_>> = Vec::new();
    let mut mark_only = group_records();
    mark_only.groups_at_mark.insert(
        "feature".into(),
        registry::GroupMap::from([("g2".into(), gset(&[GA, GC]))]),
    );
    cases.push((
        "mark-only member",
        mark_only.clone(),
        "other",
        "g2",
        GC,
        vec![GA, GC],
    ));
    cases.push((
        "mark-only outsider",
        mark_only,
        "other",
        "g2",
        GB,
        vec![GA, GB, GC],
    ));
    let mut readd = group_records();
    readd.groups.insert("prod".into(), gset(&[GA, GC]));
    readd.groups_at_mark.insert(
        "feature".into(),
        registry::GroupMap::from([("prod".into(), gset(&[GA, GB, GC]))]),
    );
    cases.push((
        "recorded member",
        readd.clone(),
        "main",
        "prod",
        GC,
        vec![GA, GC],
    ));
    cases.push((
        "member only at another mark",
        readd,
        "main",
        "prod",
        GB,
        vec![GA, GB, GC],
    ));
    let mut removed = group_records();
    removed.groups.insert("prod".into(), gset(&[GA, GC]));
    removed.record_group_removal("prod", GC, 3);
    cases.push((
        "maker removed from the group",
        removed,
        "main",
        "prod",
        GC,
        vec![GA, GC],
    ));
    let mut vouched = group_records();
    vouched.pairs.retain(|p| p.recipient != GC);
    vouched.record_pair(GC, &gsig('c'), Some(GB)).unwrap();
    vouched.groups_at_mark.insert(
        "feature".into(),
        registry::GroupMap::from([("g2".into(), gset(&[GA, GC, GD]))]),
    );
    cases.push((
        "pair vouched from outside",
        vouched.clone(),
        "feature",
        "g2",
        GC,
        vec![GA, GC, GD],
    ));
    cases.push((
        "pair vouched by a member",
        vouched,
        "feature",
        "g2",
        GD,
        vec![GA, GC, GD],
    ));
    eprintln!("ROW PQ-T-group-mark-only:g9-table DECISIVE");
    let mut seen = BTreeSet::new();
    for (what, r, branch, g, signer, members) in &cases {
        let loads = load_accepts(r, branch, g, signer, members);
        let groups = registry::GroupMap::from([((*g).to_string(), gset(members))]);
        let member = GroupRecords::of(r, Some(branch)).is_member(
            r,
            g,
            signer,
            Some(&groups),
            &gset(&[GA, GB, GC, GD]),
        );
        assert_eq!(member, loads, "{what}: the review's answer is the load's");
        seen.insert(loads);
    }
    assert_eq!(seen.len(), 2, "the table has members and non-members");
}

/// Row PQ-T-group-mark-only:pending-timing. When the cut of a removal is
/// written (rule 9 under Trust in a 4.0 vault, G5): a pending removal
/// counts at every judgement; its cut is written when it commits or
/// when a re-add lifts it, whichever comes first; a pending removal
/// discarded after a failed rename cuts nothing.
#[test]
fn row_pq_t_group_mark_only_pending_timing() {
    let marked = || {
        let mut r = group_records();
        r.groups_at_mark.insert(
            "feature".into(),
            registry::GroupMap::from([("g2".into(), gset(&[GA, GB]))]),
        );
        r.deleted_groups.insert("g9".into(), gset(&[GA, GB]));
        r.pending_removals.push(pqtrust::PendingRemoval {
            key: GB.into(),
            generation: 4,
            path: "/v/.murk".into(),
        });
        r
    };
    let own = registry::GroupMap::from([("g2".into(), gset(&[GA, GB]))]);
    let listed = gset(&[GA, GB]);
    let member = |r: &PqTrust| {
        GroupRecords::of(r, Some("other")).is_member(r, "g2", GB, Some(&own), &listed)
    };
    let held = |r: &PqTrust| {
        r.groups_at_mark["feature"]["g2"].contains(GB)
            || r.deleted_groups.get("g9").is_some_and(|d| d.contains(GB))
    };
    let pending = marked();
    assert!(held(&pending), "the pending write cuts nothing yet");
    eprintln!("ROW PQ-T-group-mark-only:pending-timing DECISIVE");
    assert!(
        !member(&pending),
        "a pending removal counts at every judgement"
    );
    // (a) A re-add lifts the pending removal before any commit.
    let mut lifted = marked();
    lifted.lift_removal(GB);
    assert!(!lifted.is_removed(GB));
    assert!(!held(&lifted), "the lift cuts before it lifts");
    assert!(
        !member(&lifted),
        "the re-added key has no standing from the mark"
    );
    // (b) Its own save discards it after a failed rename.
    let mut discarded = marked();
    discarded.pending_removals.clear();
    assert!(
        held(&discarded) && member(&discarded),
        "a discarded removal cuts nothing"
    );
    // (c) A later write commits it.
    let mut committed = marked();
    committed.commit_pending();
    assert!(!held(&committed), "the commit cuts");
    committed.lift_removal(GB);
    assert!(
        !member(&committed),
        "a re-add after the commit restores nothing"
    );
}

/// A one-member vault with a shared value `DB` and a private value
/// `MINE`, as murk writes it, with its member and meta.
fn fixture() -> (Member, Vault4, Meta4) {
    let me = Member::new(MemberSeed::from_bytes([11; 32]));
    let (mut v, meta) = new_vault(&me, "alice", ".murk".into(), String::new()).unwrap();
    let id = v.vault_id();
    let key = AudienceKey::unwrap(
        &me.seed.identity(),
        &id,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).unwrap(),
        &b64d(&v.body.envelopes.shared.wrap),
        BTreeSet::from([me.fp]),
    )
    .unwrap()
    .unwrap();
    let db = STANDARD.encode(key.seal(&id, &Slot::Secret("DB"), b"db-1"));
    let mine = STANDARD
        .encode(seal::own_seal(&me.recipient, &me.seed.owner_key(), &id, "MINE", b"mine").unwrap());
    v.body.secrets.insert(
        "DB".into(),
        crate::types::SecretEntry {
            shared: db,
            ..Default::default()
        },
    );
    v.body.secrets.insert(
        "MINE".into(),
        crate::types::SecretEntry {
            private: BTreeMap::from([(fp_text(&me.fp), mine)]),
            ..Default::default()
        },
    );
    v.sign(&me.recipient_fp(), &me.seed.signing_key()).unwrap();
    (me, v, meta)
}

fn resigned(mut v: Vault4, me: &Member) -> Vault4 {
    v.sign(&me.recipient_fp(), &me.seed.signing_key()).unwrap();
    v
}

fn refused(v: &Vault4, says: &str) {
    let err = check::header(v)
        .err()
        .unwrap_or_else(|| panic!("{says}: loaded"));
    assert!(err.contains(says), "{says}: {err}");
}

fn age_to(to: &[age::pq::Recipient], plain: &[u8]) -> String {
    let enc = age::Encryptor::with_recipients(to.iter().map(|r| r as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(plain).unwrap();
    w.finish().unwrap();
    STANDARD.encode(out)
}

/// SPEC.md, Load-time validation of a 4.0 vault: each check refuses a
/// signed file that breaks it, and the unchanged file passes.
#[test]
fn load_time_validation_refuses_each_broken_rule() {
    let (me, v, meta) = fixture();
    let h = check::header(&v).unwrap();
    check::meta(&v, &h, &meta).unwrap();
    assert_eq!(h.signer, me.fp);
    let other = Member::new(MemberSeed::from_bytes([12; 32]));

    // A key that is not post-quantum.
    let mut x = v.clone();
    let legacy = crate::crypto::generate_age_identity()
        .to_public()
        .to_string();
    x.body.recipients.push(legacy);
    refused(&resigned(x, &me), "not post-quantum");

    // A value under an epoch that is not its audience's current one.
    let mut x = v.clone();
    let mut blob = b64d(&x.body.secrets["DB"].shared);
    blob[1..17].copy_from_slice(&[0xee; 16]);
    x.body.secrets.get_mut("DB").unwrap().shared = STANDARD.encode(blob);
    refused(&resigned(x, &me), "not the audience's current epoch");

    // A wrap with a stanza more than its audience.
    let mut x = v.clone();
    x.body.envelopes.shared.wrap = age_to(&[me.recipient.clone(), other.recipient.clone()], b"k");
    refused(&resigned(x, &me), "stanzas for an audience of 1");

    // A direct seal whose stanza is a p256 post-quantum (plugin) tag.
    let mut x = v.clone();
    let seal_text = &x.body.secrets["MINE"].private[&fp_text(&me.fp)];
    let file = String::from_utf8_lossy(&b64d(seal_text)).into_owned();
    let retagged = file.replacen("-> mlkem768x25519 ", "-> mlkem768p256tag ", 1);
    assert_ne!(file, retagged);
    x.body
        .secrets
        .get_mut("MINE")
        .unwrap()
        .private
        .insert(fp_text(&me.fp), STANDARD.encode(retagged));
    refused(&resigned(x, &me), "not post-quantum");

    // Signatures: another context, another view, none.
    let mut x = v.clone();
    let sig = me
        .seed
        .signing_key()
        .sign(SignatureContext::BUNDLE, &x.signed_message())
        .unwrap();
    x.sig.as_mut().unwrap().sig = STANDARD.encode(sig);
    refused(&x, "does not verify");
    let mut x = v.clone();
    x.sig.as_mut().unwrap().v = 2;
    refused(&x, check::TAMPERED);
    x.sig.as_mut().unwrap().v = 4;
    refused(&x, "newer murk");
    let mut x = v.clone();
    x.sig = None;
    refused(&x, "must be signed");
    let mut x = v.clone();
    x.body.generation += 1;
    refused(&x, "does not verify");

    // One verifying key for two recipients.
    let mut x = v.clone();
    x.body.recipients.push(other.recipient.to_string());
    x.body
        .bindings
        .insert(fp_text(&other.fp), STANDARD.encode(&me.verifying_key));
    refused(&resigned(x, &me), "same verifying key");

    // A live reference to a key that is not a recipient.
    let mut x = v.clone();
    x.body
        .bindings
        .insert(fp_text(&other.fp), STANDARD.encode(&other.verifying_key));
    refused(&resigned(x, &me), "not a recipient");
}

/// The checks once the meta is open: `agents` against the grants, and
/// the group envelopes against the groups.
#[test]
fn meta_checks_refuse_a_grant_or_group_the_meta_does_not_hold() {
    let (me, v, meta) = fixture();
    let grant = Member::new(MemberSeed::from_bytes([13; 32]));
    let id = v.vault_id();
    let mut x = v.clone();
    x.body.recipients.push(grant.recipient.to_string());
    let b = seal::binding(
        FORMAT_DIRECT,
        &id,
        &Aud::Private(grant.fp),
        None,
        &Slot::GrantRecord,
    );
    x.body.agents.insert(
        fp_text(&grant.fp),
        STANDARD.encode(seal::direct_seal(&grant.recipient, &b, b"{}").unwrap()),
    );
    let x = resigned(x, &me);
    let h = check::header(&x).unwrap();
    let err = check::meta(&x, &h, &meta).unwrap_err();
    assert!(err.contains("not exactly the grants"), "{err}");

    let mut x = v.clone();
    x.body.envelopes.groups.insert(
        "prod".into(),
        format::Envelope {
            epoch: "00".repeat(16),
            wrap: age_to(std::slice::from_ref(&me.recipient), b"k"),
        },
    );
    let x = resigned(x, &me);
    let h = check::header(&x).unwrap();
    let err = check::meta(&x, &h, &meta).unwrap_err();
    assert!(err.contains("group envelopes"), "{err}");
}

/// `fixture()`'s vault `v`, opened by its member `me`.
fn opened(me: &Member, v: &Vault4, meta: &Meta4) -> Opened {
    let h = check::header(v).unwrap();
    let groups = check::meta(v, &h, meta).unwrap();
    let id = v.vault_id();
    let shared = AudienceKey::unwrap(
        &me.seed.identity(),
        &id,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).unwrap(),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .unwrap()
    .unwrap();
    Opened {
        values: BTreeMap::from([("DB".into(), Zeroizing::new("db-1".to_string()))]),
        private: BTreeMap::from([("MINE".into(), Zeroizing::new("mine".to_string()))]),
        repair: BTreeSet::new(),
        grouped: BTreeMap::new(),
        keys: BTreeMap::from([(Aud::Shared, shared)]),
        file: v.clone(),
        header: h,
        meta: meta.clone(),
        groups,
        warnings: Vec::new(),
        commits: BTreeMap::new(),
        records: None,
        git_place: Place::NotARepo,
        place: places::PlaceInfo {
            place: pqtrust::Place {
                repo: None,
                path: "/x/.murk".into(),
            },
            state: places::State::NoRecords,
        },
        judged: None,
        compared_unchecked: Vec::new(),
    }
}

/// A vault with `migrated` signs and verifies, and a save carries
/// `migrated` byte for byte, whether it adds, changes or removes a value
/// (SPEC.md, M5).
#[test]
fn a_save_carries_migrated_byte_for_byte() {
    let (me, mut v, meta) = fixture();
    let moved = format::sample_migrated(&v.body.vault_id, 2);
    v.body.migrated = Some(moved.clone());
    v.body.generation = moved.base_generation + 1;
    let v = resigned(v, &me);
    check::header(&v).unwrap();
    assert_eq!(format::parse(&v.to_bytes()).unwrap(), v);

    // The signature covers it: a record that was changed or dropped
    // after signing does not verify.
    let mut changed = v.clone();
    changed.body.migrated.as_mut().unwrap().base_generation += 1;
    refused(&changed, "the vault signature does not verify");
    let mut dropped = v.clone();
    dropped.body.migrated = None;
    refused(&dropped, "the vault signature does not verify");
    // A vault `new_vault` makes (`murk init --pq`) has none.
    let (_, plain, _) = fixture();
    assert_eq!(plain.body.migrated, None);

    let o = opened(&me, &v, &meta);
    let bindings = v.body.bindings.clone();
    let json = serde_json::to_string(&moved).unwrap();
    let carried = |next: &Vault4| {
        assert_eq!(next.body.migrated.as_ref(), Some(&moved));
        // Byte for byte: the signed message ends in the record as it was.
        let msg = String::from_utf8(next.signed_message()).unwrap();
        assert!(msg.ends_with(&format!(",\"migrated\":{json}}}")), "{msg}");
        assert_eq!(
            format::parse(&next.to_bytes()).unwrap().body.migrated,
            Some(moved.clone())
        );
        check::header(next).unwrap();
    };
    let mut c = Changes::of(&o);
    c.values.insert("DB".into(), Zeroizing::new("db-2".into()));
    c.values.insert("NEW".into(), Zeroizing::new("n".into()));
    let next_m = next_members(&o, &c, None).unwrap();
    let (next, next_meta) = next_revision(&o, &me, &c, next_m, bindings.clone(), 6).unwrap();
    carried(&next);
    check_publish(&next, &next_meta).unwrap();

    let mut c = Changes::of(&o);
    c.remove("DB");
    let next_m = next_members(&o, &c, None).unwrap();
    let (next, next_meta) = next_revision(&o, &me, &c, next_m, bindings, 7).unwrap();
    carried(&next);
    check_publish(&next, &next_meta).unwrap();
}

/// A save keeps every ciphertext it does not change, seals a changed
/// value under the current epoch, and the result passes every check.
#[test]
fn the_next_revision_keeps_unchanged_ciphertexts() {
    let (me, v, meta) = fixture();
    let o = opened(&me, &v, &meta);
    let id = v.vault_id();
    let mut c = Changes::of(&o);
    c.values.insert("NEW".into(), Zeroizing::new("n".into()));
    let bindings = v.body.bindings.clone();
    let next_m = next_members(&o, &c, None).unwrap();
    let (next, _) = next_revision(&o, &me, &c, next_m, bindings.clone(), 2).unwrap();
    assert_eq!(next.body.secrets["DB"], v.body.secrets["DB"]);
    assert_eq!(next.body.secrets["MINE"], v.body.secrets["MINE"]);
    assert_eq!(next.body.meta, v.body.meta);
    check_publish(&next, &meta).unwrap();
    let blob = b64d(&next.body.secrets["NEW"].shared);
    assert_eq!(
        &**o.keys[&Aud::Shared]
            .open(&id, &Slot::Secret("NEW"), &blob)
            .unwrap(),
        b"n"
    );

    let mut c = Changes::of(&o);
    c.remove("DB");
    let next_m = next_members(&o, &c, None).unwrap();
    let (next, _) = next_revision(&o, &me, &c, next_m, bindings, 3).unwrap();
    assert!(!next.body.secrets.contains_key("DB"));
    check_publish(&next, &meta).unwrap();
}

/// Salvage counts as removed a removal the read-only load of a just
/// pulled revoke computes, and a revision's recipient the current vault
/// no longer lists, besides the recorded and pending removals; a member
/// still listed, or one dropped only by a vault this machine already
/// accepted past, is not counted.
#[test]
fn salvage_counts_just_pulled_removals() {
    let k = |c: char| format!("SHA256:{}", c.to_string().repeat(43));
    let mut r = PqTrust::fresh("0123456789abcdef0123456789abcdef");
    r.generation = 5;
    r.trusted = [k('A'), k('B'), k('C')].into();
    r.removed.push(pqtrust::Removal { key: k('E'), at: 3 });
    r.pending_removals.push(pqtrust::PendingRemoval {
        key: k('F'),
        generation: 4,
        path: "/v/.murk".into(),
    });
    let current: BTreeSet<String> = [k('A'), k('B')].into();
    let rev: BTreeSet<String> = [k('A'), k('B'), k('C'), k('D')].into();
    let pulled = salvage_removed(&r, &current, 6, &rev);
    assert_eq!(pulled, [k('C'), k('D'), k('E'), k('F')].into());
    // Not newer than what this machine accepted: only the revision's
    // recipients the current vault lacks, and the recorded removals.
    let rev: BTreeSet<String> = [k('A'), k('B')].into();
    let seen = salvage_removed(&r, &current, 5, &rev);
    assert_eq!(seen, [k('E'), k('F')].into());
}

/// Every file under `dir` with its bytes.
fn files_under(dir: &std::path::Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// Rule 8: [`trust`], the library's `murk trust`, refuses a
/// `MURK_TRUSTED_SIGNERS` that names no signer for every caller, not only
/// for the command that checks it first: it asks nothing and writes nothing.
#[test]
fn trust_refuses_an_unusable_trusted_signers_list_and_writes_nothing() {
    let _lock = crate::testutil::ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _home = crate::testutil::temp_home();
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let (me, v, _) = fixture();
    let path = home.join("repo").join(".murk");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, v.to_bytes()).unwrap();
    let before = files_under(&home);
    unsafe { std::env::set_var(crate::trust::TRUSTED_SIGNERS_VAR, "") };
    let refused = trust(
        &path,
        &me,
        &[],
        None,
        |_| panic!("asked to confirm"),
        |_| panic!("asked to verify"),
    );
    unsafe { std::env::remove_var(crate::trust::TRUSTED_SIGNERS_VAR) };
    let Err(err) = refused else {
        panic!("an empty MURK_TRUSTED_SIGNERS is refused")
    };
    assert!(
        err.contains("MURK_TRUSTED_SIGNERS is set but names no signer"),
        "{err}"
    );
    assert_eq!(files_under(&home), before, "nothing is written");
}

/// The version first: `murk trust`'s early check of `MURK_TRUSTED_SIGNERS`
/// refuses a file from a newer murk as one, even with an empty variable.
#[test]
fn trust_signers_check_says_a_newer_file_first() {
    let _lock = crate::testutil::ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _home = crate::testutil::temp_home();
    let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
    let (_, v, _) = fixture();
    let text = String::from_utf8(v.to_bytes()).unwrap();
    let newer = text.replacen("\"version\": \"4.0\"", "\"version\": \"5.0\"", 1);
    assert_ne!(newer, text, "the fixture names its version");
    let path = home.join(".murk");
    std::fs::write(&path, newer).unwrap();
    unsafe { std::env::set_var(crate::trust::TRUSTED_SIGNERS_VAR, "") };
    let refused = trust_signers_usable(&path);
    unsafe { std::env::remove_var(crate::trust::TRUSTED_SIGNERS_VAR) };
    let Err(err) = refused else {
        panic!("a newer file is refused")
    };
    assert!(err.contains("written by a newer murk"), "{err}");
}
