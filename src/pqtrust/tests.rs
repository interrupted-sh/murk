// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::hooks::lineage_cache;
use super::reads::legacy_too_large;
use super::*;
use crate::vault4::places;

/// The kept 3.x records are written once while a trust file accounts for
/// them; a copy with no trust file beside it comes from a first
/// recording that was abandoned, and the next one replaces it.
#[test]
fn a_kept_copy_with_no_trust_file_is_replaced_and_one_with_it_stays() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join("pq-00112233445566778899aabbccddeeff.legacy");
    write_legacy_once(&path, b"first", false).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"first");
    write_legacy_once(&path, b"second", false).unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"second",
        "a copy no trust file accounts for is replaced"
    );
    write_legacy_once(&path, b"third", true).unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"second",
        "a copy a trust file accounts for stays as it is"
    );
}

/// Row PQ-M10-recover-legacy, SPEC.md, M6 (The 3.x records stay) and M10
/// (Recovery): a recovery judges by the kept 3.x records only while a
/// trust file accounts for them. A copy with no trust file beside it is
/// refused, naming it, by the accounting that decides which copy a first
/// recording keeps.
#[test]
fn row_pq_m10_recover_legacy() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = dir
        .path()
        .join("pq-00112233445566778899aabbccddeeff.legacy");
    let trust = dir.path().join("pq-00112233445566778899aabbccddeeff.json");
    std::fs::write(&legacy, b"copy").unwrap();
    eprintln!("ROW PQ-M10-recover-legacy DECISIVE");
    let refused = check_accounted(&legacy, Some(&trust)).unwrap_err();
    assert!(
        refused.contains("pq-00112233445566778899aabbccddeeff.legacy")
            && refused.contains("no trust file accounts for"),
        "{refused}"
    );
    assert!(check_accounted(&legacy, None).is_err());
    // The same accounting decides what a first recording replaces.
    write_legacy_once(&legacy, b"second", trust.exists()).unwrap();
    assert_eq!(std::fs::read(&legacy).unwrap(), b"second");
    // A trust file beside it accounts for it.
    std::fs::write(&trust, b"{}").unwrap();
    check_accounted(&legacy, Some(&trust)).unwrap();
    write_legacy_once(&legacy, b"third", trust.exists()).unwrap();
    assert_eq!(std::fs::read(&legacy).unwrap(), b"second");
}

/// A kept copy belongs to the move the trust file records, or to one it
/// accepted before (a recovery replaces `migration`, and the first move's
/// switch stays among the accepted heads); to no other.
#[test]
fn a_kept_copy_belongs_to_a_recorded_move_only() {
    let id = "00112233445566778899aabbccddeeff";
    let copy = LegacyCopy::new(id, &"a".repeat(32), None, Vec::new());
    let mut r = PqTrust::fresh(id);
    assert!(!legacy_belongs(&copy, &r), "no move is recorded");
    r.migration = Some(MoveRecord {
        base: "0".repeat(32),
        generation: 3,
        migrated_sha256: "0".repeat(64),
        switch: "a".repeat(32),
        mapping: Vec::new(),
        legacy_cuts: Vec::new(),
        unchecked: Vec::new(),
    });
    assert!(legacy_belongs(&copy, &r), "the recorded move's switch");
    if let Some(m) = r.migration.as_mut() {
        m.switch = "b".repeat(32);
    }
    assert!(!legacy_belongs(&copy, &r), "a switch no move recorded");
    r.accepted_heads.push(AcceptedHead {
        fork: "a".repeat(32),
        seq: 1,
    });
    assert!(legacy_belongs(&copy, &r), "a switch it accepted before");
}

/// A 3.x vault keeps its warning text for an oversized trust file at its
/// id: "cannot read <path>: it is larger than the 64 MiB murk reads", as
/// the 3.x path gave it before the 4.0 size refusal (which names the
/// file's size).
#[test]
fn legacy_warning_for_an_oversized_trust_file_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pq-00112233445566778899aabbccddeeff.json");
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(READ_LIMIT + 1).unwrap();
    drop(f);
    assert!(matches!(read_trust(&path).1, FileState::TooLarge { .. }));
    let want = format!(
        "cannot read {}: it is larger than the 64 MiB murk reads",
        path.display()
    );
    assert_eq!(legacy_too_large(&path), want);
    let opener = read_regular(&path, READ_LIMIT).unwrap_err();
    assert_eq!(format!("cannot read {}: {opener}", path.display()), want);
}

/// Inherited standings read back byte for byte, each apart, and the
/// reader refuses a group with more than [`MAX_INHERITED`].
#[test]
fn inherited_groups_round_trip_and_cap() {
    let fp = |n: u8| crate::pq::Fingerprint::from_bytes([n; 32]).to_string();
    let mut r = PqTrust::fresh("00112233445566778899aabbccddeeff");
    let standing = |from: &str, m: &[u8]| Inherited {
        from: from.to_string(),
        members: m.iter().map(|n| fp(*n)).collect(),
    };
    r.inherited_groups.insert(
        "prod".into(),
        vec![
            standing("ffeeddccbbaa99887766554433221100", &[2]),
            standing("00112233445566778899aabbccddeeff", &[1, 2]),
        ],
    );
    let bytes = r.to_bytes().unwrap();
    let back = parse(&bytes).unwrap();
    assert_eq!(back.to_bytes().unwrap(), bytes);
    assert_eq!(back.inherited_groups["prod"].len(), 2);
    let mut cut = back.clone();
    cut.cut_removed(None, &fp(2));
    assert_eq!(
        cut.inherited_groups["prod"].len(),
        2,
        "a cut merges nothing"
    );
    // Two standings from one id that a cut makes equal are kept once,
    // so the file still reads back.
    let mut same = PqTrust::fresh("00112233445566778899aabbccddeeff");
    same.inherited_groups.insert(
        "prod".into(),
        vec![
            standing("ffeeddccbbaa99887766554433221100", &[1, 2]),
            standing("ffeeddccbbaa99887766554433221100", &[1, 3]),
        ],
    );
    same.cut_removed(None, &fp(2));
    same.cut_removed(None, &fp(3));
    assert_eq!(same.inherited_groups["prod"].len(), 1);
    assert!(parse(&same.to_bytes().unwrap()).is_ok());
    let many: Vec<Inherited> = (0..=MAX_INHERITED)
        .map(|i| standing(&format!("{i:032x}"), &[1]))
        .collect();
    r.inherited_groups.insert("prod".into(), many);
    assert!(
        r.to_bytes().is_err(),
        "more than the cap does not read back"
    );
}

/// [`super::update`] with the place of `vault_path` cleared to be
/// listed: these tests exercise storage, not the place decision.
fn update<T>(
    vault_path: &str,
    vault_id: &str,
    point: &str,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    let c = places::Cleared::for_tests(vault_path, vault_id);
    super::update(vault_path, vault_id, point, At::Listing(&c), f)
}

/// [`super::recover`] with the place cleared, as [`update`].
fn recover(
    vault_path: &str,
    vault_id: &str,
    f: impl FnOnce(&mut Txn) -> Result<(), String>,
) -> Result<(), String> {
    let c = places::Cleared::for_tests(vault_path, vault_id);
    super::recover(vault_path, vault_id, At::Listing(&c), f)
}

/// An unlisted write (`murk trust --unverify`'s) takes the vault id
/// lock: at another place of the id, whose pin candidates share no
/// lock with the first, it waits while the first place holds its lock
/// set, then goes through.
#[test]
fn an_unlisted_write_takes_the_vault_id_lock() {
    with_home(|home, vault| {
        first_trust(vault);
        let other = home.join("elsewhere").join(".murk");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        let other = other.to_str().unwrap().to_string();
        let held = lock(vault, ID, None, &files(vault, ID).unwrap()).unwrap();
        let writer = std::thread::spawn(move || {
            super::update(&other, ID, "unverify", At::Unlisted, |t| {
                t.generation = 5;
                Ok(())
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(
            !writer.is_finished(),
            "the unlisted write waits for the vault id lock"
        );
        drop(held);
        join(writer).unwrap();
        assert_eq!(read(vault, ID).unwrap().unwrap().generation, 5);
    });
}

/// An unlisted write keeps the write guard (refused under
/// `MURK_NO_SIGNER_PIN`, writing nothing) and the loss-state refusal
/// (a trust file gone while the witness stands).
#[test]
fn an_unlisted_write_keeps_the_write_guard_and_the_loss_refusal() {
    with_home(|home, vault| {
        first_trust(vault);
        let before = snapshot(home);
        unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
        let out = super::update(vault, ID, "unverify", At::Unlisted, |_| Ok(()));
        unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
        assert!(matches!(out, Err(UpdateError::Unlocked(_))), "{out:?}");
        assert_eq!(snapshot(home), before, "the refused write wrote nothing");
        std::fs::remove_file(trust_file(ID).unwrap()).unwrap();
        let before = snapshot(home);
        let out = super::update(vault, ID, "unverify", At::Unlisted, |_| Ok(()));
        match out {
            Err(UpdateError::Refused(e)) => assert!(e.contains("are gone"), "{e}"),
            other => panic!("the loss state must refuse: {other:?}"),
        }
        assert_eq!(snapshot(home), before, "the refused write wrote nothing");
    });
}

/// An unlisted write leaves `places` as it is, and a proof for
/// another path or id is refused.
#[test]
fn only_a_cleared_write_lists_its_place() {
    with_home(|_, vault| {
        update(vault, ID, "trust", |t| {
            t.trusted.insert(fp(1));
            t.ever_trusted.insert(fp(1));
            Ok(())
        })
        .unwrap();
        let before = read(vault, ID).unwrap().unwrap().places;
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join(".murk");
        let other = other.to_str().unwrap();
        super::update(other, ID, "unverify", At::Unlisted, |t| {
            t.generation = 2;
            Ok(())
        })
        .unwrap();
        let r = read(vault, ID).unwrap().unwrap();
        assert_eq!(r.generation, 2);
        assert_eq!(r.places, before, "an unlisted write lists no place");
        let wrong = places::Cleared::for_tests(vault, ID);
        assert!(super::update(other, ID, "trust", At::Listing(&wrong), |_| Ok(())).is_err());
        let wrong_id = places::Cleared::for_tests(other, "fedcba9876543210fedcba9876543210");
        assert!(super::update(other, ID, "trust", At::Listing(&wrong_id), |_| Ok(())).is_err());
        assert_eq!(read(vault, ID).unwrap().unwrap().places, before);
    });
}

/// An unlisted write that moves a head accepts no new fork head: only a
/// write that lists its place (a place that passed the lineage check or
/// the place decision) widens the lineage check.
#[test]
fn an_unlisted_write_accepts_no_head() {
    with_home(|_, vault| {
        update(vault, ID, "trust", |t| {
            t.trusted.insert(fp(1));
            t.ever_trusted.insert(fp(1));
            Ok(())
        })
        .unwrap();
        let before = read(vault, ID).unwrap().unwrap().accepted_heads;
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join(".murk");
        let other = other.to_str().unwrap();
        let fork = "ab".repeat(16);
        super::update(other, ID, "unverify", At::Unlisted, |t| {
            t.head.clone_from(&fork);
            t.branch_heads.insert("main".into(), fork.clone());
            Ok(())
        })
        .unwrap();
        let r = read(vault, ID).unwrap().unwrap();
        assert_eq!(r.head, fork, "the write itself is kept");
        assert_eq!(
            r.accepted_heads, before,
            "an unlisted write accepts no head"
        );
        assert!(!r.accepted(&fork));
    });
}

/// Sandbox HOME, serialized with every other test that changes the
/// environment. `f` gets the path of a vault outside git.
fn with_home<T>(f: impl FnOnce(&Path, &str) -> T) -> T {
    let _lock = crate::testutil::ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap();
    let prev = std::env::var_os("HOME");
    unsafe { std::env::set_var("HOME", dir.path()) };
    unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
    let vault = dir.path().join("work").join(".murk");
    std::fs::create_dir_all(vault.parent().unwrap()).unwrap();
    let out = f(dir.path(), vault.to_str().unwrap());
    match prev {
        Some(v) => unsafe { std::env::set_var("HOME", v) },
        None => unsafe { std::env::remove_var("HOME") },
    }
    out
}

const ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "fedcba9876543210fedcba9876543210";

fn fp(n: u8) -> String {
    crate::pq::signer_fingerprint(&[n]).to_string()
}

fn paths(vault: &str) -> (PathBuf, PathBuf) {
    let f = files(vault, ID).unwrap();
    (f.pin, f.trust.unwrap())
}

fn witness_path() -> PathBuf {
    witness_file(ID).unwrap()
}

/// A first trust decision: alice's pair, confirmed.
fn first_trust(vault: &str) {
    update(vault, ID, "trust", |t| {
        assert!(t.is_fresh());
        t.trusted.insert(fp(1));
        t.ever_trusted.insert(fp(1));
        t.record_pair(&fp(1), &fp(2), None)?;
        t.generation = 1;
        Ok(())
    })
    .unwrap();
}

fn snapshot(home: &Path) -> BTreeMap<String, Vec<u8>> {
    let dir = home.join(".config/murk/signer-pins");
    std::fs::read_dir(&dir)
        .map(|d| {
            d.flatten()
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        std::fs::read(e.path()).unwrap_or_default(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_first_trust_writes_the_trust_file_and_a_marker_pin_only() {
    with_home(|home, vault| {
        assert_eq!(read(vault, ID).unwrap(), None, "a fresh machine");
        first_trust(vault);
        let records = read(vault, ID).unwrap().expect("records");
        assert_eq!(
            records.pair_of(&fp(1)).map(|p| p.signer.clone()),
            Some(fp(2))
        );
        let (pin, trust) = paths(vault);
        let pin: TrustPin = serde_json::from_slice(&std::fs::read(pin).unwrap()).unwrap();
        assert_eq!(pin.vault_id, ID);
        assert_eq!(pin.ever_trusted, [fp(1)].into());
        assert!(pin.trusted.is_empty() && pin.signers.is_empty() && pin.generation == 0);
        assert!(trust.exists());
        let names: Vec<String> = snapshot(home).into_keys().collect();
        assert!(
            !names.iter().any(|n| n.ends_with(".lineage.json")),
            "no sidecar: {names:?}"
        );
        // Every field is present, the own pair stored unverified.
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&trust).unwrap()).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 34);
        assert!(trust.ends_with(format!("pq-{ID}.json")));
        assert_eq!(
            parse_witness(&std::fs::read(witness_path()).unwrap()).unwrap(),
            ID
        );
        assert_eq!(v["pairs"][0]["verified"], serde_json::json!(false));
    });
}

/// `migration` is always written and always read (Encodings): a file
/// without it is refused, a move record reads back sorted, and a
/// mapping that names one legacy key twice is refused.
#[test]
fn the_move_record_is_required_sorted_and_one_to_one() {
    let mut t = PqTrust::fresh(ID);
    t.migration = Some(MoveRecord {
        base: "ab".repeat(16),
        generation: 9,
        migrated_sha256: "cd".repeat(32),
        switch: "ef".repeat(16),
        mapping: vec![
            Mapped {
                legacy: "age1b".into(),
                key: fp(2),
            },
            Mapped {
                legacy: "age1a".into(),
                key: fp(1),
            },
        ],
        legacy_cuts: vec![
            LegacyCut {
                legacy: "age1a".into(),
                scope: "group:prod".into(),
                generation: 10,
            },
            LegacyCut {
                legacy: "age1a".into(),
                scope: "group:ops".into(),
                generation: 9,
            },
        ],
        unchecked: Vec::new(),
    });
    let bytes = t.to_bytes().unwrap();
    let back = parse(&bytes).unwrap();
    let m = back.migration.unwrap();
    assert_eq!(m.mapping[0].legacy, "age1a");
    assert_eq!(m.legacy_cuts[0].scope, "group:ops");

    let mut doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    doc["migration"]["mapping"][1]["legacy"] = "age1a".into();
    let err = parse(&serde_json::to_vec(&doc).unwrap()).unwrap_err();
    assert!(err.contains("migration.mapping"), "{err}");

    let mut doc: serde_json::Value =
        serde_json::from_slice(&PqTrust::fresh(ID).to_bytes().unwrap()).unwrap();
    doc.as_object_mut().unwrap().remove("migration");
    let err = parse(&serde_json::to_vec(&doc).unwrap()).unwrap_err();
    assert!(err.contains("migration"), "{err}");
}

/// Row PQ-M7-unchecked:grammar. `migration.unchecked` is a sorted,
/// unique list of `group:<name>` and `private:<recipient fingerprint>`
/// labels: duplicates, an unsorted list, an unknown label and a wrong
/// type are refused, and a file written before the field reads it as
/// empty (SPEC.md, Encodings, `migration`).
#[test]
fn row_pq_m7_unchecked_grammar() {
    let mut t = PqTrust::fresh(ID);
    t.migration = Some(MoveRecord {
        base: "ab".repeat(16),
        generation: 9,
        migrated_sha256: "cd".repeat(32),
        switch: "ef".repeat(16),
        mapping: Vec::new(),
        legacy_cuts: Vec::new(),
        unchecked: vec![format!("private:{}", fp(1)), "group:prod".into()],
    });
    let bytes = t.to_bytes().unwrap();
    let back = parse(&bytes).unwrap().migration.unwrap();
    assert_eq!(
        back.unchecked,
        vec!["group:prod".to_string(), format!("private:{}", fp(1))],
        "written sorted, read back"
    );
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let with = |list: serde_json::Value| {
        let mut d = doc.clone();
        d["migration"]["unchecked"] = list;
        parse(&serde_json::to_vec(&d).unwrap())
    };
    eprintln!("ROW PQ-M7-unchecked:grammar DECISIVE");
    for (what, list) in [
        (
            "a duplicate",
            serde_json::json!(["group:prod", "group:prod"]),
        ),
        (
            "an unsorted list",
            serde_json::json!(["group:z", "group:a"]),
        ),
        ("an unknown label", serde_json::json!(["shared"])),
        ("a group with no name", serde_json::json!(["group:"])),
        (
            "a private label with no fingerprint",
            serde_json::json!(["private:bob"]),
        ),
        ("a wrong type", serde_json::json!([7])),
        ("not a list", serde_json::json!("group:prod")),
    ] {
        let err = with(list).expect_err(what);
        assert!(
            err.contains("unchecked") || err.contains("invalid type"),
            "{what}: {err}"
        );
    }
    let mut d = doc.clone();
    d["migration"].as_object_mut().unwrap().remove("unchecked");
    let old = parse(&serde_json::to_vec(&d).unwrap()).unwrap();
    assert!(
        old.migration.unwrap().unchecked.is_empty(),
        "a file written before the field reads it as empty"
    );
}

#[test]
fn the_strict_grammar_refuses_what_it_cannot_fully_read() {
    let good = {
        let mut t = PqTrust::fresh(ID);
        t.trusted.insert(fp(1));
        t.record_pair(&fp(1), &fp(2), None).unwrap();
        t.record_pair(&fp(3), &fp(4), Some(&fp(1))).unwrap();
        t.record_removal(&fp(5), 3);
        t.touch(
            Some(&Place {
                repo: None,
                path: "/v/.murk".into(),
            }),
            &[],
        );
        String::from_utf8(t.to_bytes().unwrap()).unwrap()
    };
    assert!(parse(good.as_bytes()).is_ok());
    let stored_path = format!(
        "\"path\": {}",
        serde_json::to_string(&parse(good.as_bytes()).unwrap().places[0].path).unwrap()
    );
    let pair1 = format!("\"recipient\": \"{}\"", fp(1));
    let refused = [
        good.replacen("\"v\": 1,", "\"v\": 1, \"v\": 1,", 1),
        good.replacen(
            "\"branches\": {}",
            "\"branches\": {\"a\": 1, \"\\u0061\": 1}",
            1,
        ),
        good.replacen("\"generation\": 0", "\"generation\": 9007199254740992", 1),
        good.replacen("\"generation\": 0", "\"generation\": 1e3", 1),
        good.replacen("\"generation\": 0", "\"generation\": \"0\"", 1),
        good.replacen(
            "\"kind\": \"4.0\",",
            "\"kind\": \"4.0\", \"extra\": true,",
            1,
        ),
        // The stored path is absolute in the platform's spelling
        // (`D:/v/.murk` on Windows), so replace it as written.
        good.replacen(&stored_path, "\"path\": \"\\ud800\"", 1),
        good.replacen(&fp(1), &fp(1).replace("SHA256:", "sha256:"), 1),
        good.replacen("\"verified\": false", "\"verified\": 0", 1),
        // two pairs for one recipient
        good.replacen(&format!("\"recipient\": \"{}\"", fp(3)), &pair1, 1),
        // a fence revision for a group with no stamp
        good.replacen(
            "\"groups_changed_by\": {}",
            &format!(
                "\"groups_changed_by\": {{\"prod\": \"{}\"}}",
                "a".repeat(32)
            ),
            1,
        ),
        // a fence revision that is not a fork fingerprint
        good.replacen(
            "\"groups_changed_at\": {}",
            "\"groups_changed_at\": {\"prod\": 3}",
            1,
        )
        .replacen(
            "\"groups_changed_by\": {}",
            "\"groups_changed_by\": {\"prod\": \"A\"}",
            1,
        ),
        // a forgotten branch with an empty list, and with none
        good.replacen(
            "\"retired_forgotten\": {}",
            "\"retired_forgotten\": {\"old\": {\"group:prod\": {\"K\": []}}}",
            1,
        ),
        good.replacen(
            "\"retired_forgotten\": {}",
            "\"retired_forgotten\": {\"old\": {}}",
            1,
        ),
    ];
    for (i, bytes) in refused.iter().enumerate() {
        assert_ne!(bytes, &good, "vector {i} changed nothing");
        assert!(parse(bytes.as_bytes()).is_err(), "vector {i} was accepted");
    }
    // An unsorted list.
    let mut t = parse(good.as_bytes()).unwrap();
    t.trusted.insert(fp(9));
    let bytes = String::from_utf8(t.to_bytes().unwrap()).unwrap();
    let (a, b) = (fp(1), fp(9));
    let swapped = bytes
        .replacen(&a, "@A@", 1)
        .replacen(&b, &a, 1)
        .replacen("@A@", &b, 1);
    assert!(parse(swapped.as_bytes()).is_err());
}

#[test]
fn a_lost_trust_file_is_refused_while_the_marker_expects_it() {
    with_home(|home, vault| {
        first_trust(vault);
        let (_, trust) = paths(vault);
        let good = std::fs::read(&trust).unwrap();
        let other = parse(&good)
            .map(|mut t| {
                t.vault_id = OTHER.into();
                t.to_bytes().unwrap()
            })
            .unwrap();
        for (what, bytes) in [
            ("missing", None),
            ("corrupt", Some(b"{\"v\":1,".to_vec())),
            ("another id", Some(other)),
        ] {
            match &bytes {
                None => std::fs::remove_file(&trust).unwrap(),
                Some(b) => std::fs::write(&trust, b).unwrap(),
            }
            let before = snapshot(home);
            let err = read(vault, ID).unwrap_err();
            assert!(err.contains("missing or cannot be read"), "{what}: {err}");
            let err = update(vault, ID, "load", |_| Ok(())).unwrap_err();
            assert!(matches!(err, UpdateError::Refused(_)), "{what}: {err:?}");
            assert!(
                err.message().contains("Nothing was changed"),
                "{what}: {err}"
            );
            assert_eq!(before, snapshot(home), "{what}: a refusal changes nothing");
            // A 3.x vault with this id is a downgrade, never the loss rule.
            let err = check_legacy(vault, ID).unwrap_err();
            assert!(err.contains("Refusing a downgrade"), "{what}: {err}");
        }
        std::fs::write(&trust, &good).unwrap();
        assert!(read(vault, ID).unwrap().is_some());
    });
}

#[test]
fn a_trust_file_that_cannot_be_read_keeps_the_marker_in_force() {
    with_home(|home, vault| {
        first_trust(vault);
        let (_, trust) = paths(vault);
        std::fs::remove_file(&trust).unwrap();
        std::fs::create_dir(&trust).unwrap();
        let before = snapshot(home);
        let err = check_legacy(vault, ID).unwrap_err();
        assert!(err.contains("Refusing a downgrade"), "{err}");
        let err = read(vault, ID).unwrap_err();
        assert!(err.contains("missing or cannot be read"), "{err}");
        assert!(is_lost(vault, ID));
        assert!(recover(vault, ID, |_| Ok(())).is_err());
        assert!(trust.is_dir());
        assert_eq!(before, snapshot(home), "a refusal changes nothing");
    });
}

#[cfg(unix)]
#[test]
fn recovery_refuses_a_trust_file_whose_bytes_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt;
    with_home(|home, vault| {
        first_trust(vault);
        let (pin, trust) = paths(vault);
        std::fs::write(&trust, b"old records").unwrap();
        std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&trust).is_ok() {
            // Running as root: permissions do not stop the read.
            std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o600)).unwrap();
            return;
        }
        let names = |dir: &Path| -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        let dir = trust.parent().unwrap().to_path_buf();
        let before = (names(&dir), std::fs::read(&pin).unwrap());
        assert!(is_lost(vault, ID));
        let err = recover(vault, ID, |_| Ok(())).unwrap_err();
        assert!(err.contains(&trust.display().to_string()), "{err}");
        assert!(err.contains("Nothing was changed"), "{err}");
        std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            std::fs::read(&trust).unwrap(),
            b"old records",
            "the old bytes are intact"
        );
        assert_eq!(
            before,
            (names(&dir), std::fs::read(&pin).unwrap()),
            "nothing written"
        );
        let _ = home;
    });
}

#[cfg(unix)]
#[test]
fn reads_refuse_symlinks_fifos_and_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("f");
    std::fs::write(&file, b"12345").unwrap();
    assert_eq!(
        read_regular(&file, 5).unwrap().as_deref(),
        Some(&b"12345"[..])
    );
    assert!(read_regular(&file, 4).is_err(), "over the cap");
    assert_eq!(read_regular(&dir.path().join("none"), 5).unwrap(), None);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(
        read_regular(&link, 5)
            .unwrap_err()
            .to_string()
            .contains("symlink")
    );
    assert!(read_regular(dir.path(), 5).is_err(), "a directory");
    let fifo = dir.path().join("fifo");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert!(read_regular(&fifo, 5).is_err(), "a FIFO, without blocking");
    // A symlinked trust file is unreadable, never followed.
    with_home(|_, vault| {
        first_trust(vault);
        let (_, trust) = paths(vault);
        let real = trust.with_extension("real");
        std::fs::rename(&trust, &real).unwrap();
        std::os::unix::fs::symlink(&real, &trust).unwrap();
        assert!(
            read(vault, ID)
                .unwrap_err()
                .contains("missing or cannot be read")
        );
        assert!(vault_header(&link).is_none());
    });
}

type Writer = std::thread::JoinHandle<Result<(), UpdateError>>;

const DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Wait until `done` holds, at most [`DEADLINE`]; `what` names it in the
/// failure.
fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < DEADLINE, "{what} did not happen in 30 s");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Wait up to 30 s for the writer to reach its pause point (`paused` in
/// `barrier`). A writer that exits first fails the test with its result.
fn wait_paused(barrier: &Path, writer: Writer) -> Writer {
    wait_for("the writer's pause", || {
        assert!(
            !writer.is_finished() || barrier.join("paused").exists(),
            "the writer exited before its pause point"
        );
        barrier.join("paused").exists()
    });
    writer
}

/// Join `writer` within 30 s, with its result.
fn join(writer: Writer) -> Result<(), UpdateError> {
    wait_for("the writer's end", || writer.is_finished());
    writer.join().expect("the writer panicked")
}

fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

fn commit(dir: &Path) {
    git(
        dir,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "x",
        ],
    );
}

/// The git layout a second writer meets after `git init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    /// The same checkout.
    Plain,
    /// A linked worktree.
    Linked,
    /// A linked worktree of a repository made with
    /// `git init --separate-git-dir`, which cannot name the main checkout.
    SeparateGitDir,
    /// A worktree added with `git worktree add --relative-paths`.
    RelativePaths,
}

#[test]
fn writers_before_and_after_git_init_take_the_same_lock() {
    writers_across_git_init(Layout::Plain);
}

#[test]
fn a_linked_worktree_writer_takes_the_lock_of_the_first_checkout() {
    writers_across_git_init(Layout::Linked);
}

#[test]
fn writers_across_a_separate_git_dir_init_keep_both_writers_changes() {
    writers_across_git_init(Layout::SeparateGitDir);
}

#[test]
fn writers_across_a_relative_paths_worktree_keep_both_writers_changes() {
    writers_across_git_init(Layout::RelativePaths);
}

/// Make the repository of `vault`'s directory in `layout`, and return the
/// vault path a second writer uses: the same one, or the vault's path in
/// a linked worktree.
fn make_layout(home: &Path, vault: &str, layout: Layout) -> String {
    let work = home.join("work");
    let sep = home.join("sep");
    let second = home.join("second");
    if layout == Layout::SeparateGitDir {
        git(
            &work,
            &["init", "-q", "--separate-git-dir", sep.to_str().unwrap()],
        );
    } else {
        git(&work, &["init", "-q"]);
    }
    if layout == Layout::Plain {
        return vault.to_string();
    }
    commit(&work);
    let mut add = vec!["worktree", "add", "-q"];
    if layout == Layout::RelativePaths {
        add.push("--relative-paths");
    }
    add.push(second.to_str().unwrap());
    git(&work, &add);
    second.join(".murk").to_string_lossy().into_owned()
}

/// The trust facts of `r`, without where its file sits (`repo_dir` and
/// `path` change when the records move to the repository's pin).
impl PqTrust {
    /// `r` with its lists in the order the file writes them.
    fn from_bytes_sorted(r: &PqTrust) -> PqTrust {
        parse(&r.to_bytes().unwrap()).unwrap()
    }
}

fn facts(r: &PqTrust) -> PqTrust {
    PqTrust {
        seq: 0,
        places: Vec::new(),
        accepted_heads: Vec::new(),
        ..r.clone()
    }
}

/// Two writers of one vault never lose each other's records across
/// `git init`. Writer 1 locks before it and pauses holding its lock;
/// the repository is made in `layout`, and writer 2 starts from it,
/// records a trusted key, a pair, an epoch and a removal and, before it
/// writes, waits until writer 1 has finished or is attempting the lock
/// again (the attempt barrier). Writer 1 then resumes and raises the
/// mark, so it writes last.
///
/// In every layout the records that apply must be exactly what writer 2
/// wrote plus writer 1's mark, and writer 2 must have started from the
/// records written before `git init`: the trust file is the vault id's,
/// whatever the layout.
fn writers_across_git_init(layout: Layout) {
    with_home(|home, vault| {
        first_trust(vault);
        let before = read(vault, ID).unwrap().unwrap();
        let pause = tempfile::tempdir().unwrap();
        let attempts = tempfile::tempdir().unwrap();
        let (pause_dir, attempt_dir) = (pause.path().to_path_buf(), attempts.path().to_path_buf());
        unsafe { std::env::set_var("MURK_TEST_PAUSE_AFTER_LOCK", &pause_dir) };
        unsafe { std::env::set_var("MURK_TEST_LOCK_ATTEMPTS", &attempt_dir) };
        let attempt = move |n: u32| attempt_dir.join(format!("attempt-{n}")).exists();
        let finished1 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (v, flag) = (vault.to_string(), finished1.clone());
        let writer1 = std::thread::spawn(move || {
            let out = update(&v, ID, "load", |t| {
                t.generation = t.generation.max(2);
                Ok(())
            });
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            out
        });
        let writer1 = wait_paused(&pause_dir, writer1);
        let vault2 = make_layout(home, vault, layout);
        let flag = finished1.clone();
        let wrote2 = std::sync::Arc::new(std::sync::Mutex::new(None::<PqTrust>));
        let keep = wrote2.clone();
        let writer2 = std::thread::spawn(move || {
            update(&vault2, ID, "load", |t| {
                t.trusted.insert(fp(8));
                t.ever_trusted.insert(fp(8));
                t.record_pair(&fp(8), &fp(9), Some(&fp(1)))?;
                t.epochs.push(EpochRecord {
                    audience: "shared".into(),
                    epoch: "ab".repeat(16),
                    members_sha256: "cd".repeat(32),
                    key_sha256: "ef".repeat(32),
                    current: true,
                    replaced: false,
                });
                t.record_removal(&fp(7), 3);
                *keep.lock().unwrap() = Some((**t).clone());
                wait_for("writer 1's end or its next lock attempt", || {
                    flag.load(std::sync::atomic::Ordering::SeqCst) || attempt(3)
                });
                Ok(())
            })
        });
        let attempts_dir = attempts.path().to_path_buf();
        wait_for("writer 2's lock attempt", || {
            attempts_dir.join("attempt-2").exists()
        });
        std::fs::write(pause_dir.join("resume"), b"").unwrap();
        let (out1, out2) = (join(writer1), join(writer2));
        unsafe { std::env::remove_var("MURK_TEST_PAUSE_AFTER_LOCK") };
        unsafe { std::env::remove_var("MURK_TEST_LOCK_ATTEMPTS") };
        out1.unwrap();
        out2.unwrap();
        let records = read(vault, ID).unwrap().unwrap();
        assert!(
            records.is_removed(&fp(7)),
            "{layout:?}: writer 2's removal is kept"
        );
        assert_eq!(records.generation, 2, "{layout:?}: writer 1's mark is kept");
        let mut expected = wrote2.lock().unwrap().take().expect("writer 2 recorded");
        expected.generation = expected.generation.max(2);
        assert_eq!(
            facts(&PqTrust::from_bytes_sorted(&records)),
            facts(&PqTrust::from_bytes_sorted(&expected)),
            "{layout:?}: every record writer 2 wrote is kept, plus writer 1's mark"
        );
        {
            let mut seen = before.clone();
            seen.trusted.extend([fp(8)]);
            assert!(
                records.trusted.is_superset(&seen.trusted)
                    && before.pairs.iter().all(|p| records.pairs.contains(p)),
                "{layout:?}: the records written before git init are kept"
            );
        }
    });
}

/// A layout change after a writer's coverage check never moves its
/// write to a pin it does not hold. Writer 1 passes the check before
/// `git init` and pauses; a separate-git-dir repository (or a
/// `--relative-paths` worktree) is made, and writer 2 in the linked
/// worktree, whose locks are disjoint from writer 1's, reads and then
/// waits until writer 1 has finished. Writer 1 must write only the file
/// it verified, so writer 2's write cannot overwrite it: writer 1's mark
/// and writer 2's removal are both on disk afterwards.
fn write_after_check(layout: Layout) {
    with_home(|home, vault| {
        first_trust(vault);
        let before = read(vault, ID).unwrap().unwrap();
        let pause = tempfile::tempdir().unwrap();
        let attempts = tempfile::tempdir().unwrap();
        let pause_dir = pause.path().to_path_buf();
        let attempt_dir = attempts.path().to_path_buf();
        unsafe { std::env::set_var("MURK_TEST_PAUSE_AFTER_CHECK", &pause_dir) };
        unsafe { std::env::set_var("MURK_TEST_LOCK_ATTEMPTS", &attempt_dir) };
        let v = vault.to_string();
        let writer1 = std::thread::spawn(move || {
            update(&v, ID, "load", |t| {
                t.generation = t.generation.max(2);
                Ok(())
            })
        });
        let writer1 = wait_paused(&pause_dir, writer1);
        let vault2 = make_layout(home, vault, layout);
        let writer2 = std::thread::spawn(move || {
            update(&vault2, ID, "load", |t| {
                t.record_removal(&fp(7), 3);
                Ok(())
            })
        });
        // Writer 2 is waiting for the lock set writer 1 holds: the
        // vault id lock is in both, whatever the layout.
        wait_for("writer 2's lock attempt", || {
            attempt_dir.join("attempt-2").exists()
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            !writer2.is_finished(),
            "{layout:?}: writer 2 ran while writer 1 held the vault id lock"
        );
        std::fs::write(pause_dir.join("resume"), b"").unwrap();
        let (out1, out2) = (join(writer1), join(writer2));
        unsafe { std::env::remove_var("MURK_TEST_PAUSE_AFTER_CHECK") };
        unsafe { std::env::remove_var("MURK_TEST_LOCK_ATTEMPTS") };
        out1.unwrap();
        out2.unwrap();
        let r = read(vault, ID).unwrap().unwrap();
        assert!(r.is_removed(&fp(7)), "{layout:?}: writer 2's removal");
        assert_eq!(r.generation, 2, "{layout:?}: writer 1's mark");
        assert!(
            before.pairs.iter().all(|p| r.pairs.contains(p)) && r.trusted.contains(&fp(1)),
            "{layout:?}: the records from before git init are kept"
        );
    });
}

#[test]
fn a_separate_git_dir_init_after_the_lock_check_moves_no_write() {
    write_after_check(Layout::SeparateGitDir);
}

#[test]
fn a_relative_paths_worktree_after_the_lock_check_moves_no_write() {
    write_after_check(Layout::RelativePaths);
}

/// When the candidates move at every attempt, the writer refuses after
/// its last attempt and writes nothing.
#[test]
fn a_writer_whose_candidates_keep_moving_writes_nothing() {
    with_home(|home, vault| {
        first_trust(vault);
        let before = snapshot(home);
        unsafe { std::env::set_var("MURK_TEST_CANDIDATES_MOVE", "1") };
        let out = update(vault, ID, "load", |t| {
            t.generation = 9;
            Ok(())
        });
        unsafe { std::env::remove_var("MURK_TEST_CANDIDATES_MOVE") };
        let err = out.unwrap_err();
        assert!(matches!(err, UpdateError::Unlocked(_)), "{err:?}");
        assert!(err.message().contains("Nothing was written"), "{err}");
        let after: BTreeMap<_, _> = snapshot(home)
            .into_iter()
            .filter(|(n, _)| Path::new(n).extension().is_none_or(|e| e != "lock"))
            .collect();
        let before: BTreeMap<_, _> = before
            .into_iter()
            .filter(|(n, _)| Path::new(n).extension().is_none_or(|e| e != "lock"))
            .collect();
        assert_eq!(before, after, "the trust file and the pin are unchanged");
    });
}

/// A writer that chose its trust file before `git init` and waited for
/// the lock chooses again under it: it never overwrites the removal that
/// a writer after `git init` recorded at the repository's pin meanwhile.
#[test]
fn a_writer_that_waited_for_the_lock_keeps_the_records_written_meanwhile() {
    with_home(|home, vault| {
        first_trust(vault);
        let barrier = tempfile::tempdir().unwrap();
        let barrier_path = barrier.path().to_path_buf();
        unsafe { std::env::set_var("MURK_TEST_PAUSE_BEFORE_LOCK", &barrier_path) };
        let v = vault.to_string();
        let writer1 = std::thread::spawn(move || {
            update(&v, ID, "load", |t| {
                t.generation = t.generation.max(2);
                Ok(())
            })
        });
        let writer1 = wait_paused(&barrier_path, writer1);
        let git = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(home.join("work"))
            .output()
            .unwrap();
        assert!(git.status.success());
        update(vault, ID, "load", |t| {
            t.record_removal(&fp(7), 3);
            Ok(())
        })
        .unwrap();
        let first = trust_file(ID).unwrap();
        assert!(read(vault, ID).unwrap().unwrap().is_removed(&fp(7)));
        std::fs::write(barrier_path.join("resume"), b"").unwrap();
        let out = join(writer1);
        unsafe { std::env::remove_var("MURK_TEST_PAUSE_BEFORE_LOCK") };
        out.unwrap();
        let records = parse(&std::fs::read(&first).unwrap()).unwrap();
        assert!(records.is_removed(&fp(7)), "the removal survives writer 1");
        assert_eq!(records.generation, 2, "writer 1's change is on top of it");
        assert!(read(vault, ID).unwrap().unwrap().is_removed(&fp(7)));
    });
}

#[test]
fn kinds_never_switch() {
    with_home(|_, vault| {
        let (pin, trust) = paths(vault);
        std::fs::create_dir_all(pin.parent().unwrap()).unwrap();
        // A 3.x pin (no marker, no key at all) for the id.
        let legacy = TrustPin {
            v: pins::PIN_VERSION,
            vault_id: ID.into(),
            ..TrustPin::default()
        };
        std::fs::write(&pin, serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(check_legacy(vault, ID), Ok(()));
        let err = read(vault, ID).unwrap_err();
        assert!(
            err.contains("murk init --pq") && err.contains(&pin.display().to_string()),
            "{err}"
        );
        // An unreadable trust file next to that pin: no 4.0 evidence, so
        // the kind is still 3.x, and the 3.x vault only warns.
        std::fs::write(&trust, b"not json").unwrap();
        assert!(read(vault, ID).unwrap_err().contains("murk init --pq"));
        assert_eq!(check_legacy(vault, ID), Ok(()));
        // A trust file that names the id makes it 4.0 whatever the pin says.
        std::fs::write(&trust, PqTrust::fresh(ID).to_bytes().unwrap()).unwrap();
        assert!(read(vault, ID).unwrap().is_some());
        assert!(
            check_legacy(vault, ID)
                .unwrap_err()
                .contains("Refusing a downgrade")
        );
        // A trust file of another id is ignored for a 3.x vault.
        std::fs::write(&trust, PqTrust::fresh(OTHER).to_bytes().unwrap()).unwrap();
        assert_eq!(check_legacy(vault, ID), Ok(()));
    });
}

#[test]
fn a_trust_file_applies_with_the_pin_missing_and_the_next_write_restores_the_marker() {
    with_home(|_, vault| {
        first_trust(vault);
        let (pin, _) = paths(vault);
        update(vault, ID, "load", |t| {
            t.pending_removals.push(PendingRemoval {
                key: fp(7),
                generation: 4,
                path: vault.into(),
            });
            Ok(())
        })
        .unwrap();
        update(vault, ID, "load", |t| {
            assert!(!t.pending_removals.is_empty(), "a load never completes it");
            Ok(())
        })
        .unwrap();
        std::fs::remove_file(&pin).unwrap();
        let records = read(vault, ID).unwrap().unwrap();
        assert!(records.is_removed(&fp(7)), "a pending removal counts");
        assert!(!pin.exists(), "a read writes nothing");
        update(vault, ID, "trust", |t| {
            assert!(!t.is_fresh());
            assert!(t.removed.iter().any(|r| r.key == fp(7) && r.at == 4));
            assert!(t.pending_removals.is_empty(), "a write completes it");
            Ok(())
        })
        .unwrap();
        assert!(pin.exists(), "the marker is back");
    });
}

#[test]
fn every_write_is_refused_without_writable_records() {
    with_home(|home, vault| {
        unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
        let err = update(vault, ID, "trust", |_| Ok(())).unwrap_err();
        unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
        assert!(matches!(err, UpdateError::Unlocked(_)), "{err:?}");
        let err = err.message();
        assert!(
            err.contains("cannot write a post-quantum vault here"),
            "{err}"
        );
        assert!(err.contains("MURK_NO_SIGNER_PIN"), "{err}");
        assert!(snapshot(home).is_empty());

        // No home directory: murk falls back from HOME to USERPROFILE
        // (Windows), so both go.
        let profile = std::env::var_os("USERPROFILE");
        unsafe { std::env::remove_var("HOME") };
        unsafe { std::env::remove_var("USERPROFILE") };
        let err = write_guard(vault).unwrap_err();
        unsafe { std::env::set_var("HOME", home) };
        if let Some(profile) = profile {
            unsafe { std::env::set_var("USERPROFILE", profile) };
        }
        assert!(err.contains("needs this machine's trust records"), "{err}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let config = home.join(".config");
            std::fs::create_dir_all(&config).unwrap();
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o500)).unwrap();
            let writable = pins::dir_writable(&config);
            let out = update(vault, ID, "trust", |_| Ok(()));
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
            if !writable {
                let err = out.unwrap_err();
                assert!(matches!(err, UpdateError::Unlocked(_)), "{err:?}");
                assert!(err.message().contains("read-only"), "{err}");
                assert!(snapshot(home).is_empty());
            }
        }
    });
}

#[test]
fn recovery_keeps_the_old_bytes_and_never_overwrites_a_kept_copy() {
    with_home(|_, vault| {
        first_trust(vault);
        let (_, trust) = paths(vault);
        let dir = trust.parent().unwrap().to_path_buf();
        let bad_names = || -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains(".json.bad-"))
                .collect();
            v.sort();
            v
        };
        for round in 0..3u8 {
            let broken = format!("broken {round}");
            std::fs::write(&trust, &broken).unwrap();
            assert!(is_lost(vault, ID));
            recover(vault, ID, |t| {
                assert!(
                    t.removed.is_empty() && t.pairs.is_empty(),
                    "nothing read back"
                );
                t.trusted.insert(fp(1));
                t.ever_trusted.insert(fp(1));
                Ok(())
            })
            .unwrap();
            assert!(read(vault, ID).unwrap().is_some());
            let names = bad_names();
            assert!(
                names
                    .iter()
                    .any(|n| std::fs::read(dir.join(n)).unwrap() == broken.as_bytes()),
                "round {round}: the old bytes are kept: {names:?}"
            );
            assert_eq!(names.len(), usize::from(round) + 1, "{names:?}");
        }
        assert!(
            recover(vault, ID, |_| Ok(())).is_err(),
            "readable records are not lost"
        );
    });
}

#[test]
fn a_legacy_vault_leaves_damaged_post_quantum_files_in_place() {
    with_home(|home, vault| {
        let (_, trust) = paths(vault);
        std::fs::create_dir_all(trust.parent().unwrap()).unwrap();
        std::fs::write(&trust, b"garbage").unwrap();
        std::fs::write(witness_path(), b"also garbage").unwrap();
        let before = snapshot(home);
        assert_eq!(check_legacy(vault, ID), Ok(()));
        assert_eq!(before, snapshot(home), "nothing moved or removed");
        // A valid witness for its id is 4.0 evidence: a downgrade.
        std::fs::write(witness_path(), witness_bytes(ID).unwrap()).unwrap();
        assert!(
            check_legacy(vault, ID)
                .unwrap_err()
                .contains("Refusing a downgrade")
        );
        // A witness of another id is no evidence.
        std::fs::write(witness_path(), witness_bytes(OTHER).unwrap()).unwrap();
        assert_eq!(check_legacy(vault, ID), Ok(()));
        // An id that is not 32 lowercase hex names no file at all.
        assert!(trust_file(&ID.to_uppercase()).is_none());
        assert!(trust_file("abc").is_none());
    });
}

/// The witness alone keeps the loss state at every place: with the trust
/// file deleted, a place with no marker is refused too, never fresh.
#[test]
fn the_witness_refuses_every_place_when_the_trust_file_is_lost() {
    with_home(|home, vault| {
        first_trust(vault);
        let (_, trust) = paths(vault);
        std::fs::remove_file(&trust).unwrap();
        let other = home.join("elsewhere").join("copy.murk");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        let other = other.to_str().unwrap();
        let err = read(other, ID).unwrap_err();
        assert!(err.contains("missing or cannot be read"), "{err}");
        // With the witness deleted too, only the marked place refuses.
        std::fs::remove_file(witness_path()).unwrap();
        assert!(read(vault, ID).is_err());
        assert_eq!(
            read(other, ID).unwrap(),
            None,
            "a place with no marker is fresh"
        );
    });
}

/// One trust file for the id: a write at another place reads and
/// writes the same file and adds its place.
#[test]
fn every_place_of_a_vault_id_shares_one_trust_file() {
    with_home(|home, vault| {
        first_trust(vault);
        let other = home.join("clone").join(".murk");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        let other = other.to_str().unwrap();
        update(other, ID, "load", |t| {
            assert!(!t.is_fresh());
            t.record_removal(&fp(7), 2);
            Ok(())
        })
        .unwrap();
        let r = read(vault, ID).unwrap().unwrap();
        assert!(r.is_removed(&fp(7)));
        assert_eq!(r.places.len(), 2);
        assert!(r.lists(&Place::of(other)) && r.lists(&Place::of(vault)));
        let files: Vec<String> = snapshot(home)
            .into_keys()
            .filter(|n| n.contains(".json") && n.starts_with("pq-"))
            .collect();
        assert_eq!(files, vec![format!("pq-{ID}.json")]);
    });
}

#[test]
fn places_and_heads_keep_the_newest_past_their_caps() {
    eprintln!("ROW PQ-T-places:caps DECISIVE");
    let mut t = PqTrust::fresh(ID);
    for i in 0..70 {
        t.touch(
            Some(&Place {
                repo: None,
                path: format!("/p/{i:03}"),
            }),
            &[format!("{i:032x}")],
        );
    }
    assert_eq!(t.places.len(), 64);
    assert!(!t.lists(&Place {
        repo: None,
        path: "/p/005".into()
    }));
    assert!(t.lists(&Place {
        repo: None,
        path: "/p/006".into()
    }));
    assert_eq!(t.seq, 70);
    assert!(parse(&t.to_bytes().unwrap()).is_ok());
    for i in 0..1100u32 {
        t.touch(None, &[format!("{i:032x}")]);
    }
    assert_eq!(t.accepted_heads.len(), 1024);
    assert!(!t.accepted(&format!("{:032x}", 75)));
    assert!(t.accepted(&format!("{:032x}", 1099)));
    // One write touching several: equal seq, the first in canonical
    // order dropped.
    let mut t = PqTrust::fresh(ID);
    let forks: Vec<String> = (0..1025u32).map(|i| format!("{i:032x}")).collect();
    t.touch(None, &forks);
    assert_eq!(t.accepted_heads.len(), 1024);
    assert!(!t.accepted(&format!("{:032x}", 0)));
}

#[test]
fn a_pinned_pair_is_never_replaced_and_the_flag_is_kept() {
    let mut t = PqTrust::fresh(ID);
    t.record_pair(&fp(1), &fp(2), Some(&fp(9))).unwrap();
    t.pairs[0].verified = true;
    t.record_pair(&fp(1), &fp(2), None).unwrap();
    assert_eq!(
        t.pairs[0].added_by, None,
        "independent confirmation upgrades"
    );
    assert!(t.pairs[0].verified, "the stored flag is kept");
    assert!(t.record_pair(&fp(1), &fp(3), None).is_err());
    assert!(t.record_pair(&fp(4), &fp(2), None).is_err());
    assert_eq!(t.pairs.len(), 1);
}

/// Row PQ-T-places:ids. A vault id that is not 32 lowercase hex names
/// no `pq-` file, an uppercase id is not mapped to its lowercase one,
/// and a dev-build `<hash>.pq.json` is ignored.
#[test]
fn row_pq_t_places_ids() {
    with_home(|home, vault| {
        first_trust(vault);
        let dir = paths(vault).0.parent().unwrap().to_path_buf();
        let dev = dir.join("0123456789abcdef.pq.json");
        std::fs::write(&dev, PqTrust::fresh(ID).to_bytes().unwrap()).unwrap();
        let before = snapshot(home);
        eprintln!("ROW PQ-T-places:ids DECISIVE");
        for id in [
            ID.to_uppercase(),
            format!("{}g", &ID[..31]),
            ID[..30].to_string(),
            "../../x".into(),
        ] {
            assert!(!names_files(&id), "{id} names files");
            assert!(trust_file(&id).is_none() && witness_file(&id).is_none());
            assert!(lineage_file(&id).is_none());
        }
        // The uppercase id reads nothing of the lowercase id's records.
        let upper = ID.to_uppercase();
        assert!(!matches!(read(vault, &upper), Ok(Some(_))));
        assert_eq!(snapshot(home), before, "reading other ids wrote nothing");
        // A dev-build file never counts: the vault id's own file holds.
        let other = "fedcba9876543210fedcba9876543210";
        std::fs::remove_file(trust_file(ID).unwrap()).unwrap();
        std::fs::remove_file(witness_file(ID).unwrap()).unwrap();
        std::fs::remove_file(paths(vault).0).unwrap();
        assert!(
            read(vault, ID).unwrap().is_none(),
            "the dev-build file is ignored"
        );
        assert!(read(vault, other).unwrap().is_none());
    });
}

/// Row PQ-T-places:lineage-cache. A cached failure applies only to its
/// exact key (a new accepted head changes `heads_sha256`, so it stops
/// applying); a garbage cache is ignored and rewritten by the next
/// failure; no cache is written under `MURK_NO_SIGNER_PIN`; a repeated
/// key moves to the newest entry, and the oldest go past 64 entries.
#[test]
fn row_pq_t_places_lineage_cache() {
    with_home(|_, vault| {
        first_trust(vault);
        let key = |n: u32, heads: &str| LineageKey {
            repo: "/r/.git".into(),
            path: ".murk".into(),
            head: format!("{n:040x}"),
            file_sha256: "f".repeat(64),
            heads_sha256: heads.repeat(64),
        };
        let cache = lineage_file(ID).unwrap();
        eprintln!("ROW PQ-T-places:lineage-cache DECISIVE");
        unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
        cache_lineage_failure(vault, ID, key(1, "a"));
        unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
        assert!(!cache.exists(), "no cache under MURK_NO_SIGNER_PIN");
        std::fs::write(&cache, b"not json").unwrap();
        assert!(
            !lineage_failed(ID, &key(1, "a")),
            "a garbage cache is ignored"
        );
        cache_lineage_failure(vault, ID, key(1, "a"));
        assert!(
            lineage_failed(ID, &key(1, "a")),
            "the garbage cache was rewritten"
        );
        assert!(
            !lineage_failed(ID, &key(1, "b")),
            "a new accepted head stops the entry applying"
        );
        for n in 2..=70 {
            cache_lineage_failure(vault, ID, key(n, "a"));
        }
        cache_lineage_failure(vault, ID, key(7, "a"));
        let held = lineage_cache(ID);
        assert_eq!(held.len(), 64);
        assert_eq!(
            held.last(),
            Some(&key(7, "a")),
            "a repeated key moves to the newest"
        );
        assert!(
            !lineage_failed(ID, &key(1, "a")),
            "the oldest entries are dropped"
        );
        assert!(std::fs::metadata(&cache).unwrap().len() <= 64 * 1024);
        // Long keys: the oldest go until the file fits in 64 KiB.
        let long = |n: u32| LineageKey {
            repo: format!("/{}/{n}/.git", "r".repeat(3000)),
            ..key(n, "a")
        };
        for n in 100..140 {
            cache_lineage_failure(vault, ID, long(n));
        }
        let held = lineage_cache(ID);
        assert!(
            held.len() < 40,
            "entries were dropped to fit: {}",
            held.len()
        );
        assert_eq!(held.last(), Some(&long(139)), "the newest stays");
        assert!(std::fs::metadata(&cache).unwrap().len() <= 64 * 1024);
    });
}
