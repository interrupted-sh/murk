// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the judgement of a move refuses that no row pins on its own
//! (SPEC.md, M3 to M7 and M14): the checks that hold with no legacy key, the
//! statements against the base's meta, a later revision judged as a 4.0 load
//! after the switch, and exact staging coverage; and what its first recording
//! keeps (M6, The 3.x records stay). They are checks of the judgement, with no
//! row of their own.

use super::*;

/// Every member hands over and stages, then `by` switches and commits (not
/// pushed).
fn switched(t: &Team, names: &[&str], by: &str) -> Result<(), String> {
    for round in ["hands over", "stages"] {
        for who in names {
            t.hand_over_and_push(who).need(&format!("{who} {round}"))?;
        }
    }
    t.w.pull(by)?;
    t.finish(by, &[]).need(&format!("{by} switches"))?;
    t.w.commit(by, "move to post-quantum keys")?;
    Ok(())
}

/// Replace `who`'s statement in the switch with one for the same key pair
/// dated `generation(base_generation)`, both keys signing it.
fn restate(
    t: &Team,
    v: &mut Vault4,
    who: &str,
    generation: impl FnOnce(u64) -> u64,
) -> Result<(), String> {
    use murk_cli::handover::Statement;
    let base = v
        .json
        .at(&["migrated", "base_generation"])
        .and_then(Json::as_u64)
        .ok_or("the switch names its base generation")?;
    let Some(Json::Arr(items)) = v.json.at_mut(&["migrated", "handovers"]) else {
        return Err("the switch carries statements".into());
    };
    for item in items.iter_mut() {
        let text = item
            .get("statement")
            .and_then(Json::as_str)
            .ok_or("a statement")?;
        let bytes = vault4::unb64(text).ok_or("a statement is base64")?;
        let mut statement = Statement::parse(&bytes)?;
        if statement.old_recipient != t.legacy[who].pubkey {
            continue;
        }
        statement.generation = generation(base);
        let bytes = statement.encode();
        let old = murk_cli::crypto::parse_identity(&t.legacy[who].secret)
            .map_err(|e| e.to_string())?
            .signing_key()
            .ok_or("the legacy key signs")?;
        item.set("statement", Json::str(vault4::b64(&bytes)));
        item.set("old_sig", Json::str(old.sign(&bytes)));
        item.set(
            "new_sig",
            Json::str(vault4::b64(&t.pq(who).signing_key().sign(HANDOVER, &bytes))),
        );
        return Ok(());
    }
    Err(format!("the switch has no statement for {who}"))
}

/// With no legacy key `murk trust` still refuses what the switch itself
/// shows is more than a change of keys (M14): here a grant tombstone, which
/// a move never carries (M7). Without the check the review would only say
/// it could not compare.
#[test]
fn trust_with_no_legacy_key_still_refuses_a_tombstone() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob"])?;
    switched(&t, &["alice", "bob"], "alice")?;
    let alice = t.pq("alice");
    let mut v = t.vault("alice")?;
    let tombstone = keys::Member::new("zed").recipient_fp().to_string();
    forge::edit_meta(&mut v, &alice, |meta| {
        meta["revoked_grants"] =
            serde_json::json!({ tombstone: ["00112233445566778899aabbccddeeff"] });
    })?;
    t.publish_variant("alice", "forged", &v.bytes())?;
    t.use_pq("bob");
    t.checkout("bob", "forged")?;
    let before = t.files("bob");
    let ran = driver::murk(t.m("bob"), &["trust", "--yes"]);
    assert!(
        ran.refused() && ran.says("a move changes keys only"),
        "the tombstone is refused with no legacy key: {}",
        ran.summary()
    );
    assert_eq!(t.files("bob"), before, "the refusal records nothing");
    Ok(())
}

/// M4: the switch keeps the vault's identity fields. A switch that renames
/// the vault is refused with the legacy key.
#[test]
fn a_switch_that_renames_the_vault_is_refused() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob"])?;
    switched(&t, &["alice", "bob"], "alice")?;
    let mut v = t.vault("alice")?;
    v.json.set("vault_name", Json::str("renamed.murk"));
    v.sign(&t.pq("alice"));
    t.publish_variant("alice", "forged", &v.bytes())?;
    t.use_pq("bob");
    let (ran, same) = t.judge("bob", "forged")?;
    assert!(
        ran.refused() && ran.says("a move changes keys only") && ran.says("vault name"),
        "the renamed vault is refused: {}",
        ran.summary()
    );
    assert!(same, "the refusal records nothing");
    Ok(())
}

/// M3: a statement of `migrated` counts only when it is the one in the base's
/// authenticated meta. A statement for the same keys that the base does not
/// hold (dated one generation earlier) is refused; so is one dated after the
/// base.
#[test]
fn a_statement_the_base_does_not_hold_or_dated_after_it_is_refused() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob"])?;
    switched(&t, &["alice", "bob"], "alice")?;
    t.use_pq("bob");

    let mut v = t.vault("alice")?;
    restate(&t, &mut v, "alice", |base| base - 1)?;
    v.sign(&t.pq("alice"));
    t.publish_variant("alice", "earlier", &v.bytes())?;
    let (ran, same) = t.judge("bob", "earlier")?;
    assert!(
        ran.refused()
            && ran.says("hands alice")
            && ran.says("authenticated meta of the 3.x revision"),
        "a statement the base does not hold is refused: {}",
        ran.summary()
    );
    assert!(same, "the refusal records nothing");

    let mut v = t.vault("alice")?;
    restate(&t, &mut v, "alice", |base| base + 1)?;
    v.sign(&t.pq("alice"));
    t.publish_variant("alice", "later", &v.bytes())?;
    let (ran, same) = t.judge("bob", "later")?;
    assert!(
        ran.refused() && ran.says("hands alice") && ran.says("after the 3.x revision"),
        "a statement dated after the base is refused: {}",
        ran.summary()
    );
    assert!(same, "the refusal records nothing");

    t.w.push("alice")?;
    let (ran, _) = t.judge("bob", "main")?;
    assert!(
        ran.ok,
        "the honest switch loads on bob's machine: {}",
        ran.summary()
    );
    Ok(())
}

/// M6, step 2: a later revision is judged as a 4.0 load of the records the
/// switch seeds. A machine whose first sight of the move is a revision after
/// the switch (one value added) loads it, and records the switch, not the
/// later revision, as the move.
#[test]
fn a_later_revision_loads_on_a_machine_that_first_sees_the_move_there() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob", "carol"])?;
    switched(&t, &["alice", "bob", "carol"], "alice")?;
    let switch = t.vault("alice")?;
    t.w.push("alice")?;
    t.use_pq("alice");
    driver::add(t.m("alice"), "LATER", "added after the move", None)
        .need("alice adds a value after the move")?;
    t.w.commit_push("alice", "a value after the move")?;
    t.w.pull("carol")?;
    t.use_pq("carol");
    let ran = t.load("carol");
    assert!(
        ran.ok && ran.values().get("LATER").map(String::as_str) == Some("added after the move"),
        "carol loads the later revision: {}",
        ran.summary()
    );
    let files = t.files("carol");
    let (_, trust) = files
        .iter()
        .find(|(name, _)| name.starts_with("pq-") && name.ends_with(".json"))
        .ok_or("carol recorded the move")?;
    let trust = Json::parse(trust)?;
    assert_eq!(
        trust
            .at(&["migration", "switch"])
            .and_then(Json::as_str)
            .map(str::to_string),
        Some(vault4::to_hex(&switch.fork_fp())),
        "the recorded switch is the switch, not the revision after it"
    );
    Ok(())
}

/// M7: staging is total and exact. A switch that carries bob's private value
/// with no `migrated.private` entry for it is refused by a machine that
/// cannot open it.
#[test]
fn a_private_value_with_no_staging_is_refused() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob", "carol"])?;
    driver::add(t.m("bob"), "K", "mine", Some("me")).need("bob adds his own K")?;
    t.w.commit_push("bob", "bob's K")?;
    switched(&t, &["alice", "bob", "carol"], "alice")?;
    let mut v = t.vault("alice")?;
    let bob_fp = t.pq("bob").recipient_fp().to_string();
    let Some(staged) = v.json.at_mut(&["migrated", "private"]) else {
        return Err("the switch carries bob's staged K".into());
    };
    if staged.remove(&bob_fp).is_none() {
        return Err("the switch stages bob's private values".into());
    }
    v.sign(&t.pq("alice"));
    t.publish_variant("alice", "forged", &v.bytes())?;
    t.use_pq("carol");
    let (ran, same) = t.judge("carol", "forged")?;
    assert!(
        ran.refused() && ran.says("a move changes keys only") && ran.says("K"),
        "the unstaged private blob is refused: {}",
        ran.summary()
    );
    assert!(same, "the refusal records nothing");
    t.w.push("alice")?;
    let (ran, _) = t.judge("carol", "main")?;
    assert!(
        ran.ok,
        "the honest switch loads on carol's machine: {}",
        ran.summary()
    );
    Ok(())
}

/// M14, M6 step 4: a statement no key on this machine proves gives its pair
/// standing only on a person's word. `murk trust --yes` with the legacy key
/// refuses it and records nothing, even when no group holds the key; at a
/// terminal the question says it asks despite what is shown.
#[test]
fn a_statement_this_machine_cannot_prove_is_taken_only_at_a_terminal() -> Result<(), String> {
    let mut t = unproven_team(|_| Ok(()))?;
    for who in UNPROVEN_ORDER {
        t.hand_over_and_push(who)
            .need(&format!("{who} hands over"))?;
    }
    t.w.pull("alice")?;
    t.finish("alice", &[]).need("alice switches")?;
    t.w.commit_push("alice", "move to post-quantum keys")?;
    t.use_pq("carol");
    t.w.pull("carol")?;
    let before = t.files("carol");
    let yes = t.murk("carol", &["trust", "--yes"]);
    assert!(
        yes.refused() && yes.says("not proven"),
        "--yes does not give an unproven pair standing: {}",
        yes.summary()
    );
    assert_eq!(t.files("carol"), before, "the refusal records nothing");
    // The question is answered at a pseudo-terminal, which this platform's
    // harness has only on Unix.
    if cfg!(unix) {
        let legacy = legacy_path(&t.w, "carol").display().to_string();
        let args = ["trust".to_string()];
        let answers = ["y", "n"].map(String::from);
        let review = terminal::on_terminal(
            t.m("carol"),
            &args,
            &[(RETIRING_VAR, legacy.as_str())],
            &answers,
            true,
        );
        assert!(
            review.ok && review.says("despite"),
            "a terminal asks despite what is shown, and takes it: {}",
            review.summary()
        );
    } else {
        println!(
            "a_statement_this_machine_cannot_prove_is_taken_only_at_a_terminal arm skipped: \
             the question at a terminal: needs a pty"
        );
    }
    Ok(())
}

/// M11: a post-quantum vault this machine knows from another place, planted
/// at a path whose pin names a 3.x vault, is another vault at that path: it
/// loads only after `murk trust` at a terminal, never under `--yes`.
#[test]
fn a_known_vault_planted_at_a_3x_pinned_path_is_refused() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob"])?;
    let alice = t.pq("alice");
    let planted = Build::new(std::slice::from_ref(&alice))
        .shared("DB", "planted")
        .file(&alice)
        .bytes();
    // alice's machine knows the vault from a second clone, which has no pin.
    t.w.clone_on("alice", "alice2")?;
    t.w.put("alice2", &planted)?;
    let mut m = t.m("alice2").clone();
    m.key_file = t.pq_file("alice");
    t.w.adopt("alice2", m);
    driver::trust(t.m("alice2")).need("alice's second clone trusts the vault")?;
    // The same file, planted at the path her 3.x pin names.
    t.w.put("alice", &planted)?;
    t.use_pq("alice");
    let files = t.files("alice");
    let load = driver::load(t.m("alice"));
    assert!(
        load.refused() && load.says("names 3.x vault") && !load.stdout.contains("planted"),
        "a load refuses it: {}",
        load.summary()
    );
    let yes = driver::trust(t.m("alice"));
    assert!(
        yes.refused() && yes.says("names 3.x vault"),
        "`murk trust --yes` refuses it: {}",
        yes.summary()
    );
    assert_eq!(t.files("alice"), files, "nothing is recorded");
    Ok(())
}

/// A first recording that stopped inside the trust-file write (M13) and was
/// abandoned with `git checkout` leaves the kept 3.x records and no trust
/// file. The 3.x vault goes on: alice revokes carol and switches again. The
/// first recording of that switch keeps the 3.x records as they are then, with
/// carol's removal, not the copy of the abandoned attempt.
#[test]
fn an_abandoned_first_recording_leaves_no_stale_copy_of_the_3x_records() -> Result<(), String> {
    let t = Team::new(&["alice", "bob", "carol"])?;
    for round in ["hands over", "stages"] {
        for who in ["alice", "bob", "carol"] {
            t.hand_over_and_push(who).need(&format!("{who} {round}"))?;
        }
    }
    t.w.pull("alice")?;
    let id = header_str(&t.vault("alice")?, "vault_id").ok_or("the 3.x vault has an id")?;
    let dir = driver::pin_dir(t.m("alice"));
    let kept = dir.join(format!("pq-{id}.legacy"));
    let file = t.pq_file("alice").display().to_string();
    let stopped = driver::murk_env(
        t.m("alice"),
        &["circle", "migrate", "--finish", "--to-key", &file, "--yes"],
        &[(driver::STOP_VAR, "pq-json.tmp-written")],
    );
    assert!(
        stopped.stopped(),
        "the switch stops inside the trust-file write: {}",
        stopped.summary()
    );
    let first = std::fs::read(&kept).map_err(|e| format!("the kept 3.x records: {e}"))?;
    assert!(
        !dir.join(format!("pq-{id}.json")).exists(),
        "the stop leaves no trust file"
    );
    t.w.git("alice", &["checkout", "--", ".murk"])?;
    driver::load(t.m("alice")).need("the abandoned 3.x vault loads")?;
    driver::murk(t.m("alice"), &["circle", "revoke", "carol", "--yes"])
        .need("alice revokes carol")?;
    t.w.commit_push("alice", "revoke carol")?;
    t.finish("alice", &[]).need("alice switches again")?;
    let second = std::fs::read(&kept).map_err(|e| format!("the kept 3.x records: {e}"))?;
    assert!(first != second, "the second recording keeps its own copy");
    let copy: serde_json::Value = serde_json::from_slice(&second).map_err(|e| e.to_string())?;
    let carol = &t.legacy["carol"].pubkey;
    let removed = copy["pins"].as_array().is_some_and(|pins| {
        pins.iter()
            .any(|p| p["pin"]["removed"].get(carol).is_some())
    });
    assert!(removed, "the kept copy holds carol's removal: {copy}");
    // It names each pin by its file and the one that judged the recording.
    let anchor = copy["anchor"].as_str().ok_or("the copy names its anchor")?;
    assert!(
        copy["pins"]
            .as_array()
            .is_some_and(|pins| pins.iter().any(|p| p["file"] == anchor)),
        "the anchor is one of the kept pins: {copy}"
    );
    Ok(())
}

/// M4, The members a staging names: a staging is signed over the statements
/// it was made for, so a statement for the same pair that the switch carries
/// instead (dated differently, both keys signing it) makes prod's staging stale,
/// and a machine with no legacy key to compare the base with refuses it.
#[test]
fn a_staging_made_for_another_statement_of_the_same_pair_is_refused() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob"])?;
    driver::murk(t.m("alice"), &["group", "create", "prod"]).need("alice creates prod")?;
    driver::murk(t.m("alice"), &["group", "add", "prod", "--member", "bob"])
        .need("alice adds bob to prod")?;
    driver::add(t.m("alice"), "P1", "one", Some("prod")).need("alice adds P1 to prod")?;
    t.w.commit_push("alice", "prod")?;
    t.settle("bob")?;
    switched(&t, &["alice", "bob"], "alice")?;
    let mut v = t.vault("alice")?;
    restate(&t, &mut v, "alice", |base| base)?;
    v.sign(&t.pq("alice"));
    t.publish_variant("alice", "forged", &v.bytes())?;
    t.use_pq("bob");
    t.checkout("bob", "forged")?;
    let before = t.files("bob");
    let ran = driver::murk(t.m("bob"), &["trust", "--yes"]);
    assert!(
        ran.refused() && ran.says("the members of group prod"),
        "the staging made for the earlier statement is refused: {}",
        ran.summary()
    );
    assert_eq!(t.files("bob"), before, "the refusal records nothing");
    Ok(())
}
