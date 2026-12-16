// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What `murk circle migrate --finish` does with `--delete-groups` and
//! `--drop-private` (SPEC.md, M5): the two ways past a group or a member's
//! private values that no one staged. They are options of the switch, with no
//! row of their own.

use super::*;

/// A group nobody staged blocks the switch, naming `--delete-groups`; with
/// it the switch deletes the group and its values, marks them as owed a
/// rotation, and every other value loads under the new keys.
#[test]
fn finish_deletes_an_unstaged_group_with_its_values() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob", "carol"])?;
    driver::murk(t.m("alice"), &["group", "create", "prod"]).need("alice creates prod")?;
    driver::murk(t.m("alice"), &["group", "add", "prod", "--member", "bob"])
        .need("alice adds bob to prod")?;
    driver::add(t.m("alice"), "P1", "one", Some("prod")).need("alice adds P1 to prod")?;
    driver::add(t.m("alice"), "S1", "shared", None).need("alice adds S1")?;
    t.w.commit_push("alice", "prod")?;
    for who in ["bob", "carol"] {
        t.settle(who)?;
    }
    // Handovers only: a handover stages no group, so prod stays unstaged.
    for who in ["alice", "bob", "carol"] {
        t.hand_over_and_push(who)
            .need(&format!("{who} hands over"))?;
    }
    t.w.pull("alice")?;
    let before = t.m("alice").vault();
    let refused = t.finish("alice", &[]);
    assert!(
        refused.refused()
            && refused.says("group prod is not staged")
            && refused.says("--delete-groups prod"),
        "an unstaged group blocks the switch: {}",
        refused.summary()
    );
    assert_eq!(t.m("alice").vault(), before, "the refusal writes nothing");
    let done = t.finish("alice", &["--delete-groups", "prod"]);
    assert!(done.ok, "the switch deletes prod: {}", done.summary());
    t.w.commit_push("alice", "switch")?;
    let v = t.vault("alice")?;
    assert!(
        v.json.at(&["envelopes", "groups", "prod"]).is_none(),
        "the switch has no envelope for the deleted group"
    );
    assert!(
        v.json.at(&["secrets", "P1"]).is_none(),
        "the deleted group's value is gone"
    );
    assert!(
        v.revoked_at("P1").is_some() && v.revoked_at("S1").is_some(),
        "the deleted value and the carried value are owed a rotation"
    );
    let deleted = v
        .json
        .at(&["migrated", "delete_groups"])
        .and_then(|d| d.as_array())
        .map(|d| d.iter().filter_map(|g| g.as_str()).collect::<Vec<_>>());
    assert_eq!(deleted, Some(vec!["prod"]), "`migrated` names the deletion");
    t.use_pq("bob");
    t.w.pull("bob")?;
    let read = t.load("bob");
    assert!(
        read.ok && read.values().get("S1").map(String::as_str) == Some("shared"),
        "bob reads the shared value after the move: {}",
        read.summary()
    );
    assert!(
        !read.values().contains_key("P1"),
        "the deleted group's value is not there"
    );
    Ok(())
}

/// Private values their owner never staged block the switch, naming
/// `--drop-private`; with it the switch leaves them out and the shared value
/// of the same name applies.
#[test]
fn finish_drops_the_private_values_nobody_staged() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob"])?;
    driver::add(t.m("alice"), "K", "shared", None).need("alice adds K")?;
    t.w.commit_push("alice", "K")?;
    t.settle("bob")?;
    for who in ["alice", "bob"] {
        t.hand_over_and_push(who)
            .need(&format!("{who} hands over"))?;
    }
    // bob's own K comes after his handover, so it is unstaged.
    t.w.pull("bob")?;
    driver::add(t.m("bob"), "K", "bob-own", Some("me")).need("bob adds his own K")?;
    t.w.commit_push("bob", "bob's K")?;
    t.w.pull("alice")?;
    let before = t.m("alice").vault();
    let refused = t.finish("alice", &[]);
    assert!(
        refused.refused()
            && refused.says("bob has not moved their private values (K)")
            && refused.says("--drop-private bob"),
        "unstaged private values block the switch: {}",
        refused.summary()
    );
    assert_eq!(t.m("alice").vault(), before, "the refusal writes nothing");
    let unknown = t.finish("alice", &["--drop-private", "nobody"]);
    assert!(
        unknown.refused() && unknown.says("no member"),
        "a name that is no member is refused: {}",
        unknown.summary()
    );
    let done = t.finish("alice", &["--drop-private", "bob"]);
    assert!(done.ok, "the switch drops bob's K: {}", done.summary());
    t.w.commit_push("alice", "switch")?;
    let v = t.vault("alice")?;
    assert!(
        v.json.at(&["secrets", "K", "scoped"]).is_none(),
        "no private value of K is in the switch"
    );
    let dropped = v
        .json
        .at(&["migrated", "drop_private"])
        .and_then(|d| d.as_array())
        .map(|d| d.iter().filter_map(|g| g.as_str()).collect::<Vec<_>>());
    assert_eq!(
        dropped,
        Some(vec![t.legacy["bob"].pubkey.as_str()]),
        "`migrated` names the member whose private values were dropped"
    );
    t.use_pq("bob");
    t.w.pull("bob")?;
    let read = t.load("bob");
    assert!(
        read.ok && read.values().get("K").map(String::as_str) == Some("shared"),
        "the shared K applies to bob: {}",
        read.summary()
    );
    Ok(())
}

/// The switch keeps its exact signed bytes at `pq-<vault id>.switch` before
/// it renames them into place (SPEC.md, Encodings, M13 step 2), with the
/// base's commit and the place, and the first `--finish` after a stop
/// replaces an unfinished one.
#[test]
fn finish_keeps_the_exact_switch_before_its_rename() -> Result<(), String> {
    use base64::Engine;

    let t = Team::new(&["alice", "bob"])?;
    for _ in 0..2 {
        for who in ["alice", "bob"] {
            t.hand_over_and_push(who)
                .need(&format!("{who} hands over"))?;
        }
    }
    t.w.pull("alice")?;
    let base = t.m("alice").vault();
    let commit = t.w.head("alice")?;
    let id = Vault4::parse(&base)?
        .vault_id()
        .map(|i| vault4::to_hex(&i))
        .ok_or("the base has a vault id")?;
    let file = t.pq_file("alice").display().to_string();
    let args = ["circle", "migrate", "--finish", "--to-key", &file, "--yes"];
    let kept_path = driver::pin_dir(t.m("alice")).join(format!("pq-{id}.switch"));
    let read_kept = || -> Result<serde_json::Value, String> {
        let bytes =
            std::fs::read(&kept_path).map_err(|e| format!("{}: {e}", kept_path.display()))?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    };

    let stopped = driver::murk_env(
        t.m("alice"),
        &args,
        &[(driver::STOP_VAR, "migrate-before-rename")],
    );
    assert!(
        stopped.stopped(),
        "stops before the rename: {}",
        stopped.summary()
    );
    let first = read_kept()?;
    assert_eq!(first["v"], 1);
    assert_eq!(first["vault_id"], id.as_str());
    assert_eq!(first["base_commit"], commit.as_str());
    assert_eq!(first["path"], ".murk");
    assert!(
        first["repo"].as_str().is_some_and(|r| r.ends_with(".git")),
        "the place names the common git directory: {}",
        first["repo"]
    );
    assert_eq!(t.m("alice").vault(), base, "nothing is renamed yet");

    // The next --finish replaces the unfinished kept switch and, stopped
    // after the rename, leaves exactly the bytes at the path.
    let stopped = driver::murk_env(t.m("alice"), &args, &[(driver::STOP_VAR, "rename")]);
    assert!(
        stopped.stopped(),
        "stops after the rename: {}",
        stopped.summary()
    );
    let second = read_kept()?;
    let switch = t.m("alice").vault();
    assert_ne!(
        first["bytes"], second["bytes"],
        "a new switch replaced the unfinished one"
    );
    assert_eq!(
        second["bytes"].as_str(),
        Some(
            base64::engine::general_purpose::STANDARD
                .encode(&switch)
                .as_str()
        ),
        "the kept bytes are the file at the path, byte for byte"
    );
    let fork = vault4::to_hex(&Vault4::parse(&switch)?.fork_fp());
    assert_eq!(second["switch"], fork.as_str());
    Ok(())
}
