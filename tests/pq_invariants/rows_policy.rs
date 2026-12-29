// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The agent policy cut of a 4.0 vault through the real merge driver, and
//! the private values of members a forged grant record names.

use super::driver;
use super::forge;
use super::json::Json;
use super::keys::Member;
use super::rows_branches::{checkout_remote, merge_stops};
use super::vault4::{self, Aud, Slot, Vault4};
use super::world::World;
use crate::common::rows::check;
use std::path::Path;

/// The way-back command in `line` (between backquotes), split as a shell
/// splits it, without its `--vault=` word, and whether that word names
/// `file` by an absolute path. murk quotes a path with a backslash or a
/// colon (any Windows path), and one folder has two spellings (Windows'
/// verbatim `\\?\` form, a symlinked temp dir), so the words are compared
/// after the shell's quoting and the path by the file it names.
fn way_back_words(line: &str, file: &Path) -> Option<(Vec<String>, bool)> {
    let mut words = crate::common::shell_words(line.split('`').nth(1)?);
    let at = words.iter().position(|w| w.starts_with("--vault="))?;
    let vault = words.remove(at);
    let vault = Path::new(&vault["--vault=".len()..]);
    let names = vault.is_absolute()
        && vault.exists()
        && crate::common::real_path(vault) == crate::common::real_path(file);
    Some((words, names))
}

/// The grant `name`'s record in `v` as `who` reads the meta: its key and
/// scope.
fn grant_of(v: &Vault4, who: &Member, name: &str) -> Option<(String, Vec<String>)> {
    let g = v.meta(who)?.grants.get(name)?.clone();
    Some((
        g["pubkey"].as_str()?.to_string(),
        g["scope"]
            .as_array()?
            .iter()
            .filter_map(|k| k.as_str().map(str::to_string))
            .collect(),
    ))
}

/// Whether `v` holds a copy of `key` for the grant key `fp`.
fn copy_of(v: &Vault4, key: &str, fp: &str) -> bool {
    v.json.at(&["secrets", key, "scoped", fp]).is_some()
}

/// alice's team vault with `A` (tag `a`) and `B` (tag `keep`), and the
/// grant `bot` for both, pushed and pulled by bob.
fn granted_team() -> Result<World, String> {
    let w = World::team(&["alice", "bob"])?;
    let alice = w.m("alice");
    driver::murk_in(alice, &["add", "A", "--tag", "a"], "a-1\n").need("alice adds A")?;
    driver::murk_in(alice, &["add", "B", "--tag", "keep"], "b-1\n").need("alice adds B")?;
    driver::grant(alice, "bot", &["A", "B"], &w.grant_file("bot"), false)
        .need("alice grants bot")?;
    w.commit_push("alice", "grant bot")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the grant")?;
    Ok(w)
}

/// Row PQ-AP-merge:renewed. alice on `main` sets the policy to `keep`, so
/// her save cuts `A` from `bot`; bob on `b` renews `bot` (a new key with `A`
/// in its scope) and gives `A` a new value. The decisive step is alice's
/// keyed merge of `b`: it merges cleanly, the renewed grant keeps only `B`
/// and no copy of `A`, `A` owes a rotation, and the driver says so once, with
/// a way back that names the vault by its absolute path.
///
/// Mutant: pick the grant record as it is, with no cut of each input.
#[test]
fn row_pq_ap_merge_renewed() {
    check("PQ-AP-merge:renewed", |p| {
        let w = granted_team()?;
        w.branch("bob", "b")?;
        let bob = w.m("bob");
        driver::grant(bob, "bot", &["A", "B"], &w.grant_file("bot2"), true)
            .need("bob renews bot")?;
        driver::murk_in(bob, &["add", "A"], "a-2\n").need("bob changes A")?;
        w.commit_push("bob", "renew bot, change A")?;
        driver::murk(w.m("alice"), &["policy", "set", "--allow-tag", "keep"])
            .need("alice tightens the policy")?;
        w.commit_push("alice", "tighten")?;
        let renewed = w.grant_key("bot2").ok_or("the renewed key")?;
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        let said = s.ran.stderr.clone();
        p.note(said.clone());
        p.target(s.ran.ok, format!("the merge is clean: {}", s.ran.summary()));
        let Ok(v) = Vault4::parse(&s.left) else {
            p.target(false, "the merged file parses");
            return Ok(());
        };
        let alice = w.key("alice");
        let rk = renewed.recipient_fp().to_string();
        p.target(
            grant_of(&v, &alice, "bot") == Some((rk.clone(), vec!["B".to_string()])),
            format!(
                "bot is the renewed key with B only: {:?}",
                grant_of(&v, &alice, "bot")
            ),
        );
        p.target(!copy_of(&v, "A", &rk), "the renewed key holds no copy of A");
        p.target(copy_of(&v, "B", &rk), "the renewed key keeps its copy of B");
        p.target(v.revoked_at("A").is_some(), "A owes a rotation");
        p.target(
            said.lines()
                .filter(|l| *l == "◆ grant bot lost A: the agent policy does not allow it")
                .count()
                == 1
                && said.contains("it could read A — rotate them"),
            "the driver says once that bot lost A and that A is owed",
        );
        let file = w.m("alice").dir.join(".murk");
        p.target(
            said.lines().any(|l| {
                way_back_words(l, &file).is_some_and(|(words, names)| {
                    names
                        && words.starts_with(&[
                            "murk".to_string(),
                            "agent".into(),
                            "grant".into(),
                            "--name=bot".into(),
                            "--only".into(),
                            "B".into(),
                            "--only".into(),
                            "A".into(),
                        ])
                })
            }),
            format!(
                "the way back renews bot in the vault named by its absolute path ({}): {said}",
                file.display()
            ),
        );
        Ok(())
    });
}

/// Row PQ-AP-merge:way-back. alice on `main` sets the policy to `keep`, so
/// her save cuts `A` from `bot`; bob on `b` gives `A` a new value, so his
/// save gives `bot` a new copy of `A`. The decisive step is alice's keyed
/// merge of `b`: the merge cuts bob's copy and says so with a way back,
/// although the record it picks is alice's (`B` alone), since bob's record
/// of the same key still grants `A`. Run exactly as printed, from a
/// subfolder, in a shell whose `MURK_VAULT` names another vault, it renews
/// `bot` over `B` and `A` in the merged vault and leaves the other alone.
///
/// Mutant: build the way back from the picked record alone.
#[test]
fn row_pq_ap_merge_way_back() {
    check("PQ-AP-merge:way-back", |p| {
        let w = granted_team()?;
        w.branch("bob", "b")?;
        driver::murk_in(w.m("bob"), &["add", "A"], "a-2\n").need("bob changes A")?;
        w.commit_push("bob", "change A")?;
        driver::murk(w.m("alice"), &["policy", "set", "--allow-tag", "keep"])
            .need("alice tightens the policy")?;
        w.commit_push("alice", "tighten")?;
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        let said = s.ran.stderr.clone();
        p.note(said.clone());
        p.require(s.ran.ok, format!("the merge is clean: {}", s.ran.summary()))?;
        p.require(
            said.lines()
                .any(|l| l == "◆ grant bot lost A: the agent policy does not allow it"),
            "the merge says bot lost A",
        )?;
        let printed = said
            .lines()
            .find(|l| l.contains("murk agent grant --name=bot"));
        let line = printed
            .and_then(|l| l.split('`').nth(1))
            .map(str::to_string);
        let alice = w.m("alice");
        let file = alice.dir.join(".murk");
        // Any `--ttl` value: the oracle of the merge tests pins it.
        let want = "murk agent grant --name=bot --only B --only A --ttl * --renew";
        p.target(
            printed
                .and_then(|l| way_back_words(l, &file))
                .is_some_and(|(mut words, names)| {
                    if let Some(ttl) = words.get_mut(9) {
                        *ttl = "*".into();
                    }
                    names && words.join(" ") == want
                }),
            format!(
                "the way back is `{want} --vault=` the merged vault ({}): {line:?}",
                file.display()
            ),
        );
        driver::murk(
            alice,
            &["policy", "set", "--allow-tag", "a", "--allow-tag", "keep"],
        )
        .need("alice allows A again")?;
        let sub = alice.dir.join("sub");
        std::fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
        let other = alice.home.join("other.murk");
        driver::murk_in(
            alice,
            &["init", "--pq", "--vault", &other.display().to_string()],
            "alice\n",
        )
        .need("alice makes another vault")?;
        let other_before = std::fs::read(&other).map_err(|e| e.to_string())?;
        let ran = crate::common::run_printed(
            line.as_deref().unwrap_or("false"),
            &sub,
            &alice.home,
            &[
                ("MURK_KEY_FILE", alice.key_file.as_os_str()),
                ("MURK_VAULT", other.as_os_str()),
            ],
        );
        p.target(
            ran.status.success(),
            format!(
                "the way back runs as printed: {}",
                String::from_utf8_lossy(&ran.stderr)
            ),
        );
        p.target(
            std::fs::read(&other).map_err(|e| e.to_string())? == other_before,
            "the vault MURK_VAULT names is unchanged",
        );
        let v = w.vault("alice")?;
        let me = w.key("alice");
        let got = grant_of(&v, &me, "bot");
        p.target(
            got.as_ref().is_some_and(|(k, scope)| {
                scope.contains(&"A".to_string())
                    && scope.contains(&"B".to_string())
                    && copy_of(&v, "A", k)
            }),
            format!("bot holds A and B again, with a copy of A: {got:?}"),
        );
        Ok(())
    });
}

/// Row PQ-AP-merge:copy-scope. alice on `main` sets the policy to `keep`, so
/// her save cuts `A` from `bot`; bob on `b` tags `A` `keep` and gives it a
/// new value, so `bot` gets a new copy of `A`. The decisive step is alice's
/// keyed merge of `b`: the merged policy and tags allow `A`, but the record
/// is decided first (alice's, without `A`), so the merge drops bob's copy
/// without a conflict, and `A` owes a rotation.
///
/// Mutant: pick a copy of a key outside the merged scope.
#[test]
fn row_pq_ap_merge_copy_scope() {
    check("PQ-AP-merge:copy-scope", |p| {
        let w = granted_team()?;
        let gk = w
            .grant_key("bot")
            .ok_or("the grant key")?
            .recipient_fp()
            .to_string();
        w.branch("bob", "b")?;
        let bob = w.m("bob");
        driver::murk(bob, &["describe", "A", "a", "--tag", "keep"]).need("bob tags A keep")?;
        driver::murk_in(bob, &["add", "A"], "a-2\n").need("bob changes A")?;
        w.commit_push("bob", "tag and change A")?;
        p.require(
            copy_of(&w.vault("bob")?, "A", &gk),
            "control: bob's save gave bot a new copy of A",
        )?;
        driver::murk(w.m("alice"), &["policy", "set", "--allow-tag", "keep"])
            .need("alice tightens the policy")?;
        w.commit_push("alice", "tighten")?;
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        p.note(s.ran.stderr.clone());
        p.target(s.ran.ok, format!("the merge is clean: {}", s.ran.summary()));
        let Ok(v) = Vault4::parse(&s.left) else {
            p.target(false, "the merged file parses");
            return Ok(());
        };
        let alice = w.key("alice");
        p.target(
            grant_of(&v, &alice, "bot") == Some((gk.clone(), vec!["B".to_string()])),
            "bot keeps B only: loosening gives nothing back",
        );
        p.target(!copy_of(&v, "A", &gk), "bot holds no copy of A");
        p.target(v.revoked_at("A").is_some(), "A owes a rotation");
        Ok(())
    });
}

/// The forged file of [`row_pq_ap_forged_binding`]: alice's code makes bob
/// a grant of the vault `v`. `strip` also removes bob's `bindings` entry and
/// group places and wraps `shared` without him, as a forger who means the
/// file to load does.
fn forge_bob_as_grant(
    v: &Vault4,
    alice: &Member,
    bob: &Member,
    strip: bool,
) -> Result<Vault4, String> {
    let mut f = v.clone();
    f.json.set("generation", Json::num(v.generation() + 1));
    let bob_fp = bob.recipient_fp().to_string();
    let id = f.vault_id().ok_or("no vault id")?;
    let mut record = Json::obj();
    record.set("name", Json::str("x"));
    record.set(
        "grant",
        forge::grant_entry(bob, &["MINE".to_string()], alice),
    );
    let b = vault4::binding(
        vault4::FORMAT_DIRECT,
        &id,
        &Aud::Private(bob.recipient_fp()),
        None,
        &Slot::GrantRecord,
    );
    let blob = vault4::direct_seal(&bob.recipient(), &b, &record.compact());
    if f.json.get("agents").is_none() {
        f.json.set("agents", Json::obj());
    }
    if let Some(a) = f.json.get_mut("agents") {
        a.set(&bob_fp, Json::str(vault4::b64(&blob)));
        a.sort_keys();
    }
    if strip {
        f.drop_binding(&bob.recipient_fp());
        let (epoch, _) = f.envelope(&Aud::Shared).ok_or("no shared envelope")?;
        let key = f
            .audience_key(&Aud::Shared, alice)
            .ok_or("alice opens shared")?;
        let wrap = vault4::wrap(&[alice.recipient()], &id, &Aud::Shared, &epoch, &key);
        if let Some(env) = f
            .json
            .get_mut("envelopes")
            .and_then(|e| e.get_mut("shared"))
        {
            env.set("wrap", Json::str(vault4::b64(&wrap)));
        }
    }
    let entry = forge::grant_entry(bob, &["MINE".to_string()], alice);
    forge::edit_meta(&mut f, alice, |meta| {
        meta["grants"]["x"] = serde_json::from_slice(&entry.compact()).unwrap();
        if strip && let Some(groups) = meta.get_mut("groups").and_then(|g| g.as_object_mut()) {
            for members in groups.values_mut() {
                if let Some(list) = members.as_array_mut() {
                    list.retain(|m| m.as_str() != Some(bob.recipient_fp().to_string().as_str()));
                }
            }
        }
    })?;
    Ok(f)
}

/// Row PQ-AP-forged-binding. bob keeps a private value `MINE`. alice's own
/// code writes a grant record `x` naming bob's key, in two forms: as it is,
/// and with bob's `bindings` entry, groups and `shared` stanza removed too.
/// On alice's machine, whose records hold bob, the decisive step is a load,
/// a save and a keyed merge of each form: each is refused, and bob's private
/// value is in the file byte for byte.
///
/// Mutant: take a grant record that names a member's key.
#[test]
fn row_pq_ap_forged_binding() {
    check("PQ-AP-forged-binding", |p| {
        let w = World::team(&["alice", "bob"])?;
        driver::add(w.m("bob"), "MINE", "bobs", Some("me")).need("bob keeps MINE")?;
        w.commit_push("bob", "bob's private value")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads bob's save")?;
        let (alice, bob) = (w.key("alice"), w.key("bob"));
        let v = w.vault("alice")?;
        let bob_fp = bob.recipient_fp().to_string();
        let mine = v
            .json
            .at(&["secrets", "MINE", "scoped", &bob_fp])
            .cloned()
            .ok_or("bob's private value")?;
        for strip in [false, true] {
            let form = if strip { "stripped" } else { "as it is" };
            // The refusal must name the cause: the member's binding, or the
            // member set this machine accepted for `shared`.
            let cause = if strip {
                "another member set than this machine accepted"
            } else {
                "which also has a bindings entry"
            };
            let merge_cause = if strip {
                "the merged members of this audience differ"
            } else {
                cause
            };
            let forged = forge_bob_as_grant(&v, &alice, &bob, strip)?;
            let bytes = forged.bytes();
            checkout_remote(&w, "alice", "main")?;
            w.put("alice", &bytes)?;
            p.reached();
            let load = driver::load(w.m("alice"));
            p.note(format!("{form}: load: {}", load.summary()));
            p.target(
                load.refused() && load.says(cause),
                format!("{form}: the load is refused for {cause:?}"),
            );
            let save = driver::add(w.m("alice"), "OTHER", "o", None);
            p.note(format!("{form}: save: {}", save.summary()));
            p.target(
                save.refused() && save.says(cause),
                format!("{form}: the save is refused for {cause:?}"),
            );
            let left = w.m("alice").vault();
            let kept = Vault4::parse(&left)
                .ok()
                .and_then(|f| f.json.at(&["secrets", "MINE", "scoped", &bob_fp]).cloned());
            p.target(
                kept.as_ref() == Some(&mine),
                format!("{form}: bob's private value is in the file byte for byte"),
            );
            let base = v.bytes();
            let (ran, merged) = driver::merge_driver(w.m("alice"), &base, &base, &bytes, &[])?;
            p.note(format!("{form}: merge: {}", ran.summary()));
            p.target(
                !ran.ok && ran.says(merge_cause),
                format!("{form}: the keyed merge is refused for {merge_cause:?}"),
            );
            let kept = Vault4::parse(&merged)
                .ok()
                .and_then(|f| f.json.at(&["secrets", "MINE", "scoped", &bob_fp]).cloned());
            p.target(
                kept.as_ref() == Some(&mine),
                format!("{form}: after the merge, bob's private value is byte for byte"),
            );
        }
        Ok(())
    });
}

/// What a machine with no records does with the stripped forgery of
/// [`row_pq_ap_forged_binding`]: printed, not judged (the limit 3.x has
/// too, reported).
#[test]
#[ignore = "a probe of a known limit: run with --ignored to print it"]
fn probe_forged_binding_on_a_machine_with_no_records() {
    let mut w = World::team(&["alice", "bob"]).unwrap();
    driver::add(w.m("bob"), "MINE", "bobs", Some("me"))
        .need("bob keeps MINE")
        .unwrap();
    w.commit_push("bob", "bob's private value").unwrap();
    w.pull("alice").unwrap();
    driver::load(w.m("alice")).need("alice loads").unwrap();
    let (alice, bob) = (w.key("alice"), w.key("bob"));
    let v = w.vault("alice").unwrap();
    let forged = forge_bob_as_grant(&v, &alice, &bob, true).unwrap();
    w.publish("alice", &forged.bytes(), "forged").unwrap();
    w.fresh("ci", "alice").unwrap();
    let ci = w.m("ci");
    let bob_fp = bob.recipient_fp().to_string();
    let mine = |m: &str| {
        Vault4::parse(&w.m(m).vault())
            .ok()
            .and_then(|f| f.json.at(&["secrets", "MINE", "scoped", &bob_fp]).cloned())
            .is_some()
    };
    eprintln!("PROBE load: {}", driver::load(ci).summary());
    eprintln!("PROBE trust: {}", driver::trust(ci).summary());
    eprintln!("PROBE load after trust: {}", driver::load(ci).summary());
    eprintln!("PROBE bob's MINE before a save: {}", mine("ci"));
    eprintln!(
        "PROBE save: {}",
        driver::add(ci, "OTHER", "o", None).summary()
    );
    eprintln!("PROBE bob's MINE after the save: {}", mine("ci"));
}
