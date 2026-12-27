// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about what a machine
//! believes: a group deleted by a non-member (line 1294), an authorize that
//! was never published (1295), the confirmation paths (1296), the member's
//! own pair and a wrong pair (1297, 1299) and liveness (1300).
//!
//! Each row builds its world through the CLI ([`super::driver`]), so today
//! it stops at `murk init --pq` and reports that it did not reach its
//! decisive step. Forgeries (a malicious trusted member's own code) are built
//! with [`super::vault4`] and [`super::forge`] and published through
//! [`World::publish`].
//!
//! Roles used throughout, as in SPEC.md's own cases: **alice** founds every
//! vault, so her pair is the one every other machine confirmed itself with
//! `murk trust`; **bob**, **carol** and **dave** are authorized by her (or
//! by another member where a row says so), so every machine that loads those
//! vaults holds their pairs on the authorizer's word.

use std::collections::BTreeMap;

use super::driver::{
    self, Confirm, PairRecord, Ran, Revoke, authorize_failing_rename, deleted_group_held,
};
use super::forge::{self, Build};
use super::json::Json;
use super::keys::{self, Member, SigningKey};
use super::oracles;
use super::vault4::{self, Aud, Vault4};
use super::world::{Merged, World};
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check, not_applicable};

/// The warning of a keyed load whose vault pairs the loading key with
/// another signing key (SPEC.md line 1133).
const WRONG_PAIR_WARNING: &str = "pairs your key with a signing key that is not yours";

type Files = BTreeMap<String, Vec<u8>>;

// ── Shared pieces ──

/// A recipient fingerprint as the trust records and the vault write it.
fn rfp(who: &Member) -> String {
    who.recipient_fp().to_string()
}

/// The pair `machine` records for `who`.
fn pair_for(machine: &Machine, who: &Member) -> Option<PairRecord> {
    driver::pq_records(machine)?.pair_of(&rfp(who)).cloned()
}

/// Whether `machine` confirmed `who`'s pair itself (no adder).
fn is_independent(machine: &Machine, who: &Member) -> bool {
    pair_for(machine, who).is_some_and(|r| r.independent)
}

/// What a refusal must leave alone: the working vault and the trust files.
struct Snapshot {
    vault: Vec<u8>,
    files: Files,
}

fn snapshot(machine: &Machine) -> Snapshot {
    Snapshot {
        vault: machine.vault(),
        files: driver::trust_files(machine),
    }
}

/// The three parts of a refusal (SPEC.md lines 1277 and 1308): the command
/// refused, the vault file is as it was, and the pin, the sidecar and
/// `<hash>.pq.json` are byte for byte unchanged.
fn refused(p: &mut Probe, what: &str, ran: &Ran, machine: &Machine, before: &Snapshot) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    p.target(
        machine.vault() == before.vault,
        format!("{what} leaves the vault file as it was"),
    );
    let moved = oracles::p9_unchanged(&before.files, &driver::trust_files(machine), what);
    p.target(
        moved.is_empty(),
        format!("{what} leaves the trust files byte for byte unchanged: {moved:?}"),
    );
}

/// As [`refused`], for a keyed merge: the merge did not come out clean, and
/// the working file is ours byte for byte (SPEC.md line 841, "A failed input").
fn merge_refused(p: &mut Probe, what: &str, merged: &Merged, machine: &Machine, before: &Snapshot) {
    p.note(format!("{what}: {}", merged.git.summary()));
    p.target(!merged.clean(), format!("{what} does not come out clean"));
    p.target(
        merged.file == before.vault,
        format!("{what} leaves the working vault as ours, byte for byte"),
    );
    let moved = oracles::p9_unchanged(&before.files, &driver::trust_files(machine), what);
    p.target(moved.is_empty(), format!("{what} writes no pin: {moved:?}"));
}

/// One above the file's `generation`: what a save made on top of it carries.
fn bump_generation(v: &mut Vault4) {
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
}

/// alice, bob, carol and dave. alice made `prod` with carol and stored
/// `STRIPE` in it; bob, outside `prod`, then saved a plain value; every
/// machine loaded the result. So each machine's trust records list `prod`'s
/// members, and bob, who is in no group, is a signer that counts on each.
fn prod_world() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol", "dave"])?;
    driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
    // `--yes`, with no terminal: these rows are about group changes, not
    // about how alice checked carol's pair, and so run on every platform.
    driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
        .need("alice adds carol to prod")?;
    driver::add(w.m("alice"), "STRIPE", "sk-prod", Some("prod"))
        .need("alice stores a prod value")?;
    w.commit_push("alice", "prod with carol")?;
    // Every machine accepts the group's creation from alice, a member,
    // before bob, outside it, saves: a machine that first saw `prod` in a
    // vault bob signed would refuse it as a group created by a non-member
    // (rule 7), which is not what these rows are about.
    for who in ["bob", "carol", "dave"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads alice's prod"))?;
    }
    driver::add(w.m("bob"), "PLAIN", "plain", None).need("bob, outside prod, saves a vault")?;
    w.commit_push("bob", "a plain value")?;
    for who in ["alice", "carol", "dave"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads bob's vault"))?;
    }
    Ok(w)
}

/// `circle revoke carol --delete-groups prod`.
fn delete_prod() -> Revoke {
    Revoke {
        delete_groups: vec!["prod".to_string()],
        allow_orphan: false,
    }
}

/// bob, who is trusted but not in `prod`, revokes carol and deletes `prod`
/// with the group's values (the emergency path of SPEC.md line 1084). The
/// vault stays on bob's machine, unpublished. Returns it for the controls.
fn outsider_deletes(w: &World) -> Result<Vault4, String> {
    driver::revoke(w.m("bob"), "carol", &delete_prod())
        .need("bob revokes carol and deletes prod")?;
    let v = w.vault("bob")?;
    if v.envelope(&Aud::Group("prod".into())).is_some() || v.revoked_at("STRIPE").is_none() {
        return Err("the revoke did not delete prod and mark STRIPE revoked_at".into());
    }
    if v.recipient_fps().contains(&rfp(&w.key("carol"))) {
        return Err("the revoke left carol a recipient".into());
    }
    Ok(v)
}

/// The names of the schema entries that carry a `revoked_at` marker, with the
/// markers removed: a member's own code forging them away.
fn strip_markers(v: &mut Vault4) -> Vec<String> {
    let marked: Vec<String> = v
        .json
        .get("schema")
        .map(|s| {
            s.entries()
                .iter()
                .filter(|(_, e)| e.get("revoked_at").is_some())
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    for name in &marked {
        if let Some(entry) = v.json.at_mut(&["schema", name.as_str()]) {
            entry.remove("revoked_at");
        }
    }
    marked
}

/// Set a `revoked_at` marker on the schema entry `name`.
fn mark_revoked(v: &mut Vault4, name: &str) {
    if v.json.get("schema").is_none() {
        v.json.set("schema", Json::obj());
    }
    let stamp = Json::str("2026-12-05T00:00:00Z");
    if let Some(entry) = v.json.at_mut(&["schema", name]) {
        entry.set("revoked_at", stamp);
    } else if let Some(schema) = v.json.get_mut("schema") {
        let mut entry = Json::obj();
        entry.set("description", Json::str(""));
        entry.set("revoked_at", stamp);
        schema.set(name, entry);
    }
}

/// A trusted non-member's own code deleting group `g` from `v`, with no
/// recipient change: the group leaves the meta, its envelope and its values
/// go, the schema entries of the values get `revoked_at` when `mark` is set,
/// and the file is numbered one above and signed by `by`. SPEC.md line 1181
/// refuses this vault though no member was revoked in it.
fn forge_deletion(v: &mut Vault4, by: &Member, g: &str, mark: bool) -> Result<Vec<String>, String> {
    forge::edit_meta(v, by, |meta| {
        if let Some(groups) = meta
            .get_mut("groups")
            .and_then(serde_json::Value::as_object_mut)
        {
            groups.remove(g);
        }
    })?;
    if let Some(groups) = v.json.at_mut(&["envelopes", "groups"]) {
        groups.remove(g);
    }
    let held: Vec<String> = v
        .json
        .get("secrets")
        .map(|s| {
            s.entries()
                .iter()
                .filter(|(_, e)| e.at(&["grouped", g]).is_some())
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    for name in &held {
        let empty = match v.json.at_mut(&["secrets", name.as_str()]) {
            Some(entry) => {
                if let Some(grouped) = entry.get_mut("grouped") {
                    grouped.remove(g);
                }
                if entry
                    .get("grouped")
                    .is_some_and(|gr| gr.entries().is_empty())
                {
                    entry.remove("grouped");
                }
                entry.get("grouped").is_none()
                    && entry.get("scoped").is_none()
                    && entry
                        .get("shared")
                        .and_then(Json::as_str)
                        .is_none_or(str::is_empty)
            }
            None => false,
        };
        if empty && let Some(secrets) = v.json.get_mut("secrets") {
            secrets.remove(name);
        }
    }
    if mark {
        for name in &held {
            mark_revoked(v, name);
        }
    }
    bump_generation(v);
    v.sign(by);
    Ok(held)
}

/// A trusted non-member's own code creating group `g` with themselves as its
/// only member: the meta, a fresh envelope wrapped to them alone, and the
/// file numbered one above and signed by `by`.
fn forge_group(v: &mut Vault4, by: &Member, g: &str) -> Result<(), String> {
    let id = v.vault_id().ok_or("the vault has no id")?;
    let key: [u8; 32] = rand::random();
    let epoch: [u8; 16] = rand::random();
    let wrap = vault4::wrap(
        &[by.recipient()],
        &id,
        &Aud::Group(g.to_string()),
        &epoch,
        &key,
    );
    let mut envelope = Json::obj();
    envelope.set("epoch", Json::str(vault4::to_hex(&epoch)));
    envelope.set("wrap", Json::str(vault4::b64(&wrap)));
    let envelopes = v
        .json
        .get_mut("envelopes")
        .ok_or("the vault has no envelopes")?;
    if envelopes.get("groups").is_none() {
        envelopes.set("groups", Json::obj());
    }
    envelopes
        .get_mut("groups")
        .ok_or("the envelopes have no groups")?
        .set(g, envelope);
    let member = rfp(by);
    forge::edit_meta(v, by, |meta| {
        if let Some(obj) = meta.as_object_mut() {
            let groups = obj.entry("groups").or_insert_with(|| serde_json::json!({}));
            if let Some(groups) = groups.as_object_mut() {
                groups.insert(g.to_string(), serde_json::json!([member]));
            }
        }
    })?;
    bump_generation(v);
    v.sign(by);
    Ok(())
}

/// The judgement every arm of `PQ-T-group-deleted` that publishes a
/// deletion by a non-member asks of alice's and dave's machines, which hold
/// the vault in their working tree and have loaded `prod` before. `earlier`
/// is the revision both accepted at their mark, when git still holds it:
/// `murk diff` compares against it, and `murk trust` lists the group's values
/// from it. `history` says whether git holds that revision, `marked`
/// whether the deleting vault carries its `revoked_at` markers.
fn judge_deletion(p: &mut Probe, w: &World, earlier: Option<&str>, history: bool, marked: bool) {
    let before: Vec<(&str, Snapshot)> = ["alice", "dave"]
        .into_iter()
        .map(|who| (who, snapshot(w.m(who))))
        .collect();
    p.reached();
    for (who, snap) in &before {
        let m = w.m(who);
        let ran = driver::load(m);
        refused(
            p,
            &format!("{who}'s load of a deletion by a non-member"),
            &ran,
            m,
            snap,
        );
        p.target(
            ran.says("prod") && ran.says("murk trust"),
            format!("{who}'s refusal names the group and the way out, `murk trust`"),
        );
    }
    if let Some(rev) = earlier {
        // The header view of the revision at the mark, which lists carol,
        // refuses with no accepted vault to show it against, and names who
        // deleted prod: by recipient fingerprint, as alice holds bob's pair
        // unverified.
        let ran = driver::diff(w.m("alice"), rev);
        let bob_fp = rfp(&w.key("bob"));
        p.target(
            ran.refused()
                && ran.says(&format!("group prod was deleted by recipient {bob_fp}"))
                && !ran.says(UNCHECKED_VALUE),
            format!(
                "`murk diff` names the deleter, bob, by fingerprint, and shows no value: {}",
                ran.summary()
            ),
        );
    }
    for (who, _) in &before {
        let m = w.m(who);
        let trust = driver::trust(m);
        p.note(format!("{who}: murk trust: {}", trust.summary()));
        p.target(
            trust.ok,
            format!("{who} accepts the deletion with `murk trust`"),
        );
        // Each part of the review is read from its own line, so that the
        // signer heading or another line cannot stand in for it.
        p.target(
            review_line(&trust, "group prod is deleted by bob (").is_some(),
            format!("{who}'s `murk trust` shows the deleted group and its deleter, bob"),
        );
        // Without the revision at the mark nothing on this machine keeps a
        // removed member's name (the trust file holds fingerprints, and the
        // deleting vault drops the name), so the member is shown by its
        // recipient fingerprint there.
        let carol_fp = rfp(&w.key("carol"));
        p.target(
            review_line(&trust, "revoked from it:").is_some_and(|l| {
                l.contains(&format!("carol ({carol_fp})")) || (!history && l.contains(&carol_fp))
            }),
            format!("{who}'s `murk trust` shows the revoked member, carol"),
        );
        let marks = match (history, marked) {
            // PLAIN is a shared value the revoke of carol marked: it is
            // shown once, outside the group, never as prod's.
            (true, true) => {
                review_line(
                    &trust,
                    "entries of group prod the deletion marked revoked_at:",
                )
                .is_some_and(|l| l.contains("STRIPE") && !l.contains("PLAIN"))
                    && review_line(&trust, "entries outside the deleted groups newly marked")
                        .is_some_and(|l| l.contains("PLAIN") && !l.contains("STRIPE"))
            }
            (true, false) => review_line(
                &trust,
                "the deletion marks no entry of group prod revoked_at",
            )
            .is_some(),
            (false, _) => {
                review_line(&trust, "which entries were group prod's is not known").is_some()
                    && review_line(&trust, "entries marked revoked_at in this vault")
                        .is_some_and(|l| l.contains("STRIPE") == marked)
            }
        };
        p.target(
            marks,
            format!("{who}'s `murk trust` shows the entries the deletion marked revoked_at, as far as it can tell"),
        );
        p.target(
            if history {
                review_line(&trust, "its values in the revision accepted at the mark")
                    .is_some_and(|l| l.contains("STRIPE"))
            } else {
                review_line(&trust, "no earlier list of the group's values is available").is_some()
            },
            format!(
                "{who}'s `murk trust` lists the group's earlier values, or says no earlier list is available"
            ),
        );
        p.target(
            driver::load(m).ok,
            format!("{who} loads the deletion after `murk trust`"),
        );
        p.target(
            deleted_group_held(m, "prod"),
            format!("{who}'s trust records hold prod in deleted_groups"),
        );
    }
}

/// A value of `prod` that no refusal of the deletion may show.
const UNCHECKED_VALUE: &str = "sk-prod";

/// The line of `ran`'s output that contains `text`, trimmed.
fn review_line<'a>(ran: &'a Ran, text: &str) -> Option<&'a str> {
    ran.stderr
        .lines()
        .chain(ran.stdout.lines())
        .map(str::trim)
        .find(|l| l.contains(text))
}

// ── PQ-T-group-deleted (SPEC.md line 1294) ──

/// SPEC.md line 1294, **Group deleted by a non-member**: "A vault signed by
/// a trusted non-member of `G` that deletes `G` while revoking one of its
/// members, while another member of `G` is a recipient, is refused on another
/// machine with trust records … After `murk trust`, which shows the deleted
/// group, the deleter and the marked entries, and the group's earlier values
/// when git holds the revision at the mark, it loads, and `deleted_groups`
/// holds `G`. `murk diff` names the deleter." Rule 9 (line 1181) adds that
/// `murk trust` also shows the revoked member.
///
/// alice made `prod` with carol. bob, trusted and outside `prod`, runs
/// `circle revoke carol --delete-groups prod`. alice (a member who stays) and
/// dave (who is outside `prod`) have loaded `prod` and refuse bob's vault;
/// git holds the revision both accepted, and the `revoked_at` markers are
/// there. The decisive step is that load.
///
/// Mutant: skip the group-membership check on a deleted group when the load
/// judges a vault against the groups its pin holds.
#[test]
fn row_pq_t_group_deleted_load() {
    check("PQ-T-group-deleted:load", |p| {
        let w = prod_world()?;
        let earlier = w.head("alice")?;
        outsider_deletes(&w)?;
        w.commit_push("bob", "bob revokes carol and deletes prod")?;
        for who in ["alice", "dave"] {
            w.pull(who)?;
        }
        judge_deletion(p, &w, Some(&earlier), true, true);
        Ok(())
    });
}

/// SPEC.md, The header diff, and Group deleted by a non-member, "`murk diff`
/// names the deleter": by name only where this machine holds the deleter's
/// pair verified. alice compares bob's pair at a terminal before bob, outside
/// `prod`, deletes it; dave never does. Each runs `murk diff` against the
/// revision at the mark: the header view refuses (the vault at the path is
/// not one either accepts) and names who deleted prod, on alice's machine as
/// bob, on dave's by bob's recipient fingerprint only.
///
/// Mutant: the refusal never names the deleter by name.
#[test]
fn row_pq_t_group_deleted_diff_verified() {
    check("PQ-T-group-deleted:diff-verified", |p| {
        let w = prod_world()?;
        driver::trust_interactive(w.m("alice"), true)
            .need("alice verifies bob's pair at a terminal")?;
        p.require(
            driver::pq_records(w.m("alice"))
                .and_then(|r| r.pair_of(&rfp(&w.key("bob"))).map(|x| x.verified))
                == Some(true),
            "alice's trust file holds bob's pair verified",
        )?;
        let earlier = w.head("alice")?;
        outsider_deletes(&w)?;
        w.commit_push("bob", "bob revokes carol and deletes prod")?;
        for who in ["alice", "dave"] {
            w.pull(who)?;
        }
        let bob_fp = rfp(&w.key("bob"));
        p.reached();
        let named = driver::diff(w.m("alice"), &earlier);
        p.target(
            named.refused()
                && named.says(&format!(
                    "group prod was deleted by bob (recipient {bob_fp}"
                ))
                && !named.says(UNCHECKED_VALUE),
            format!(
                "on alice's machine, which verified bob's pair, `murk diff` names bob: {}",
                named.summary()
            ),
        );
        let unnamed = driver::diff(w.m("dave"), &earlier);
        p.target(
            unnamed.refused()
                && unnamed.says(&format!("group prod was deleted by recipient {bob_fp}"))
                && !unnamed.says("deleted by bob"),
            format!(
                "on dave's machine, which never verified bob's pair, `murk diff` names him by fingerprint only: {}",
                unnamed.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, The header diff: the deleter is the signer of the revision that
/// deleted the group, never a later saver. alice verifies bob's pair at a
/// terminal; bob, outside `prod`, deletes it; dave accepts the deletion with
/// `murk trust` at a terminal and saves a shared value on top of it. alice's
/// `murk diff` against the revision at the mark refuses (she accepts neither
/// vault) and names bob, by name, and never dave.
///
/// Mutant: the refusal names the signer of the vault at the path.
#[test]
fn row_pq_t_group_deleted_diff_later_save() {
    check("PQ-T-group-deleted:diff-later-save", |p| {
        let w = prod_world()?;
        driver::trust_interactive(w.m("alice"), true)
            .need("alice verifies bob's pair at a terminal")?;
        let earlier = w.head("alice")?;
        outsider_deletes(&w)?;
        w.commit_push("bob", "bob revokes carol and deletes prod")?;
        w.pull("dave")?;
        driver::trust_interactive(w.m("dave"), false).need("dave accepts bob's deletion")?;
        driver::add(w.m("dave"), "OTHER", "later", None).need("dave saves on top of it")?;
        w.commit_push("dave", "dave saves")?;
        w.pull("alice")?;
        let bob_fp = rfp(&w.key("bob"));
        let dave_fp = rfp(&w.key("dave"));
        p.reached();
        let ran = driver::diff(w.m("alice"), &earlier);
        p.target(
            ran.refused()
                && ran.says(&format!("group prod was deleted by bob (recipient {bob_fp}"))
                && !ran.says(&format!("deleted by recipient {dave_fp}"))
                && !ran.says("deleted by dave")
                && !ran.says(UNCHECKED_VALUE),
            format!(
                "alice's `murk diff` names bob, who deleted prod, and not dave, who saved later: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, The header diff: a revision names its deleter only on a
/// signature this machine can tie to the signer. alice verifies bob's pair
/// at a terminal; bob deletes prod, and the revision is then re-signed as
/// bob under a signing key planted as bob's entry, which contradicts the
/// pair alice verified for him. alice's `murk diff` against the revision at
/// the mark refuses and names no deleter, saying why; it never names bob,
/// by name or by recipient.
///
/// Mutant: the claimed signer is named whatever pair this machine verified.
#[test]
fn row_pq_t_group_deleted_diff_forged_signer() {
    check("PQ-T-group-deleted:diff-forged-signer", |p| {
        let w = prod_world()?;
        driver::trust_interactive(w.m("alice"), true)
            .need("alice verifies bob's pair at a terminal")?;
        let earlier = w.head("alice")?;
        outsider_deletes(&w)?;
        let bob = w.key("bob");
        let rogue = SigningKey::rogue("planted-bob");
        let mut f = w.vault("bob")?;
        f.set_binding(&bob.recipient_fp(), &rogue.verifying_key());
        forge::sign_as(&mut f, &bob.recipient_fp(), &rogue);
        w.put("bob", &f.bytes())?;
        w.commit_push("bob", "prod deleted, signed under a planted key")?;
        w.pull("alice")?;
        let bob_fp = rfp(&bob);
        p.reached();
        let ran = driver::diff(w.m("alice"), &earlier);
        p.target(
            ran.refused()
                && ran.says("group prod was deleted by a revision whose signing key contradicts the pair this machine verified")
                && ran.says("no deleter is named")
                && !ran.says(&format!("deleted by recipient {bob_fp}"))
                && !ran.says("deleted by bob")
                && !ran.says(UNCHECKED_VALUE),
            format!(
                "alice's `murk diff` names no deleter for a revision whose key contradicts bob's verified pair: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 1294, "… and with the `revoked_at` markers present and
/// missing", and line 1181: "an exception conditioned on `revoked_at` cannot
/// be checked". Same scenario as `PQ-T-group-deleted:load`, but bob's own code
/// forges the markers away and re-signs, so the vault deletes `prod` and
/// marks nothing. Both machines still refuse it. `murk trust` then lists
/// `STRIPE` only from the earlier revision git holds, so the listing is
/// what the row checks for the value.
///
/// Mutant: make the refusal conditional on a `revoked_at` marker on the
/// deleted group's schema entries.
#[test]
fn row_pq_t_group_deleted_markers_missing() {
    check("PQ-T-group-deleted:markers-missing", |p| {
        let w = prod_world()?;
        let earlier = w.head("alice")?;
        let mut v = outsider_deletes(&w)?;
        let stripped = strip_markers(&mut v);
        p.require(
            !stripped.is_empty(),
            "the revoke marked the deleted values, so there is something to forge away",
        )?;
        v.sign(&w.key("bob"));
        p.require(
            v.signature_verifies(),
            "bob's re-signed file verifies under his own entry",
        )?;
        p.require(
            v.revoked_at("STRIPE").is_none(),
            "the forged file carries no marker",
        )?;
        w.publish("bob", &v.bytes(), "bob deletes prod, markers removed")?;
        for who in ["alice", "dave"] {
            w.pull(who)?;
        }
        judge_deletion(p, &w, Some(&earlier), true, false);
        Ok(())
    });
}

/// SPEC.md line 1294, "… with and without an earlier vault file in git", and
/// line 1181: "Otherwise it says that no earlier list of the group's values is
/// available." bob publishes the deletion as the root of a new history
/// (an orphan commit forced onto `main`), and alice's and dave's clones are
/// reset to it and their old objects pruned, so git no longer holds the
/// revision they accepted at the mark. Both still refuse the vault, because
/// the refusal rests on their pins, not on git, and `murk trust` says no
/// earlier list is available.
///
/// Mutant: let the refusal of a deletion depend on finding the mark's
/// revision in git history.
#[test]
fn row_pq_t_group_deleted_no_history() {
    check("PQ-T-group-deleted:no-history", |p| {
        let w = prod_world()?;
        let earlier = w.head("alice")?;
        outsider_deletes(&w)?;
        w.git("bob", &["checkout", "-q", "--orphan", "flat"])?;
        w.git("bob", &["add", "-A", "."])?;
        w.git(
            "bob",
            &[
                "commit",
                "-q",
                "-m",
                "the deletion, on a history of its own",
            ],
        )?;
        w.git("bob", &["push", "-q", "-f", "origin", "flat:main"])?;
        for who in ["alice", "dave"] {
            w.fetch(who)?;
            w.reset_to(who, "origin/main")?;
            let m = w.m(who);
            let _ = m.git(&["update-ref", "-d", "ORIG_HEAD"]);
            w.git(who, &["reflog", "expire", "--expire=now", "--all"])?;
            w.git(who, &["gc", "-q", "--prune=now"])?;
            let held = m.git(&["cat-file", "-e", &format!("{earlier}^{{commit}}")]);
            p.require(
                !held.status.success(),
                format!("{who}'s repository no longer holds the revision it accepted"),
            )?;
        }
        judge_deletion(p, &w, None, false, true);
        Ok(())
    });
}

/// SPEC.md rule 9 (line 1389): "`murk trust` accepts such a vault after
/// showing the deleted group, who deleted it, the revoked member, and the
/// schema entries the deletion marked". The review must show every deletion
/// a load refuses, judged by the same record (G2): here `prod` is in the
/// recorded groups and not in branch `b`'s mark. alice gives `b` a mark with
/// her own save, then makes `prod` with carol on `main`; bob, outside `prod`,
/// saves on `b`, which never held it. alice's load of `b` is refused as a
/// deletion of `prod` (the control: what G2 gives today, whatever the
/// decision on that); the decisive step is her `murk trust`, which must
/// show the deletion of `prod` by bob before it accepts.
///
/// Mutant: the review takes the branch's whole mark (else the recorded
/// groups) as its baseline, as a load does not.
#[test]
fn row_pq_t_group_deleted_branch_mark() {
    check("PQ-T-group-deleted:branch-mark", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        driver::add(w.m("bob"), "PLAIN0", "p", None).need("bob saves")?;
        w.commit_push("bob", "p0")?;
        for who in ["alice", "carol"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads bob's vault"))?;
        }
        w.branch("bob", "b")?;
        driver::add(w.m("bob"), "ON_B", "b1", None).need("bob saves on b")?;
        w.commit_push("bob", "on b")?;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "-B", "b", "origin/b"])?;
        driver::load(w.m("alice")).need("alice loads b")?;
        driver::add(w.m("alice"), "ALICE_B", "ab", None).need("alice saves on b")?;
        w.commit_push("alice", "alice on b")?;
        w.git("alice", &["checkout", "-q", "main"])?;
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "STRIPE", "sk", Some("prod"))
            .need("alice stores a prod value")?;
        w.commit_push("alice", "prod")?;
        w.pull("bob")?;
        driver::add(w.m("bob"), "ON_B2", "b2", None).need("bob saves on b again")?;
        w.commit_push("bob", "on b 2")?;
        w.git("alice", &["checkout", "-q", "b"])?;
        w.pull("alice")?;
        let refused = driver::load(w.m("alice"));
        p.note(format!("alice's load of b: {}", refused.summary()));
        p.require(
            refused.refused() && refused.says("group prod"),
            "control: alice's load of bob's save on b is refused for group prod",
        )?;

        p.reached();
        let trust = driver::trust(w.m("alice"));
        p.note(format!("alice: murk trust: {}", trust.summary()));
        p.target(
            trust.says("group prod is deleted by bob"),
            "alice's `murk trust` shows the deletion of prod and its deleter, bob",
        );
        p.target(trust.ok, "alice's `murk trust` accepts it");
        p.target(
            driver::load(w.m("alice")).ok,
            "alice loads b after `murk trust`",
        );
        Ok(())
    });
}

/// SPEC.md rule 9 (line 1389): `murk trust` shows "the schema entries the
/// deletion marked" for each deleted group, not every mark the vault gained.
/// alice makes `prod` (PAYMENT) and `reporting` (REPORT), both with carol,
/// and a shared SHARED; bob, trusted and outside both, saves a shared PLAIN,
/// and alice loads it. bob revokes carol deleting both groups, which
/// marks PAYMENT, REPORT, SHARED and PLAIN. alice's load is refused (the
/// control); the decisive step is her `murk trust`: under `prod` only
/// PAYMENT, under `reporting` only REPORT, and the shared values once, apart
/// from both groups.
///
/// Mutant: list every mark new since the revision at the mark under each
/// deleted group, as if it were that group's.
#[test]
fn row_pq_t_group_deleted_two_groups() {
    check("PQ-T-group-deleted:two-groups", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        for (g, value) in [("prod", "PAYMENT"), ("reporting", "REPORT")] {
            driver::group_create(w.m("alice"), g).need(&format!("alice creates {g}"))?;
            driver::group_add(w.m("alice"), g, "carol", &Confirm::Yes)
                .need(&format!("alice adds carol to {g}"))?;
            driver::add(w.m("alice"), value, "v", Some(g))
                .need(&format!("alice stores {value} in {g}"))?;
        }
        driver::add(w.m("alice"), "SHARED", "s", None).need("alice stores a shared value")?;
        w.commit_push("alice", "two groups and a shared value")?;
        for who in ["bob", "carol"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads alice's groups"))?;
        }
        driver::add(w.m("bob"), "PLAIN", "p", None).need("bob, outside both, saves")?;
        w.commit_push("bob", "a plain value")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads bob's vault")?;
        let deleting = Revoke {
            delete_groups: vec!["prod".to_string(), "reporting".to_string()],
            allow_orphan: false,
        };
        driver::revoke(w.m("bob"), "carol", &deleting)
            .need("bob revokes carol and deletes prod and reporting")?;
        w.commit_push("bob", "bob deletes both groups")?;
        w.pull("alice")?;
        let refused = driver::load(w.m("alice"));
        p.require(
            refused.refused(),
            format!(
                "control: alice's load of the deletion is refused: {}",
                refused.summary()
            ),
        )?;

        p.reached();
        let trust = driver::trust(w.m("alice"));
        p.note(format!("alice: murk trust: {}", trust.summary()));
        p.target(trust.ok, "alice's `murk trust` accepts the deletion");
        for (g, own, other) in [
            ("prod", "PAYMENT", "REPORT"),
            ("reporting", "REPORT", "PAYMENT"),
        ] {
            p.target(
                review_line(&trust, &format!("group {g} is deleted by bob (")).is_some(),
                format!("the review shows the deletion of {g} by bob"),
            );
            p.target(
                review_line(
                    &trust,
                    &format!("entries of group {g} the deletion marked revoked_at:"),
                )
                .is_some_and(|l| {
                    l.contains(own) && [other, "SHARED", "PLAIN"].iter().all(|x| !l.contains(x))
                }),
                format!("under {g} the review lists {own} alone as marked"),
            );
        }
        let wide: Vec<&str> = trust
            .stderr
            .lines()
            .filter(|l| l.contains("entries outside the deleted groups newly marked"))
            .collect();
        p.target(
            wide.len() == 1
                && ["SHARED", "PLAIN"].iter().all(|x| wide[0].contains(x))
                && ["PAYMENT", "REPORT"].iter().all(|x| !wide[0].contains(x)),
            format!("the shared values' marks are shown once, apart from both groups: {wide:?}"),
        );
        Ok(())
    });
}

/// SPEC.md line 1294, "… and in a keyed merge (ours and theirs swapped), with
/// … the `revoked_at` markers present and missing", and rule 9 (line 1181):
/// "and so is a keyed merge whose result deletes it, unless a member of the
/// group as recorded here made the deletion".
///
/// alice made `prod` with carol, so the common ancestor X (bob's later plain
/// vault) holds `prod`. On branches from X, bob's own code deletes
/// `prod` (once with markers, once without; it revokes nobody, so no
/// recipient conflict can refuse the merge first). alice keeps a private
/// value on `main`. The controls are merges of a plain value by bob, in both
/// directions, which come out clean. Then alice merges each deletion as
/// theirs, and checks it out as ours and merges `main` into it. Each merge
/// is refused with the working file left as ours.
///
/// Mutant: the keyed merge judges no group change (neither the sides nor
/// the result against the records).
#[test]
fn row_pq_t_group_deleted_merge() {
    check("PQ-T-group-deleted:merge", |p| {
        let w = prod_world()?;
        let bob_key = w.key("bob");
        w.branch("bob", "ctl")?;
        driver::add(w.m("bob"), "CTL", "ctl", None).need("bob adds a plain value on ctl")?;
        w.commit_push("bob", "ctl: a plain value")?;
        for (branch, mark) in [("del", true), ("bare", false)] {
            w.checkout("bob", "main")?;
            w.branch("bob", branch)?;
            let mut v = w.vault("bob")?;
            let held = forge_deletion(&mut v, &bob_key, "prod", mark)?;
            p.require(
                held == ["STRIPE"],
                "bob's file deletes prod and its one value",
            )?;
            p.require(
                v.signature_verifies(),
                "bob's forged file verifies under his own entry",
            )?;
            w.publish("bob", &v.bytes(), &format!("{branch}: bob deletes prod"))?;
        }
        let alice = w.m("alice");
        driver::add(alice, "MINE", "mine", Some("me")).need("alice keeps a private value")?;
        w.commit("alice", "alice's private value")?;
        w.fetch("alice")?;
        let ours = w.head("alice")?;
        let control = w.merge("alice", "origin/ctl");
        p.require(
            control.clean(),
            format!(
                "control: ours holds a private value and theirs a plain one, a clean merge: {}",
                control.git.summary()
            ),
        )?;
        w.reset_to("alice", &ours)?;
        w.git(
            "alice",
            &["checkout", "-q", "-B", "alice-ctl", "origin/ctl"],
        )?;
        let swapped_control = w.merge("alice", "main");
        p.require(
            swapped_control.clean(),
            format!(
                "control: the same merge with ours and theirs swapped is clean: {}",
                swapped_control.git.summary()
            ),
        )?;
        w.reset_to("alice", "origin/ctl")?;
        w.checkout("alice", "main")?;

        p.reached();
        for (branch, label) in [("del", "markers present"), ("bare", "markers missing")] {
            let theirs = format!("origin/{branch}");
            let before = snapshot(alice);
            let merged = w.merge("alice", &theirs);
            merge_refused(
                p,
                &format!("alice's merge of bob's deletion as theirs ({label})"),
                &merged,
                alice,
                &before,
            );
            p.target(
                merged.git.says("prod"),
                format!("the refusal of the {label} deletion as theirs names prod"),
            );
            w.reset_to("alice", &ours)?;

            w.git(
                "alice",
                &["checkout", "-q", "-B", &format!("alice-{branch}"), &theirs],
            )?;
            let before = snapshot(alice);
            let merged = w.merge("alice", "main");
            merge_refused(
                p,
                &format!("alice's merge with bob's deletion as ours ({label})"),
                &merged,
                alice,
                &before,
            );
            p.target(
                merged.git.says("prod"),
                format!("the refusal of the {label} deletion as ours names prod"),
            );
            w.reset_to("alice", &theirs)?;
            w.checkout("alice", "main")?;
        }
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault: "a vault in which a non-member
/// of a group deletes it, while a member of the group is still a recipient,
/// is refused, and so is a keyed merge whose result deletes it, unless a
/// member of the group as recorded here made the deletion", with the
/// deletion made by murk itself:
/// `circle revoke carol --delete-groups prod` run by bob, who is trusted
/// and outside `prod`, on a branch `emerg`. alice, a member of `prod`, saves
/// a plain value on `main`. The control is a merge of bob's plain branch,
/// clean in both directions. Then alice merges `emerg` as theirs, and checks
/// `emerg` out and merges `main` into it: each merge is refused, the working
/// file stays ours and no trust file changes.
///
/// Mutant: the keyed merge judges no group change (neither the sides nor
/// the result against the records).
#[test]
fn row_pq_t_group_deleted_merge_revoke() {
    check("PQ-T-group-deleted:merge-revoke", |p| {
        let w = prod_world()?;
        w.branch("bob", "ctl")?;
        driver::add(w.m("bob"), "CTL", "ctl", None).need("bob adds a plain value on ctl")?;
        w.commit_push("bob", "ctl: a plain value")?;
        w.checkout("bob", "main")?;
        w.branch("bob", "emerg")?;
        outsider_deletes(&w)?;
        w.commit_push("bob", "emerg: bob revokes carol and deletes prod")?;
        let alice = w.m("alice");
        driver::add(alice, "MAIN", "main", None).need("alice saves a plain value on main")?;
        w.commit("alice", "alice's plain value")?;
        w.fetch("alice")?;
        let ours = w.head("alice")?;
        let control = w.merge("alice", "origin/ctl");
        p.require(
            control.clean(),
            format!(
                "control: a plain change by bob merges clean: {}",
                control.git.summary()
            ),
        )?;
        w.reset_to("alice", &ours)?;
        w.git(
            "alice",
            &["checkout", "-q", "-B", "alice-ctl", "origin/ctl"],
        )?;
        let swapped = w.merge("alice", "main");
        p.require(
            swapped.clean(),
            format!(
                "control: the same merge with ours and theirs swapped is clean: {}",
                swapped.git.summary()
            ),
        )?;
        w.reset_to("alice", "origin/ctl")?;
        w.checkout("alice", "main")?;
        p.require(
            driver::load(alice).ok,
            "control: alice's own vault on main loads after the merges were undone",
        )?;

        p.reached();
        let before = snapshot(alice);
        let merged = w.merge("alice", "origin/emerg");
        merge_refused(
            p,
            "alice's merge of bob's revoke as theirs",
            &merged,
            alice,
            &before,
        );
        p.target(
            merged.git.says("prod"),
            "the refusal of the deletion as theirs names prod",
        );
        w.reset_to("alice", &ours)?;
        w.git(
            "alice",
            &["checkout", "-q", "-B", "alice-emerg", "origin/emerg"],
        )?;
        let before = snapshot(alice);
        let merged = w.merge("alice", "main");
        merge_refused(
            p,
            "alice's merge with bob's revoke as ours",
            &merged,
            alice,
            &before,
        );
        p.target(
            merged.git.says("prod"),
            "the refusal of the deletion as ours names prod",
        );
        Ok(())
    });
}

/// SPEC.md rule 10 at group level: "a keyed merge judges its result's
/// groups against this machine's records", and rule 7 under Trust: "A change to a group's membership must be signed
/// by a member of that group". alice made `prod` and stores a new `prod`
/// value on `main`. xavier, a trusted member of the vault outside `prod`,
/// publishes a revision that adds him to `prod` under a fresh key. The
/// control is the same revision signed by alice, a member of `prod`: it
/// merges clean. Then alice merges xavier's revision, as theirs and as ours:
/// each merge is refused with ours written back as it was, so xavier never
/// gets the key to `prod`'s values, and no trust file changes.
///
/// Mutant: the keyed merge judges no group change (neither the sides nor
/// the result against the records).
#[test]
fn row_pq_t_group_join_merge_authority() {
    check("PQ-T-group-join:merge-authority", |p| {
        let w = World::team(&["alice", "xavier"])?;
        let (a, x) = (w.key("alice"), w.key("xavier"));
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::add(alice, "STRIPE", "sk-1", Some("prod")).need("alice stores a prod value")?;
        w.commit_push("alice", "prod")?;
        let base = w.vault("alice")?;
        driver::add(alice, "NEW", "n-1", Some("prod")).need("alice stores a second prod value")?;
        let ours = w.vault("alice")?;
        let joined = |signer: &Member| -> Result<Vault4, String> {
            let mut b = Build::new(&[a.clone(), x.clone()]).group("prod", &[a.clone(), x.clone()]);
            b.vault_id = base.vault_id().ok_or("the vault has no id")?;
            b.generation = base.generation() + 1;
            Ok(b.file(signer))
        };
        let (control, _) = driver::merge_driver(
            alice,
            &base.bytes(),
            &ours.bytes(),
            &joined(&a)?.bytes(),
            &[],
        )?;
        p.require(
            control.ok,
            format!(
                "control: the same join signed by alice, a member of prod, merges clean: {}",
                control.summary()
            ),
        )?;
        let theirs = joined(&x)?;

        p.reached();
        for (label, o, t) in [("as theirs", &ours, &theirs), ("as ours", &theirs, &ours)] {
            let before = driver::trust_files(alice);
            let (ran, merged) =
                driver::merge_driver(alice, &base.bytes(), &o.bytes(), &t.bytes(), &[])?;
            p.note(format!("xavier's join {label}: {}", ran.summary()));
            p.target(
                ran.refused(),
                format!("alice's merge of xavier's join {label} is refused"),
            );
            p.target(
                ran.says("prod"),
                format!("the refusal of xavier's join {label} names prod"),
            );
            p.target(
                merged == o.bytes(),
                format!("the merge of xavier's join {label} leaves ours as it was"),
            );
            let moved = oracles::p9_unchanged(&before, &driver::trust_files(alice), "the merge");
            p.target(
                moved.is_empty(),
                format!("the merge of xavier's join {label} changes no trust file: {moved:?}"),
            );
        }
        Ok(())
    });
}

/// SPEC.md, Merge, What must hold: "A merge writes no pin", and Keyed
/// merge, Publication: "The next load records the result as any load does."
/// alice and bob each save a plain value, bob on a branch `side`. alice runs
/// `git merge --no-commit side`: the keyed merge driver writes a merged vault
/// that removes nobody, and changes no trust file. Then `git merge --abort`
/// puts her own vault back, and it still loads: the merge recorded no mark it
/// would read as rolled back. The control: the same merge committed loads,
/// and that load records the merged vault.
///
/// Mutant: let the keyed merge record its result's marks.
#[test]
fn row_pq_t_merge_records_no_marks() {
    check("PQ-T-merge:records-no-marks", |p| {
        let w = World::team(&["alice", "bob"])?;
        w.branch("bob", "side")?;
        driver::add(w.m("bob"), "SIDE", "side", None).need("bob saves on side")?;
        w.commit_push("bob", "side: a plain value")?;
        let alice = w.m("alice");
        driver::add(alice, "MAIN", "main", None).need("alice saves on main")?;
        w.commit("alice", "main: a plain value")?;
        w.fetch("alice")?;
        let ours = alice.vault();
        p.require(driver::load(alice).ok, "control: alice's own vault loads")?;
        let before = driver::trust_files(alice);

        p.reached();
        let out = alice.git(&["merge", "--no-commit", "--no-ff", "origin/side"]);
        p.note(format!(
            "git merge --no-commit: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
        p.target(
            out.status.success() && alice.vault() != ours,
            "the keyed merge of side writes a merged vault",
        );
        let moved = oracles::p9_unchanged(&before, &driver::trust_files(alice), "the merge");
        p.target(
            moved.is_empty(),
            format!("the merge, which removes nobody, changes no trust file: {moved:?}"),
        );
        w.git("alice", &["merge", "--abort"])?;
        p.require(alice.vault() == ours, "git merge --abort puts ours back")?;
        let load = driver::load(alice);
        p.note(format!("the load after the abort: {}", load.summary()));
        p.target(
            load.ok,
            "after `git merge --abort`, alice's own vault loads",
        );

        let merged = w.merge("alice", "origin/side");
        p.require(
            merged.clean(),
            "control: the same merge, committed, is clean",
        )?;
        let before = driver::trust_files(alice);
        p.target(driver::load(alice).ok, "the committed merge loads");
        p.target(
            driver::trust_files(alice) != before,
            "the load of the committed merge records it",
        );
        Ok(())
    });
}

/// SPEC.md line 1294, "A deletion by a member of `G` loads without `murk
/// trust`". alice, a member of `prod`, runs the same command bob ran in
/// `PQ-T-group-deleted:load`: `circle revoke carol --delete-groups prod`. bob
/// and dave, who never ran `murk trust` on it, load the vault, and their trust
/// records hold `prod` in `deleted_groups`.
///
/// Mutant: refuse every `--delete-groups` revoke on a machine with trust
/// records, whoever signed it.
#[test]
fn row_pq_t_group_deleted_member() {
    check("PQ-T-group-deleted:member", |p| {
        let w = prod_world()?;
        driver::revoke(w.m("alice"), "carol", &delete_prod())
            .need("alice revokes carol and deletes prod")?;
        let v = w.vault("alice")?;
        p.require(
            v.envelope(&Aud::Group("prod".into())).is_none(),
            "the revoke deleted prod",
        )?;
        w.commit_push("alice", "alice revokes carol and deletes prod")?;
        for who in ["bob", "dave"] {
            w.pull(who)?;
        }
        p.reached();
        for who in ["bob", "dave"] {
            let m = w.m(who);
            let ran = driver::load(m);
            p.note(format!("{who}: {}", ran.summary()));
            p.target(
                ran.ok,
                format!("{who} loads a deletion by a member of prod without murk trust"),
            );
            p.target(
                deleted_group_held(m, "prod"),
                format!("{who}'s trust records hold prod in deleted_groups"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1294, "… and so does an `--allow-orphan` revoke whose group
/// had no other member who is a recipient", and line 1085: other machines
/// accept that deletion without review. carol made `solo` and is its only
/// member; alice, outside it, revokes her. Without `--allow-orphan` the
/// revoke is refused (the control); with it murk deletes `solo` and its
/// value. bob and dave load the result without `murk trust`.
///
/// Mutant: treat a group deletion by a non-member as a review case even when
/// no member of the group is left as a recipient.
#[test]
fn row_pq_t_group_deleted_orphan() {
    check("PQ-T-group-deleted:orphan", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        driver::group_create(w.m("carol"), "solo").need("carol creates solo")?;
        driver::add(w.m("carol"), "SOLO", "s", Some("solo")).need("carol stores a solo value")?;
        w.commit_push("carol", "solo with one member")?;
        for who in ["alice", "bob", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads solo"))?;
        }
        let alice = w.m("alice");
        let before = alice.vault();
        let plain = driver::revoke(alice, "carol", &Revoke::default());
        p.require(
            plain.refused() && alice.vault() == before,
            "control: a revoke that orphans solo is refused without --allow-orphan",
        )?;
        let orphan = Revoke {
            allow_orphan: true,
            ..Revoke::default()
        };
        driver::revoke(alice, "carol", &orphan).need("alice revokes carol with --allow-orphan")?;
        let v = w.vault("alice")?;
        p.require(
            v.envelope(&Aud::Group("solo".into())).is_none() && v.revoked_at("SOLO").is_some(),
            "the revoke deleted solo and marked its value",
        )?;
        w.commit_push("alice", "alice revokes carol, orphaning solo")?;
        for who in ["bob", "dave"] {
            w.pull(who)?;
        }
        p.reached();
        for who in ["bob", "dave"] {
            let m = w.m(who);
            let ran = driver::load(m);
            p.note(format!("{who}: {}", ran.summary()));
            p.target(
                ran.ok,
                format!("{who} loads an orphaning revoke by a non-member without murk trust"),
            );
            p.target(
                deleted_group_held(m, "solo"),
                format!("{who}'s trust records hold solo in deleted_groups"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1294, "A vault that re-creates `G` under the same name
/// afterwards follows *Deleted groups*", and line 1144: a former member of a
/// deleted group may create it again, and a vault that creates it as someone
/// else is judged as a change from those members. alice deletes `prod` and
/// `dev`, which both held carol, and every machine accepts (control). alice,
/// a former member, creates `dev` again and the others load it (control).
/// bob, trusted but never a member, then creates `prod` with himself in it
/// by his own code, and alice's and dave's machines refuse that vault.
///
/// Mutant: forget a deleted group's members when the vault that deletes it
/// is accepted, so any trusted signer may create the group again.
#[test]
fn row_pq_t_group_deleted_recreate() {
    check("PQ-T-group-deleted:recreate", |p| {
        let w = prod_world()?;
        driver::group_create(w.m("alice"), "dev").need("alice creates dev")?;
        // `--yes`, as in `prod_world`: the row is about who creates a group
        // again, and bob's save has left the vault with no copy of carol's
        // verifying key, which the interactive check would need (SPEC.md,
        // Key bytes for a confirmation).
        driver::group_add(w.m("alice"), "dev", "carol", &Confirm::Yes)
            .need("alice adds carol to dev")?;
        w.commit_push("alice", "dev with carol")?;
        for who in ["bob", "carol", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads dev"))?;
        }
        let both = Revoke {
            delete_groups: vec!["prod".to_string(), "dev".to_string()],
            allow_orphan: false,
        };
        driver::revoke(w.m("alice"), "carol", &both)
            .need("alice revokes carol and deletes prod and dev")?;
        w.commit_push("alice", "alice deletes prod and dev")?;
        for who in ["bob", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads the deletion by a member"))?;
            p.require(
                deleted_group_held(w.m(who), "prod") && deleted_group_held(w.m(who), "dev"),
                format!("{who} recorded both deleted groups"),
            )?;
        }
        driver::group_create(w.m("alice"), "dev")
            .need("alice, a former member, creates dev again")?;
        w.commit_push("alice", "dev again")?;
        for who in ["bob", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!(
                "{who} loads the group a former member created again"
            ))?;
        }
        w.pull("bob")?;
        let mut v = w.vault("bob")?;
        forge_group(&mut v, &w.key("bob"), "prod")?;
        p.require(
            v.signature_verifies(),
            "bob's forged file verifies under his own entry",
        )?;
        w.publish("bob", &v.bytes(), "bob creates prod again")?;
        for who in ["alice", "dave"] {
            w.pull(who)?;
        }
        let before: Vec<(&str, Snapshot)> = ["alice", "dave"]
            .into_iter()
            .map(|who| (who, snapshot(w.m(who))))
            .collect();
        p.reached();
        for (who, snap) in &before {
            let m = w.m(who);
            let ran = driver::load(m);
            refused(
                p,
                &format!("{who}'s load of prod created again by a non-member"),
                &ran,
                m,
                snap,
            );
            p.target(ran.says("prod"), format!("{who}'s refusal names prod"));
        }
        Ok(())
    });
}

// ── PQ-T-unpublished-authorize (SPEC.md line 1295) ──

/// SPEC.md line 1295, **Unpublished authorize**: "An authorize whose vault
/// rename fails leaves no pair in `<hash>.pq.json`, and the genuine bundle
/// can be authorized afterwards." (line 1179: a save writes its pairs only
/// after the rename, "an authorize included".)
///
/// Someone hands alice a bundle that pairs erin's recipient with another
/// signing key. alice's authorize of it fails at the rename (see
/// [`authorize_failing_rename`] for how). Nothing may be recorded for erin: if
/// the pair were recorded before the rename, alice's machine would pin erin to
/// the wrong key and refuse her genuine bundle (line 1125). So the decisive
/// step is the failing authorize, and the targets are the untouched vault and
/// trust files, no pair for erin, and the genuine bundle's authorize working,
/// after which erin's own save loads on alice's machine.
///
/// Mutant: record the bundle's pair in `<hash>.pq.json` before the vault is
/// renamed into place.
#[test]
fn row_pq_t_unpublished_authorize() {
    if !driver::rename_can_fail() {
        not_applicable(
            "PQ-T-unpublished-authorize",
            "needs test-hooks (the stop before the rename) or an unprivileged immutable flag, to make the vault rename fail",
        );
        return;
    }
    check("PQ-T-unpublished-authorize", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        w.machine("erin", "erin")?;
        let erin = w.key("erin");
        let genuine = w.bundle_of("erin")?;
        let wrong = keys::bundle(&erin.recipient_str(), &SigningKey::rogue("erin-wrong"));
        let alice = w.m("alice");
        driver::load(alice).need("alice loads her vault")?;
        let before = snapshot(alice);

        p.reached();
        let (ran, how) = authorize_failing_rename(alice, &wrong, "erin")?;
        p.note(format!(
            "the authorize failed through {how}: {}",
            ran.summary()
        ));
        refused(
            p,
            "the authorize whose vault rename fails",
            &ran,
            alice,
            &before,
        );
        p.target(
            pair_for(alice, &erin).is_none(),
            "an authorize that was never published leaves no pair for erin in <hash>.pq.json",
        );

        let ok = driver::authorize(alice, &genuine, "erin", &Confirm::Yes);
        p.target(
            ok.ok,
            format!(
                "the genuine bundle can be authorized afterwards: {}",
                ok.summary()
            ),
        );
        let v = w.vault("alice").ok();
        p.target(
            v.is_some_and(|v| v.pairs().get(&rfp(&erin)) == Some(&erin.signer_fp().to_string())),
            "the vault then pairs erin with her own signing key",
        );
        w.commit_push("alice", "alice authorizes erin")?;
        w.pull("erin")?;
        driver::trust(w.m("erin")).need("erin accepts the vault")?;
        driver::add(w.m("erin"), "E", "1", None).need("erin saves")?;
        w.commit_push("erin", "erin's first save")?;
        w.pull("alice")?;
        p.target(
            driver::load(alice).ok,
            "erin's own save loads on alice's machine",
        );
        Ok(())
    });
}

// ── PQ-T-confirmation (SPEC.md line 1296) ──

/// SPEC.md line 1296, **Confirmation paths**: "The vault that drops an entry
/// does not re-pin it, and a later vault by a confirmed group member does."
/// (Lines 1143 and 1159.)
///
/// bob authorizes carol, so dave holds carol's pair on bob's word. alice, in
/// no group with bob, makes `prod` and adds carol after checking her pair
/// (the interactive check, with her bundle: alice held carol's pair on bob's
/// word, so the vault her `group create` wrote no longer carries carol's
/// entry, and the bundle is the source of the key bytes, SPEC.md "Key bytes
/// for a confirmation"). Dave loads the group-add vault: the entry bob
/// vouched for is dropped because carol joined a group bob is not in, and
/// that vault does not re-pin it. carol's next save is refused on dave's
/// machine. alice's next save, which carries the pair she confirmed, makes
/// dave believe it again on her word, and carol's saves load.
///
/// Mutant: let the vault that drops an entry re-pin the same pair when its
/// own signer may vouch for the recipient.
#[test]
fn row_pq_t_confirmation_dropped() {
    check("PQ-T-confirmation:dropped", |p| {
        let mut w = World::team(&["alice", "bob", "dave"])?;
        w.machine("carol", "carol")?;
        w.join("bob", "carol", &Confirm::Yes)?;
        let (alice_key, carol) = (w.key("alice"), w.key("carol"));
        for who in ["alice", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads carol's authorization"))?;
        }
        let dave = w.m("dave");
        p.require(
            pair_for(dave, &carol).is_some_and(|r| !r.independent),
            "dave holds carol's pair on another signer's word",
        )?;
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(
            w.m("alice"),
            "prod",
            "carol",
            &Confirm::Bundle(carol.bundle()),
        )
        .need("alice adds carol to prod")?;
        p.require(
            is_independent(w.m("alice"), &carol),
            "alice's check made carol's pair independent on her machine",
        )?;
        w.commit_push("alice", "carol joins prod")?;
        w.pull("dave")?;

        p.reached();
        let dropped = driver::load(dave);
        p.target(
            dropped.ok,
            format!("dave loads the group-add vault: {}", dropped.summary()),
        );
        p.target(
            pair_for(dave, &carol).is_none(),
            "the vault that drops carol's entry does not re-pin it on dave's machine",
        );

        // carol's own machine held alice's pair on bob's word, and alice is
        // in `prod`, which bob is not: recording the group-add vault drops
        // that pair there too (the vouching rule), so carol accepts alice's
        // vault with `murk trust` before she saves on it.
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads alice's vault")?;
        driver::trust(w.m("carol")).need("carol accepts alice's vault")?;
        driver::add(w.m("carol"), "C1", "1", None).need("carol saves")?;
        w.commit_push("carol", "carol saves")?;
        w.pull("dave")?;
        let before = snapshot(dave);
        let early = driver::load(dave);
        refused(
            p,
            "dave's load of carol's save before any later vault carries her pair",
            &early,
            dave,
            &before,
        );

        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads carol's save")?;
        let records = driver::pq_records(w.m("alice"));
        driver::add(w.m("alice"), "A2", "2", None).need("alice saves")?;
        let later = w.vault("alice")?;
        p.target(
            later.pairs().get(&rfp(&carol)) == Some(&carol.signer_fp().to_string()),
            "alice's next save publishes the pair she confirmed",
        );
        p.target(
            oracles::p5_published(&later, &alice_key, records.as_ref()).is_empty(),
            "alice's save publishes only entries she confirmed independently, and her own",
        );
        w.commit_push("alice", "alice's next save")?;
        w.pull("dave")?;
        p.target(
            driver::load(dave).ok,
            "dave loads a later vault by a confirmed group member",
        );
        p.target(
            pair_for(dave, &carol).is_some_and(|r| !r.independent && r.signer == carol.signer_fp().to_string()),
            "a later vault by a confirmed group member re-pins carol's pair on dave's machine, on her word",
        );
        w.pull("carol")?;
        driver::add(w.m("carol"), "C2", "3", None).need("carol saves again")?;
        w.commit_push("carol", "carol saves again")?;
        w.pull("dave")?;
        p.target(
            driver::load(dave).ok,
            "carol's next signed save loads on dave's machine",
        );
        Ok(())
    });
}

/// SPEC.md line 1296: "`--pair` with the matching pair upgrades a held entry,
/// and with another pair is refused." (Line 1151.)
///
/// alice made `prod` with bob. bob holds carol's pair on alice's word. bob
/// runs `group add prod --member carol --pair <R> <S>` first with another
/// signer fingerprint (refused, nothing written, the pair still held on
/// alice's word), then with carol's own pair (the entry becomes independent).
///
/// Mutant: accept any `--pair` whose recipient matches, without comparing the
/// signer fingerprint with the held entry.
#[test]
fn row_pq_t_confirmation_pair() {
    check("PQ-T-confirmation:pair", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let carol = w.key("carol");
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod")?;
        w.commit_push("alice", "prod with bob")?;
        w.pull("bob")?;
        let bob = w.m("bob");
        driver::load(bob).need("bob loads prod")?;
        p.require(
            pair_for(bob, &carol).is_some_and(|r| !r.independent),
            "bob holds carol's pair on alice's word",
        )?;
        let before = snapshot(bob);

        p.reached();
        let other = SigningKey::rogue("carol-other").fingerprint();
        let wrong = driver::group_add(
            bob,
            "prod",
            "carol",
            &Confirm::Pair(carol.recipient_fp(), other),
        );
        refused(
            p,
            "group add --pair with another signer fingerprint",
            &wrong,
            bob,
            &before,
        );
        p.target(
            pair_for(bob, &carol).is_some_and(|r| !r.independent),
            "the refused --pair leaves carol's pair held on alice's word",
        );
        let right = driver::group_add(
            bob,
            "prod",
            "carol",
            &Confirm::Pair(carol.recipient_fp(), carol.signer_fp()),
        );
        p.target(
            right.ok,
            format!(
                "group add --pair with carol's own pair succeeds: {}",
                right.summary()
            ),
        );
        p.target(
            pair_for(bob, &carol)
                .is_some_and(|r| r.independent && r.signer == carol.signer_fp().to_string()),
            "--pair with the matching pair upgrades the held entry to independent",
        );
        Ok(())
    });
}

/// SPEC.md line 1296: "`--yes` in `group add --member` and `group confirm`
/// does not upgrade a held entry." (Line 1151, and line 1154 on what a save
/// publishes.)
///
/// As in `PQ-T-confirmation:pair`, bob holds carol's pair on alice's word.
/// `group add prod --member carol --yes` adds her and does not confirm the
/// pair, and the vault it writes publishes no pair bob holds on another's
/// word. `group confirm prod --yes` does not confirm it either. The control is
/// the interactive check with her bundle, which does.
///
/// Mutant: treat `--yes` as the out-of-band check in `group add` and in
/// `group confirm`.
#[test]
fn row_pq_t_confirmation_yes() {
    check("PQ-T-confirmation:yes", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (bob_key, carol) = (w.key("bob"), w.key("carol"));
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod")?;
        w.commit_push("alice", "prod with bob")?;
        w.pull("bob")?;
        let bob = w.m("bob");
        driver::load(bob).need("bob loads prod")?;
        p.require(
            pair_for(bob, &carol).is_some_and(|r| !r.independent),
            "bob holds carol's pair on alice's word",
        )?;
        let records = driver::pq_records(bob);

        p.reached();
        driver::group_add(bob, "prod", "carol", &Confirm::Yes)
            .need("bob adds carol to prod with --yes")?;
        p.target(
            pair_for(bob, &carol).is_none_or(|r| !r.independent),
            "--yes in group add does not upgrade carol's pair",
        );
        if let (Ok(v), Some(records)) = (w.vault("bob"), records.as_ref()) {
            let found = oracles::p5_published(&v, &bob_key, Some(records));
            p.target(
                found.is_empty(),
                format!(
                    "the group-add save publishes no pair bob holds on another's word: {found:?}"
                ),
            );
        }
        let confirm = driver::group_confirm(bob, "prod", &Confirm::Yes);
        p.note(format!("group confirm --yes: {}", confirm.summary()));
        p.target(
            pair_for(bob, &carol).is_none_or(|r| !r.independent),
            "--yes in group confirm does not upgrade carol's pair",
        );
        let checked = driver::group_confirm(bob, "prod", &Confirm::Bundle(carol.bundle()));
        p.target(
            checked.ok && is_independent(bob, &carol),
            format!(
                "the interactive check with her bundle does upgrade it: {}",
                checked.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 1296: "`circle authorize --yes` of a recipient held on another
/// signer's word is refused, and after the original adder `A` is removed, no
/// other machine believes that pair on the authorizer's word." (Lines 1127
/// and 1128 give the message; a save never publishes a pair held on another's
/// word.)
///
/// alice authorized carol, so bob holds carol's pair on alice's word. dave
/// removes carol; bob loads that, and carol's pair stays recorded as a
/// removed member's. bob runs `circle authorize <carol's bundle> --yes`: refused
/// with the message that `--yes` cannot vouch for it, the vault and bob's trust
/// files untouched. The control is `--yes` for a new member, erin, which works
/// and records her pair as independent. Then dave removes alice, and
/// bob, dave and erin load that: nobody holds carol's pair on bob's word, and
/// bob does not hold it as his own.
///
/// Mutant: let `--yes` in `circle authorize` pass for a recipient whose entry
/// is held on another signer's word, and record that entry as confirmed.
#[test]
fn row_pq_t_confirmation_authorize_yes() {
    check("PQ-T-confirmation:authorize-yes", |p| {
        let mut w = World::team(&["alice", "bob", "carol", "dave"])?;
        let (bob_key, carol) = (w.key("bob"), w.key("carol"));
        driver::revoke(w.m("dave"), "carol", &Revoke::default()).need("dave removes carol")?;
        w.commit_push("dave", "dave removes carol")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the removal")?;
        w.machine("erin", "erin")?;
        let erin = w.key("erin");
        w.join("bob", "erin", &Confirm::Yes)?;
        let control = pair_for(w.m("bob"), &erin);
        let bob = w.m("bob");
        p.require(
            pair_for(bob, &carol).is_some_and(|r| !r.independent),
            "bob holds carol's pair on alice's word",
        )?;
        let before = snapshot(bob);

        p.reached();
        let yes = driver::authorize(bob, &carol.bundle(), "carol", &Confirm::Yes);
        refused(
            p,
            "circle authorize --yes of a recipient held on another signer's word",
            &yes,
            bob,
            &before,
        );
        p.target(
            yes.says("cannot vouch for it"),
            "the refusal says that --yes cannot vouch for it",
        );
        p.target(
            yes.says("--pair"),
            "the refusal names --pair as the way to confirm the pair",
        );
        p.target(
            control.is_some_and(|r| r.independent),
            "control: --yes for a recipient bob held no entry for records the pair chosen from the bundle as independent",
        );

        w.pull("dave")?;
        driver::revoke(w.m("dave"), "alice", &Revoke::default()).need("dave removes alice")?;
        w.commit_push("dave", "dave removes alice")?;
        for who in ["bob", "erin", "dave"] {
            w.pull(who)?;
            let m = w.m(who);
            if who == "erin" {
                // erin joined on bob's vault and holds no pair for dave, who
                // signed this one: a trusted signer with no pinned key is
                // refused until `murk trust` (SPEC.md, Trust, rule 4).
                driver::trust(m).need("erin accepts the removal of alice with murk trust")?;
            } else {
                driver::load(m).need(&format!("{who} loads the removal of alice"))?;
            }
        }
        p.target(
            !is_independent(bob, &carol),
            "bob does not hold carol's pair as his own confirmation",
        );
        for who in ["bob", "erin", "dave"] {
            let on_bobs_word = pair_for(w.m(who), &carol)
                .is_some_and(|r| r.added_by.as_deref() == Some(rfp(&bob_key).as_str()));
            p.target(
                !on_bobs_word,
                format!("{who} does not believe carol's pair on bob's word after alice is removed"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1296: "`group confirm` with no key in the vault, no
/// `--bundle` and no git revision signed by the member refuses, and with
/// `--bundle` succeeds. `group confirm` publishes the confirmed pairs in its
/// own save." (Line 1152 gives the message; line 1159 the publishing.)
///
/// alice makes `prod` with bob and carol. Her own code then writes a revision
/// that carries no `bindings` entry for carol, and carol has never signed a
/// revision. bob runs `group confirm prod`: refused with "no copy of …", the
/// vault and trust files untouched. With carol's bundle given as `--bundle`
/// and the check answered yes it succeeds, records the pair as independent, and
/// the vault it writes carries carol's pair.
///
/// Mutant: let `group confirm` take a verifying key from anywhere but the
/// vault's `bindings`, the given bundle or a revision the member signed.
#[test]
fn row_pq_t_confirmation_no_copy() {
    check("PQ-T-confirmation:no-copy", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice_key, carol) = (w.key("alice"), w.key("carol"));
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        w.commit_push("alice", "prod with bob and carol")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads prod")?;
        let mut v = w.vault("alice")?;
        if let Some(bindings) = v.json.get_mut("bindings") {
            bindings.remove(&rfp(&carol));
        }
        bump_generation(&mut v);
        v.sign(&alice_key);
        p.require(
            !v.bindings().contains_key(&rfp(&carol)),
            "alice's revision carries no entry for carol",
        )?;
        w.publish("alice", &v.bytes(), "a revision without carol's entry")?;
        w.pull("bob")?;
        let bob = w.m("bob");
        driver::load(bob).need("bob loads the revision that lacks carol's entry")?;
        let before = snapshot(bob);

        p.reached();
        let none = driver::group_confirm(bob, "prod", &Confirm::Interactive);
        refused(
            p,
            "group confirm with no copy of carol's verifying key",
            &none,
            bob,
            &before,
        );
        p.target(
            none.says("no copy of"),
            "the refusal says that no copy of carol's verifying key is available",
        );
        let with = driver::group_confirm(bob, "prod", &Confirm::Bundle(carol.bundle()));
        p.target(
            with.ok,
            format!("group confirm with --bundle succeeds: {}", with.summary()),
        );
        p.target(
            is_independent(bob, &carol),
            "carol's pair is recorded as confirmed on bob's machine",
        );
        let published = w.vault("bob").ok();
        p.target(
            published.is_some_and(|v| {
                v.pairs().get(&rfp(&carol)) == Some(&carol.signer_fp().to_string())
            }),
            "group confirm publishes the confirmed pair in its own save",
        );
        Ok(())
    });
}

// ── PQ-T-own-pair and PQ-T-wrong-pair (SPEC.md lines 1297 and 1299) ──

/// SPEC.md line 1297, **The member's own pair**: "A member whose vault
/// carries a wrong pair for them, loading on a fresh clone after `murk trust`,
/// records only their own pair, and their corrected save loads on their own
/// machine at once. An unpinned peer follows the vouching rule, a peer that
/// pinned the wrong pair refuses." (Line 1133. The new-key way out of the same
/// sentence is `PQ-T-wrong-pair:new-key`.)
///
/// Someone hands alice a bundle that pairs carol's recipient with another
/// signing key, and alice authorizes it. bob, who held no pair for carol,
/// loads that vault and, by the vouching rule, believes the wrong pair on
/// alice's word. carol's fresh clone accepts the vault with `murk trust`: it
/// warns, records only her own pair, and her corrected save, written on a
/// branch, loads on her machine at once. bob and alice, who hold the wrong
/// pair, refuse that save.
///
/// Mutant: record the vault's entry for the loading key's own recipient on a
/// keyed load, or let a pinned pair be replaced by a later entry.
#[test]
fn row_pq_t_own_pair() {
    check("PQ-T-own-pair", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        let carol = w.person("carol")?;
        let rogue = SigningKey::rogue("carol-wrong");
        let wrong = rogue.fingerprint().to_string();
        let bundle = keys::bundle(&carol.recipient_str(), &rogue);
        driver::authorize(w.m("alice"), &bundle, "carol", &Confirm::Yes)
            .need("alice authorizes the bundle with the wrong pair")?;
        w.commit_push("alice", "authorize carol")?;
        p.require(
            w.vault("alice")?.pairs().get(&rfp(&carol)) == Some(&wrong),
            "the vault pairs carol's recipient with the other signing key",
        )?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the vault")?;
        w.fresh("carol", "carol")?;
        let carol_m = w.m("carol");

        p.reached();
        let trust = driver::trust(carol_m);
        p.target(
            trust.ok,
            format!(
                "carol's fresh clone accepts the vault with murk trust: {}",
                trust.summary()
            ),
        );
        let load = driver::load(carol_m);
        p.target(
            trust.says(WRONG_PAIR_WARNING) || load.says(WRONG_PAIR_WARNING),
            "carol's machine warns that the vault pairs her key with a signing key that is not hers",
        );
        p.target(
            pair_for(carol_m, &carol)
                .is_some_and(|r| r.independent && r.signer == carol.signer_fp().to_string()),
            "carol's machine records her own pair, as confirmed",
        );
        p.target(
            driver::pq_records(carol_m)
                .is_some_and(|r| oracles::p5_own_pair(&r, &carol).is_empty()),
            "carol's machine records no pair for her own recipient but the one her seed derives",
        );
        w.branch("carol", "carol-fix")?;
        let fix = driver::add(carol_m, "C1", "1", None);
        p.target(fix.ok, format!("carol saves: {}", fix.summary()));
        p.target(
            w.vault("carol").ok().is_some_and(|v| {
                v.pairs().get(&rfp(&carol)) == Some(&carol.signer_fp().to_string())
            }),
            "carol's save writes her own entry in place of the other",
        );
        p.target(
            driver::load(carol_m).ok,
            "carol's corrected save loads on her own machine at once",
        );
        w.commit_push("carol", "carol's corrected save")?;

        p.target(
            pair_for(w.m("bob"), &carol).is_some_and(|r| !r.independent && r.signer == wrong),
            "bob, unpinned for carol, believed the wrong pair on alice's word (the vouching rule)",
        );
        for who in ["bob", "alice"] {
            let m = w.m(who);
            w.fetch(who)?;
            w.git(
                who,
                &["checkout", "-q", "-B", "carol-fix", "origin/carol-fix"],
            )?;
            let before = snapshot(m);
            let ran = driver::load(m);
            refused(
                p,
                &format!("{who}, who pinned the wrong pair, loading carol's corrected save"),
                &ran,
                m,
                &before,
            );
            w.checkout(who, "main")?;
        }
        Ok(())
    });
}

/// SPEC.md line 1299, **Wrong pair**: "`circle authorize` shows the full pair
/// and asks." (Line 1127.) alice runs `circle authorize` for erin's bundle and
/// answers no: the output shows `recipient SHA256:…` and `signer SHA256:…` in
/// full, and nothing is written or recorded. Answering yes authorizes, and
/// the pair is recorded as confirmed.
///
/// Mutant: skip the prompt, or print only the short fingerprints.
#[test]
fn row_pq_t_wrong_pair_authorize() {
    check("PQ-T-wrong-pair:authorize", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        w.machine("erin", "erin")?;
        let erin = w.key("erin");
        let bundle = w.bundle_of("erin")?;
        let alice = w.m("alice");
        let before = snapshot(alice);

        p.reached();
        let declined = driver::authorize(alice, &bundle, "erin", &Confirm::Decline);
        p.note(format!("declined: {}", declined.summary()));
        p.target(
            declined.says(&format!("recipient {}", erin.recipient_fp())),
            "circle authorize shows erin's full recipient fingerprint",
        );
        p.target(
            declined.says(&format!("signer {}", erin.signer_fp())),
            "circle authorize shows erin's full signer fingerprint",
        );
        p.target(
            alice.vault() == before.vault,
            "declining the check writes no vault",
        );
        p.target(
            oracles::p9_unchanged(
                &before.files,
                &driver::trust_files(alice),
                "a declined authorize",
            )
            .is_empty(),
            "declining the check records nothing",
        );
        p.target(
            pair_for(alice, &erin).is_none(),
            "declining the check records no pair for erin",
        );
        let accepted = driver::authorize(alice, &bundle, "erin", &Confirm::Interactive);
        p.target(
            accepted.ok,
            format!("answering yes authorizes erin: {}", accepted.summary()),
        );
        p.target(
            pair_for(alice, &erin)
                .is_some_and(|r| r.independent && r.signer == erin.signer_fp().to_string()),
            "the pair she confirmed is recorded as independent",
        );
        Ok(())
    });
}

/// SPEC.md, Terminals: "Every question of the definition above ... reads its
/// answer from the terminal (`/dev/tty`, or the Windows console), never from
/// stdin". alice authorizes erin with stdin a pipe full of yes and the
/// terminal answering no: the check is declined, and nothing is written or
/// recorded. With stdin full of no and the terminal answering yes, erin is
/// authorized and her pair is recorded as verified.
///
/// Mutant: read the answer from stdin, not from the terminal, with the
/// question still shown on the terminal (on Unix the pair comparison reads
/// stdin; on Windows the console reads stdin instead of `CONIN$`).
#[test]
fn row_pq_t_terminal_stdin() {
    check("PQ-T-terminal:stdin", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        w.machine("erin", "erin")?;
        let erin = w.key("erin");
        let bundle = w.bundle_of("erin")?;
        let alice = w.m("alice");
        let before = snapshot(alice);
        let authorize = |stdin: &str, answer: &str| {
            let mut cmd =
                super::terminal::std_command(alice, &[("NO_COLOR", "1"), ("TERM", "dumb")]);
            cmd.args(["circle", "authorize", &bundle, "--name", "erin"]);
            super::terminal::run_on_pty_with_stdin(cmd, stdin, &[answer.to_string()], None)
        };

        p.reached();
        let declined = authorize(&"y\n".repeat(16), "n");
        p.note(format!("stdin yes, terminal no: {}", declined.summary()));
        p.target(
            declined.refused() && declined.says("the pair was not confirmed"),
            "the terminal's no declines the check, whatever stdin holds",
        );
        p.target(
            alice.vault() == before.vault,
            "the declined check writes no vault",
        );
        p.target(
            oracles::p9_unchanged(
                &before.files,
                &driver::trust_files(alice),
                "an authorize declined at the terminal",
            )
            .is_empty(),
            "the declined check records nothing in the trust files",
        );
        p.target(
            pair_for(alice, &erin).is_none(),
            "the declined check records no pair for erin",
        );
        let accepted = authorize(&"n\n".repeat(16), "y");
        p.note(format!("stdin no, terminal yes: {}", accepted.summary()));
        p.target(
            accepted.ok,
            format!(
                "the terminal's yes authorizes erin, whatever stdin holds: {}",
                accepted.summary()
            ),
        );
        p.target(
            pair_for(alice, &erin).is_some_and(|r| r.independent && r.verified),
            "the pair confirmed at the terminal is recorded as verified",
        );
        Ok(())
    });
}

/// SPEC.md line 1299: "A member whose recipient the vault pairs with another
/// key gets the warning, and their next save writes their own entry in its
/// place." (Line 1133: "Any trusted member can write such an entry.")
///
/// alice's own code pairs carol's recipient with another signing key in a
/// vault she signs. carol, a member whose machine has her own pair recorded,
/// loads it: the warning appears, her record is unchanged, and her next save
/// writes her own entry in place of the other and loads at once.
///
/// Mutant: leave the vault's entry for the loading key's recipient as it was
/// when that member saves.
#[test]
fn row_pq_t_wrong_pair_warning() {
    check("PQ-T-wrong-pair:warning", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice_key, carol) = (w.key("alice"), w.key("carol"));
        let rogue = SigningKey::rogue("carol-wrong");
        let mut v = w.vault("alice")?;
        forge::plant_entry(&mut v, &carol.recipient_fp(), &rogue, &alice_key);
        bump_generation(&mut v);
        v.sign(&alice_key);
        p.require(
            v.pairs().get(&rfp(&carol)) == Some(&rogue.fingerprint().to_string()),
            "alice's file pairs carol's recipient with the other key",
        )?;
        w.publish("alice", &v.bytes(), "alice pairs carol with another key")?;
        w.pull("carol")?;
        let carol_m = w.m("carol");
        let own_before = pair_for(carol_m, &carol);
        p.require(
            own_before.as_ref().is_some_and(|r| r.independent),
            "carol's machine holds her own pair",
        )?;

        p.reached();
        let load = driver::load(carol_m);
        p.target(
            load.ok,
            format!("carol's load of the vault succeeds: {}", load.summary()),
        );
        p.target(
            load.says(WRONG_PAIR_WARNING),
            "the load warns that the vault pairs her key with a signing key that is not hers",
        );
        p.target(
            pair_for(carol_m, &carol) == own_before,
            "the load records no other pair for her own recipient",
        );
        let records = driver::pq_records(carol_m);
        let save = driver::add(carol_m, "C1", "1", None);
        p.target(save.ok, format!("carol saves: {}", save.summary()));
        if let Ok(saved) = w.vault("carol") {
            p.target(
                saved.pairs().get(&rfp(&carol)) == Some(&carol.signer_fp().to_string()),
                "her next save writes her own entry in place of the other",
            );
            p.target(
                oracles::p5_published(&saved, &carol, records.as_ref()).is_empty(),
                "her save publishes only her own entry and ones she confirmed",
            );
        } else {
            p.target(false, "carol's working vault is a 4.0 vault after her save");
        }
        p.target(
            driver::load(carol_m).ok,
            "her corrected save loads on her own machine at once",
        );
        Ok(())
    });
}

/// The world of `PQ-T-wrong-pair:new-key` and `:re-add`: alice authorized a
/// bundle that pairs carol's recipient with another signing key, so her own
/// machine holds that pair as confirmed (SPEC.md line 1135, "when the
/// authorizer's own machine recorded a wrong pair"), and bob loaded it and
/// holds it on her word. Returns the world, carol's key and the other
/// signer fingerprint.
fn wrong_pair_world() -> Result<(World, Member, String), String> {
    let mut w = World::team(&["alice", "bob"])?;
    let carol = w.person("carol")?;
    let rogue = SigningKey::rogue("carol-wrong");
    let bundle = keys::bundle(&carol.recipient_str(), &rogue);
    driver::authorize(w.m("alice"), &bundle, "carol", &Confirm::Yes)
        .need("alice authorizes the bundle with the wrong pair")?;
    w.commit_push("alice", "authorize carol")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the vault")?;
    let wrong = rogue.fingerprint().to_string();
    if !is_independent(w.m("alice"), &carol)
        || pair_for(w.m("alice"), &carol).is_none_or(|r| r.signer != wrong)
    {
        return Err("alice's machine does not hold the wrong pair as her own confirmation".into());
    }
    Ok((w, carol, wrong))
}

/// SPEC.md line 1299: "After a new key is authorized and the old recipient
/// revoked, the new key's saves load and the old pair stays refused." (Line
/// 1135: "The way out: the member makes a new key … a member authorizes it
/// after checking its pair out of band, and the old recipient is revoked.")
///
/// From the wrong-pair world, carol makes a new key (`carol2`). bob authorizes
/// it with the interactive check and revokes the old recipient. carol2's save
/// loads on alice's and bob's machines. The old pair stays refused: carol's
/// old machine can no longer save, and alice's machine, which pinned the wrong
/// pair, refuses to authorize carol's genuine bundle for the old recipient.
///
/// Mutant: let a pinned pair be replaced when the old recipient is revoked,
/// or refuse the new key's first save.
#[test]
fn row_pq_t_wrong_pair_new_key() {
    check("PQ-T-wrong-pair:new-key", |p| {
        let (mut w, carol, _) = wrong_pair_world()?;
        w.machine("carol", "carol")?;
        w.machine("carol2", "carol2")?;
        driver::trust(w.m("carol"))
            .need("carol's machine accepts the vault she was authorized in")?;
        let bundle2 = w.bundle_of("carol2")?;
        let (bob, alice) = (w.m("bob"), w.m("alice"));

        p.reached();
        let authorized = driver::authorize(bob, &bundle2, "carol2", &Confirm::Interactive);
        p.target(
            authorized.ok,
            format!(
                "bob authorizes the new key after checking its pair: {}",
                authorized.summary()
            ),
        );
        let revoked = driver::revoke(bob, "carol", &Revoke::default());
        p.target(
            revoked.ok,
            format!("bob revokes the old recipient: {}", revoked.summary()),
        );
        w.commit_push("bob", "carol2 replaces carol")?;
        w.pull("alice")?;
        p.target(
            driver::load(alice).ok,
            "alice loads the vault that replaces carol's key",
        );
        w.pull("carol2")?;
        driver::trust(w.m("carol2")).need("carol2 accepts the vault")?;
        let save = driver::add(w.m("carol2"), "N1", "1", None);
        p.target(save.ok, format!("the new key saves: {}", save.summary()));
        w.commit_push("carol2", "the new key saves")?;
        for who in ["alice", "bob"] {
            w.pull(who)?;
            let ran = driver::load(w.m(who));
            p.target(
                ran.ok,
                format!(
                    "the new key's save loads on {who}'s machine: {}",
                    ran.summary()
                ),
            );
        }

        w.pull("carol")?;
        let old = w.m("carol");
        let before = snapshot(old);
        let late = driver::add(old, "LATE", "x", None);
        refused(p, "a save by the old recipient", &late, old, &before);
        let before = snapshot(alice);
        let again = driver::authorize(alice, &carol.bundle(), "carol", &Confirm::Yes);
        refused(
            p,
            "alice's authorize of carol's genuine bundle for the old recipient",
            &again,
            alice,
            &before,
        );
        Ok(())
    });
}

/// SPEC.md line 1299: "`--re-add` never replaces a pinned pair." (Line 1135:
/// "A pinned pair is never replaced, by `murk trust` or by `--re-add`.")
///
/// From the wrong-pair world, alice revokes carol, and bob loads that. A fresh
/// clone of bob's key, which holds no pair for carol, accepts the vault and
/// authorizes carol's genuine bundle, so a vault now lists carol with her own
/// pair. alice and bob, who pinned the other pair for that recipient, run
/// `murk trust` and then `murk trust --re-add carol` and still refuse the
/// vault, and the pair they hold is the one they held.
///
/// Mutant: let `--re-add`, or the acceptance of a vault, replace the pinned
/// pair of the re-added recipient.
#[test]
fn row_pq_t_wrong_pair_re_add() {
    check("PQ-T-wrong-pair:re-add", |p| {
        let (mut w, carol, wrong) = wrong_pair_world()?;
        driver::revoke(w.m("alice"), "carol", &Revoke::default()).need("alice revokes carol")?;
        w.commit_push("alice", "alice removes carol")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the removal")?;
        w.fresh("bob-fresh", "bob")?;
        let clean = w.m("bob-fresh");
        w.pull("bob-fresh")?;
        driver::trust(clean).need("the fresh clone accepts the vault")?;
        p.require(
            pair_for(clean, &carol).is_none(),
            "the fresh clone holds no pair for carol",
        )?;
        driver::authorize(clean, &carol.bundle(), "carol", &Confirm::Interactive)
            .need("the fresh clone authorizes carol's genuine bundle")?;
        w.commit_push("bob-fresh", "carol, with her own pair")?;
        let listed = w.vault("bob-fresh")?;
        p.require(
            listed.pairs().get(&rfp(&carol)) == Some(&carol.signer_fp().to_string()),
            "the vault lists carol with her own pair",
        )?;
        for who in ["alice", "bob"] {
            w.pull(who)?;
        }
        let before: Vec<(&str, Option<driver::PqRecords>)> = ["alice", "bob"]
            .into_iter()
            .map(|who| (who, driver::pq_records(w.m(who))))
            .collect();

        p.reached();
        for (who, records) in &before {
            let m = w.m(who);
            let plain = driver::trust(m);
            p.target(plain.refused(), format!("murk trust on {who}'s machine does not accept a vault that replaces the pinned pair: {}", plain.summary()));
            let readd = driver::trust_re_add(m, &rfp(&carol));
            p.note(format!(
                "{who}: murk trust --re-add carol: {}",
                readd.summary()
            ));
            let load = driver::load(m);
            p.target(
                load.refused(),
                format!(
                    "{who} still refuses the vault after --re-add: {}",
                    load.summary()
                ),
            );
            let after = driver::pq_records(m);
            p.target(
                pair_for(m, &carol).is_some_and(|r| r.signer == wrong),
                format!("{who} still holds the pair it pinned for carol"),
            );
            if let (Some(b), Some(a)) = (records, &after) {
                let found = oracles::p4_pairs(b, a);
                p.target(
                    found.is_empty(),
                    format!("{who}'s pinned pairs were not replaced: {found:?}"),
                );
            } else {
                p.target(
                    false,
                    format!("{who}'s <hash>.pq.json is readable before and after"),
                );
            }
        }
        Ok(())
    });
}

// ── PQ-T-liveness (SPEC.md line 1300) ──

/// SPEC.md line 1300, **Liveness**: "A machine dormant while a member was
/// authorized and then removed, and a fresh clone after `murk trust`, load a
/// later vault signed by a pinned signer." (Property 6, line 1320.)
///
/// dave stops pulling. alice authorizes carol and then removes her, and bob,
/// whose pair dave pinned, saves a later vault. dave never saw carol, so his
/// records hold no provenance for anything that happened. He pulls and loads
/// that vault. A fresh clone with an empty `HOME` accepts the vault with
/// `murk trust`, bob saves again, and it loads that one. [`oracles::p6_liveness`]
/// judges both loads.
///
/// Mutant: refuse a vault signed by a pinned trusted signer because an entry
/// or a removal it holds has no provenance on this machine.
#[test]
fn row_pq_t_liveness_dormant_fresh() {
    check("PQ-T-liveness:dormant-fresh", |p| {
        let mut w = World::team(&["alice", "bob", "dave"])?;
        w.machine("carol", "carol")?;
        w.join("alice", "carol", &Confirm::Yes)?;
        driver::revoke(w.m("alice"), "carol", &Revoke::default()).need("alice removes carol")?;
        w.commit_push("alice", "alice removes carol")?;
        w.pull("bob")?;
        driver::add(w.m("bob"), "LATER", "1", None).need("bob saves a later vault")?;
        w.commit_push("bob", "a later vault")?;
        w.pull("dave")?;
        let dave = w.m("dave");
        p.require(
            pair_for(dave, &w.key("carol")).is_none(),
            "dormant dave never saw carol's authorization or removal",
        )?;

        p.reached();
        let mut loads = vec![("dormant dave".to_string(), driver::load(dave))];
        w.fresh("fresh", "dave")?;
        let fresh = w.m("fresh");
        driver::trust(fresh).need("the fresh clone accepts the vault with murk trust")?;
        driver::add(w.m("bob"), "LATER2", "2", None).need("bob saves again")?;
        w.commit_push("bob", "a later vault again")?;
        w.pull("fresh")?;
        loads.push((
            "the fresh clone after murk trust".to_string(),
            driver::load(fresh),
        ));
        let found = oracles::p6_liveness(&loads);
        p.target(
            found.is_empty(),
            format!("a later vault by a pinned signer loads on both: {found:?}"),
        );
        Ok(())
    });
}

/// SPEC.md line 1300: "A member authorized on two branches merges cleanly."
/// (Line 1167: "both saves write the same pair, so the entries are equal, every
/// machine accepts both, and the merge takes either.")
///
/// erin hands out one bundle. alice authorizes it on branch `b1` and bob
/// authorizes the same bundle on branch `b2`. alice merges `b2` into `b1` with
/// her key. The merge comes out clean, the result lists erin once with her own
/// pair, erin reads it, and alice loads it.
///
/// Mutant: report a member added on both sides as a conflict because their
/// registry entries or audience wraps differ in bytes.
#[test]
fn row_pq_t_liveness_two_branches() {
    check("PQ-T-liveness:two-branches", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        w.machine("erin", "erin")?;
        let erin = w.key("erin");
        let bundle = w.bundle_of("erin")?;
        w.branch("alice", "b1")?;
        driver::authorize(w.m("alice"), &bundle, "erin", &Confirm::Yes)
            .need("alice authorizes erin on b1")?;
        w.commit_push("alice", "alice authorizes erin")?;
        w.branch("bob", "b2")?;
        driver::authorize(w.m("bob"), &bundle, "erin", &Confirm::Yes)
            .need("bob authorizes erin on b2")?;
        w.commit_push("bob", "bob authorizes erin")?;
        w.fetch("alice")?;

        p.reached();
        let merged = w.merge("alice", "origin/b2");
        p.target(
            merged.clean(),
            format!(
                "the merge of a member authorized on two branches is clean: {}",
                merged.git.summary()
            ),
        );
        let result = Vault4::parse(&merged.file).ok();
        p.target(
            result.as_ref().is_some_and(|v| {
                v.recipients()
                    .iter()
                    .filter(|r| **r == erin.recipient_str())
                    .count()
                    == 1
            }),
            "the result lists erin once",
        );
        p.target(
            result
                .as_ref()
                .is_some_and(|v| v.pairs().get(&rfp(&erin)) == Some(&erin.signer_fp().to_string())),
            "the result pairs erin with her own signing key",
        );
        p.target(
            result.as_ref().is_some_and(|v| v.meta(&erin).is_some()),
            "erin reads the merged vault",
        );
        let load = driver::load(w.m("alice"));
        p.target(
            load.ok,
            format!("alice loads the merged vault: {}", load.summary()),
        );
        Ok(())
    });
}

/// SPEC.md line 1300: "A removed member authorized again with the same bundle
/// loads after `murk trust --re-add` on a machine that recorded the removal,
/// and on the authorizing machine without it." (Line 1165.)
///
/// alice removes carol, bob loads that, and alice authorizes carol again with
/// the bundle `murk init --pq` prints for her key (the same pair). alice's own
/// load works with no further step, since her own save cleared the removal. bob
/// loads the vault after `murk trust --re-add carol`. [`oracles::p6_liveness`]
/// judges both.
///
/// Mutant: keep refusing a re-authorized member on the machine that
/// authorized them, or ignore `--re-add` for a pair that matches the pinned
/// one.
#[test]
fn row_pq_t_liveness_readd() {
    check("PQ-T-liveness:readd", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        driver::revoke(w.m("alice"), "carol", &Revoke::default()).need("alice removes carol")?;
        w.commit_push("alice", "alice removes carol")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the removal")?;
        let bundle = w.bundle_of("carol")?;
        driver::authorize(w.m("alice"), &bundle, "carol", &Confirm::Yes)
            .need("alice authorizes carol again")?;
        w.commit_push("alice", "alice authorizes carol again")?;
        w.pull("bob")?;

        p.reached();
        let alice = driver::load(w.m("alice"));
        let readd = driver::trust_re_add(w.m("bob"), &rfp(&w.key("carol")));
        p.note(format!(
            "bob: murk trust --re-add carol: {}",
            readd.summary()
        ));
        let bob = driver::load(w.m("bob"));
        let loads = [
            (
                "alice, who authorized again, with no --re-add".to_string(),
                alice,
            ),
            (
                "bob, who recorded the removal, after murk trust --re-add".to_string(),
                bob,
            ),
        ];
        let found = oracles::p6_liveness(&loads);
        p.target(
            found.is_empty(),
            format!("the re-authorized member's vault loads on both: {found:?}"),
        );
        Ok(())
    });
}

/// The world of `PQ-T-readd-key-only`: alice revokes carol and dave, and bob's
/// machine records both removals. alice then authorizes dave's own bundle
/// under carol's name, an ordinary `circle authorize`, so the vault bob's
/// machine reviews lists dave's key, which it holds as removed, under the name
/// carol, and its signer is trusted. bob's load of it is refused. Returns the
/// world and the recipient fingerprints of carol and dave.
fn readd_name_world() -> Result<(World, String, String), String> {
    let w = World::team(&["alice", "bob", "carol", "dave"])?;
    let (carol, dave) = (rfp(&w.key("carol")), rfp(&w.key("dave")));
    w.pull("alice")?;
    for who in ["carol", "dave"] {
        driver::revoke(w.m("alice"), who, &Revoke::default())
            .need(&format!("alice revokes {who}"))?;
    }
    w.commit_push("alice", "revoke carol and dave")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the removals")?;
    let held = driver::pq_records(w.m("bob")).ok_or("bob's trust file reads by the grammar")?;
    if !(held.counts_removed(&carol) && held.counts_removed(&dave)) {
        return Err("control: bob's machine records both removals".into());
    }
    let bundle = w.bundle_of("dave")?;
    w.pull("alice")?;
    driver::authorize(w.m("alice"), &bundle, "carol", &Confirm::Yes)
        .need("alice authorizes dave's bundle under the name carol")?;
    w.commit_push("alice", "dave's key under carol's name")?;
    w.pull("bob")?;
    let load = driver::load(w.m("bob"));
    if load.ok {
        return Err("control: bob's load of the vault that lists dave's removed key loads".into());
    }
    Ok((w, carol, dave))
}

/// C2 of the review of the move's recovery (SPEC.md, Display: `murk trust
/// --re-add` in a 4.0 vault takes the full recipient fingerprint or the
/// public key, never a name): the names in the vault under review are its
/// signer's word. alice, a trusted signer, authorizes dave's bundle under
/// the name carol, and bob, who means to re-add carol, runs `murk trust --yes
/// --re-add carol`. It is refused, naming the key forms it takes, and writes
/// nothing: both removals stand and the vault still does not load.
///
/// Mutant: resolve a `--re-add` argument through the names in the vault under
/// review, as 3.x does.
#[test]
fn row_pq_t_readd_key_only() {
    check("PQ-T-readd-key-only", |p| {
        let (w, carol, dave) = readd_name_world()?;
        let bob = w.m("bob");
        let before = snapshot(bob);
        p.reached();
        let named = driver::trust_re_add(bob, "carol");
        refused(
            p,
            "`murk trust --yes --re-add carol`, a name",
            &named,
            bob,
            &before,
        );
        p.target(
            named.says("takes no name") && named.says("fingerprint"),
            format!(
                "the refusal says a 4.0 vault takes no name: {}",
                named.summary()
            ),
        );
        p.target(
            driver::pq_records(bob)
                .is_some_and(|r| r.counts_removed(&carol) && r.counts_removed(&dave)),
            "carol's and dave's removals stand",
        );
        p.target(
            driver::load(bob).refused(),
            "bob's load of the vault that lists dave's key is still refused",
        );
        Ok(())
    });
}

/// C2, the other half: `murk trust --yes --re-add` with dave's full
/// fingerprint, in the world of `PQ-T-readd-key-only`, prints the name the
/// vault gives the key beside the key it re-adds, so a log of the run shows
/// that the vault calls dave's key carol. It lifts dave's removal only, and
/// the vault loads.
///
/// Mutant: print the re-added key without the name the vault gives it.
#[test]
fn row_pq_t_readd_key_only_named() {
    check("PQ-T-readd-key-only:named", |p| {
        let (w, carol, dave) = readd_name_world()?;
        let bob = w.m("bob");
        p.reached();
        let by_key = driver::trust_re_add(bob, &dave);
        p.target(
            by_key.ok,
            format!(
                "`--re-add` of dave's full fingerprint is accepted: {}",
                by_key.summary()
            ),
        );
        p.target(
            by_key.says(&format!("{dave} (the vault names it \"carol\")")),
            format!(
                "the output shows the name beside the key it re-adds: {}",
                by_key.stderr
            ),
        );
        p.target(
            driver::pq_records(bob)
                .is_some_and(|r| !r.counts_removed(&dave) && r.counts_removed(&carol)),
            "dave's removal is lifted and carol's stands",
        );
        p.target(driver::load(bob).ok, "the vault loads after the re-add");
        Ok(())
    });
}

/// SPEC.md line 1300: "Liveness covers missing provenance only: a vault that
/// breaks rule 3, the rollback rule or the format rules is still refused."
///
/// alice, bob, carol and dave load the team vault, and bob saves a later
/// vault that dave loads (the control: a pinned signer's vault loads). Then
/// three vaults signed by bob, whom dave pinned, are tried on dave's machine:
/// one that pairs bob's signer fingerprint with a second recipient (rule 3),
/// one that is an older revision (the rollback rule) and one with its
/// signature stripped (the format rules). Each is refused, with the trust
/// files unchanged.
///
/// Mutant: skip the structural checks of a vault whose signer is pinned.
#[test]
fn row_pq_t_liveness_structural() {
    check("PQ-T-liveness:structural", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let (bob_key, carol) = (w.key("bob"), w.key("carol"));
        w.pull("bob")?;
        driver::add(w.m("bob"), "LATER", "1", None).need("bob saves a later vault")?;
        w.commit_push("bob", "a later vault")?;
        w.pull("dave")?;
        let dave = w.m("dave");
        driver::load(dave).need("dave loads a later vault signed by a pinned signer")?;
        let latest = w.vault("dave")?;
        let older = dave.vault_at("HEAD~1");
        p.require(!older.is_empty(), "git holds the revision before bob's")?;

        let mut two = latest.clone();
        two.set_binding(&carol.recipient_fp(), &bob_key.verifying_key());
        bump_generation(&mut two);
        two.sign(&bob_key);
        let stripped = oracles::p8_variants(&latest, &bob_key)
            .into_iter()
            .find(|(what, _)| *what == "unsigned")
            .map(|(_, bytes)| bytes)
            .ok_or("no unsigned variant")?;
        let forged = [
            (
                "a vault that pairs bob's signer fingerprint with a second recipient (rule 3)",
                two.bytes(),
            ),
            ("an older revision (the rollback rule)", older),
            (
                "a vault with its signature stripped (the format rules)",
                stripped,
            ),
        ];

        p.reached();
        for (what, bytes) in forged {
            w.put("dave", &bytes)?;
            let before = snapshot(dave);
            let ran = driver::load(dave);
            refused(p, &format!("dave's load of {what}"), &ran, dave, &before);
            w.git("dave", &["checkout", "--", ".murk"])?;
        }
        Ok(())
    });
}

// ── PQ-T-trust-new-keys (SPEC.md rule 9, A new key in `murk trust`) ──

/// `by`'s own code giving `prod` a key it made: a fresh key and epoch
/// wrapped to `prod`'s members alice and carol, `STRIPE` dropped (its sealed
/// value is under the old key, which only a member could seal again), the
/// file numbered `step` above `v` and signed by `by`. Returns the file and
/// the new epoch in hex.
fn new_prod_key(w: &World, v: &Vault4, by: &Member, step: u64) -> Result<(Vault4, String), String> {
    new_prod_key_to(w, v, by, step, &["alice", "carol"])
}

/// As [`new_prod_key`], wrapped to the people `to`.
fn new_prod_key_to(
    w: &World,
    v: &Vault4,
    by: &Member,
    step: u64,
    to: &[&str],
) -> Result<(Vault4, String), String> {
    let mut v = v.clone();
    let id = v.vault_id().ok_or("the vault has no id")?;
    let key: [u8; 32] = rand::random();
    let epoch: [u8; 16] = rand::random();
    let to: Vec<_> = to.iter().map(|who| w.key(who).recipient()).collect();
    let mut envelope = Json::obj();
    envelope.set("epoch", Json::str(vault4::to_hex(&epoch)));
    envelope.set(
        "wrap",
        Json::str(vault4::b64(&vault4::wrap(
            &to,
            &id,
            &Aud::Group("prod".into()),
            &epoch,
            &key,
        ))),
    );
    v.json
        .at_mut(&["envelopes", "groups"])
        .ok_or("the vault has no group envelopes")?
        .set("prod", envelope);
    if let Some(secrets) = v.json.get_mut("secrets") {
        secrets.remove("STRIPE");
    }
    let next = v.generation() + step;
    v.json.set("generation", Json::num(next));
    v.sign(by);
    Ok((v, vault4::to_hex(&epoch)))
}

/// The review line `murk trust` prints for a new key of `prod` made by
/// `who`, with what this machine's records say of them.
fn made_by(w: &World, who: &str, standing: &str) -> String {
    let key = w.key(who);
    format!(
        "made by {who} (recipient {}, signer {}): {standing}",
        rfp(&key),
        key.signer_fp()
    )
}

/// `murk trust` on alice's terminal, answering `answers`, with `env` set.
fn trust_tty(w: &World, env: &[(&str, &str)], answers: &[&str]) -> Ran {
    let answers: Vec<String> = answers.iter().map(ToString::to_string).collect();
    super::terminal::on_terminal(w.m("alice"), &["trust".to_string()], env, &answers, false)
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, A new key in `murk trust`:
/// "the review lists every audience key the vault brings that this
/// machine's records do not hold: the audience, the epoch and its maker,
/// with whether the maker is a member of that audience in this machine's
/// records". bob, outside `prod`, gives `prod` a key he made; alice's
/// terminal review names it as bob's, not a member's. A first trust on a
/// machine with no records lists `shared` and `prod`, with no records to
/// judge their maker by. The decisive step is alice's terminal review.
///
/// Mutant: the review does not list the new keys.
#[test]
fn row_pq_t_trust_new_keys_review() {
    check("PQ-T-trust-new-keys:review", |p| {
        let mut w = prod_world()?;
        let fresh = w.fresh("dave-new", "dave")?;
        let (v, epoch) = new_prod_key(&w, &w.vault("alice")?, &w.key("bob"), 1)?;
        w.put("alice", &v.bytes())?;
        let alice = w.m("alice");
        let before = snapshot(alice);

        p.reached();
        let ran = trust_tty(&w, &[], &["n"]);
        p.note(format!("alice's review, answered no: {}", ran.summary()));
        p.target(
            ran.says(&format!("group prod epoch {epoch}")),
            "the review names prod's new key and its epoch",
        );
        p.target(
            ran.says(&made_by(
                &w,
                "bob",
                "NOT a member of group prod on this machine",
            )),
            "the review names bob as its maker, not a member of prod here",
        );
        refused(p, "alice's declined review", &ran, alice, &before);

        let first = driver::trust(&fresh);
        p.note(format!("a first trust: {}", first.summary()));
        p.target(first.ok, "a first trust under --yes accepts the vault");
        p.target(
            first.says("shared epoch") && first.says("group prod epoch"),
            "a first trust lists the keys of shared and prod",
        );
        p.target(
            first.says("no trust records on this machine to judge the maker by"),
            "a first trust says it has no records to judge their maker by",
        );
        Ok(())
    });
}

/// SPEC.md rule 9, A new key in `murk trust`: "`murk trust --yes` refuses a
/// vault that brings a key whose maker is not a member of its audience in
/// this machine's records, names the audience and the maker, and writes
/// nothing; so does `murk trust` in agent context, under `MURK_STRICT` and
/// with no terminal". bob, outside `prod`, gives `prod` a key he made:
/// alice's load refuses it and names `murk trust`; `murk trust --yes`,
/// `MURK_AGENT` and `MURK_STRICT` at a terminal, and a pipe all refuse, and
/// the vault and the trust files stay byte for byte. The decisive step is
/// `murk trust --yes`.
///
/// Mutant: `murk trust` takes a key made outside its audience like any other.
#[test]
fn row_pq_t_trust_new_keys_yes() {
    check("PQ-T-trust-new-keys:yes", |p| {
        let w = prod_world()?;
        let (v, _) = new_prod_key(&w, &w.vault("alice")?, &w.key("bob"), 1)?;
        w.put("alice", &v.bytes())?;
        let alice = w.m("alice");
        let load = driver::load(alice);
        p.require(
            !load.ok && load.says("new key") && load.says("murk trust"),
            format!(
                "control: alice's load refuses bob's key and names `murk trust`: {}",
                load.summary()
            ),
        )?;
        let before = snapshot(alice);

        p.reached();
        let yes = driver::trust(alice);
        refused(p, "murk trust --yes", &yes, alice, &before);
        p.target(
            yes.says("group prod")
                && yes.says(&format!(
                    "(recipient {}, signer {})",
                    rfp(&w.key("bob")),
                    w.key("bob").signer_fp()
                ))
                && yes.says("not a member"),
            format!(
                "the --yes refusal names prod and bob as a non-member: {}",
                yes.summary()
            ),
        );
        for (what, env) in [
            ("MURK_AGENT at a terminal", ("MURK_AGENT", "1")),
            ("MURK_STRICT at a terminal", ("MURK_STRICT", "1")),
        ] {
            let ran = trust_tty(&w, &[env], &["y", "n"]);
            refused(p, &format!("murk trust under {what}"), &ran, alice, &before);
        }
        let piped = driver::murk_in(alice, &["trust"], "y\nn\n");
        refused(p, "murk trust with no terminal", &piped, alice, &before);
        p.target(
            !driver::load(alice).ok,
            "alice's load still refuses bob's key",
        );
        Ok(())
    });
}

/// SPEC.md rule 9, A new key in `murk trust`: a key the user accepts at a
/// terminal is recorded as the audience's current key, so the next load
/// takes it; its maker stays outside the audience, so a later key of
/// theirs is judged anew. bob, outside `prod`, gives `prod` a key he made;
/// alice accepts it at her terminal and loads; bob's next key for `prod` is
/// refused by her load and by `murk trust --yes`. The decisive step is her
/// load after the acceptance.
///
/// Mutant: `murk trust` does not record the epochs it accepts.
#[test]
fn row_pq_t_trust_new_keys_accepted() {
    check("PQ-T-trust-new-keys:accepted", |p| {
        let w = prod_world()?;
        let bob = w.key("bob");
        let (v, _) = new_prod_key(&w, &w.vault("alice")?, &bob, 1)?;
        w.put("alice", &v.bytes())?;
        let alice = w.m("alice");
        p.require(
            !driver::load(alice).ok,
            "control: alice's load refuses bob's key",
        )?;
        trust_tty(&w, &[], &["y", "n"]).need("alice accepts bob's key at her terminal")?;

        p.reached();
        let load = driver::load(alice);
        p.target(
            load.ok,
            format!("alice loads the key she accepted: {}", load.summary()),
        );
        let (again, _) = new_prod_key(&w, &v, &bob, 1)?;
        w.put("alice", &again.bytes())?;
        let before = snapshot(alice);
        let load = driver::load(alice);
        p.target(
            !load.ok && load.says("new key"),
            format!("bob's next key for prod is refused: {}", load.summary()),
        );
        refused(
            p,
            "murk trust --yes of bob's next key",
            &driver::trust(alice),
            alice,
            &before,
        );
        Ok(())
    });
}

/// SPEC.md rule 9, A new key in `murk trust`: a key made by a member of its
/// audience is listed and taken under `--yes` as before. carol, a member of
/// `prod`, gives `prod` a key she made in a revision numbered past the
/// counter step, which alice's load refuses until `murk trust`; `murk trust
/// --yes` lists the key as carol's, a member's, and accepts, and alice
/// loads. The decisive step is `murk trust --yes`.
///
/// Mutant: every maker counts as outside the audience.
#[test]
fn row_pq_t_trust_new_keys_member() {
    check("PQ-T-trust-new-keys:member", |p| {
        let w = prod_world()?;
        // carol signs a save first, so the vault carries her own entry.
        driver::add(w.m("carol"), "CAROL", "c", None).need("carol saves a plain value")?;
        w.commit_push("carol", "carol's value")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads carol's save")?;
        let (v, epoch) = new_prod_key(&w, &w.vault("alice")?, &w.key("carol"), 1_000_001)?;
        w.put("alice", &v.bytes())?;
        let alice = w.m("alice");
        let load = driver::load(alice);
        p.require(
            !load.ok && load.says("murk trust"),
            format!(
                "control: alice's load refuses the counter jump: {}",
                load.summary()
            ),
        )?;

        p.reached();
        let ran = driver::trust(alice);
        p.note(format!("murk trust --yes: {}", ran.summary()));
        p.target(ran.ok, "murk trust --yes accepts carol's key");
        p.target(
            ran.says(&format!("group prod epoch {epoch}"))
                && ran.says(&made_by(
                    &w,
                    "carol",
                    "a member of group prod on this machine",
                )),
            "the review lists prod's new key as carol's, a member's",
        );
        p.target(driver::load(alice).ok, "alice loads carol's key");
        Ok(())
    });
}

/// A whole new vault, with a new vault id, that `by` builds with the
/// members of `prod_world` and `prod` holding alice and carol, a fresh key
/// for every audience, signed by `by`. Returns the file.
fn new_id_vault(w: &World, by: &Member) -> Vault4 {
    let (alice, carol) = (w.key("alice"), w.key("carol"));
    Build::new(&[alice.clone(), w.key("bob"), carol.clone(), w.key("dave")])
        .group("prod", &[alice, carol])
        .shared("PLAIN", "plain")
        .file(by)
}

/// SPEC.md rule 9, A new key in `murk trust`, and rule 7, Another vault id at
/// a pinned path: "For a vault id this machine has no records of, at a path
/// whose pin names another post-quantum vault id, the records of that id
/// judge the makers". bob, a vault member outside `prod`, writes a whole new
/// vault (a new vault id) with the same members and `prod`, whose key he
/// made, at alice's path. Her load refuses it; `murk trust --yes` is refused
/// at the identity gate, naming both ids, and `murk trust` in agent context
/// before it, as an agent's trust; neither writes anything; her terminal
/// review shows the id change and
/// bob's standing. A new id made by alice, a member of every audience (as
/// `murk init --pq --from-copy` makes it), is refused under `--yes` as
/// well, and taken by dave's terminal review. The decisive step is alice's
/// terminal review.
///
/// Mutant: judge a vault id with no records here as on a fresh machine.
#[test]
fn row_pq_t_trust_new_keys_new_id() {
    check("PQ-T-trust-new-keys:new-id", |p| {
        let w = prod_world()?;
        let alice = w.m("alice");
        let old = driver::pin_marker(alice)
            .map(|(id, _)| id)
            .ok_or("control: alice's pin holds the marker")?;
        let forged = new_id_vault(&w, &w.key("bob"));
        let new = vault4::to_hex(&forged.vault_id().ok_or("no vault id")?);
        p.require(new != old, "control: bob's vault has a new vault id")?;
        w.put("alice", &forged.bytes())?;
        p.require(
            !driver::load(alice).ok,
            "control: alice's load refuses bob's new vault",
        )?;
        let before = snapshot(alice);
        p.reached();
        let yes = driver::trust(alice);
        refused(p, "murk trust --yes of bob's new id", &yes, alice, &before);
        p.target(
            yes.says(&old) && yes.says(&new) && yes.says("names vault"),
            format!(
                "the refusal is the identity gate's, naming both vault ids: {}",
                yes.summary()
            ),
        );
        let agent = trust_tty(&w, &[("MURK_AGENT", "1")], &["y", "n"]);
        refused(p, "murk trust in agent context", &agent, alice, &before);
        p.target(
            agent.says("murk trust is refused under MURK_AGENT"),
            format!(
                "agent context is refused before the identity gate, as an agent's trust: {}",
                agent.summary()
            ),
        );
        let review = trust_tty(&w, &[], &["n"]);
        refused(p, "alice's declined review", &review, alice, &before);
        p.target(
            review.says(&format!("this machine knows vault id {old} at this path"))
                && review.says(&made_by(
                    &w,
                    "bob",
                    "NOT a member of group prod on this machine",
                )),
            format!(
                "the review shows the id change and bob outside prod: {}",
                review.summary()
            ),
        );

        let honest = new_id_vault(&w, &w.key("alice"));
        let dave = w.m("dave");
        w.put("dave", &honest.bytes())?;
        let before = snapshot(dave);
        let ran = driver::trust(dave);
        refused(
            p,
            "dave's murk trust --yes of alice's new id, made by a member of every audience",
            &ran,
            dave,
            &before,
        );
        p.target(
            ran.says(&old) && ran.says("names vault"),
            format!(
                "an honest id change is refused under --yes at the identity gate too: {}",
                ran.summary()
            ),
        );
        let ran = driver::trust_interactive(dave, false);
        p.target(
            ran.ok,
            format!(
                "dave's terminal review takes a new id made by alice, a member of every audience: {}",
                ran.summary()
            ),
        );
        p.target(driver::load(dave).ok, "dave then loads alice's new id");
        Ok(())
    });
}

/// SPEC.md rule 9, N1: a vault id with no records here, at a path whose pin
/// names another post-quantum id, is judged by that id's records as a vault
/// of that id; a group it lacks is a deletion by its maker; once accepted,
/// its records take the groups it lacks as deleted. bob, a vault member
/// outside `prod`, writes a new vault id at alice's path with the same
/// members and no `prod`: `murk trust --yes` refuses it at the identity gate
/// and writes nothing, and alice's declined review shows what the old id's
/// records refuse (bob deletes `prod`, which he is not in). alice accepts it
/// at her terminal. bob's next revision of the new id makes `prod` again with
/// himself in it and a key he made: alice's load, on the records that
/// acceptance wrote, refuses it, and so do `murk trust --yes` and her save.
/// A group neither id knew, made the same way, loads. The decisive step is
/// alice's declined review.
///
/// Mutants: the new-id judgement checks only the makers of new keys; the
/// accepted new id takes no group from the old id's records.
#[test]
fn row_pq_t_trust_new_keys_new_id_recreate() {
    check("PQ-T-trust-new-keys:new-id-recreate", |p| {
        let w = prod_world()?;
        let alice = w.m("alice");
        let (a, b, c, d) = (w.key("alice"), w.key("bob"), w.key("carol"), w.key("dave"));
        let z1 = Build::new(&[a, b.clone(), c, d])
            .shared("PLAIN", "plain")
            .file(&b);
        let mut recreated = z1.clone();
        forge_group(&mut recreated, &b, "prod")?;
        let mut fresh_group = z1.clone();
        forge_group(&mut fresh_group, &b, "ops")?;
        w.put("alice", &z1.bytes())?;
        let before = snapshot(alice);
        let old = driver::pin_marker(alice)
            .map(|(id, _)| id)
            .ok_or("control: alice's pin holds the marker")?;
        p.reached();
        let yes = driver::trust(alice);
        refused(
            p,
            "murk trust --yes of bob's new id without prod",
            &yes,
            alice,
            &before,
        );
        p.target(
            yes.says(&old) && yes.says("names vault"),
            format!("the refusal is the identity gate's: {}", yes.summary()),
        );
        let review = trust_tty(&w, &[], &["n"]);
        refused(
            p,
            "alice's declined review of bob's new id without prod",
            &review,
            alice,
            &before,
        );
        p.target(
            review.says("prod"),
            format!("the review names prod: {}", review.summary()),
        );
        trust_tty(&w, &[], &["y", "n"]).need("alice accepts bob's new id at her terminal")?;
        driver::load(alice).need("alice loads the new id she accepted")?;
        w.put("alice", &recreated.bytes())?;
        let before = snapshot(alice);
        let load = driver::load(alice);
        refused(
            p,
            "alice's load of prod made again by bob",
            &load,
            alice,
            &before,
        );
        refused(
            p,
            "murk trust --yes of prod made again by bob",
            &driver::trust(alice),
            alice,
            &before,
        );
        let add = driver::add(alice, "NEWPROD", "v", Some("prod"));
        p.target(
            !add.ok,
            format!(
                "alice's save of a prod value on it is refused: {}",
                add.summary()
            ),
        );
        w.put("alice", &fresh_group.bytes())?;
        let ops = driver::load(alice);
        p.target(
            ops.ok,
            format!(
                "a group neither id knew, made by bob with himself in it, loads: {}",
                ops.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 9, N1: "When such a vault is accepted, its records take
/// the old id's groups that it does not hold … as its own
/// `deleted_groups`". As in `PQ-T-trust-new-keys:new-id-recreate`, alice
/// accepts at her terminal bob's new vault id without `prod`; then, with no
/// review in between, her load of bob's next revision of the new id, which
/// makes `prod` again with himself in it, is refused on the records the
/// acceptance wrote. The decisive step is that load.
///
/// Mutant: the accepted new id takes no group from the old id's records.
#[test]
fn row_pq_t_trust_new_keys_new_id_seeded() {
    check("PQ-T-trust-new-keys:new-id-seeded", |p| {
        let w = prod_world()?;
        let alice = w.m("alice");
        let (a, b, c, d) = (w.key("alice"), w.key("bob"), w.key("carol"), w.key("dave"));
        let z1 = Build::new(&[a, b.clone(), c, d])
            .shared("PLAIN", "plain")
            .file(&b);
        let mut recreated = z1.clone();
        forge_group(&mut recreated, &b, "prod")?;
        w.put("alice", &z1.bytes())?;
        trust_tty(&w, &[], &["y", "n"]).need("alice accepts bob's new id at her terminal")?;
        driver::load(alice).need("alice loads the new id she accepted")?;
        w.put("alice", &recreated.bytes())?;
        let before = snapshot(alice);

        p.reached();
        let load = driver::load(alice);
        refused(
            p,
            "alice's load of prod made again by bob",
            &load,
            alice,
            &before,
        );
        Ok(())
    });
}

/// bob's new vault id without `prod`, trusted on alice's machine at a path
/// outside git first, so the new id has records there that lack `prod`, and
/// then put at alice's checkout, whose pin names the old id. Returns the
/// world, bob's next revision of the new id, which makes `prod` again with
/// himself in it, and the old vault id.
fn known_new_id() -> Result<(World, Vault4, String), String> {
    let w = prod_world()?;
    let alice = w.m("alice");
    // Read before the new id has a pin of its own at another path.
    let old = driver::pin_marker(alice)
        .map(|(id, _)| id)
        .ok_or("control: alice's pin holds the marker")?;
    let (a, b, c, d) = (w.key("alice"), w.key("bob"), w.key("carol"), w.key("dave"));
    let z1 = Build::new(&[a, b.clone(), c, d])
        .shared("PLAIN", "plain")
        .file(&b);
    let mut recreated = z1.clone();
    forge_group(&mut recreated, &b, "prod")?;
    let elsewhere = w.root.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).map_err(|e| e.to_string())?;
    let other = elsewhere.join(".murk");
    std::fs::write(&other, z1.bytes()).map_err(|e| e.to_string())?;
    let other = other.display().to_string();
    driver::murk(alice, &["trust", "--yes", "--vault", &other])
        .need("control: alice's machine trusts bob's new id outside git")?;
    driver::murk(alice, &["export", "--json", "--vault", &other])
        .need("control: the new id has records on alice's machine")?;
    w.put("alice", &z1.bytes())?;
    Ok((w, recreated, old))
}

/// SPEC.md rule 9, N1, for a new vault id this machine already holds
/// records of: every vault id change at a pinned path is judged by the old
/// id's records, and the old id's groups are seeded into the new id's
/// records without clearing what they hold. bob, outside `prod`, writes a
/// new vault id without `prod`; alice's machine first trusts it at another
/// path outside git, where nothing judges it, so the new id's records lack
/// `prod`. At her checkout, whose pin names the old id, `murk trust --yes`
/// is refused at the identity gate and writes nothing; she accepts it at her
/// terminal; then her load of bob's revision of the new id that makes `prod`
/// again is refused. The decisive step is `murk trust --yes` at the
/// checkout.
///
/// Mutant: only a vault id with no records here is judged by the old id's
/// records.
#[test]
fn row_pq_t_trust_new_keys_known_id() {
    check("PQ-T-trust-new-keys:known-id", |p| {
        let (w, recreated, old) = known_new_id()?;
        let alice = w.m("alice");
        let before = snapshot(alice);

        p.reached();
        let yes = driver::trust(alice);
        refused(
            p,
            "murk trust --yes of the known new id at the checkout",
            &yes,
            alice,
            &before,
        );
        p.target(
            yes.says(&old) && yes.says("names vault"),
            format!("the refusal is the identity gate's: {}", yes.summary()),
        );
        trust_tty(&w, &[], &["same", "y", "n"]).need("alice accepts the new id at her terminal")?;
        w.put("alice", &recreated.bytes())?;
        let before = snapshot(alice);
        let load = driver::load(alice);
        refused(
            p,
            "alice's load of prod made again by bob",
            &load,
            alice,
            &before,
        );
        Ok(())
    });
}

/// SPEC.md rule 9, N1, and rule 7, The marker: only a write that judged the
/// vault by the old id's records replaces the pin's marker of that id. With
/// bob's known new id at alice's checkout (as in
/// `PQ-T-trust-new-keys:known-id`), alice answers the place decision "same"
/// and then declines the trust: the place is listed, and a load there is
/// still refused at the identity gate, which names the old id, because the
/// declined review never moved the marker. `murk trust --yes` finds the
/// marker of the old id and refuses at the gate. The decisive step is that
/// load.
///
/// Mutant: every write replaces a marker of another post-quantum id.
#[test]
fn row_pq_t_trust_new_keys_marker_kept() {
    check("PQ-T-trust-new-keys:marker-kept", |p| {
        let (w, _, old) = known_new_id()?;
        let alice = w.m("alice");
        let declined = trust_tty(&w, &[], &["same", "n"]);
        p.require(
            !declined.ok,
            format!(
                "control: alice declines at her terminal: {}",
                declined.summary()
            ),
        )?;

        p.reached();
        let load = driver::load(alice);
        p.target(
            !load.ok && load.says(&old) && load.says("names vault"),
            format!(
                "after a declined review a load at the listed place is still refused at the identity gate: {}",
                load.summary()
            ),
        );
        let again = driver::trust(alice);
        p.target(
            !again.ok && again.says(&old) && again.says("names vault"),
            format!(
                "after a declined review and a load, murk trust --yes still finds the old id's marker: {}",
                again.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 9, A new key in `murk trust`: "Under the lock set the
/// records are read again and the new keys judged again", for a new vault
/// id judged by the records of the id the pin at its path names. dave's
/// terminal review of alice's new id passes on those records, then waits
/// before the lock set; meanwhile the old id's trust file stops reading.
/// Under the lock the judgement differs, so the trust is refused as changed
/// while deciding, and nothing is written for the new id. The decisive step
/// is the trust's write under the lock.
///
/// Mutant: under the lock, judge again only a vault id's own records.
#[test]
fn row_pq_t_trust_new_keys_new_id_locked() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-trust-new-keys:new-id-locked",
            "needs test-hooks (the pause hooks)",
        );
        return;
    }
    check("PQ-T-trust-new-keys:new-id-locked", |p| {
        use std::time::{Duration, Instant};
        let w = prod_world()?;
        let dave = w.m("dave").clone();
        let old = driver::pin_marker(&dave)
            .map(|(id, _)| id)
            .ok_or("control: dave's pin holds the marker")?;
        let old_file = driver::pq_file_of(&dave, &old).ok_or("no trust file for the old id")?;
        let honest = new_id_vault(&w, &w.key("alice"));
        let new = vault4::to_hex(&honest.vault_id().ok_or("no vault id")?);
        w.put("dave", &honest.bytes())?;
        let before = dave.vault();
        let pause = w.root.path().join("pause");
        std::fs::create_dir_all(&pause).map_err(|e| e.to_string())?;
        let pause_s = pause.display().to_string();
        let at = dave.clone();
        let trusting = std::thread::spawn(move || {
            super::terminal::on_terminal(
                &at,
                &["trust".to_string()],
                &[("MURK_TEST_PAUSE_BEFORE_LOCK", &pause_s)],
                &["y".to_string(), "n".to_string()],
                false,
            )
        });
        let t = Instant::now();
        while !pause.join("paused").exists() {
            if t.elapsed() > Duration::from_secs(90) {
                return Err("the trust never reached the lock".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        p.reached();
        std::fs::write(&old_file, b"damaged").map_err(|e| e.to_string())?;
        std::fs::write(pause.join("resume"), b"").map_err(|e| e.to_string())?;
        let ran = trusting
            .join()
            .map_err(|_| "the trusting thread panicked")?;
        p.target(
            ran.refused() && ran.says("changed while you were deciding"),
            format!(
                "the trust is refused as changed while deciding: {}",
                ran.summary()
            ),
        );
        p.target(
            driver::pq_file_of(&dave, &new).is_none_or(|f| !f.exists()),
            "no trust file is written for the new id",
        );
        p.target(dave.vault() == before, "the vault file is as it was");
        Ok(())
    });
}

/// SPEC.md rule 9, A new key in `murk trust`: "When the vault puts a key in
/// the audience that the records do not, the review says that accepting
/// it adds them, and when that is the maker, that accepting makes the
/// maker a member". bob, outside `prod`, gives `prod` a key he made and
/// lists himself in it; alice's terminal review says that accepting makes
/// him a member of `prod`; she declines and nothing is written. The
/// decisive step is the review.
///
/// Mutant: the review does not say that accepting makes the maker a member.
#[test]
fn row_pq_t_trust_new_keys_join() {
    check("PQ-T-trust-new-keys:join", |p| {
        let w = prod_world()?;
        let bob = w.key("bob");
        let (mut v, epoch) =
            new_prod_key_to(&w, &w.vault("alice")?, &bob, 1, &["alice", "carol", "bob"])?;
        let me = rfp(&bob);
        forge::edit_meta(&mut v, &bob, |meta| {
            if let Some(prod) = meta
                .get_mut("groups")
                .and_then(|g| g.get_mut("prod"))
                .and_then(serde_json::Value::as_array_mut)
            {
                prod.push(serde_json::json!(me));
            }
        })?;
        w.put("alice", &v.bytes())?;
        let alice = w.m("alice");
        p.require(
            !driver::load(alice).ok,
            "control: alice's load refuses bob's self-join",
        )?;
        let before = snapshot(alice);

        p.reached();
        let ran = trust_tty(&w, &[], &["n"]);
        p.note(format!("alice's review, answered no: {}", ran.summary()));
        p.target(
            ran.says(&format!("group prod epoch {epoch}"))
                && ran.says("accepting it makes its maker a member of group prod on this machine"),
            "the review says that accepting bob's key makes him a member of prod",
        );
        refused(p, "alice's declined review", &ran, alice, &before);
        refused(p, "murk trust --yes", &driver::trust(alice), alice, &before);
        Ok(())
    });
}

/// SPEC.md rule 9, A new key in `murk trust`, and rule 7's recovery: "in
/// the recovery, records existed and cannot be read, so a key the reviewer
/// did not make needs a person". alice's trust file is damaged; bob, outside
/// `prod`, gave `prod` a key. `murk trust --yes` refuses it, says the
/// records that would judge him cannot be read, and writes nothing (the
/// damaged file is not even kept aside); alice's terminal recovery then
/// takes it. The decisive step is `murk trust --yes`.
///
/// Mutant: the recovery judges every key as on a fresh machine.
#[test]
fn row_pq_t_trust_new_keys_lost() {
    check("PQ-T-trust-new-keys:lost", |p| {
        let w = prod_world()?;
        let (v, _) = new_prod_key(&w, &w.vault("alice")?, &w.key("bob"), 1)?;
        w.put("alice", &v.bytes())?;
        let alice = w.m("alice");
        let file = driver::pq_file(alice).ok_or("alice has no trust file")?;
        std::fs::write(&file, b"damaged").map_err(|e| e.to_string())?;
        let before = snapshot(alice);

        p.reached();
        let yes = driver::trust(alice);
        refused(p, "murk trust --yes in the recovery", &yes, alice, &before);
        p.target(
            yes.says("group prod") && yes.says("cannot be read"),
            format!(
                "the refusal names prod and says its maker cannot be judged: {}",
                yes.summary()
            ),
        );
        p.target(
            driver::bad_files(alice).is_empty(),
            "nothing was kept aside: the recovery did not start",
        );
        let ran = trust_tty(&w, &[], &["y", "n"]);
        p.target(
            ran.ok && driver::load(alice).ok,
            format!(
                "alice's terminal recovery takes the vault, which then loads: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

// ── Self-checks of this file's forgeries ──
//
// They run in every build and need no 4.0 murk: each shows that a vault the
// rows forge is well formed (it verifies, the oracles accept it, and it has
// exactly the change the row attributes to it), so a refusal the row waits for
// is a refusal of the attack and not of a malformed file.

/// The vault `prod_world` leaves: alice, bob and carol, with `prod` holding
/// alice and carol and the value `STRIPE`, signed by alice.
fn built_prod() -> (Vault4, Vec<Member>) {
    let people: Vec<Member> = ["alice", "bob", "carol"]
        .into_iter()
        .map(Member::new)
        .collect();
    let v = Build::new(&people)
        .group("prod", &[people[0].clone(), people[2].clone()])
        .shared("PLAIN", "plain")
        .grouped("prod", "STRIPE", "sk-prod")
        .file(&people[0]);
    (v, people)
}

/// A forged deletion verifies under its forger's entry, removes the group
/// from the meta, the envelopes and the values, marks the value only when
/// asked, and is numbered above the file it edits; the marker removal of
/// [`strip_markers`] leaves the rest as it was.
#[test]
fn a_forged_deletion_is_a_signed_vault_without_the_group() {
    let (original, people) = built_prod();
    let (bob, alice) = (&people[1], &people[0]);
    let prod = Aud::Group("prod".into());
    assert!(original.envelope(&prod).is_some());

    let mut marked = original.clone();
    let held = forge_deletion(&mut marked, bob, "prod", true).unwrap();
    assert_eq!(held, ["STRIPE"]);
    assert!(marked.signature_verifies());
    assert_eq!(marked.sig().map(|s| s.0), Some(rfp(bob)));
    assert_eq!(marked.generation(), original.generation() + 1);
    assert!(marked.envelope(&prod).is_none());
    assert!(!marked.secret_names().contains("STRIPE"));
    assert!(marked.secret_names().contains("PLAIN"));
    assert!(marked.revoked_at("STRIPE").is_some());
    assert!(marked.meta(alice).unwrap().groups.is_empty());
    let found = oracles::state(&marked, &marked.bytes(), alice, &people, &[]);
    assert!(found.is_empty(), "{found:#?}");

    let mut bare = original;
    forge_deletion(&mut bare, bob, "prod", false).unwrap();
    assert!(bare.revoked_at("STRIPE").is_none());
    let mut stripped = marked;
    assert_eq!(strip_markers(&mut stripped), ["STRIPE"]);
    stripped.sign(bob);
    assert!(stripped.signature_verifies());
    assert!(stripped.revoked_at("STRIPE").is_none());
    assert_eq!(stripped.secret_names(), bare.secret_names());
}

/// A forged group has its creator alone in it: the meta lists them, the
/// envelope opens for them and for nobody else, the epoch is its own, and the
/// file verifies and is numbered above the one it edits.
#[test]
fn a_forged_group_has_its_creator_alone_in_it() {
    let people: Vec<Member> = ["alice", "bob", "carol"]
        .into_iter()
        .map(Member::new)
        .collect();
    let (alice, bob) = (&people[0], &people[1]);
    let mut v = Build::new(&people).shared("PLAIN", "plain").file(alice);
    forge_group(&mut v, bob, "prod").unwrap();
    let prod = Aud::Group("prod".into());
    assert!(v.signature_verifies());
    assert_eq!(v.generation(), 2);
    let meta = v.meta(alice).unwrap();
    assert_eq!(
        meta.groups.get("prod"),
        Some(&std::collections::BTreeSet::from([rfp(bob)]))
    );
    assert!(v.audience_key(&prod, bob).is_some());
    assert!(v.audience_key(&prod, alice).is_none());
    let found = oracles::state(&v, &v.bytes(), alice, &people, &[]);
    assert!(found.is_empty(), "{found:#?}");
}

/// `v` with group `group` given to `who` under a fresh key and epoch that
/// `by` made, the group's values (which `by` may not open) removed,
/// numbered one above `v` and signed by `by`. Returns the file and the
/// epoch.
pub(super) fn group_key_to(
    w: &World,
    v: &Vault4,
    by: &Member,
    group: &str,
    who: &[&str],
) -> Result<(Vault4, String), String> {
    let mut v = v.clone();
    let id = v.vault_id().ok_or("no vault id")?;
    let aud = Aud::Group(group.into());
    let key: [u8; 32] = rand::random();
    let epoch: [u8; 16] = rand::random();
    let to: Vec<_> = who.iter().map(|n| w.key(n).recipient()).collect();
    let mut env = Json::obj();
    env.set("epoch", Json::str(vault4::to_hex(&epoch)));
    env.set(
        "wrap",
        Json::str(vault4::b64(&vault4::wrap(&to, &id, &aud, &epoch, &key))),
    );
    let envelopes = v.json.at_mut(&["envelopes"]).ok_or("no envelopes")?;
    if envelopes.get("groups").is_none() {
        envelopes.set("groups", Json::obj());
    }
    envelopes
        .get_mut("groups")
        .ok_or("no group envelopes")?
        .set(group, env);
    let names: Vec<String> = v
        .json
        .get("secrets")
        .map(|s| s.entries().iter().map(|(n, _)| n.clone()).collect())
        .unwrap_or_default();
    if let Some(s) = v.json.get_mut("secrets") {
        for n in names {
            if s.at(&[n.as_str(), "grouped", group]).is_some() {
                s.remove(&n);
            }
        }
    }
    v.json.set("generation", Json::num(v.generation() + 1));
    let mut members: Vec<String> = who.iter().map(|n| rfp(&w.key(n))).collect();
    members.sort();
    forge::edit_meta(&mut v, by, |m| {
        m["groups"][group] = serde_json::json!(members);
    })?;
    v.set_binding(&by.recipient_fp(), &by.verifying_key());
    v.sign(by);
    Ok((v, vault4::to_hex(&epoch)))
}

/// The groups of `branch`'s mark in `m`'s trust file, as JSON.
pub(super) fn mark_groups(m: &Machine, branch: &str) -> serde_json::Value {
    driver::pq_json(m).map_or(serde_json::Value::Null, |j| {
        j["groups_at_mark"][branch].clone()
    })
}

pub(super) fn lists(v: &serde_json::Value, fp: &str) -> bool {
    v.as_array()
        .is_some_and(|a| a.iter().any(|k| k.as_str() == Some(fp)))
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, a group as recorded here:
/// membership at another branch's mark gives no standing in a group the
/// recorded groups hold. alice puts bob in `prod` on `feature` (its mark
/// lists him there), revokes him from the vault on `main`, then authorizes
/// him again, to the vault only. bob then puts himself in `main`'s `prod`
/// with a key he made: alice's load is refused naming bob, and her
/// `murk add --group prod` on it seals nothing under his key.
///
/// Mutant: the group judgement of the first fix: every branch's mark counts
/// for every group, and a removal leaves the marks as they were.
#[test]
fn row_pq_t_group_mark_only_readd() {
    check("PQ-T-group-mark-only:readd", |p| {
        let w = prod_world()?;
        let bob = w.key("bob");
        let bob_fp = rfp(&bob);
        w.branch("alice", "feature")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod on feature")?;
        w.commit_push("alice", "bob in prod on feature")?;
        p.require(
            lists(&mark_groups(w.m("alice"), "feature")["prod"], &bob_fp),
            "feature's mark lists bob in prod",
        )?;
        w.checkout("alice", "main")?;
        driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
        w.commit_push("alice", "revoke bob")?;
        let bundle = w.bundle_of("bob")?;
        driver::authorize(w.m("alice"), &bundle, "bob", &Confirm::Yes)
            .need("alice authorizes bob again")?;
        w.commit_push("alice", "re-add bob")?;
        let v = w.vault("alice")?;
        p.require(
            driver::pq_records(w.m("alice")).is_some_and(|r| !r.counts_removed(&bob_fp))
                && v.meta(&w.key("alice"))
                    .is_some_and(|m| m.groups.get("prod").is_some_and(|g| !g.contains(&bob_fp))),
            "bob is a member of the vault again, and main's prod does not hold him",
        )?;
        let (f, epoch) = group_key_to(&w, &v, &bob, "prod", &["alice", "bob", "carol"])?;
        w.put("alice", &f.bytes())?;
        p.reached();
        let load = driver::load(w.m("alice"));
        p.note(format!(
            "alice loads bob's self-add to prod: {}",
            load.summary()
        ));
        p.target(
            !load.ok && load.says("prod") && load.says(&bob_fp),
            format!(
                "alice's load of bob's self-add to main's prod is refused naming him: {}",
                load.summary()
            ),
        );
        let add = driver::add(w.m("alice"), "NEWPROD", "main-prod", Some("prod"));
        p.target(!add.ok, "alice's save of a prod value on it is refused");
        p.target(
            Vault4::parse(&w.m("alice").vault()).is_ok_and(|v| {
                !v.secret_names().contains("NEWPROD")
                    && v.envelope(&Aud::Group("prod".into()))
                        .is_some_and(|(e, _)| vault4::to_hex(&e) == epoch)
            }),
            "no value alice stores goes under bob's prod key",
        );
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, a group as recorded here: a
/// removal ends a membership a mark recorded. carol makes `g2` on `feature`
/// with alice and bob; alice's load of it only raises `feature`'s mark, so
/// she holds `g2` only there. alice revokes bob on `main` and authorizes
/// him again, to the vault only. On `other`, a branch she never accepted,
/// bob gives `g2` a key he made: alice's load and her save of a `g2` value
/// there are refused, and `feature`'s mark no longer lists bob in `g2`.
///
/// Mutant: a removal leaves the marks' groups as they were.
#[test]
fn row_pq_t_group_mark_only_removal_cuts() {
    check("PQ-T-group-mark-only:removal-cuts", |p| {
        removal_cuts(p, None, Readd::Authorize).map(|_| ())
    });
}

/// The same scene with alice's revoke stopped once its vault is renamed
/// into place, its removal still pending (rule 12): a pending removal ends
/// bob's membership at the mark as a committed one does, and the re-add
/// after it does not restore it.
///
/// Mutant: a pending removal leaves the marks' groups as they were.
#[test]
fn row_pq_t_group_mark_only_pending_cuts() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-group-mark-only:pending-cuts",
            "needs test-hooks (the stop hook, to stop the revoke with its removal pending)",
        );
        return;
    }
    check("PQ-T-group-mark-only:pending-cuts", |p| {
        removal_cuts(p, Some(driver::StopAt::Rename), Readd::Authorize).map(|_| ())
    });
}

/// The scene of `PQ-T-group-mark-only:removal-cuts`, with alice's revoke of
/// bob stopped at `stop` when given.
/// How `removal_cuts` re-adds bob after his removal.
#[derive(Clone, Copy)]
enum Readd {
    /// `murk circle authorize` with his bundle.
    Authorize,
    /// `murk trust --re-add`.
    Trust,
}

fn removal_cuts(
    p: &mut Probe,
    stop: Option<driver::StopAt>,
    readd: Readd,
) -> Result<World, String> {
    let w = prod_world()?;
    let bob = w.key("bob");
    let bob_fp = rfp(&bob);
    w.branch("alice", "feature")?;
    driver::add(w.m("alice"), "F1", "f", None).need("alice saves on feature")?;
    w.commit_push("alice", "f1")?;
    w.fetch("carol")?;
    w.git(
        "carol",
        &["checkout", "-q", "-B", "feature", "origin/feature"],
    )?;
    driver::load(w.m("carol")).need("carol loads feature")?;
    driver::group_create(w.m("carol"), "g2").need("carol creates g2")?;
    for who in ["alice", "bob"] {
        driver::group_add(w.m("carol"), "g2", who, &Confirm::Yes).need("carol fills g2")?;
    }
    driver::add(w.m("carol"), "G2VAL", "g2-secret", Some("g2")).need("carol stores a g2 value")?;
    w.commit_push("carol", "g2")?;
    w.checkout("alice", "main")?;
    for i in 0..6 {
        driver::add(w.m("alice"), &format!("M{i}"), "m", None).need("alice saves on main")?;
    }
    w.commit_push("alice", "main ahead")?;
    w.checkout("alice", "feature")?;
    w.pull("alice")?;
    driver::load(w.m("alice")).need("alice loads carol's feature")?;
    p.require(
        lists(&mark_groups(w.m("alice"), "feature")["g2"], &bob_fp)
            && driver::pq_json(w.m("alice")).unwrap_or_default()["groups"]
                .get("g2")
                .is_none(),
        "alice holds g2 only at feature's mark, with bob",
    )?;
    w.checkout("alice", "main")?;
    match stop {
        None => {
            driver::revoke(w.m("alice"), "bob", &Revoke::default()).need("alice revokes bob")?;
        }
        Some(at) => {
            let ran = driver::revoke_stopped(w.m("alice"), "bob", at);
            p.require(
                ran.stopped(),
                format!("alice's revoke stops: {}", ran.summary()),
            )?;
            p.require(
                driver::pending_removal(w.m("alice"), &bob_fp),
                "the stopped revoke left bob's removal pending",
            )?;
        }
    }
    w.commit_push("alice", "revoke bob")?;
    if stop.is_some() {
        driver::add(w.m("alice"), "AFTER", "x", None).need("a later save on main")?;
        p.require(
            !driver::pending_removal(w.m("alice"), &bob_fp)
                && driver::pq_records(w.m("alice")).is_some_and(|r| r.counts_removed(&bob_fp)),
            "the later save committed bob's pending removal",
        )?;
        w.commit_push("alice", "after")?;
    }
    p.reached();
    p.target(
        !lists(&mark_groups(w.m("alice"), "feature")["g2"], &bob_fp),
        "once bob's removal is recorded, feature's mark no longer lists him in g2",
    );
    match readd {
        Readd::Authorize => {
            let bundle = w.bundle_of("bob")?;
            driver::authorize(w.m("alice"), &bundle, "bob", &Confirm::Yes)
                .need("alice authorizes bob again")?;
            w.commit_push("alice", "re-add bob")?;
        }
        Readd::Trust => {
            driver::trust_re_add(w.m("alice"), &bob_fp)
                .need("alice re-adds bob with murk trust")?;
        }
    }
    p.require(
        driver::pq_records(w.m("alice")).is_some_and(|r| !r.counts_removed(&bob_fp)),
        "bob is no longer recorded as removed",
    )?;
    p.target(
        !lists(&mark_groups(w.m("alice"), "feature")["g2"], &bob_fp),
        "the re-add puts bob back in no mark",
    );
    w.git(
        "alice",
        &["checkout", "-q", "-B", "other", "origin/feature"],
    )?;
    let v = w.vault("alice")?;
    let (f, epoch) = group_key_to(&w, &v, &bob, "g2", &["alice", "bob", "carol"])?;
    w.put("alice", &f.bytes())?;
    let load = driver::load(w.m("alice"));
    p.note(format!(
        "alice loads bob's g2 key on other: {}",
        load.summary()
    ));
    p.target(
        !load.ok && (matches!(readd, Readd::Trust) || (load.says("g2") && load.says(&bob_fp))),
        format!(
            "alice's load of bob's g2 key on other is refused naming him: {}",
            load.summary()
        ),
    );
    let add = driver::add(w.m("alice"), "NEWG2", "for-g2-only", Some("g2"));
    p.target(!add.ok, "alice's save of a g2 value on other is refused");
    p.target(
        Vault4::parse(&w.m("alice").vault()).is_ok_and(|v| {
            !v.secret_names().contains("NEWG2")
                && v.envelope(&Aud::Group("g2".into()))
                    .is_some_and(|(e, _)| vault4::to_hex(&e) == epoch)
        }),
        "no value alice stores goes under bob's g2 key",
    );
    Ok(w)
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G6, for `murk trust
/// --re-add`: the scene of `PQ-T-group-mark-only:removal-cuts` with bob
/// re-added by `murk trust --re-add` puts him back in no mark, and his new
/// key for `g2` on `other` is refused. alice's `circle authorize` of bob
/// restores no mark either. Then the way back: carol, a member, saves
/// `feature` with bob still in `g2`, alice accepts it, which puts bob back
/// in `g2` at the mark, and bob's new key for `g2` on `other` loads.
///
/// Mutant: neither a recorded removal nor its lift cuts the marks.
#[test]
fn row_pq_t_group_mark_only_readd_paths() {
    check("PQ-T-group-mark-only:readd-paths", |p| {
        let w = removal_cuts(p, None, Readd::Trust)?;
        let bob = w.key("bob");
        let bob_fp = rfp(&bob);
        w.git("alice", &["checkout", "-q", "--", ".murk"])?;
        w.checkout("alice", "main")?;
        let bundle = w.bundle_of("bob")?;
        driver::authorize(w.m("alice"), &bundle, "bob", &Confirm::Yes)
            .need("alice authorizes bob again, to the vault")?;
        w.commit_push("alice", "bob back in the vault")?;
        p.target(
            !lists(&mark_groups(w.m("alice"), "feature")["g2"], &bob_fp),
            "the authorize restores no mark either",
        );
        driver::add(w.m("carol"), "C2", "c", None).need("carol saves on feature")?;
        w.commit_push("carol", "c2")?;
        w.git("alice", &["checkout", "-q", "feature"])?;
        w.pull("alice")?;
        let load = driver::load(w.m("alice"));
        p.target(
            load.ok,
            format!(
                "alice accepts carol's feature, bob still in g2: {}",
                load.summary()
            ),
        );
        p.target(
            lists(&mark_groups(w.m("alice"), "feature")["g2"], &bob_fp),
            "the accepted revision puts bob back in g2 at feature's mark",
        );
        w.git(
            "alice",
            &["checkout", "-q", "-B", "other", "origin/feature"],
        )?;
        let v = w.vault("alice")?;
        let (f, _) = group_key_to(&w, &v, &bob, "g2", &["alice", "bob", "carol"])?;
        w.put("alice", &f.bytes())?;
        let load = driver::load(w.m("alice"));
        p.target(
            load.ok,
            format!(
                "bob, a member at the mark again, gives g2 a new key on other: {}",
                load.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G2 and G3: the recorded
/// groups are not joined with the judged branch's mark. carol makes `g2` =
/// {carol, alice} on `feature`; bob makes `g2` = {bob} on `main`, which
/// alice accepts. Her load of `feature` is refused (two groups share a
/// name), and she accepts it with `murk trust` at a terminal, so the
/// recorded groups hold carol's `g2` and `main`'s mark bob's. carol then
/// puts herself in `main`'s `g2` with a key she made: alice's load on
/// `main` is refused.
///
/// Mutant: G3 joins the recorded groups with the branch's mark.
#[test]
fn row_pq_t_group_mark_only_groups_other_branch() {
    check("PQ-T-group-mark-only:groups-other-branch", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        w.branch("alice", "feature")?;
        driver::add(w.m("alice"), "F1", "f", None).need("alice saves on feature")?;
        w.commit_push("alice", "f1")?;
        w.fetch("carol")?;
        w.git(
            "carol",
            &["checkout", "-q", "-B", "feature", "origin/feature"],
        )?;
        driver::load(w.m("carol")).need("carol loads feature")?;
        driver::group_create(w.m("carol"), "g2").need("carol creates g2")?;
        driver::group_add(w.m("carol"), "g2", "alice", &Confirm::Yes).need("carol adds alice")?;
        driver::add(w.m("carol"), "CG2", "c", Some("g2")).need("carol stores a g2 value")?;
        w.commit_push("carol", "carol's g2")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads main")?;
        driver::group_create(w.m("bob"), "g2").need("bob creates g2 on main")?;
        driver::add(w.m("bob"), "BG2", "b", Some("g2")).need("bob stores a g2 value")?;
        w.commit_push("bob", "bob's g2")?;
        w.checkout("alice", "main")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads bob's g2")?;
        w.checkout("alice", "feature")?;
        w.pull("alice")?;
        let refused = driver::load(w.m("alice"));
        p.require(
            !refused.ok,
            format!(
                "alice's load of carol's g2 on feature is refused: {}",
                refused.summary()
            ),
        )?;
        driver::trust_interactive(w.m("alice"), false)
            .need("alice accepts feature with murk trust")?;
        w.checkout("alice", "main")?;
        driver::load(w.m("alice")).need("alice loads main again")?;
        let carol = rfp(&w.key("carol"));
        let records = driver::pq_json(w.m("alice")).ok_or("no trust file")?;
        p.require(
            lists(&records["groups"]["g2"], &carol)
                && !lists(&records["groups_at_mark"]["main"]["g2"], &carol),
            format!("the recorded g2 is carol's, main's mark holds bob's: {records}"),
        )?;
        let (f, _) = group_key_to(
            &w,
            &w.vault("alice")?,
            &w.key("carol"),
            "g2",
            &["bob", "carol"],
        )?;
        w.put("alice", &f.bytes())?;
        p.reached();
        let load = driver::load(w.m("alice"));
        p.note(format!(
            "alice loads carol's self-add to main's g2: {}",
            load.summary()
        ));
        p.target(
            !load.ok && load.says("g2") && load.says(&carol),
            format!(
                "carol's self-add to main's g2 is refused naming her: {}",
                load.summary()
            ),
        );
        Ok(())
    });
}

/// alice's machine with `g2` {carol, alice} only at branch `feature`'s
/// mark: carol makes it there, `main` moves ahead, and alice's load of
/// `feature` raises only that mark; alice then goes back to `main`. Returns
/// the world, bob's new vault id without `g2` (the same members) and bob's
/// next revision of it, which makes `g2` again with himself in it.
fn mark_only_new_id() -> Result<(World, Vault4, Vault4), String> {
    let w = World::team(&["alice", "bob", "carol", "dave"])?;
    let (a, b, c, d) = (w.key("alice"), w.key("bob"), w.key("carol"), w.key("dave"));
    w.branch("alice", "feature")?;
    driver::add(w.m("alice"), "F1", "f", None).need("alice stores F1 on feature")?;
    w.commit_push("alice", "f1")?;
    w.fetch("carol")?;
    w.git(
        "carol",
        &["checkout", "-q", "-B", "feature", "origin/feature"],
    )?;
    driver::load(w.m("carol")).need("carol loads feature")?;
    driver::group_create(w.m("carol"), "g2").need("carol creates g2")?;
    driver::group_add(w.m("carol"), "g2", "alice", &Confirm::Yes).need("carol adds alice")?;
    driver::add(w.m("carol"), "G2VAL", "x", Some("g2")).need("carol stores a g2 value")?;
    w.commit_push("carol", "g2")?;
    w.checkout("alice", "main")?;
    for i in 0..6 {
        driver::add(w.m("alice"), &format!("M{i}"), "m", None).need("alice moves main ahead")?;
    }
    w.commit_push("alice", "main ahead")?;
    w.checkout("alice", "feature")?;
    w.pull("alice")?;
    driver::load(w.m("alice")).need("alice loads feature, g2 only at its mark")?;
    w.checkout("alice", "main")?;
    let z1 = Build::new(&[a, b.clone(), c, d])
        .shared("PLAIN", "plain")
        .file(&b);
    let mut recreated = z1.clone();
    forge_group(&mut recreated, &b, "g2")?;
    Ok((w, z1, recreated))
}

/// SPEC.md rule 7, N1 on every id change: N1 covers every group the old
/// id's records hold, through G2 and then G4. alice's machine holds `g2`
/// only at `feature`'s mark; on `main`, bob, outside `g2`, puts a new vault
/// id without `g2` at the path. `murk trust --yes` is refused at the
/// identity gate and writes nothing; alice's declined review names `g2`,
/// which bob, outside it, deletes. The decisive step is that review.
///
/// Mutant: N1's deletion check skips a group only other branches' marks hold.
#[test]
fn row_pq_t_trust_new_keys_mark_only() {
    check("PQ-T-trust-new-keys:mark-only", |p| {
        let (w, z1, _) = mark_only_new_id()?;
        let alice = w.m("alice");
        w.put("alice", &z1.bytes())?;
        let before = snapshot(alice);
        p.reached();
        let yes = driver::trust(alice);
        refused(
            p,
            "murk trust --yes of bob's new id without g2",
            &yes,
            alice,
            &before,
        );
        p.target(
            yes.says("names vault"),
            format!("the refusal is the identity gate's: {}", yes.summary()),
        );
        let review = trust_tty(&w, &[], &["n"]);
        refused(
            p,
            "alice's declined review of bob's new id without g2",
            &review,
            alice,
            &before,
        );
        p.target(
            review.says("g2"),
            format!("the review names g2: {}", review.summary()),
        );
        Ok(())
    });
}

/// As in `PQ-T-trust-new-keys:mark-only`, but alice accepts bob's new id at
/// her terminal: the acceptance keeps `g2`'s G4 standing {carol, alice}, so
/// her load of bob's next revision, which makes `g2` again with himself in
/// it and a key he made, is refused, and no value is sealed under his key.
/// The decisive step is that load.
///
/// Mutant: the seeding skips a group only other branches' marks hold.
#[test]
fn row_pq_t_trust_new_keys_mark_only_seeded() {
    check("PQ-T-trust-new-keys:mark-only-seeded", |p| {
        let (w, z1, recreated) = mark_only_new_id()?;
        let alice = w.m("alice");
        w.put("alice", &z1.bytes())?;
        trust_tty(&w, &[], &["y", "n"]).need("alice accepts bob's new id at her terminal")?;
        driver::load(alice).need("alice loads the new id she accepted")?;
        w.put("alice", &recreated.bytes())?;
        let before = snapshot(alice);

        p.reached();
        let load = driver::load(alice);
        refused(
            p,
            "alice's load of g2 made again by bob",
            &load,
            alice,
            &before,
        );
        Ok(())
    });
}

// ── Pinned pairs and the trust records ──
//
// The refusals of a pinned pair on a load, on `murk trust` and on the
// commands that confirm a pair, and the checks `murk trust` makes against
// this machine's records before it accepts anything. Each row's decisive
// step is one command on alice's machine, which authorized every pair
// herself, so she holds each one as confirmed.

/// alice, bob, carol and dave; alice revokes dave on `main` and pushes. Her
/// machine keeps dave's pair, as the pair of a removed member stays
/// recorded (SPEC.md line 1955, property 4).
fn dave_removed() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol", "dave"])?;
    driver::revoke(w.m("alice"), "dave", &Revoke::default()).need("alice revokes dave")?;
    w.commit_push("alice", "alice removes dave")?;
    let dave = w.key("dave");
    if pair_for(w.m("alice"), &dave).is_none_or(|r| r.signer != dave.signer_fp().to_string()) {
        return Err("alice's machine keeps dave's pair after his removal".into());
    }
    Ok(w)
}

/// alice's vault, one generation on, with carol's `bindings` entry set to
/// dave's verifying key: a member's own code planting a pair. Signed as
/// carol under dave's signing key when `as_carol`, else by bob with his own.
fn carol_under_daves_key(w: &World, as_carol: bool) -> Result<Vec<u8>, String> {
    let (carol, dave) = (w.key("carol"), w.key("dave"));
    let mut v = w.vault("alice")?;
    bump_generation(&mut v);
    v.set_binding(&carol.recipient_fp(), &dave.verifying_key());
    if as_carol {
        forge::sign_as(&mut v, &carol.recipient_fp(), &dave.signing_key());
    } else {
        v.sign(&w.key("bob"));
    }
    if !v.signature_verifies() {
        return Err("the forged vault verifies under its own bindings entry".into());
    }
    Ok(v.bytes())
}

/// `ran` refused naming `cause`, and every file of `m`'s home and checkout
/// is as `before` holds it: the command wrote nothing.
fn refused_naming(
    p: &mut Probe,
    what: &str,
    ran: &Ran,
    m: &Machine,
    before: &EveryFile,
    cause: &str,
) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    p.target(
        ran.says(cause),
        format!("{what} names the cause, {cause:?}"),
    );
    let moved = driver::changed_files(before, &driver::every_file(m));
    p.target(
        moved.is_empty(),
        format!("{what} writes nothing in the home or the checkout: {moved:?}"),
    );
}

/// Every file of a machine's home and checkout, with its bytes.
type EveryFile = BTreeMap<std::path::PathBuf, Vec<u8>>;

/// SPEC.md, Trust in a 4.0 vault, rule 3 (line 1348): "A vault whose entry
/// pairs a signer fingerprint that this machine pins for another recipient,
/// a removed one included, is refused as tampering"; property 4 (line
/// 1955): "a signer fingerprint never [counts] with two recipients".
///
/// The scene is `dave_removed`. bob's code writes alice's vault again signed
/// as carol under dave's signing key, with carol's entry set to it. No murk
/// command signs as one member with another's key. The decisive step is
/// alice's load: the signer's key is the one her machine pins for dave.
///
/// Mutant: drop the load's refusal of a signer key paired with another
/// recipient on this machine.
#[test]
fn row_pq_t_pair_conflict_load() {
    check("PQ-T-pair-conflict:load", |p| {
        let w = dave_removed()?;
        let alice = w.m("alice");
        w.put("alice", &carol_under_daves_key(&w, true)?)?;
        let before = driver::every_file(alice);

        p.reached();
        let load = driver::load(alice);
        refused_naming(
            p,
            "alice's load of a vault signed as carol under dave's key",
            &load,
            alice,
            &before,
            &format!(
                "signer {} is paired with another recipient on this machine",
                w.key("dave").signer_fp()
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 1308, A wrong pair: "A pinned pair is never replaced, by
/// `murk trust` or by `--re-add`"; line 698: `murk trust` refuses a vault
/// "with a changed signing key".
///
/// The forgery of `PQ-T-pair-conflict:load`: alice's vault signed as carol
/// under dave's key. The decisive step is alice's `murk trust --yes`, and
/// then her `murk trust` with no terminal: each refuses because her machine
/// pins carol to carol's own signer.
///
/// Mutant: drop `murk trust`'s refusal of a vault signed as a recipient
/// under a signer other than the one pinned for it.
#[test]
fn row_pq_t_pair_conflict_trust() {
    check("PQ-T-pair-conflict:trust", |p| {
        let w = dave_removed()?;
        let alice = w.m("alice");
        let (carol, dave) = (w.key("carol"), w.key("dave"));
        w.put("alice", &carol_under_daves_key(&w, true)?)?;
        let before = driver::every_file(alice);
        let cause = format!(
            "the vault is signed as {} with signer {}, but this machine pins signer {}. A pinned pair is never replaced",
            rfp(&carol),
            dave.signer_fp(),
            carol.signer_fp()
        );

        p.reached();
        for (what, ran) in [
            ("murk trust --yes", driver::trust(alice)),
            (
                "murk trust with no terminal",
                driver::murk(alice, &["trust"]),
            ),
        ] {
            refused_naming(p, what, &ran, alice, &before, &cause);
        }
        Ok(())
    });
}

/// SPEC.md, Trust in a 4.0 vault, rule 3 (line 1348), as for
/// `PQ-T-pair-conflict:load`, on `murk trust`.
///
/// The scene is `dave_removed`. bob's code writes alice's vault again with
/// carol's entry set to dave's verifying key, and signs it with his own
/// key. dave is no longer listed, so no two entries of the vault share a
/// signer: only alice's record of dave's pair shows the clash. The decisive
/// step is alice's `murk trust --yes`.
///
/// Mutant: drop `murk trust`'s refusal of an entry whose signer this machine
/// pins for another recipient.
#[test]
fn row_pq_t_pair_conflict_trust_signer() {
    check("PQ-T-pair-conflict:trust-signer", |p| {
        let w = dave_removed()?;
        let alice = w.m("alice");
        let (carol, dave) = (w.key("carol"), w.key("dave"));
        w.put("alice", &carol_under_daves_key(&w, false)?)?;
        let before = driver::every_file(alice);

        p.reached();
        let trust = driver::trust(alice);
        refused_naming(
            p,
            "murk trust --yes of carol paired with dave's signer",
            &trust,
            alice,
            &before,
            &format!(
                "the vault pairs {} with signer {}, which this machine pins for another recipient",
                rfp(&carol),
                dave.signer_fp()
            ),
        );
        Ok(())
    });
}

/// alice, bob and carol; alice creates `prod` alone. Her machine holds
/// carol's pair as she confirmed it when she authorized her.
fn prod_without_carol() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
    Ok(w)
}

/// `murk group add prod --member carol` on alice's machine with `extra`.
fn add_carol(w: &World, extra: &[&str]) -> Ran {
    let mut args = vec!["group", "add", "prod", "--member", "carol"];
    args.extend_from_slice(extra);
    driver::murk(w.m("alice"), &args)
}

/// Write `text` as a bundle file in `m`'s home, named `name`.
fn bundle_file(m: &Machine, name: &str, text: &str) -> Result<String, String> {
    let file = m.home.join(name);
    std::fs::write(&file, text).map_err(|e| e.to_string())?;
    Ok(file.display().to_string())
}

/// SPEC.md line 1308: "A pinned pair is never replaced"; property 4 (line
/// 1955): "A recipient never counts with two signer fingerprints".
///
/// The scene is `prod_without_carol`. alice runs `group add prod --member
/// carol --bundle F --yes` where F is a bundle that pairs carol's recipient
/// with another signing key (a valid self-signed bundle; anyone can make
/// one for a public recipient). The decisive step is that command: the
/// bundle's pair is not the one alice pins for carol.
///
/// Mutant: drop the refusal of a confirmation whose signer differs from the
/// one this machine pins for the member.
#[test]
fn row_pq_t_pair_conflict_group_add() {
    check("PQ-T-pair-conflict:group-add", |p| {
        let w = prod_without_carol()?;
        let alice = w.m("alice");
        let carol = w.key("carol");
        let rogue = SigningKey::rogue("carol-other");
        let file = bundle_file(
            alice,
            "rogue.bundle",
            &keys::bundle(&carol.recipient_str(), &rogue),
        )?;
        let before = driver::every_file(alice);

        p.reached();
        let ran = add_carol(&w, &["--bundle", &file, "--yes"]);
        refused_naming(
            p,
            "group add with a bundle that pairs carol with another key",
            &ran,
            alice,
            &before,
            &format!(
                "(recipient {}) to signer {}, not {}. A pinned pair is never replaced",
                rfp(&carol),
                carol.signer_fp(),
                rogue.fingerprint()
            ),
        );
        Ok(())
    });
}

/// SPEC.md, Verified pairs: a `--pair` given with `--bundle` must name the
/// bundle's pair; otherwise a person who typed another pair would be taken
/// as having compared it.
///
/// The scene is `prod_without_carol`. alice runs `group add prod --member
/// carol --bundle F --pair R S` with carol's own bundle as F and, as S,
/// another signer fingerprint. The decisive step is that command.
///
/// Mutant: drop the comparison of `--pair` with the pair of the bundle.
#[test]
fn row_pq_t_pair_conflict_bundle_pair() {
    check("PQ-T-pair-conflict:bundle-pair", |p| {
        let w = prod_without_carol()?;
        let alice = w.m("alice");
        let carol = w.key("carol");
        let file = bundle_file(alice, "carol.bundle", &carol.bundle())?;
        let other = SigningKey::rogue("carol-other").fingerprint().to_string();
        let before = driver::every_file(alice);

        p.reached();
        let ran = add_carol(&w, &["--bundle", &file, "--pair", &rfp(&carol), &other]);
        refused_naming(
            p,
            "group add with a --pair that is not the bundle's",
            &ran,
            alice,
            &before,
            &format!(
                "--pair {} {other} is not the pair of the bundle given with --bundle",
                rfp(&carol)
            ),
        );
        Ok(())
    });
}

/// SPEC.md, Verified pairs: `--pair` takes two full fingerprints, as murk
/// prints them.
///
/// The scene is `prod_without_carol`. alice runs `group add prod --member
/// carol --pair R S` with carol's fingerprints cut to their short form. The
/// decisive step is that command.
///
/// Mutant: take a `--pair` fingerprint as given, without checking its form.
#[test]
fn row_pq_t_pair_conflict_pair_format() {
    check("PQ-T-pair-conflict:pair-format", |p| {
        let w = prod_without_carol()?;
        let alice = w.m("alice");
        let carol = w.key("carol");
        let (r, s) = (carol.recipient_fp().short(), carol.signer_fp().short());
        let before = driver::every_file(alice);

        p.reached();
        let ran = add_carol(&w, &["--pair", &r, &s]);
        refused_naming(
            p,
            "group add with short fingerprints in --pair",
            &ran,
            alice,
            &before,
            "--pair takes a full recipient fingerprint and a full signer fingerprint",
        );
        Ok(())
    });
}

/// SPEC.md, Authorizing a member: the bundle given with `--bundle` is the
/// copy of the key being authorized, so another one is refused.
///
/// alice and bob; erin and frank make keys. alice runs `circle authorize
/// <erin's bundle> --name erin --bundle F --yes` with frank's bundle as F.
/// The decisive step is that command.
///
/// Mutant: drop the comparison of the `--bundle` file with the bundle being
/// authorized.
#[test]
fn row_pq_t_pair_conflict_bundle_other() {
    check("PQ-T-pair-conflict:bundle-other", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        let erin = w.person("erin")?;
        let frank = w.person("frank")?;
        let alice = w.m("alice");
        let file = bundle_file(alice, "frank.bundle", &frank.bundle())?;
        let before = driver::every_file(alice);

        p.reached();
        let ran = driver::murk(
            alice,
            &[
                "circle",
                "authorize",
                &erin.bundle(),
                "--name",
                "erin",
                "--bundle",
                &file,
                "--yes",
            ],
        );
        refused_naming(
            p,
            "circle authorize with another member's bundle as --bundle",
            &ran,
            alice,
            &before,
            "the bundle given with --bundle is not the one being authorized",
        );
        Ok(())
    });
}

/// SPEC.md line 1308: "A pinned pair is never replaced"; Authorizing a
/// member, step 4: a recipient has one verifying key.
///
/// The scene is `dave_removed`: alice's machine still pins dave's pair. alice
/// runs `circle authorize <bundle> --name dave --yes` with a bundle that
/// pairs dave's recipient with another signing key (a valid self-signed
/// bundle; anyone can make one for a public recipient). No entry of the
/// vault and no other pin uses that signing key, so only the pin of dave's
/// recipient shows the clash. The decisive step is that command.
///
/// Mutant: drop `circle authorize`'s refusal of a bundle whose signer is
/// not the one this machine pins for its recipient.
#[test]
fn row_pq_t_pair_conflict_authorize() {
    check("PQ-T-pair-conflict:authorize", |p| {
        let w = dave_removed()?;
        let alice = w.m("alice");
        let dave = w.key("dave");
        let rogue = SigningKey::rogue("dave-other");
        let bundle = keys::bundle(&dave.recipient_str(), &rogue);
        let before = driver::every_file(alice);

        p.reached();
        let ran = driver::murk(
            alice,
            &["circle", "authorize", &bundle, "--name", "dave", "--yes"],
        );
        refused_naming(
            p,
            "circle authorize of dave's recipient under another signing key",
            &ran,
            alice,
            &before,
            &format!(
                "this machine pins recipient {} to signer {}, not {}. A pinned pair is never replaced",
                rfp(&dave),
                dave.signer_fp(),
                rogue.fingerprint()
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 700: "A vault signed by a key recorded in `removed` is
/// refused on every branch ... It is accepted only when each such key is
/// named with `--re-add KEY`"; property 2 (line 1953).
///
/// alice, bob and carol. bob cuts `b` and saves a value on it; alice then
/// revokes bob on `main`. The decisive step is alice's `murk trust` of `b`,
/// signed by bob: with `--yes` and with no terminal it is refused naming bob
/// as recorded removed and `--re-add`, and writes nothing. `murk trust
/// --re-add bob` at a terminal then accepts it and clears the record.
///
/// Mutant: drop `murk trust`'s refusal of a vault signed by a key this
/// machine recorded as removed.
#[test]
fn row_pq_t_trust_records_signer_removed() {
    check("PQ-T-trust-records:signer-removed", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let b = rfp(&w.key("bob"));
        w.branch("bob", "b")?;
        driver::add(w.m("bob"), "ON_B", "b", None).need("bob saves on b")?;
        w.commit_push("bob", "a value on b")?;
        let alice = w.m("alice");
        driver::revoke(alice, "bob", &Revoke::default()).need("alice revokes bob")?;
        w.commit_push("alice", "alice removes bob")?;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "-B", "b", "origin/b"])?;
        let before = driver::every_file(alice);
        let cause = format!(
            "is signed by {b}, which this machine recorded as removed from this vault. Review it, then run `murk trust --re-add {b}`"
        );

        p.reached();
        for (what, ran) in [
            ("murk trust --yes of b", driver::trust(alice)),
            (
                "murk trust of b with no terminal",
                driver::murk(alice, &["trust"]),
            ),
        ] {
            refused_naming(p, what, &ran, alice, &before, &cause);
        }
        let readd = driver::trust_re_add_interactive(alice, &[&b]);
        p.target(
            readd.ok,
            format!(
                "murk trust --re-add bob at a terminal accepts b: {}",
                readd.summary()
            ),
        );
        p.target(
            driver::pq_records(alice).is_some_and(|r| !r.counts_removed(&b)),
            "the re-add clears bob's removal",
        );
        Ok(())
    });
}

/// SPEC.md rule 10, Removal from a group: a vault that gives a key the key
/// of a group this machine recorded it as removed from is refused, and
/// "Only a deliberate re-add lifts it: ... `murk trust --re-add K`"; line
/// 700 for `murk trust`.
///
/// The scene of `PQ-T-group-removal:re-add`: alice takes carol out of
/// `prod` on `main`; `old`, from before, still gives carol `prod`'s key. The
/// decisive step is alice's plain `murk trust --yes` of `old`: it is refused
/// with rule 10's message at group level and writes nothing.
///
/// Mutant: drop `murk trust`'s refusal of a group that lists a key this
/// machine recorded as removed from it.
#[test]
fn row_pq_t_trust_records_group_removed() {
    check("PQ-T-trust-records:group-removed", |p| {
        let w = super::rows_groups::scene()?;
        let alice = w.m("alice");
        super::rows_groups::remove_carol(&w)?;
        w.checkout("alice", "old")?;
        let before = driver::every_file(alice);
        let c = rfp(&w.key("carol"));

        p.reached();
        let ran = driver::trust(alice);
        refused_naming(
            p,
            "murk trust --yes of old",
            &ran,
            alice,
            &before,
            &format!(
                "gives {c} the key of group prod, but this machine recorded {c} as removed from prod"
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 702: "A name that is neither a removed key nor a revoked
/// grant is an error."
///
/// alice, bob and carol; nobody was removed. The decisive step is alice's
/// `murk trust --yes --re-add` of carol's full fingerprint: refused, naming
/// carol's key as not recorded removed, and nothing written.
///
/// Mutant: take a `--re-add` key this machine never recorded as removed.
#[test]
fn row_pq_t_trust_records_re_add_unrecorded() {
    check("PQ-T-trust-records:re-add-unrecorded", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        let c = rfp(&w.key("carol"));
        let before = driver::every_file(alice);

        p.reached();
        let ran = driver::trust_re_add(alice, &c);
        refused_naming(
            p,
            "murk trust --re-add of a key never removed",
            &ran,
            alice,
            &before,
            &format!(
                "--re-add {c}: {c} is not recorded as removed from this vault on this machine"
            ),
        );
        Ok(())
    });
}

/// SPEC.md, Trust in a 4.0 vault: the member's own key is always pinned on
/// their own machine, and a vault signed as that key under another signing
/// key is tampering (rule 4, line 440: "A different key for a signer whose
/// key is pinned is refused outright").
///
/// alice and bob. bob's code writes alice's vault again, one generation on,
/// with alice's entry set to a signing key of its own, signed as alice with
/// it. The decisive step is alice's `murk trust --yes`.
///
/// Mutant: drop `murk trust`'s refusal of a vault signed as the member's own
/// key under another signing key.
#[test]
fn row_pq_t_trust_records_signed_as_me() {
    check("PQ-T-trust-records:signed-as-me", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        let a = w.key("alice").recipient_fp();
        let rogue = SigningKey::rogue("mallory");
        let mut v = w.vault("alice")?;
        bump_generation(&mut v);
        v.set_binding(&a, &rogue.verifying_key());
        forge::sign_as(&mut v, &a, &rogue);
        p.require(
            v.signature_verifies(),
            "the forgery verifies under its own entry for alice",
        )?;
        w.put("alice", &v.bytes())?;
        let before = driver::every_file(alice);

        p.reached();
        let ran = driver::trust(alice);
        refused_naming(
            p,
            "murk trust --yes of a vault signed as alice under another key",
            &ran,
            alice,
            &before,
            "the vault is signed as your key under a signing key that is not yours",
        );
        Ok(())
    });
}

/// SPEC.md line 698: `murk trust` "never accepts a vault that
/// `MURK_EXPECTED_VAULT` refuses"; line 452: "`murk trust` does not accept
/// this refusal".
///
/// alice and bob. The decisive step is alice's `murk trust --yes` of her own
/// vault with `MURK_EXPECTED_VAULT` naming another vault id, and then naming
/// the vault's id with a minimum above its generation: each is refused
/// naming the variable, and writes nothing.
///
/// Mutant: drop `murk trust`'s check of `MURK_EXPECTED_VAULT`.
#[test]
fn row_pq_t_trust_records_expected_vault() {
    check("PQ-T-trust-records:expected-vault", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        let v = w.vault("alice")?;
        let id = vault4::to_hex(&v.vault_id().ok_or("the vault has an id")?);
        let other = vault4::to_hex(&[0x5a; 16]);
        let before = driver::every_file(alice);

        p.reached();
        for (what, value, cause) in [
            (
                "another vault id",
                format!("{other}:0"),
                "is not the vault that MURK_EXPECTED_VAULT names".to_string(),
            ),
            (
                "a minimum above the generation",
                format!("{id}:{}", v.generation() + 1),
                format!(
                    "is older than MURK_EXPECTED_VAULT allows: its generation is {}",
                    v.generation()
                ),
            ),
        ] {
            let ran = driver::murk_env(
                alice,
                &["trust", "--yes"],
                &[("MURK_EXPECTED_VAULT", &value)],
            );
            refused_naming(
                p,
                &format!("murk trust --yes with MURK_EXPECTED_VAULT naming {what}"),
                &ran,
                alice,
                &before,
                &cause,
            );
        }
        Ok(())
    });
}

/// `MURK_TRUSTED_SIGNERS` holding `value`, a value murk cannot use, on
/// alice's machine, which holds her trust records for the team vault: a
/// keyed load, `murk trust --yes` and a keyed merge of bob's save are each
/// refused naming the variable and `cause`, and none writes the vault, the
/// merge result or a trust file. With the variable unset, the same three go
/// through (control, after the refusals).
fn signers_env_refused(p: &mut Probe, value: &std::ffi::OsStr, cause: &str) -> Result<(), String> {
    let w = World::team(&["alice", "bob"])?;
    let base = w.vault("alice")?.bytes();
    driver::add(w.m("bob"), "B_KEY", "b", None).need("bob saves a value")?;
    let theirs = w.vault("bob")?.bytes();
    driver::add(w.m("alice"), "A_KEY", "a", None).need("alice saves a value")?;
    let ours = w.vault("alice")?.bytes();
    let alice = w.m("alice");
    let before = snapshot(alice);
    let env = [("MURK_TRUSTED_SIGNERS", value)];

    p.reached();
    for (what, args) in [
        ("a keyed load", &["export", "--json"][..]),
        ("murk trust --yes", &["trust", "--yes"][..]),
    ] {
        let ran = driver::murk_env_os(alice, args, &env);
        refused(p, what, &ran, alice, &before);
        p.target(
            ran.says(cause),
            format!("{what} names the cause, {cause:?}"),
        );
    }
    let (ran, left) = driver::merge_driver_os(alice, &base, &ours, &theirs, &env)?;
    refused(p, "a keyed merge", &ran, alice, &before);
    p.target(
        ran.says(cause),
        format!("a keyed merge names the cause, {cause:?}"),
    );
    p.target(left == ours, "a keyed merge leaves our side as it was");

    driver::load(alice).need("unset, alice's load goes through")?;
    driver::trust(alice).need("unset, alice's murk trust --yes goes through")?;
    let (ran, _) = driver::merge_driver(alice, &base, &ours, &theirs, &[])?;
    ran.need("unset, the keyed merge goes through")?;
    Ok(())
}

/// SPEC.md, Trust in a 4.0 vault, rule 8: `MURK_TRUSTED_SIGNERS` that is set
/// but empty names no signer, and is refused by name, never taken for unset.
/// A missing CI secret arrives as an empty value.
///
/// Mutant: take an empty value of the 4.0 reader for unset.
#[test]
fn row_pq_t_env_empty() {
    check("PQ-T-env:empty", |p| {
        signers_env_refused(
            p,
            std::ffi::OsStr::new(""),
            "MURK_TRUSTED_SIGNERS is set but names no signer",
        )
    });
}

/// SPEC.md, Trust in a 4.0 vault, rule 8: `MURK_TRUSTED_SIGNERS` that is set
/// but is not valid text is refused by name, never taken for unset.
///
/// Mutant: take a value of the 4.0 reader that is not valid text for unset.
#[cfg(unix)]
#[test]
fn row_pq_t_env_not_text() {
    use std::os::unix::ffi::OsStrExt;
    check("PQ-T-env:not-text", |p| {
        signers_env_refused(
            p,
            std::ffi::OsStr::from_bytes(b"\xff"),
            "MURK_TRUSTED_SIGNERS is set but is not valid text",
        )
    });
}
