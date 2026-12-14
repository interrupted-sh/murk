// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" (lines 1288-1293) about
//! the signer registry of a 4.0 vault (`bindings`) and who vouches for it:
//! **Registry**, **Merge laundering**, **Voucher outlived**, **Group join**,
//! **Merge against the ancestor's groups** and **Voucher leaves**. The rules
//! behind them are SPEC.md lines 1137-1194 and the 3.0 *Registry entries*
//! (lines 530-573).
//!
//! The people, in every row: `pat` is a member of the group `prod` (`P` in
//! SPEC.md), `alice` authorizes (`A`), `mallory` is a trusted member outside
//! `prod`, `xena` is the member whose pair is in question (`X`), and `nina`
//! is the machine that judges (`N`). Each row builds its world through the
//! CLI ([`super::driver`]), so today it stops at `murk init --pq` and reports
//! that it did not reach its decisive step.
//!
//! What a malicious trusted member does is done on the test side, with that
//! member's own key: the file is edited ([`forge`], [`Vault4`]) and signed
//! again. A "vault signed as X" is a copy of the vault that murk wrote, with
//! the next counter, X's entry and X's signature (under X's own key, or under
//! a key somebody planted for X). A load of such a file is a trial: the file
//! is put over the machine's checkout, loaded, and the genuine file put back
//! ([`trial`]), so the machine's repository never holds a forgery.

use std::collections::BTreeMap;

use super::driver::{self, Confirm, PairRecord, PqRecords, Ran, Revoke, merge_driver};
use super::forge;
use super::json::Json;
use super::keys::{Member, SigningKey};
use super::oracles;
use super::vault4::{self, Aud, Vault4};
use super::world::World;
use crate::common::machines::Machine;
#[cfg(not(unix))]
use crate::common::rows::not_applicable;
use crate::common::rows::{Probe, check};

// ── Helpers ──

fn fp(who: &Member) -> String {
    who.recipient_fp().to_string()
}

fn signer(who: &Member) -> String {
    who.signer_fp().to_string()
}

/// The pair `m` holds for `who`'s recipient, as `<hash>.pq.json` records it.
fn held(m: &Machine, who: &Member) -> Option<PairRecord> {
    driver::pq_records(m)?.pair_of(&fp(who)).cloned()
}

/// Whether `m` holds `who`'s pair on `adder`'s word.
fn held_on_word_of(m: &Machine, who: &Member, adder: &Member) -> bool {
    held(m, who).is_some_and(|h| h.added_by.as_deref() == Some(fp(adder).as_str()))
}

fn records(m: &Machine) -> Result<PqRecords, String> {
    driver::pq_records(m).ok_or_else(|| format!("{}: no readable <hash>.pq.json", m.name))
}

/// `who` pulls and loads what is there.
fn sync(w: &World, who: &str) -> Result<(), String> {
    w.pull(who)?;
    driver::load(w.m(who)).need(&format!("{who} loads the vault"))?;
    Ok(())
}

/// `who` pulls and loads, and accepts the vault with `murk trust` when its
/// records ask for that (a signer whose pair it holds on a voucher's word that
/// has gone, say). For a step that is only setup.
fn catch_up(w: &World, who: &str) -> Result<(), String> {
    w.pull(who)?;
    if driver::load(w.m(who)).refused() {
        driver::trust(w.m(who)).need(&format!("{who} accepts the vault with murk trust"))?;
    }
    Ok(())
}

fn bump(v: &mut Vault4) {
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
}

/// Pair `recipient` with `vk` in `bindings`, keeping the map sorted by key.
/// murk serializes the registry from a sorted map, and the signed message is
/// that serialization, while [`Vault4::set_binding`] appends a new key at the
/// end: a file edited that way carries a signature murk does not verify.
fn bind_key(v: &mut Vault4, recipient: &Member, vk: &[u8]) {
    v.set_binding(&recipient.recipient_fp(), vk);
    if let Some(bindings) = v.json.at_mut(&["bindings"]) {
        bindings.sort_keys();
    }
}

/// What a trusted member's own code does to plant an entry: pair `recipient`
/// with `key` and sign the file as `by` ([`forge::plant_entry`] over a sorted
/// registry).
fn plant_entry(v: &mut Vault4, recipient: &Member, key: &SigningKey, by: &Member) {
    bind_key(v, recipient, &key.verifying_key());
    v.sign(by);
}

/// `base` with the next counter, `recipient` paired with `key` in `bindings`
/// and the file signed as `recipient` under `key`. With `recipient`'s own
/// key this is what their next save is, as far as the registry can tell.
fn signed_as(base: &Vault4, recipient: &Member, key: &SigningKey) -> Vault4 {
    let mut v = base.clone();
    bump(&mut v);
    bind_key(&mut v, recipient, &key.verifying_key());
    forge::sign_as(&mut v, &recipient.recipient_fp(), key);
    v
}

/// The next save of `who`, under `who`'s own key.
fn next_save_by(base: &Vault4, who: &Member) -> Vault4 {
    signed_as(base, who, &who.signing_key())
}

/// A fresh key and epoch for `group`, made by someone who wraps it to
/// `members` (a malicious member's own code; the key is derived from `label`
/// so a failure replays).
fn rekey_group(
    v: &mut Vault4,
    group: &str,
    members: &[&Member],
    label: &str,
) -> Result<(), String> {
    let id = v.vault_id().ok_or("the vault has no id")?;
    let key = blake3::derive_key("murk.test.pq.registry.group-key", label.as_bytes());
    let mut epoch = [0u8; 16];
    epoch.copy_from_slice(
        &blake3::derive_key("murk.test.pq.registry.group-epoch", label.as_bytes())[..16],
    );
    let to: Vec<age::pq::Recipient> = members.iter().map(|m| m.recipient()).collect();
    let wrap = vault4::wrap(&to, &id, &Aud::Group(group.to_string()), &epoch, &key);
    let entry = v
        .json
        .at_mut(&["envelopes", "groups", group])
        .ok_or("the vault has no envelope for the group")?;
    entry.set("epoch", Json::str(vault4::to_hex(&epoch)));
    entry.set("wrap", Json::str(vault4::b64(&wrap)));
    Ok(())
}

/// One trial load: the load, and the trust files around it.
struct Trial {
    ran: Ran,
    before: BTreeMap<String, Vec<u8>>,
    after: BTreeMap<String, Vec<u8>>,
}

/// Put `file` over `who`'s checkout, load it as `who`, and put the genuine
/// file back.
fn trial(w: &World, who: &str, file: &Vault4) -> Result<Trial, String> {
    let m = w.m(who);
    let genuine = m.vault();
    let before = driver::trust_files(m);
    w.put(who, &file.bytes())?;
    let ran = driver::load(m);
    let after = driver::trust_files(m);
    w.put(who, &genuine)?;
    Ok(Trial { ran, before, after })
}

/// Target: `who` refuses `file`, and the refusal leaves the trust files byte
/// for byte as they were (SPEC.md line 1308).
fn refused_at(
    p: &mut Probe,
    w: &World,
    who: &str,
    file: &Vault4,
    what: &str,
) -> Result<(), String> {
    let t = trial(w, who, file)?;
    p.target(t.ran.refused(), format!("{who} refuses {what}"));
    p.target(
        oracles::p9_unchanged(&t.before, &t.after, what).is_empty(),
        format!("{who}'s refusal of {what} leaves the trust files unchanged"),
    );
    p.note(format!("{who} loading {what}: {}", t.ran.summary()));
    Ok(())
}

/// Target: `who` loads `file`.
fn accepted_at(
    p: &mut Probe,
    w: &World,
    who: &str,
    file: &Vault4,
    what: &str,
) -> Result<(), String> {
    let t = trial(w, who, file)?;
    p.target(t.ran.ok, format!("{who} loads {what}"));
    p.note(format!("{who} loading {what}: {}", t.ran.summary()));
    Ok(())
}

/// Target: the vault in `who`'s checkout (a real commit that was pulled) is
/// refused with the trust files unchanged, and `murk trust` then accepts it:
/// "refused ... until `murk trust`".
fn refused_until_trust(p: &mut Probe, w: &World, who: &str, what: &str) {
    let m = w.m(who);
    let before = driver::trust_files(m);
    let refused = driver::load(m);
    let after = driver::trust_files(m);
    p.target(refused.refused(), format!("{who} refuses {what}"));
    p.target(
        oracles::p9_unchanged(&before, &after, what).is_empty(),
        format!("{who}'s refusal of {what} leaves the trust files unchanged"),
    );
    p.note(format!("{who} loading {what}: {}", refused.summary()));
    let trusted = driver::trust(m);
    p.target(
        trusted.ok && driver::load(m).ok,
        format!("{who} loads {what} once murk trust accepted it"),
    );
}

/// Target: the keyed merge of `theirs` into `who`'s checkout is refused, the
/// file stays ours byte for byte, no commit is made and no trust file
/// changes; then the checkout is put back at its head.
fn merge_refused(
    p: &mut Probe,
    w: &World,
    who: &str,
    theirs: &str,
    what: &str,
) -> Result<(), String> {
    let m = w.m(who);
    let head = w.head(who)?;
    let ours = m.vault();
    let files = driver::trust_files(m);
    let merged = w.merge(who, theirs);
    p.target(
        !merged.clean(),
        format!("{what}: the keyed merge is refused"),
    );
    p.target(
        merged.file == ours,
        format!("{what}: the file is still ours, byte for byte"),
    );
    p.target(
        w.head(who).is_ok_and(|h| h == head),
        format!("{what}: the merge made no commit"),
    );
    p.target(
        merged.git.says("confirm"),
        format!("{what}: the refusal says the side is unconfirmed"),
    );
    p.target(
        oracles::p9_unchanged(&files, &driver::trust_files(m), what).is_empty(),
        format!("{what}: the merge left the trust files unchanged"),
    );
    p.note(format!("{what}: {}", merged.git.summary()));
    w.reset_to(who, &head)
}

// ── Registry ──

/// pat founds the vault, authorizes alice, mallory and nina, and makes `prod`
/// with alice. alice authorizes xena (nina's machine holds xena's pair on
/// alice's word), and pat then adds xena to `prod` (xena's pair checked out of
/// band on pat's machine). mallory is a trusted member who is not in `prod`.
fn bind_world() -> Result<World, String> {
    let mut w = World::team(&["pat", "alice", "mallory", "nina"])?;
    driver::group_create(w.m("pat"), "prod").need("pat creates prod")?;
    driver::group_add(w.m("pat"), "prod", "alice", &Confirm::Interactive)
        .need("pat adds alice to prod")?;
    w.commit_push("pat", "prod holds alice")?;
    for who in ["alice", "mallory", "nina"] {
        sync(&w, who)?;
    }
    w.machine("xena", "xena")?;
    w.join("alice", "xena", &Confirm::Yes)?;
    sync(&w, "pat")?;
    sync(&w, "nina")?;
    driver::group_add(w.m("pat"), "prod", "xena", &Confirm::Interactive)
        .need("pat adds xena to prod")?;
    w.commit_push("pat", "xena joins prod")?;
    for who in ["alice", "mallory", "nina"] {
        sync(&w, who)?;
    }
    catch_up(&w, "xena")?;
    Ok(w)
}

/// What the machine under test knew of xena before the attack.
#[derive(Clone, Copy)]
enum Start {
    /// nina's pin recorded xena's own pair.
    Pinned,
    /// A fresh machine that accepted mallory's vault with `murk trust` and
    /// never recorded a pair for xena.
    Unpinned,
}

/// Which of pat's two removals comes first.
#[derive(Clone, Copy)]
enum Removal {
    /// mallory, whose word her entry is on, and then alice, who authorized
    /// xena.
    MalloryFirst,
    /// alice, who authorized xena, while mallory is still a trusted member:
    /// nothing but the group condition of the vouching rule keeps mallory's
    /// entry for xena out once alice's has gone.
    AliceFirst,
}

/// The attack of SPEC.md line 1163 and its two outcomes. mallory is not in
/// `prod`, xena is. mallory saves, then pairs xena's recipient with a
/// signing key she holds (not her own: one signer fingerprint never pairs
/// with two recipients) in a vault she signs herself. A vault signed as xena
/// under that key must be refused before pat removes anyone, after each of
/// pat's removals of mallory and of alice, who authorized xena, in the order
/// `order` says. While mallory is still trusted after alice's removal, her
/// vault carries the entry again, as a fresh save.
fn bind_once(p: &mut Probe, start: Start, order: Removal) -> Result<(), String> {
    let mut w = bind_world()?;
    let (mallory, xena) = (w.key("mallory"), w.key("xena"));
    let rogue = SigningKey::rogue("mallory binds xena");
    let n = match start {
        Start::Pinned => "nina",
        Start::Unpinned => {
            w.fresh("fran", "nina")?;
            "fran"
        }
    };
    if matches!(start, Start::Pinned) {
        let own = held(w.m(n), &xena);
        p.require(
            own.is_some_and(|h| h.signer == signer(&xena)),
            "nina holds xena's own pair",
        )?;
        driver::add(w.m("xena"), "XSAVE", "x", None).need("xena saves")?;
        w.commit_push("xena", "xena saves")?;
        sync(&w, n)?;
    }
    w.pull("mallory")?;
    driver::add(w.m("mallory"), "NOISE", "n", None).need("mallory saves")?;
    let mut bound = w.vault("mallory")?;
    plant_entry(&mut bound, &xena, &rogue, &mallory);
    let as_xena = signed_as(&bound, &xena, &rogue);
    let nm = w.m(n);

    p.reached();
    match start {
        Start::Pinned => {
            let before = records(nm)?;
            let t = trial(&w, n, &bound)?;
            p.note(format!("nina loading mallory's vault: {}", t.ran.summary()));
            p.target(
                records(nm).is_ok_and(|after| oracles::p4_pairs(&before, &after).is_empty()),
                "mallory's entry replaces no pinned pair",
            );
            p.target(
                held(nm, &xena).is_some_and(|h| h.signer == signer(&xena)),
                "nina still holds xena's own pair",
            );
        }
        Start::Unpinned => {
            let genuine = nm.vault();
            w.put(n, &bound.bytes())?;
            let trusted = driver::trust(nm);
            w.put(n, &genuine)?;
            trusted.need("fran accepts mallory's vault with murk trust")?;
            p.target(
                held(nm, &xena).is_none(),
                "fran records no pair for xena: the entry is mallory's word, and mallory is not in prod",
            );
        }
    }
    refused_at(
        p,
        &w,
        n,
        &as_xena,
        "a vault signed as xena under mallory's key, before any removal",
    )?;

    // pat removes the two; the machine under test follows each removal.
    let removals = match order {
        Removal::MalloryFirst => ["mallory", "alice"],
        Removal::AliceFirst => ["alice", "mallory"],
    };
    for (i, who) in removals.into_iter().enumerate() {
        sync(&w, "pat")?;
        driver::add(w.m("pat"), &format!("PAD{i}"), "p", None).need("pat saves")?;
        driver::revoke(w.m("pat"), who, &Revoke::default()).need(&format!("pat revokes {who}"))?;
        w.commit_push("pat", &format!("pat revokes {who}"))?;
        catch_up(&w, n)?;
        let mallory_trusted = removals[..=i].iter().all(|gone| *gone != "mallory");
        if mallory_trusted {
            // mallory saves again, with her entry for xena in it.
            let mut fresh = w.vault(n)?;
            bump(&mut fresh);
            bind_key(&mut fresh, &mallory, &mallory.signing_key().verifying_key());
            plant_entry(&mut fresh, &xena, &rogue, &mallory);
            let t = trial(&w, n, &fresh)?;
            p.note(format!(
                "nina loading mallory's later vault after the removal of {who}: {}",
                t.ran.summary()
            ));
            p.target(
                held(nm, &xena).is_none_or(|h| h.signer != rogue.fingerprint().to_string()),
                format!("the machine records no pair for xena from mallory's later vault, after the removal of {who}"),
            );
        }
        let later = signed_as(&w.vault(n)?, &xena, &rogue);
        refused_at(
            p,
            &w,
            n,
            &later,
            &format!(
                "a vault signed as xena under mallory's key, after {}",
                match i {
                    0 => format!("the removal of {who}"),
                    _ => "the removals of both mallory and alice".to_string(),
                }
            ),
        )?;
    }
    p.target(
        held(nm, &xena).is_none_or(|h| h.signer != rogue.fingerprint().to_string()),
        "the machine never holds mallory's key as xena's pair",
    );
    Ok(())
}

fn bind(p: &mut Probe, start: Start) -> Result<(), String> {
    bind_once(p, start, Removal::MalloryFirst)?;
    match start {
        Start::Pinned => bind_once(p, start, Removal::AliceFirst),
        Start::Unpinned => Ok(()),
    }
}

/// SPEC.md line 1288, **Registry**: "A non-member of `G` who writes an entry
/// pairing a member of `G` with their own key never gets a signature accepted
/// as that member's, before and after the authorizer's removal, starting from
/// a pin that recorded the member and from one that never did." This is the
/// arm of a pin that recorded the member: nina holds xena's own pair on
/// alice's word, who authorized xena. The attacker is mallory, a trusted
/// member outside `prod`. Her vault pairs xena with a key she holds; a vault
/// signed as xena under that key is refused before any removal, after pat
/// removes mallory (whose word her entry is on; SPEC.md's "authorizer" is
/// whoever writes an entry) and after pat removes alice too (the member who
/// authorized xena, whose word nina's pair was on), and the pinned pair is
/// never replaced (line 1141, "a pinned pair is never replaced"). In a
/// second world pat removes alice first, while mallory is still trusted:
/// nina's pair for xena goes with alice, and mallory's later vault, which
/// carries her entry for xena again, must not pin it, because mallory is not
/// in `prod` (the group condition, the only thing that stops her then). The
/// decisive step is mallory's vault and the vault signed as xena reaching
/// nina.
///
/// Mutant: skip the group condition of the vouching rule (believe an entry
/// from any trusted adder), or replace a pinned pair with the entry of a
/// later vault.
#[cfg(not(unix))]
#[test]
fn row_pq_t_registry_bind_pinned() {
    not_applicable("PQ-T-registry:bind-pinned", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_registry_bind_pinned() {
    check("PQ-T-registry:bind-pinned", |p| bind(p, Start::Pinned));
}

/// SPEC.md line 1288, **Registry**, the arm of a pin that never recorded the
/// member: a fresh clone accepts mallory's vault with `murk trust` (which
/// confirms only her own pair), so it holds no pair for xena, whom her entry
/// pairs with her key. A vault signed as xena under that key is refused
/// before pat removes mallory ("refused by rule 4 until murk trust confirms
/// the pair", line 1163), after it, and after pat removes alice too.
///
/// Mutant: believe an entry for a group member from a trusted adder who is
/// not in the group, when the vault is accepted with `murk trust`.
#[cfg(not(unix))]
#[test]
fn row_pq_t_registry_bind_unpinned() {
    not_applicable("PQ-T-registry:bind-unpinned", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_registry_bind_unpinned() {
    check("PQ-T-registry:bind-unpinned", |p| bind(p, Start::Unpinned));
}

/// SPEC.md line 1288, **Registry**: "A vault that pairs a pinned recipient
/// with another signer fingerprint is refused, and so is one that pairs one
/// signer fingerprint with two recipients." (and line 1175, rule 3: "a vault
/// whose entry pairs a signer fingerprint that this machine pins for another
/// recipient ... is refused as tampering".) nina pins xena's own pair.
/// mallory's vaults, each otherwise an honest save: xena and mallory share
/// one signer fingerprint; xena is paired with the signer fingerprint nina
/// pins for pat; a vault signed as xena pairs her with another key. Each is
/// refused with the trust files unchanged. Line 1141 says an entry for
/// another recipient never refuses a vault except by the structural check of
/// rule 3, so the last case (a plain entry for a pinned recipient in a vault
/// that mallory signs) is held to the one thing both texts agree on: the
/// pinned pair is never replaced. The decisive step is nina loading the
/// first of these vaults; an honest save by mallory loads on pat as the
/// control.
///
/// Mutant: drop the structural check of rule 3 (one signer fingerprint, one
/// recipient) from the load.
/// On a platform without the harness's pseudo-terminal the row is skipped.
#[cfg(not(unix))]
#[test]
fn row_pq_t_registry_structural() {
    not_applicable("PQ-T-registry:structural", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_registry_structural() {
    check("PQ-T-registry:structural", |p| {
        let w = bind_world()?;
        let (pat, mallory, xena) = (w.key("pat"), w.key("mallory"), w.key("xena"));
        let rogue = SigningKey::rogue("mallory binds xena");
        w.pull("mallory")?;
        driver::add(w.m("mallory"), "NOISE", "n", None).need("mallory saves")?;
        let own = w.vault("mallory")?;
        let honest = trial(&w, "pat", &own)?;
        p.require(honest.ran.ok, "an honest save by mallory loads on pat")?;
        let nina = w.m("nina");
        p.require(
            held(nina, &xena).is_some_and(|h| h.signer == signer(&xena)),
            "nina holds xena's own pair",
        )?;

        // One signer fingerprint, two recipients: xena gets mallory's own key.
        let mut twice = own.clone();
        bind_key(&mut twice, &xena, &mallory.verifying_key());
        twice.sign(&mallory);
        // xena gets the key nina pins for pat, whose own entry is not in the file.
        let mut stolen = own.clone();
        if let Some(bindings) = stolen.json.at_mut(&["bindings"]) {
            bindings.remove(&fp(&pat));
        }
        bind_key(&mut stolen, &xena, &pat.verifying_key());
        stolen.sign(&mallory);
        // A vault signed as xena, whose pair nina pins, under another key.
        let as_xena = signed_as(&own, &xena, &rogue);
        // xena's entry replaced by another key in a vault mallory signs.
        let mut bound = own.clone();
        plant_entry(&mut bound, &xena, &rogue, &mallory);
        let before = records(nina)?;

        p.reached();
        refused_at(
            p,
            &w,
            "nina",
            &twice,
            "a vault that pairs one signer fingerprint with two recipients",
        )?;
        refused_at(
            p,
            &w,
            "nina",
            &stolen,
            "a vault that pairs xena with the signer fingerprint pinned for pat",
        )?;
        refused_at(
            p,
            &w,
            "nina",
            &as_xena,
            "a vault signed as xena, whose pair is pinned, under another signer fingerprint",
        )?;
        let t = trial(&w, "nina", &bound)?;
        p.note(format!(
            "nina loading a plain entry for xena under another key: {}",
            t.ran.summary()
        ));
        p.target(
            records(nina).is_ok_and(|after| oracles::p4_pairs(&before, &after).is_empty()),
            "a plain entry for xena under another key replaces no pinned pair",
        );
        p.target(
            held(nina, &xena).is_some_and(|h| h.signer == signer(&xena)),
            "nina still holds xena's own pair",
        );
        Ok(())
    });
}

/// SPEC.md line 1288, **Registry**: "`murk trust` records only the signer's
/// own pair as confirmed." and line 1166: "Every other entry it records, the
/// creator's included, is on the signer's word." pat founds the vault and
/// authorizes mallory and xena; mallory (not the creator) makes the vault's
/// next save. A second machine of xena's, with no trust records, accepts that
/// vault with `murk trust`: it holds mallory's pair as independently
/// confirmed, pat's pair (the creator's) on mallory's word, and no other pair
/// as confirmed besides xena's own key. The decisive step is `murk trust`.
///
/// Mutant: make `murk trust` record every entry of the vault it accepts as
/// independently confirmed.
#[test]
fn row_pq_t_registry_trust_signer() {
    check("PQ-T-registry:trust-signer", |p| {
        let mut w = World::team(&["pat", "mallory", "xena"])?;
        let (pat, mallory, xena) = (w.key("pat"), w.key("mallory"), w.key("xena"));
        sync(&w, "mallory")?;
        driver::add(w.m("mallory"), "FROM_MALLORY", "m", None).need("mallory saves")?;
        w.commit_push("mallory", "mallory saves")?;
        w.fresh("xena2", "xena")?;
        let x2 = w.m("xena2");

        p.reached();
        driver::trust(x2).need("xena's second machine accepts mallory's vault with murk trust")?;
        let rec = records(x2)?;
        let confirmed: Vec<&str> = rec
            .pairs
            .iter()
            .filter(|pair| pair.independent)
            .map(|pair| pair.recipient.as_str())
            .collect();
        p.target(
            confirmed.contains(&fp(&mallory).as_str()),
            "the signer's own pair, mallory's, is confirmed",
        );
        p.target(
            confirmed.iter().all(|r| *r == fp(&mallory) || *r == fp(&xena)),
            format!("no other pair is confirmed besides the signer's and this machine's own key: {confirmed:?}"),
        );
        p.target(
            held_on_word_of(x2, &pat, &mallory),
            "the creator's pair is held on the signer's word",
        );
        Ok(())
    });
}

/// SPEC.md line 1288, **Registry**: "Dropping an entry drops the entries
/// recorded on its recipient's word." (and line 1143: "when the adder's own
/// entry goes, transitively".) pat founds the vault and authorizes alice and
/// nina; alice authorizes xena, and xena authorizes yuri. nina's machine
/// holds xena's pair on alice's word and yuri's on xena's, and loads saves by
/// both. pat then removes alice. nina's load of that vault drops xena's
/// entry (its adder is gone), and with it yuri's, which the vault that drops
/// them never pins again; the removed alice's pair stays recorded; the next
/// signed save by xena and by yuri is refused. The decisive step is pat's
/// removal of alice.
///
/// Mutant: judge an entry only by whether its adder is removed, not by
/// whether the adder's own entry still counts.
#[test]
fn row_pq_t_registry_drop_chain() {
    check("PQ-T-registry:drop-chain", |p| {
        let mut w = World::team(&["pat", "alice", "nina"])?;
        let (alice, xena, yuri) = (w.key("alice"), w.key("xena"), w.key("yuri"));
        w.machine("xena", "xena")?;
        w.join("alice", "xena", &Confirm::Yes)?;
        sync(&w, "nina")?;
        sync(&w, "pat")?;
        w.machine("yuri", "yuri")?;
        w.join("xena", "yuri", &Confirm::Yes)?;
        sync(&w, "nina")?;
        sync(&w, "pat")?;
        driver::add(w.m("xena"), "XSAVE", "x", None).need("xena saves")?;
        w.commit_push("xena", "xena saves")?;
        w.pull("yuri")?;
        driver::add(w.m("yuri"), "YSAVE", "y", None).need("yuri saves")?;
        w.commit_push("yuri", "yuri saves")?;
        sync(&w, "nina")?;
        sync(&w, "pat")?;
        let nina = w.m("nina");
        p.require(
            held_on_word_of(nina, &xena, &alice) && held_on_word_of(nina, &yuri, &xena),
            "nina holds xena's pair on alice's word and yuri's on xena's",
        )?;
        let before = records(nina)?;

        p.reached();
        driver::revoke(w.m("pat"), "alice", &Revoke::default()).need("pat revokes alice")?;
        w.commit_push("pat", "pat revokes alice")?;
        w.pull("nina")?;
        let loaded = driver::load(nina);
        p.target(
            loaded.ok,
            format!(
                "nina loads the vault that removes alice ({})",
                loaded.summary()
            ),
        );
        p.target(
            held(nina, &xena).is_none(),
            "xena's entry, on alice's word, is dropped",
        );
        p.target(
            held(nina, &yuri).is_none(),
            "yuri's entry, on xena's word, is dropped with it",
        );
        if let Some(after) = driver::pq_records(nina) {
            p.target(
                after.pair_of(&fp(&alice)).is_some() || after.removed.contains(&fp(&alice)),
                "the pair of the removed alice stays recorded",
            );
            p.target(
                oracles::p4_pairs(&before, &after).is_empty(),
                "the drops replace no pair and leave no signer or recipient twice",
            );
        } else {
            p.target(false, "nina's records are readable after the load");
        }
        let removal = w.vault("nina")?;
        refused_at(
            p,
            &w,
            "nina",
            &next_save_by(&removal, &xena),
            "xena's next signed save",
        )?;
        refused_at(
            p,
            &w,
            "nina",
            &next_save_by(&removal, &yuri),
            "yuri's next signed save",
        )?;
        Ok(())
    });
}

/// What a vault of a branch that gives nina something to record: pat
/// authorizes yuri (a new entry, a new `shared` epoch). The vault is on the
/// branch `feature`; `main` is where nina has loaded before.
fn feature_world() -> Result<World, String> {
    let mut w = World::team(&["pat", "nina"])?;
    w.machine("yuri", "yuri")?;
    let bundle = w.bundle_of("yuri")?;
    w.branch("pat", "feature")?;
    driver::authorize(w.m("pat"), &bundle, "yuri", &Confirm::Yes)
        .need("pat authorizes yuri on feature")?;
    w.commit_push("pat", "authorize yuri on feature")?;
    Ok(w)
}

/// The control of a recording check: the vault in nina's checkout carries an
/// entry and an epoch her records do not hold, so a load that records would
/// show.
fn shows_something_new(p: &Probe, w: &World, old: &PqRecords) -> Result<(), String> {
    let yuri = w.key("yuri");
    let v = w.vault("nina")?;
    p.require(
        v.pairs().contains_key(&fp(&yuri)),
        "the vault carries yuri's entry",
    )?;
    let epoch = v
        .envelope(&Aud::Shared)
        .map(|(e, _)| vault4::to_hex(&e))
        .ok_or("the vault has no shared envelope")?;
    p.require(
        old.epochs.iter().all(|e| e.epoch != epoch),
        "the vault has an epoch nina never accepted",
    )
}

/// SPEC.md line 1288, **Registry**: "A history load ... record[s] no entry
/// and no epoch." (and line 524: "reading history (another branch, a
/// detached HEAD, `murk diff`) never adds trust".) pat authorizes yuri on
/// the branch `feature`. nina, who has loaded `main`, checks out the tip of
/// `feature` on a detached HEAD and loads it, then reads it with `murk diff`
/// from `main`: her trust files are byte for byte as they were, and her
/// records hold no pair for yuri and no new epoch. The decisive step is the
/// load of the detached revision.
///
/// Mutant: record the registry entries and epochs of a vault in a load that
/// is history (a branch never accepted, a detached HEAD, `murk diff`).
#[test]
fn row_pq_t_registry_history_load() {
    check("PQ-T-registry:history-load", |p| {
        let w = feature_world()?;
        let (nina, yuri) = (w.m("nina"), w.key("yuri"));
        w.fetch("nina")?;
        w.checkout("nina", "origin/feature")?;
        let old = records(nina)?;
        shows_something_new(p, &w, &old)?;
        let before = driver::trust_files(nina);

        p.reached();
        let ran = driver::load(nina);
        let after = driver::trust_files(nina);
        p.target(
            ran.ok,
            format!(
                "a vault signed by a trusted member loads as history ({})",
                ran.summary()
            ),
        );
        p.target(
            oracles::p9_unchanged(&before, &after, "a load on a detached HEAD").is_empty(),
            "a load on a detached HEAD leaves the trust files unchanged",
        );
        p.target(
            held(nina, &yuri).is_none()
                && driver::pq_records(nina)
                    .is_some_and(|r| r.epochs == old.epochs && r.pairs == old.pairs),
            "a load on a detached HEAD records no entry and no epoch",
        );
        w.checkout("nina", "main")?;
        let before = driver::trust_files(nina);
        let diff = driver::diff(nina, "origin/feature");
        p.note(format!("murk diff origin/feature: {}", diff.summary()));
        p.target(
            oracles::p9_unchanged(&before, &driver::trust_files(nina), "murk diff").is_empty(),
            "murk diff of another branch leaves the trust files unchanged",
        );
        Ok(())
    });
}

/// SPEC.md line 1288, **Registry**: "A ... load under `MURK_TRUSTED_SIGNERS`
/// record[s] no entry and no epoch." (and line 567: "Such a load leaves the
/// pin unchanged".) pat authorizes yuri on `main`. nina, who holds a pin, and
/// a fresh CI runner with no records load that vault under
/// `MURK_TRUSTED_SIGNERS` naming pat's pair: both load it, nina's trust files
/// are byte for byte as they were, and the runner's `HOME` holds none. The
/// decisive step is the load under the variable.
///
/// Mutant: record pairs and epochs in a load whose trust comes from
/// `MURK_TRUSTED_SIGNERS`.
#[test]
fn row_pq_t_registry_ci_load() {
    check("PQ-T-registry:ci-load", |p| {
        let mut w = World::team(&["pat", "nina"])?;
        let (pat, yuri) = (w.key("pat"), w.key("yuri"));
        w.machine("yuri", "yuri")?;
        let bundle = w.bundle_of("yuri")?;
        driver::authorize(w.m("pat"), &bundle, "yuri", &Confirm::Yes)
            .need("pat authorizes yuri")?;
        w.commit_push("pat", "authorize yuri")?;
        w.pull("nina")?;
        w.fresh("ci", "nina")?;
        let (nina, ci) = (w.m("nina"), w.m("ci"));
        let old = records(nina)?;
        shows_something_new(p, &w, &old)?;
        let entries = [pat.pair_entry()];
        let (nina_before, ci_before) = (driver::trust_files(nina), driver::trust_files(ci));

        p.reached();
        let pinned = driver::load_trusting(nina, &entries);
        p.require(
            pinned.ok,
            "a load under MURK_TRUSTED_SIGNERS naming pat's pair succeeds on nina",
        )?;
        p.target(
            oracles::p9_unchanged(
                &nina_before,
                &driver::trust_files(nina),
                "a load under MURK_TRUSTED_SIGNERS",
            )
            .is_empty(),
            "a load under MURK_TRUSTED_SIGNERS leaves nina's trust files unchanged",
        );
        p.target(
            held(nina, &yuri).is_none()
                && driver::pq_records(nina)
                    .is_some_and(|r| r.epochs == old.epochs && r.pairs == old.pairs),
            "a load under MURK_TRUSTED_SIGNERS records no entry and no epoch on nina",
        );
        let runner = driver::load_trusting(ci, &entries);
        p.require(
            runner.ok,
            "a load under MURK_TRUSTED_SIGNERS naming pat's pair succeeds on a runner",
        )?;
        p.target(
            oracles::p9_unchanged(&ci_before, &driver::trust_files(ci), "a runner's load")
                .is_empty(),
            "a runner with no records still has none after the load",
        );
        p.target(
            driver::pq_records(ci).is_none_or(|r| r.pairs.is_empty() && r.epochs.is_empty()),
            "the runner records no entry and no epoch",
        );
        Ok(())
    });
}

/// SPEC.md line 1288, **Registry**, last sentence, and line 1176 (rule 4):
/// "A vault that removes the voucher of its own signer loads, and that
/// signer's next save is refused until `murk trust`." "The signer is judged
/// before the removals, so a vault that removes the voucher of its own signer
/// loads, and the signer's pair stops counting for every later save." pat
/// founds the vault and authorizes alice; alice authorizes xena; nina holds
/// xena's pair on alice's word and loads a save by xena. xena then saves a
/// vault that removes alice. nina loads it, holds no pair for xena after it,
/// and refuses xena's next save until `murk trust`. The decisive step is
/// xena's removal of alice.
///
/// Mutant: judge the signer after the removals the vault carries.
#[test]
fn row_pq_t_registry_voucher_removed() {
    check("PQ-T-registry:voucher-removed", |p| {
        let mut w = World::team(&["pat", "alice", "nina"])?;
        let (alice, xena) = (w.key("alice"), w.key("xena"));
        w.machine("xena", "xena")?;
        w.join("alice", "xena", &Confirm::Yes)?;
        sync(&w, "nina")?;
        driver::add(w.m("xena"), "XSAVE", "x", None).need("xena saves")?;
        w.commit_push("xena", "xena saves")?;
        sync(&w, "nina")?;
        let nina = w.m("nina");
        p.require(
            held_on_word_of(nina, &xena, &alice),
            "nina holds xena's pair on alice's word",
        )?;

        p.reached();
        driver::revoke(w.m("xena"), "alice", &Revoke::default()).need("xena removes alice")?;
        w.commit_push("xena", "xena revokes alice")?;
        w.pull("nina")?;
        let loaded = driver::load(nina);
        p.target(
            loaded.ok,
            format!(
                "nina loads the vault xena signed that removes alice, xena's voucher ({})",
                loaded.summary()
            ),
        );
        p.target(
            held(nina, &xena).is_none(),
            "xena's pair stops counting once alice, who vouched for it, is removed",
        );
        driver::add(w.m("xena"), "XNEXT", "x", None).need("xena saves again")?;
        w.commit_push("xena", "xena saves again")?;
        w.pull("nina")?;
        refused_until_trust(p, &w, "nina", "xena's next signed save");
        Ok(())
    });
}

// ── Merge laundering ──

/// The world of SPEC.md line 1289: nobody honest holds a pair for xena, a
/// member of `prod`, and mallory, not in `prod`, has a branch whose vault
/// pairs xena with a key of hers. mallory authorizes xena (so xena's real
/// pair is on her word); pat, a member of `prod`, adds xena to it with `--yes`
/// (so no machine of an honest member holds the pair: the group-add vault
/// drops it, and `--yes` confirms nothing). mallory then saves on the branch
/// `attack` and pairs xena with a key she holds; pat saves on `main`.
struct Laundering {
    w: World,
    pat: Member,
    mallory: Member,
    xena: Member,
    rogue: SigningKey,
    /// The commit of the group-add vault, where `attack` and `main` part.
    base: String,
}

fn launder_setup(p: &Probe) -> Result<Laundering, String> {
    let mut w = World::team(&["pat", "mallory", "nina"])?;
    let (pat, mallory, xena) = (w.key("pat"), w.key("mallory"), w.key("xena"));
    let rogue = SigningKey::rogue("mallory binds xena");
    driver::group_create(w.m("pat"), "prod").need("pat creates prod")?;
    w.commit_push("pat", "prod")?;
    sync(&w, "mallory")?;
    w.machine("xena", "xena")?;
    w.join("mallory", "xena", &Confirm::Yes)?;
    sync(&w, "pat")?;
    driver::group_add(w.m("pat"), "prod", "xena", &Confirm::Yes).need("pat adds xena to prod")?;
    w.commit_push("pat", "xena joins prod")?;
    let base = w.head("pat")?;
    sync(&w, "nina")?;
    sync(&w, "mallory")?;
    p.require(
        held(w.m("pat"), &xena).is_none() && held(w.m("nina"), &xena).is_none(),
        "no honest machine holds a pair for xena",
    )?;
    w.branch("mallory", "attack")?;
    driver::add(w.m("mallory"), "MVAL", "m", None).need("mallory saves on attack")?;
    let mut forged = w.vault("mallory")?;
    plant_entry(&mut forged, &xena, &rogue, &mallory);
    w.publish("mallory", &forged.bytes(), "mallory binds xena to her key")?;
    driver::add(w.m("pat"), "PVAL", "p", Some("me")).need("pat saves on main")?;
    w.commit_push("pat", "pat saves")?;
    w.fetch("pat")?;
    Ok(Laundering {
        w,
        pat,
        mallory,
        xena,
        rogue,
        base,
    })
}

/// pat, a member of `prod` whose machine holds no pair for xena, merges the
/// branches with a key; `swapped` puts mallory's branch on ours. The merged
/// file carries no entry for xena, and a later vault signed as xena under
/// mallory's key is refused on pat's machine and on nina's.
fn launder(p: &mut Probe, swapped: bool) -> Result<(), String> {
    let at = launder_setup(p)?;
    let w = &at.w;
    p.reached();
    let merged = if swapped {
        w.checkout("pat", "attack")?;
        w.merge("pat", "main")
    } else {
        w.merge("pat", "origin/attack")
    };
    p.target(
        merged.clean(),
        format!(
            "pat's keyed merge of the two branches is clean ({})",
            merged.git.summary()
        ),
    );
    if !merged.clean() {
        return Ok(());
    }
    let result = w.vault("pat")?;
    let held_by_pat = driver::pq_records(w.m("pat"));
    p.target(
        oracles::p5_published(&result, &at.pat, held_by_pat.as_ref()).is_empty(),
        "the merged file carries no entry that pat's machine did not confirm independently",
    );
    p.target(
        result.pairs().get(&fp(&at.xena)) != Some(&at.rogue.fingerprint().to_string()),
        "the merged file does not pair xena with mallory's key",
    );
    let later = signed_as(&result, &at.xena, &at.rogue);
    refused_at(
        p,
        w,
        "pat",
        &later,
        "a later vault signed as xena under mallory's key",
    )?;
    accepted_at(p, w, "nina", &result, "the merged vault")?;
    refused_at(
        p,
        w,
        "nina",
        &later,
        "a later vault signed as xena under mallory's key",
    )?;
    Ok(())
}

/// SPEC.md line 1289, **Merge laundering**: "Starting from machines with no
/// recorded pair for `X` (a member of `G`): a non-member of `G` adds an entry
/// pairing `X` with their own key on a branch, and a member of `G` merges it
/// with a key, ours and theirs swapped. The merged file carries no entry for
/// `X` that the merging machine did not confirm independently, and a later
/// vault signed as `X` with that key is refused everywhere." This is the arm
/// where pat merges mallory's branch into `main`: ours is pat's, theirs is
/// mallory's. The decisive step is the merge.
///
/// Mutant: make a keyed merge write the entries of both sides instead of
/// what a save by the merging machine would write (skip `vouched_registry`).
#[test]
fn row_pq_t_laundering_theirs() {
    check("PQ-T-laundering:theirs", |p| launder(p, false));
}

/// SPEC.md line 1289, **Merge laundering**, swapped: pat checks out
/// mallory's branch and merges `main` into it, so ours is the vault that
/// carries mallory's entry for xena and theirs is pat's. The merged file
/// carries no entry for xena that pat's machine did not confirm
/// independently, and a vault signed as xena under mallory's key is refused
/// on pat's machine and on nina's.
///
/// Mutant: keep ours' registry when merging (the swapped case of the
/// `vouched_registry` skip).
#[test]
fn row_pq_t_laundering_ours() {
    check("PQ-T-laundering:ours", |p| launder(p, true));
}

/// SPEC.md line 1289, last sentence: "A merge by a machine with no trust
/// records writes only its own entry." (and line 1154: "A 4.0 write never
/// republishes an entry it has not judged".) A second machine of pat's, with
/// an empty `HOME`, runs the merge driver over the same base, ours and
/// theirs, with `MURK_TRUSTED_SIGNERS` naming pat's and mallory's pairs: the
/// result carries pat's own entry and no other. The decisive step is the
/// driver run.
///
/// Mutant: carry the loaded entries forward in a merge when the machine has
/// no pin, as 3.0 does.
#[test]
fn row_pq_t_laundering_no_records() {
    check("PQ-T-laundering:no-records", |p| {
        let mut at = launder_setup(p)?;
        at.w.fresh("pat2", "pat")?;
        let m = at.w.m("pat2");
        let (base, ours, theirs) = (
            m.vault_at(&at.base),
            m.vault_at("origin/main"),
            m.vault_at("origin/attack"),
        );
        p.require(
            !base.is_empty() && !ours.is_empty() && !theirs.is_empty(),
            "pat's second machine has the base, main and attack",
        )?;
        let trusted = [at.pat.pair_entry(), at.mallory.pair_entry()].join(",");

        p.reached();
        let (ran, bytes) = merge_driver(
            m,
            &base,
            &ours,
            &theirs,
            &[("MURK_TRUSTED_SIGNERS", &trusted)],
        )?;
        p.target(
            ran.ok,
            format!(
                "a keyed merge with MURK_TRUSTED_SIGNERS and no pin goes through ({})",
                ran.summary()
            ),
        );
        if ran.ok {
            let result = Vault4::parse(&bytes)?;
            p.target(
                oracles::p5_published(&result, &at.pat, None).is_empty(),
                "a merge by a machine with no trust records writes only its own entry",
            );
        }
        Ok(())
    });
}

// ── Voucher outlived ──

/// SPEC.md line 1290, **Voucher outlived**: "Starting from machines with no
/// recorded pair for `X`: a merge by `P`, whose machine holds `X`'s pair on
/// `A`'s word, never publishes that entry, so no machine attributes it to
/// `P`, and after `A`'s removal `X`'s next signed save is refused until
/// `murk trust`." pat cuts a branch with a shared value; alice authorizes
/// xena on `main`; pat and nina load it, so both hold xena's pair on alice's
/// word. pat merges the branch (ours is alice's vault) with a key. The merged
/// file carries no entry for xena; no machine holds xena's pair on pat's
/// word; pat then removes alice, and after nina loads that, xena's next save
/// is refused until `murk trust`. The decisive step is the merge.
///
/// Mutant: let a keyed merge publish the entries its machine holds on
/// another signer's word.
#[test]
fn row_pq_t_voucher_outlived() {
    check("PQ-T-voucher-outlived", |p| {
        let mut w = World::team(&["pat", "alice", "nina"])?;
        let (pat, alice, xena) = (w.key("pat"), w.key("alice"), w.key("xena"));
        w.branch("pat", "topic")?;
        // A shared value: rule 14 judges no shared value, so the merge is
        // decided by the registry alone. pat's load of `main` below drops a
        // private or group value that only `topic` holds from the fallback
        // and retires it, and V5 would refuse the merge on that (SPEC.md,
        // Trust in a 4.0 vault, rule 14, The fallback and V5).
        driver::add(w.m("pat"), "TOPIC", "t", None).need("pat saves on a branch")?;
        w.commit_push("pat", "pat's topic")?;
        w.checkout("pat", "main")?;
        w.machine("xena", "xena")?;
        w.join("alice", "xena", &Confirm::Yes)?;
        // pat's save on `topic` moved her mark to the generation of alice's
        // authorizing vault, and only a load of a newer vault records its
        // entries (SPEC.md, What a load records: a current load): alice
        // saves once more, so that pat's and nina's loads are current.
        driver::add(w.m("alice"), "ASAVE", "a", None).need("alice saves again")?;
        w.commit_push("alice", "alice saves again")?;
        sync(&w, "pat")?;
        sync(&w, "nina")?;
        let (pat_m, nina) = (w.m("pat"), w.m("nina"));
        p.require(
            held_on_word_of(pat_m, &xena, &alice) && held_on_word_of(nina, &xena, &alice),
            "pat and nina hold xena's pair on alice's word",
        )?;

        p.reached();
        let merged = w.merge("pat", "topic");
        p.target(
            merged.clean(),
            format!("pat's keyed merge is clean ({})", merged.git.summary()),
        );
        if !merged.clean() {
            return Ok(());
        }
        let result = w.vault("pat")?;
        let held_by_pat = driver::pq_records(pat_m);
        p.target(
            oracles::p5_published(&result, &pat, held_by_pat.as_ref()).is_empty(),
            "the merged file publishes no entry that pat holds on another signer's word",
        );
        w.push("pat")?;
        w.pull("nina")?;
        p.target(driver::load(nina).ok, "nina loads pat's merge");
        p.target(
            [pat_m, nina]
                .iter()
                .all(|m| !held_on_word_of(m, &xena, &pat)),
            "no machine attributes xena's pair to pat",
        );

        driver::revoke(pat_m, "alice", &Revoke::default()).need("pat revokes alice")?;
        w.commit_push("pat", "pat revokes alice")?;
        w.pull("nina")?;
        p.target(
            driver::load(nina).ok,
            "nina loads the vault that removes alice",
        );
        p.target(
            held(nina, &xena).is_none(),
            "xena's pair stops counting on nina once alice is removed",
        );
        // xena holds pat's pair on alice's word, so her load of the vault
        // that removes alice passes (the signer is judged before the
        // removals) and drops pat's pair: her next save needs `murk trust`
        // (SPEC.md, Trust in a 4.0 vault, Order).
        w.pull("xena")?;
        driver::load(w.m("xena")).need("xena loads the vault that removes alice")?;
        driver::trust(w.m("xena")).need("xena accepts pat's vault with murk trust")?;
        driver::add(w.m("xena"), "XNEXT", "x", None).need("xena saves")?;
        w.commit_push("xena", "xena saves")?;
        w.pull("nina")?;
        refused_until_trust(p, &w, "nina", "xena's next signed save");
        Ok(())
    });
}

// ── Group join ──

/// How the group-add vault reaches `main`.
#[derive(Clone, Copy)]
enum Join {
    /// pat's own save.
    Save,
    /// pat's keyed merge of a branch that holds the group add.
    Merge,
}

/// The scenario of SPEC.md line 1291, **Group join**. pat (`P`) founds the
/// vault and makes `prod`; alice (`A`, not in `prod`) authorizes xena (`X`);
/// nina (`N`) loads that, so she holds xena's pair on alice's word, and
/// alice holds it as independently confirmed. pat adds xena to `prod`
/// (`confirm` answers the check of `group add --member`), by a save or by a
/// merge. Then:
///
/// - nina loads the group-add vault: it drops her entry for xena and never
///   pins it again;
/// - a vault signed as xena is refused on nina;
/// - pat's next save carries xena's entry only after the interactive check;
///   after it, xena's next save loads on nina, and after `--yes` it is still
///   refused until `murk trust`;
/// - on alice's machine nothing changes.
fn group_join(p: &mut Probe, how: Join, confirm: Confirm) -> Result<(), String> {
    let checked = matches!(confirm, Confirm::Interactive);
    let mut w = World::team(&["pat", "alice", "nina"])?;
    let (pat, alice, xena) = (w.key("pat"), w.key("alice"), w.key("xena"));
    driver::group_create(w.m("pat"), "prod").need("pat creates prod")?;
    w.commit_push("pat", "prod")?;
    sync(&w, "alice")?;
    sync(&w, "nina")?;
    w.machine("xena", "xena")?;
    w.join("alice", "xena", &Confirm::Yes)?;
    sync(&w, "pat")?;
    sync(&w, "nina")?;
    let (nina, alice_m) = (w.m("nina"), w.m("alice"));
    p.require(
        held_on_word_of(nina, &xena, &alice),
        "nina holds xena's pair on alice's word",
    )?;
    let alice_before = held(alice_m, &xena);
    p.require(
        alice_before.as_ref().is_some_and(|h| h.independent),
        "alice holds xena's pair as independently confirmed",
    )?;

    p.reached();
    match how {
        Join::Save => {
            driver::group_add(w.m("pat"), "prod", "xena", &confirm)
                .need("pat adds xena to prod")?;
            w.commit_push("pat", "xena joins prod")?;
        }
        Join::Merge => {
            w.branch("pat", "join")?;
            driver::group_add(w.m("pat"), "prod", "xena", &confirm)
                .need("pat adds xena to prod on a branch")?;
            // pat's group add stamps prod with its own generation on her
            // machine, and alice's save below has the same one: a keyed
            // merge credits a change to prod only from a side numbered above
            // that stamp (SPEC.md, Trust in a 4.0 vault, rule 10, The group
            // bound). pat saves once more on the branch, a value-only save
            // that leaves the stamp as it is.
            driver::add(w.m("pat"), "JVAL", "j", None).need("pat saves again on the branch")?;
            w.commit("pat", "xena joins prod")?;
            driver::add(alice_m, "AVAL", "a", Some("me")).need("alice saves on main")?;
            w.commit_push("alice", "alice saves")?;
            w.checkout("pat", "main")?;
            w.pull("pat")?;
            let merged = w.merge("pat", "join");
            p.target(
                merged.clean(),
                format!(
                    "pat's keyed merge of the group add is clean ({})",
                    merged.git.summary()
                ),
            );
            if !merged.clean() {
                return Ok(());
            }
            // The merge writes what a save by pat would: xena's entry only
            // when pat confirmed it independently (SPEC.md, Signer registry
            // in a 4.0 vault, What a save writes).
            let carried = w.vault("pat")?.pairs().get(&fp(&xena)).cloned();
            if checked {
                p.target(
                    carried == Some(signer(&xena)),
                    "pat's merge carries xena's entry: pat checked the pair out of band",
                );
            } else {
                p.target(
                    carried.is_none(),
                    "pat's merge does not carry xena's entry: --yes confirmed nothing",
                );
            }
            w.push("pat")?;
        }
    }

    // The group-add vault reaches nina, who fast-forwards and then loads it.
    w.pull("nina")?;
    let loaded = driver::load(nina);
    p.target(
        loaded.ok,
        format!("nina loads the group-add vault ({})", loaded.summary()),
    );
    p.target(
        held(nina, &xena).is_none(),
        "the group-add vault drops nina's entry for xena and never pins it again",
    );
    let group_add_vault = w.vault("nina")?;
    refused_at(
        p,
        &w,
        "nina",
        &next_save_by(&group_add_vault, &xena),
        "a vault signed as xena, after the group add",
    )?;

    // pat's next save.
    driver::add(w.m("pat"), "PNEXT", "p", None).need("pat saves again")?;
    w.commit_push("pat", "pat saves again")?;
    let carried = w.vault("pat")?.pairs().get(&fp(&xena)).cloned();
    if checked {
        p.target(
            carried == Some(signer(&xena)),
            "pat's next save carries xena's entry: pat checked the pair out of band",
        );
    } else {
        p.target(
            carried.is_none(),
            "pat's next save does not carry xena's entry: --yes confirmed nothing",
        );
    }
    w.pull("nina")?;
    let loaded = driver::load(nina);
    p.target(
        loaded.ok,
        format!("nina loads pat's next save ({})", loaded.summary()),
    );
    let x_next = next_save_by(&w.vault("nina")?, &xena);
    if checked {
        p.target(
            held_on_word_of(nina, &xena, &pat),
            "nina now holds xena's pair on pat's word",
        );
        accepted_at(
            p,
            &w,
            "nina",
            &x_next,
            "xena's next signed save, without murk trust",
        )?;
    } else {
        refused_at(
            p,
            &w,
            "nina",
            &x_next,
            "xena's next signed save, after --yes",
        )?;
        let genuine = nina.vault();
        w.put("nina", &x_next.bytes())?;
        let trusted = driver::trust(nina);
        let after = driver::load(nina);
        w.put("nina", &genuine)?;
        p.target(
            trusted.ok && after.ok,
            "murk trust accepts xena's signed save",
        );
    }

    // alice's own machine.
    w.pull("alice")?;
    let loaded = driver::load(alice_m);
    p.target(
        loaded.ok,
        format!(
            "alice, outside prod, loads the group-add vault and pat's next save ({})",
            loaded.summary()
        ),
    );
    p.target(
        held(alice_m, &xena) == alice_before,
        "nothing changes in alice's pair for xena",
    );
    let on_alice = next_save_by(&w.vault("alice")?, &xena);
    accepted_at(p, &w, "alice", &on_alice, "xena's next signed save")?;
    Ok(())
}

/// SPEC.md line 1291, **Group join**: "`A`, not in `G`, authorizes `X`. A
/// member `P` of `G` then adds `X` to `G`, by a save and by a merge. On a
/// machine `N` that held `X`'s pair on `A`'s word, a vault signed as `X` is
/// refused until `murk trust`, or until a later vault by `P` carries the
/// entry. With the interactive check in `group add --member`, `P`'s next
/// save makes `X`'s next save load on `N` without `murk trust`. ... The
/// group-add vault itself never re-pins the entry on `N`. On `A`'s own
/// machine nothing changes." This is the arm of a save with the interactive
/// check. The decisive step is the group add.
///
/// Mutant: let the vault that adds a recipient to a group pin that
/// recipient's entry again on the machine that held it on a non-member's
/// word, or drop the entry only for a vault that is not signed by a member
/// of the group.
/// On a platform without the harness's pseudo-terminal the row is skipped.
#[cfg(not(unix))]
#[test]
fn row_pq_t_group_join_save_check() {
    not_applicable("PQ-T-group-join:save-check", "needs a pty");
}

// Its decisive steps answer on a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_group_join_save_check() {
    check("PQ-T-group-join:save-check", |p| {
        group_join(p, Join::Save, Confirm::Interactive)
    });
}

/// SPEC.md line 1291, **Group join**, the arm of a save with `--yes`: "With
/// `--yes`, it does not." pat's `group add --member xena --yes` confirms
/// nothing, so pat's next save does not carry xena's entry and xena's next
/// signed save is still refused on nina until `murk trust`. The group-add
/// vault never re-pins the entry, and nothing changes on alice's machine.
/// The decisive step is the group add.
///
/// Mutant: make `group add --member --yes` count as the independent check
/// (upgrade the held entry to independent).
#[test]
fn row_pq_t_group_join_save_yes() {
    check("PQ-T-group-join:save-yes", |p| {
        group_join(p, Join::Save, Confirm::Yes)
    });
}

/// SPEC.md line 1291, **Group join**, the arm of a merge with the
/// interactive check: pat adds xena to `prod` on a branch with the check,
/// alice saves on `main`, and pat merges the branch with a key, so the
/// group-add vault nina meets is a merge result. That vault drops nina's
/// entry for xena and, though pat's merge carries the entry (pat confirmed it
/// independently), never pins it again: "a vouch for that pair takes effect
/// only from a later vault" (line 1143). A vault signed as xena is refused
/// until pat's next save, after which xena's next save loads.
///
/// Mutant: let a keyed merge that adds a recipient to a group re-pin the
/// entry it carries on the machine that held it on a non-member's word.
#[cfg(not(unix))]
#[test]
fn row_pq_t_group_join_merge_check() {
    not_applicable("PQ-T-group-join:merge-check", "needs a pty");
}

// Its decisive step answers at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_group_join_merge_check() {
    check("PQ-T-group-join:merge-check", |p| {
        group_join(p, Join::Merge, Confirm::Interactive)
    });
}

/// SPEC.md line 1291, **Group join**, the arm of a merge with `--yes`: as
/// the merge arm with the interactive check, but pat confirmed nothing, so
/// neither the merge vault nor pat's next save carries xena's entry, and
/// xena's next signed save is refused on nina until `murk trust`.
///
/// Mutant: make a keyed merge publish an entry its machine holds on a
/// non-member's word once the recipient joined a group.
#[test]
fn row_pq_t_group_join_merge_yes() {
    check("PQ-T-group-join:merge-yes", |p| {
        group_join(p, Join::Merge, Confirm::Yes)
    });
}

// ── Merge against the ancestor's groups ──

/// SPEC.md line 1292, **Merge against the ancestor's groups**: "`N` holds
/// `X`'s pair on `A`'s word (`A` not in `prod`, `X` in no group). `main` gets
/// `P`'s `group add prod --member X`, which `N` fast-forwards without
/// loading. A branch from it, signed as `X` under a second signing key that
/// `A` holds and that `N` holds as `X`'s pair on `A`'s word, adds `A` to
/// `prod` with a key `A` made. `N`'s keyed merge refuses that side as
/// unconfirmed, with ours and theirs swapped." alice authorizes xena and
/// publishes that vault with xena paired to a second signing key she holds
/// (her own code: [`plant_entry`]); nina loads it. pat makes `prod`
/// beforehand and adds xena with `--yes` on `main`, then saves once more
/// there; nina fast-forwards and does not load. alice cuts a branch at the
/// group-add vault and writes a vault on it that adds alice to `prod` under a
/// key she made, signed as xena under her second key. nina is a member of
/// `prod`: "A merge whose result changes the members of a group the merging
/// key is not in is refused even when a member of that group made the
/// change" (SPEC.md, Merges in a 4.0 vault, Removed members), and the
/// merge of any side over the group add changes `prod` as nina has it. A
/// control side by pat merges clean. The decisive step is nina's merge of
/// alice's branch, as theirs and as ours.
///
/// Mutant: judge each merge side with the groups the pin holds instead of
/// the authority ancestor's groups (so an entry that stopped counting at the
/// ancestor still makes the side count).
#[test]
fn row_pq_t_ancestor_groups() {
    check("PQ-T-ancestor-groups", |p| {
        let mut w = World::team(&["pat", "alice", "nina"])?;
        let (pat, alice, nina_key, xena) =
            (w.key("pat"), w.key("alice"), w.key("nina"), w.key("xena"));
        let second = SigningKey::rogue("alice's second signing key");
        driver::group_create(w.m("pat"), "prod").need("pat creates prod")?;
        driver::group_add(w.m("pat"), "prod", "nina", &Confirm::Yes)
            .need("pat adds nina to prod")?;
        w.commit_push("pat", "prod")?;
        sync(&w, "alice")?;
        sync(&w, "nina")?;
        w.machine("xena", "xena")?;
        let bundle = w.bundle_of("xena")?;
        driver::authorize(w.m("alice"), &bundle, "xena", &Confirm::Yes)
            .need("alice authorizes xena")?;
        let mut vault = w.vault("alice")?;
        plant_entry(&mut vault, &xena, &second, &alice);
        w.publish("alice", &vault.bytes(), "alice authorizes xena")?;
        sync(&w, "pat")?;
        sync(&w, "nina")?;
        let nina = w.m("nina");
        p.require(
            held_on_word_of(nina, &xena, &alice)
                && held(nina, &xena).is_some_and(|h| h.signer == second.fingerprint().to_string()),
            "nina holds alice's second key as xena's pair, on alice's word",
        )?;

        // main gets pat's group add, and then a save; a side branch carries an honest change.
        driver::group_add(w.m("pat"), "prod", "xena", &Confirm::Yes)
            .need("pat adds xena to prod")?;
        w.commit_push("pat", "xena joins prod")?;
        let group_add = w.head("pat")?;
        w.branch("pat", "ok")?;
        driver::add(w.m("pat"), "OKV", "o", Some("me")).need("pat saves on a branch")?;
        w.commit_push("pat", "pat's honest branch")?;
        w.checkout("pat", "main")?;
        driver::add(w.m("pat"), "PV", "p", Some("me")).need("pat saves on main")?;
        w.commit_push("pat", "pat saves on main")?;

        // alice cuts a branch at the group-add vault and writes the forged vault there.
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "-B", "b", &group_add])?;
        let mut forged = w.vault("alice")?;
        let alice_fp = fp(&alice);
        forge::edit_meta(&mut forged, &alice, |meta| {
            if let Some(list) = meta
                .get_mut("groups")
                .and_then(|g| g.get_mut("prod"))
                .and_then(|l| l.as_array_mut())
            {
                list.push(serde_json::Value::String(alice_fp.clone()));
            }
        })?;
        rekey_group(
            &mut forged,
            "prod",
            &[&pat, &nina_key, &xena, &alice],
            "alice makes prod's key",
        )?;
        bump(&mut forged);
        bind_key(&mut forged, &xena, &second.verifying_key());
        forge::sign_as(&mut forged, &xena.recipient_fp(), &second);
        w.publish("alice", &forged.bytes(), "xena adds alice to prod")?;

        // git config is per clone: only the founder's clone has the merge driver.
        driver::murk(w.m("nina"), &["setup-merge-driver"]).need("nina sets up the merge driver")?;
        // nina fast-forwards main without loading; a control side merges clean.
        w.fetch("nina")?;
        w.pull("nina")?;
        let head = w.head("nina")?;
        let control = w.merge("nina", "origin/ok");
        p.require(
            control.clean(),
            format!(
                "a side by pat merges clean on nina ({})",
                control.git.summary()
            ),
        )?;
        w.reset_to("nina", &head)?;
        p.require(
            held_on_word_of(nina, &xena, &alice),
            "nina still holds xena's pair on alice's word: she has not loaded the group add",
        )?;

        p.reached();
        merge_refused(
            p,
            &w,
            "nina",
            "origin/b",
            "the side signed as xena under alice's second key, as theirs",
        )?;
        w.checkout("nina", "b")?;
        merge_refused(
            p,
            &w,
            "nina",
            "main",
            "the side signed as xena under alice's second key, as ours",
        )?;
        Ok(())
    });
}

// ── Voucher leaves ──

/// SPEC.md line 1293, **Voucher leaves**: "`B` vouched for `X` while both
/// were in `G`. A member removes `B` from `G` but not from the vault. On
/// machines that held `X`'s pair on `B`'s word, `X`'s next signed save is
/// refused. After `murk group confirm G` on one machine, which publishes the
/// pairs in its own save, it loads on the other machines." pat founds the
/// vault and makes `prod` with bea; bea authorizes xena and adds her to
/// `prod`; xena saves once, so a revision signed by her is in git. nina and
/// oleg hold xena's pair on bea's word. pat removes bea from `prod`: on nina
/// and oleg xena's pair is dropped, and xena's next signed save is refused.
/// pat runs `murk group confirm prod` (the key bytes come from the revision
/// xena signed) and the save it makes publishes xena's pair; after nina and
/// oleg load it, xena's next signed save loads on both. The decisive step is
/// pat's removal of bea from `prod`.
///
/// Mutant: keep an entry when its adder leaves a group the recipient is in
/// (apply only the join half of the group condition), or make `group confirm`
/// save without the confirmed pairs.
#[cfg(not(unix))]
#[test]
fn row_pq_t_voucher_leaves() {
    not_applicable("PQ-T-voucher-leaves", "needs a pty");
}

// Its setup confirms a pair at a pseudo-terminal, which this platform's
// harness has only on Unix.
#[cfg(unix)]
#[test]
fn row_pq_t_voucher_leaves() {
    check("PQ-T-voucher-leaves", |p| {
        let mut w = World::team(&["pat", "bea", "nina", "oleg"])?;
        let (pat, bea, xena) = (w.key("pat"), w.key("bea"), w.key("xena"));
        driver::group_create(w.m("pat"), "prod").need("pat creates prod")?;
        driver::group_add(w.m("pat"), "prod", "bea", &Confirm::Interactive)
            .need("pat adds bea to prod")?;
        w.commit_push("pat", "prod holds bea")?;
        for who in ["bea", "nina", "oleg"] {
            sync(&w, who)?;
        }
        w.machine("xena", "xena")?;
        w.join("bea", "xena", &Confirm::Yes)?;
        for who in ["pat", "nina", "oleg"] {
            sync(&w, who)?;
        }
        driver::group_add(w.m("bea"), "prod", "xena", &Confirm::Interactive)
            .need("bea adds xena to prod")?;
        w.commit_push("bea", "xena joins prod")?;
        for who in ["pat", "nina", "oleg"] {
            sync(&w, who)?;
        }
        catch_up(&w, "xena")?;
        driver::add(w.m("xena"), "XEARLY", "x", None).need("xena saves")?;
        w.commit_push("xena", "xena saves")?;
        for who in ["pat", "nina", "oleg"] {
            sync(&w, who)?;
        }
        p.require(
            ["nina", "oleg"]
                .iter()
                .all(|m| held_on_word_of(w.m(m), &xena, &bea)),
            "nina and oleg hold xena's pair on bea's word",
        )?;

        p.reached();
        driver::group_rm_member(w.m("pat"), "prod", "bea").need("pat removes bea from prod")?;
        w.commit_push("pat", "bea leaves prod")?;
        for who in ["nina", "oleg"] {
            sync(&w, who)?;
            p.target(
                held(w.m(who), &xena).is_none(),
                format!("{who} drops xena's pair: bea, who vouched for it, left prod"),
            );
            let base = w.vault(who)?;
            refused_at(
                p,
                &w,
                who,
                &next_save_by(&base, &xena),
                "xena's next signed save",
            )?;
        }

        let confirmed = driver::group_confirm(w.m("pat"), "prod", &Confirm::Interactive);
        p.target(
            confirmed.ok,
            format!(
                "murk group confirm prod succeeds on pat ({})",
                confirmed.summary()
            ),
        );
        if !confirmed.ok {
            return Ok(());
        }
        w.commit_push("pat", "pat confirms prod's pairs")?;
        let published = w.vault("pat")?;
        let records_of_pat = driver::pq_records(w.m("pat"));
        p.target(
            published.pairs().get(&fp(&xena)) == Some(&signer(&xena)),
            "the save of murk group confirm publishes xena's pair",
        );
        p.target(
            oracles::p5_published(&published, &pat, records_of_pat.as_ref()).is_empty(),
            "that save publishes only pairs pat confirmed independently, and pat's own",
        );
        for who in ["nina", "oleg"] {
            w.pull(who)?;
            let loaded = driver::load(w.m(who));
            p.target(
                loaded.ok,
                format!("{who} loads pat's save ({})", loaded.summary()),
            );
            let base = w.vault(who)?;
            accepted_at(
                p,
                &w,
                who,
                &next_save_by(&base, &xena),
                "xena's next signed save",
            )?;
        }
        Ok(())
    });
}
