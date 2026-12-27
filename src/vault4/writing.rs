// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::format::{self, Meta4, Vault4};
use super::seal::{self, Aud, AudienceKey, Slot};
use super::{
    Changes, Member, Next, Opened, Place, Removals, accept, b64d, check, check_epochs,
    check_groups, check_publish, check_vault_values, epoch_records, grant, json, judge,
    key_commits, next_members, next_revision, place_for_write, place_of, places, read_file,
    registry, replace_groups, values,
};
use crate::pq::fp_text;
use crate::pqtrust::{self, EpochRecord, PqTrust};

/// A new vault file written next to its target and fsynced, not yet in
/// place. Dropping it deletes the file.
struct Staged(tempfile::NamedTempFile);

/// Write `bytes` to a temporary file next to `path`, fsynced.
fn stage(path: &Path, bytes: &[u8]) -> Result<Staged, String> {
    crate::fsutil::stage_0600(crate::fsutil::dir_of(path), &[bytes])
        .map(Staged)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

impl Staged {
    /// Rename the file over `path` (or, with `create_new`, only where no
    /// file is) and fsync the directory, with the stop points of a save
    /// around the rename.
    fn rename_into_place(self, path: &Path, create_new: bool) -> Result<(), String> {
        let io = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
        pqtrust::stop_after("before-rename");
        if create_new {
            self.0.persist_noclobber(path).map_err(|e| io(e.error))?;
        } else {
            self.0.persist(path).map_err(|e| io(e.error))?;
        }
        crate::fsutil::sync_dir(crate::fsutil::dir_of(path));
        pqtrust::stop_after("rename");
        Ok(())
    }
}

/// What a publish reads first and compares again under the pin lock
/// (SPEC.md, Publication and locks, step 1): this machine's records for the
/// vault id, the target file's bytes, the branch and the commit checked
/// out. The commit is read from git's files ([`crate::git::head_commit_state`]),
/// with git asked only where those files cannot tell (reftable); a commit
/// that cannot be resolved never compares equal.
pub(super) struct Token {
    pub(super) records: Option<PqTrust>,
    pub(super) file: Option<Vec<u8>>,
    pub(super) place: Place,
    commit: Result<crate::git::HeadCommit, String>,
}

fn commit_of(path: &Path) -> Result<crate::git::HeadCommit, String> {
    let abs = std::path::absolute(path).map_err(|e| e.to_string())?;
    crate::git::head_commit_state(&abs)
}

pub(super) fn read_target(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match read_file(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn snapshot(path: &Path, target: &Path, vault_id: &str) -> Result<Token, String> {
    let records = pqtrust::read(&path.to_string_lossy(), vault_id)?;
    let file = read_target(target)?;
    Ok(Token {
        records,
        file,
        place: place_of(path),
        commit: commit_of(path),
    })
}

fn changed_on_disk(path: &Path) -> String {
    format!(
        "{} changed on disk while murk was saving, so murk did not overwrite it. Nothing was written.",
        path.display()
    )
}

/// Why a publish under the pin lock did not rename: start again from the
/// snapshot. Never shown: [`publish_locked`] retries on it.
pub(super) const RETRY: &str = "internal: the trust state changed since the snapshot";

/// Most attempts of one publish.
const ATTEMPTS: u32 = 16;

/// Publish a vault file in the three steps of SPEC.md, Publication and
/// locks. `prepare` runs without the pin lock on a fresh [`Token`]: it makes
/// every trust decision against the token's records, builds and signs the
/// file, and returns its bytes and the step to run under the lock. The file
/// is then staged next to the target. Under the lock, inside one
/// [`pqtrust::update`]: the target file must still be the token's (else
/// nothing is written), and the records and the branch must still be the
/// token's (else start again, at most [`ATTEMPTS`] times). Then
/// `under_lock` judges again and records the acceptance on the records held
/// there, and renames the staged file into place with the function it is
/// given (a save that removes a key first writes its pending removal, rule
/// 12); the trust-file replace and the marker follow. Every refusal comes
/// before the rename, and the staged file is deleted with it. The trust
/// records, the branch and the commit are those of the vault at `path`; the
/// file written is `target` (the vault itself, or git's `%A` for a merge).
pub(super) fn publish_locked<F, G>(
    path: &Path,
    target: &Path,
    vault_id: &str,
    point: &str,
    at: pqtrust::At<'_>,
    create_new: bool,
    mut prepare: F,
) -> Result<(), String>
where
    F: FnMut(&Token) -> Result<(Vec<u8>, G), String>,
    G: FnOnce(&mut pqtrust::Txn, &mut dyn FnMut() -> Result<(), String>) -> Result<(), String>,
{
    let path_str = path.to_string_lossy();
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            let cap = (25u64 << (attempt - 2).min(4)).min(400);
            std::thread::sleep(std::time::Duration::from_millis(rand::random_range(
                0..=cap,
            )));
        }
        let token = snapshot(path, target, vault_id)?;
        let (bytes, under_lock) = prepare(&token)?;
        let mut staged = Some(stage(target, &bytes)?);
        let result = pqtrust::update(&path_str, vault_id, point, at, |txn| {
            if read_target(target)? != token.file {
                return Err(changed_on_disk(target));
            }
            let same_records = match &token.records {
                None => txn.is_fresh(),
                Some(r) => {
                    // `update` commits pending removals before it hands over
                    // the records; a read counts them as committed too.
                    let mut r = r.clone();
                    r.commit_pending();
                    !txn.is_fresh() && r == **txn
                }
            };
            let same_commit = match (&token.commit, commit_of(path)) {
                (Ok(before), Ok(now)) => *before == now,
                _ => false,
            };
            if !same_records || !same_commit || place_of(path) != token.place {
                return Err(RETRY.into());
            }
            let mut rename = || match staged.take() {
                Some(s) => s.rename_into_place(target, create_new),
                None => Err("internal error: the staged vault was renamed twice".into()),
            };
            under_lock(txn, &mut rename)
        });
        match result {
            Err(pqtrust::UpdateError::Refused(e)) if e == RETRY => {}
            other => return other.map_err(String::from),
        }
    }
    Err(format!(
        "nothing was written: the trust state for {} changed {ATTEMPTS} times while murk was saving, because other murk processes on this machine (for example in other worktrees of this repository) were saving at the same time. Running the command again is safe.",
        path.display()
    ))
}

/// The registry a save by `me` writes (SPEC.md, What a save writes): for
/// each member after the save, the pair this machine confirmed
/// independently or this save confirms, with key bytes from the save's own
/// sources or the loaded vault's `bindings` that give exactly that pair,
/// plus `me`'s own. Never a pair held on another member's word, and never
/// one of a key recorded as removed that this save does not add back.
fn published_bindings(
    o: &Opened,
    me: &Member,
    r: Option<&PqTrust>,
    next: &Next,
    changes: &Changes,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for fp in &next.shared {
        let k = fp_text(fp);
        if *fp == me.fp || (r.is_some_and(|r| r.is_removed(&k)) && !changes.readd.contains(&k)) {
            continue;
        }
        let confirmed = changes
            .confirm
            .iter()
            .find(|c| c.recipient == k)
            .map(|c| c.signer.clone())
            .or_else(|| {
                r.and_then(|r| r.pair_of(&k))
                    .filter(|p| p.added_by.is_none())
                    .map(|p| p.signer.clone())
            });
        let Some(signer) = confirmed else {
            continue;
        };
        let found = changes
            .keys
            .get(&k)
            .cloned()
            .into_iter()
            .chain(o.file.body.bindings.get(&k).map(|vk| b64d(vk)))
            .find(|vk| crate::pq::signer_fingerprint(vk).to_string() == signer);
        if let Some(vk) = found {
            out.insert(k, STANDARD.encode(vk));
        }
    }
    out.insert(fp_text(&me.fp), STANDARD.encode(&me.verifying_key));
    out
}

/// What an own save records under the pin lock, once its checks passed and
/// before its rename (the trust file is written only after the rename): the
/// acceptance of the vault it writes ([`accept`]), the members it removed
/// (rule 12: whether or not they were trusted here, so a key this machine
/// consented to with `--re-add` is recorded too), the members it added as
/// trusted (and the removal records of keys it adds back, rule 10), the
/// revocation ids of the grants it revoked, the pairs it confirms, the pairs
/// a change of groups or a removal no longer lets count, and its groups.
fn record_own_save(
    r: &mut PqTrust,
    me: &Member,
    changes: &Changes,
    shared: &BTreeSet<[u8; 32]>,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    tombstones: &BTreeMap<String, BTreeSet<String>>,
    removals: &Removals,
    saved: &values::Saved,
) -> Result<(), String> {
    // The groups this save changes against the records of its place (rule
    // 10, The group bound): one it changes against the file it saved over
    // is stamped with this save's generation and names it as the fence
    // revision; one it only carried, with the generation of that file and
    // no fence revision.
    let stamps = values::group_changes(r, place, &changes.groups, epochs);
    accept(
        r,
        me,
        shared,
        &changes.groups,
        epochs,
        generation,
        place,
        fork,
        true,
        &saved.snap,
        &values::Fallback::Only(&saved.changed),
    )?;
    let (made, carried): (BTreeSet<String>, BTreeSet<String>) =
        stamps.into_iter().partition(|g| saved.groups.contains(g));
    values::stamp(r, &made, generation, fork, true);
    values::stamp(r, &carried, saved.over, &saved.over_fork, false);
    // A key this save puts in a group from which this machine recorded its
    // removal is a deliberate re-add to that group (`group add --member`):
    // a save of a vault that already gave it the group's key was refused
    // before it got here.
    for (g, members) in &changes.groups {
        for k in members {
            r.lift_group_removal(g, k);
        }
    }
    removals.record(r, generation);
    for (added, _) in &changes.added {
        let k = fp_text(crate::pq::recipient_fingerprint(added).as_bytes());
        if r.is_removed(&k) && !changes.readd.contains(&k) {
            return Err(format!(
                "{k} is recorded as removed from this vault on this machine; only `murk circle authorize` adds it back"
            ));
        }
        r.trusted.insert(k.clone());
        r.ever_trusted.insert(k);
    }
    for k in &changes.readd {
        r.lift_removal(k);
    }
    for g in &changes.grants {
        r.grants.insert(fp_text(
            crate::pq::recipient_fingerprint(&g.recipient).as_bytes(),
        ));
    }
    for (k, ids) in tombstones {
        r.revoked_grants_seen
            .entry(k.clone())
            .or_default()
            .extend(ids.iter().cloned());
    }
    for c in &changes.confirm {
        registry::confirm(r, &c.recipient, &c.signer, c.verified)?;
    }
    registry::drop_unbelieved(r, &changes.groups);
    replace_groups(r, &changes.groups);
    Ok(())
}

/// Rule 12, under the pin lock: write the pending removal of each key
/// `changes` removes that is not recorded as removed yet (step 1), rename
/// the staged vault (step 2), and only when this running save sees its own
/// rename fail, withdraw the pending records it wrote. A save that removes
/// no key goes straight to the rename.
pub(super) fn rename_with_pending(
    txn: &mut pqtrust::Txn,
    removals: &Removals,
    generation: u64,
    path: &Path,
    rename: &mut dyn FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let pending: Vec<&String> = removals
        .vault
        .iter()
        .filter(|k| !txn.removed.iter().any(|r| r.key == **k))
        .collect();
    let pending_groups: Vec<&(String, String)> = removals
        .groups
        .iter()
        .filter(|(g, k)| {
            !txn.group_removals
                .iter()
                .any(|r| r.group == *g && r.key == *k)
        })
        .collect();
    if pending.is_empty() && pending_groups.is_empty() {
        return rename();
    }
    let at = std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    for k in &pending {
        txn.pending_removals.retain(|p| p.key != **k);
        txn.pending_removals.push(pqtrust::PendingRemoval {
            key: (*k).clone(),
            generation,
            path: at.clone(),
        });
    }
    for (g, k) in &pending_groups {
        txn.pending_group_removals
            .retain(|p| !(p.group == *g && p.key == *k));
        txn.pending_group_removals
            .push(pqtrust::PendingGroupRemoval {
                group: g.clone(),
                key: k.clone(),
                generation,
                path: at.clone(),
            });
    }
    txn.write("pending-removal")?;
    if let Err(e) = rename() {
        txn.pending_removals
            .retain(|p| !(pending.contains(&&p.key) && p.generation == generation));
        txn.pending_group_removals.retain(|p| {
            !(p.generation == generation
                && pending_groups
                    .iter()
                    .any(|(g, k)| *g == p.group && *k == p.key))
        });
        return match txn.write("pending-removal") {
            Ok(()) => Err(e),
            Err(w) => Err(format!(
                "{e}\nthe pending removal this save wrote could not be withdrawn ({w}): it counts as a removal until `murk trust --re-add`"
            )),
        };
    }
    Ok(())
}

/// Save `changes` to the vault `o` was opened from, as `me`, in the steps
/// of [`publish_locked`]: every trust decision (the vault at the path still
/// the one `o` was opened from, its signer, `me`'s membership, recorded
/// removals, the rollback mark, the epochs, the pairs the save confirms) is
/// made on the snapshot, the next revision is built, signed and staged
/// without the pin lock, and under it the decisions are made again on the
/// records held there before the rename. A revoke or acceptance recorded at
/// any point since the load is seen. The caller holds the vault lock.
pub fn save(path: &Path, o: &Opened, me: &Member, changes: &Changes) -> Result<Saved, String> {
    save_with(path, o, me, changes, || {})
}

/// What a published save has to say: the lines for the grants the agent
/// policy cut, from the attempt that was published. The caller prints them
/// ([`Saved::report`]) right after the save, before its own output.
#[must_use = "a save's policy cut must be reported"]
#[derive(Debug, Default)]
pub struct Saved {
    pub policy_cut: Vec<String>,
}

impl Saved {
    /// Print what the save has to say, on stderr.
    pub fn report(&self) {
        for line in &self.policy_cut {
            eprintln!("{line}");
        }
    }
}

/// [`save`] for a grant revoke: its replace of the trust file is the one
/// the stop points `grant-revoke.tmp-written` and `grant-revoke.renamed`
/// name.
pub fn save_grant_revoke(
    path: &Path,
    o: &Opened,
    me: &Member,
    changes: &Changes,
) -> Result<Saved, String> {
    save_at(path, o, me, changes, "grant-revoke", || {})
}

/// [`save`], running `before_lock` after each attempt has signed and before
/// it stages and takes the pin lock. For tests of what lands in between.
#[doc(hidden)]
pub fn save_with(
    path: &Path,
    o: &Opened,
    me: &Member,
    changes: &Changes,
    before_lock: impl FnMut(),
) -> Result<Saved, String> {
    save_at(path, o, me, changes, "pq-json", before_lock)
}

/// [`save_with`], with `point` naming the replace of the trust file after
/// the rename (for the stop hook).
#[allow(clippy::too_many_lines)] // judge, build, sign, stage, then judge and publish under the lock
fn save_at(
    path: &Path,
    o: &Opened,
    me: &Member,
    changes: &Changes,
    point: &str,
    mut before_lock: impl FnMut(),
) -> Result<Saved, String> {
    let cleared = place_for_write(path, o, "save the vault")?;
    // Each attempt replaces it, so the one published is the one reported.
    let cut = std::cell::RefCell::new(Vec::new());
    let old_epochs = epoch_records(
        &o.file.body.envelopes,
        &o.header.shared,
        &o.groups,
        &o.commits,
    );
    let at = pqtrust::At::Listing(&cleared);
    publish_locked(
        path,
        path,
        &o.file.body.vault_id,
        point,
        at,
        false,
        |token| {
            let on_disk = token
                .file
                .as_deref()
                .map(format::parse)
                .transpose()?
                .ok_or_else(|| changed_on_disk(path))?;
            if on_disk.signed_message() != o.file.signed_message() || on_disk.sig != o.file.sig {
                return Err(changed_on_disk(path));
            }
            let records = token.records.as_ref();
            let place = token.place.clone();
            judge(&o.file, &o.header, me, records, &place, path)?;
            grant::check_tombstones(&o.header, &grant::tombstoned(&o.meta, records), false, path)?;
            let generation = o
                .file
                .body
                .generation
                .max(records.map_or(0, |r| r.generation))
                + 1;
            if generation > json::MAX_UINT {
                return Err("this vault's counter is at its limit; it can no longer be saved on this machine. Make a new vault with `murk init --pq`".into());
            }
            // The revoked-grant ids it writes: the loaded set, those this
            // machine saw, less those it re-admitted (rule 11).
            let mut next = next_members(o, changes, records)?;
            *cut.borrow_mut() = next.take_cut();
            let shared = next.shared.clone();
            let groups = next.groups.clone();
            let bindings = published_bindings(o, me, records, &next, changes);
            let (file, meta) = next_revision(o, me, changes, next, bindings, generation)?;
            let bytes = check_publish(&file, &meta)?;
            let epochs = epoch_records(
                &file.body.envelopes,
                &shared,
                &groups,
                &key_commits(&file, me),
            );
            let fork = file.fork_fingerprint();
            let members_after: BTreeSet<String> = shared.iter().map(fp_text).collect();
            let members_before: BTreeSet<String> = o.header.shared.iter().map(fp_text).collect();
            let removals = Removals::between(
                &members_before,
                &o.meta.groups,
                &members_after,
                &changes.groups,
            );
            let tombstones: BTreeMap<String, BTreeSet<String>> = meta
                .revoked_grants
                .iter()
                .filter(|(k, ids)| o.meta.revoked_grants.get(*k) != Some(*ids))
                .map(|(k, ids)| (k.clone(), ids.clone()))
                .collect();
            let me_text = fp_text(&me.fp);
            let saved_snap = values::snapshot(&file, &changes.groups, &me_text);
            let saved = values::Saved {
                changed: values::changed(
                    &values::snapshot(&o.file, &o.meta.groups, &me_text),
                    &saved_snap,
                ),
                snap: saved_snap,
                groups: values::changed_groups(
                    &o.meta.groups,
                    &old_epochs,
                    &changes.groups,
                    &epochs,
                ),
                over: o.file.body.generation,
                over_fork: o.file.fork_fingerprint(),
            };
            let record = {
                let (epochs, place, removals) = (epochs.clone(), place.clone(), removals.clone());
                move |r: &mut PqTrust| {
                    record_own_save(
                        r,
                        me,
                        changes,
                        &shared,
                        &epochs,
                        generation,
                        &place,
                        &fork,
                        &tombstones,
                        &removals,
                        &saved,
                    )
                }
            };
            if let Some(r) = records {
                check_epochs(r, &old_epochs)?;
                check_epochs(r, &epochs)?;
                check_groups(
                    r,
                    &o.meta.groups,
                    &o.file.body.envelopes,
                    &o.commits,
                    &[],
                    &o.header,
                    path,
                )?;
                let repair: Vec<&String> = o.repair.iter().collect();
                check_vault_values(r, &o.file, &o.header, &o.meta, me, &place, &repair)?;
            }
            // What the save records must hold against the snapshot too, so a
            // refusal (a pair pinned otherwise, say) comes before anything is
            // staged.
            let mut trial =
                records.map_or_else(|| PqTrust::fresh(&o.file.body.vault_id), Clone::clone);
            record(&mut trial)?;
            let old_epochs = old_epochs.clone();
            before_lock();
            Ok((
                bytes,
                move |txn: &mut pqtrust::Txn, rename: &mut dyn FnMut() -> Result<(), String>| {
                    judge(
                        &o.file,
                        &o.header,
                        me,
                        (!txn.is_fresh()).then_some(&**txn),
                        &place,
                        path,
                    )?;
                    grant::check_tombstones(
                        &o.header,
                        &grant::tombstoned(&o.meta, (!txn.is_fresh()).then_some(&**txn)),
                        false,
                        path,
                    )?;
                    if !txn.is_fresh() {
                        check_groups(
                            txn,
                            &o.meta.groups,
                            &o.file.body.envelopes,
                            &o.commits,
                            &[],
                            &o.header,
                            path,
                        )?;
                        let repair: Vec<&String> = o.repair.iter().collect();
                        check_vault_values(txn, &o.file, &o.header, &o.meta, me, &place, &repair)?;
                    }
                    check_epochs(txn, &old_epochs)?;
                    check_epochs(txn, &epochs)?;
                    if generation <= txn.generation {
                        return Err(RETRY.into());
                    }
                    // What the save records is worked out before the pending
                    // removal is written, and replaces the records only after the
                    // rename: step 1 writes the pending removal alone.
                    let mut next = (**txn).clone();
                    record(&mut next)?;
                    // Before anything is published: a trust file this save
                    // would grow past the size murk reads is refused here
                    // (rule 14, The trust file's size).
                    txn.ensure_fits(&next)?;
                    rename_with_pending(txn, &removals, generation, path, rename)?;
                    **txn = next;
                    Ok(())
                },
            ))
        },
    )?;
    Ok(Saved {
        policy_cut: crate::save::policy_cut_lines(&cut.into_inner(), &path.to_string_lossy()),
    })
}

/// The git remote URL for the header, without credentials.
fn repo_url() -> String {
    crate::git::git_command()
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| crate::init::sanitize_remote_url(s.trim()))
        .unwrap_or_default()
}

/// Make a new 4.0 vault at `path` with `me` as its only member, named
/// `name`, and record it as trusted. The file is created exclusively.
pub fn create(path: &Path, me: &Member, name: &str) -> Result<Vault4, String> {
    crate::validate::new_text(name, false).map_err(|why| format!("name {why}"))?;
    let vault_name = path.file_name().map_or_else(
        || crate::types::DEFAULT_VAULT_NAME.into(),
        |n| n.to_string_lossy().into_owned(),
    );
    crate::validate::new_text(&vault_name, false).map_err(|why| format!("vault name {why}"))?;
    let (v, meta) = new_vault(me, name, vault_name, repo_url())?;
    let bytes = check_publish(&v, &meta)?;
    let h = check::header(&v)?;
    let epochs = epoch_records(
        &v.body.envelopes,
        &h.shared,
        &check::Groups::new(),
        &key_commits(&v, me),
    );
    let fork = v.fork_fingerprint();
    let cleared = places::Cleared::first_records(path, &v.body.vault_id);
    let at = pqtrust::At::Listing(&cleared);
    publish_locked(path, path, &v.body.vault_id, "trust", at, true, |token| {
        if token.file.is_some() {
            return Err(format!(
                "{} appeared while murk init was running; it was left unchanged",
                path.display()
            ));
        }
        let place = token.place.clone();
        let (h, epochs, fork) = (&h, &epochs, &fork);
        let snap = values::snapshot(&v, &registry::GroupMap::new(), &fp_text(&me.fp));
        Ok((
            bytes.clone(),
            move |txn: &mut pqtrust::Txn, rename: &mut dyn FnMut() -> Result<(), String>| {
                accept(
                    txn,
                    me,
                    &h.shared,
                    &registry::GroupMap::new(),
                    epochs,
                    1,
                    &place,
                    fork,
                    true,
                    &snap,
                    &values::Fallback::All,
                )?;
                txn.ensure_fits(txn)?;
                rename()
            },
        ))
    })?;
    Ok(v)
}

/// A new signed vault with `me` as its only member, named `name`.
pub(super) fn new_vault(
    me: &Member,
    name: &str,
    vault_name: String,
    repo: String,
) -> Result<(Vault4, Meta4), String> {
    let id_bytes: [u8; 16] = seal::os_random();
    let me_text = fp_text(&me.fp);
    let shared = AudienceKey::generate(Aud::Shared, BTreeSet::from([me.fp]), &me.fp)?;
    let wrap = shared.wrap(&id_bytes, std::slice::from_ref(&me.recipient), &me.fp)?;
    let meta = Meta4 {
        recipients: BTreeMap::from([(me_text.clone(), name.to_string())]),
        ..Meta4::default()
    };
    let meta_json = serde_json::to_vec(&meta).map_err(|e| format!("internal error: {e}"))?;
    let body = format::Body {
        version: format::VERSION.into(),
        created: crate::now_utc(),
        vault_name,
        repo,
        vault_id: seal::hex(&id_bytes),
        generation: 1,
        recipients: vec![me.recipient.to_string()],
        bindings: BTreeMap::from([(me_text, STANDARD.encode(&me.verifying_key))]),
        schema: BTreeMap::new(),
        policy: None,
        envelopes: format::Envelopes {
            shared: format::Envelope {
                epoch: seal::hex(shared.epoch()),
                wrap: STANDARD.encode(wrap),
            },
            groups: BTreeMap::new(),
        },
        agents: BTreeMap::new(),
        secrets: BTreeMap::new(),
        meta: STANDARD.encode(shared.seal(&id_bytes, &Slot::Meta, &meta_json)),
        migrated: None,
    };
    let mut v = Vault4 { body, sig: None };
    v.sign(&me.recipient_fp(), &me.seed.signing_key())?;
    Ok((v, meta))
}
