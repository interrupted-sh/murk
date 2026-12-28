// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Vault save path: re-encrypt only what changed, rebuild the meta blob, and
//! re-MAC / re-sign it so the on-disk vault stays integrity-anchored.

use crate::{
    MurkError, compute_mac, crypto, decode_mac_key, encrypt_value, generate_mac_key,
    parse_recipients, register_signer, sign_vault, signing_identity, types, vault,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Re-encrypt a key's shared (everyone) ciphertext, reusing the existing one
/// when the value and recipient set are unchanged (for minimal git diffs).
///
/// A shared value the writer couldn't decrypt at load (an agent grant is
/// excluded from the shared tier) keeps its stored ciphertext unchanged.
/// [`unreadable_reencrypts`] has already refused the save if that ciphertext
/// would need new recipients.
fn rebuild_shared(
    key: &str,
    vault: &types::Vault,
    recipients: &crypto::SafeRecipients<'_>,
    recipients_changed: bool,
    original: &types::Murk,
    current: &types::Murk,
) -> Result<String, MurkError> {
    let existing = vault.secrets.get(key).map(|e| e.shared.as_str());
    let Some(value) = current.values.get(key) else {
        // The writer read a shared value at load and it's gone now: deleted, or
        // moved to another tier. Otherwise it's a scoped/group-only key (no
        // shared ciphertext) or one the writer can't read, so keep what's stored.
        if original.values.contains_key(key) {
            return Ok(String::new());
        }
        return Ok(existing.unwrap_or_default().to_owned());
    };
    // Reuse the stored ciphertext when the value and recipient set are unchanged.
    if !recipients_changed
        && original.values.get(key) == Some(value)
        && let Some(existing) = existing
    {
        return Ok(existing.to_owned());
    }
    crate::encrypt_value_to(value.as_bytes(), recipients)
}

/// Name every stored value the writer couldn't decrypt at load whose tier
/// gained a recipient since: carrying its old ciphertext over would leave the
/// new recipient unable to read it, and the writer can't re-encrypt it. Returns
/// one `KEY (tier)` label per value, empty when the save is safe.
///
/// A tier that only lost recipients (a revoke) is not listed: the removed
/// recipient could already read that exact value, revoke marks it as owed a
/// rotation, and the next value change goes through a reader who re-encrypts it.
/// Keys the writer deleted outright are skipped; deletion is deliberate.
fn unreadable_reencrypts(
    vault: &types::Vault,
    original: &types::Murk,
    current: &types::Murk,
    keys: &BTreeSet<&String>,
    shared_gained: bool,
) -> Vec<String> {
    let gained_member = |group: &str| {
        let before = original.groups.get(group);
        current.groups.get(group).is_some_and(|members| {
            members
                .iter()
                .any(|pk| !before.is_some_and(|m| m.contains(pk)))
        })
    };
    let mut blocked = Vec::new();
    for key in keys {
        let Some(entry) = vault.secrets.get(key.as_str()) else {
            continue;
        };
        if shared_gained
            && !entry.shared.is_empty()
            && !original.values.contains_key(key.as_str())
            && !current.values.contains_key(key.as_str())
        {
            blocked.push(format!("{key} (shared)"));
        }
        let read_at_load = original.grouped.get(key.as_str());
        let written_now = current.grouped.get(key.as_str());
        for group in entry.grouped.keys() {
            if gained_member(group)
                && !read_at_load.is_some_and(|m| m.contains_key(group))
                && !written_now.is_some_and(|m| m.contains_key(group))
            {
                blocked.push(format!("{key} (group {group})"));
            }
        }
    }
    blocked
}

/// Re-encrypt a key's scoped (per-recipient) ciphertexts, keeping unchanged
/// entries and dropping ones removed since load.
fn rebuild_private(
    key: &str,
    vault: &types::Vault,
    original: &types::Murk,
    current: &types::Murk,
) -> Result<BTreeMap<String, String>, MurkError> {
    let mut scoped = vault
        .secrets
        .get(key)
        .map(|e| e.private.clone())
        .unwrap_or_default();

    // Loading files a legacy alias spelling (SSH comment, uppercase age key)
    // under the canonical pubkey, so a rewrite or removal replaces every
    // spelling of that key, never leaving a stale copy behind.
    let drop_spellings = |scoped: &mut BTreeMap<String, String>, pk: &str| {
        scoped.retain(|k, _| !crate::recipients::same_recipient(k, pk));
    };

    if let Some(key_scoped) = current.private.get(key) {
        for (pk, val) in key_scoped {
            let original_val = original.private.get(key).and_then(|m| m.get(pk));
            if original_val != Some(val) {
                let recipient = crypto::parse_recipient(pk)?;
                drop_spellings(&mut scoped, pk);
                scoped.insert(pk.clone(), encrypt_value(val.as_bytes(), &[recipient])?);
            }
        }
    }

    if let Some(orig_key_scoped) = original.private.get(key) {
        for pk in orig_key_scoped.keys() {
            let still_present = current.private.get(key).is_some_and(|m| m.contains_key(pk));
            if !still_present {
                drop_spellings(&mut scoped, pk);
            }
        }
    }

    Ok(canonical_keys(scoped).into_iter().collect())
}

/// Re-encrypt a key's named-group ciphertexts to each group's current members.
/// Re-encrypts when the value changed or the group's membership changed; drops
/// groups removed since load.
fn rebuild_grouped(
    key: &str,
    vault: &types::Vault,
    changed_groups: &BTreeSet<&str>,
    original: &types::Murk,
    current: &types::Murk,
) -> Result<BTreeMap<String, String>, MurkError> {
    let mut grouped = vault
        .secrets
        .get(key)
        .map(|e| e.grouped.clone())
        .unwrap_or_default();

    if let Some(key_grouped) = current.grouped.get(key) {
        for (group, val) in key_grouped {
            let members = current.groups.get(group).ok_or_else(|| {
                MurkError::Secret(format!("secret {key} references unknown group {group}"))
            })?;
            let original_val = original.grouped.get(key).and_then(|m| m.get(group));
            if original_val != Some(val) || changed_groups.contains(group.as_str()) {
                let group_recipients = parse_recipients(members)?;
                grouped.insert(
                    group.clone(),
                    encrypt_value(val.as_bytes(), &group_recipients)?,
                );
            }
        }
    }

    if let Some(orig_key_grouped) = original.grouped.get(key) {
        for group in orig_key_grouped.keys() {
            let still_present = current
                .grouped
                .get(key)
                .is_some_and(|m| m.contains_key(group));
            if !still_present {
                grouped.remove(group);
            }
        }
    }

    Ok(grouped)
}

/// Keep each active grant's private copy of `key` in sync with the key's current
/// shared value. A grant stages a per-agent private copy at grant time; without
/// this, rotating a granted key would leave the agent reading the stale value
/// (the operator can't see the agent's ciphertext to re-encrypt it, and
/// `rebuild_private` preserves it as-is). When the value changed since load and
/// the operator can read it, re-encrypt the agent's copy; unchanged values keep
/// their preserved ciphertext (no churn), and keys the operator can't read are
/// left untouched.
fn resync_grant_private(
    key: &str,
    private: &mut BTreeMap<String, String>,
    original: &types::Murk,
    current: &types::Murk,
) -> Result<(), MurkError> {
    let Some(value) = current.values.get(key) else {
        return Ok(());
    };
    if original.values.get(key) == Some(value) {
        return Ok(());
    }
    for grant in current.grants.values() {
        if grant.scope.iter().any(|k| k == key) {
            let recipient = crypto::parse_recipient(&grant.pubkey)?;
            private.insert(
                grant.pubkey.clone(),
                encrypt_value(value.as_bytes(), &[recipient])?,
            );
        }
    }
    Ok(())
}

/// The key this save is made with: it must exist and be one of the vault's
/// recipients, or the write would encrypt secrets the saver can't read back.
fn saving_identity(vault: &types::Vault) -> Result<crypto::MurkIdentity, MurkError> {
    let saver = signing_identity().ok_or_else(|| {
        MurkError::Key(
            "refusing to save: no usable key to save with. Set MURK_KEY or MURK_KEY_FILE".into(),
        )
    })?;
    let saver_pubkey = saver.pubkey_string()?;
    if !crate::load::is_listed_recipient(vault, &saver_pubkey) {
        return Err(MurkError::Recipient(format!(
            "refusing to save: your key ({}) is not a recipient of this vault, so the write would \
             encrypt secrets you can't read back. Run `murk circle` to check, or ask a recipient \
             to authorize you",
            crate::validate::show(&saver_pubkey)
        )));
    }
    Ok(saver)
}

/// Set the vault's identity and rollback counter for this save, both covered
/// by the signature. The counter moves past the highest this machine
/// accepted, so a deliberate revert (an older file restored, then saved)
/// reads as newer to everyone. Refuses, changing nothing, when the counter
/// would go past [`crate::trust::MAX_GENERATION`]: every machine would refuse
/// the vault written.
fn advance_identity(
    vault_path: &str,
    vault: &mut types::Vault,
    prior_pin: Option<&crate::pins::TrustPin>,
) -> Result<(), MurkError> {
    let generation = crate::trust::next_generation(
        vault
            .generation
            .max(prior_pin.map_or(0, |p| p.generation)),
    )
    .ok_or_else(|| {
        MurkError::Secret(format!(
            "refusing to save: the save counter of vault {vault_path} is at its limit — the next save would be numbered above {}, the largest murk accepts, so every machine would refuse it\nnothing was written\n{}",
            crate::trust::MAX_GENERATION,
            crate::trust::counter_limit_recovery(vault_path, prior_pin)
        ))
    })?;
    if vault.vault_id.is_empty() {
        // A vault written by murk 0.13 gets its id on the first 0.14 save. Use
        // the one this machine already pinned, else derive it from the
        // vault's own creation stamp and name, so teammates upgrading
        // separately (or on different branches) arrive at the same id.
        vault.vault_id = prior_pin
            .map(|p| p.vault_id.clone())
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| derived_vault_id(vault));
    }
    vault.generation = generation;
    Ok(())
}

/// Drop or narrow grants before a save, so a grant only ever receives values
/// it is still entitled to. Returns the adjusted state, or `None` when nothing
/// changed (the common case, so no clone).
///
/// - An expired grant (or one with an unreadable or missing expiry) is removed
///   with its recipient entry and scoped copies, so a rotation after the TTL
///   never re-encrypts to it. Scope keys whose value this save leaves unchanged
///   are marked as owed a rotation, like any revoke; a key rotated in this very
///   save is not, since the agent never gets the new value.
/// - A scoped key that no longer has a shared value (moved to a group, or
///   removed) leaves the grant's scope, and the grant's copy of it is deleted:
///   scope binds to the shared secret it was granted, not to the key name, so
///   a later key of the same name is not handed to the agent. A grant whose
///   scope empties is removed.
/// - A scoped key the vault's agent policy, as this save writes it, does not
///   allow (a tightened policy, or a tag taken off the key) leaves the scope
///   the same way, and so does the grant's stored copy of any key the
///   policy does not allow, scoped or not and under any spelling of its key
///   (see [`shut_out_keys`]). The grant held the value it was cut off from,
///   so a key it held at load that this save leaves unchanged owes a
///   rotation; a key rotated in this save does not. These cuts are reported
///   (see [`PolicyCut`]).
fn prune_grants(
    vault: &mut types::Vault,
    original: &types::Murk,
    current: &types::Murk,
    now: crate::time::UtcTime,
) -> Result<Option<Pruned>, MurkError> {
    let expired = |name: &str, grant: &types::GrantEntry| {
        crate::policy::check_grant_expiry(name, grant, now).is_err()
    };
    // A key "left the shared tier" only if the writer read it and it's gone.
    // A shared value the writer never could read (the carry-over case) still
    // stands, so its grants are left alone.
    let unreadable_shared: BTreeSet<String> = vault
        .secrets
        .iter()
        .filter(|(k, e)| !e.shared.is_empty() && !original.values.contains_key(k.as_str()))
        .map(|(k, _)| k.clone())
        .collect();
    let still_shared =
        |key: &String| current.values.contains_key(key) || unreadable_shared.contains(key);
    // Policy and tags are plaintext header fields, so every writer judges
    // them alike, whatever values its key can read.
    let shut: BTreeMap<&str, BTreeSet<String>> = current
        .grants
        .iter()
        .map(|(name, g)| {
            let keys = shut_out_keys(vault, &g.pubkey, &g.scope, still_shared);
            (name.as_str(), keys)
        })
        .collect();
    if !current.grants.iter().any(|(name, g)| {
        expired(name, g) || !g.scope.iter().all(still_shared) || !shut[name.as_str()].is_empty()
    }) {
        return Ok(None);
    }

    // A key still holds a value someone can use: a shared value, or a group
    // value (one the writer reads, or one it carries over unread).
    let live =
        |key: &String| still_shared(key) || current.grouped.get(key).is_some_and(|m| !m.is_empty());
    let mut pruned = current.clone();
    let mut cut = Vec::new();
    for (name, grant) in &current.grants {
        let shut_out = &shut[name.as_str()];
        let (kept, gone): (Vec<String>, Vec<String>) = grant
            .scope
            .iter()
            .cloned()
            .partition(|k| still_shared(k) && !shut_out.contains(k));
        // The key was in the grant's scope as loaded.
        let in_scope = |k: &String| {
            original
                .grants
                .get(name)
                .filter(|g| g.pubkey == grant.pubkey)
                .is_some_and(|g| g.scope.contains(k))
        };
        // The grant held a key's value when its record was in the state as
        // loaded, with the key in its scope or a copy of it on disk.
        let held = |k: &String| {
            original
                .grants
                .get(name)
                .filter(|g| g.pubkey == grant.pubkey)
                .is_some_and(|g| {
                    g.scope.contains(k)
                        || vault.secrets.get(k).is_some_and(|e| {
                            e.private
                                .keys()
                                .any(|pk| crate::recipients::same_recipient(pk, &grant.pubkey))
                        })
                })
        };
        // A copy of a key that still holds a shared or group value may still
        // be the live value, so it is reported and owed like a scoped key. A
        // copy of a key with no value left (removed in this save, say) goes
        // without a word: no rotation could settle it.
        let lost: Vec<String> = shut_out
            .iter()
            .filter(|k| live(k) || unread_group_value(vault, original, k))
            .cloned()
            .collect();
        let owed: Vec<String> = lost
            .iter()
            .filter(|k| held(k) && known_value_stands(vault, original, current, k, in_scope(k)))
            .cloned()
            .collect();
        crate::mark_revoked(vault, &owed, now);
        if !lost.is_empty() {
            let removed = expired(name, grant) || kept.is_empty();
            cut.push(PolicyCut {
                grant: name.clone(),
                way_back: WayBack::of(grant, &kept, &lost, !removed, still_shared),
                removed: kept.is_empty(),
                expired: !kept.is_empty() && expired(name, grant),
                keys: lost,
                owed,
            });
        }
        if expired(name, grant) || kept.is_empty() {
            remove_whole_grant(vault, &mut pruned, name, grant)?;
            if expired(name, grant) {
                let same: Vec<String> = kept
                    .into_iter()
                    .filter(|k| known_value_stands(vault, original, current, k, in_scope(k)))
                    .collect();
                crate::mark_revoked(vault, &same, now);
            }
            continue;
        }
        drop_grant_copies(vault, &grant.pubkey, gone.iter().chain(shut_out));
        for key in gone.iter().chain(shut_out) {
            // A copy staged in this very save (a grant minted with it).
            if let Some(copies) = pruned.private.get_mut(key) {
                copies.retain(|pk, _| !crate::recipients::same_recipient(pk, &grant.pubkey));
            }
        }
        if let Some(g) = pruned.grants.get_mut(name) {
            g.scope = kept;
        }
    }
    Ok(Some(Pruned { state: pruned, cut }))
}

/// Whether a value the grant could have known of `key` still stands after
/// this save, so the key owes a rotation. `in_scope` says the key was in the
/// grant's scope as loaded.
///
/// What the grant could have known: for a key in its scope that held a
/// shared value at load, that shared value; for anything else (a stored copy
/// outside the scope, or no shared value at load), every value the key held
/// at load, shared and group, since nothing tells which one the copy holds.
///
/// A known value stands when a value the key holds after the save equals it,
/// in the shared tier or in any group (plaintext), or when it is one the
/// writer could not read and the save carries it over unread (overwritten,
/// it is gone). A key in the scope whose shared value goes in this save also
/// stands while a group value it held at load stands. A key that held no
/// value at all at load counts as standing.
fn known_value_stands(
    vault: &types::Vault,
    original: &types::Murk,
    current: &types::Murk,
    key: &str,
    in_scope: bool,
) -> bool {
    let shared_at_load = original.values.get(key).map(|v| v.as_str());
    let unread_shared =
        shared_at_load.is_none() && vault.secrets.get(key).is_some_and(|e| !e.shared.is_empty());
    let shared_after = current.values.get(key).map(|v| v.as_str());
    // A shared value the writer cannot read stays unless the save writes one.
    let unread_shared_carried = unread_shared && shared_after.is_none();
    // The writer can neither change nor drop a group value it cannot read.
    let unread_group_carried = unread_group_value(vault, original, key);
    let groups_at_load: Vec<&str> = original
        .grouped
        .get(key)
        .into_iter()
        .flat_map(|m| m.values().map(|v| v.as_str()))
        .collect();
    let after: Vec<&str> = shared_after
        .into_iter()
        .chain(
            current
                .grouped
                .get(key)
                .into_iter()
                .flat_map(|m| m.values().map(|v| v.as_str())),
        )
        .collect();
    let stands = |v: &str| after.contains(&v);

    if in_scope && (shared_at_load.is_some() || unread_shared) {
        let shared_goes = shared_after.is_none() && !unread_shared_carried;
        return unread_shared_carried
            || shared_at_load.is_some_and(stands)
            || (shared_goes && (unread_group_carried || groups_at_load.iter().any(|g| stands(g))));
    }
    let held_nothing = shared_at_load.is_none()
        && !unread_shared
        && groups_at_load.is_empty()
        && !unread_group_carried;
    held_nothing
        || unread_shared_carried
        || unread_group_carried
        || shared_at_load.is_some_and(stands)
        || groups_at_load.iter().any(|g| stands(g))
}

/// Whether `key` holds a stored group value of a group the writer could
/// not read at load: that value stands, unread, after the save.
fn unread_group_value(vault: &types::Vault, original: &types::Murk, key: &str) -> bool {
    vault.secrets.get(key).is_some_and(|e| {
        e.grouped
            .keys()
            .any(|g| !original.grouped.get(key).is_some_and(|m| m.contains_key(g)))
    })
}

/// Remove grant `name` from `pruned` with its recipient entry and every copy
/// it holds.
fn remove_whole_grant(
    vault: &mut types::Vault,
    pruned: &mut types::Murk,
    name: &str,
    grant: &types::GrantEntry,
) -> Result<(), MurkError> {
    crate::remove_grant(pruned, name)?;
    if vault.recipients.contains(&grant.pubkey) {
        crate::revoke_recipient(vault, pruned, &grant.pubkey)?;
    } else {
        // A save earlier in this command already revoked it (a caller that
        // saves twice from one loaded state): clear what's left.
        pruned.recipients.remove(&grant.pubkey);
        for members in pruned.groups.values_mut() {
            members.retain(|pk| pk != &grant.pubkey);
        }
        let every: Vec<String> = vault.secrets.keys().cloned().collect();
        drop_grant_copies(vault, &grant.pubkey, &every);
    }
    Ok(())
}

/// The keys the agent policy, as `vault` holds it, shuts grant key `pubkey`
/// out of: each key of `scope` that `shared` says still holds a shared value,
/// and each key with a stored copy for any spelling of `pubkey`, whether or
/// not the scope lists it (an older murk or a hand edit can leave one). Every
/// write that signs (a save, a keyed merge) cuts these.
pub(crate) fn shut_out_keys(
    vault: &types::Vault,
    pubkey: &str,
    scope: &[String],
    shared: impl Fn(&String) -> bool,
) -> BTreeSet<String> {
    let copies = vault
        .secrets
        .iter()
        .filter(|(_, e)| {
            e.private
                .keys()
                .any(|pk| crate::recipients::same_recipient(pk, pubkey))
        })
        .map(|(k, _)| k);
    scope
        .iter()
        .filter(|k| shared(k))
        .chain(copies)
        .filter(|k| !crate::policy::is_agent_key_allowed(vault, k))
        .cloned()
        .collect()
}

/// Delete the copy of each of `keys` stored for any spelling of grant key
/// `pubkey`. The copies of everyone else stay.
pub(crate) fn drop_grant_copies<'a>(
    vault: &mut types::Vault,
    pubkey: &str,
    keys: impl IntoIterator<Item = &'a String>,
) {
    for key in keys {
        if let Some(entry) = vault.secrets.get_mut(key) {
            entry
                .private
                .retain(|pk, _| !crate::recipients::same_recipient(pk, pubkey));
        }
    }
}

/// What [`prune_grants`] changed: the state to save, and the grants the agent
/// policy cut.
#[derive(Debug)]
struct Pruned {
    state: types::Murk,
    cut: Vec<PolicyCut>,
}

/// A grant that lost keys because the vault's agent policy does not allow
/// them. Names only, never a value.
#[derive(Debug)]
pub(crate) struct PolicyCut {
    pub(crate) grant: String,
    /// The keys the grant lost: each still holds a shared or group value.
    pub(crate) keys: Vec<String>,
    /// The grant kept no key of its scope, so it is removed.
    pub(crate) removed: bool,
    /// The grant kept a key but is past its time limit, so it is removed
    /// anyway.
    pub(crate) expired: bool,
    /// The keys cut that owe a rotation: the grant held their value, and the
    /// write leaves it unchanged.
    pub(crate) owed: Vec<String>,
    /// The command that gives the grant its keys back once the policy allows
    /// them; `None` when every key it lost was outside its scope.
    pub(crate) way_back: Option<WayBack>,
}

/// The way back for a grant the policy cut: what `murk agent init` or `murk
/// agent grant --renew` needs to give it back the scope it had.
#[derive(Debug)]
pub(crate) struct WayBack {
    /// The grant's record survives the write, so it is renewed; else it is
    /// minted again.
    pub(crate) renew: bool,
    /// The keys of the recorded scope it keeps, then those it lost that still
    /// hold a shared value: never a key outside the scope it was granted.
    pub(crate) only: Vec<String>,
    /// The grant's original time limit as a `--ttl` value, if its record
    /// gives one.
    pub(crate) ttl: Option<String>,
}

impl WayBack {
    /// The way back for `grant`, which keeps `kept` and lost `lost`;
    /// `grantable` says which keys still hold a shared value.
    pub(crate) fn of(
        grant: &types::GrantEntry,
        kept: &[String],
        lost: &[String],
        renew: bool,
        grantable: impl Fn(&String) -> bool,
    ) -> Option<Self> {
        let regained: Vec<String> = lost
            .iter()
            .filter(|k| grant.scope.contains(k) && grantable(k))
            .cloned()
            .collect();
        if regained.is_empty() {
            return None;
        }
        Some(Self {
            renew,
            only: kept.iter().cloned().chain(regained).collect(),
            ttl: crate::grants::ttl_arg(&grant.issued_at, &grant.expires_at),
        })
    }
}

/// What a published write of the vault at `vault_path` says about the grants
/// the policy cut (see [`PolicyCut`]).
pub(crate) fn policy_cut_lines(cut: &[PolicyCut], vault_path: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for c in cut {
        let them = if c.keys.len() == 1 { "it" } else { "them" };
        let removed = if c.removed {
            ", so the grant is removed"
        } else if c.expired {
            "; the grant is past its time limit, so it is removed"
        } else {
            ""
        };
        lines.push(format!(
            "◆ grant {} lost {}: the agent policy does not allow {them}{removed}",
            c.grant,
            c.keys.join(", ")
        ));
        if !c.owed.is_empty() {
            lines.push(format!(
                "  it could read {} — rotate them to close it fully (`murk rotate --list` tracks them)",
                c.owed.join(", ")
            ));
        }
        let Some(way) = &c.way_back else {
            continue;
        };
        // A command that runs as printed once the policy allows the keys,
        // against this vault, with no longer a time limit than before.
        // `--name=` and `--vault=` keep a value with a leading dash a value;
        // the vault is always named, so `MURK_VAULT` cannot redirect the line.
        let mut args = format!("--name={}", c.grant);
        for k in &way.only {
            args.push_str(" --only ");
            args.push_str(k);
        }
        if let Some(ttl) = &way.ttl {
            args.push_str(" --ttl ");
            args.push_str(ttl);
        }
        if way.renew {
            args.push_str(" --renew");
        }
        args.push_str(" --vault=");
        args.push_str(&crate::env::shell_escape(vault_path));
        let command = if way.renew {
            format!("renew the grant with `murk agent grant {args}`")
        } else {
            format!("issue a new grant with `murk agent init {args}`")
        };
        let default_ttl = if way.ttl.is_none() {
            " (its time limit is unknown, so the default of 2h applies)"
        } else {
            ""
        };
        lines.push(format!(
            "  fixing the policy does not give a lost key back: {command}{default_ttl}; the agent then needs the new key file"
        ));
    }
    lines
}

/// How the *shared* recipient set (recipients minus agent grants) moved since
/// load: `(changed, gained)`. Any change forces full re-encryption of shared
/// values. Adding or removing an agent doesn't change this set, so it doesn't
/// needlessly churn shared ciphertext (and never pulls an agent into the
/// shared layer).
fn shared_recipient_change(
    vault: &types::Vault,
    original: &types::Murk,
    grant_pubkeys: &BTreeSet<&str>,
) -> (bool, bool) {
    let orig_grant_pubkeys: BTreeSet<&str> = original
        .grants
        .values()
        .map(|g| g.pubkey.as_str())
        .collect();
    let now: BTreeSet<&str> = vault
        .recipients
        .iter()
        .map(String::as_str)
        .filter(|pk| !grant_pubkeys.contains(pk))
        .collect();
    let before: BTreeSet<&str> = original
        .recipients
        .keys()
        .map(String::as_str)
        .filter(|pk| !orig_grant_pubkeys.contains(pk))
        .collect();
    (now != before, !now.is_subset(&before))
}

/// Who the meta blob is encrypted to: every recipient except agent grants. The
/// meta holds the MAC key, names, groups and every grant; a grant gets only its
/// own record, in its `agents` blob (see [`crate::agents`]).
fn meta_recipients(
    vault: &types::Vault,
    current: &types::Murk,
) -> Result<Vec<crypto::MurkRecipient>, MurkError> {
    parse_recipients(&crate::agents::meta_recipients(
        &vault.recipients,
        &current.grants,
    ))
}

/// Write each recipient once, in its canonical spelling. murk ≤ 0.13 compared
/// keys as exact strings, so a 2.x header can list one key twice (an SSH key
/// with and without its comment); a 3.x header never does.
fn canonicalise_recipients(vault: &mut types::Vault) {
    let mut seen = BTreeSet::new();
    vault.recipients = std::mem::take(&mut vault.recipients)
        .into_iter()
        .filter_map(|r| {
            let canonical = crate::recipients::canonical_recipient(&r).into_owned();
            seen.insert(canonical.clone()).then_some(canonical)
        })
        .collect();
}

/// `map` with every key in its canonical spelling. Where two spellings of one
/// key both have an entry, the one already spelled canonically wins.
fn canonical_keys<V>(map: impl IntoIterator<Item = (String, V)>) -> Vec<(String, V)> {
    let mut out: BTreeMap<String, (bool, V)> = BTreeMap::new();
    for (k, v) in map {
        let canonical = crate::recipients::canonical_recipient(&k);
        let exact = canonical == k.as_str();
        let canonical = canonical.into_owned();
        match out.get(&canonical) {
            Some((true, _)) => {}
            Some((false, _)) if !exact => {}
            _ => {
                out.insert(canonical, (exact, v));
            }
        }
    }
    out.into_iter().map(|(k, (_, v))| (k, v)).collect()
}

/// Refuse to save to a vault listing an unsafe (low-order or torsion)
/// recipient. age panics when encrypting to a low-order point, and an
/// unchanged save may not encrypt at all, so check every recipient up front.
fn refuse_unsafe_recipients(vault: &types::Vault) -> Result<(), MurkError> {
    match parse_recipients(&vault.recipients)?
        .iter()
        .find_map(|r| r.weakness().map(|why| (r.to_string(), why)))
    {
        Some((r, why)) => Err(MurkError::Recipient(format!(
            "refusing to save: recipient {r} is unsafe ({why}) — revoke it first with `murk circle revoke \"{r}\"`"
        ))),
        None => Ok(()),
    }
}

/// Save the vault: compare against original state and only re-encrypt changed values.
/// Unchanged values keep their original ciphertext for minimal git diffs.
///
/// Refuses unless the saving identity (the key resolved for `vault_path`) is in
/// `vault.recipients`: writing as a non-recipient would encrypt values to a
/// recipient set the saver can't read back, and possibly one an attacker chose.
/// Flows that onboard a key add it to the recipients before saving.
///
/// Also refuses, writing nothing, when the state was loaded by an agent grant
/// ([`crate::ensure_writable`]), or when the change adds recipients to a value
/// the writer couldn't decrypt.
///
/// The save is published under the trust pin lock (see
/// [`crate::pins::Snapshot`]): it runs its checks and signs against a
/// snapshot of the pin, the vault file, the branch and the commit, and
/// renames the result over the vault file only if none of them changed. When
/// the trust state changed, it starts again from `vault` as the caller
/// passed it, up to [`crate::pins::PUBLISH_ATTEMPTS`] times with a short
/// random wait before each new attempt ([`crate::pins::backoff`]). When the vault
/// file changed, it stops. Either way a failed save writes nothing. The
/// caller may hold the vault lock, never the pin lock.
pub fn save_vault(
    vault_path: &str,
    vault: &mut types::Vault,
    original: &types::Murk,
    current: &types::Murk,
) -> Result<(), MurkError> {
    save(vault_path, vault, original, current, (None, None)).map(|_| ())
}

/// [`save_vault`] that also publishes the saver's handover statement to the
/// post-quantum key `seed` (SPEC.md, Moving a 3.x vault to 4.0, M3): the
/// statement is made and signed for the generation this save gets, and
/// replaces any statement of the saver's key in `migration.handovers`. The
/// saver's private values named in `private` are staged in the same save
/// (M4), bound to that statement, whose bytes the save alone knows: it names
/// the generation the save gets. The caller checks what M3 refuses to
/// publish first.
pub fn save_handover(
    vault_path: &str,
    vault: &mut types::Vault,
    original: &types::Murk,
    current: &types::Murk,
    (seed, private): (&crate::pq::MemberSeed, &[String]),
) -> Result<(), MurkError> {
    save(
        vault_path,
        vault,
        original,
        current,
        (Some((seed, private)), None),
    )
    .map(|_| ())
}

/// [`save_vault`] of a save that stages what only some members can read
/// (SPEC.md, Moving a 3.x vault to 4.0, M4): it decided by the 3.x pins of
/// the vault id and by its handover record, in `cover` (see
/// [`crate::migration::records::MoveRecords::cover`]), and publishes only if
/// they are still in that state when the publish holds the lock set of the
/// id (see [`crate::pins::Snapshot::cover`]). `Ok(false)` says they changed:
/// nothing was written, `vault` is as it was passed, and the caller reads
/// the records again and decides again. `Ok(true)` says the save was
/// published.
pub fn save_covering(
    vault_path: &str,
    vault: &mut types::Vault,
    original: &types::Murk,
    current: &types::Murk,
    cover: &crate::handover::Cover,
) -> Result<bool, MurkError> {
    save(vault_path, vault, original, current, (None, Some(cover)))
}

/// The handover a save publishes: the new key, and the saver's private
/// values to stage with it.
type Handing<'a> = (&'a crate::pq::MemberSeed, &'a [String]);

/// What a save adds to a plain one: the handover to publish, and the pin
/// and record state its decision rests on.
type Extras<'a> = (Option<Handing<'a>>, Option<&'a crate::handover::Cover>);

fn save(
    vault_path: &str,
    vault: &mut types::Vault,
    original: &types::Murk,
    current: &types::Murk,
    (handover, cover): Extras<'_>,
) -> Result<bool, MurkError> {
    use crate::pins::Publish;

    crate::ensure_writable(original)?;
    let loaded = vault.clone();
    for attempt in 1..=crate::pins::PUBLISH_ATTEMPTS {
        if attempt > 1 {
            crate::pins::backoff(attempt);
            *vault = loaded.clone();
        }
        let mut snapshot = crate::pins::Snapshot::take(vault_path, Path::new(vault_path))
            .map_err(MurkError::Trust)?;
        if let Some(cover) = cover {
            snapshot.cover(&vault.vault_id, cover.clone());
        }
        let mut prepared = prepare_save(
            vault_path,
            vault,
            original,
            current,
            (snapshot.pin(), handover),
        )?;
        let dropped = std::mem::take(&mut prepared.dropped);
        let current = prepared.pruned.as_ref().map_or(current, |p| &p.state);
        snapshot.observe(
            &vault.vault_id,
            crate::handover::Observation {
                current: true,
                generation: vault.generation,
                members: crate::handover::members(vault, current),
                handovers: prepared.migration.clone(),
            },
        );
        let record = |prior: Option<&crate::pins::TrustPin>, head: &_, commit: Option<&str>| {
            own_save_pin(
                vault_path,
                vault,
                (
                    prepared.replaced.as_ref().and_then(|(_, g)| g.as_ref()),
                    current,
                ),
                (
                    &prepared.registry,
                    prepared.replaced.as_ref().map(|(file, _)| file),
                    &prepared.revoked,
                ),
                prior,
                (head, commit),
            )
        };
        match snapshot
            .publish(prepared.staged, Some(record))
            .map_err(MurkError::Trust)?
        {
            Publish::Published => {
                announce_new_group_members(original, current);
                for line in dropped {
                    eprintln!("warn {line}");
                }
                let cut = prepared.pruned.as_ref().map_or(&[][..], |p| &p.cut);
                for line in policy_cut_lines(cut, vault_path) {
                    eprintln!("{line}");
                }
                return Ok(true);
            }
            // The pins the caller decided by changed: it decides again,
            // and a new attempt of this save would repeat the old decision.
            Publish::TrustChanged
                if cover.is_some_and(|c| crate::handover::Cover::now(&vault.vault_id) != *c) =>
            {
                *vault = loaded;
                return Ok(false);
            }
            Publish::TrustChanged => {}
            Publish::TargetChanged => {
                *vault = loaded;
                return Err(MurkError::Secret(changed_on_disk(vault_path, "saving")));
            }
        }
    }
    *vault = loaded;
    Err(MurkError::Trust(trust_state_changed(vault_path, "saving")))
}

/// The error when the trust state for `vault_path` changed on every attempt
/// of a save or merge (`doing`). The usual cause is sibling worktrees: each
/// save there rewrites the shared pin.
pub(crate) fn trust_state_changed(vault_path: &str, doing: &str) -> String {
    format!(
        "nothing was written: the trust state for {vault_path} changed {} times while murk was {doing}, because other murk processes on this machine (for example in other worktrees of this repository) were saving at the same time. Running the command again is safe.",
        crate::pins::PUBLISH_ATTEMPTS
    )
}

/// The error when another program changed the file at `vault_path` while
/// murk was `doing` a save or merge.
pub(crate) fn changed_on_disk(vault_path: &str, doing: &str) -> String {
    format!(
        "{vault_path} changed on disk while murk was {doing}, so murk did not overwrite it. Nothing was written. Check {vault_path} (for example with `git status`), then run the command again."
    )
}

/// A save prepared against one snapshot of the trust pin, not yet published.
struct Prepared {
    /// The signed vault, written to a temporary file next to the vault file.
    staged: vault::Staged,
    /// The signer registry the save signed.
    registry: BTreeMap<String, String>,
    /// The vault file the save replaces, as it was read, with its groups
    /// read with the saving key (`None` when it cannot read them).
    replaced: Option<(types::Vault, Option<crate::trust::Groups>)>,
    /// The state after expired and narrowed grants were dropped, if any were.
    pruned: Option<Pruned>,
    /// The `migration` the save wrote.
    migration: Option<types::Migration>,
    /// The stagings the save dropped because they were no longer current,
    /// each as the line to say once the save is published (SPEC.md, Moving a
    /// 3.x vault to 4.0, M4, Current or stale).
    dropped: Vec<String>,
    /// The revoked grant set the save wrote, and the grant keys whose
    /// sighting on this branch it used.
    revoked: RevokedForSave,
}

/// The revoked grant set a save writes (see
/// [`types::Meta::revoked_grants`]), and the grant keys whose sighting on
/// the branch checked out gave them an id (event 3, see
/// [`revoked_grants_for_save`]): the save takes those sightings out.
struct RevokedForSave {
    set: types::RevokedGrants,
    sighted: BTreeSet<String>,
    /// The branch the sightings are on (`""` outside git), `None` on a
    /// detached HEAD.
    branch: Option<String>,
}

/// A fresh revocation id: 16 random bytes as 32 lowercase hex characters.
fn new_revocation_id() -> String {
    new_vault_id()
}

/// The revoked grant set a save writes over `original`, the state as
/// loaded, for `current`, the state it saves (after expired grants were
/// pruned), against `pin`. A grant key gets a new revocation id when:
///
/// 1. the save drops its grant record: `original` holds one and `current`
///    does not (`agent revoke`, expiry, `agent grant --renew`);
/// 2. this machine saw it live on the branch checked out (see
///    [`crate::pins::Sidecar::grants_live_on`]), `current` holds no grant
///    record for it, and the commit checked out and the sighting's commit
///    are related by ancestry in either direction. This covers a revocation
///    an older murk wrote with no set, and a save after `murk trust` of a
///    revision from before the grant.
///
/// Either mints an id only when no input of the save already holds an id
/// for the key that this machine has not re-admitted: the vault's own set
/// and `revoked_grants_seen`. The set written is the union of those inputs
/// and the new ids, less the ids this machine re-admitted (see
/// [`crate::trust::tombstoned`]).
fn revoked_grants_for_save(
    vault_path: &str,
    original: &types::Murk,
    current: &types::Murk,
    pin: Option<&crate::pins::TrustPin>,
) -> RevokedForSave {
    let keys = |m: &types::Murk| -> BTreeSet<String> {
        m.grants
            .values()
            .map(|g| crate::recipients::canonical_recipient(&g.pubkey).into_owned())
            .collect()
    };
    let parent = crate::trust::tombstoned(&original.revoked_grants, None);
    let held = crate::trust::tombstoned(&parent, pin);
    let saved = keys(current);
    let head = crate::trust::head_of(vault_path);
    let branch = match &head {
        crate::trust::HeadState::Branch(b) => Some(b.clone()),
        crate::trust::HeadState::NotARepo => Some(String::new()),
        crate::trust::HeadState::Detached => None,
    };
    let sighted: BTreeSet<String> = match (&branch, pin) {
        (Some(branch), Some(pin)) => {
            let commit = crate::trust::commit_of(vault_path);
            pin.sidecar
                .grants_live_on
                .iter()
                .filter(|(key, _)| !saved.contains(*key))
                .filter(|(_, on)| {
                    on.get(branch)
                        .is_some_and(|seen| sighting_related(vault_path, seen, commit.as_deref()))
                })
                .map(|(key, _)| key.clone())
                .collect()
        }
        _ => BTreeSet::new(),
    };
    let dropped = keys(original).into_iter().filter(|k| !saved.contains(k));
    let mut minted = types::RevokedGrants::new();
    for key in dropped.chain(sighted.iter().cloned()) {
        if !held.contains_key(&key) && !minted.contains_key(&key) {
            minted.insert(key, BTreeSet::from([new_revocation_id()]));
        }
    }
    let mut set = parent;
    for (key, ids) in minted {
        set.entry(key).or_default().extend(ids);
    }
    RevokedForSave {
        set: crate::trust::tombstoned(&set, pin),
        sighted,
        branch,
    }
}

/// Whether the sighting commit `seen` and `commit`, the one checked out,
/// are related by ancestry in either direction (or equal). An empty
/// sighting, or no commit checked out, counts as related. A git failure
/// (a sighting commit a rebase and `git gc` removed) counts as not related.
fn sighting_related(vault_path: &str, seen: &str, commit: Option<&str>) -> bool {
    let Some(commit) = commit else {
        return true;
    };
    if seen.is_empty() || seen == commit {
        return true;
    }
    let abs = std::env::current_dir().map_or_else(
        |_| Path::new(vault_path).to_path_buf(),
        |cwd| cwd.join(vault_path),
    );
    let dir = abs.parent().unwrap_or(Path::new("."));
    crate::git::is_ancestor(dir, seen, commit) || crate::git::is_ancestor(dir, commit, seen)
}

/// Refuse a save that writes a grant key this machine holds as revoked (see
/// [`crate::trust::tombstoned`]): as a recipient without a grant record, or
/// with a grant record (whose `agents` entry the save writes too). A load
/// read as history may hold such a grant; a save must not keep it.
fn refuse_revoked_grants(
    vault_path: &str,
    vault: &types::Vault,
    original: &types::Murk,
    current: &types::Murk,
    pin: Option<&crate::pins::TrustPin>,
) -> Result<(), MurkError> {
    let held = crate::trust::tombstoned(&original.revoked_grants, pin);
    if held.is_empty() {
        return Ok(());
    }
    let granted: BTreeSet<String> = current
        .grants
        .values()
        .map(|g| crate::recipients::canonical_recipient(&g.pubkey).into_owned())
        .collect();
    let plain = vault
        .recipients
        .iter()
        .map(|r| crate::recipients::canonical_recipient(r).into_owned())
        .filter(|k| !granted.contains(k));
    let Some((key, ids)) = plain
        .chain(granted.iter().cloned())
        .find_map(|key| held.get(&key).map(|ids| (key, ids)))
    else {
        return Ok(());
    };
    let what = if granted.contains(&key) {
        "holds a grant for"
    } else {
        "lists"
    };
    // Ids the vault itself records came with this revision. With none of
    // them here, this machine saw the revocation in another revision: most
    // often a branch that revokes the grant and has not been merged here.
    let own: BTreeSet<&String> = original
        .revoked_grants
        .iter()
        .filter(|(k, _)| crate::recipients::canonical_recipient(k) == key.as_str())
        .flat_map(|(_, ids)| ids)
        .collect();
    let elsewhere = if ids.iter().any(|id| own.contains(id)) {
        ""
    } else {
        "\nthis revision does not record the revocation: this machine saw it in another revision of the vault, usually on a branch that revokes the grant and is not merged here yet. Merge the branch that revokes the grant first, then save"
    };
    Err(MurkError::Secret(format!(
        "refusing to save: this vault {what} {}, an agent grant that this machine holds as revoked (revocation ids {}). An agent grant that was revoked never reads this vault again\nnothing was written{elsewhere}\nonly to undo a revoke made by mistake: review it and run `murk trust --vault {vault_path} --re-add {key}`",
        crate::trust::label(&current.recipients, &key),
        crate::trust::show_ids(ids.iter())
    )))
}

/// Run every check of a save against `pin`, build and encrypt the meta, sign
/// the vault, and write it to a temporary file. Takes no pin lock: a signature
/// can wait for a touch or a confirmation. `vault` holds the signed result.
#[allow(clippy::too_many_lines)] // every check of a save, in the order it runs
fn prepare_save(
    vault_path: &str,
    vault: &mut types::Vault,
    original: &types::Murk,
    current: &types::Murk,
    (pin, handover): (Option<&crate::pins::TrustPin>, Option<Handing<'_>>),
) -> Result<Prepared, MurkError> {
    // Text a write adds to the header (descriptions, examples, tags, names,
    // policy tags) must not be able to forge or reorder output. Every writer
    // goes through here, the bindings included. Text already in the vault on
    // disk is kept, so a vault holding older text stays writable.
    let on_disk = vault::read(Path::new(vault_path)).ok();
    crate::validate::new_header_text(
        on_disk.as_ref().map(|v| (v, &original.recipients)),
        vault,
        &current.recipients,
    )
    .map_err(|e| MurkError::Secret(format!("refusing to write {e}")))?;

    let saver = saving_identity(vault)?;
    // This build MACs and signs in the 3.x format, so the header says so.
    types::VAULT_VERSION.clone_into(&mut vault.version);
    canonicalise_recipients(vault);
    let pruned = prune_grants(vault, original, current, crate::time::UtcTime::now())?;
    let current = pruned.as_ref().map_or(current, |p| &p.state);

    let recipients = meta_recipients(vault, current)?;
    refuse_unsafe_recipients(vault)?;

    refuse_revoked_grants(vault_path, vault, original, current, pin)?;
    check_against_pin(vault_path, vault, on_disk.as_ref(), current, &saver, pin)?;
    let revoked = revoked_grants_for_save(vault_path, original, current, pin);

    // Agent grant pubkeys are deliberately excluded from the shared "everyone"
    // layer: a granted agent must read only the scoped values granted to it, not
    // every shared secret. (Nor are they meta recipients; see above.)
    let grant_pubkeys: BTreeSet<&str> =
        current.grants.values().map(|g| g.pubkey.as_str()).collect();
    let shared_recipients: Vec<crypto::MurkRecipient> = vault
        .recipients
        .iter()
        .filter(|pk| !grant_pubkeys.contains(pk.as_str()))
        .map(|pk| crypto::parse_recipient(pk))
        .collect::<Result<_, _>>()?;
    // Checked once here, not once per value re-encrypted below.
    let shared_recipients = crypto::SafeRecipients::check(&shared_recipients)?;

    let (shared_recipients_changed, shared_recipients_gained) =
        shared_recipient_change(vault, original, &grant_pubkeys);

    // Groups whose membership changed since load — their secrets must be
    // re-encrypted even when the plaintext is unchanged, so a removed member
    // loses access (and a new one gains it).
    let changed_groups: BTreeSet<&str> = current
        .groups
        .keys()
        .chain(original.groups.keys())
        .filter(|g| current.groups.get(*g) != original.groups.get(*g))
        .map(String::as_str)
        .collect();

    let mut new_secrets = BTreeMap::new();

    // Collect all keys with a shared, scoped, or grouped value in the operator's
    // working state.
    let mut all_keys: BTreeSet<&String> = current.values.keys().collect();
    all_keys.extend(current.private.keys());
    all_keys.extend(current.grouped.keys());

    // Preserve on-disk secrets the operator can't see (other groups' values,
    // other recipients' scoped entries, or shared values for an agent grant).
    // These never enter the decrypted `Murk`, so without this they'd be silently
    // dropped when a non-member saves; each rebuild_* step carries the stored
    // ciphertext over. A key the operator *deleted* was visible at load (in
    // `original`) and is excluded, so deletions still take effect.
    let original_visible: BTreeSet<&String> = original
        .values
        .keys()
        .chain(original.private.keys())
        .chain(original.grouped.keys())
        .collect();
    for key in vault.secrets.keys() {
        if !original_visible.contains(key) {
            all_keys.insert(key);
        }
    }

    let blocked = unreadable_reencrypts(
        vault,
        original,
        current,
        &all_keys,
        shared_recipients_gained,
    );
    if !blocked.is_empty() {
        return Err(MurkError::Secret(format!(
            "refusing to save: this change adds recipients to values your key can't read, so it can't re-encrypt them: {}\nnothing was written\nrun it with a key that can read them (a member of the group, or a recipient rather than an agent grant)",
            blocked.join(", ")
        )));
    }

    for key in all_keys {
        let shared = rebuild_shared(
            key,
            vault,
            &shared_recipients,
            shared_recipients_changed,
            original,
            current,
        )?;
        let mut private = rebuild_private(key, vault, original, current)?;
        resync_grant_private(key, &mut private, original, current)?;
        let grouped = rebuild_grouped(key, vault, &changed_groups, original, current)?;
        new_secrets.insert(
            key.clone(),
            types::SecretEntry {
                shared,
                private,
                grouped,
            },
        );
    }

    vault.secrets = new_secrets;
    crate::agents::rebuild(vault, original, current)?;
    let sides = (on_disk.as_ref(), original, current);
    let loaded = refuse_foreign_values(vault_path, vault, sides, &saver, pin)?;

    let (meta, dropped) = build_meta(vault, current, &saver, pin, (revoked.set.clone(), handover))?;
    crate::validate::meta(&meta)
        .map_err(|e| MurkError::Secret(format!("refusing to write invalid vault meta: {e}")))?;
    let meta_json =
        serde_json::to_vec(&meta).map_err(|e| MurkError::Secret(format!("meta serialize: {e}")))?;
    vault.meta = encrypt_value(&meta_json, &recipients)?;

    Ok(Prepared {
        staged: sign_and_stage(vault_path, vault, &saver)?,
        registry: meta.signers,
        replaced: on_disk.map(|file| (file, loaded)),
        pruned,
        revoked,
        migration: meta.migration,
        dropped,
    })
}

/// The `migration` a save writes (SPEC.md, Moving a 3.x vault to 4.0, M3):
/// the loaded statements of the vault's members, and with `handover` the
/// saver's own statement to that post-quantum key, which names the
/// generation of this save (already set on `vault`), and each private value
/// of the saver it names staged for that statement (M4, A member's private
/// values). A statement whose legacy key is no longer a member is dropped:
/// it can never count again, and after a deliberate re-add the member hands
/// over afresh. A staging
/// that is not current in the vault this save writes (its group or values
/// changed, a member's statement was replaced or removed) is dropped too
/// (M4, Current or stale), and the second result says so, one line for each.
fn migration_for_save(
    vault: &types::Vault,
    current: &types::Murk,
    saver: &crypto::MurkIdentity,
    handover: Option<Handing<'_>>,
) -> Result<(Option<types::Migration>, Vec<String>), MurkError> {
    let mut migration = current.migration.clone();
    if let Some(m) = &mut migration {
        let members = crate::handover::members(vault, current);
        m.handovers.retain(|key, _| members.contains(key));
    }
    if let Some((seed, private)) = handover {
        let stored = crate::handover::sign(&vault.vault_id, vault.generation, saver, seed)
            .map_err(|e| MurkError::Secret(format!("refusing to hand over: {e}")))?;
        let key = crate::recipients::canonical_recipient(&saver.pubkey_string()?).into_owned();
        let statement = crate::handover::verify(&stored, &key, &vault.vault_id)
            .map_err(|e| MurkError::Secret(format!("refusing to hand over: {e}")))?;
        let migration = migration.get_or_insert_with(types::Migration::default);
        migration.handovers.insert(key.clone(), stored);
        for name in private {
            let same = |k: &String| crate::recipients::same_recipient(k, &key);
            let stored = vault
                .secrets
                .get(name)
                .and_then(|e| e.private.iter().find(|(k, _)| same(k)))
                .map(|(_, ct)| ct.as_str());
            let plain = current
                .private
                .get(name)
                .and_then(|m| m.iter().find(|(k, _)| same(k)))
                .map(|(_, v)| v.as_str());
            let (Some(stored), Some(plain)) = (stored, plain) else {
                return Err(MurkError::Secret(format!(
                    "internal error: no private value {name} of the member to stage"
                )));
            };
            let staging = crate::migration::stage::make_private(
                &vault.vault_id,
                &statement,
                seed,
                (name, stored, plain),
            )
            .map_err(MurkError::Secret)?;
            migration
                .private
                .entry(key.clone())
                .or_default()
                .insert(name.clone(), staging);
        }
    }
    let dropped = migration.as_mut().map_or_else(Vec::new, |m| {
        crate::migration::prune(m, vault, &crate::migration::View::of(current))
    });
    Ok((migration, dropped))
}

/// Refuse a save that writes a value its saver may not write (see
/// [`crate::values::save_violation`]): a grouped value of a group the saver
/// is not a member of, or another recipient's personal value of a key that
/// also holds a grouped value. The CLI never writes either; this holds for
/// the bindings and the library API too. Judged against the file the save
/// replaces; then what [`refuse_carried_reversals`] refuses. Returns that
/// file's groups, read with the saving key.
fn refuse_foreign_values(
    vault_path: &str,
    vault: &types::Vault,
    (on_disk, original, current): (Option<&types::Vault>, &types::Murk, &types::Murk),
    saver: &crypto::MurkIdentity,
    pin: Option<&crate::pins::TrustPin>,
) -> Result<Option<crate::trust::Groups>, MurkError> {
    let (Some(before), Some(me)) = (on_disk, crypto::loader_key(saver)) else {
        refuse_carried_reversals(
            vault_path,
            (vault, on_disk),
            &original.groups,
            (current, saver),
            pin,
        )?;
        return Ok(None);
    };
    let grant_keys: BTreeSet<String> = original
        .grants
        .values()
        .chain(current.grants.values())
        .map(|g| crate::recipients::canonical_recipient(&g.pubkey).into_owned())
        .collect();
    let loaded = groups_of(before, saver);
    let judged = loaded.as_ref().unwrap_or(&original.groups);
    if let Some(why) =
        crate::values::save_violation(before, vault, judged, &current.groups, &grant_keys, &me)
    {
        return Err(MurkError::Secret(format!(
            "refusing to save: {why}\nnothing was written"
        )));
    }
    refuse_carried_reversals(
        vault_path,
        (vault, Some(before)),
        judged,
        (current, saver),
        pin,
    )?;
    Ok(loaded)
}

/// Refuse a save that only carries what this machine recorded as replaced
/// (see SPEC, Group values): a member back in a group that this machine
/// accepted them leaving, when the file the save replaces
/// (`loaded`, its groups) already held that state, on the branch this
/// machine accepted that change on (or outside git); or a grouped value the
/// checkout's own value record replaced. A save that makes the membership
/// change itself (`murk group add`, say) is the deliberate path, and a value
/// the save writes is freshly encrypted, so neither is refused. Another
/// branch, such as one cut before the change, holds the older state as its
/// own, and a save there is not refused (a merge of it is judged).
fn refuse_carried_reversals(
    vault_path: &str,
    (vault, before): (&types::Vault, Option<&types::Vault>),
    loaded: &crate::trust::Groups,
    (current, saver): (&types::Murk, &crypto::MurkIdentity),
    pin: Option<&crate::pins::TrustPin>,
) -> Result<(), MurkError> {
    let Some(pin) = pin.filter(|p| p.has_trust()) else {
        return Ok(());
    };
    let head = crate::trust::head_of(vault_path);
    // Where this machine accepted the change: on that branch, or outside
    // git. Another branch holds the older state as its own.
    let accepted_here = |on: &str| match &head {
        crate::trust::HeadState::Branch(b) => b == on,
        crate::trust::HeadState::NotARepo => true,
        crate::trust::HeadState::Detached => false,
    };
    if let Some((group, member, _)) = crate::trust::reversed_membership(pin, &current.groups)
        .into_iter()
        .find(|(_, _, seen)| accepted_here(&seen.on))
    {
        let in_loaded = loaded.get(&group).is_some_and(|m| {
            m.iter()
                .any(|k| crate::recipients::canonical_recipient(k) == member.as_str())
        });
        if in_loaded {
            let who = crate::trust::label(&current.recipients, &member);
            return Err(MurkError::Secret(format!(
                "refusing to save: {who} is back in group {group} after this machine accepted them leaving it, and this save only carries that from the file it replaces\n{}\nnothing was written",
                removed_member_recovery(&group, &member, current)
            )));
        }
    }
    refuse_writes_to_removed(vault, before, loaded, current, pin)?;
    if let Some(entry) = crate::values::own_record(pin, &head) {
        let slots: Vec<crate::values::Unvouched> = crate::values::replaced_in_save(entry, vault)
            .into_iter()
            .map(|(group, key)| crate::values::Unvouched::ReplacedGroup { group, key })
            .collect();
        if !slots.is_empty() {
            return Err(MurkError::Secret(format!(
                "refusing to save: this vault holds values this machine has not accepted: {}\n{}\nnothing was written",
                crate::trust::describe_slots(&slots, None),
                crate::trust::value_recovery(vault_path, saver.is_signing_capable())
            )));
        }
    }
    Ok(())
}

/// Refuse a save that writes a value of group G (adds one, or gives one a new
/// ciphertext) while the saved vault and the file it replaces both list a
/// member this machine accepted leaving G, on any branch: the member would
/// read it. A save that adds the member itself (`murk group add`) writes
/// the deliberate re-add and is not judged here. Only a machine that holds
/// the removal record refuses (see SPEC, rule 7).
fn refuse_writes_to_removed(
    vault: &types::Vault,
    before: Option<&types::Vault>,
    loaded: &crate::trust::Groups,
    current: &types::Murk,
    pin: &crate::pins::TrustPin,
) -> Result<(), MurkError> {
    let lists = |groups: &crate::trust::Groups, group: &str, member: &str| {
        groups.get(group).is_some_and(|m| {
            m.iter()
                .any(|k| crate::recipients::canonical_recipient(k) == member)
        })
    };
    let (now, was) = (
        crate::values::group_digests(vault),
        before.map(crate::values::group_digests).unwrap_or_default(),
    );
    let none = BTreeMap::new();
    for (group, member, _) in crate::trust::reversed_membership(pin, &current.groups) {
        if !lists(loaded, &group, &member) {
            continue;
        }
        let (is, had) = (
            now.get(&group).unwrap_or(&none),
            was.get(&group).unwrap_or(&none),
        );
        let written: Vec<&str> = is
            .iter()
            .filter(|(key, digest)| had.get(*key) != Some(*digest))
            .map(|(key, _)| key.as_str())
            .collect();
        if written.is_empty() {
            continue;
        }
        let who = crate::trust::label(&current.recipients, &member);
        // A change of recipients (`circle revoke`, `circle authorize`)
        // re-encrypts the group's values without changing them: the listed
        // member already reads them, but the rule judges ciphertexts (see
        // SPEC, rule 7).
        let recipients_change = before.is_some_and(|b| {
            b.recipients.iter().any(|r| !vault.recipients.contains(r))
                || vault.recipients.iter().any(|r| !b.recipients.contains(r))
        });
        let lead = if recipients_change {
            format!(
                "this save changes the vault's recipients (`murk circle revoke` or `murk circle authorize`), which re-encrypts {group}'s values; make that change on the branch that removed {who} from {group}, or merge that branch into this one first"
            )
        } else {
            "merge the branch that removed them into this one first".to_string()
        };
        return Err(MurkError::Secret(format!(
            "refusing to save: this save writes {} in group {group}, and this vault still lists {who}, who this machine accepted leaving {group}; they would read it\n{lead}, or {}\nnothing was written",
            written.join(", "),
            removed_member_recovery(&group, &member, current)
        )));
    }
    Ok(())
}

/// The ways out of a save refused because the file already lists `member`
/// in `group` after this machine accepted them leaving it. `murk group add`
/// alone would answer that they are already in the group.
fn removed_member_recovery(group: &str, member: &str, current: &types::Murk) -> String {
    let arg = current
        .recipients
        .get(member)
        .filter(|name| !name.is_empty())
        .map_or(member, String::as_str);
    format!(
        "to keep them out, run `murk group rm {group} --member {arg}`, then make the change again; to re-add them on purpose, run `murk group rm {group} --member {arg}`, then `murk group add {group} --member {arg}`, then make the change again"
    )
}

/// The groups of `file` (the vault file a save replaces), read with the
/// saving key; `None` when the key cannot read its meta.
fn groups_of(file: &types::Vault, saver: &crypto::MurkIdentity) -> Option<crate::trust::Groups> {
    crate::decrypt_meta(file, saver)
        .ok()
        .flatten()
        .map(|m| m.groups)
}

/// Sign `vault` and write it to a temporary file next to the vault file.
/// Sign last: signed view v2 covers the finished file, meta ciphertext
/// included. SSH-RSA/hardware identities can't sign, so the vault is then
/// written unsigned. The pin lock is not held here.
fn sign_and_stage(
    vault_path: &str,
    vault: &mut types::Vault,
    saver: &crypto::MurkIdentity,
) -> Result<vault::Staged, MurkError> {
    #[cfg(test)]
    crate::pins::test_hooks::run(&crate::pins::test_hooks::BEFORE_SIGN);
    vault.sig = None;
    vault.sig = sign_vault(vault, saver);
    Ok(vault::stage(Path::new(vault_path), vault)?)
}

/// Refuse a save over a murk 0.13 file read as history that this machine has
/// not accepted (`murk trust`): the save would give it this vault's id and
/// counter (see [`crate::trust::pre_upgrade_read_only`]). The file replaced
/// is judged; an in-memory 0.13 vault with no 0.13 file under it never
/// matches an accepted copy, so it is refused too.
fn refuse_unaccepted_pre_upgrade(
    vault_path: &str,
    vault: &types::Vault,
    on_disk: Option<&types::Vault>,
    pin: Option<&crate::pins::TrustPin>,
) -> Result<(), MurkError> {
    if !crate::trust::written_by_0_13(vault) {
        return Ok(());
    }
    let head = crate::trust::head_of(vault_path);
    let replaced = on_disk
        .filter(|v| crate::trust::written_by_0_13(v))
        .unwrap_or(vault);
    if crate::trust::pre_upgrade_read_only(pin, &head, replaced) {
        return Err(MurkError::Trust(
            crate::trust::pre_upgrade_read_only_message(vault_path, &head),
        ));
    }
    Ok(())
}

/// Run a save's checks against the trust pin `pin`, in order: no removed
/// key carried back, no unaccepted recipient carried by an unsigned save, no
/// unaccepted 0.13 file upgraded. Then give the vault its id and next
/// counter.
fn check_against_pin(
    vault_path: &str,
    vault: &mut types::Vault,
    on_disk: Option<&types::Vault>,
    current: &types::Murk,
    saver: &crypto::MurkIdentity,
    pin: Option<&crate::pins::TrustPin>,
) -> Result<(), MurkError> {
    refuse_carried_removed_keys(vault_path, vault, on_disk, current, pin)?;
    refuse_unsigned_carried_recipients(vault, on_disk, current, saver, pin)?;
    refuse_unaccepted_pre_upgrade(vault_path, vault, on_disk, pin)?;
    advance_identity(vault_path, vault, pin)
}

/// Refuse a save that would write back a key this machine recorded as
/// removed only because the file it replaces still lists it, whatever that
/// file's generation: the save is signed by a trusted key, so every machine
/// would take it as the key re-added. A save that adds the key itself
/// (`circle authorize`) re-adds it on purpose and is allowed, and so is a save
/// on a branch this machine accepted before the removal reached it (see
/// [`crate::trust::removal_applies`]), where the key is still a member;
/// a removal whose commit is in the branch's git history has reached it. On
/// a branch this machine never accepted the save is refused even when its
/// commit predates the removal: reading such a branch is history, but a
/// save there would write the key into a vault numbered past the removal.
/// A load refuses such a file first, so this is a second line of defence.
fn refuse_carried_removed_keys(
    vault_path: &str,
    vault: &types::Vault,
    on_disk: Option<&types::Vault>,
    current: &types::Murk,
    pin: Option<&crate::pins::TrustPin>,
) -> Result<(), MurkError> {
    let (Some(pin), Some(on_disk)) = (pin, on_disk) else {
        return Ok(());
    };
    let checkout = crate::trust::Checkout::for_save(vault_path, pin);
    let canonical = |r: &String| crate::recipients::canonical_recipient(r).into_owned();
    let before: BTreeSet<String> = on_disk.recipients.iter().map(canonical).collect();
    let carried = vault.recipients.iter().find_map(|r| {
        let key = canonical(r);
        let at = *pin.removed.get(&key)?;
        let applies = crate::trust::removal_applies(pin, &key, &checkout);
        (applies && before.contains(&key)).then_some((r, at))
    });
    let Some((key, at)) = carried else {
        return Ok(());
    };
    let who = crate::trust::label(&current.recipients, key);
    if let Some(why) = checkout.history_unchecked(pin, &canonical(key)) {
        return Err(MurkError::Secret(format!(
            "refusing to save: {}\nnothing was written",
            crate::trust::unchecked_removal_text(vault_path, &who, key, at, &why)
        )));
    }
    Err(MurkError::Secret(format!(
        "refusing to save: this vault still lists {who}, who was removed from it at generation {at} on this machine (this file has generation {}) — saving would add them back\nnothing was written\nupdate to the vault that removed them (pull, or merge the removal into this branch), then make the change again; to re-add them on purpose, run `murk circle authorize` for them",
        on_disk.generation
    )))
}

/// Refuse an unsigned save (the key cannot sign) that carries a recipient
/// this machine's pin does not trust from the file it replaces, such as a
/// revision read as history. Nothing signed would vouch for the recipient,
/// so this machine would then refuse its own write (see rule R3 in
/// [`crate::trust`]). A recipient the save adds itself is this machine's own
/// decision, and a current grant key is the grant's.
fn refuse_unsigned_carried_recipients(
    vault: &types::Vault,
    on_disk: Option<&types::Vault>,
    current: &types::Murk,
    saver: &crypto::MurkIdentity,
    pin: Option<&crate::pins::TrustPin>,
) -> Result<(), MurkError> {
    let (Some(pin), Some(on_disk)) = (pin.filter(|p| p.has_trust()), on_disk) else {
        return Ok(());
    };
    if saver.is_signing_capable() {
        return Ok(());
    }
    let canonical = |r: &String| crate::recipients::canonical_recipient(r).into_owned();
    let before: BTreeSet<String> = on_disk.recipients.iter().map(canonical).collect();
    let grants: BTreeSet<String> = current
        .grants
        .values()
        .map(|g| canonical(&g.pubkey))
        .collect();
    let carried = vault.recipients.iter().find(|r| {
        let key = canonical(r);
        before.contains(&key) && !pin.trusted.contains(&key) && !grants.contains(&key)
    });
    match carried {
        Some(key) => Err(MurkError::Secret(format!(
            "refusing to save: this vault lists {}, a recipient this machine has not accepted, and your key cannot sign\nnothing was written\nswitch to a branch this machine accepted, or ask a teammate with an age or ssh-ed25519 key to review the vault and run `murk trust`",
            crate::trust::label(&current.recipients, key)
        ))),
        None => Ok(()),
    }
}

/// A fresh random vault identity: 16 bytes as 32 lowercase hex characters.
pub(crate) fn new_vault_id() -> String {
    let id: [u8; 16] = rand::random();
    crate::hex::encode(&id)
}

/// The vault id for a vault written by murk 0.13, derived from fields every
/// copy shares (`created`, `vault_name`), so independent first saves agree.
/// New vaults get a random id from [`new_vault_id`] at `murk init`.
pub(crate) fn derived_vault_id(vault: &types::Vault) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"murk.vault_id.v1\0");
    h.update(vault.created.as_bytes());
    h.update(b"\0");
    h.update(vault.vault_name.as_bytes());
    crate::hex::encode(&h.finalize()[..16])
}

/// Say which recipients a group gained in this save, once the save is
/// published: a membership change should never be silent, and a save that
/// fails must not claim one.
fn announce_new_group_members(original: &types::Murk, current: &types::Murk) {
    for (group, members) in &current.groups {
        let before = original.groups.get(group);
        for member in members {
            if !before.is_some_and(|b| b.contains(member)) {
                eprintln!(
                    "◆ group {group} gained {}",
                    crate::trust::label(&current.recipients, member)
                );
            }
        }
    }
}

/// The pin that records this machine's own write: the save is accepted as
/// this machine's decision, changing the trusted set by what the save added
/// and removed relative to `replaced`, the file it replaced (see
/// [`crate::trust::Acceptance::OwnSave`]), and advancing the counters at
/// `checkout` (the branch and commit). An unsigned save (the key cannot
/// sign) is recorded the same way, so the next load here still refuses an
/// older revision, and an unsigned file that adds a recipient or changes a
/// group this save did not make. It also clears `was_signed`, since the next
/// load here would otherwise refuse the operator's own write. Runs under the
/// pin lock (see [`crate::pins::Snapshot::publish`]), from the pin as it is
/// then, `prior`.
fn own_save_pin(
    vault_path: &str,
    vault: &types::Vault,
    (replaced_groups, current): (Option<&crate::trust::Groups>, &types::Murk),
    (registry, replaced, revoked): (
        &BTreeMap<String, String>,
        Option<&types::Vault>,
        &RevokedForSave,
    ),
    prior: Option<&crate::pins::TrustPin>,
    (head, commit): (&crate::trust::HeadState, Option<&str>),
) -> crate::pins::TrustPin {
    let before: Option<BTreeSet<String>> = replaced.map(|v| {
        v.recipients
            .iter()
            .map(|r| crate::recipients::canonical_recipient(r).into_owned())
            .collect()
    });
    let signature = match &vault.sig {
        Some(sig) => types::SignatureState::Signed {
            signer: sig.signer.clone(),
            v: sig.v,
        },
        None => types::SignatureState::Unsigned,
    };
    let loaded = crate::trust::Loaded {
        vault,
        signature: &signature,
        signer_vk: vault
            .sig
            .as_ref()
            .and_then(|sig| crate::signature::registry_entry(registry, &sig.signer))
            .map(String::as_str),
        registry,
        names: &current.recipients,
        groups: &current.groups,
        grants: &current.grants,
        revoked: &revoked.set,
        loader_can_sign: vault.sig.is_some(),
        operator_key: None,
        loader_key: vault
            .sig
            .as_ref()
            .map(|sig| crate::recipients::canonical_recipient(&sig.signer).into_owned()),
    };
    let mut pin = crate::trust::accepted_pin(
        &loaded,
        prior,
        crate::trust::Acceptance::OwnSave {
            before: before.as_ref(),
            loaded: replaced.map(|file| (replaced_groups, file)),
        },
        head,
        commit,
    );
    // A sighting that gave a key an id (event 3) is used up on this branch.
    if let Some(branch) = &revoked.branch {
        for key in &revoked.sighted {
            if let Some(on) = pin.sidecar.grants_live_on.get_mut(key) {
                on.remove(branch);
                if on.is_empty() {
                    pin.sidecar.grants_live_on.remove(key);
                }
            }
        }
    }
    if vault.sig.is_none() {
        if prior.is_some_and(|p| p.was_signed) {
            eprintln!(
                "warn {vault_path} was written unsigned (this key cannot sign) — teammates' murk will refuse it until someone with an age or ssh-ed25519 key reviews it and runs `murk trust`"
            );
        }
        pin.was_signed = false;
    }
    pin
}

/// Build the meta blob for a save: a fresh MAC key + MAC, and the signer
/// registry (see [`vouched_registry`]). The signature itself lives outside
/// the meta, in `Vault::sig`.
fn build_meta(
    vault: &types::Vault,
    current: &types::Murk,
    saver: &crypto::MurkIdentity,
    pin: Option<&crate::pins::TrustPin>,
    (revoked_grants, handover): (types::RevokedGrants, Option<Handing<'_>>),
) -> Result<(types::Meta, Vec<String>), MurkError> {
    let (migration, dropped) = migration_for_save(vault, current, saver, handover)?;
    // Always generate a fresh BLAKE3 key on save.
    let mac_key_hex = generate_mac_key();
    let mac_key = decode_mac_key(&mac_key_hex).unwrap();
    let mac = compute_mac(vault, &current.groups, &current.grants, Some(&mac_key));

    let meta = types::Meta {
        recipients: canonical_keys(current.recipients.clone())
            .into_iter()
            .collect(),
        mac,
        mac_key: Some(mac_key_hex),
        github_pins: current.github_pins.clone(),
        groups: current.groups.clone(),
        grants: current.grants.clone(),
        signers: vouched_registry(vault, &current.signers, pin, saver),
        sig: None,
        revoked_grants,
        migration,
    };
    Ok((meta, dropped))
}

/// The signer registry (age pubkey → verifying key) a writer signs for
/// `vault`'s current recipients. Signing vouches for every entry, so with a
/// trust pin only the keys this machine pinned are written — an entry the
/// loaded file claimed but this machine never confirmed (one another signer
/// was not entitled to vouch for, say) is dropped rather than re-signed —
/// plus the writer's own (see [`register_signer`]). An entry this machine
/// pinned on another signer's word (`added_by`) is never written: signing it
/// would vouch for it under the writer's name, so other machines would keep
/// believing it after its adder is removed. Such a key reaches other machines
/// through a write by someone who confirmed it. The loaded entries are carried
/// forward as they are only when this machine has no pin file at all
/// (`MURK_NO_SIGNER_PIN`, or no home directory). A load trusted through
/// `MURK_TRUSTED_SIGNERS` still writes a pin, with no keys added to `signers`,
/// so a later save there writes only the pinned keys and the writer's own.
pub(crate) fn vouched_registry(
    vault: &types::Vault,
    loaded: &BTreeMap<String, String>,
    pin: Option<&crate::pins::TrustPin>,
    writer: &crypto::MurkIdentity,
) -> BTreeMap<String, String> {
    let recipients: BTreeSet<String> = vault
        .recipients
        .iter()
        .map(|r| crate::recipients::canonical_recipient(r).into_owned())
        .collect();
    let source: BTreeMap<String, String> = pin.map_or_else(
        || {
            loaded
                .iter()
                .map(|(pk, vk)| {
                    (
                        crate::recipients::canonical_recipient(pk).into_owned(),
                        vk.clone(),
                    )
                })
                .collect()
        },
        |pin| {
            pin.signers
                .iter()
                .filter(|(pk, _)| !pin.added_by.contains_key(*pk))
                .map(|(pk, vk)| (pk.clone(), vk.clone()))
                .collect()
        },
    );
    let mut signers: BTreeMap<String, String> = source
        .into_iter()
        .filter(|(pk, _)| recipients.contains(pk))
        .collect();
    register_signer(vault, &mut signers, writer);
    signers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;

    use crate::testutil::ENV_LOCK;
    use crate::testutil::*;
    use std::collections::{BTreeMap, HashMap};
    use std::fs;

    #[test]
    fn ssh_end_to_end_save_and_load_reports_signed() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recipient = make_recipient(SSH_ED25519_PK);

        let _home = crate::testutil::temp_home();
        let dir = std::env::temp_dir().join("murk_test_ssh_e2e_sign");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");

        let mut vault = signed_test_vault(SSH_ED25519_PK, &recipient);
        let original = types::Murk {
            values: HashMap::from([("API_KEY".into(), crate::testutil::secret("REAL"))]),
            recipients: HashMap::from([(SSH_ED25519_PK.to_string(), "alice".to_string())]),
            ..Default::default()
        };
        unsafe { std::env::set_var("MURK_KEY", SSH_ED25519_SK) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        save_vault(path.to_str().unwrap(), &mut vault, &original, &original).unwrap();

        let murk = load_vault(path.to_str().unwrap()).unwrap().1;
        unsafe { std::env::remove_var("MURK_KEY") };
        assert_eq!(
            murk.signature,
            types::SignatureState::Signed {
                signer: SSH_ED25519_PK.to_string(),
                v: crate::signature::SIGNED_VIEW_VERSION,
            }
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_save_never_re_signs_a_key_binding_this_machine_did_not_confirm() {
        // Mallory's accepted vault claimed Bob → her own key, but this
        // machine refused to pin it (she may not vouch for Bob). A routine
        // save by a teammate must not sign that entry, or every machine that
        // trusts the teammate would then believe it.
        let (writer_secret, writer) = generate_keypair();
        let (_, bob) = generate_keypair();
        let writer_id = make_identity(&writer_secret);
        let mut vault = signed_test_vault(&writer, &make_recipient(&writer));
        vault.recipients.push(bob.clone());
        let mallory_vk = make_identity(&generate_keypair().0)
            .signing_key()
            .unwrap()
            .verifying_key();
        let loaded = BTreeMap::from([(bob.clone(), mallory_vk)]);
        let pin = crate::pins::TrustPin {
            trusted: [writer.clone(), bob.clone()].into(),
            ..Default::default()
        };
        let registry = vouched_registry(&vault, &loaded, Some(&pin), &writer_id);
        assert!(!registry.contains_key(&bob), "{registry:?}");
        assert!(
            registry.contains_key(&writer),
            "the writer's own key is registered"
        );
    }

    #[test]
    fn save_registers_the_savers_key_and_prunes_revoked_entries() {
        // The registry the saver signs holds their real verifying key (a stale
        // entry for them is replaced) and nothing for keys no longer in the
        // vault.
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };
        let (secret, pubkey) = generate_keypair();
        let (_, gone) = generate_keypair();
        let recipient = make_recipient(&pubkey);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");

        let mut vault = signed_test_vault(&pubkey, &recipient);
        let current = types::Murk {
            values: HashMap::from([("API_KEY".into(), crate::testutil::secret("REAL"))]),
            recipients: HashMap::from([(pubkey.clone(), "alice".to_string())]),
            signers: BTreeMap::from([
                (pubkey.clone(), BASE64.encode([9u8; 32])),
                (gone, BASE64.encode([8u8; 32])),
            ]),
            ..Default::default()
        };
        unsafe { std::env::set_var("MURK_KEY", &secret) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        save_vault(path.to_str().unwrap(), &mut vault, &current, &current).unwrap();

        let murk = load_vault(path.to_str().unwrap()).unwrap().1;
        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let own = make_identity(&secret)
            .signing_key()
            .unwrap()
            .verifying_key();
        assert_eq!(murk.signers, BTreeMap::from([(pubkey.clone(), own)]));
        assert!(matches!(
            murk.signature,
            types::SignatureState::Signed { signer, .. } if signer == pubkey
        ));
    }

    /// An older murk stored age keys as typed, so a signer's own header entry
    /// may be uppercase while its identity's pubkey is lowercase. The signature
    /// still verifies and the signer keeps its registry entry, so the vault
    /// loads (and can be repaired or revoked from).
    #[test]
    fn signed_vault_with_uppercase_signer_header_loads() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };

        let (secret, pubkey) = generate_keypair();
        let upper = pubkey.to_ascii_uppercase();
        let recipient = make_recipient(&pubkey);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");
        let ps = path.to_str().unwrap();

        let mut vault = signed_test_vault(&upper, &recipient);
        let original = types::Murk {
            values: HashMap::from([("API_KEY".into(), crate::testutil::secret("REAL"))]),
            recipients: HashMap::from([(upper.clone(), "alice".to_string())]),
            ..Default::default()
        };
        unsafe { std::env::set_var("MURK_KEY", &secret) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        let saved = save_vault(ps, &mut vault, &original, &original);
        let loaded = load_vault(ps).map(|(_, murk, _)| murk);
        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }

        saved.unwrap();
        let murk = loaded.unwrap();
        assert!(murk.signers.contains_key(&pubkey));
        assert!(matches!(
            murk.signature,
            types::SignatureState::Signed { signer, .. } if signer == pubkey
        ));
    }

    /// The save-time guard against a low-order recipient, which the CLI can no
    /// longer reach (authorize refuses the key, and a hand-added one breaks the
    /// signature): each of the five refuses with an error naming the key, and
    /// nothing reaches age, which would panic.
    #[test]
    fn save_refuses_a_low_order_recipient_instead_of_panicking() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        let (sk, pubkey) = generate_keypair();
        unsafe { std::env::set_var("MURK_KEY", &sk) };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");
        let results: Vec<_> = crate::testutil::LOW_ORDER_AGE_RECIPIENTS
            .iter()
            .map(|weak| {
                let mut vault = signed_test_vault(&pubkey, &make_recipient(&pubkey));
                vault.recipients.push((*weak).to_string());
                let murk = types::Murk {
                    values: HashMap::from([("API_KEY".into(), secret("REAL"))]),
                    ..Default::default()
                };
                let before = vault.clone();
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    save_vault(path.to_str().unwrap(), &mut vault, &murk, &murk)
                }));
                (*weak, r, path.exists(), vault.meta == before.meta)
            })
            .collect();
        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }

        for (weak, r, written, meta_unchanged) in results {
            let err = r.unwrap_or_else(|_| panic!("{weak}: save panicked"));
            let err = err.expect_err(weak).to_string();
            assert!(
                err.contains("unsafe") && err.contains(weak),
                "{weak}: {err}"
            );
            assert!(!written && meta_unchanged, "{weak}");
        }
    }

    /// A `me` override written by an older murk under another spelling of the
    /// owner's key (here uppercase age) is still the owner's: it loads under
    /// their canonical pubkey, and rewriting or removing it replaces that
    /// spelling rather than leaving a stale, still-decryptable copy.
    #[test]
    fn own_override_keyed_by_a_legacy_spelling_loads_and_is_replaced() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };

        let (sk, pubkey) = generate_keypair();
        // save_vault signs with MURK_KEY.
        unsafe { std::env::set_var("MURK_KEY", &sk) };
        let upper = pubkey.to_ascii_uppercase();
        let identity = make_identity(&sk);
        let dir = tempfile::tempdir().unwrap();
        let ps = dir.path().join("test.murk");
        let ps = ps.to_str().unwrap();

        let mut vault = signed_test_vault(&upper, &make_recipient(&pubkey));
        let empty = types::Murk::default();
        let legacy = types::Murk {
            values: HashMap::from([("API_KEY".into(), secret("shared"))]),
            private: HashMap::from([(
                "API_KEY".into(),
                HashMap::from([(upper.clone(), secret("mine"))]),
            )]),
            ..Default::default()
        };
        let results = (|| {
            save_vault(ps, &mut vault, &empty, &legacy)?;
            let loaded = decrypt_vault(&vault, &identity)?;
            let mut changed = loaded.clone();
            changed
                .private
                .get_mut("API_KEY")
                .unwrap()
                .insert(pubkey.clone(), secret("new"));
            save_vault(ps, &mut vault, &loaded, &changed)?;
            let after_change: Vec<String> =
                vault.secrets["API_KEY"].private.keys().cloned().collect();
            let reloaded = decrypt_vault(&vault, &identity)?;
            let mut removed = reloaded.clone();
            removed.private.remove("API_KEY");
            save_vault(ps, &mut vault, &reloaded, &removed)?;
            Ok::<_, MurkError>((loaded, after_change, reloaded))
        })();
        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }

        let (loaded, after_change, reloaded) = results.unwrap();
        assert_eq!(loaded.private["API_KEY"][&pubkey].as_str(), "mine");
        assert_eq!(after_change, vec![pubkey.clone()]);
        assert_eq!(reloaded.private["API_KEY"][&pubkey].as_str(), "new");
        assert!(vault.secrets["API_KEY"].private.is_empty());
    }

    #[test]
    fn saves_move_the_counter_past_the_highest_accepted() {
        // Each save writes max(loaded, pinned) + 1, so a revert to an older
        // file followed by a save is newer than anything teammates accepted.
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };
        unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };

        let (secret, pubkey) = generate_keypair();
        let recipient = make_recipient(&pubkey);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");
        let ps = path.to_str().unwrap();

        let mut vault = signed_test_vault(&pubkey, &recipient);
        let state = types::Murk {
            values: HashMap::from([("API_KEY".into(), crate::testutil::secret("REAL"))]),
            recipients: HashMap::from([(pubkey.clone(), "alice".to_string())]),
            ..Default::default()
        };
        unsafe { std::env::set_var("MURK_KEY", &secret) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        save_vault(ps, &mut vault, &state, &state).unwrap();
        let first = vault.clone();
        save_vault(ps, &mut vault, &state, &state).unwrap();
        assert_eq!((first.generation, vault.generation), (1, 2));
        assert_eq!(first.vault_id, vault.vault_id);

        // Revert to the first revision: refused as a rollback...
        vault::write(&path, &first).unwrap();
        assert!(
            load_vault(ps)
                .unwrap_err()
                .to_string()
                .contains("rolled back")
        );
        // ...and saving it deliberately produces generation 3.
        let mut reverted = first.clone();
        save_vault(ps, &mut reverted, &state, &state).unwrap();
        assert_eq!(reverted.generation, 3);
        assert!(load_vault(ps).is_ok());

        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
    }

    #[test]
    fn a_save_past_the_generation_limit_is_refused_and_writes_nothing() {
        use crate::trust::MAX_GENERATION;
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };
        unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };

        let (secret, pubkey) = generate_keypair();
        let recipient = make_recipient(&pubkey);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");
        let ps = path.to_str().unwrap();
        let pin_file = crate::pins::pin_path(ps).unwrap();

        let mut vault = signed_test_vault(&pubkey, &recipient);
        let state = types::Murk {
            values: HashMap::from([("API_KEY".into(), crate::testutil::secret("REAL"))]),
            recipients: HashMap::from([(pubkey.clone(), "alice".to_string())]),
            ..Default::default()
        };
        unsafe { std::env::set_var("MURK_KEY", &secret) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };

        // One below the limit still saves, and writes exactly the limit.
        vault.generation = MAX_GENERATION - 1;
        save_vault(ps, &mut vault, &state, &state).unwrap();
        assert_eq!(vault::read(&path).unwrap().generation, MAX_GENERATION);
        assert_eq!(
            crate::pins::read(ps).unwrap().unwrap().generation,
            MAX_GENERATION
        );

        let refused = |vault: &mut types::Vault| {
            let (file, pin) = (fs::read(&path).unwrap(), fs::read(&pin_file).unwrap());
            let err = save_vault(ps, vault, &state, &state)
                .unwrap_err()
                .to_string();
            assert!(err.contains("save counter"), "{err}");
            assert!(err.contains("nothing was written"), "{err}");
            assert_eq!(fs::read(&path).unwrap(), file, "the vault is unchanged");
            assert_eq!(fs::read(&pin_file).unwrap(), pin, "the pin is unchanged");
        };
        // The vault at the limit: the next save is refused.
        refused(&mut vault.clone());
        // A vault below it, on a machine whose mark is at the limit: refused too.
        let mut lower = vault.clone();
        lower.generation = 5;
        refused(&mut lower);
        // A vault above it (written by an older murk): refused, never wrapped.
        let mut above = vault.clone();
        above.generation = u64::MAX;
        refused(&mut above);

        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
    }

    #[test]
    fn save_vault_refuses_new_text_that_can_forge_output_but_keeps_old() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (secret, pubkey) = generate_keypair();
        let dir = std::env::temp_dir().join("murk_test_save_new_text");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");
        let path = path.to_str().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", &dir) };
        // save_vault signs with MURK_KEY.
        unsafe { std::env::set_var("MURK_KEY", &secret) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };

        let mut vault = signed_test_vault(&pubkey, &make_recipient(&pubkey));
        let murk = types::Murk {
            recipients: HashMap::from([(pubkey.clone(), "alice".into())]),
            ..Default::default()
        };
        let refused = |vault: &mut types::Vault, current: &types::Murk, field: &str| {
            let err = save_vault(path, vault, &murk, current)
                .unwrap_err()
                .to_string();
            assert!(err.contains(field), "want {field:?}, got {err:?}");
        };

        // The same library calls the bindings make.
        let mut current = murk.clone();
        add_secret(
            &mut vault,
            &mut current,
            "DB",
            "v",
            Some("a\u{202e}b"),
            None,
            false,
            &[],
            None,
        );
        refused(
            &mut vault,
            &current,
            "schema.DB.description: contains invisible",
        );
        describe_key(&mut vault, "DB", "db", Some("x\ry"), &[], None, None);
        refused(&mut vault, &current, "schema.DB.example: contains control");
        describe_key(
            &mut vault,
            "DB",
            "db",
            None,
            &["t\u{200b}".into()],
            None,
            None,
        );
        refused(&mut vault, &current, "schema.DB.tags[0]");
        describe_key(
            &mut vault,
            "DB",
            "db\nsecond line",
            None,
            &["t".into()],
            None,
            None,
        );
        let mut renamed = current.clone();
        renamed
            .recipients
            .insert(pubkey.clone(), "alice\nwarn: none".into());
        refused(&mut vault, &renamed, "meta.recipients");
        save_vault(path, &mut vault, &murk, &current).unwrap();

        // Text already in the vault on disk (written by an older murk) stays
        // writable; new text of the kind is still refused.
        vault.schema.get_mut("DB").unwrap().description = "old\u{202e}text".into();
        vault::write(Path::new(path), &vault).unwrap();
        save_vault(path, &mut vault, &murk, &current).unwrap();
        vault.schema.get_mut("DB").unwrap().description = "new\u{202e}text".into();
        refused(&mut vault, &current, "schema.DB.description");

        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_vault_preserves_unchanged_ciphertext() {
        let (secret, pubkey) = generate_keypair();
        let _key = murk_key_env(&secret);
        let recipient = make_recipient(&pubkey);
        let identity = make_identity(&secret);

        let dir = std::env::temp_dir().join("murk_test_save_unchanged");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");

        let shared = encrypt_value(b"original", std::slice::from_ref(&recipient)).unwrap();
        let mut vault = types::Vault {
            version: types::VAULT_VERSION.into(),
            created: "2026-02-28T00:00:00Z".into(),
            vault_name: ".murk".into(),
            repo: String::new(),
            vault_id: String::new(),
            generation: 0,
            agents: BTreeMap::new(),
            sig: None,
            recipients: vec![pubkey.clone()],
            schema: BTreeMap::new(),
            policy: None,
            secrets: BTreeMap::new(),
            meta: String::new(),
        };
        vault.secrets.insert(
            "KEY1".into(),
            types::SecretEntry {
                shared: shared.clone(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let mut recipients_map = HashMap::new();
        recipients_map.insert(pubkey.clone(), "alice".into());
        let original = types::Murk {
            values: HashMap::from([("KEY1".into(), crate::testutil::secret("original"))]),
            recipients: recipients_map.clone(),
            private: HashMap::new(),
            legacy_mac: false,
            github_pins: HashMap::new(),
            ..Default::default()
        };

        let current = original.clone();
        save_vault(path.to_str().unwrap(), &mut vault, &original, &current).unwrap();

        assert_eq!(vault.secrets["KEY1"].shared, shared);

        let mut changed = current.clone();
        changed
            .values
            .insert("KEY1".into(), crate::testutil::secret("modified"));
        save_vault(path.to_str().unwrap(), &mut vault, &original, &changed).unwrap();

        assert_ne!(vault.secrets["KEY1"].shared, shared);

        let decrypted = decrypt_value(&vault.secrets["KEY1"].shared, &identity).unwrap();
        assert_eq!(&decrypted[..], b"modified");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_vault_adds_new_secret() {
        let (secret, pubkey) = generate_keypair();
        let _key = murk_key_env(&secret);
        let recipient = make_recipient(&pubkey);

        let dir = std::env::temp_dir().join("murk_test_save_add");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");

        let shared = encrypt_value(b"val1", std::slice::from_ref(&recipient)).unwrap();
        let mut vault = types::Vault {
            version: types::VAULT_VERSION.into(),
            created: "2026-02-28T00:00:00Z".into(),
            vault_name: ".murk".into(),
            repo: String::new(),
            vault_id: String::new(),
            generation: 0,
            agents: BTreeMap::new(),
            sig: None,
            recipients: vec![pubkey.clone()],
            schema: BTreeMap::new(),
            policy: None,
            secrets: BTreeMap::new(),
            meta: String::new(),
        };
        vault.secrets.insert(
            "KEY1".into(),
            types::SecretEntry {
                shared,
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let mut recipients_map = HashMap::new();
        recipients_map.insert(pubkey.clone(), "alice".into());
        let original = types::Murk {
            values: HashMap::from([("KEY1".into(), crate::testutil::secret("val1"))]),
            recipients: recipients_map.clone(),
            private: HashMap::new(),
            legacy_mac: false,
            github_pins: HashMap::new(),
            ..Default::default()
        };

        let mut current = original.clone();
        current
            .values
            .insert("KEY2".into(), crate::testutil::secret("val2"));

        save_vault(path.to_str().unwrap(), &mut vault, &original, &current).unwrap();

        assert!(vault.secrets.contains_key("KEY1"));
        assert!(vault.secrets.contains_key("KEY2"));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_vault_removes_deleted_secret() {
        let (secret, pubkey) = generate_keypair();
        let _key = murk_key_env(&secret);
        let recipient = make_recipient(&pubkey);

        let dir = std::env::temp_dir().join("murk_test_save_remove");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");

        let mut vault = types::Vault {
            version: types::VAULT_VERSION.into(),
            created: "2026-02-28T00:00:00Z".into(),
            vault_name: ".murk".into(),
            repo: String::new(),
            vault_id: String::new(),
            generation: 0,
            agents: BTreeMap::new(),
            sig: None,
            recipients: vec![pubkey.clone()],
            schema: BTreeMap::new(),
            policy: None,
            secrets: BTreeMap::new(),
            meta: String::new(),
        };
        vault.secrets.insert(
            "KEY1".into(),
            types::SecretEntry {
                shared: encrypt_value(b"val1", std::slice::from_ref(&recipient)).unwrap(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );
        vault.secrets.insert(
            "KEY2".into(),
            types::SecretEntry {
                shared: encrypt_value(b"val2", std::slice::from_ref(&recipient)).unwrap(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let mut recipients_map = HashMap::new();
        recipients_map.insert(pubkey.clone(), "alice".into());
        let original = types::Murk {
            values: HashMap::from([
                ("KEY1".into(), crate::testutil::secret("val1")),
                ("KEY2".into(), crate::testutil::secret("val2")),
            ]),
            recipients: recipients_map.clone(),
            private: HashMap::new(),
            legacy_mac: false,
            github_pins: HashMap::new(),
            ..Default::default()
        };

        let mut current = original.clone();
        current.values.remove("KEY2");

        save_vault(path.to_str().unwrap(), &mut vault, &original, &current).unwrap();

        assert!(vault.secrets.contains_key("KEY1"));
        assert!(!vault.secrets.contains_key("KEY2"));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_vault_reencrypts_all_on_recipient_change() {
        let (secret1, pubkey1) = generate_keypair();
        let _key = murk_key_env(&secret1);
        let (_, pubkey2) = generate_keypair();
        let recipient1 = make_recipient(&pubkey1);

        let dir = std::env::temp_dir().join("murk_test_save_reencrypt");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");

        let shared = encrypt_value(b"val1", std::slice::from_ref(&recipient1)).unwrap();
        let mut vault = types::Vault {
            version: types::VAULT_VERSION.into(),
            created: "2026-02-28T00:00:00Z".into(),
            vault_name: ".murk".into(),
            repo: String::new(),
            vault_id: String::new(),
            generation: 0,
            agents: BTreeMap::new(),
            sig: None,
            recipients: vec![pubkey1.clone(), pubkey2.clone()],
            schema: BTreeMap::new(),
            policy: None,
            secrets: BTreeMap::new(),
            meta: String::new(),
        };
        vault.secrets.insert(
            "KEY1".into(),
            types::SecretEntry {
                shared: shared.clone(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let mut recipients_map = HashMap::new();
        recipients_map.insert(pubkey1.clone(), "alice".into());
        let original = types::Murk {
            values: HashMap::from([("KEY1".into(), crate::testutil::secret("val1"))]),
            recipients: recipients_map,
            private: HashMap::new(),
            legacy_mac: false,
            github_pins: HashMap::new(),
            ..Default::default()
        };

        let mut current_recipients = HashMap::new();
        current_recipients.insert(pubkey1.clone(), "alice".into());
        current_recipients.insert(pubkey2.clone(), "bob".into());
        let current = types::Murk {
            values: HashMap::from([("KEY1".into(), crate::testutil::secret("val1"))]),
            recipients: current_recipients,
            private: HashMap::new(),
            legacy_mac: false,
            github_pins: HashMap::new(),
            ..Default::default()
        };

        save_vault(path.to_str().unwrap(), &mut vault, &original, &current).unwrap();

        assert_ne!(vault.secrets["KEY1"].shared, shared);

        let identity1 = make_identity(&secret1);
        let decrypted = decrypt_value(&vault.secrets["KEY1"].shared, &identity1).unwrap();
        assert_eq!(&decrypted[..], b"val1");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_vault_scoped_entry_lifecycle() {
        let (secret, pubkey) = generate_keypair();
        let _key = murk_key_env(&secret);
        let recipient = make_recipient(&pubkey);
        let identity = make_identity(&secret);

        let dir = std::env::temp_dir().join("murk_test_save_scoped");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");

        let shared = encrypt_value(b"shared_val", std::slice::from_ref(&recipient)).unwrap();
        let mut vault = types::Vault {
            version: types::VAULT_VERSION.into(),
            created: "2026-02-28T00:00:00Z".into(),
            vault_name: ".murk".into(),
            repo: String::new(),
            vault_id: String::new(),
            generation: 0,
            agents: BTreeMap::new(),
            sig: None,
            recipients: vec![pubkey.clone()],
            schema: BTreeMap::new(),
            policy: None,
            secrets: BTreeMap::new(),
            meta: String::new(),
        };
        vault.secrets.insert(
            "KEY1".into(),
            types::SecretEntry {
                shared,
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let mut recipients_map = HashMap::new();
        recipients_map.insert(pubkey.clone(), "alice".into());
        let original = types::Murk {
            values: HashMap::from([("KEY1".into(), crate::testutil::secret("shared_val"))]),
            recipients: recipients_map.clone(),
            private: HashMap::new(),
            legacy_mac: false,
            github_pins: HashMap::new(),
            ..Default::default()
        };

        // Add a scoped override.
        let mut current = original.clone();
        let mut key_scoped = HashMap::new();
        key_scoped.insert(pubkey.clone(), crate::testutil::secret("my_override"));
        current.private.insert("KEY1".into(), key_scoped);

        save_vault(path.to_str().unwrap(), &mut vault, &original, &current).unwrap();

        assert!(vault.secrets["KEY1"].private.contains_key(&pubkey));
        let scoped_val = decrypt_value(&vault.secrets["KEY1"].private[&pubkey], &identity).unwrap();
        assert_eq!(&scoped_val[..], b"my_override");

        // Now remove the scoped override.
        let original_with_scoped = current.clone();
        let mut current_no_scoped = original_with_scoped.clone();
        current_no_scoped.private.remove("KEY1");

        save_vault(
            path.to_str().unwrap(),
            &mut vault,
            &original_with_scoped,
            &current_no_scoped,
        )
        .unwrap();

        assert!(vault.secrets["KEY1"].private.is_empty());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_refuses_when_saver_is_not_a_recipient() {
        // A vault whose recipients exclude the saver (e.g. a planted skeleton
        // listing only an attacker) must not be written: the values would be
        // encrypted only to keys the saver didn't choose.
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (saver_secret, _saver_pub) = generate_keypair();
        let (_, attacker_pub) = generate_keypair();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");

        let mut vault = empty_vault();
        vault.recipients = vec![attacker_pub.clone()];
        let original = empty_murk();
        let mut current = original.clone();
        current.values.insert(
            "DB_PASSWORD".into(),
            crate::testutil::secret("hunter2hunter2"),
        );

        unsafe { std::env::set_var("MURK_KEY", &saver_secret) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        let result = save_vault(path.to_str().unwrap(), &mut vault, &original, &current);
        unsafe { std::env::remove_var("MURK_KEY") };

        let err = result.expect_err("a non-recipient save must be refused");
        assert!(
            err.to_string().contains("not a recipient"),
            "unexpected error: {err}"
        );
        assert!(!path.exists(), "nothing may be written");
    }

    #[test]
    fn a_save_with_no_key_variable_never_uses_a_stored_key() {
        // A binding loads with MURK_KEY_FILE, then the variable is cleared
        // before the save. The saver's key sits where murk 0.15 found it by
        // itself (for this vault, which is also `.murk` in the working
        // directory): the save must still refuse and write nothing.
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _cwd = CWD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = temp_home();
        let (saver_secret, saver_pub) = generate_keypair();
        let tmp = tempfile::tempdir().unwrap();
        let dir = real_path(tmp.path());
        let path = dir.join(".murk");
        let path_str = path.to_str().unwrap();

        let key_path = crate::key_file_path(path_str).unwrap();
        fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        fs::write(&key_path, &saver_secret).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut vault = empty_vault();
        vault.recipients = vec![saver_pub];
        let original = empty_murk();
        let mut current = original.clone();
        current
            .values
            .insert("DB_PASSWORD".into(), secret("hunter2hunter2"));

        unsafe { std::env::remove_var("MURK_KEY") };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        unsafe { std::env::remove_var("MURK_VAULT") };
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        let result = save_vault(path_str, &mut vault, &original, &current);
        std::env::set_current_dir(prev).unwrap();

        let err = result.expect_err("a save with no key variable must be refused");
        assert!(
            err.to_string().contains("no usable key"),
            "unexpected error: {err}"
        );
        assert!(!path.exists(), "nothing may be written");
    }

    /// Three recipients; bob writes SHARED (everyone) and PROD (group `ops` =
    /// bob + carol), so alice can read SHARED but not PROD. Returns the vault
    /// path and alice's/bob's secret keys. Caller holds `ENV_LOCK`.
    fn vault_with_foreign_group(name: &str) -> (std::path::PathBuf, String, String, String) {
        let (alice_sk, alice_pk) = generate_keypair();
        let (bob_sk, bob_pk) = generate_keypair();
        let (_, carol_pk) = generate_keypair();

        let dir = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");

        let mut vault = empty_vault();
        vault.recipients = vec![alice_pk.clone(), bob_pk.clone(), carol_pk.clone()];
        let names = HashMap::from([
            (alice_pk.clone(), "alice".to_string()),
            (bob_pk.clone(), "bob".to_string()),
            (carol_pk.clone(), "carol".to_string()),
        ]);
        let original = types::Murk {
            recipients: names.clone(),
            ..Default::default()
        };
        let current = types::Murk {
            recipients: names,
            values: HashMap::from([("SHARED".into(), secret("s"))]),
            grouped: HashMap::from([("PROD".into(), HashMap::from([("ops".into(), secret("p"))]))]),
            groups: BTreeMap::from([("ops".into(), vec![bob_pk, carol_pk.clone()])]),
            ..Default::default()
        };
        unsafe { std::env::set_var("MURK_KEY", &bob_sk) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        save_vault(path.to_str().unwrap(), &mut vault, &original, &current).unwrap();
        (path, alice_sk, bob_sk, carol_pk)
    }

    #[test]
    fn save_carries_over_values_the_writer_cannot_read() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let (path, alice_sk, bob_sk, carol_pk) =
            vault_with_foreign_group("murk_test_carry_over_unreadable");
        let ps = path.to_str().unwrap();

        unsafe { std::env::set_var("MURK_KEY", &alice_sk) };
        let (mut vault, mut original, _) = load_vault(ps).unwrap();
        assert!(!original.grouped.contains_key("PROD"));
        let shared_before = vault.secrets["SHARED"].shared.clone();
        let prod_before = vault.secrets["PROD"].grouped["ops"].clone();

        // A writer that couldn't decrypt SHARED (as an agent grant can't) adds
        // an unrelated key while carol leaves `ops`, a change that only removes
        // recipients.
        original.values.remove("SHARED");
        original.loaded_by = None;
        let mut current = original.clone();
        current.values.insert("NEW".into(), secret("n"));
        current
            .groups
            .get_mut("ops")
            .unwrap()
            .retain(|pk| pk != &carol_pk);
        save_vault(ps, &mut vault, &original, &current).unwrap();

        assert_eq!(vault.secrets["SHARED"].shared, shared_before);
        assert_eq!(vault.secrets["PROD"].grouped["ops"], prod_before);
        unsafe { std::env::set_var("MURK_KEY", &bob_sk) };
        let bob = load_vault(ps).unwrap().1;
        unsafe { std::env::remove_var("MURK_KEY") };
        assert_eq!(bob.values["SHARED"].as_str(), "s");
        assert_eq!(bob.grouped["PROD"]["ops"].as_str(), "p");

        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn save_refuses_to_add_recipients_to_a_value_the_writer_cannot_read() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let (path, alice_sk, _, _) =
            vault_with_foreign_group("murk_test_refuse_unreadable_reencrypt");
        let ps = path.to_str().unwrap();

        unsafe { std::env::set_var("MURK_KEY", &alice_sk) };
        let (mut vault, original, identity) = load_vault(ps).unwrap();
        let on_disk = fs::read(&path).unwrap();

        // alice joins `ops` without being able to read PROD: carrying the old
        // ciphertext over would leave her membership hollow, and she can't
        // re-encrypt it.
        let mut current = original.clone();
        current
            .groups
            .get_mut("ops")
            .unwrap()
            .push(identity.pubkey_string().unwrap());
        let err = save_vault(ps, &mut vault, &original, &current).unwrap_err();
        unsafe { std::env::remove_var("MURK_KEY") };

        assert!(err.to_string().contains("PROD (group ops)"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), on_disk);

        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_grant_without_expiry_loads_for_the_operator_but_never_reads() {
        // A grant minted before TTLs existed has an empty `expires_at`. It must
        // not make the vault unloadable for everyone (0.13.0 rejected the whole
        // meta), and it must not read either: no expiry fails closed.
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (sk, pk) = generate_keypair();
        let (agent_sk, agent_pk) = generate_keypair();
        let dir = std::env::temp_dir().join("murk_test_legacy_grant_expiry");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.murk");
        let ps = path.to_str().unwrap();

        let mut vault = signed_test_vault(&pk, &make_recipient(&pk));
        let state = types::Murk {
            values: HashMap::from([("API_KEY".into(), secret("REAL"))]),
            recipients: HashMap::from([(pk.clone(), "alice".to_string())]),
            ..Default::default()
        };
        let home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };
        unsafe { std::env::set_var("MURK_KEY", &sk) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
        save_vault(ps, &mut vault, &state, &state).unwrap();
        // First load pins the operator as this machine's trusted signer.
        load_vault(ps).unwrap();

        // Add the legacy grant the way an older murk wrote it (no expiry), in
        // the 3.x layout (meta to the operator only, the grant's own record in
        // `agents`), then re-MAC and re-sign as the operator so the vault is
        // otherwise intact.
        let operator = make_identity(&sk);
        let mut meta = decrypt_meta(&vault, &operator).unwrap().unwrap();
        let grant = types::GrantEntry {
            pubkey: agent_pk.clone(),
            scope: vec!["API_KEY".into()],
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: String::new(),
            issuer: pk.clone(),
            anchors: Vec::new(),
        };
        meta.grants.insert("old".into(), grant.clone());
        // A grant's key is minted for it: it joins the vault with the grant,
        // never as a teammate first.
        vault.recipients.push(agent_pk.clone());
        meta.recipients.insert(agent_pk.clone(), "agent:old".into());
        vault.agents = crate::agents::blobs_for(&meta.grants, &[]).unwrap();
        vault.secrets.get_mut("API_KEY").unwrap().private.insert(
            agent_pk.clone(),
            encrypt_value(b"REAL", &[make_recipient(&agent_pk)]).unwrap(),
        );
        vault.generation += 1;
        let mac_key = decode_mac_key(meta.mac_key.as_deref().unwrap()).unwrap();
        meta.mac = compute_mac(&vault, &meta.groups, &meta.grants, Some(&mac_key));
        vault.meta =
            encrypt_value(&serde_json::to_vec(&meta).unwrap(), &[make_recipient(&pk)]).unwrap();
        vault.sig = None;
        vault.sig = sign_vault(&vault, &operator);
        vault::write(&path, &vault).unwrap();

        let as_operator = load_vault(ps);
        // The agent's key file names the operator as its trusted signer.
        let vk = operator.signing_key().unwrap().verifying_key();
        let agent_key_file = format!("{} {pk}:{vk}\n{agent_sk}\n", crate::agents::ANCHOR_PREFIX);
        unsafe { std::env::set_var("MURK_KEY", &agent_key_file) };
        let as_agent = load_vault(ps);
        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }

        let (_, murk, _) = as_operator.expect("the operator must still load the vault");
        assert_eq!(murk.values["API_KEY"].as_str(), "REAL");
        let Err(err) = as_agent else {
            panic!("a grant without expiry must not read");
        };
        assert!(err.to_string().contains("grant old has no expiry"), "{err}");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_grant_record_bound_to_the_operators_key_is_refused_as_tampering() {
        // A meta writer could bind a grant record to an operator's own key (a
        // "ghost" grant) to make the operator read-only, or, expired, lock them
        // out. Here bob, a second recipient and trusted signer, writes one for
        // alice's key and signs it. Grants get freshly minted keys, so a record
        // naming a trusted signer is tampering: alice's load refuses the vault
        // rather than treating her as a grant.
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (sk, pk) = generate_keypair();
        let (bob_sk, bob_pk) = generate_keypair();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");
        let ps = path.to_str().unwrap();
        let home = tempfile::tempdir().unwrap();
        let prev_home = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", home.path()) };
        unsafe { std::env::set_var("MURK_KEY", &sk) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        let operator = make_identity(&sk);
        let bob = make_identity(&bob_sk);
        let entry = |id: &crypto::MurkIdentity, pk: &str| {
            crate::trust::format_trusted_signer(
                pk,
                Some(&id.signing_key().unwrap().verifying_key()),
            )
        };
        let signers = format!("{},{}", entry(&operator, &pk), entry(&bob, &bob_pk));
        unsafe { std::env::set_var("MURK_TRUSTED_SIGNERS", &signers) };

        let mut vault = signed_test_vault(&pk, &make_recipient(&pk));
        vault.recipients.push(bob_pk.clone());
        let state = types::Murk {
            values: HashMap::from([("API_KEY".into(), secret("REAL"))]),
            recipients: HashMap::from([
                (pk.clone(), "alice".to_string()),
                (bob_pk.clone(), "bob".to_string()),
            ]),
            ..Default::default()
        };
        save_vault(ps, &mut vault, &state, &state).unwrap();
        load_vault(ps).unwrap();

        let mut meta = decrypt_meta(&vault, &bob).unwrap().unwrap();
        meta.grants.insert(
            "ghost".into(),
            types::GrantEntry {
                pubkey: pk.clone(),
                scope: vec!["API_KEY".into()],
                issued_at: "2026-01-01T00:00:00Z".into(),
                expires_at: "2026-01-02T00:00:00Z".into(),
                issuer: bob_pk.clone(),
                anchors: Vec::new(),
            },
        );
        // A matching `agents` blob too, so the planted record would route
        // alice into the grant path if that were decided before the meta.
        vault.agents = crate::agents::blobs_for(&meta.grants, &[]).unwrap();
        crate::register_signer(&vault, &mut meta.signers, &bob);
        vault.generation += 1;
        let mac_key = decode_mac_key(meta.mac_key.as_deref().unwrap()).unwrap();
        meta.mac = compute_mac(&vault, &meta.groups, &meta.grants, Some(&mac_key));
        vault.meta = encrypt_value(
            &serde_json::to_vec(&meta).unwrap(),
            &[make_recipient(&pk), make_recipient(&bob_pk)],
        )
        .unwrap();
        vault.sig = None;
        vault.sig = sign_vault(&vault, &bob);
        vault::write(&path, &vault).unwrap();

        let loaded = load_vault(ps);
        unsafe { std::env::remove_var("MURK_KEY") };
        unsafe { std::env::remove_var("MURK_TRUSTED_SIGNERS") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }

        let Err(err) = loaded else {
            panic!("a grant record bound to a trusted signer must be refused");
        };
        assert!(
            matches!(err, MurkError::Trust(_))
                && err.to_string().contains("binds agent grant ghost"),
            "{err}"
        );
        assert!(err.to_string().contains("tampered with"), "{err}");
    }

    // -- publication under the pin lock --

    /// A machine that saved alice's vault, which also lists bob, once into
    /// `dir`: the vault file and the pin exist. Returns the vault path, the
    /// vault as saved, its state, the same state with one more value, and
    /// bob's key. The caller holds `murk_key_env` for alice.
    fn saved_once(
        dir: &std::path::Path,
        alice: &str,
    ) -> (String, types::Vault, types::Murk, types::Murk, String) {
        unsafe {
            std::env::remove_var("MURK_NO_SIGNER_PIN");
            std::env::remove_var("MURK_TRUSTED_SIGNERS");
        }
        let (_, bob) = generate_keypair();
        let ps = dir.join(".murk").to_str().unwrap().to_string();
        let mut vault = signed_test_vault(alice, &make_recipient(alice));
        vault.recipients.push(bob.clone());
        let state = types::Murk {
            values: HashMap::from([("API_KEY".into(), secret("REAL"))]),
            recipients: HashMap::from([
                (alice.to_string(), "alice".to_string()),
                (bob.clone(), "bob".to_string()),
            ]),
            ..Default::default()
        };
        save_vault(&ps, &mut vault, &state, &state).unwrap();
        let mut changed = state.clone();
        changed.values.insert("NEW".into(), secret("value"));
        (ps, vault, state, changed, bob)
    }

    /// Set the hook that runs between a save's decision and its publish, and
    /// return how many times it ran.
    fn before_publish(mut f: impl FnMut(u32) + 'static) -> std::rc::Rc<std::cell::Cell<u32>> {
        let runs = std::rc::Rc::new(std::cell::Cell::new(0));
        let counter = runs.clone();
        crate::pins::test_hooks::set(&crate::pins::test_hooks::BEFORE_LOCK, move || {
            counter.set(counter.get() + 1);
            f(counter.get());
        });
        runs
    }

    /// A pin for vault id `id` at another place of this machine, beside the
    /// pin of `ps`, as a sibling clone would have written it.
    fn other_place(ps: &str, id: &str, removed: &[&str]) -> std::path::PathBuf {
        let pin = crate::pins::TrustPin {
            v: crate::pins::PIN_VERSION,
            vault_id: id.to_string(),
            generation: 1,
            removed: removed.iter().map(|k| ((*k).to_string(), 1)).collect(),
            ..Default::default()
        };
        let file = crate::pins::pin_path(ps)
            .unwrap()
            .parent()
            .unwrap()
            .join("aaaaaaaaaaaaaaaa.json");
        fs::write(&file, serde_json::to_vec(&pin).unwrap()).unwrap();
        file
    }

    /// SPEC.md, Moving a 3.x vault to 4.0, Which 3.x records judge a move: a
    /// save that decided by the pins of its vault id (a staging) publishes
    /// only while every one of them is as it was read. A removal that
    /// another place of this machine records in between stops the publish,
    /// writes nothing, and sends the caller back to decide again.
    #[test]
    fn a_covering_save_stops_when_a_pin_of_its_id_changes_before_the_publish() {
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, bob) = saved_once(dir.path(), &alice);
        let id = vault.vault_id.clone();
        assert_ne!(id, "");
        let other = other_place(&ps, &id, &[]);
        let states = crate::handover::Cover::now(&id);
        assert_eq!(
            states.pins.len(),
            2,
            "the pin of the path and the other place's"
        );
        let before = fs::read(&ps).unwrap();

        // The other place records bob's removal after the decision.
        let (hook_ps, hook_id, hook_bob) = (ps.clone(), id.clone(), bob.clone());
        let runs = before_publish(move |run| {
            if run == 1 {
                other_place(&hook_ps, &hook_id, &[&hook_bob]);
            }
        });
        let saved = save_covering(&ps, &mut vault.clone(), &state, &changed, &states).unwrap();
        assert!(!saved, "the records changed: decide again");
        assert_eq!(runs.get(), 1, "no new attempt repeated the old decision");
        assert_eq!(fs::read(&ps).unwrap(), before, "nothing was written");

        // A pin that appeared, or went, is a change too.
        let states = crate::handover::Cover::now(&vault.vault_id);
        let appeared = other.with_file_name("bbbbbbbbbbbbbbbb.json");
        let hook_new = appeared.clone();
        let hook_copy = other.clone();
        before_publish(move |_| {
            fs::copy(&hook_copy, &hook_new).unwrap();
        });
        let saved = save_covering(&ps, &mut vault.clone(), &state, &changed, &states).unwrap();
        assert!(!saved, "a pin of the id appeared");
        assert_eq!(fs::read(&ps).unwrap(), before);
        fs::remove_file(&appeared).unwrap();
        let states = crate::handover::Cover::now(&vault.vault_id);
        let hook_gone = other.clone();
        before_publish(move |_| {
            let _ = fs::remove_file(&hook_gone);
        });
        let saved = save_covering(&ps, &mut vault.clone(), &state, &changed, &states).unwrap();
        assert!(!saved, "a pin of the id went");
        assert_eq!(fs::read(&ps).unwrap(), before);

        // Nothing changed: it publishes.
        crate::pins::test_hooks::BEFORE_LOCK.with(|h| h.borrow_mut().take());
        other_place(&ps, &vault.vault_id, &[]);
        let states = crate::handover::Cover::now(&vault.vault_id);
        let mut again = vault.clone();
        assert!(save_covering(&ps, &mut again, &state, &changed, &states).unwrap());
        assert_ne!(fs::read(&ps).unwrap(), before);
    }

    /// SPEC.md, Moving a 3.x vault to 4.0, Which 3.x records judge a move: the
    /// handover record is one of those records. A recording that changes it,
    /// that writes it where there was none, or that removes it after the
    /// save decided stops the publish, though no 3.x pin of the id changed.
    #[test]
    fn a_covering_save_stops_when_the_handover_record_changes_before_the_publish() {
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, _) = saved_once(dir.path(), &alice);
        let id = vault.vault_id.clone();
        let record = crate::handover::record_file(&id).unwrap();
        let pins_before = crate::handover::pin_states_of(&id);
        let before = fs::read(&ps).unwrap();
        let bytes = fs::read(&record).unwrap_or_else(|_| b"{}".to_vec());
        fs::write(&record, &bytes).unwrap();

        let stops = |what: &str, change: Box<dyn Fn()>| {
            let cover = crate::handover::Cover::now(&id);
            let runs = before_publish(move |run| {
                if run == 1 {
                    change();
                }
            });
            let saved = save_covering(&ps, &mut vault.clone(), &state, &changed, &cover).unwrap();
            assert!(!saved, "{what}: decide again");
            assert_eq!(
                runs.get(),
                1,
                "{what}: no new attempt repeated the decision"
            );
            assert_eq!(
                fs::read(&ps).unwrap(),
                before,
                "{what}: nothing was written"
            );
            assert_eq!(
                crate::handover::pin_states_of(&id),
                pins_before,
                "{what}: no pin of the id changed"
            );
        };
        let (path, mut other) = (record.clone(), bytes.clone());
        other.push(b'\n');
        stops(
            "the record changed",
            Box::new(move || fs::write(&path, &other).unwrap()),
        );
        let path = record.clone();
        stops(
            "the record went",
            Box::new(move || fs::remove_file(&path).unwrap()),
        );
        let (path, again) = (record.clone(), bytes.clone());
        stops(
            "the record appeared",
            Box::new(move || fs::write(&path, &again).unwrap()),
        );

        // Nothing changed: it publishes.
        crate::pins::test_hooks::BEFORE_LOCK.with(|h| h.borrow_mut().take());
        let cover = crate::handover::Cover::now(&id);
        let mut again = vault.clone();
        assert!(save_covering(&ps, &mut again, &state, &changed, &cover).unwrap());
        assert_ne!(fs::read(&ps).unwrap(), before);
    }

    /// The state of the pin of `ps` as the 3.x pins of `id` are on disk
    /// (lower hex), and the state the handover record of `id` covers of it
    /// (`None` when the record does not cover it).
    fn pin_and_covered_state(ps: &str, id: &str) -> (String, Option<String>) {
        let name = crate::pins::pin_path(ps)
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let on_disk = crate::vault4::seal::hex(&crate::handover::pin_states_of(id)[&name]);
        let covered = match crate::handover::read_record(id) {
            crate::handover::RecordState::Valid(r) => {
                r.covered.get(&name).map(|c| c.state_sha256.clone())
            }
            _ => None,
        };
        (on_disk, covered)
    }

    /// SPEC.md, M3: a recording that holds the lock of the vault id updates the
    /// handover record before it writes the pin. A staging save takes the
    /// id's lock with the lock set of the id, so it holds it as any other
    /// recording does: the record covers the pin it wrote, and notes no gap.
    #[test]
    fn a_covering_save_updates_the_handover_record_of_its_id() {
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, _) = saved_once(dir.path(), &alice);
        let id = vault.vault_id.clone();
        let gaps_of = |id: &str| match crate::handover::read_record(id) {
            crate::handover::RecordState::Valid(r) => r.incomplete,
            _ => panic!("the record reads"),
        };

        let (pin_before, covered_before) = pin_and_covered_state(&ps, &id);
        assert_eq!(
            covered_before.as_deref(),
            Some(pin_before.as_str()),
            "the first save left the record covering its pin"
        );
        let gaps = gaps_of(&id);

        let cover = crate::handover::Cover::now(&id);
        let mut again = vault.clone();
        eprintln!("ROW PQ-HO-covering-record DECISIVE");
        assert!(save_covering(&ps, &mut again, &state, &changed, &cover).unwrap());

        let (pin_after, covered_after) = pin_and_covered_state(&ps, &id);
        assert_ne!(pin_after, pin_before, "the save wrote a new pin state");
        assert_eq!(
            covered_after.as_deref(),
            Some(pin_after.as_str()),
            "the record covers the pin the save wrote"
        );
        assert_eq!(gaps_of(&id), gaps, "the save noted no gap");
    }

    /// The lock set of a staging save fails closed: the lock of the vault id
    /// is one of the set, so a lock file of the id that does not open refuses
    /// the save, where a plain 3.x save goes on under the pin lock alone and
    /// warns. Nothing is written.
    #[test]
    fn a_covering_save_is_refused_when_the_lock_of_its_id_does_not_open() {
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, _) = saved_once(dir.path(), &alice);
        let id = vault.vault_id.clone();
        let before = fs::read(&ps).unwrap();
        let record_before = fs::read(crate::handover::record_file(&id).unwrap()).unwrap();
        let cover = crate::handover::Cover::now(&id);

        // A directory where the lock file of the id belongs does not open.
        let lock = crate::pqtrust::trust_file(&id)
            .unwrap()
            .with_extension("lock");
        let _ = fs::remove_file(&lock);
        fs::create_dir(&lock).unwrap();
        let mut refused = vault.clone();
        eprintln!("ROW PQ-HO-covering-fails-closed DECISIVE");
        let err = save_covering(&ps, &mut refused, &state, &changed, &cover).unwrap_err();
        assert!(err.to_string().contains("pq-"), "{err}");
        assert_eq!(fs::read(&ps).unwrap(), before, "nothing was written");
        assert_eq!(
            fs::read(crate::handover::record_file(&id).unwrap()).unwrap(),
            record_before,
            "the record is as it was"
        );

        // With the lock file back, it publishes.
        fs::remove_dir(&lock).unwrap();
        let mut again = vault.clone();
        assert!(save_covering(&ps, &mut again, &state, &changed, &cover).unwrap());
        assert_ne!(fs::read(&ps).unwrap(), before);
    }

    /// Sets `MURK_NO_SIGNER_PIN` until dropped. The caller holds `ENV_LOCK`.
    struct NoSignerPin;

    impl NoSignerPin {
        fn set() -> Self {
            unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
            Self
        }
    }

    impl Drop for NoSignerPin {
        fn drop(&mut self) {
            unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
        }
    }

    /// A copy of the vault at `ps`, as a clone of its repository at another
    /// place of this machine would hold it: no pin and no sidecar at its
    /// path, though this machine holds pins and the handover record of its
    /// id from `ps`.
    fn copy_to_unpinned_place(dir: &std::path::Path, ps: &str) -> String {
        let place = dir.join("clone");
        fs::create_dir_all(&place).unwrap();
        let copy = place.join(".murk").to_str().unwrap().to_string();
        fs::copy(ps, &copy).unwrap();
        let pin = crate::pins::pin_path(&copy).unwrap();
        assert!(!pin.exists(), "no pin at the copy");
        assert!(!crate::pins::sidecar_path(&pin).exists());
        copy
    }

    /// SPEC.md, Moving a 3.x vault to 4.0, Which 3.x records judge a move: a
    /// save that carries a cover checks it only under the lock set of its
    /// id, whatever `MURK_NO_SIGNER_PIN` says and though no pin or sidecar
    /// exists at its path. While another process holds the lock of the vault
    /// id, it writes nothing; it publishes once the lock is free.
    #[test]
    fn a_covering_save_waits_for_the_lock_of_its_id_at_a_path_with_no_pin() {
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, _) = saved_once(dir.path(), &alice);
        let id = vault.vault_id.clone();
        let copy = copy_to_unpinned_place(dir.path(), &ps);
        let before = fs::read(&copy).unwrap();
        let cover = crate::handover::Cover::now(&id);
        let _opt_out = NoSignerPin::set();

        // Another process records the id: it holds the lock of the id.
        let held = crate::pins::lock_all(&[crate::pqtrust::trust_file(&id).unwrap()]).unwrap();
        let (reached_tx, reached_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (path, mut saved_vault) = (copy.clone(), vault.clone());
        let saver = std::thread::spawn(move || {
            crate::pins::test_hooks::set(&crate::pins::test_hooks::BEFORE_LOCK, move || {
                let _ = reached_tx.send(());
            });
            let saved = save_covering(&path, &mut saved_vault, &state, &changed, &cover);
            done_tx.send(saved.map_err(|e| e.to_string())).unwrap();
        });
        reached_rx.recv().unwrap();
        eprintln!("ROW PQ-HO-covering-locked DECISIVE");
        let early = done_rx.recv_timeout(std::time::Duration::from_millis(500));
        let written = fs::read(&copy).unwrap();
        drop(held);

        assert!(
            early.is_err(),
            "the save ended while the lock of the vault id was held: {early:?}"
        );
        assert_eq!(written, before, "nothing was written under the held lock");
        let saved = done_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the save ends once the lock is free");
        assert!(saved.unwrap());
        assert_ne!(fs::read(&copy).unwrap(), before);
        saver.join().unwrap();
    }

    /// As above, for a lock that cannot be opened: with a lock file of the id
    /// that this user may not open and no pin at the path, the save is
    /// refused, where a plain save would go on without its lock. Nothing is
    /// written.
    #[cfg(unix)]
    #[test]
    fn a_covering_save_is_refused_when_a_lock_does_not_open_at_a_path_with_no_pin() {
        use std::os::unix::fs::PermissionsExt;

        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, _) = saved_once(dir.path(), &alice);
        let id = vault.vault_id.clone();
        let copy = copy_to_unpinned_place(dir.path(), &ps);
        let before = fs::read(&copy).unwrap();
        let record_before = fs::read(crate::handover::record_file(&id).unwrap()).unwrap();
        let cover = crate::handover::Cover::now(&id);

        let lock = crate::pqtrust::trust_file(&id)
            .unwrap()
            .with_extension("lock");
        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::OpenOptions::new().write(true).open(&lock).is_ok() {
            // Root opens a mode-000 file: nothing to show here.
            return;
        }
        let mut refused = vault.clone();
        eprintln!("ROW PQ-HO-covering-locked:permission DECISIVE");
        let err = save_covering(&copy, &mut refused, &state, &changed, &cover).unwrap_err();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
        let err = err.to_string();
        assert!(err.contains("pq-"), "{err}");
        assert!(err.contains("Nothing was written"), "{err}");
        assert_eq!(fs::read(&copy).unwrap(), before, "nothing was written");
        assert_eq!(
            fs::read(crate::handover::record_file(&id).unwrap()).unwrap(),
            record_before,
            "the record is as it was"
        );

        // With the lock file openable, it publishes.
        let mut again = vault.clone();
        assert!(save_covering(&copy, &mut again, &state, &changed, &cover).unwrap());
        assert_ne!(fs::read(&copy).unwrap(), before);
    }

    #[test]
    fn row_r_i5_race_save_removal() {
        // A sibling worktree records bob's removal after the save decided
        // and signed, before it publishes. The save must not publish: it
        // decides again against the new pin, which refuses carrying bob.
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, bob) = saved_once(dir.path(), &alice);
        let before = fs::read(&ps).unwrap();

        let (hook_ps, hook_bob) = (ps.clone(), bob.clone());
        let runs = before_publish(move |run| {
            if run == 1 {
                crate::pins::update(&hook_ps, |pin| {
                    let mut pin = pin.cloned().unwrap();
                    pin.removed.insert(hook_bob.clone(), pin.generation);
                    pin.trusted.remove(&hook_bob);
                    Ok(Some(pin))
                })
                .unwrap();
            }
        });
        eprintln!("ROW R-I5-race:save-removal DECISIVE");
        let err = save_vault(&ps, &mut vault.clone(), &state, &changed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("still lists bob"), "{err}");
        assert_eq!(runs.get(), 1, "the restart was refused before its publish");
        assert_eq!(
            fs::read(&ps).unwrap(),
            before,
            "the vault file is unchanged"
        );
    }

    #[test]
    fn row_r_i5_race_limit() {
        // The trust state changes before every publish: after
        // PUBLISH_ATTEMPTS attempts the save stops and writes nothing.
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, _) = saved_once(dir.path(), &alice);
        let before = fs::read(&ps).unwrap();

        let pin_file = crate::pins::pin_path(&ps).unwrap();
        let runs = before_publish(move |run| {
            // Stop after twenty, so a save that never gives up still ends.
            if run <= 20 {
                let mut bytes = fs::read(&pin_file).unwrap();
                bytes.push(b'\n');
                fs::write(&pin_file, bytes).unwrap();
            }
        });
        eprintln!("ROW R-I5-race:limit DECISIVE");
        let err = save_vault(&ps, &mut vault.clone(), &state, &changed)
            .unwrap_err()
            .to_string();
        let attempts = crate::pins::PUBLISH_ATTEMPTS;
        assert!(err.contains("changed 16 times"), "{err}");
        assert!(err.contains("Running the command again is safe"), "{err}");
        assert!(err.contains("nothing was written"), "{err}");
        assert_eq!(runs.get(), attempts);
        assert_eq!(
            fs::read(&ps).unwrap(),
            before,
            "the vault file is unchanged"
        );
    }

    #[test]
    fn row_r_i5_race_no_hold() {
        // While the save signs, another thread can take the pin lock: no
        // signature, touch or confirmation waits under it.
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, _) = saved_once(dir.path(), &alice);

        let lock_file = crate::pins::pin_path(&ps).unwrap().with_extension("lock");
        let taken = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = taken.clone();
        crate::pins::test_hooks::set(&crate::pins::test_hooks::BEFORE_SIGN, move || {
            let lock_file = lock_file.clone();
            let got = std::thread::spawn(move || {
                let file = fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&lock_file)
                    .unwrap();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                loop {
                    if fs2::FileExt::try_lock_exclusive(&file).is_ok() {
                        let _ = fs2::FileExt::unlock(&file);
                        return true;
                    }
                    if std::time::Instant::now() > deadline {
                        return false;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            })
            .join()
            .unwrap();
            seen.set(Some(got));
        });
        save_vault(&ps, &mut vault.clone(), &state, &changed).unwrap();
        eprintln!("ROW R-I5-race:no-hold DECISIVE");
        assert_eq!(
            taken.get(),
            Some(true),
            "another thread takes the pin lock while the save signs"
        );
    }

    #[test]
    fn row_r_i5_race_vault_changed() {
        // Another program (git checkout) writes the vault file after the save
        // read it: the save stops at once and overwrites nothing.
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, _, changed, _) = saved_once(dir.path(), &alice);
        let first = fs::read(&ps).unwrap();
        let mut second = vault.clone();
        save_vault(&ps, &mut second, &changed, &changed).unwrap();

        let pin_file = crate::pins::pin_path(&ps).unwrap();
        let sidecar = crate::pins::sidecar_path(&pin_file);
        let (pin_before, sidecar_before) =
            (fs::read(&pin_file).unwrap(), fs::read(&sidecar).unwrap());
        let (hook_ps, checkout) = (ps.clone(), first.clone());
        let runs = before_publish(move |_| fs::write(&hook_ps, &checkout).unwrap());
        let mut third = changed.clone();
        third.values.insert("THIRD".into(), secret("value"));
        eprintln!("ROW R-I5-race:vault-changed DECISIVE");
        let err = save_vault(&ps, &mut second.clone(), &changed, &third)
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed on disk"), "{err}");
        assert!(err.contains("Nothing was written"), "{err}");
        assert_eq!(runs.get(), 1, "no restart");
        assert_eq!(
            fs::read(&ps).unwrap(),
            first,
            "the file holds the other program's bytes"
        );
        assert_eq!(
            fs::read(&pin_file).unwrap(),
            pin_before,
            "the pin is unchanged"
        );
        assert_eq!(
            fs::read(&sidecar).unwrap(),
            sidecar_before,
            "the sidecar is unchanged"
        );
    }

    #[test]
    fn row_r_i5_race_head() {
        // HEAD moves (a commit lands) after the save decided: the branch
        // marks it records would be for the wrong commit, so it decides
        // again before it publishes.
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let tmp = tempfile::tempdir().unwrap();
        let repo = crate::testutil::real_path(tmp.path());
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@test.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@test.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q"]);
        let (ps, vault, state, changed, _) = saved_once(&repo, &alice);
        git(&["add", ".murk"]);
        git(&["commit", "-q", "-m", "vault"]);

        let hook_repo = repo.clone();
        let runs = before_publish(move |run| {
            if run == 1 {
                let out = std::process::Command::new("git")
                    .args(["commit", "-q", "--allow-empty", "-m", "next"])
                    .current_dir(&hook_repo)
                    .env("GIT_AUTHOR_NAME", "test")
                    .env("GIT_AUTHOR_EMAIL", "test@test.com")
                    .env("GIT_COMMITTER_NAME", "test")
                    .env("GIT_COMMITTER_EMAIL", "test@test.com")
                    .output()
                    .unwrap();
                assert!(out.status.success());
            }
        });
        save_vault(&ps, &mut vault.clone(), &state, &changed).unwrap();
        eprintln!("ROW R-I5-race:head DECISIVE");
        assert_eq!(runs.get(), 2, "the save decided again after HEAD moved");
    }

    /// A save over a file that still lists a key this machine recorded as
    /// removed is refused where the removal applies, whatever that file's
    /// generation. A save that adds the key itself is allowed.
    #[test]
    fn row_r_i10_h_save() {
        let pin = crate::pins::TrustPin {
            v: crate::pins::PIN_VERSION,
            removed: BTreeMap::from([("age1bob".to_string(), 4)]),
            ..Default::default()
        };
        let mut on_disk = empty_vault();
        on_disk.recipients = vec!["age1alice".into(), "age1bob".into()];
        on_disk.generation = 13;
        let vault = on_disk.clone();
        let dir = tempfile::tempdir().unwrap();
        let vp = dir.path().join(".murk");
        let vp = vp.to_str().unwrap();
        let state = types::Murk::default();
        let refused = refuse_carried_removed_keys(vp, &vault, Some(&on_disk), &state, Some(&pin));
        eprintln!("ROW R-I10-h:save DECISIVE");
        assert!(
            refused.is_err_and(|e| e.to_string().contains("refusing to save")),
            "a save over a file above the removal that lists bob is refused"
        );
        on_disk.recipients.pop();
        assert!(
            refuse_carried_removed_keys(vp, &vault, Some(&on_disk), &state, Some(&pin)).is_ok(),
            "a save that adds bob itself is allowed"
        );
    }

    #[test]
    fn row_r_i5_race_save_tombstone() {
        // Another worktree records grant key G as revoked after the save
        // decided, before it publishes. The save must not publish a vault
        // that keeps G's grant record: it decides again and refuses.
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::remove_var("MURK_NO_SIGNER_PIN");
            std::env::remove_var("MURK_TRUSTED_SIGNERS");
        }
        let (_, grant) = generate_keypair();
        let ps = dir.path().join(".murk").to_str().unwrap().to_string();
        let mut vault = signed_test_vault(&alice, &make_recipient(&alice));
        vault.recipients.push(grant.clone());
        let state = types::Murk {
            values: HashMap::from([("API_KEY".into(), secret("REAL"))]),
            recipients: HashMap::from([(alice.clone(), "alice".to_string())]),
            grants: BTreeMap::from([(
                "bot".to_string(),
                types::GrantEntry {
                    pubkey: grant.clone(),
                    scope: vec!["API_KEY".into()],
                    issued_at: "2026-01-01T00:00:00Z".into(),
                    expires_at: "2999-01-01T00:00:00Z".into(),
                    issuer: alice.clone(),
                    anchors: Vec::new(),
                },
            )]),
            ..Default::default()
        };
        save_vault(&ps, &mut vault, &state, &state).unwrap();
        let mut changed = state.clone();
        changed.values.insert("NEW".into(), secret("value"));
        let before = fs::read(&ps).unwrap();

        let (hook_ps, hook_grant) = (ps.clone(), grant.clone());
        let runs = before_publish(move |run| {
            if run == 1 {
                crate::pins::update(&hook_ps, |pin| {
                    let mut pin = pin.cloned().unwrap();
                    pin.sidecar
                        .revoked_grants_seen
                        .insert(hook_grant.clone(), BTreeSet::from([new_revocation_id()]));
                    Ok(Some(pin))
                })
                .unwrap();
            }
        });
        eprintln!("ROW R-I5-race:save-tombstone DECISIVE");
        let err = save_vault(&ps, &mut vault.clone(), &state, &changed)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("refusing to save") && err.contains("holds a grant for"),
            "{err}"
        );
        assert_eq!(runs.get(), 1, "the restart was refused before its publish");
        assert_eq!(
            fs::read(&ps).unwrap(),
            before,
            "the vault file is unchanged"
        );
    }

    #[test]
    fn a_save_that_decides_again_starts_from_the_vault_as_loaded() {
        // The first attempt loses the race (the pin changed): the second
        // must not build on the first attempt's prepared vault, so the save
        // counter moves by one, not two.
        let (alice_secret, alice) = generate_keypair();
        let _env = murk_key_env(&alice_secret);
        let dir = tempfile::tempdir().unwrap();
        let (ps, vault, state, changed, _) = saved_once(dir.path(), &alice);
        let generation = vault::read(Path::new(&ps)).unwrap().generation;

        let pin_file = crate::pins::pin_path(&ps).unwrap();
        let runs = before_publish(move |run| {
            if run == 1 {
                let mut bytes = fs::read(&pin_file).unwrap();
                bytes.push(b'\n');
                fs::write(&pin_file, bytes).unwrap();
            }
        });
        save_vault(&ps, &mut vault.clone(), &state, &changed).unwrap();
        assert_eq!(runs.get(), 2, "the save decided again");
        assert_eq!(
            vault::read(Path::new(&ps)).unwrap().generation,
            generation + 1
        );
    }

    /// A state whose grant `bot` is for `pubkey`.
    fn granted(alice: &str, pubkey: &str) -> types::Murk {
        types::Murk {
            recipients: HashMap::from([(alice.to_string(), "alice".to_string())]),
            grants: BTreeMap::from([(
                "bot".to_string(),
                types::GrantEntry {
                    pubkey: pubkey.to_string(),
                    scope: vec!["API_KEY".into()],
                    issued_at: "2026-01-01T00:00:00Z".into(),
                    expires_at: "2999-01-01T00:00:00Z".into(),
                    issuer: alice.to_string(),
                    anchors: Vec::new(),
                },
            )]),
            ..Default::default()
        }
    }

    #[test]
    fn a_revoked_grant_gets_a_fresh_random_revocation_id() {
        let (_, alice) = generate_keypair();
        let (_, bot) = generate_keypair();
        let dir = tempfile::tempdir().unwrap();
        let vp = dir.path().join(".murk");
        let vp = vp.to_str().unwrap();
        let original = granted(&alice, &bot);
        let mut current = original.clone();
        current.grants.clear();
        let id = |set: &types::RevokedGrants| -> String {
            let ids = set.get(&bot).expect("the dropped grant is revoked");
            assert_eq!(ids.len(), 1);
            ids.iter().next().unwrap().clone()
        };
        let first = id(&revoked_grants_for_save(vp, &original, &current, None).set);
        let second = id(&revoked_grants_for_save(vp, &original, &current, None).set);
        for id in [&first, &second] {
            assert!(
                id.len() == 32
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{id:?} is 32 lowercase hex characters"
            );
        }
        assert_ne!(first, second, "each revocation has its own id");
    }

    #[test]
    fn a_grant_sighted_before_the_first_commit_is_revoked_once_it_is_gone() {
        // This machine saw the grant live on main before main had a commit
        // (the sighting's commit is ""). A save on main, now at a commit,
        // without the grant record gives the key a revocation id.
        let (_, bot) = generate_keypair();
        let tmp = tempfile::tempdir().unwrap();
        let repo = crate::testutil::real_path(tmp.path());
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@test.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@test.com")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["commit", "-q", "--allow-empty", "-m", "first"]);
        let vp = repo.join(".murk");
        let vp = vp.to_str().unwrap();
        let mut pin = crate::pins::TrustPin {
            v: crate::pins::PIN_VERSION,
            ..Default::default()
        };
        pin.sidecar.grants_live_on.insert(
            bot.clone(),
            BTreeMap::from([("main".to_string(), String::new())]),
        );
        let state = types::Murk::default();
        let revoked = revoked_grants_for_save(vp, &state, &state, Some(&pin));
        assert_eq!(revoked.sighted, BTreeSet::from([bot.clone()]));
        assert!(revoked.set.contains_key(&bot), "the key gets an id");
    }

    #[test]
    fn a_save_that_lists_a_revoked_grant_key_is_refused() {
        // The vault revoked bot's grant (its own record carries the id) but
        // still lists bot as a plain recipient.
        let (_, alice) = generate_keypair();
        let (_, bot) = generate_keypair();
        let dir = tempfile::tempdir().unwrap();
        let vp = dir.path().join(".murk");
        let vp = vp.to_str().unwrap();
        let mut vault = empty_vault();
        vault.recipients = vec![alice.clone(), bot.clone()];
        let mut original = granted(&alice, &bot);
        original.grants.clear();
        original.revoked_grants = BTreeMap::from([(
            bot.clone(),
            BTreeSet::from(["00112233445566778899aabbccddeeff".to_string()]),
        )]);
        let err = refuse_revoked_grants(vp, &vault, &original, &original, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("refusing to save: this vault lists"), "{err}");
        assert!(err.contains("00112233445566778899aabbccddeeff"), "{err}");
        assert!(
            !err.contains("this revision does not record the revocation"),
            "the vault records the revocation itself: {err}"
        );
    }

    #[test]
    fn a_revocation_seen_only_in_another_revision_is_named_as_such() {
        let (_, alice) = generate_keypair();
        let (_, bot) = generate_keypair();
        let dir = tempfile::tempdir().unwrap();
        let vp = dir.path().join(".murk");
        let vp = vp.to_str().unwrap();
        let mut vault = empty_vault();
        vault.recipients = vec![alice.clone(), bot.clone()];
        let state = granted(&alice, &bot);
        let mut pin = crate::pins::TrustPin {
            v: crate::pins::PIN_VERSION,
            ..Default::default()
        };
        pin.sidecar.revoked_grants_seen.insert(
            bot.clone(),
            BTreeSet::from(["ffeeddccbbaa99887766554433221100".to_string()]),
        );
        let err = refuse_revoked_grants(vp, &vault, &state, &state, Some(&pin))
            .unwrap_err()
            .to_string();
        assert!(err.contains("holds a grant for"), "{err}");
        assert!(
            err.contains("this revision does not record the revocation"),
            "{err}"
        );
    }

    // -- pruning grants before a save --

    /// The moment the grant pruning tests treat as now.
    fn june_2026() -> crate::time::UtcTime {
        crate::time::UtcTime::parse("2026-06-01T00:00:00Z").unwrap()
    }

    const EXPIRED: &str = "2026-01-01T00:00:00Z";
    const LIVE: &str = "2999-01-01T00:00:00Z";

    /// A vault, and the state loaded from it, with alice, a bot grant named
    /// `bot` (scoped to `scope`, expiring at `expires_at`) and the group `ops`
    /// holding both. Every key in `keys` has a shared ciphertext, a copy for
    /// the bot and a schema entry in the vault, and a value in the state.
    /// Returns the bot's key too.
    fn grant_world(
        keys: &[&str],
        scope: &[&str],
        expires_at: &str,
    ) -> (types::Vault, types::Murk, String) {
        let (_, alice) = generate_keypair();
        let (_, bot) = generate_keypair();
        let mut vault = empty_vault();
        vault.recipients = vec![alice.clone(), bot.clone()];
        let mut state = types::Murk {
            recipients: HashMap::from([
                (alice.clone(), "alice".to_string()),
                (bot.clone(), "agent:bot".to_string()),
            ]),
            groups: BTreeMap::from([("ops".to_string(), vec![alice.clone(), bot.clone()])]),
            grants: BTreeMap::from([(
                "bot".to_string(),
                types::GrantEntry {
                    pubkey: bot.clone(),
                    scope: scope.iter().map(ToString::to_string).collect(),
                    issued_at: "2025-12-01T00:00:00Z".into(),
                    expires_at: expires_at.into(),
                    issuer: alice,
                    anchors: Vec::new(),
                },
            )]),
            ..Default::default()
        };
        for key in keys {
            vault.secrets.insert(
                (*key).to_string(),
                types::SecretEntry {
                    shared: "stored-shared-ciphertext".into(),
                    private: BTreeMap::from([(bot.clone(), "stored-bot-copy".to_string())]),
                    grouped: BTreeMap::new(),
                },
            );
            vault
                .schema
                .insert((*key).to_string(), types::SchemaEntry::default());
            state.values.insert((*key).to_string(), secret("value"));
        }
        (vault, state, bot)
    }

    /// Whether the vault still holds the bot's private copy of `key`.
    fn bot_copy_kept(vault: &types::Vault, bot: &str, key: &str) -> bool {
        vault.secrets[key].private.contains_key(bot)
    }

    /// A live grant whose keys are all still shared, or still stand because the
    /// writer never read them, needs nothing: no pruned state, no clone, and the
    /// vault is left as it is.
    #[test]
    fn a_grant_that_is_live_and_in_scope_is_left_alone() {
        let (mut vault, state, bot) =
            grant_world(&["API_KEY", "CARRIED"], &["API_KEY", "CARRIED"], LIVE);
        // The writer could not read CARRIED at load (the carry-over case).
        let mut original = state.clone();
        original.values.remove("CARRIED");
        let current = original.clone();
        let stored = vault.secrets.clone();

        let pruned = prune_grants(&mut vault, &original, &current, june_2026()).unwrap();

        assert!(pruned.is_none(), "{pruned:?}");
        assert_eq!(vault.secrets, stored);
        assert!(vault.recipients.contains(&bot));
    }

    /// A key that left the shared tier (deleted, or never had one the writer
    /// could read as shared) leaves the grant's scope and the bot's copy of it is
    /// deleted, while a shared value the writer never could read still stands
    /// and keeps its grant.
    #[test]
    fn a_grant_loses_the_keys_that_left_the_shared_tier() {
        let all = ["KEEP", "CARRIED", "DELETED", "GROUPED"];
        let (mut vault, state, bot) = grant_world(&all, &all, LIVE);
        // GROUPED holds no shared ciphertext at all.
        vault.secrets.get_mut("GROUPED").unwrap().shared.clear();
        // The writer read KEEP and DELETED at load, but not CARRIED.
        let mut original = state.clone();
        original.values.retain(|k, _| k == "KEEP" || k == "DELETED");
        let mut current = original.clone();
        current.values.remove("DELETED");

        let pruned = prune_grants(&mut vault, &original, &current, june_2026())
            .unwrap()
            .expect("two keys left the scope")
            .state;

        assert_eq!(pruned.grants["bot"].scope, ["KEEP", "CARRIED"]);
        assert!(pruned.recipients.contains_key(&bot), "the grant stays");
        for (key, kept) in [
            ("KEEP", true),
            ("CARRIED", true),
            ("DELETED", false),
            ("GROUPED", false),
        ] {
            assert_eq!(bot_copy_kept(&vault, &bot, key), kept, "{key}");
        }
    }

    /// A grant none of whose keys is shared any more is removed with its
    /// recipient entry, group membership and copies, though it has not expired,
    /// and nothing is marked as owed a rotation: it expired nowhere.
    #[test]
    fn a_grant_whose_whole_scope_is_gone_is_removed_with_its_recipient() {
        let (mut vault, state, bot) = grant_world(&["GONE"], &["GONE"], LIVE);
        let original = state.clone();
        let mut current = original.clone();
        current.values.remove("GONE");

        let pruned = prune_grants(&mut vault, &original, &current, june_2026())
            .unwrap()
            .expect("the grant is pruned")
            .state;

        assert!(pruned.grants.is_empty());
        assert!(!pruned.recipients.contains_key(&bot));
        assert!(!vault.recipients.contains(&bot));
        assert!(!pruned.groups["ops"].contains(&bot));
        assert!(!bot_copy_kept(&vault, &bot, "GONE"));
        assert_eq!(vault.schema["GONE"].revoked_at, None);
    }

    /// An expired grant is removed even though everything it was scoped to is
    /// still shared. Keys this save leaves unchanged are owed a rotation, since
    /// the agent could read them; one rotated in this very save is not.
    #[test]
    fn an_expired_grant_is_removed_and_only_unchanged_keys_owe_a_rotation() {
        let (mut vault, state, bot) =
            grant_world(&["SAME", "ROTATED"], &["SAME", "ROTATED"], EXPIRED);
        let original = state.clone();
        let mut current = original.clone();
        current.values.insert("ROTATED".into(), secret("new value"));

        let pruned = prune_grants(&mut vault, &original, &current, june_2026())
            .unwrap()
            .expect("the grant expired")
            .state;

        assert!(pruned.grants.is_empty());
        assert!(!pruned.recipients.contains_key(&bot));
        assert!(!vault.recipients.contains(&bot));
        assert!(!pruned.groups["ops"].contains(&bot));
        assert_eq!(
            vault.schema["SAME"].revoked_at.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
        assert_eq!(vault.schema["ROTATED"].revoked_at, None);
    }

    /// A grant a save earlier in the same command already revoked (the vault
    /// no longer lists its key) is still cleaned out of the state this save
    /// writes: the name map, the groups, and the vault's scoped copies.
    #[test]
    fn an_expired_grant_already_revoked_from_the_vault_is_cleared_from_the_state() {
        let (mut vault, state, bot) = grant_world(&["API_KEY"], &["API_KEY"], EXPIRED);
        vault.recipients.retain(|pk| pk != &bot);

        let pruned = prune_grants(&mut vault, &state, &state, june_2026())
            .unwrap()
            .expect("the grant expired")
            .state;

        assert!(pruned.grants.is_empty());
        assert!(!pruned.recipients.contains_key(&bot));
        assert_eq!(pruned.recipients.len(), 1, "alice stays");
        assert_eq!(pruned.groups["ops"].len(), 1, "{:?}", pruned.groups);
        assert!(!pruned.groups["ops"].contains(&bot));
        assert!(!bot_copy_kept(&vault, &bot, "API_KEY"));
    }

    /// `grant_world` with an agent policy allowing `allow`, and `tagged` keys
    /// carrying the tag `keep`.
    fn policy_world(
        scope: &[&str],
        allow: &[&str],
        tagged: &[&str],
    ) -> (types::Vault, types::Murk, String) {
        let (mut vault, state, bot) = grant_world(scope, scope, LIVE);
        vault.policy = Some(types::Policy {
            agent_allow_tags: allow.iter().map(ToString::to_string).collect(),
        });
        for key in tagged {
            vault.schema.get_mut(*key).unwrap().tags = vec!["keep".into()];
        }
        (vault, state, bot)
    }

    /// A key the policy shuts out leaves the grant's scope with its copy, the
    /// rest of the grant stays, the unchanged key owes a rotation, and the cut
    /// is reported by name.
    #[test]
    fn a_key_the_policy_shuts_out_leaves_the_grant_and_owes_a_rotation() {
        let (mut vault, state, bot) = policy_world(&["A", "B"], &["keep"], &["B"]);

        let pruned = prune_grants(&mut vault, &state, &state, june_2026())
            .unwrap()
            .expect("the policy cuts A");

        assert_eq!(pruned.state.grants["bot"].scope, ["B"]);
        assert!(
            pruned.state.recipients.contains_key(&bot),
            "the grant stays"
        );
        assert!(!bot_copy_kept(&vault, &bot, "A"));
        assert!(bot_copy_kept(&vault, &bot, "B"));
        assert_eq!(
            vault.schema["A"].revoked_at.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
        assert_eq!(vault.schema["B"].revoked_at, None);
        assert_eq!(
            policy_cut_lines(&pruned.cut, ".murk"),
            [
                "◆ grant bot lost A: the agent policy does not allow it",
                "  it could read A — rotate them to close it fully (`murk rotate --list` tracks them)",
                "  fixing the policy does not give a lost key back: renew the grant with `murk agent grant --name=bot --only B --only A --ttl 365d --renew --vault=.murk`; the agent then needs the new key file",
            ]
        );
    }

    /// A key rotated in the save that cuts it owes nothing: the agent never
    /// gets the new value.
    #[test]
    fn a_key_rotated_in_the_cutting_save_owes_no_rotation() {
        let (mut vault, state, bot) = policy_world(&["A", "B"], &["keep"], &["B"]);
        let mut current = state.clone();
        current.values.insert("A".into(), secret("new value"));

        let pruned = prune_grants(&mut vault, &state, &current, june_2026())
            .unwrap()
            .expect("the policy cuts A");

        assert_eq!(pruned.state.grants["bot"].scope, ["B"]);
        assert!(!bot_copy_kept(&vault, &bot, "A"));
        assert_eq!(vault.schema["A"].revoked_at, None);
        assert_eq!(
            policy_cut_lines(&pruned.cut, ".murk"),
            [
                "◆ grant bot lost A: the agent policy does not allow it",
                "  fixing the policy does not give a lost key back: renew the grant with `murk agent grant --name=bot --only B --only A --ttl 365d --renew --vault=.murk`; the agent then needs the new key file",
            ]
        );
    }

    /// A grant the policy shuts out of every key is removed with its
    /// recipient entry, and the report says so.
    #[test]
    fn a_grant_the_policy_shuts_out_entirely_is_removed() {
        let (mut vault, state, bot) = policy_world(&["A", "B"], &[], &[]);

        let pruned = prune_grants(&mut vault, &state, &state, june_2026())
            .unwrap()
            .expect("the policy cuts every key");

        assert!(pruned.state.grants.is_empty());
        assert!(!pruned.state.recipients.contains_key(&bot));
        assert!(!vault.recipients.contains(&bot));
        assert!(!bot_copy_kept(&vault, &bot, "A"));
        assert_eq!(
            policy_cut_lines(&pruned.cut, ".murk"),
            [
                "◆ grant bot lost A, B: the agent policy does not allow them, so the grant is removed",
                "  it could read A, B — rotate them to close it fully (`murk rotate --list` tracks them)",
                "  fixing the policy does not give a lost key back: issue a new grant with `murk agent init --name=bot --only A --only B --ttl 365d --vault=.murk`; the agent then needs the new key file",
            ]
        );
    }

    /// Keys the policy allows stay: nothing is pruned, marked or reported.
    #[test]
    fn keys_the_policy_allows_stay_in_the_grant() {
        let (mut vault, state, _) = policy_world(&["A", "B"], &["keep", "x"], &["A", "B"]);
        let (secrets, schema) = (vault.secrets.clone(), vault.schema.clone());

        let pruned = prune_grants(&mut vault, &state, &state, june_2026()).unwrap();

        assert!(pruned.is_none(), "{pruned:?}");
        assert_eq!(vault.secrets, secrets);
        assert_eq!(vault.schema, schema);
    }

    /// A grant minted in this very save over a key the policy forbids never
    /// held the value: it loses the key, its staged copy is dropped, and
    /// nothing owes a rotation.
    #[test]
    fn a_grant_minted_in_the_save_over_a_forbidden_key_owes_nothing() {
        let (mut vault, mut current, bot) = policy_world(&["A", "B"], &["keep"], &["B"]);
        let mut original = current.clone();
        original.grants.clear();
        for key in ["A", "B"] {
            vault.secrets.get_mut(key).unwrap().private.clear();
            current
                .private
                .entry(key.to_string())
                .or_default()
                .insert(bot.clone(), secret("value"));
        }

        let pruned = prune_grants(&mut vault, &original, &current, june_2026())
            .unwrap()
            .expect("the policy cuts A");

        assert_eq!(pruned.state.grants["bot"].scope, ["B"]);
        assert!(!pruned.state.private["A"].contains_key(&bot));
        assert!(pruned.state.private["B"].contains_key(&bot));
        assert_eq!(vault.schema["A"].revoked_at, None);
        assert_eq!(pruned.cut[0].owed, Vec::<String>::new());
    }

    /// A writer who cannot read a shared key still cuts it when the policy
    /// forbids it (policy and tags are plaintext), and it owes a rotation.
    #[test]
    fn a_writer_who_cannot_read_a_key_still_cuts_it() {
        let (mut vault, state, bot) = policy_world(&["A", "B"], &["keep"], &["B"]);
        let mut original = state.clone();
        original.values.remove("A");
        let current = original.clone();

        let pruned = prune_grants(&mut vault, &original, &current, june_2026())
            .unwrap()
            .expect("the policy cuts A");

        assert_eq!(pruned.state.grants["bot"].scope, ["B"]);
        assert!(!bot_copy_kept(&vault, &bot, "A"));
        assert_eq!(
            vault.schema["A"].revoked_at.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
    }

    /// A copy the grant holds of a key outside its scope (an older murk or a
    /// hand edit can leave one) is cut when the policy forbids the key, though
    /// every key of the scope is allowed: the copy goes, the key owes a
    /// rotation and is reported, and the grant keeps its allowed key.
    #[test]
    fn row_r_ap_copy_scope() {
        let (mut vault, state, bot) = grant_world(&["A", "B"], &["B"], LIVE);
        vault.policy = Some(types::Policy {
            agent_allow_tags: vec!["keep".into()],
        });
        vault.schema.get_mut("B").unwrap().tags = vec!["keep".into()];

        let pruned = prune_grants(&mut vault, &state, &state, june_2026()).unwrap();
        eprintln!("ROW R-AP-copy:scope DECISIVE");
        let pruned = pruned.expect("the policy cuts the copy of A");
        assert_eq!(pruned.state.grants["bot"].scope, ["B"]);
        assert!(!bot_copy_kept(&vault, &bot, "A"));
        assert!(bot_copy_kept(&vault, &bot, "B"));
        assert_eq!(
            vault.schema["A"].revoked_at.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
        assert_eq!(pruned.cut[0].keys, ["A"]);
        assert!(!pruned.cut[0].removed);
        assert!(pruned.cut[0].way_back.is_none(), "A was outside the scope");
    }

    /// A copy filed under another spelling of the grant key (an uppercase age
    /// key, an SSH key with a comment) is cut like the canonical one, and the
    /// copies of everyone else stay.
    #[test]
    fn row_r_ap_copy_spelling() {
        let ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBotGrantKeyForTheSpellingTest";
        for (grant_key, stored) in [
            (None, None),
            (Some(ssh.to_string()), Some(format!("{ssh} bot@laptop"))),
        ] {
            let (mut vault, mut state, age_bot) = policy_world(&["A", "B"], &["keep"], &["B"]);
            let bot = grant_key.unwrap_or_else(|| age_bot.clone());
            let stored = stored.unwrap_or_else(|| age_bot.to_uppercase());
            if bot != age_bot {
                state.grants.get_mut("bot").unwrap().pubkey = bot.clone();
                vault.recipients.push(bot.clone());
            }
            for key in ["A", "B"] {
                let private = &mut vault.secrets.get_mut(key).unwrap().private;
                private.remove(&age_bot);
                private.insert(stored.clone(), "stored-bot-copy".into());
                private.insert("age1someoneelse".into(), "their-override".into());
            }

            let pruned = prune_grants(&mut vault, &state, &state, june_2026()).unwrap();
            eprintln!("ROW R-AP-copy:spelling DECISIVE");
            let pruned = pruned.expect("the policy cuts A");
            assert_eq!(pruned.state.grants["bot"].scope, ["B"], "{stored}");
            assert!(
                !vault.secrets["A"]
                    .private
                    .keys()
                    .any(|pk| crate::recipients::same_recipient(pk, &bot)),
                "{stored}: {:?}",
                vault.secrets["A"].private
            );
            assert!(vault.secrets["A"].private.contains_key("age1someoneelse"));
            assert!(vault.secrets["B"].private.contains_key(&stored), "{stored}");
        }
    }

    /// A forbidden copy of a key that now holds only a group value may still
    /// be the live value: it is reported and owed a rotation (`murk rotate`
    /// settles a group value too), and the way back leaves it out, since a
    /// grant can only be given a shared value.
    #[test]
    fn a_forbidden_copy_of_a_group_only_key_is_reported_and_owed() {
        let (mut vault, mut state, bot) = policy_world(&["A", "B"], &["keep"], &["B"]);
        state.values.remove("A");
        vault.secrets.get_mut("A").unwrap().shared.clear();
        state.grouped.insert(
            "A".into(),
            HashMap::from([("ops".to_string(), secret("group value"))]),
        );

        let pruned = prune_grants(&mut vault, &state, &state, june_2026())
            .unwrap()
            .expect("the policy cuts A");

        assert!(!bot_copy_kept(&vault, &bot, "A"));
        assert_eq!(pruned.cut[0].keys, ["A"]);
        assert_eq!(pruned.cut[0].owed, ["A"]);
        assert_eq!(
            vault.schema["A"].revoked_at.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
        assert!(pruned.cut[0].way_back.is_none(), "{:?}", pruned.cut[0]);
    }

    /// A forbidden copy of a key that holds only a group value the writer
    /// cannot read is reported too: that value stands after the save.
    #[test]
    fn a_forbidden_copy_of_a_key_with_an_unread_group_value_is_reported() {
        let (mut vault, mut state, bot) = policy_world(&["A", "B"], &["keep"], &["B"]);
        state.values.remove("A");
        let a = vault.secrets.get_mut("A").unwrap();
        a.shared.clear();
        a.grouped
            .insert("ops".into(), "stored-ops-ciphertext".into());

        let pruned = prune_grants(&mut vault, &state, &state, june_2026())
            .unwrap()
            .expect("the policy cuts A");

        assert!(!bot_copy_kept(&vault, &bot, "A"));
        assert_eq!(pruned.cut[0].keys, ["A"]);
        assert!(pruned.cut[0].way_back.is_none(), "{:?}", pruned.cut[0]);
    }

    // -- the rotation debt over every mix of values --

    /// A's shared value at load.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum SharedAtLoad {
        Absent,
        V1,
        /// One the writer cannot read.
        Unread,
    }

    /// A's group values at load.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum GroupsAtLoad {
        None,
        /// `ops` holds a value of its own.
        Own,
        /// `ops` holds the same value as the shared one.
        SameAsShared,
        /// A group the writer cannot read.
        Unread,
        /// `ops` and `dev`, each with a value of its own.
        Two,
    }

    /// A's shared value after the save.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum SharedAfter {
        Absent,
        Unchanged,
        New,
        EqualToOldGroup,
    }

    /// A's readable group values after the save.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum GroupsAfter {
        Gone,
        Unchanged,
        New,
        EqualToOldShared,
        /// Of two groups, `ops` unchanged and `dev` new.
        OneOfTwoNew,
        /// Of two groups, `ops` new and `dev` takes the old `ops` value: a
        /// value that moves from one group to another.
        MovedToOtherGroup,
    }

    /// How the grant held A.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Held {
        ScopeWithCopy,
        ScopeWithoutCopy,
        CopyOutsideScope,
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Mode {
        Cut,
        Expired,
    }

    #[derive(Clone, Copy, Debug)]
    struct Mix {
        shared_at_load: SharedAtLoad,
        groups_at_load: GroupsAtLoad,
        shared_after: SharedAfter,
        groups_after: GroupsAfter,
        held: Held,
        mode: Mode,
    }

    /// A value in the oracle: a plaintext the writer reads, or one it cannot
    /// read (named by where it lives).
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Val {
        Plain(&'static str),
        Unread(&'static str),
    }

    /// A's values: shared at load, groups at load, shared after, groups
    /// after. A value the writer cannot read is in the "after" sets only while
    /// the save carries it over.
    type Values = (Option<Val>, Vec<Val>, Option<Val>, Vec<Val>);

    impl Mix {
        /// A's values for this mix, or `None` for a mix that cannot exist.
        fn values(self) -> Option<Values> {
            use GroupsAfter as GA;
            use GroupsAtLoad as GL;
            use SharedAfter as SA;
            use SharedAtLoad as SL;
            let shared_at_load = match self.shared_at_load {
                SL::Absent => None,
                SL::V1 => Some(Val::Plain("v1")),
                SL::Unread => Some(Val::Unread("shared")),
            };
            let groups_at_load: Vec<Val> = match self.groups_at_load {
                GL::None => vec![],
                GL::Own => vec![Val::Plain("g1")],
                // Only a readable shared value can be matched.
                GL::SameAsShared if self.shared_at_load != SL::V1 => return None,
                GL::SameAsShared => vec![Val::Plain("v1")],
                GL::Unread => vec![Val::Unread("group")],
                GL::Two => vec![Val::Plain("g1"), Val::Plain("g2")],
            };
            let old_group = groups_at_load.iter().find_map(|v| match v {
                Val::Plain(g) if *g != "v1" => Some(*g),
                _ => None,
            });
            let shared_after = match (self.shared_after, self.shared_at_load) {
                // Only removing the whole key drops a value nobody here
                // reads, and an absent value cannot stay unchanged.
                (SA::Absent, SL::Unread) | (SA::Unchanged, SL::Absent) => return None,
                (SA::Absent, _) => None,
                (SA::Unchanged, _) => shared_at_load,
                (SA::New, _) => Some(Val::Plain("new shared")),
                (SA::EqualToOldGroup, _) => Some(Val::Plain(old_group?)),
            };
            let groups_after: Vec<Val> = match (self.groups_after, self.groups_at_load) {
                // A group the writer cannot read stays as it is (adding
                // another group beside it is a dimension left out). With no
                // group at load, Unchanged is the same as Gone. The two-group
                // moves need two groups.
                (GA::Unchanged, GL::Unread | GL::Own | GL::SameAsShared | GL::Two) => {
                    groups_at_load.clone()
                }
                (_, GL::Unread)
                | (GA::Unchanged, GL::None)
                | (
                    GA::OneOfTwoNew | GA::MovedToOtherGroup,
                    GL::None | GL::Own | GL::SameAsShared,
                ) => {
                    return None;
                }
                (GA::OneOfTwoNew, GL::Two) => vec![Val::Plain("g1"), Val::Plain("new dev")],
                (GA::MovedToOtherGroup, GL::Two) => vec![Val::Plain("new ops"), Val::Plain("g1")],
                (GA::Gone, _) => vec![],
                (GA::New, GL::Two) => vec![Val::Plain("new ops"), Val::Plain("new dev")],
                (GA::New, _) => vec![Val::Plain("new ops")],
                (GA::EqualToOldShared, _) if self.shared_at_load != SL::V1 => return None,
                (GA::EqualToOldShared, _) => vec![Val::Plain("v1")],
            };
            Some((shared_at_load, groups_at_load, shared_after, groups_after))
        }
    }

    /// What the save should do about A, from the rule alone, on the values:
    /// `None` when it does not judge A (no cut of A, or an expired grant that
    /// did not keep it), else whether A owes a rotation.
    ///
    /// The save cuts A when a value is left in the key and the grant held a
    /// copy of it, or had it in its scope with a shared value still there. An
    /// expired grant is judged on the keys of its scope that still hold a
    /// shared value.
    ///
    /// The grant could have known the shared value, if A was in its scope and
    /// held one at load; else every value A held at load. A known value
    /// stands when the same value is in A after the save, in any tier; one
    /// nobody here can read stands only while it is carried over. A owes a
    /// rotation when a known value stands, when it was in the scope, its
    /// shared value goes and a value it held in a group stands, or when it
    /// held no value at all at load. So, on purpose, not owed: a key in the
    /// scope whose shared `v1` goes while a new, unrelated group value comes
    /// (`v1` is gone from every tier), and a copy outside the scope whose only
    /// value at load was an unread shared one that the save overwrites.
    fn debt_oracle(m: Mix, (sl, gl, sa, ga): &Values) -> Option<bool> {
        let in_scope = m.held != Held::CopyOutsideScope;
        let copy = m.held != Held::ScopeWithoutCopy;
        let judged = match m.mode {
            Mode::Cut => (sa.is_some() || !ga.is_empty()) && (copy || (in_scope && sa.is_some())),
            Mode::Expired => in_scope && sa.is_some(),
        };
        if !judged {
            return None;
        }
        let after: Vec<Val> = sa.iter().chain(ga).copied().collect();
        let stands = |v: &Val| after.contains(v);
        if in_scope && sl.is_some() {
            return Some(
                sl.as_ref().is_some_and(stands) || (sa.is_none() && gl.iter().any(stands)),
            );
        }
        let known: Vec<Val> = sl.iter().chain(gl).copied().collect();
        Some(known.is_empty() || known.iter().any(stands))
    }

    /// Build the vault and the two states for `m`, run the save, and return
    /// whether it reported a cut of A and whether A owes a rotation.
    fn debt_run(m: Mix, (sl, gl, sa, ga): &Values) -> (bool, bool) {
        let (mut vault, mut original, bot) = match m.mode {
            Mode::Cut => policy_world(&["A", "B"], &["keep"], &["B"]),
            Mode::Expired => grant_world(&["A", "B"], &["A", "B"], EXPIRED),
        };
        if m.held == Held::CopyOutsideScope {
            original.grants.get_mut("bot").unwrap().scope = vec!["B".into()];
        }
        let entry = vault.secrets.get_mut("A").unwrap();
        if m.held == Held::ScopeWithoutCopy {
            entry.private.remove(&bot);
        }
        original.values.remove("A");
        match sl {
            Some(Val::Plain(v)) => {
                original.values.insert("A".into(), secret(v));
            }
            Some(Val::Unread(_)) => {}
            None => entry.shared.clear(),
        }
        if gl.contains(&Val::Unread("group")) {
            entry
                .grouped
                .insert("ops".into(), "stored-unread-group".into());
        }
        let groups = |vals: &[Val]| -> HashMap<String, zeroize::Zeroizing<String>> {
            ["ops", "dev"]
                .iter()
                .zip(vals)
                .filter_map(|(n, v)| match v {
                    Val::Plain(p) => Some(((*n).to_string(), secret(p))),
                    Val::Unread(_) => None,
                })
                .collect()
        };
        original.grouped.insert("A".into(), groups(gl));
        let mut current = original.clone();
        current.values.remove("A");
        if let Some(Val::Plain(v)) = sa {
            current.values.insert("A".into(), secret(v));
        }
        current.grouped.insert("A".into(), groups(ga));

        let pruned = prune_grants(&mut vault, &original, &current, june_2026()).unwrap();
        let owed = vault.schema["A"].revoked_at.is_some();
        let cut = pruned
            .iter()
            .flat_map(|p| &p.cut)
            .find(|c| c.keys.iter().any(|k| k == "A"));
        if let Some(cut) = cut {
            assert_eq!(cut.owed.iter().any(|k| k == "A"), owed, "{m:?}");
        }
        (cut.is_some(), owed)
    }

    /// Every mix the debt rule covers, possible or not (see [`Mix::values`]).
    fn every_mix() -> Vec<Mix> {
        use GroupsAfter as GA;
        use GroupsAtLoad as GL;
        use SharedAfter as SA;
        use SharedAtLoad as SL;
        let mut mixes = Vec::new();
        for mode in [Mode::Cut, Mode::Expired] {
            for held in [
                Held::ScopeWithCopy,
                Held::ScopeWithoutCopy,
                Held::CopyOutsideScope,
            ] {
                for shared_at_load in [SL::Absent, SL::V1, SL::Unread] {
                    for groups_at_load in [GL::None, GL::Own, GL::SameAsShared, GL::Unread, GL::Two]
                    {
                        for shared_after in
                            [SA::Absent, SA::Unchanged, SA::New, SA::EqualToOldGroup]
                        {
                            for groups_after in [
                                GA::Gone,
                                GA::Unchanged,
                                GA::New,
                                GA::EqualToOldShared,
                                GA::OneOfTwoNew,
                                GA::MovedToOtherGroup,
                            ] {
                                mixes.push(Mix {
                                    shared_at_load,
                                    groups_at_load,
                                    shared_after,
                                    groups_after,
                                    held,
                                    mode,
                                });
                            }
                        }
                    }
                }
            }
        }
        mixes
    }

    /// The rotation debt over every mix of values a key can have at load and
    /// after the save, for each way a grant can hold it, for a cut and for an
    /// expired grant, against [`debt_oracle`]. A mix the save does not judge
    /// must leave no report and no debt.
    ///
    /// Left out as impossible (see [`Mix::values`]): a group equal to the
    /// shared value, or a group taking the old shared value, when no readable
    /// shared value existed; a shared value taking the old group value when no
    /// readable group existed; an unchanged shared value that was absent;
    /// dropping or changing a value the writer cannot read (only removing the
    /// whole key could); the two-group transitions without two groups.
    #[test]
    fn the_rotation_debt_over_every_mix() {
        let (mut judged, mut not_judged, mut wrong) = (0, 0, Vec::new());
        for m in every_mix() {
            let Some(values) = m.values() else { continue };
            let (cut, owed) = debt_run(m, &values);
            if let Some(want) = debt_oracle(m, &values) {
                judged += 1;
                if owed != want || (m.mode == Mode::Cut && !cut) {
                    wrong.push(format!("{m:?}: cut {cut}, owed {owed}, want owed {want}"));
                }
            } else {
                not_judged += 1;
                if owed || cut {
                    wrong.push(format!("{m:?}: cut {cut}, owed {owed}, want neither"));
                }
            }
        }
        assert!(
            judged > 400 && not_judged > 50,
            "{judged} judged, {not_judged} not"
        );
        assert!(
            wrong.is_empty(),
            "{} of {} mixes:\n{}",
            wrong.len(),
            judged + not_judged,
            wrong.join("\n")
        );
    }

    /// A grant that expires in the save that cuts it is removed, so its way
    /// back mints it again rather than renewing it, with the keys it had.
    #[test]
    fn an_expired_grant_the_policy_cuts_is_minted_again() {
        let (mut vault, mut state, _) = policy_world(&["A", "B"], &["keep"], &["B"]);
        state.grants.get_mut("bot").unwrap().expires_at = EXPIRED.into();

        let pruned = prune_grants(&mut vault, &state, &state, june_2026())
            .unwrap()
            .expect("the grant expired and the policy cuts A");

        assert!(pruned.state.grants.is_empty());
        assert_eq!(
            policy_cut_lines(&pruned.cut, ".murk")[0],
            "◆ grant bot lost A: the agent policy does not allow it; the grant is past its time limit, so it is removed"
        );
        let way = pruned.cut[0].way_back.as_ref().unwrap();
        assert!(!way.renew);
        assert_eq!(way.only, ["B", "A"]);
        assert_eq!(
            policy_cut_lines(&pruned.cut, "team vault.murk")
                .last()
                .unwrap(),
            "  fixing the policy does not give a lost key back: issue a new grant with `murk agent init --name=bot --only B --only A --ttl 31d --vault='team vault.murk'`; the agent then needs the new key file"
        );
    }

    /// A save that removes a key deletes a grant's forbidden leftover copy of
    /// it without reporting a cut (`murk rm` must not say a grant lost it).
    #[test]
    fn a_removed_key_with_a_forbidden_leftover_copy_is_not_reported() {
        let (mut vault, state, bot) = grant_world(&["A", "B"], &["B"], LIVE);
        vault.policy = Some(types::Policy {
            agent_allow_tags: vec!["keep".into()],
        });
        vault.schema.get_mut("B").unwrap().tags = vec!["keep".into()];
        let mut current = state.clone();
        current.values.remove("A");

        let pruned = prune_grants(&mut vault, &state, &current, june_2026())
            .unwrap()
            .expect("the leftover copy goes");

        assert_eq!(pruned.state.grants["bot"].scope, ["B"]);
        assert!(!bot_copy_kept(&vault, &bot, "A"));
        assert!(pruned.cut.is_empty(), "{:?}", pruned.cut);
        assert_eq!(vault.schema["A"].revoked_at, None);
    }

    /// A key owed a rotation that has no schema entry (the parser accepts
    /// one) gets an entry, so `rotate --list` shows the debt.
    #[test]
    fn a_cut_key_with_no_schema_entry_gets_one_for_its_debt() {
        let (mut vault, state, _) = policy_world(&["A", "B"], &["keep"], &["B"]);
        vault.schema.remove("A");

        prune_grants(&mut vault, &state, &state, june_2026())
            .unwrap()
            .expect("the policy cuts A");

        assert_eq!(
            vault.schema["A"].revoked_at.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
    }

    // -- recipient spellings --

    /// A header listing one key in two spellings (as murk ≤ 0.13 could write)
    /// comes out of a save listing it once, canonically spelled.
    #[test]
    fn a_save_writes_each_recipient_once_in_its_canonical_spelling() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let (sk, pubkey) = generate_keypair();
        unsafe { std::env::set_var("MURK_KEY", &sk) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");

        let mut vault = signed_test_vault(&pubkey.to_ascii_uppercase(), &make_recipient(&pubkey));
        vault.recipients.push(pubkey.clone());
        let state = types::Murk {
            values: HashMap::from([("API_KEY".into(), secret("REAL"))]),
            recipients: HashMap::from([(pubkey.clone(), "alice".to_string())]),
            ..Default::default()
        };
        let saved = save_vault(path.to_str().unwrap(), &mut vault, &state, &state);
        unsafe { std::env::remove_var("MURK_KEY") };

        saved.unwrap();
        assert_eq!(vault.recipients, std::slice::from_ref(&pubkey));
        assert_eq!(
            vault::read(&path).unwrap().recipients,
            std::slice::from_ref(&pubkey)
        );
    }

    /// Several spellings of one key collapse to one entry, spelled canonically.
    /// The entry already spelled canonically wins, and otherwise the first.
    #[test]
    fn canonical_keys_prefers_the_canonical_spelling_then_the_first() {
        let canonical = SSH_ED25519_PK.to_string();
        let laptop = format!("{SSH_ED25519_PK} laptop");
        let desktop = format!("{SSH_ED25519_PK} desktop");
        let (_, other) = generate_keypair();
        let entries = |pairs: &[(&String, u8)]| -> Vec<(String, u8)> {
            let mut all: Vec<(String, u8)> =
                pairs.iter().map(|(k, v)| ((*k).clone(), *v)).collect();
            all.push((other.clone(), 9));
            canonical_keys(all)
        };
        let expect = |value: u8| {
            let mut want = vec![(canonical.clone(), value), (other.clone(), 9)];
            want.sort();
            want
        };

        assert_eq!(entries(&[(&canonical, 1), (&laptop, 2)]), expect(1));
        assert_eq!(entries(&[(&laptop, 1), (&canonical, 2)]), expect(2));
        assert_eq!(entries(&[(&laptop, 1), (&desktop, 2)]), expect(1));
        assert_eq!(entries(&[(&desktop, 1), (&laptop, 2)]), expect(1));
    }

    // -- unsafe recipients --

    /// A low-order key listed as an agent grant is never a meta or shared
    /// recipient, and an unchanged grant keeps its stored record, so nothing in
    /// the save would encrypt to it. The save still refuses, writing nothing.
    #[test]
    fn an_unchanged_save_still_refuses_a_low_order_grant_key() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let (sk, alice) = generate_keypair();
        unsafe { std::env::set_var("MURK_KEY", &sk) };
        unsafe { std::env::remove_var("MURK_KEY_FILE") };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.murk");

        for weak in crate::testutil::LOW_ORDER_AGE_RECIPIENTS {
            let mut vault = signed_test_vault(&alice, &make_recipient(&alice));
            vault.recipients.push(weak.to_string());
            vault
                .agents
                .insert(weak.to_string(), "stored-agent-record".into());
            let state = types::Murk {
                values: HashMap::from([("API_KEY".into(), secret("REAL"))]),
                recipients: HashMap::from([(alice.clone(), "alice".to_string())]),
                grants: BTreeMap::from([(
                    "bot".to_string(),
                    types::GrantEntry {
                        pubkey: weak.to_string(),
                        scope: vec!["API_KEY".into()],
                        issued_at: "2026-01-01T00:00:00Z".into(),
                        expires_at: LIVE.into(),
                        issuer: alice.clone(),
                        anchors: Vec::new(),
                    },
                )]),
                ..Default::default()
            };
            let before = vault.meta.clone();

            let err = save_vault(path.to_str().unwrap(), &mut vault, &state, &state);

            let err = err.expect_err(weak).to_string();
            assert!(
                err.contains("unsafe") && err.contains(weak) && err.contains("revoke it first"),
                "{weak}: {err}"
            );
            assert!(!path.exists() && vault.meta == before, "{weak}");
        }
        unsafe { std::env::remove_var("MURK_KEY") };
    }

    // -- values the writer cannot read --

    /// Adding a recipient to the shared tier is refused while the writer cannot
    /// read a shared value, since it could not encrypt it to the new recipient,
    /// but deleting that value in the same save is deliberate and allowed.
    #[test]
    fn a_new_shared_recipient_is_refused_only_for_unreadable_values_left_in_place() {
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let (_, dave) = generate_keypair();

        let attempt = |name: &str, delete: bool| {
            let (path, alice_sk, _, _) = vault_with_foreign_group(name);
            let ps = path.to_str().unwrap().to_string();
            unsafe { std::env::set_var("MURK_KEY", &alice_sk) };
            let (mut vault, mut original, _) = load_vault(&ps).unwrap();
            // The writer reads SHARED at load, or (as an agent grant) does not.
            if !delete {
                original.values.remove("SHARED");
                original.loaded_by = None;
            }
            let mut current = original.clone();
            current.values.remove("SHARED");
            vault.recipients.push(dave.clone());
            current.recipients.insert(dave.clone(), "dave".to_string());
            let on_disk = fs::read(&path).unwrap();
            let result = save_vault(&ps, &mut vault, &original, &current);
            unsafe { std::env::remove_var("MURK_KEY") };
            let unchanged = fs::read(&path).unwrap() == on_disk;
            fs::remove_dir_all(path.parent().unwrap()).unwrap();
            (result, unchanged)
        };

        let (kept, unchanged) = attempt("murk_test_shared_gained_unreadable", false);
        let err = kept.unwrap_err().to_string();
        assert!(err.contains("SHARED (shared)"), "{err}");
        assert!(unchanged, "a refused save writes nothing");

        let (deleted, unchanged) = attempt("murk_test_shared_gained_deleted", true);
        deleted.unwrap();
        assert!(!unchanged, "the deleting save is written");
    }
}
