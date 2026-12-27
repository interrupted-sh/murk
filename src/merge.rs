// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Three-way merge driver for `.murk` vault files.
//!
//! Operates at the Vault struct level: recipients as a set, schema and secrets
//! as key-level maps. Ciphertext equality against the base determines whether
//! a side modified a value (murk preserves ciphertext for unchanged values).

use std::collections::{BTreeMap, BTreeSet};

use crate::types::{Meta, Policy, SecretEntry, Vault};

/// A single conflict discovered during merge.
#[derive(Debug)]
pub struct MergeConflict {
    pub field: String,
    pub reason: String,
}

impl MergeConflict {
    /// Whether this conflict refuses the merge outright, so the driver writes
    /// nothing and git keeps ours as the working file, byte for byte: an
    /// input failed its authenticity check (the common ancestor, ours or
    /// theirs), the sides are different vaults, the pin cannot be read, the
    /// merged counter would pass the limit, a side is a murk 0.13 file this
    /// machine has not accepted (see [`crate::trust::pre_upgrade_read_only`]),
    /// or this machine would refuse the signed result (`first_write` when
    /// the reason is that it has not confirmed its own signing key).
    pub fn writes_nothing(&self) -> bool {
        matches!(
            self.field.as_str(),
            "base"
                | "ours"
                | "theirs"
                | "vault_id"
                | "pin"
                | "generation"
                | "pre_upgrade"
                | "result"
                | "first_write"
        )
    }
}

/// Result of a three-way vault merge.
#[derive(Debug)]
pub struct MergeResult {
    pub vault: Vault,
    pub conflicts: Vec<MergeConflict>,
    /// Secrets both sides kept from the ancestor while both re-encrypted for a
    /// recipient change. Every ciphertext then differs from the ancestor, so
    /// only their plaintext shows which side changed the value. The merged
    /// vault holds ours' entry for each until [`resolve_rekeyed`] decides it;
    /// any key left here is a conflict.
    pub rekeyed: BTreeSet<String>,
    /// What a keyed merge dropped of the move to post-quantum keys under
    /// way (SPEC.md, Moving a 3.x vault to 4.0, M4, 3.x merges): one line for
    /// each handover statement or staging that did not hold up in the
    /// result.
    pub dropped: Vec<String>,
}

/// What a merge compares each side against.
#[derive(Clone, Copy)]
pub(crate) enum Base<'a> {
    /// Three-way: a change on one side relative to this ancestor is taken.
    /// Only an ancestor that is an authority for the merge, or the raw
    /// ancestor of two murk 0.13 sides or of a keyless merge (which signs
    /// nothing), is used this way.
    Authority(&'a Vault),
    /// Two-way: no ancestor says which side changed what, so every
    /// difference between ours and theirs is a conflict that keeps ours.
    TwoWay,
}

/// Merge of vault files at the struct level, three-way against an ancestor
/// or two-way (see [`Base`]).
///
/// `ours` is the current branch, `theirs` is the incoming branch. Returns the
/// merged vault and any conflicts. On conflict, the conflicting field keeps
/// the "ours" value.
pub(crate) fn merge_vaults(base: Base<'_>, ours: &Vault, theirs: &Vault) -> MergeResult {
    let Base::Authority(base) = base else {
        return merge_two_way(ours, theirs);
    };
    let mut conflicts = Vec::new();
    let mut rekeyed = BTreeSet::new();

    // -- Static fields: take ours --
    let version = ours.version.clone();
    let created = ours.created.clone();
    let vault_name = ours.vault_name.clone();
    let repo = ours.repo.clone();
    let vault_id = ours.vault_id.clone();
    // Ours' counter: the MAC kept from ours covers it. A keyed merge
    // renumbers the result (see `regenerate_meta`).
    let generation = ours.generation;

    // -- Recipients: set union/removal --
    let recipients = merge_recipients(base, ours, theirs, &mut conflicts);

    // Detect recipient-change sides (triggers full re-encryption).
    let base_recip: BTreeSet<&str> = base.recipients.iter().map(String::as_str).collect();
    let ours_recip: BTreeSet<&str> = ours.recipients.iter().map(String::as_str).collect();
    let theirs_recip: BTreeSet<&str> = theirs.recipients.iter().map(String::as_str).collect();
    let ours_changed_recipients = ours_recip != base_recip;
    let theirs_changed_recipients = theirs_recip != base_recip;

    // -- Schema: key-level merge --
    let schema = merge_btree(
        &base.schema,
        &ours.schema,
        &theirs.schema,
        "schema",
        &mut conflicts,
    );

    // -- Secrets: key-level merge with ciphertext comparison --
    let secrets = merge_secrets(
        base,
        ours,
        theirs,
        ours_changed_recipients,
        theirs_changed_recipients,
        &mut conflicts,
        &mut rekeyed,
    );

    // -- Meta: take ours for now; the CLI command handles regeneration --
    let meta = ours.meta.clone();

    let vault = Vault {
        version,
        created,
        vault_name,
        repo,
        // Ours' identity and counter. A keyed merge re-signs and moves the
        // counter past both sides and this machine's mark (see `regenerate_meta`).
        vault_id,
        generation,
        recipients,
        schema,
        policy: merge_policy(
            base.policy.as_ref(),
            ours.policy.as_ref(),
            theirs.policy.as_ref(),
            &mut conflicts,
        ),
        // Per-grant blobs: taken from ours, like the meta blob they accompany.
        agents: ours.agents.clone(),
        secrets,
        meta,
        // The driver never vouches for merged content: a keyholder re-signs on
        // the next write after reviewing `murk diff`.
        sig: None,
    };

    MergeResult {
        vault,
        conflicts,
        rekeyed,
        dropped: Vec::new(),
    }
}

/// Why a two-way merge keeps ours for an entry.
const TWO_WAY: &str = "ours and theirs differ here, and no authority shows which side changed it, so the merge keeps ours";

/// Two-way merge: the result is ours, unsigned, and every entry whose
/// presence or value differs between ours and theirs is a conflict. That is
/// recipients, schema, each tier of each secret, the policy and the `agents`
/// records here, and each part of the meta in [`merge_meta`].
fn merge_two_way(ours: &Vault, theirs: &Vault) -> MergeResult {
    fn differing<'a, V: PartialEq>(
        ours: &'a BTreeMap<String, V>,
        theirs: &'a BTreeMap<String, V>,
    ) -> impl Iterator<Item = &'a str> {
        let keys: BTreeSet<&str> = ours
            .keys()
            .chain(theirs.keys())
            .map(String::as_str)
            .collect();
        keys.into_iter().filter(|k| ours.get(*k) != theirs.get(*k))
    }
    let mut fields = Vec::new();
    let o: BTreeSet<&str> = ours.recipients.iter().map(String::as_str).collect();
    let t: BTreeSet<&str> = theirs.recipients.iter().map(String::as_str).collect();
    fields.extend(
        o.symmetric_difference(&t)
            .map(|pk| format!("recipients.{}", recipient_label(pk))),
    );
    fields.extend(differing(&ours.schema, &theirs.schema).map(|k| format!("schema.{k}")));
    for key in differing(&ours.secrets, &theirs.secrets) {
        let (Some(o), Some(t)) = (ours.secrets.get(key), theirs.secrets.get(key)) else {
            fields.push(format!("secrets.{key}"));
            continue;
        };
        if o.shared != t.shared {
            fields.push(format!("secrets.{key}"));
        }
        for (kind, o, t) in [
            ("private", &o.private, &t.private),
            ("grouped", &o.grouped, &t.grouped),
        ] {
            fields.extend(differing(o, t).map(|name| format!("secrets.{key}.{kind}.{name}")));
        }
    }
    if ours.policy != theirs.policy {
        fields.push("policy".into());
    }
    fields.extend(
        differing(&ours.agents, &theirs.agents).map(|pk| format!("agents.{}", recipient_label(pk))),
    );
    MergeResult {
        vault: Vault {
            sig: None,
            ..ours.clone()
        },
        conflicts: fields
            .into_iter()
            .map(|field| MergeConflict {
                field,
                reason: TWO_WAY.into(),
            })
            .collect(),
        rekeyed: BTreeSet::new(),
        dropped: Vec::new(),
    }
}

/// Merge the header policy three-way. The policy is a security guardrail, so a
/// change on either side must not be silently dropped (taking "ours" blindly
/// would discard a tightening from the other branch and re-MAC it as valid).
/// Take the side that changed from base; if both changed differently, keep ours
/// and flag a conflict for a human to resolve.
fn merge_policy(
    base: Option<&Policy>,
    ours: Option<&Policy>,
    theirs: Option<&Policy>,
    conflicts: &mut Vec<MergeConflict>,
) -> Option<Policy> {
    if ours == theirs {
        return ours.cloned();
    }
    if ours == base {
        return theirs.cloned(); // only theirs changed — take it
    }
    if theirs == base {
        return ours.cloned(); // only ours changed — take it
    }
    conflicts.push(MergeConflict {
        field: "policy".into(),
        reason: "agent policy changed on both sides".into(),
    });
    ours.cloned()
}

/// The first 12 *characters* of a recipient string, for a conflict label.
/// Recipients on the `theirs` side are unvalidated, attacker-controlled data,
/// so byte slicing (`&pk[..12]`) can panic mid-codepoint on multibyte input;
/// take chars to stay panic-free.
fn recipient_label(pk: &str) -> String {
    pk.chars().take(12).collect()
}

/// Merge recipient lists as sets: union additions, honor removals.
fn merge_recipients(
    base: &Vault,
    ours: &Vault,
    theirs: &Vault,
    conflicts: &mut Vec<MergeConflict>,
) -> Vec<String> {
    let base_set: BTreeSet<&str> = base.recipients.iter().map(String::as_str).collect();
    let ours_set: BTreeSet<&str> = ours.recipients.iter().map(String::as_str).collect();
    let theirs_set: BTreeSet<&str> = theirs.recipients.iter().map(String::as_str).collect();

    let ours_added: BTreeSet<&str> = ours_set.difference(&base_set).copied().collect();
    let theirs_added: BTreeSet<&str> = theirs_set.difference(&base_set).copied().collect();
    let ours_removed: BTreeSet<&str> = base_set.difference(&ours_set).copied().collect();
    let theirs_removed: BTreeSet<&str> = base_set.difference(&theirs_set).copied().collect();

    let mut result: BTreeSet<&str> = base_set;

    // Recipient addition requires both sides to agree, or it's a conflict.
    // Blind set-union would let a malicious branch silently grant access.
    for pk in &ours_added {
        if theirs_added.contains(pk) {
            // Both sides added the same recipient — safe.
            result.insert(pk);
        } else {
            // Only ours added — conflict. Include the recipient but flag it.
            result.insert(pk);
            conflicts.push(MergeConflict {
                field: format!("recipients.{}", recipient_label(pk)),
                reason: "added on one side but not the other".into(),
            });
        }
    }
    for pk in &theirs_added {
        if !ours_added.contains(pk) {
            // Only theirs added — conflict.
            result.insert(pk);
            conflicts.push(MergeConflict {
                field: format!("recipients.{}", recipient_label(pk)),
                reason: "added on one side but not the other".into(),
            });
        }
    }

    // Recipient removal requires both sides to agree, or it's a conflict.
    for pk in &ours_removed {
        if theirs_removed.contains(pk) {
            // Both sides removed — safe.
            result.remove(pk);
        } else {
            // Only ours removed — conflict. Keep the recipient (safer default).
            conflicts.push(MergeConflict {
                field: format!("recipients.{}", recipient_label(pk)),
                reason: "removed on one side but not the other".into(),
            });
        }
    }
    for pk in &theirs_removed {
        if !ours_removed.contains(pk) {
            // Only theirs removed — conflict. Keep the recipient.
            conflicts.push(MergeConflict {
                field: format!("recipients.{}", recipient_label(pk)),
                reason: "removed on one side but not the other".into(),
            });
        }
    }

    result.into_iter().map(String::from).collect()
}

/// Generic three-way merge for BTreeMap where values implement PartialEq + Clone.
fn merge_btree<V: PartialEq + Clone>(
    base: &BTreeMap<String, V>,
    ours: &BTreeMap<String, V>,
    theirs: &BTreeMap<String, V>,
    field_name: &str,
    conflicts: &mut Vec<MergeConflict>,
) -> BTreeMap<String, V> {
    let all_keys: BTreeSet<&str> = base
        .keys()
        .chain(ours.keys())
        .chain(theirs.keys())
        .map(String::as_str)
        .collect();

    let mut result = BTreeMap::new();

    for key in all_keys {
        let in_base = base.get(key);
        let in_ours = ours.get(key);
        let in_theirs = theirs.get(key);

        match (in_base, in_ours, in_theirs) {
            (None, None, Some(t)) => {
                result.insert(key.to_string(), t.clone());
            }
            (None, Some(o), None) => {
                result.insert(key.to_string(), o.clone());
            }
            (None, Some(o), Some(t)) => {
                if o == t {
                    result.insert(key.to_string(), o.clone());
                } else {
                    conflicts.push(MergeConflict {
                        field: format!("{field_name}.{key}"),
                        reason: "added on both sides with different values".into(),
                    });
                    result.insert(key.to_string(), o.clone());
                }
            }

            // Both sides removed — safe to omit.
            (Some(_) | None, None, None) => {}
            // One side removed, other kept unchanged — conflict.
            (Some(b), Some(o), None) => {
                if o == b {
                    // Ours didn't touch it, theirs removed — conflict.
                    conflicts.push(MergeConflict {
                        field: format!("{field_name}.{key}"),
                        reason: "removed on one side, unchanged on the other".into(),
                    });
                    result.insert(key.to_string(), o.clone());
                } else {
                    // Ours modified AND theirs removed — keep the modified value
                    // (it must not be silently dropped) but flag it for review.
                    conflicts.push(MergeConflict {
                        field: format!("{field_name}.{key}"),
                        reason: "removed on one side, modified on the other".into(),
                    });
                    result.insert(key.to_string(), o.clone());
                }
            }
            (Some(b), None, Some(t)) => {
                if t == b {
                    // Theirs didn't touch it, ours removed — conflict.
                    conflicts.push(MergeConflict {
                        field: format!("{field_name}.{key}"),
                        reason: "removed on one side, unchanged on the other".into(),
                    });
                    result.insert(key.to_string(), t.clone());
                } else {
                    // Theirs modified AND ours removed — keep the modified value
                    // (it must not be silently dropped) but flag it for review.
                    conflicts.push(MergeConflict {
                        field: format!("{field_name}.{key}"),
                        reason: "removed on one side, modified on the other".into(),
                    });
                    result.insert(key.to_string(), t.clone());
                }
            }

            (Some(b), Some(o), Some(t)) => {
                let ours_changed = o != b;
                let theirs_changed = t != b;

                match (ours_changed, theirs_changed) {
                    (false, true) => {
                        result.insert(key.to_string(), t.clone());
                    }
                    (true, true) if o != t => {
                        conflicts.push(MergeConflict {
                            field: format!("{field_name}.{key}"),
                            reason: "modified on both sides with different values".into(),
                        });
                        result.insert(key.to_string(), o.clone());
                    }
                    _ => {
                        result.insert(key.to_string(), o.clone());
                    }
                }
            }
        }
    }

    result
}

/// Merge secrets with ciphertext-equality-against-base comparison.
///
/// When one side changed recipients (triggering full re-encryption), that side's
/// ciphertext all differs from base. We detect this and use the re-encrypted side
/// as the baseline, applying the other side's additions/removals.
fn merge_secrets(
    base: &Vault,
    ours: &Vault,
    theirs: &Vault,
    ours_changed_recipients: bool,
    theirs_changed_recipients: bool,
    conflicts: &mut Vec<MergeConflict>,
    rekeyed: &mut BTreeSet<String>,
) -> BTreeMap<String, SecretEntry> {
    // If a side changed recipients, all its ciphertext differs from base, so
    // ciphertext-equality cannot detect that side's edits. Route on which
    // side(s) re-encrypted: use the re-encrypted side as the new baseline and
    // apply the other side's key-level diffs; if both did, keys both kept are
    // left for a plaintext comparison (`rekeyed`).
    match (ours_changed_recipients, theirs_changed_recipients) {
        (true, false) => {
            merge_secrets_with_reencrypted_side(base, ours, theirs, "theirs", conflicts)
        }
        (false, true) => merge_secrets_with_reencrypted_side(base, theirs, ours, "ours", conflicts),
        (true, true) => merge_secrets_both_reencrypted(base, ours, theirs, conflicts, rekeyed),
        (false, false) => merge_secrets_normal(base, ours, theirs, conflicts),
    }
}

/// Normal secret merge: compare ciphertext against base to detect changes.
fn merge_secrets_normal(
    base: &Vault,
    ours: &Vault,
    theirs: &Vault,
    conflicts: &mut Vec<MergeConflict>,
) -> BTreeMap<String, SecretEntry> {
    let all_keys: BTreeSet<&str> = base
        .secrets
        .keys()
        .chain(ours.secrets.keys())
        .chain(theirs.secrets.keys())
        .map(String::as_str)
        .collect();

    let mut result = BTreeMap::new();

    for key in all_keys {
        let in_base = base.secrets.get(key);
        let in_ours = ours.secrets.get(key);
        let in_theirs = theirs.secrets.get(key);

        match (in_base, in_ours, in_theirs) {
            (None, None, Some(t)) => {
                result.insert(key.to_string(), t.clone());
            }
            (None, Some(o), None) => {
                result.insert(key.to_string(), o.clone());
            }
            (None, Some(o), Some(t)) => {
                if o.shared == t.shared {
                    result.insert(key.to_string(), o.clone());
                } else {
                    conflicts.push(MergeConflict {
                        field: format!("secrets.{key}"),
                        reason: "added on both sides (values may differ)".into(),
                    });
                    result.insert(key.to_string(), o.clone());
                }
            }

            // Both removed or impossible key.
            (Some(_) | None, None, None) => {}

            (Some(b), Some(o), None) => {
                // Theirs removed, ours kept — always conflict.
                conflicts.push(MergeConflict {
                    field: format!("secrets.{key}"),
                    reason: if o.shared == b.shared {
                        "removed on one side, unchanged on the other".into()
                    } else {
                        "modified on our side but removed on theirs".into()
                    },
                });
                result.insert(key.to_string(), o.clone());
            }
            (Some(b), None, Some(t)) => {
                // Ours removed, theirs kept — always conflict.
                conflicts.push(MergeConflict {
                    field: format!("secrets.{key}"),
                    reason: if t.shared == b.shared {
                        "removed on one side, unchanged on the other".into()
                    } else {
                        "removed on our side but modified on theirs".into()
                    },
                });
                result.insert(key.to_string(), t.clone());
            }

            (Some(b), Some(o), Some(t)) => {
                let ours_changed = o.shared != b.shared;
                let theirs_changed = t.shared != b.shared;

                let shared = match (ours_changed, theirs_changed) {
                    (false, true) => t.shared.clone(),
                    (true, true) => {
                        conflicts.push(MergeConflict {
                            field: format!("secrets.{key}"),
                            reason: "shared value modified on both sides".into(),
                        });
                        o.shared.clone()
                    }
                    _ => o.shared.clone(),
                };

                let private = merge_scoped(
                    &b.private, &o.private, &t.private, key, "private", conflicts,
                );
                let grouped = merge_scoped(
                    &b.grouped, &o.grouped, &t.grouped, key, "grouped", conflicts,
                );
                result.insert(
                    key.to_string(),
                    SecretEntry {
                        shared,
                        private,
                        grouped,
                    },
                );
            }
        }
    }

    result
}

/// Merge scoped (mote) entries within a single secret key.
/// Three-way merge of a per-name ciphertext map. Used for both `scoped`
/// (keyed by pubkey) and `grouped` (keyed by group name) — `kind` is the field
/// name used in conflict messages.
fn merge_scoped(
    base: &BTreeMap<String, String>,
    ours: &BTreeMap<String, String>,
    theirs: &BTreeMap<String, String>,
    secret_key: &str,
    kind: &str,
    conflicts: &mut Vec<MergeConflict>,
) -> BTreeMap<String, String> {
    let all_pks: BTreeSet<&str> = base
        .keys()
        .chain(ours.keys())
        .chain(theirs.keys())
        .map(String::as_str)
        .collect();

    let mut result = BTreeMap::new();

    for pk in all_pks {
        let in_base = base.get(pk);
        let in_ours = ours.get(pk);
        let in_theirs = theirs.get(pk);

        match (in_base, in_ours, in_theirs) {
            (None, None, Some(t)) => {
                result.insert(pk.to_string(), t.clone());
            }
            (None, Some(o), None) => {
                result.insert(pk.to_string(), o.clone());
            }
            (None, Some(o), Some(t)) => {
                if o == t {
                    result.insert(pk.to_string(), o.clone());
                } else {
                    conflicts.push(MergeConflict {
                        field: format!("secrets.{secret_key}.{kind}.{pk}"),
                        reason: format!("{kind} entry added on both sides"),
                    });
                    result.insert(pk.to_string(), o.clone());
                }
            }
            (Some(_) | None, None, None) => {}
            (Some(b), Some(o), None) => {
                if o != b {
                    conflicts.push(MergeConflict {
                        field: format!("secrets.{secret_key}.{kind}.{pk}"),
                        reason: format!("{kind} entry modified on our side but removed on theirs"),
                    });
                    result.insert(pk.to_string(), o.clone());
                }
            }
            (Some(b), None, Some(t)) => {
                if t != b {
                    conflicts.push(MergeConflict {
                        field: format!("secrets.{secret_key}.{kind}.{pk}"),
                        reason: format!("{kind} entry removed on our side but modified on theirs"),
                    });
                    result.insert(pk.to_string(), t.clone());
                }
            }
            (Some(b), Some(o), Some(t)) => {
                let ours_changed = o != b;
                let theirs_changed = t != b;

                match (ours_changed, theirs_changed) {
                    (false, true) => {
                        result.insert(pk.to_string(), t.clone());
                    }
                    (true, true) if o != t => {
                        conflicts.push(MergeConflict {
                            field: format!("secrets.{secret_key}.{kind}.{pk}"),
                            reason: format!("{kind} entry modified on both sides"),
                        });
                        result.insert(pk.to_string(), o.clone());
                    }
                    _ => {
                        result.insert(pk.to_string(), o.clone());
                    }
                }
            }
        }
    }

    result
}

/// When one side re-encrypted (changed recipients), use it as the new baseline
/// and apply the other side's key-level additions/removals.
///
/// `reencrypted` is the side that changed recipients (all ciphertext differs from base).
/// `other` is the side with stable ciphertext. `other_label` is "ours" or "theirs" for messages.
fn merge_secrets_with_reencrypted_side(
    base: &Vault,
    reencrypted: &Vault,
    other: &Vault,
    other_label: &str,
    conflicts: &mut Vec<MergeConflict>,
) -> BTreeMap<String, SecretEntry> {
    // Start with the re-encrypted side's secrets (they have the new recipient set).
    let mut result = reencrypted.secrets.clone();

    // Detect what the other side added/removed/modified relative to base.
    let all_keys: BTreeSet<&str> = base
        .secrets
        .keys()
        .chain(other.secrets.keys())
        .map(String::as_str)
        .collect();

    for key in all_keys {
        let in_base = base.secrets.get(key);
        let in_other = other.secrets.get(key);

        match (in_base, in_other) {
            (None, Some(entry)) => {
                if result.contains_key(key) {
                    conflicts.push(MergeConflict {
                        field: format!("secrets.{key}"),
                        reason: format!(
                            "added on {other_label} side and on the side that changed recipients"
                        ),
                    });
                } else {
                    result.insert(key.to_string(), entry.clone());
                }
            }
            (Some(_), None) => {
                // Other side removed this key. Honor the removal.
                result.remove(key);
            }
            (Some(b), Some(entry)) => {
                if entry.shared != b.shared
                    || entry.private != b.private
                    || entry.grouped != b.grouped
                {
                    conflicts.push(MergeConflict {
                        field: format!("secrets.{key}"),
                        reason: format!(
                            "modified on {other_label} side while recipients changed on the other"
                        ),
                    });
                }
                // If other side didn't modify, keep re-encrypted version.
            }
            (None, None) => {}
        }
    }

    result
}

/// Both sides changed recipients — all ciphertext on both sides differs from base.
/// Keys added or removed on both sides merge here. A key from the ancestor that
/// either side still has keeps ours' state and goes to `rekeyed`: only its
/// plaintext can show which side changed (or removed) it, see [`resolve_rekeyed`].
fn merge_secrets_both_reencrypted(
    base: &Vault,
    ours: &Vault,
    theirs: &Vault,
    conflicts: &mut Vec<MergeConflict>,
    rekeyed: &mut BTreeSet<String>,
) -> BTreeMap<String, SecretEntry> {
    let all_keys: BTreeSet<&str> = base
        .secrets
        .keys()
        .chain(ours.secrets.keys())
        .chain(theirs.secrets.keys())
        .map(String::as_str)
        .collect();

    let mut result = BTreeMap::new();

    for key in all_keys {
        let in_base = base.secrets.get(key);
        let in_ours = ours.secrets.get(key);
        let in_theirs = theirs.secrets.get(key);

        match (in_base, in_ours, in_theirs) {
            (Some(_), Some(o), _) => {
                result.insert(key.to_string(), o.clone());
                rekeyed.insert(key.to_string());
            }
            (Some(_), None, Some(_)) => {
                rekeyed.insert(key.to_string());
            }
            (None, Some(o), None) => {
                result.insert(key.to_string(), o.clone());
            }
            // Removed on both sides, or impossible.
            (Some(_) | None, None, None) => {}
            (None, None, Some(t)) => {
                result.insert(key.to_string(), t.clone());
            }
            (None, Some(o), Some(_)) => {
                conflicts.push(MergeConflict {
                    field: format!("secrets.{key}"),
                    reason: "added on both sides while both changed recipients".into(),
                });
                result.insert(key.to_string(), o.clone());
            }
        }
    }

    result
}

/// One ciphertext slot of a secret: the shared value, a recipient's private
/// override, or a group's value.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Shared,
    Private(String),
    Grouped(String),
}

impl Slot {
    fn all(entry: &SecretEntry) -> impl Iterator<Item = Slot> + '_ {
        let shared = (!entry.shared.is_empty()).then_some(Slot::Shared);
        shared
            .into_iter()
            .chain(entry.private.keys().cloned().map(Slot::Private))
            .chain(entry.grouped.keys().cloned().map(Slot::Grouped))
    }

    fn ciphertext<'a>(&self, entry: Option<&'a SecretEntry>) -> Option<&'a str> {
        let entry = entry?;
        match self {
            Slot::Shared => (!entry.shared.is_empty()).then_some(entry.shared.as_str()),
            Slot::Private(pk) => entry.private.get(pk).map(String::as_str),
            Slot::Grouped(group) => entry.grouped.get(group).map(String::as_str),
        }
    }

    fn set(&self, entry: &mut SecretEntry, ciphertext: Option<&str>) {
        match (self, ciphertext) {
            (Slot::Shared, ct) => entry.shared = ct.unwrap_or_default().to_string(),
            (Slot::Private(pk), Some(ct)) => {
                entry.private.insert(pk.clone(), ct.to_string());
            }
            (Slot::Private(pk), None) => {
                entry.private.remove(pk);
            }
            (Slot::Grouped(group), Some(ct)) => {
                entry.grouped.insert(group.clone(), ct.to_string());
            }
            (Slot::Grouped(group), None) => {
                entry.grouped.remove(group);
            }
        }
    }
}

/// Whether two slot values hold the same plaintext (absent equals absent).
/// `None` when `identity` can't decrypt one of them.
fn same_plaintext(
    a: Option<&str>,
    b: Option<&str>,
    identity: &crate::crypto::MurkIdentity,
) -> Option<bool> {
    match (a, b) {
        _ if a == b => Some(true),
        (Some(a), Some(b)) => {
            let a = crate::decrypt_value(a, identity).ok()?;
            let b = crate::decrypt_value(b, identity).ok()?;
            Some(*a == *b)
        }
        _ => Some(false),
    }
}

/// Decide each secret in `rekeyed` (see [`MergeResult::rekeyed`]) by plaintext,
/// slot by slot: a slot changed (or removed) on one side relative to the
/// ancestor takes that side, and a slot changed differently on both sides is a
/// conflict. A slot this key can't read is a conflict unless both sides hold
/// the same plaintext, and so is any difference when the ancestor is not
/// trusted (`base_trusted`), since it is then no authority on what changed.
/// Conflicting slots keep ours. Drains `rekeyed`.
fn resolve_rekeyed(
    merged: &mut Vault,
    [base, ours, theirs]: [&Vault; 3],
    base_trusted: bool,
    identity: &crate::crypto::MurkIdentity,
    rekeyed: &mut BTreeSet<String>,
    conflicts: &mut Vec<MergeConflict>,
) {
    for key in std::mem::take(rekeyed) {
        let (b, o, t) = (
            base.secrets.get(&key),
            ours.secrets.get(&key),
            theirs.secrets.get(&key),
        );
        let slots: BTreeSet<Slot> = [b, o, t]
            .into_iter()
            .flatten()
            .flat_map(Slot::all)
            .collect();
        let mut entry = SecretEntry::default();
        for slot in slots {
            let (bc, oc, tc) = (slot.ciphertext(b), slot.ciphertext(o), slot.ciphertext(t));
            let agree = same_plaintext(oc, tc, identity);
            let changed = |side| same_plaintext(bc, side, identity).map(|same| !same);
            let pick = match (base_trusted, changed(oc), changed(tc)) {
                _ if agree == Some(true) => Ok(oc),
                (true, Some(false), Some(_)) => Ok(tc),
                (true, Some(true), Some(false)) => Ok(oc),
                (true, Some(true), Some(true)) => {
                    Err("changed differently on both sides while both changed recipients")
                }
                _ => Err(
                    "both sides changed recipients and this key cannot tell which side changed it",
                ),
            };
            let ciphertext = pick.unwrap_or_else(|reason| {
                conflicts.push(MergeConflict {
                    field: format!("secrets.{key}"),
                    reason: reason.into(),
                });
                oc
            });
            slot.set(&mut entry, ciphertext);
        }
        if Slot::all(&entry).next().is_some() {
            merged.secrets.insert(key, entry);
        } else {
            merged.secrets.remove(&key);
        }
    }
}

/// Output of the merge driver: the merge result and whether meta was regenerated.
#[derive(Debug)]
pub struct MergeDriverOutput {
    pub result: MergeResult,
    pub meta_regenerated: bool,
    /// Why the merge cannot be reported clean while meta was not regenerated:
    /// the merged secrets, recipients, schema or policy differ from ours (so
    /// ours' MAC and signature, kept in the merged meta, may no longer verify),
    /// or theirs changed its encrypted meta (which would be silently dropped).
    pub needs_key: Option<&'static str>,
    /// The lines that report the grants the agent policy cut, empty unless
    /// the merge was sealed. The caller prints them once, after the merged
    /// vault is written and reads back: a merge that writes nothing cut
    /// nothing.
    pub policy_cut: Vec<String>,
}

/// Whether two vaults agree on every plaintext field that the MAC and the
/// signature cover and a merge can change: recipients (as a set), schema,
/// secrets and policy. When they agree, ours' MAC and signature (kept in the
/// merged meta) still verify. When they differ, they may not. Compared as
/// structures, not as MAC bytes, because the signature covers the serialized
/// fields (an absent `example` and an empty one hash alike in the MAC but not
/// in the signed view). A merge takes every other field from ours, and groups
/// and grants live in the encrypted meta.
fn same_covered_content(a: &Vault, b: &Vault) -> bool {
    fn sorted(v: &Vault) -> Vec<&str> {
        let mut recipients: Vec<&str> = v.recipients.iter().map(String::as_str).collect();
        recipients.sort_unstable();
        recipients
    }
    sorted(a) == sorted(b) && a.schema == b.schema && a.secrets == b.secrets && a.policy == b.policy
}

/// Run the merge driver on vault contents (as strings).
///
/// Parses all three versions and merges them (see [`merge_keyed`] for a merge
/// with a key). Returns the merged vault and conflict list. The caller is
/// responsible for writing the result to disk. `vault_path` is the vault's
/// path in the work tree (git's `%P`), whose trust pin the inputs are checked
/// against.
///
/// Refuses an agent grant key before merging: grants are read-only (see
/// [`crate::ensure_writable`]), and the caller would otherwise write the merged
/// vault over `ours`.
pub fn run_merge_driver(
    base: &str,
    ours: &str,
    theirs: &str,
    vault_path: &str,
) -> Result<MergeDriverOutput, String> {
    use crate::vault;

    let base_vault = vault::parse(base).map_err(|e| format!("parsing base: {e}"))?;
    let ours_vault = vault::parse(ours).map_err(|e| format!("parsing ours: {e}"))?;
    let theirs_vault = vault::parse(theirs).map_err(|e| format!("parsing theirs: {e}"))?;

    if merge_key_is_grant(&[&base_vault, &ours_vault, &theirs_vault]) {
        return Err(crate::vault4::grant::READ_ONLY.into());
    }

    let (mut result, sealed) = match merge_identity() {
        Some(identity) => merge_keyed(
            &base_vault,
            &ours_vault,
            &theirs_vault,
            vault_path,
            &identity,
        )?,
        // Without a key nothing is authenticated and nothing is signed: the
        // raw ancestor only shapes a file that is written when its covered
        // content equals ours (see `needs_key` below), or as a conflicted
        // file that keeps ours' meta and so does not load.
        None => (
            merge_vaults(Base::Authority(&base_vault), &ours_vault, &theirs_vault),
            None,
        ),
    };
    let meta_regenerated = sealed.is_some();
    // Without a key (or before a side passed its checks), a re-keyed secret
    // could have lost a value change on either side: never merge it silently.
    for key in std::mem::take(&mut result.rekeyed) {
        result.conflicts.push(MergeConflict {
            field: format!("secrets.{key}"),
            reason: "both sides changed recipients; only a key can tell which side changed it"
                .into(),
        });
    }
    let needs_key = if meta_regenerated {
        None
    } else if !same_covered_content(&result.vault, &ours_vault) {
        Some("the merged secrets, recipients, schema or policy differ from ours")
    } else if result.vault.generation > crate::trust::MAX_GENERATION {
        // Every machine refuses a vault above the limit; never write one.
        Some("the merged save counter is above the largest murk accepts")
    } else if [&base_vault, &ours_vault]
        .iter()
        .all(|v| (v.generation, &v.vault_id) != (theirs_vault.generation, &theirs_vault.vault_id))
    {
        // The merged vault keeps ours' counter and id, which ours' MAC covers;
        // taking theirs needs a key to re-MAC. A real save also changes the
        // meta, so this is a file edited by hand.
        Some(
            "theirs' save counter or vault id differs from both base and ours, which only a key can merge",
        )
    } else if theirs_vault.meta != base_vault.meta && theirs_vault.meta != ours_vault.meta {
        // Any write re-encrypts the meta, so this can't tell a real group,
        // grant, pin or signer change from a rewrite. Refuse rather than drop
        // what may be a member removal.
        Some(
            "theirs changed the encrypted meta (groups, grants, GitHub pins or signers), which only a key can merge",
        )
    } else {
        None
    };

    Ok(MergeDriverOutput {
        result,
        meta_regenerated,
        needs_key,
        policy_cut: sealed.unwrap_or_default(),
    })
}

impl MergeDriverOutput {
    /// Whether the driver writes this result over `%A`: not when the merge
    /// needs a key it does not have and found no conflict, and not when it
    /// refused an input or its result (see [`MergeConflict::writes_nothing`]).
    pub fn writes_result(&self) -> bool {
        let conflicts = &self.result.conflicts;
        (self.needs_key.is_none() || !conflicts.is_empty())
            && !conflicts.iter().any(MergeConflict::writes_nothing)
    }
}

/// Run the merge driver (see [`run_merge_driver`]) and write its result
/// over `target`, git's `%A`, under the trust pin lock (see
/// [`crate::pins::Snapshot`]): only if the trust pin, its sidecar, `%A`, the
/// branch and the commit are as they were before the merge read them. When
/// the trust state changed, the merge runs again from the same inputs
/// against the new pin, up to [`crate::pins::PUBLISH_ATTEMPTS`] times with a
/// short random wait before each new attempt. When
/// `%A` changed, it stops. Every failure leaves `%A` as it was. A merge
/// writes no pin. Returns the output and whether `%A` was written.
pub fn run_merge_driver_into(
    base: &str,
    ours: &str,
    theirs: &str,
    vault_path: &str,
    target: &std::path::Path,
) -> Result<(MergeDriverOutput, bool), String> {
    use crate::pins::{Publish, Snapshot, TrustPin};
    type NoRecord = fn(Option<&TrustPin>, &crate::trust::HeadState, Option<&str>) -> TrustPin;

    for attempt in 1..=crate::pins::PUBLISH_ATTEMPTS {
        if attempt > 1 {
            crate::pins::backoff(attempt);
        }
        // The snapshot comes first: every pin read of the merge is then at
        // least as new as the token, so a change after any of them is seen.
        let snapshot = Snapshot::take(vault_path, target)?;
        let output = run_merge_driver(base, ours, theirs, vault_path)?;
        if !output.writes_result() {
            return Ok((output, false));
        }
        let staged = crate::vault::stage(target, &output.result.vault)
            .map_err(|e| format!("writing merged vault: {e}"))?;
        match snapshot.publish(staged, None::<NoRecord>)? {
            Publish::Published => {
                for line in &output.result.dropped {
                    eprintln!("warn {line}");
                }
                return Ok((output, true));
            }
            Publish::TrustChanged => {}
            Publish::TargetChanged => {
                return Err(crate::save::changed_on_disk(
                    &target.display().to_string(),
                    "merging",
                ));
            }
        }
    }
    Err(crate::save::trust_state_changed(vault_path, "merging"))
}

/// Group membership in the meta: group name → member pubkeys.
type Groups = BTreeMap<String, Vec<String>>;
/// Whether the merging key (see [`crate::resolve_key`]) is an agent grant on
/// any of `sides`, per that side's decrypted meta. No key, or a key that
/// can't read a side's meta, is not a grant there.
fn merge_key_is_grant(sides: &[&Vault]) -> bool {
    use age::secrecy::ExposeSecret;

    let Ok(secret_key) = crate::resolve_key() else {
        return false;
    };
    let Ok(identity) = crate::crypto::parse_identity(secret_key.expose_secret()) else {
        return false;
    };
    let Ok(pubkey) = identity.pubkey_string() else {
        return false;
    };
    // A grant loads through its `agents` record and can't open the meta. Only
    // a 2.x vault listed grants among the meta's readers; on 3.x a meta record
    // bound to a key that opens the meta is a ghost, not a grant.
    sides.iter().any(|side| {
        crate::agents::loader_blob(side, &identity).is_some()
            || (side.version.starts_with("2.")
                && matches!(
                    crate::decrypt_meta(side, &identity),
                    Ok(Some(meta)) if meta.grants.values().any(|g| g.pubkey == pubkey)
                ))
    })
}

/// The merging key, from `MURK_KEY` or `MURK_KEY_FILE` like every other
/// command takes it, or `None`.
fn merge_identity() -> Option<crate::crypto::MurkIdentity> {
    use age::secrecy::ExposeSecret;

    let secret_key = crate::resolve_key().ok()?;
    crate::crypto::parse_identity(secret_key.expose_secret()).ok()
}

/// A merge with the merging key, in the order the trust rules need:
///
/// 1. Every input passes its authenticity check (see [`authenticate_inputs`]).
///    An input that fails refuses the merge: the result is ours as it was,
///    with one conflict that writes nothing and names the input.
/// 2. The ancestor decides what changed only when it is an authority for
///    this merge, or when ours and theirs are both murk 0.13 files (no vault
///    id and no counter), which merge on the raw ancestor as murk 0.13 did.
///    The choice never depends on the ancestor's own shape. Otherwise the
///    merge is two-way (see [`Base::TwoWay`]).
/// 3. [`regenerate_meta`] merges the meta, seals and signs the result, and
///    checks that this machine accepts it.
///
/// Returns the result and, when it was sealed, the lines that report the
/// grants the agent policy cut (see [`MergeDriverOutput::policy_cut`]).
fn merge_keyed(
    base: &Vault,
    ours: &Vault,
    theirs: &Vault,
    vault_path: &str,
    identity: &crate::crypto::MurkIdentity,
) -> Result<(MergeResult, Option<Vec<String>>), String> {
    let ancestor = match authenticate_inputs(vault_path, base, ours, theirs, identity) {
        Ok(ancestor) => ancestor,
        Err(conflict) => {
            let refused = MergeResult {
                vault: ours.clone(),
                conflicts: vec![conflict],
                rekeyed: BTreeSet::new(),
                dropped: Vec::new(),
            };
            return Ok((refused, None));
        }
    };
    let both_0_13 = [ours, theirs]
        .iter()
        .all(|v| v.vault_id.is_empty() && v.generation == 0);
    let authority = matches!(ancestor, Ancestor::Authority(_));
    let mode = if authority || both_0_13 {
        Base::Authority(base)
    } else {
        Base::TwoWay
    };
    let mut result = merge_vaults(mode, ours, theirs);
    let inputs = Inputs {
        base,
        ours,
        theirs,
        authority,
        mode,
    };
    let mut cut = Vec::new();
    let sealed = regenerate_meta(
        &mut result.vault,
        &inputs,
        vault_path,
        identity,
        (
            &mut result.conflicts,
            &mut result.rekeyed,
            &mut result.dropped,
            &mut cut,
        ),
    )?
    .is_some();
    if let (Base::TwoWay, Ancestor::NotAuthority(why)) = (mode, &ancestor)
        && !result.conflicts.is_empty()
    {
        result.conflicts.insert(
            0,
            MergeConflict {
                field: "ancestor".into(),
                reason: format!(
                    "the common ancestor is not an authority on what changed ({why}). The merge is two-way: every difference between ours and theirs is a conflict, and the merge keeps ours, apart from the agent policy cut"
                ),
            },
        );
    }
    Ok((
        result,
        sealed.then(|| {
            // The driver runs at the top of the work tree and `%P` is relative
            // to it: name the vault file by its absolute path, so the line
            // runs from any folder.
            let shown = std::path::absolute(vault_path)
                .map_or_else(|_| vault_path.to_string(), |p| p.display().to_string());
            crate::save::policy_cut_lines(&cut, &shown)
        }),
    ))
}

/// The inputs of a keyed merge, and what the authority test found.
struct Inputs<'a> {
    base: &'a Vault,
    ours: &'a Vault,
    theirs: &'a Vault,
    /// Whether the ancestor is an authority for this merge (see [`check_base`]).
    authority: bool,
    /// What the field merges compared against.
    mode: Base<'a>,
}

/// Merge the meta of a keyed merge, seal the merged vault and sign it.
///
/// Decrypts the meta of ours, theirs and (when it is an authority) the
/// ancestor, merges it, recomputes the MAC, signs the result with the
/// merging key, and re-encrypts. Group membership, agent grants and GitHub
/// pins merge three-way, like recipients: a change on one side (including a
/// removal) is taken, and different changes on both sides are a conflict, so
/// a member removed on one branch never regains access. Without an authority
/// ancestor, any difference between the sides is a conflict. Conflicts are
/// appended to `conflicts`.
///
/// A signed result must then pass the load verdict on this machine (see
/// [`crate::trust::merge_result_refusal`]): the driver signs only what this
/// machine would accept. A refusal is a conflict that writes nothing.
/// Grants the merged agent policy cuts are added to `cut` (see
/// [`cut_by_policy`]).
///
/// Returns `Ok(None)` (leaving `ours.meta` in place) if the key cannot read
/// both sides' meta (a conflict), the merge has any conflict (so a conflicted
/// result never gets fresh integrity metadata), or the merged recipients
/// cannot be encrypted to. A side whose meta decrypts but is invalid is an
/// error: merging it as empty would silently drop its groups, grants, and
/// pins.
fn regenerate_meta(
    merged: &mut Vault,
    inputs: &Inputs<'_>,
    vault_path: &str,
    identity: &crate::crypto::MurkIdentity,
    (conflicts, rekeyed, dropped, cut): (
        &mut Vec<MergeConflict>,
        &mut BTreeSet<String>,
        &mut Vec<String>,
        &mut Vec<crate::save::PolicyCut>,
    ),
) -> Result<Option<String>, String> {
    use crate::decrypt_meta;

    let Inputs {
        base, ours, theirs, ..
    } = *inputs;
    // Only an authority's meta says which side changed a group, grant or pin.
    let base_meta = if inputs.authority {
        decrypt_meta(base, identity).map_err(|e| format!("base: {e}"))?
    } else {
        None
    };
    resolve_rekeyed(
        merged,
        [base, ours, theirs],
        inputs.authority,
        identity,
        rekeyed,
        conflicts,
    );

    let ours_meta = decrypt_meta(ours, identity).map_err(|e| format!("ours: {e}"))?;
    let theirs_meta = decrypt_meta(theirs, identity).map_err(|e| format!("theirs: {e}"))?;
    let (Some(ours_meta), Some(theirs_meta)) = (ours_meta, theirs_meta) else {
        conflicts.push(MergeConflict {
            field: "meta".into(),
            reason: "this key cannot decrypt both sides' meta, so groups, grants and pins cannot be merged".into(),
        });
        return Ok(None);
    };

    let mut meta = match inputs.mode {
        Base::Authority(base) => merge_meta(
            merged,
            (base, base_meta.as_ref()),
            (ours, &ours_meta),
            (theirs, &theirs_meta),
            conflicts,
            cut,
        ),
        Base::TwoWay => merge_meta_two_way(merged, (&ours_meta, &theirs_meta), conflicts, cut),
    };
    if !conflicts.is_empty() {
        return Ok(None);
    }

    merge_migration(merged, &mut meta, [&ours_meta, &theirs_meta], dropped);

    let pin = crate::pins::read(vault_path)?;
    meta.revoked_grants = merged_revoked_grants(&meta, [&ours_meta, &theirs_meta], pin.as_ref());
    let checkout = crate::trust::Checkout::of(vault_path, pin.as_ref());
    if let Some(conflict) = result_conflict(
        identity,
        merged,
        &meta,
        &ours_meta,
        (vault_path, pin.as_ref(), &checkout),
        (inputs, &theirs_meta, base_meta.as_ref()),
    ) {
        conflicts.push(conflict);
        return Ok(None);
    }

    // The merged vault is a new version of both sides: identity from ours
    // (equal to theirs, or theirs predates vault ids), and a counter past both
    // sides and past anything this machine accepted.
    let generation = match merged_generation(ours, theirs, pin.as_ref(), vault_path) {
        Ok(generation) => generation,
        Err(conflict) => {
            conflicts.push(conflict);
            return Ok(None);
        }
    };
    if merged.vault_id.is_empty() {
        merged.vault_id = if theirs.vault_id.is_empty() {
            crate::save::derived_vault_id(merged)
        } else {
            theirs.vault_id.clone()
        };
    }
    merged.generation = generation;
    meta.signers = crate::save::vouched_registry(merged, &meta.signers, pin.as_ref(), identity);

    // Each grant gets its own record again; one unchanged on a side keeps
    // that side's blob.
    merged.agents = crate::agents::blobs_for(
        &meta.grants,
        &[(ours, &ours_meta.grants), (theirs, &theirs_meta.grants)],
    )
    .map_err(|e| e.to_string())?;

    if !seal_meta(merged, meta)? {
        return Ok(None);
    }
    // The merged meta is MACed by this build (blake3v8 covers no version, so
    // stamping after the MAC is safe), so the merged vault carries this build's
    // format version, not either side's.
    merged.version = crate::types::VAULT_VERSION.to_string();
    // Both sides were signed by trusted signers (checked above), so the merge
    // of their content is signed by the merging key — unless it cannot sign
    // (ssh-rsa/hardware), which leaves it unsigned for a teammate to review
    // and `murk trust`. The signature covers the finished file, so it comes last.
    merged.sig = crate::sign_vault(merged, identity);
    if merged.sig.is_some()
        && let Some(refusal) = result_refusal(vault_path, merged, identity)?
    {
        // An unconfirmed signing key of the merging key itself means this
        // machine has never saved this vault: one ordinary save confirms it.
        let own = identity
            .pubkey_string()
            .ok()
            .map(|k| crate::recipients::canonical_recipient(&k).into_owned());
        let first_write = refusal.unconfirmed_signer.is_some() && refusal.unconfirmed_signer == own;
        conflicts.push(MergeConflict {
            field: if first_write { "first_write" } else { "result" }.into(),
            reason: format!(
                "this machine would refuse the merged vault, so murk does not sign it: {}",
                refusal.reason
            ),
        });
        *merged = ours.clone();
        return Ok(None);
    }
    Ok(Some("meta regenerated".into()))
}

/// Each side's groups with its signer and generation, for rule 7 on the
/// merge result (see [`crate::trust::unvouched_group_change`]). Both sides' v2 signatures were
/// verified before the merge; a murk 0.13 signature lives in the meta, so
/// such a side vouches for nothing. The ancestor is never among them: it
/// says which side changed what, not who may change it, and a vault a
/// member signed before a later group change would otherwise bring that
/// older membership back.
fn signed_groups<'a>(sides: [(&'a Vault, &'a Meta); 2]) -> Vec<crate::trust::MergeSide<'a>> {
    sides
        .iter()
        .map(|(vault, meta)| {
            let signer = vault.sig.as_ref().map(|s| s.signer.as_str());
            (&meta.groups, signer, vault.generation)
        })
        .collect()
}

/// Recompute the MAC of `merged` for `meta` under a fresh key, and encrypt
/// the meta into it for every recipient except agent grants (see
/// [`crate::agents`]). Returns `false`, leaving the meta as it was, when the
/// merged recipients cannot be encrypted to.
fn seal_meta(merged: &mut Vault, mut meta: Meta) -> Result<bool, String> {
    let mac_key_hex = crate::generate_mac_key();
    let mac_key = crate::decode_mac_key(&mac_key_hex).unwrap();
    meta.mac = crate::compute_mac(merged, &meta.groups, &meta.grants, Some(&mac_key));
    meta.mac_key = Some(mac_key_hex);
    meta.sig = None;

    let Ok(recipients) = crate::parse_recipients(&crate::agents::meta_recipients(
        &merged.recipients,
        &meta.grants,
    )) else {
        return Ok(false);
    };
    if recipients.is_empty() {
        return Ok(false);
    }

    crate::validate::meta(&meta).map_err(|e| format!("merged meta is invalid: {e}"))?;
    let meta_json = serde_json::to_vec(&meta).map_err(|e| format!("meta serialize: {e}"))?;
    let Ok(encrypted) = crate::encrypt_value(&meta_json, &recipients) else {
        return Ok(false);
    };
    merged.meta = encrypted;
    Ok(true)
}

/// Why this machine would refuse the signed merge result `merged` on a load,
/// if it would (see [`crate::trust::merge_result_refusal`]).
fn result_refusal(
    vault_path: &str,
    merged: &Vault,
    identity: &crate::crypto::MurkIdentity,
) -> Result<Option<crate::trust::ResultRefusal>, String> {
    let verified = crate::load::verify_side(merged, identity)
        .map_err(|e| format!("the merged vault does not verify: {e}"))?;
    let loaded = crate::trust::Loaded {
        vault: merged,
        signature: &verified.signature,
        signer_vk: verified.signer_vk.as_deref(),
        registry: &verified.registry,
        names: &verified.names,
        groups: &verified.groups,
        grants: &verified.grants,
        revoked: &verified.revoked,
        loader_can_sign: identity.is_signing_capable(),
        operator_key: crate::crypto::operator_key(identity),
        loader_key: crate::crypto::loader_key(identity),
    };
    crate::trust::merge_result_refusal(vault_path, &loaded)
}

/// The merged vault's generation: one past both sides and this machine's
/// mark. Past [`crate::trust::MAX_GENERATION`] every machine would refuse the
/// result, so that is a conflict.
fn merged_generation(
    ours: &Vault,
    theirs: &Vault,
    pin: Option<&crate::pins::TrustPin>,
    vault_path: &str,
) -> Result<u64, MergeConflict> {
    let highest = ours
        .generation
        .max(theirs.generation)
        .max(pin.map_or(0, |p| p.generation));
    crate::trust::next_generation(highest).ok_or_else(|| MergeConflict {
        field: "generation".into(),
        reason: format!(
            "the save counter is at its limit — the merged vault would be numbered above {}, the largest murk accepts, so every machine would refuse it. Abort the merge; {}",
            crate::trust::MAX_GENERATION,
            crate::trust::counter_limit_recovery(vault_path, pin)
        ),
    })
}

/// Why the merged result must not be signed by the merging key, if it must
/// not: the group rule a load applies (a membership change needs a member's
/// signature) must hold for that key against ours, or every machine would
/// refuse the result; each change the result makes to the groups this
/// machine accepted must be made by ours or theirs, signed by a member of
/// the group (see [`crate::trust::unvouched_group_change`]; `sides` holds
/// the inputs with theirs' meta and the authority ancestor's meta), since
/// the sides were judged against the ancestor and not against this machine;
/// each change to a group's values, or to the merging key's own personal
/// values, must be made by ours or theirs, signed by a member of the group
/// (by the owner, for a personal value) (see
/// [`crate::values::merge_violation`]); no grant key this machine holds
/// as revoked may be in it (see [`revoked_grant_conflict`]); a key removed
/// on this machine must stay out where its removal applies, and elsewhere
/// may come back only through a side numbered past its removal (see
/// [`crate::trust::removed_key_kept_by_merge`]); and the result must leave
/// no group orphaned (see [`orphan_conflict`]). `trust` is the vault path,
/// the pin and the checkout merged into.
fn result_conflict(
    identity: &crate::crypto::MurkIdentity,
    merged: &Vault,
    meta: &Meta,
    ours_meta: &Meta,
    trust: (
        &str,
        Option<&crate::pins::TrustPin>,
        &crate::trust::Checkout,
    ),
    sides: (&Inputs<'_>, &Meta, Option<&Meta>),
) -> Option<MergeConflict> {
    let (vault_path, pin, checkout) = trust;
    let (inputs, theirs_meta, base_meta) = sides;
    let (ours, theirs) = (inputs.ours, inputs.theirs);
    let signed = signed_groups([(ours, ours_meta), (theirs, theirs_meta)]);
    let no_deletions = BTreeMap::new();
    if let Ok(me) = identity.pubkey_string()
        && let Some(group) = crate::trust::group_change_violation(
            &merged.recipients,
            &meta.groups,
            &crate::trust::canonical_groups(&ours_meta.groups),
            pin.map_or(&no_deletions, |p| &p.sidecar.deleted_groups),
            &me,
        )
    {
        return Some(MergeConflict {
            field: format!("groups.{group}"),
            reason: format!(
                "theirs changes the membership of group {group}, and you are not a member of it; a member of {group} must do this merge"
            ),
        });
    }
    // A put-back only where ours has them out: on a branch that still lists
    // them (one cut before the removal), keeping them is that branch's own
    // state.
    let ours_lists = |group: &str, member: &str| {
        ours_meta.groups.get(group).is_some_and(|m| {
            m.iter()
                .any(|k| crate::recipients::canonical_recipient(k) == member)
        })
    };
    if let Some(pin) = pin.filter(|p| p.has_trust())
        && let Some((group, member, _)) = crate::trust::reversed_membership(pin, &meta.groups)
            .into_iter()
            .find(|(group, member, _)| !ours_lists(group, member))
    {
        return Some(reversal_conflict(&group, &member, vault_path));
    }
    if let Some(pin) = pin.filter(|p| p.has_trust())
        && let Some(group) = crate::trust::unvouched_group_change(
            &merged.recipients,
            &meta.groups,
            pin,
            &signed,
            base_meta.map(|m| &m.groups),
        )
    {
        return Some(membership_conflict(
            &group,
            (vault_path, pin),
            [&ours_meta.groups, &theirs_meta.groups],
            base_meta.map(|m| &m.groups),
            &meta.groups,
        ));
    }
    if let Some(pin) = pin.filter(|p| p.has_trust())
        && let Ok(me) = identity.pubkey_string()
        && let issues = crate::values::merge_violation(
            merged,
            &meta.groups,
            crate::values::Sides {
                base: inputs.authority.then_some(inputs.base),
                ours,
                theirs,
            },
            &me,
            pin,
            checkout,
        )
        && !issues.is_empty()
    {
        return Some(value_conflict(
            issues,
            vault_path,
            identity.is_signing_capable(),
        ));
    }
    if let Some(conflict) = revoked_grant_conflict(merged, meta, vault_path) {
        return Some(conflict);
    }
    if let Some((key, at)) =
        crate::trust::removed_key_kept_by_merge(pin, merged, &[ours, theirs], checkout)
    {
        let canonical = crate::recipients::canonical_recipient(&key).into_owned();
        let reason = if pin.is_some_and(|p| crate::trust::removal_applies(p, &canonical, checkout))
        {
            format!(
                "{} was removed from this vault at generation {at} on this machine, and the merged result lists them. Merge the branch that removed them first. To re-add them on purpose, review the change, run `murk trust --vault {vault_path} --re-add {canonical}` ({}), and merge again",
                crate::truncate_pubkey(&key),
                crate::trust::READD_SCOPE
            )
        } else {
            format!(
                "rolled back: {} was removed from this vault at generation {at} on this machine, and neither side re-adds them in a newer revision — merge the branch that removed them first",
                crate::truncate_pubkey(&key)
            )
        };
        return Some(MergeConflict {
            field: format!("recipients.{}", recipient_label(&key)),
            reason,
        });
    }
    orphan_conflict(merged, meta)
}

/// The conflict for a result whose membership of `group` no side vouches for
/// (see [`crate::trust::unvouched_group_change`]). When both sides only
/// carry the result's state of the group from their common ancestor, this
/// machine has not accepted that change yet, and the message says how to
/// accept it; a member's save on top would be another carry. When the
/// result lists a member this machine recorded leaving the group (a branch
/// cut before the removal), `murk trust` there would record nothing, so the
/// message leads with merging the removal in.
fn membership_conflict(
    group: &str,
    (vault_path, pin): (&str, &crate::pins::TrustPin),
    sides: [&Groups; 2],
    base: Option<&Groups>,
    merged: &Groups,
) -> MergeConflict {
    let state = |g: &Groups| {
        g.get(group).map(|m| {
            m.iter()
                .map(|k| crate::recipients::canonical_recipient(k).into_owned())
                .collect::<BTreeSet<_>>()
        })
    };
    let carried = base.is_some_and(|b| {
        let (b, result) = (state(b), state(merged));
        b == result && sides.iter().all(|s| state(s) == b)
    });
    let left: Vec<String> = state(merged)
        .unwrap_or_default()
        .into_iter()
        .filter(|m| {
            pin.sidecar
                .group_members_seen
                .get(group)
                .and_then(|s| s.get(m))
                .is_some_and(|seen| !seen.in_group)
        })
        .collect();
    let ending = if carried && !left.is_empty() {
        let who: Vec<String> = left.iter().map(|m| crate::truncate_pubkey(m)).collect();
        format!(
            "this machine accepted {} leaving {group}; merge the branch that removed them into this branch first, then merge again",
            who.join(", ")
        )
    } else if carried {
        format!(
            "both sides only carry this change from their common ancestor, so this machine has not accepted it yet; if this machine accepted the branch that holds the change before and its vault is above that branch's mark, load it, then merge again; otherwise review it and run `murk trust --vault {vault_path}` on that branch"
        )
    } else {
        format!(
            "review `git log -p -- {vault_path}` and `murk diff`, then run `murk trust --vault {vault_path}` on the branch that holds it if you accept it"
        )
    };
    MergeConflict {
        field: format!("groups.{group}"),
        reason: format!(
            "the merge changes the membership of group {group} from what this machine accepted, and no side that holds the change is signed by a member of {group}, numbered after this machine's last change to {group}, and made the change in this merge; {ending}"
        ),
    }
}

/// The conflict for a result that puts `member` back into `group` after
/// this machine accepted them leaving it (see
/// [`crate::trust::reversed_membership`]).
fn reversal_conflict(group: &str, member: &str, vault_path: &str) -> MergeConflict {
    let who = crate::truncate_pubkey(member);
    let what =
        format!("puts {who} back into group {group}, after this machine accepted them leaving it");
    MergeConflict {
        field: format!("groups.{group}"),
        reason: format!(
            "the merge {what}, and no side that holds the change can vouch for that: whoever wrote the commits chose the sides' common ancestor. Merge the branch that removed them into the other branch first, then merge again. If a member re-added them on purpose, load that branch (if this machine accepted it before and its vault is above the branch's mark), or review it with `murk diff` and run `murk trust --vault {vault_path}` on that branch, then merge again"
        ),
    }
}

/// The conflict for a result whose values nothing vouches for (see
/// [`crate::values::merge_violation`]): every changed slot, key names only.
fn value_conflict(
    issues: Vec<crate::values::MergeIssue>,
    vault_path: &str,
    can_sign: bool,
) -> MergeConflict {
    use crate::values::MergeIssue;
    let mut slots = Vec::new();
    let mut no_baseline = Vec::new();
    for issue in issues {
        match issue {
            MergeIssue::Unvouched(slot) => slots.push(slot),
            MergeIssue::NoBaseline { key } => no_baseline.push(key),
        }
    }
    if slots.is_empty() {
        return MergeConflict {
            field: format!("secrets.{}", no_baseline.join(",")),
            reason: format!(
                "this machine has no record of group values for this branch yet, and the merge changes {}; run a murk command on this branch (for example `murk ls`), then merge again",
                no_baseline.join(", ")
            ),
        };
    }
    let field = match &slots[0] {
        s @ (crate::values::Unvouched::Group { .. }
        | crate::values::Unvouched::ReplacedGroup { .. }) => {
            format!(
                "secrets.{}.grouped.{}",
                s.key(),
                s.group().unwrap_or_default()
            )
        }
        s => format!("secrets.{}.scoped", s.key()),
    };
    MergeConflict {
        field,
        reason: format!(
            "the merge holds values this machine has not accepted: {}; on the branch that holds them, {}, then merge again",
            crate::trust::describe_slots(&slots, None),
            crate::trust::value_recovery(vault_path, can_sign)
        ),
    }
}

/// The conflict for a merge result that holds a grant key this machine
/// holds as revoked: `meta.revoked_grants` is the set the merge writes, with
/// this machine's ids and without the ids it re-admitted (see
/// [`merged_revoked_grants`]). A grant record for such a key (which comes
/// with its recipient entry and `agents` entry) is refused, and so is the key
/// listed as a plain recipient. For example: a merge brings back the grant
/// record of a grant that ours revoked.
fn revoked_grant_conflict(merged: &Vault, meta: &Meta, vault_path: &str) -> Option<MergeConflict> {
    let held = &meta.revoked_grants;
    let granted_keys: BTreeSet<String> = meta
        .grants
        .values()
        .map(|g| crate::recipients::canonical_recipient(&g.pubkey).into_owned())
        .collect();
    let granted = meta.grants.iter().find_map(|(name, g)| {
        let key = crate::recipients::canonical_recipient(&g.pubkey).into_owned();
        held.get(&key)
            .map(|ids| (format!("grants.{name}"), key, ids))
    });
    let listed = || {
        merged.recipients.iter().find_map(|r| {
            let key = crate::recipients::canonical_recipient(r).into_owned();
            let ids = held.get(&key).filter(|_| !granted_keys.contains(&key))?;
            Some((format!("recipients.{}", recipient_label(&key)), key, ids))
        })
    };
    let (field, key, ids) = granted.or_else(listed)?;
    Some(MergeConflict {
        field,
        reason: format!(
            "the merged result holds agent grant key {}, which this machine holds as revoked (revocation ids {}). An agent grant that was revoked never reads this vault again. Keep the side that revoked it. If it was revoked by mistake, review it, run `murk trust --vault {vault_path} --re-add {key}`, and merge again",
            crate::truncate_pubkey(&key),
            crate::trust::show_ids(ids.iter())
        ),
    })
}

/// The conflict for a merge result that leaves a group holding values with
/// no member who is a recipient (see [`crate::orphaned_groups`]). No
/// recipient could read or rotate those values, and a merge has no
/// `--allow-orphan`, so the merge stops. For example: one side revokes the
/// group's last member, and the other side adds a value to the group.
fn orphan_conflict(merged: &Vault, meta: &Meta) -> Option<MergeConflict> {
    let state = crate::types::Murk {
        groups: meta.groups.clone(),
        ..Default::default()
    };
    let group = crate::orphaned_groups(merged, &state).into_iter().next()?;
    let name = &group.name;
    Some(MergeConflict {
        field: format!("groups.{name}"),
        reason: format!(
            "after the merge, group {name} has no member who is a recipient. No recipient can read or rotate {keys}. Abort the merge. Then add a recipient to group {name}, or remove each value with `murk rm KEY --group {name}` and the group with `murk group rm {name}`. Then merge again",
            keys = group.keys.join(", ")
        ),
    })
}

/// What the authority test found for a merge's common ancestor.
enum Ancestor {
    /// An authority for this merge (see [`check_base`]), with its group
    /// membership, which group changes on the sides are judged against.
    Authority(Groups),
    /// It passed its authenticity check, but it is not an authority, for the
    /// reason given. The merge is then two-way, and group changes on the
    /// sides are judged against the pinned membership.
    NotAuthority(String),
}

/// The authenticity gate before any merging: the ancestor, then ours and
/// theirs, must pass (see [`check_base`] and [`check_side`]), and both sides
/// must be the same vault. Returns what the ancestor is, or the conflict
/// that refuses the merge: a failed input contributes nothing, so the
/// driver then writes nothing and the working file stays ours.
fn authenticate_inputs(
    vault_path: &str,
    base: &Vault,
    ours: &Vault,
    theirs: &Vault,
    identity: &crate::crypto::MurkIdentity,
) -> Result<Ancestor, MergeConflict> {
    // A 3.x merge at an id this machine knows as 4.0, or that shares its id
    // with a 4.0 side, is refused before anything else (rule 6).
    crate::pqtrust::check_legacy(vault_path, &crate::trust::header_vault_id(ours)).map_err(
        |reason| MergeConflict {
            field: "ours".into(),
            reason,
        },
    )?;
    let ancestor =
        check_base(vault_path, base, [ours, theirs], identity).map_err(|reason| MergeConflict {
            field: "base".into(),
            reason: format!("the common ancestor failed its authenticity check: {reason}"),
        })?;
    let base_groups = match &ancestor {
        Ancestor::Authority(groups) => Some(groups),
        Ancestor::NotAuthority(_) => None,
    };
    // Whether either side was written by murk 0.14: a 0.13 side that changed
    // the vault may then not override it (see `trust::check_merge_side`).
    let upgraded = [ours, theirs]
        .iter()
        .any(|v| !v.vault_id.is_empty() || v.generation > 0);
    for (side, vault) in [("ours", ours), ("theirs", theirs)] {
        check_side(vault_path, vault, base, base_groups, identity, upgraded).map_err(|reason| {
            MergeConflict {
                field: side.into(),
                reason: format!("{side} failed its authenticity check: {reason}"),
            }
        })?;
    }
    if !ours.vault_id.is_empty() && !theirs.vault_id.is_empty() && ours.vault_id != theirs.vault_id
    {
        return Err(MergeConflict {
            field: "vault_id".into(),
            reason: "ours and theirs are different vaults".into(),
        });
    }
    // A murk 0.13 side is read-only where this machine has not accepted it:
    // the merged vault would carry this vault's id and counter.
    let pin = crate::pins::read(vault_path).map_err(|reason| MergeConflict {
        field: "pin".into(),
        reason,
    })?;
    let head = crate::trust::head_of(vault_path);
    for (side, vault) in [("ours", ours), ("theirs", theirs)] {
        if crate::trust::pre_upgrade_read_only(pin.as_ref(), &head, vault) {
            return Err(MergeConflict {
                field: "pre_upgrade".into(),
                reason: format!(
                    "{side} is a pre-0.14 vault this machine hasn't accepted on this branch, so nothing is merged: {}",
                    crate::trust::pre_upgrade_read_only_message(vault_path, &head)
                        .replace('\n', "; ")
                ),
            });
        }
    }
    Ok(ancestor)
}

/// Verify one side of a merge (MAC, signature) and check it against this
/// machine's trust state, returning the reason it fails.
fn check_side(
    vault_path: &str,
    side: &Vault,
    base: &Vault,
    base_groups: Option<&Groups>,
    identity: &crate::crypto::MurkIdentity,
    upgraded: bool,
) -> Result<(), String> {
    let verified = crate::load::verify_side(side, identity).map_err(|e| e.to_string())?;
    let loaded = crate::trust::Loaded {
        vault: side,
        signature: &verified.signature,
        signer_vk: verified.signer_vk.as_deref(),
        registry: &verified.registry,
        names: &verified.names,
        groups: &verified.groups,
        grants: &verified.grants,
        revoked: &verified.revoked,
        loader_can_sign: identity.is_signing_capable(),
        operator_key: crate::crypto::operator_key(identity),
        loader_key: crate::crypto::loader_key(identity),
    };
    let changed = !same_covered_content(side, base) || side.meta != base.meta;
    crate::trust::check_merge_side(
        vault_path,
        &loaded,
        Some((base, base_groups)),
        changed,
        upgraded,
    )
}

/// Authenticate the merge's common ancestor and decide whether it is an
/// authority on what changed. An ancestor that does not parse, whose MAC
/// does not verify, or whose signature does not verify under the key pinned
/// for its signer fails authenticity: that is the `Err`, and it refuses the
/// merge. An ancestor that passes is still no authority when this key cannot
/// read it, when it is unsigned (anyone can strip a signature and re-MAC),
/// or when it fails [`crate::trust::ancestor_verdict`]: a signer outside the
/// current anchor or removed on this machine, or another vault than the pin
/// and both sides.
fn check_base(
    vault_path: &str,
    base: &Vault,
    sides: [&Vault; 2],
    identity: &crate::crypto::MurkIdentity,
) -> Result<Ancestor, String> {
    use crate::trust::{Refusal, Verdict};

    let verified = match crate::load::verify_side(base, identity) {
        Ok(v) => v,
        Err(crate::MurkError::Crypto(_)) => {
            return Ok(Ancestor::NotAuthority("this key cannot read it".into()));
        }
        Err(e) => return Err(e.to_string()),
    };
    if matches!(verified.signature, crate::types::SignatureState::Unsigned) {
        return Ok(Ancestor::NotAuthority("it is not signed".into()));
    }
    let loaded = crate::trust::Loaded {
        vault: base,
        signature: &verified.signature,
        signer_vk: verified.signer_vk.as_deref(),
        registry: &verified.registry,
        names: &verified.names,
        groups: &verified.groups,
        grants: &verified.grants,
        revoked: &verified.revoked,
        loader_can_sign: identity.is_signing_capable(),
        operator_key: crate::crypto::operator_key(identity),
        loader_key: crate::crypto::loader_key(identity),
    };
    match crate::trust::ancestor_verdict(vault_path, &loaded, sides)? {
        Verdict::Trusted => Ok(Ancestor::Authority(verified.groups)),
        Verdict::UnsignedAllowed => Ok(Ancestor::NotAuthority("it is not signed".into())),
        Verdict::Refused(r) => {
            let msg = crate::trust::refusal_message(vault_path, &r, &loaded, None);
            let msg = msg.lines().next().unwrap_or_default().to_string();
            match r {
                Refusal::SignerKeyChanged { .. } | Refusal::GenerationOutOfRange { .. } => Err(msg),
                _ => Ok(Ancestor::NotAuthority(msg)),
            }
        }
    }
}

fn github_pin_sets(meta: &Meta) -> BTreeMap<String, Vec<String>> {
    let mut users = BTreeMap::<_, Vec<_>>::new();
    for (user, pins) in &meta.github_pins {
        users
            .entry(user.to_ascii_lowercase())
            .or_default()
            .extend(pins.iter().cloned());
    }
    for pins in users.values_mut() {
        pins.sort_unstable();
        pins.dedup();
    }
    users
}

/// Merge the three decrypted metas for `merged`, appending conflicts. Returns
/// a meta without MAC, MAC key or signature: the caller fills those in, and
/// adds its own signer-registry entry.
fn merge_meta(
    merged: &mut Vault,
    (base, base_meta): (&Vault, Option<&Meta>),
    (ours, ours_meta): (&Vault, &Meta),
    (theirs, theirs_meta): (&Vault, &Meta),
    conflicts: &mut Vec<MergeConflict>,
    cut: &mut Vec<crate::save::PolicyCut>,
) -> Meta {
    // Agent grants first, three-way per grant, so an agent key that lost its
    // grant leaves the recipient set before anything else is retained to it.
    // A conflicting grant is dropped, never kept with the wider side's terms.
    let mut grants = merge_meta_entries(
        "grants",
        base_meta.map(|m| &m.grants),
        &ours_meta.grants,
        &theirs_meta.grants,
        (str::to_string, OnConflict::Drop),
        conflicts,
    );
    grants.retain(|_, grant| merged.recipients.contains(&grant.pubkey));
    cut.extend(cut_by_policy(merged, &mut grants));
    remove_ungranted_agent_keys(
        merged,
        [base_meta, Some(ours_meta), Some(theirs_meta)],
        &grants,
        conflicts,
    );

    // Merge name maps: union, ours wins on conflict. Names are labels only.
    let mut names = theirs_meta.recipients.clone();
    names.extend(ours_meta.recipients.clone());
    // Only keep names for recipients still in the merged vault.
    names.retain(|pk, _| merged.recipients.contains(pk));

    // Group membership, three-way per member. Drop members no longer in the
    // merged recipient set, and drop now-empty groups.
    let mut groups = merge_groups(
        base_meta.map(|m| &m.groups),
        &ours_meta.groups,
        &theirs_meta.groups,
        conflicts,
    );
    for members in groups.values_mut() {
        members.retain(|pk| merged.recipients.contains(pk));
    }
    groups.retain(|_, members| !members.is_empty());
    check_grouped_ciphertexts(
        merged,
        base,
        [
            ("ours", ours, &ours_meta.groups),
            ("theirs", theirs, &theirs_meta.groups),
        ],
        &groups,
        conflicts,
    );

    // GitHub pins, three-way per user.
    let github_pins = merge_meta_entries(
        "github_pins",
        base_meta.map(github_pin_sets).as_ref(),
        &github_pin_sets(ours_meta),
        &github_pin_sets(theirs_meta),
        (str::to_string, OnConflict::KeepOurs),
        conflicts,
    )
    .into_iter()
    .collect();

    // Signer registry: the union of both sides' entries for the merged
    // recipients. Both sides were signed by trusted signers, so both vouch for
    // their entries; an age key has one verifying key, so two different
    // entries for the same key mean one side lies, and that is a conflict.
    let recipients: BTreeSet<String> = merged
        .recipients
        .iter()
        .map(|r| crate::recipients::canonical_recipient(r).into_owned())
        .collect();
    let mut signers = BTreeMap::new();
    for (pk, vk) in ours_meta.signers.iter().chain(&theirs_meta.signers) {
        let pk = crate::recipients::canonical_recipient(pk).into_owned();
        if !recipients.contains(&pk) {
            continue;
        }
        match signers.get(&pk) {
            Some(existing) if existing != vk => conflicts.push(MergeConflict {
                field: format!("signers.{}", crate::truncate_pubkey(&pk)),
                reason: "ours and theirs register different verifying keys for this key".into(),
            }),
            Some(_) => {}
            None => {
                signers.insert(pk, vk.clone());
            }
        }
    }

    Meta {
        recipients: names,
        github_pins,
        groups,
        grants,
        signers,
        revoked_grants: union_revoked(ours_meta, theirs_meta),
        ..Meta::default()
    }
}

/// A move to post-quantum keys keeps a statement or a staging only when both
/// sides hold the same one, or one holds it and it is current in the result
/// (SPEC.md, Moving a 3.x vault to 4.0, M4, 3.x merges). What the merge drops
/// goes to `dropped`.
fn merge_migration(
    merged: &Vault,
    meta: &mut Meta,
    [ours, theirs]: [&Meta; 2],
    dropped: &mut Vec<String>,
) {
    let (migration, said) = crate::migration::merge(
        (ours.migration.as_ref(), theirs.migration.as_ref()),
        merged,
        &crate::migration::View::of_meta(meta),
    );
    meta.migration = migration;
    dropped.extend(said);
}

/// Take out of each merged grant the keys the merged agent policy does not
/// allow, with the grant's stored copies of them (scoped or not, under any
/// spelling of its key, see [`crate::save::shut_out_keys`]), as every save
/// does: one side may have tightened the policy or a key's tags while the
/// other kept the grant. Either side gave the grant the value it is cut off
/// from, so every key cut that still holds a shared or group value owes a
/// rotation and is reported; a copy of a key with no value left goes without
/// a word. A scope entry for a key with no shared value leaves too, with the
/// grant's copy of it, as a save drops it. A grant left with no key is
/// dropped, and its key then leaves the recipients as for any grant lost in
/// a merge. Returns the cuts, to report once the merge is written.
fn cut_by_policy(
    merged: &mut Vault,
    grants: &mut BTreeMap<String, crate::types::GrantEntry>,
) -> Vec<crate::save::PolicyCut> {
    let now = crate::time::UtcTime::now();
    let shared =
        |vault: &Vault, key: &String| vault.secrets.get(key).is_some_and(|e| !e.shared.is_empty());
    let live = |vault: &Vault, key: &String| {
        vault
            .secrets
            .get(key)
            .is_some_and(|e| !e.shared.is_empty() || !e.grouped.is_empty())
    };
    let mut cut = Vec::new();
    for (name, grant) in grants.iter_mut() {
        let recorded = grant.clone();
        let keys =
            crate::save::shut_out_keys(merged, &grant.pubkey, &grant.scope, |k| shared(merged, k));
        let (kept, dropped): (Vec<String>, Vec<String>) = std::mem::take(&mut grant.scope)
            .into_iter()
            .partition(|k| shared(merged, k) && !keys.contains(k));
        grant.scope = kept;
        crate::save::drop_grant_copies(merged, &grant.pubkey, keys.iter().chain(&dropped));
        let lost: Vec<String> = keys.into_iter().filter(|k| live(merged, k)).collect();
        if lost.is_empty() {
            continue;
        }
        crate::mark_revoked(merged, &lost, now);
        let renew = !grant.scope.is_empty();
        cut.push(crate::save::PolicyCut {
            grant: name.clone(),
            way_back: crate::save::WayBack::of(&recorded, &grant.scope, &lost, renew, |k| {
                shared(merged, k)
            }),
            removed: !renew,
            expired: false,
            owed: lost.clone(),
            keys: lost,
        });
    }
    grants.retain(|_, grant| !grant.scope.is_empty());
    cut
}

/// The union of both sides' revoked grant sets (see
/// [`crate::types::Meta::revoked_grants`]), with canonical keys. A merge
/// never drops a revocation id.
fn union_revoked(ours: &Meta, theirs: &Meta) -> crate::types::RevokedGrants {
    let mut set = crate::trust::tombstoned(&ours.revoked_grants, None);
    for (key, ids) in crate::trust::tombstoned(&theirs.revoked_grants, None) {
        set.entry(key).or_default().extend(ids);
    }
    set
}

/// The revoked grant set a clean keyed merge writes: `meta`'s (the union of
/// both sides', see [`union_revoked`]) and the ids this machine saw
/// (`revoked_grants_seen`), less the ids it re-admitted, with a new
/// revocation id for each grant key that ours or theirs holds a grant record
/// for and the merged meta does not, unless an input already holds an id
/// for that key that this machine has not re-admitted.
fn merged_revoked_grants(
    meta: &Meta,
    sides: [&Meta; 2],
    pin: Option<&crate::pins::TrustPin>,
) -> crate::types::RevokedGrants {
    let keys = |m: &Meta| -> BTreeSet<String> {
        m.grants
            .values()
            .map(|g| crate::recipients::canonical_recipient(&g.pubkey).into_owned())
            .collect()
    };
    let held = crate::trust::tombstoned(&meta.revoked_grants, pin);
    let merged = keys(meta);
    let mut set = meta.revoked_grants.clone();
    let mut minted = BTreeSet::new();
    for key in sides.into_iter().flat_map(keys) {
        if !merged.contains(&key) && !held.contains_key(&key) && minted.insert(key.clone()) {
            set.entry(key)
                .or_default()
                .insert(crate::save::new_vault_id());
        }
    }
    crate::trust::tombstoned(&set, pin)
}

/// The meta of a two-way merge: ours', with a conflict for every entry of
/// each part (grants, names, groups, GitHub pins, signer registry) whose
/// presence or value differs between ours and theirs. Nothing else of
/// theirs is taken but its revocation ids (the revoked grant sets are
/// joined). The merged vault (ours) is left as it is, but for the cut the
/// agent policy makes in every merge (see [`cut_by_policy`]): a grant left
/// with no key leaves the recipients with a conflict, as in a three-way merge.
fn merge_meta_two_way(
    merged: &mut Vault,
    (ours, theirs): (&Meta, &Meta),
    conflicts: &mut Vec<MergeConflict>,
    cut: &mut Vec<crate::save::PolicyCut>,
) -> Meta {
    fn differ<V: PartialEq>(
        part: &str,
        ours: &BTreeMap<String, V>,
        theirs: &BTreeMap<String, V>,
        label: fn(&str) -> String,
        conflicts: &mut Vec<MergeConflict>,
    ) {
        let keys: BTreeSet<&String> = ours.keys().chain(theirs.keys()).collect();
        conflicts.extend(
            keys.into_iter()
                .filter(|k| ours.get(*k) != theirs.get(*k))
                .map(|k| MergeConflict {
                    field: format!("{part}.{}", label(k)),
                    reason: TWO_WAY.into(),
                }),
        );
    }
    fn names(meta: &Meta) -> BTreeMap<String, std::borrow::Cow<'_, str>> {
        meta.recipients
            .iter()
            .map(|(key, name)| {
                let name = if crate::github::display_user(name).is_some() {
                    std::borrow::Cow::Owned(name.to_ascii_lowercase())
                } else {
                    std::borrow::Cow::Borrowed(name.as_str())
                };
                (key.clone(), name)
            })
            .collect()
    }
    differ(
        "grants",
        &ours.grants,
        &theirs.grants,
        str::to_string,
        conflicts,
    );
    differ(
        "names",
        &names(ours),
        &names(theirs),
        recipient_label,
        conflicts,
    );
    differ(
        "groups",
        &crate::trust::canonical_groups(&ours.groups),
        &crate::trust::canonical_groups(&theirs.groups),
        str::to_string,
        conflicts,
    );
    differ(
        "github_pins",
        &github_pin_sets(ours),
        &github_pin_sets(theirs),
        str::to_string,
        conflicts,
    );
    differ(
        "signers",
        &ours.signers,
        &theirs.signers,
        crate::truncate_pubkey,
        conflicts,
    );
    let mut grants = ours.grants.clone();
    cut.extend(cut_by_policy(merged, &mut grants));
    remove_ungranted_agent_keys(merged, [None, Some(ours), Some(theirs)], &grants, conflicts);
    Meta {
        recipients: ours.recipients.clone(),
        github_pins: ours.github_pins.clone(),
        groups: ours.groups.clone(),
        grants,
        signers: ours.signers.clone(),
        // Revocations only narrow, so a two-way merge takes the union too:
        // a user who later takes this file keeps every id.
        revoked_grants: union_revoked(ours, theirs),
        ..Meta::default()
    }
}

/// Merge group membership three-way, one (group, member) pair at a time: a
/// member added or removed on one side follows that side. Without the
/// ancestor's meta (it is no authority), a member present on only one side is
/// a conflict and is left out, so a conflict never grants access.
fn merge_groups(
    base: Option<&Groups>,
    ours: &Groups,
    theirs: &Groups,
    conflicts: &mut Vec<MergeConflict>,
) -> Groups {
    fn pairs(groups: &Groups) -> BTreeSet<(&str, &str)> {
        groups
            .iter()
            .flat_map(|(name, members)| members.iter().map(|m| (name.as_str(), m.as_str())))
            .collect()
    }
    let (base, ours, theirs) = (base.map(pairs), pairs(ours), pairs(theirs));

    let mut merged = Groups::new();
    for &pair in ours.union(&theirs) {
        let (in_ours, in_theirs) = (ours.contains(&pair), theirs.contains(&pair));
        let keep = if in_ours == in_theirs {
            in_ours
        } else if let Some(base) = &base {
            // Exactly one side differs from base; take that side.
            if in_ours == base.contains(&pair) {
                in_theirs
            } else {
                in_ours
            }
        } else {
            conflicts.push(MergeConflict {
                field: format!("groups.{}", pair.0),
                reason: format!(
                    "member {} differs between the sides, and the common ancestor is not an authority on it",
                    recipient_label(pair.1)
                ),
            });
            false
        };
        if keep {
            merged
                .entry(pair.0.to_string())
                .or_default()
                .push(pair.1.to_string());
        }
    }
    merged
}

/// What [`merge_meta_entries`] keeps for an entry in conflict.
#[derive(Clone, Copy)]
enum OnConflict {
    /// Leave the entry out, so a conflict never grants or restores access.
    Drop,
    /// Keep ours' entry (or its absence), so a conflict never discards a
    /// check ours relies on, such as a GitHub key pin or a signer mapping.
    KeepOurs,
}

/// Merge one meta map three-way per entry: an entry added, changed or removed
/// on one side follows that side. Different changes on both sides (or any
/// difference when `base` is `None`, the ancestor being no authority) are a
/// conflict, resolved by `on_conflict`. `label` renders a key for the
/// conflict field.
fn merge_meta_entries<V: PartialEq + Clone>(
    field: &str,
    base: Option<&BTreeMap<String, V>>,
    ours: &BTreeMap<String, V>,
    theirs: &BTreeMap<String, V>,
    (label, on_conflict): (fn(&str) -> String, OnConflict),
    conflicts: &mut Vec<MergeConflict>,
) -> BTreeMap<String, V> {
    let keys: BTreeSet<&String> = ours.keys().chain(theirs.keys()).collect();
    let mut merged = BTreeMap::new();
    for key in keys {
        let (o, t) = (ours.get(key), theirs.get(key));
        let picked = if o == t {
            o
        } else {
            match base.map(|b| b.get(key)) {
                Some(b) if o == b => t,
                Some(b) if t == b => o,
                known => {
                    let reason = if known.is_some() {
                        "changed differently on both sides"
                    } else {
                        "differs between the sides, and the common ancestor is not an authority on it"
                    };
                    conflicts.push(MergeConflict {
                        field: format!("{field}.{}", label(key)),
                        reason: reason.into(),
                    });
                    match on_conflict {
                        OnConflict::Drop => None,
                        OnConflict::KeepOurs => o,
                    }
                }
            }
        };
        if let Some(value) = picked {
            merged.insert(key.clone(), value.clone());
        }
    }
    merged
}

/// An agent key whose grant did not survive the merge must not stay a plain
/// recipient: shared values are withheld from a key only while it has a grant
/// (`src/save.rs`), so the next write would encrypt every shared secret to it.
/// Remove such keys from the recipients and their scoped values, and flag it.
fn remove_ungranted_agent_keys(
    merged: &mut Vault,
    metas: [Option<&Meta>; 3],
    grants: &BTreeMap<String, crate::types::GrantEntry>,
    conflicts: &mut Vec<MergeConflict>,
) {
    let granted: BTreeSet<&str> = grants.values().map(|g| g.pubkey.as_str()).collect();
    let ungranted: BTreeSet<String> = metas
        .into_iter()
        .flatten()
        .flat_map(|m| m.grants.values().map(|g| g.pubkey.clone()))
        .filter(|pk| !granted.contains(pk.as_str()) && merged.recipients.contains(pk))
        .collect();
    for pk in &ungranted {
        conflicts.push(MergeConflict {
            field: format!("recipients.{}", recipient_label(pk)),
            reason:
                "agent key lost its grant in the merge; removed it (grant again if still needed)"
                    .into(),
        });
    }
    merged.recipients.retain(|pk| !ungranted.contains(pk));
    for entry in merged.secrets.values_mut() {
        entry.private.retain(|pk, _| !ungranted.contains(pk));
    }
}

/// Check every merged grouped ciphertext against the merged membership.
///
/// A ciphertext for a group that no longer exists is a conflict (the vault
/// would not verify). A ciphertext that a side added or changed is encrypted
/// to that side's members of the group; if the merged membership dropped any
/// of them, the value would stay readable by a removed member, so it is a
/// conflict and the ciphertext is dropped from the written file, making the
/// conflicted result safe to accept as-is.
fn check_grouped_ciphertexts(
    merged: &mut Vault,
    base: &Vault,
    sides: [(&str, &Vault, &Groups); 2],
    groups: &Groups,
    conflicts: &mut Vec<MergeConflict>,
) {
    let grouped = |vault: &Vault, key: &str, group: &str| -> Option<String> {
        vault.secrets.get(key)?.grouped.get(group).cloned()
    };
    let mut stale = Vec::new();
    for (key, entry) in &merged.secrets {
        for (group, ciphertext) in &entry.grouped {
            let members = groups.get(group);
            if members.is_none() {
                conflicts.push(MergeConflict {
                    field: format!("secrets.{key}"),
                    reason: format!("group {group} no longer exists after the merge"),
                });
            }
            if grouped(base, key, group).as_ref() == Some(ciphertext) {
                continue;
            }
            let stale_side = sides.iter().find(|(_, vault, side_groups)| {
                grouped(vault, key, group).as_ref() == Some(ciphertext)
                    && side_groups
                        .get(group)
                        .into_iter()
                        .flatten()
                        .any(|m| !members.is_some_and(|ms| ms.contains(m)))
            });
            if let Some((side, _, _)) = stale_side {
                conflicts.push(MergeConflict {
                    field: format!("secrets.{key}"),
                    reason: format!(
                        "{side} encrypted it to members of group {group} that the merge removed; dropped it, add it again after resolving"
                    ),
                });
                stale.push((key.clone(), group.clone()));
            }
        }
    }
    for (key, group) in stale {
        if let Some(entry) = merged.secrets.get_mut(&key) {
            entry.grouped.remove(&group);
            if entry.shared.is_empty() && entry.private.is_empty() && entry.grouped.is_empty() {
                merged.secrets.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A membership conflict says the change is only carried from the
    /// common ancestor only when both sides hold the ancestor's state. Here
    /// the result equals the ancestor because the merge dropped a member
    /// ours added whom theirs revoked, so ours differs: the other ending.
    #[test]
    fn a_conflict_is_carried_only_when_both_sides_hold_the_ancestor() {
        let groups = |m: &[&str]| -> Groups {
            [(
                "ops".to_string(),
                m.iter().map(|s| (*s).to_string()).collect(),
            )]
            .into()
        };
        let (base, ours, theirs) = (groups(&["a"]), groups(&["a", "c"]), groups(&["a"]));
        let pin = crate::pins::TrustPin::default();
        let carried =
            membership_conflict("ops", (".murk", &pin), [&ours, &theirs], Some(&base), &base);
        assert!(
            !carried.reason.contains("both sides only carry"),
            "{}",
            carried.reason
        );
        let both = membership_conflict("ops", (".murk", &pin), [&base, &base], Some(&base), &base);
        assert!(
            both.reason.contains("both sides only carry"),
            "{}",
            both.reason
        );
    }
    use crate::types::{SchemaEntry, SecretEntry, VAULT_VERSION, Vault};
    use std::collections::BTreeMap;

    fn base_vault() -> Vault {
        let mut schema = BTreeMap::new();
        schema.insert(
            "DB_URL".into(),
            SchemaEntry {
                description: "database url".into(),
                example: None,
                tags: vec![],
                ..Default::default()
            },
        );

        let mut secrets = BTreeMap::new();
        secrets.insert(
            "DB_URL".into(),
            SecretEntry {
                shared: "base-cipher-db".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        Vault {
            version: VAULT_VERSION.into(),
            created: "2026-01-01T00:00:00Z".into(),
            vault_name: ".murk".into(),
            repo: String::new(),
            vault_id: String::new(),
            generation: 0,
            agents: BTreeMap::new(),
            sig: None,
            recipients: vec!["age1alice".into(), "age1bob".into()],
            schema,
            policy: None,
            secrets,
            meta: "base-meta".into(),
        }
    }

    /// `base_vault()` serialized with recipient and ciphertext values that pass
    /// load-time validation, for tests that go through `run_merge_driver`.
    fn base_vault_json() -> String {
        let mut v = base_vault();
        v.recipients = vec![
            crate::testutil::AGE_PK.into(),
            crate::testutil::SSH_ED25519_PK.into(),
        ];
        for entry in v.secrets.values_mut() {
            entry.shared = "Y2lwaGVy".into();
        }
        v.meta = "bWV0YQ==".into();
        serde_json::to_string(&v).unwrap()
    }

    // -- Keyless comparison --

    #[test]
    fn same_covered_content_detects_each_field_and_ignores_recipient_order() {
        let ours = base_vault();

        let mut reordered = ours.clone();
        reordered.recipients.reverse();
        assert!(same_covered_content(&ours, &reordered));

        let mut recipients = ours.clone();
        recipients.recipients.push("age1carol".into());
        let mut schema = ours.clone();
        schema.schema.get_mut("DB_URL").unwrap().description = "changed".into();
        let mut secrets = ours.clone();
        secrets.secrets.get_mut("DB_URL").unwrap().shared = "other-cipher".into();
        let mut policy = ours.clone();
        policy.policy = Some(Policy::default());
        // The MAC hashes these alike, but the signed view does not.
        let mut empty_example = ours.clone();
        empty_example.schema.get_mut("DB_URL").unwrap().example = Some(String::new());

        for (what, other) in [
            ("recipients", &recipients),
            ("schema", &schema),
            ("secrets", &secrets),
            ("policy", &policy),
            ("empty example", &empty_example),
        ] {
            assert!(
                !same_covered_content(&ours, other),
                "{what} difference missed"
            );
        }
    }

    // -- Meta three-way merge --

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn meta_entries_take_a_one_sided_change_and_conflict_on_two() {
        let base = map(&[("kept", "1"), ("gone", "1"), ("both", "1")]);
        let ours = map(&[("kept", "1"), ("both", "ours"), ("new", "1")]);
        let theirs = map(&[("kept", "2"), ("gone", "1"), ("both", "theirs")]);

        let mut conflicts = Vec::new();
        let merged = merge_meta_entries(
            "grants",
            Some(&base),
            &ours,
            &theirs,
            (str::to_string, OnConflict::Drop),
            &mut conflicts,
        );
        // `gone` removed on ours stays removed; `both` conflicts and is left out.
        assert_eq!(merged, map(&[("kept", "2"), ("new", "1")]));
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].field, "grants.both");

        // KeepOurs resolves the same conflict to ours' entry.
        let merged = merge_meta_entries(
            "signers",
            Some(&base),
            &ours,
            &theirs,
            (str::to_string, OnConflict::KeepOurs),
            &mut Vec::new(),
        );
        assert_eq!(
            merged,
            map(&[("kept", "2"), ("both", "ours"), ("new", "1")])
        );
    }

    #[test]
    fn meta_entries_without_a_readable_base_conflict_on_any_difference() {
        let ours = map(&[("same", "1"), ("only_ours", "1")]);
        let theirs = map(&[("same", "1")]);
        let mut conflicts = Vec::new();

        let merged = merge_meta_entries(
            "grants",
            None,
            &ours,
            &theirs,
            (str::to_string, OnConflict::Drop),
            &mut conflicts,
        );

        assert_eq!(merged, map(&[("same", "1")]));
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].field, "grants.only_ours");
    }

    #[test]
    fn groups_merge_each_member_three_way() {
        let groups = |members: &[&str]| -> Groups {
            BTreeMap::from([(
                "ops".to_string(),
                members.iter().map(|m| (*m).to_string()).collect(),
            )])
        };
        let base = groups(&["alice", "bob"]);
        let mut conflicts = Vec::new();

        // Theirs removes bob, ours adds carol: both changes land.
        let merged = merge_groups(
            Some(&base),
            &groups(&["alice", "bob", "carol"]),
            &groups(&["alice"]),
            &mut conflicts,
        );
        assert_eq!(merged, groups(&["alice", "carol"]));
        assert!(conflicts.is_empty());

        // Without a base, a one-sided member is a conflict and gets no access.
        let merged = merge_groups(
            None,
            &groups(&["alice", "bob"]),
            &groups(&["alice"]),
            &mut conflicts,
        );
        assert_eq!(merged, groups(&["alice"]));
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].field, "groups.ops");
    }

    // -- No-change merge --

    #[test]
    fn merge_no_changes() {
        let base = base_vault();
        let r = merge_vaults(Base::Authority(&base), &base, &base);
        assert!(r.conflicts.is_empty());
        assert_eq!(r.vault.secrets.len(), 1);
        assert_eq!(r.vault.recipients.len(), 2);
    }

    // -- Ours-only changes --

    #[test]
    fn merge_ours_adds_secret() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets.insert(
            "API_KEY".into(),
            SecretEntry {
                shared: "ours-cipher-api".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );
        ours.schema.insert(
            "API_KEY".into(),
            SchemaEntry {
                description: "api key".into(),
                example: None,
                tags: vec![],
                ..Default::default()
            },
        );

        let r = merge_vaults(Base::Authority(&base), &ours, &base);
        assert!(r.conflicts.is_empty());
        assert!(r.vault.secrets.contains_key("API_KEY"));
        assert!(r.vault.schema.contains_key("API_KEY"));
        assert_eq!(r.vault.secrets.len(), 2);
    }

    // -- Theirs-only changes --

    #[test]
    fn merge_theirs_adds_secret() {
        let base = base_vault();
        let mut theirs = base.clone();
        theirs.secrets.insert(
            "STRIPE_KEY".into(),
            SecretEntry {
                shared: "theirs-cipher-stripe".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let r = merge_vaults(Base::Authority(&base), &base, &theirs);
        assert!(r.conflicts.is_empty());
        assert!(r.vault.secrets.contains_key("STRIPE_KEY"));
    }

    // -- Both add different keys --

    #[test]
    fn merge_both_add_different_keys() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets.insert(
            "API_KEY".into(),
            SecretEntry {
                shared: "ours-cipher-api".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let mut theirs = base.clone();
        theirs.secrets.insert(
            "STRIPE_KEY".into(),
            SecretEntry {
                shared: "theirs-cipher-stripe".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(r.conflicts.is_empty());
        assert!(r.vault.secrets.contains_key("API_KEY"));
        assert!(r.vault.secrets.contains_key("STRIPE_KEY"));
        assert!(r.vault.secrets.contains_key("DB_URL"));
        assert_eq!(r.vault.secrets.len(), 3);
    }

    // -- Both remove same key --

    #[test]
    fn merge_both_remove_same_key() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets.remove("DB_URL");
        let mut theirs = base.clone();
        theirs.secrets.remove("DB_URL");

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(r.conflicts.is_empty());
        assert!(!r.vault.secrets.contains_key("DB_URL"));
    }

    // -- Ours modifies, theirs unchanged --

    #[test]
    fn merge_ours_modifies_theirs_unchanged() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets.get_mut("DB_URL").unwrap().shared = "ours-new-cipher-db".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &base);
        assert!(r.conflicts.is_empty());
        assert_eq!(r.vault.secrets["DB_URL"].shared, "ours-new-cipher-db");
    }

    // -- Theirs modifies, ours unchanged --

    #[test]
    fn merge_theirs_modifies_ours_unchanged() {
        let base = base_vault();
        let mut theirs = base.clone();
        theirs.secrets.get_mut("DB_URL").unwrap().shared = "theirs-new-cipher-db".into();

        let r = merge_vaults(Base::Authority(&base), &base, &theirs);
        assert!(r.conflicts.is_empty());
        assert_eq!(r.vault.secrets["DB_URL"].shared, "theirs-new-cipher-db");
    }

    // -- Conflicts --

    #[test]
    fn merge_both_modify_same_secret() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets.get_mut("DB_URL").unwrap().shared = "ours-new".into();
        let mut theirs = base.clone();
        theirs.secrets.get_mut("DB_URL").unwrap().shared = "theirs-new".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.conflicts[0].field.contains("DB_URL"));
        // Takes ours on conflict.
        assert_eq!(r.vault.secrets["DB_URL"].shared, "ours-new");
    }

    #[test]
    fn merge_both_add_same_key() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets.insert(
            "NEW_KEY".into(),
            SecretEntry {
                shared: "ours-cipher".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );
        let mut theirs = base.clone();
        theirs.secrets.insert(
            "NEW_KEY".into(),
            SecretEntry {
                shared: "theirs-cipher".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.conflicts[0].field.contains("NEW_KEY"));
    }

    #[test]
    fn merge_remove_vs_modify() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets.get_mut("DB_URL").unwrap().shared = "ours-modified".into();
        let mut theirs = base.clone();
        theirs.secrets.remove("DB_URL");

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert_eq!(r.conflicts.len(), 1);
        assert!(
            r.conflicts[0]
                .reason
                .contains("modified on our side but removed on theirs")
        );
    }

    // -- Recipients --

    #[test]
    fn merge_recipient_added_one_side_conflicts() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.recipients.push("age1charlie".into());

        let r = merge_vaults(Base::Authority(&base), &ours, &base);
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.conflicts[0].reason.contains("added on one side"));
        // Recipient is still included (safer to keep than drop).
        assert!(r.vault.recipients.contains(&"age1charlie".to_string()));
    }

    #[test]
    fn merge_recipient_label_handles_multibyte() {
        // A recipient whose 12th byte lands mid-codepoint must not panic the
        // conflict-label formatter. `theirs` recipients are unvalidated, so this
        // is adversarial input reachable through the merge driver.
        let base = base_vault();
        let mut ours = base.clone();
        ours.recipients.push("age1aaaaaaañ".into());

        let r = merge_vaults(Base::Authority(&base), &ours, &base);
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.conflicts[0].field.starts_with("recipients."));
    }

    #[test]
    fn merge_recipient_added_both_same() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.recipients.push("age1charlie".into());
        let mut theirs = base.clone();
        theirs.recipients.push("age1charlie".into());

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(r.conflicts.is_empty());
        assert_eq!(
            r.vault
                .recipients
                .iter()
                .filter(|r| *r == "age1charlie")
                .count(),
            1
        );
    }

    #[test]
    fn merge_recipient_removed_one_side_conflicts() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.recipients.retain(|r| r != "age1bob");

        let r = merge_vaults(Base::Authority(&base), &ours, &base);
        // One-sided removal should conflict — recipient kept for safety.
        assert!(!r.conflicts.is_empty());
        assert!(r.vault.recipients.contains(&"age1bob".to_string()));
    }

    #[test]
    fn merge_recipient_removed_both_sides_ok() {
        let base = base_vault();
        let mut ours = base.clone();
        let mut theirs = base.clone();
        ours.recipients.retain(|r| r != "age1bob");
        theirs.recipients.retain(|r| r != "age1bob");

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(r.conflicts.is_empty());
        assert!(!r.vault.recipients.contains(&"age1bob".to_string()));
    }

    // -- Schema --

    #[test]
    fn merge_schema_different_keys() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.schema.insert(
            "API_KEY".into(),
            SchemaEntry {
                description: "api".into(),
                example: None,
                tags: vec![],
                ..Default::default()
            },
        );
        let mut theirs = base.clone();
        theirs.schema.insert(
            "STRIPE".into(),
            SchemaEntry {
                description: "stripe".into(),
                example: None,
                tags: vec![],
                ..Default::default()
            },
        );

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(r.conflicts.is_empty());
        assert!(r.vault.schema.contains_key("API_KEY"));
        assert!(r.vault.schema.contains_key("STRIPE"));
    }

    #[test]
    fn merge_schema_same_key_conflict() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.schema.get_mut("DB_URL").unwrap().description = "ours desc".into();
        let mut theirs = base.clone();
        theirs.schema.get_mut("DB_URL").unwrap().description = "theirs desc".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.conflicts[0].field.contains("schema.DB_URL"));
    }

    // -- Scoped --

    #[test]
    fn merge_scoped_different_pubkeys() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "alice-scope".into());
        let mut theirs = base.clone();
        theirs
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1bob".into(), "bob-scope".into());

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(r.conflicts.is_empty());
        let entry = &r.vault.secrets["DB_URL"];
        assert_eq!(entry.private["age1alice"], "alice-scope");
        assert_eq!(entry.private["age1bob"], "bob-scope");
    }

    #[test]
    fn merge_scoped_both_modify_same() {
        let mut base = base_vault();
        base.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "base-scope".into());

        let mut ours = base.clone();
        ours.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "ours-scope".into());
        let mut theirs = base.clone();
        theirs
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "theirs-scope".into());

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert_eq!(r.conflicts.len(), 1);
        assert!(r.conflicts[0].field.contains("private"));
        assert!(r.conflicts[0].reason.contains("private entry"));
    }

    #[test]
    fn merge_scoped_add_vs_base_key_removal() {
        let base = base_vault();

        // Ours: remove the base key entirely.
        let mut ours = base.clone();
        ours.secrets.remove("DB_URL");
        ours.schema.remove("DB_URL");

        // Theirs: add a scoped entry on the same key (shared unchanged).
        let mut theirs = base.clone();
        theirs
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "alice-scoped".into());

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        // Ours removed the key, theirs kept it — conflict.
        // Schema removal conflicts, secret kept because theirs modified (added scoped).
        assert!(!r.conflicts.is_empty());
        assert!(r.vault.secrets.contains_key("DB_URL"));
    }

    #[test]
    fn merge_scoped_add_vs_base_key_modification() {
        let base = base_vault();

        // Ours: remove the base key entirely.
        let mut ours = base.clone();
        ours.secrets.remove("DB_URL");
        ours.schema.remove("DB_URL");

        // Theirs: modify the shared value AND add scoped.
        let mut theirs = base.clone();
        theirs.secrets.get_mut("DB_URL").unwrap().shared = "theirs-modified".into();
        theirs
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "alice-scoped".into());

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        // Theirs modified shared, ours removed — conflicts for both secrets and schema.
        assert!(!r.conflicts.is_empty());
        assert!(r.conflicts.iter().any(|c| c.reason.contains("removed")));
    }

    // -- Recipient change + secret addition --

    #[test]
    fn merge_ours_changes_recipients_theirs_adds_key() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.recipients.push("age1charlie".into());
        ours.secrets.get_mut("DB_URL").unwrap().shared = "ours-reencrypted-db".into();

        let mut theirs = base.clone();
        theirs.secrets.insert(
            "NEW_KEY".into(),
            SecretEntry {
                shared: "theirs-new".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        // One-sided recipient addition now conflicts.
        assert!(
            r.conflicts
                .iter()
                .any(|c| c.reason.contains("added on one side"))
        );
        assert_eq!(r.vault.secrets["DB_URL"].shared, "ours-reencrypted-db");
        assert!(r.vault.secrets.contains_key("NEW_KEY"));
        assert!(r.vault.recipients.contains(&"age1charlie".to_string()));
    }

    // -- Meta handling --

    #[test]
    fn merge_takes_ours_meta() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.meta = "ours-meta".into();
        let mut theirs = base.clone();
        theirs.meta = "theirs-meta".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert_eq!(r.vault.meta, "ours-meta");
    }

    // -- run_merge_driver parses and delegates --

    #[test]
    fn run_merge_driver_invalid_base() {
        let result = run_merge_driver("not json", "{}", "{}", ".murk");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("parsing base"));
    }

    #[test]
    fn run_merge_driver_invalid_ours() {
        let base = base_vault_json();
        let result = run_merge_driver(&base, "not json", &base, ".murk");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("parsing ours"));
    }

    #[test]
    fn run_merge_driver_invalid_theirs() {
        let base = base_vault_json();
        let result = run_merge_driver(&base, &base, "not json", ".murk");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("parsing theirs"));
    }

    #[test]
    fn run_merge_driver_clean_no_changes() {
        // Hold ENV_LOCK: a key set by a concurrent test would make the driver
        // try (and fail) to decrypt these placeholder metas, a conflict.
        let _env = crate::testutil::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let base = base_vault_json();
        let output = run_merge_driver(&base, &base, &base, ".murk").unwrap();
        assert!(output.result.conflicts.is_empty());
    }

    #[test]
    fn a_keyless_merge_never_writes_a_vault_above_the_generation_limit() {
        // Every side above the limit, nothing else changed: without a key the
        // merge would write ours' counter back, a vault every machine refuses.
        let _env = crate::testutil::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let mut v: Vault = serde_json::from_str(&base_vault_json()).unwrap();
        v.generation = u64::MAX;
        v.vault_id = "00112233445566778899aabbccddeeff".into();
        let json = serde_json::to_string(&v).unwrap();
        let output = run_merge_driver(&json, &json, &json, ".murk").unwrap();
        assert!(output.result.conflicts.is_empty());
        assert!(output.needs_key.is_some(), "merged clean above the limit");
    }

    #[test]
    fn a_keyless_merge_at_exactly_the_generation_limit_is_written() {
        // The limit itself is a counter every machine accepts, so a keyless
        // merge of unchanged sides there still writes ours back; one past it
        // is refused.
        use crate::trust::MAX_GENERATION;

        let _env = crate::testutil::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let mut v: Vault = serde_json::from_str(&base_vault_json()).unwrap();
        v.vault_id = "00112233445566778899aabbccddeeff".into();
        let merge_at = |generation: u64, v: &mut Vault| {
            v.generation = generation;
            let json = serde_json::to_string(&*v).unwrap();
            run_merge_driver(&json, &json, &json, ".murk").unwrap()
        };

        let at_limit = merge_at(MAX_GENERATION, &mut v);
        assert!(at_limit.result.conflicts.is_empty());
        assert!(at_limit.needs_key.is_none(), "{:?}", at_limit.needs_key);
        assert!(at_limit.writes_result());

        let past_limit = merge_at(MAX_GENERATION + 1, &mut v);
        assert!(past_limit.result.conflicts.is_empty());
        assert!(
            past_limit.needs_key.is_some(),
            "merged clean above the limit"
        );
        assert!(!past_limit.writes_result());
    }

    #[test]
    fn a_keyless_merge_never_takes_a_header_change_from_theirs() {
        // The MAC and signature cover `generation` and `vault_id`. Without a
        // key nothing is re-MACed, so a theirs that changed either (and
        // nothing else) must not merge clean, and the written vault keeps
        // ours' counter, never one above the limit.
        let _env = crate::testutil::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = crate::testutil::temp_home();
        let mut base: Vault = serde_json::from_str(&base_vault_json()).unwrap();
        base.generation = 3;
        base.vault_id = "00112233445566778899aabbccddeeff".into();
        let json = |v: &Vault| serde_json::to_string(v).unwrap();
        let other_id = "ffeeddccbbaa99887766554433221100";
        for (what, generation, vault_id) in [
            ("one past base", base.generation + 1, base.vault_id.as_str()),
            ("u64::MAX", u64::MAX, base.vault_id.as_str()),
            ("vault id", base.generation, other_id),
        ] {
            let mut theirs = base.clone();
            theirs.generation = generation;
            theirs.vault_id = vault_id.into();
            let output =
                run_merge_driver(&json(&base), &json(&base), &json(&theirs), ".murk").unwrap();
            assert!(!output.meta_regenerated);
            assert!(output.needs_key.is_some(), "{what}: merged clean");
            assert_eq!(output.result.vault.generation, base.generation, "{what}");
            assert_eq!(output.result.vault.vault_id, base.vault_id, "{what}");
        }
        // A conflicted keyless merge writes the merged file too (for the user
        // to resolve): still with ours' counter.
        let mut ours = base.clone();
        ours.secrets.get_mut("DB_URL").unwrap().shared = "b3Vycw==".into();
        let mut theirs = base.clone();
        theirs.secrets.get_mut("DB_URL").unwrap().shared = "dGhlaXJz".into();
        theirs.generation = u64::MAX;
        let output = run_merge_driver(&json(&base), &json(&ours), &json(&theirs), ".murk").unwrap();
        assert!(!output.result.conflicts.is_empty());
        assert_eq!(output.result.vault.generation, ours.generation);
    }

    // -- Static field preservation --

    #[test]
    fn merge_preserves_ours_static_fields() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.vault_name = "custom.murk".into();
        ours.repo = "https://github.com/test/repo".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &base);
        assert_eq!(r.vault.vault_name, "custom.murk");
        assert_eq!(r.vault.repo, "https://github.com/test/repo");
        assert_eq!(r.vault.version, VAULT_VERSION);
    }

    // -- Both sides remove same recipient --

    #[test]
    fn merge_both_remove_same_recipient() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.recipients.retain(|r| r != "age1bob");
        let mut theirs = base.clone();
        theirs.recipients.retain(|r| r != "age1bob");

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(!r.vault.recipients.contains(&"age1bob".to_string()));
        // Both removed same recipient — should not conflict.
        assert!(
            !r.conflicts.iter().any(|c| c.reason.contains("recipient")),
            "removing same recipient from both sides should not conflict"
        );
    }

    // -- Empty vault merge --

    #[test]
    fn merge_empty_vaults() {
        let empty = Vault {
            version: VAULT_VERSION.into(),
            created: "2026-01-01T00:00:00Z".into(),
            vault_name: ".murk".into(),
            repo: String::new(),
            vault_id: String::new(),
            generation: 0,
            agents: BTreeMap::new(),
            sig: None,
            recipients: vec!["age1alice".into()],
            schema: BTreeMap::new(),
            policy: None,
            secrets: BTreeMap::new(),
            meta: String::new(),
        };
        let r = merge_vaults(Base::Authority(&empty), &empty, &empty);
        assert!(r.conflicts.is_empty());
        assert!(r.vault.secrets.is_empty());
    }

    // -- Schema merge: description changes --

    #[test]
    fn merge_schema_ours_changes_description() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.schema.get_mut("DB_URL").unwrap().description = "updated desc".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &base);
        assert_eq!(r.vault.schema["DB_URL"].description, "updated desc");
        assert!(r.conflicts.is_empty());
    }

    #[test]
    fn merge_schema_both_change_description_takes_ours() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.schema.get_mut("DB_URL").unwrap().description = "ours desc".into();
        let mut theirs = base.clone();
        theirs.schema.get_mut("DB_URL").unwrap().description = "theirs desc".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        // Both changed the same schema entry — ours wins (schema conflicts are
        // reported but the merge still produces a result).
        assert_eq!(r.vault.schema["DB_URL"].description, "ours desc");
    }

    // -- Policy merge --

    fn policy(tags: &[&str]) -> Policy {
        Policy {
            agent_allow_tags: tags.iter().map(|t| (*t).to_string()).collect(),
        }
    }

    #[test]
    fn merge_policy_takes_the_side_that_changed() {
        // Only theirs set a policy — it must be kept, not silently dropped.
        let base = base_vault();
        let mut theirs = base_vault();
        theirs.policy = Some(policy(&["agents"]));
        let r = merge_vaults(Base::Authority(&base), &base, &theirs);
        assert_eq!(r.vault.policy, Some(policy(&["agents"])));
        assert!(!r.conflicts.iter().any(|c| c.field == "policy"));
    }

    #[test]
    fn merge_policy_conflict_when_both_change() {
        let base = base_vault();
        let mut ours = base_vault();
        ours.policy = Some(policy(&["agents"]));
        let mut theirs = base_vault();
        theirs.policy = Some(policy(&["dev"]));
        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        // Divergent change is flagged, not silently resolved; ours is kept.
        assert!(r.conflicts.iter().any(|c| c.field == "policy"));
        assert_eq!(r.vault.policy, Some(policy(&["agents"])));
    }

    // -- merge_btree (schema) key-level resolution --

    #[test]
    fn merge_schema_both_add_same_key_no_conflict() {
        let base = base_vault();
        let entry = SchemaEntry {
            description: "new".into(),
            example: None,
            tags: vec![],
            ..Default::default()
        };
        let mut ours = base.clone();
        ours.schema.insert("NEW".into(), entry.clone());
        let mut theirs = base.clone();
        theirs.schema.insert("NEW".into(), entry.clone());

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            r.conflicts.is_empty(),
            "identical add must not conflict: {:?}",
            r.conflicts
        );
        assert!(r.vault.schema.contains_key("NEW"));
    }

    #[test]
    fn merge_schema_both_change_to_same_value_no_conflict() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.schema.get_mut("DB_URL").unwrap().description = "converged".into();
        let mut theirs = base.clone();
        theirs.schema.get_mut("DB_URL").unwrap().description = "converged".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            !r.conflicts.iter().any(|c| c.field.contains("schema")),
            "identical change must not conflict: {:?}",
            r.conflicts
        );
        assert_eq!(r.vault.schema["DB_URL"].description, "converged");
    }

    #[test]
    fn merge_schema_theirs_changes_ours_unchanged_takes_theirs() {
        let base = base_vault();
        let mut theirs = base.clone();
        theirs.schema.get_mut("DB_URL").unwrap().description = "theirs desc".into();

        let r = merge_vaults(Base::Authority(&base), &base, &theirs);
        assert!(r.conflicts.is_empty());
        // Ours untouched, theirs changed — theirs value wins.
        assert_eq!(r.vault.schema["DB_URL"].description, "theirs desc");
    }

    #[test]
    fn merge_schema_removed_one_side_unchanged_other_conflicts() {
        // A schema-only key isolates the merge_btree removal path (no secret).
        let mut base = base_vault();
        base.schema.insert(
            "TAGGED".into(),
            SchemaEntry {
                description: "d".into(),
                example: None,
                tags: vec![],
                ..Default::default()
            },
        );

        // Theirs removes it; ours leaves it unchanged → conflict, key kept.
        let ours = base.clone();
        let mut theirs = base.clone();
        theirs.schema.remove("TAGGED");
        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            r.conflicts.iter().any(|c| c.field == "schema.TAGGED"),
            "removal-vs-unchanged must conflict: {:?}",
            r.conflicts
        );
        assert!(r.vault.schema.contains_key("TAGGED"));

        // Symmetric: ours removes, theirs unchanged.
        let mut ours2 = base.clone();
        ours2.schema.remove("TAGGED");
        let theirs2 = base.clone();
        let r2 = merge_vaults(Base::Authority(&base), &ours2, &theirs2);
        assert!(r2.conflicts.iter().any(|c| c.field == "schema.TAGGED"));
        assert!(r2.vault.schema.contains_key("TAGGED"));
    }

    #[test]
    fn merge_schema_removed_one_side_modified_other_keeps_modified() {
        // A schema-only key isolates the merge_btree modify-vs-delete path
        // (no secret entry involved).
        let mut base = base_vault();
        base.schema.insert(
            "TAGGED".into(),
            SchemaEntry {
                description: "d".into(),
                example: None,
                tags: vec![],
                ..Default::default()
            },
        );

        // Ours modifies the key; theirs deletes it — the modification must
        // survive, not be silently dropped, and must be flagged.
        let mut ours = base.clone();
        ours.schema.get_mut("TAGGED").unwrap().description = "ours-modified".into();
        let mut theirs = base.clone();
        theirs.schema.remove("TAGGED");

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            r.conflicts.iter().any(|c| c.field == "schema.TAGGED"
                && c.reason
                    .contains("removed on one side, modified on the other")),
            "modify-vs-delete must conflict, not silently drop: {:?}",
            r.conflicts
        );
        assert_eq!(
            r.vault.schema.get("TAGGED").map(|s| s.description.as_str()),
            Some("ours-modified"),
            "the modified value must survive"
        );

        // Symmetric: theirs modifies, ours deletes.
        let mut ours2 = base.clone();
        ours2.schema.remove("TAGGED");
        let mut theirs2 = base.clone();
        theirs2.schema.get_mut("TAGGED").unwrap().description = "theirs-modified".into();

        let r2 = merge_vaults(Base::Authority(&base), &ours2, &theirs2);
        assert!(
            r2.conflicts.iter().any(|c| c.field == "schema.TAGGED"
                && c.reason
                    .contains("removed on one side, modified on the other")),
            "conflicts: {:?}",
            r2.conflicts
        );
        assert_eq!(
            r2.vault
                .schema
                .get("TAGGED")
                .map(|s| s.description.as_str()),
            Some("theirs-modified"),
            "the modified value must survive"
        );
    }

    // -- merge_scoped (private) entry resolution --

    #[test]
    fn merge_scoped_both_add_same_entry_no_conflict() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "same-scope".into());
        let mut theirs = base.clone();
        theirs
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "same-scope".into());

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            r.conflicts.is_empty(),
            "identical scoped add must not conflict: {:?}",
            r.conflicts
        );
        assert_eq!(r.vault.secrets["DB_URL"].private["age1alice"], "same-scope");
    }

    #[test]
    fn merge_scoped_modified_vs_removed_conflicts() {
        let mut base = base_vault();
        base.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "base-scope".into());

        // Ours modifies the scoped entry; theirs removes it → conflict, ours kept.
        let mut ours = base.clone();
        ours.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "ours-scope".into());
        let mut theirs = base.clone();
        theirs
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .remove("age1alice");
        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            r.conflicts.iter().any(|c| c
                .reason
                .contains("modified on our side but removed on theirs")),
            "conflicts: {:?}",
            r.conflicts
        );
        assert_eq!(
            r.vault.secrets["DB_URL"]
                .private
                .get("age1alice")
                .map(String::as_str),
            Some("ours-scope")
        );

        // Symmetric: ours removes, theirs modifies → conflict, theirs kept.
        let mut ours2 = base.clone();
        ours2
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .remove("age1alice");
        let mut theirs2 = base.clone();
        theirs2
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "theirs-scope".into());
        let r2 = merge_vaults(Base::Authority(&base), &ours2, &theirs2);
        assert!(
            r2.conflicts.iter().any(|c| c
                .reason
                .contains("removed on our side but modified on theirs")),
            "conflicts: {:?}",
            r2.conflicts
        );
        assert_eq!(
            r2.vault.secrets["DB_URL"]
                .private
                .get("age1alice")
                .map(String::as_str),
            Some("theirs-scope")
        );
    }

    #[test]
    fn merge_scoped_theirs_change_and_identical_change() {
        let mut base = base_vault();
        base.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "base-scope".into());

        // Theirs changes the scoped entry, ours unchanged → theirs wins.
        let mut theirs = base.clone();
        theirs
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "theirs-scope".into());
        let r = merge_vaults(Base::Authority(&base), &base, &theirs);
        assert!(r.conflicts.is_empty(), "conflicts: {:?}", r.conflicts);
        assert_eq!(
            r.vault.secrets["DB_URL"].private["age1alice"],
            "theirs-scope"
        );

        // Both change the scoped entry to the SAME value → no conflict.
        let mut ours2 = base.clone();
        ours2
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "converged".into());
        let mut theirs2 = base.clone();
        theirs2
            .secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "converged".into());
        let r2 = merge_vaults(Base::Authority(&base), &ours2, &theirs2);
        assert!(
            r2.conflicts.is_empty(),
            "identical scoped change must not conflict: {:?}",
            r2.conflicts
        );
        assert_eq!(r2.vault.secrets["DB_URL"].private["age1alice"], "converged");
    }

    // -- merge_secrets_normal: removed-vs-unchanged reason --

    #[test]
    fn merge_secret_removed_ours_unchanged_theirs_reports_unchanged() {
        let base = base_vault();
        // Ours removes DB_URL; theirs leaves it exactly as base.
        let mut ours = base.clone();
        ours.secrets.remove("DB_URL");
        ours.schema.remove("DB_URL");
        let theirs = base.clone();

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            r.conflicts.iter().any(|c| c.field == "secrets.DB_URL"
                && c.reason
                    .contains("removed on one side, unchanged on the other")),
            "conflicts: {:?}",
            r.conflicts
        );
        assert!(r.vault.secrets.contains_key("DB_URL"));
    }

    // -- merge_secrets_with_reencrypted_side: stable-side private/grouped edits --

    #[test]
    fn merge_reencrypted_side_private_edit_not_silently_dropped() {
        let mut base = base_vault();
        base.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "base-scope".into());

        // Ours (the stable side) edits the private ciphertext.
        let mut ours = base.clone();
        ours.secrets
            .get_mut("DB_URL")
            .unwrap()
            .private
            .insert("age1alice".into(), "ours-edited-scope".into());

        // Theirs re-encrypts: recipient set changes, so its ciphertext is the
        // new baseline and can't be compared against base for edits.
        let mut theirs = base.clone();
        theirs.recipients.push("age1charlie".into());
        theirs.secrets.get_mut("DB_URL").unwrap().shared = "theirs-reencrypted-db".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            r.conflicts.iter().any(|c| c.field == "secrets.DB_URL"
                && c.reason
                    .contains("modified on ours side while recipients changed on the other")),
            "a private-tier edit on the stable side must not be silently dropped: {:?}",
            r.conflicts
        );
    }

    #[test]
    fn merge_reencrypted_side_grouped_edit_not_silently_dropped() {
        let mut base = base_vault();
        base.secrets
            .get_mut("DB_URL")
            .unwrap()
            .grouped
            .insert("team".into(), "base-group-scope".into());

        // Ours (the stable side) edits the grouped ciphertext.
        let mut ours = base.clone();
        ours.secrets
            .get_mut("DB_URL")
            .unwrap()
            .grouped
            .insert("team".into(), "ours-edited-group-scope".into());

        // Theirs re-encrypts: recipient set changes.
        let mut theirs = base.clone();
        theirs.recipients.push("age1charlie".into());
        theirs.secrets.get_mut("DB_URL").unwrap().shared = "theirs-reencrypted-db".into();

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        assert!(
            r.conflicts.iter().any(|c| c.field == "secrets.DB_URL"
                && c.reason
                    .contains("modified on ours side while recipients changed on the other")),
            "a grouped-tier edit on the stable side must not be silently dropped: {:?}",
            r.conflicts
        );
    }

    // -- merge_secrets_both_reencrypted: key-level union when both re-encrypt --

    #[test]
    fn merge_both_change_recipients_merges_secret_keys() {
        let base = base_vault();
        let mut ours = base.clone();
        ours.recipients.push("age1charlie".into());
        ours.secrets.get_mut("DB_URL").unwrap().shared = "ours-reenc-db".into();
        ours.secrets.insert(
            "OURS_KEY".into(),
            SecretEntry {
                shared: "ours-only".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );
        let mut theirs = base.clone();
        theirs.recipients.push("age1dave".into());
        theirs.secrets.get_mut("DB_URL").unwrap().shared = "theirs-reenc-db".into();
        theirs.secrets.insert(
            "THEIRS_KEY".into(),
            SecretEntry {
                shared: "theirs-only".into(),
                private: BTreeMap::new(),
                grouped: std::collections::BTreeMap::default(),
            },
        );

        let r = merge_vaults(Base::Authority(&base), &ours, &theirs);
        // Both re-encrypted: a base key takes ours; each side's added key survives.
        assert_eq!(r.vault.secrets["DB_URL"].shared, "ours-reenc-db");
        assert!(r.vault.secrets.contains_key("OURS_KEY"));
        assert!(r.vault.secrets.contains_key("THEIRS_KEY"));
    }

    // -- recipient_label: conflict field names the truncated pubkey --

    #[test]
    fn merge_recipient_conflict_label_is_truncated_pubkey() {
        let base = base_vault();
        let mut ours = base.clone();
        // Longer than the 12-char label window.
        ours.recipients.push("age1charlie9999".into());
        let r = merge_vaults(Base::Authority(&base), &ours, &base);
        assert!(
            r.conflicts
                .iter()
                .any(|c| c.field == "recipients.age1charlie9"),
            "conflict field must be the 12-char-truncated pubkey: {:?}",
            r.conflicts
        );
    }

    /// Give `vault` a valid meta for `meta`: fresh MAC, signed by `identity`,
    /// encrypted to the vault's recipients — a side the authenticity gate
    /// accepts once its signer is trusted (see [`trusting`]).
    fn seal(vault: &mut Vault, meta: &crate::types::Meta, identity: &crate::crypto::MurkIdentity) {
        let mut meta = meta.clone();
        let key_hex = crate::generate_mac_key();
        let key = crate::decode_mac_key(&key_hex).unwrap();
        meta.mac = crate::compute_mac(vault, &meta.groups, &meta.grants, Some(&key));
        meta.mac_key = Some(key_hex);
        meta.sig = None;
        crate::register_signer(vault, &mut meta.signers, identity);
        let recipients = crate::parse_recipients(&vault.recipients).unwrap();
        vault.meta =
            crate::encrypt_value(&serde_json::to_vec(&meta).unwrap(), &recipients).unwrap();
        vault.version = crate::types::VAULT_VERSION.into();
        vault.sig = None;
        vault.sig = crate::sign_vault(vault, identity);
    }

    /// Run `f` with `key` as MURK_KEY and `pubkey` as the only trusted signer,
    /// with no trust pin read or written. Caller holds ENV_LOCK.
    fn trusting<T>(key: &str, pubkey: &str, f: impl FnOnce() -> T) -> T {
        let vk = crate::crypto::parse_identity(key)
            .unwrap()
            .signing_key()
            .unwrap()
            .verifying_key();
        unsafe {
            std::env::set_var("MURK_KEY", key);
            std::env::set_var("MURK_TRUSTED_SIGNERS", format!("{pubkey}:{vk}"));
            std::env::set_var("MURK_NO_SIGNER_PIN", "1");
        }
        let out = f();
        unsafe {
            std::env::remove_var("MURK_KEY");
            std::env::remove_var("MURK_TRUSTED_SIGNERS");
            std::env::remove_var("MURK_NO_SIGNER_PIN");
        }
        out
    }

    /// A keyed merge as the driver runs it, with the key from MURK_KEY:
    /// the merge result and whether it was sealed. Caller holds ENV_LOCK.
    fn keyed(base: &Vault, ours: &Vault, theirs: &Vault, vault_path: &str) -> (MergeResult, bool) {
        let identity = merge_identity().expect("MURK_KEY is set");
        let (result, sealed) = merge_keyed(base, ours, theirs, vault_path, &identity).unwrap();
        (result, sealed.is_some())
    }

    // -- regenerate_meta: rebuilds names, prunes stale groups --

    #[test]
    fn regenerate_meta_rebuilds_names_and_prunes_stale_groups() {
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let (secret, pubkey) = generate_keypair();
        let identity = make_identity(&secret);

        // Meta with a name for pubkey, a live group, and a stale group whose
        // only member is no longer a recipient of the merged vault.
        let source_meta = crate::types::Meta {
            recipients: std::collections::HashMap::from([(pubkey.clone(), "alice".to_string())]),
            groups: BTreeMap::from([
                ("team".to_string(), vec![pubkey.clone()]),
                (
                    "ghost".to_string(),
                    vec![crate::testutil::AGE_PK.to_string()],
                ),
            ]),
            ..Default::default()
        };

        let mut ours = base_vault();
        ours.recipients = vec![pubkey.clone()];
        seal(&mut ours, &source_meta, &identity);
        let theirs = ours.clone();

        let (result, out) = trusting(&secret, &pubkey, || keyed(&ours, &ours, &theirs, ".murk"));
        let merged = result.vault;

        assert!(out, "{:?}", result.conflicts);
        let meta = crate::decrypt_meta(&merged, &identity)
            .unwrap()
            .expect("merged meta must decrypt");
        assert!(
            merged.sig.is_some(),
            "a keyed merge of trusted sides is signed"
        );
        assert_eq!(
            meta.recipients.get(&pubkey).map(String::as_str),
            Some("alice")
        );
        // Live group survives; the stale group is pruned to empty and dropped.
        assert!(meta.groups.contains_key("team"), "live group must survive");
        assert!(
            !meta.groups.contains_key("ghost"),
            "stale now-empty group must be pruned"
        );
    }

    #[test]
    fn merge_refuses_a_theirs_that_drops_a_group_still_in_use() {
        // Base has group ops; ours adds S to it; theirs deletes the group.
        // Every side is genuine, and the merge still must not keep S's
        // ciphertext for a group that no longer exists.
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (secret, pubkey) = generate_keypair();
        let identity = make_identity(&secret);
        let with_ops = crate::types::Meta {
            groups: BTreeMap::from([("ops".to_string(), vec![pubkey.clone()])]),
            ..Default::default()
        };

        let mut base = base_vault();
        base.recipients = vec![pubkey.clone()];
        base.generation = 1;
        base.vault_id = "00112233445566778899aabbccddeeff".into();
        let mut ours = base.clone();
        let mut theirs = base.clone();
        seal(&mut base, &with_ops, &identity);
        ours.generation = 2;
        ours.secrets.insert(
            "S".to_string(),
            SecretEntry {
                grouped: BTreeMap::from([("ops".to_string(), "Y2lwaGVy".to_string())]),
                ..Default::default()
            },
        );
        seal(&mut ours, &with_ops, &identity);
        theirs.generation = 2;
        seal(&mut theirs, &crate::types::Meta::default(), &identity);
        let (result, regenerated) =
            trusting(&secret, &pubkey, || keyed(&base, &ours, &theirs, ".murk"));

        assert!(
            result.conflicts.iter().any(|c| c.field == "secrets.S"),
            "{:?}",
            result.conflicts
        );
        assert!(!regenerated, "a conflicted merge must not get a fresh MAC");
        assert_eq!(result.vault.meta, ours.meta);
    }

    /// R-I20-b, seeded arm: the merge result still has group `ops`, but its
    /// only member, bob, is no longer a recipient, so nobody in the vault can
    /// read `GROUP_K`. The ancestor is not an authority, so the merge is two-way and
    /// keeps the group as both sides have it: only the post-check on the
    /// merge result can stop it. The control, with alice in the group, is clean.
    #[test]
    fn row_r_i20_b_seeded() {
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (alice_secret, alice) = generate_keypair();
        let identity = make_identity(&alice_secret);
        let (_, bob) = generate_keypair();
        let merge = |member: &str| {
            let meta = crate::types::Meta {
                groups: BTreeMap::from([("ops".to_string(), vec![member.to_string()])]),
                ..Default::default()
            };
            let mut ours = base_vault();
            ours.recipients = vec![alice.clone()];
            ours.generation = 2;
            ours.vault_id = "00112233445566778899aabbccddeeff".into();
            ours.secrets.insert(
                "GROUP_K".to_string(),
                SecretEntry {
                    grouped: BTreeMap::from([("ops".to_string(), "Y2lwaGVy".to_string())]),
                    ..Default::default()
                },
            );
            // An unsigned ancestor is no authority: the merge is two-way.
            let mut base = ours.clone();
            base.generation = 1;
            seal(&mut base, &meta, &identity);
            base.sig = None;
            seal(&mut ours, &meta, &identity);
            let theirs = ours.clone();
            let (result, regenerated) = trusting(&alice_secret, &alice, || {
                keyed(&base, &ours, &theirs, ".murk")
            });
            (ours, result, regenerated)
        };

        let (_, control, regenerated) = merge(&alice);
        assert!(
            regenerated && control.conflicts.is_empty(),
            "the merge with a recipient in the group is clean: {:?}",
            control.conflicts
        );

        let (ours, result, regenerated) = merge(&bob);
        eprintln!("ROW R-I20-b:seeded DECISIVE");
        assert!(
            result
                .conflicts
                .iter()
                .any(|c| c.field == "groups.ops" && c.reason.contains("GROUP_K")),
            "{:?}",
            result.conflicts
        );
        assert!(!regenerated, "a conflicted merge must not get a fresh MAC");
        assert_eq!(result.vault.meta, ours.meta);
        assert!(result.vault.sig.is_none(), "nothing is signed");
    }

    #[test]
    fn merge_refuses_two_verifying_keys_for_one_signer() {
        // Both sides are genuine and signed by trusted alice, yet they register
        // different verifying keys for bob: one of them lies, so the merge must
        // stop rather than pick a key.
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (alice_secret, alice) = generate_keypair();
        let alice_identity = make_identity(&alice_secret);
        let (_, bob) = generate_keypair();
        let vk = || {
            make_identity(&generate_keypair().0)
                .signing_key()
                .unwrap()
                .verifying_key()
        };
        let registry = |vk: String| crate::types::Meta {
            signers: BTreeMap::from([(bob.clone(), vk)]),
            ..Default::default()
        };

        let mut base = base_vault();
        base.recipients = vec![alice.clone(), bob.clone()];
        base.generation = 1;
        base.vault_id = "00112233445566778899aabbccddeeff".into();
        let mut ours = base.clone();
        let mut theirs = base.clone();
        seal(&mut base, &crate::types::Meta::default(), &alice_identity);
        ours.generation = 2;
        seal(&mut ours, &registry(vk()), &alice_identity);
        theirs.generation = 2;
        seal(&mut theirs, &registry(vk()), &alice_identity);

        let (result, regenerated) = trusting(&alice_secret, &alice, || {
            keyed(&base, &ours, &theirs, ".murk")
        });

        assert!(
            result
                .conflicts
                .iter()
                .any(|c| c.field.starts_with("signers.")
                    && c.reason.contains("different verifying keys")),
            "{:?}",
            result.conflicts
        );
        assert!(!regenerated, "a conflicted merge must not get a fresh MAC");
        assert_eq!(result.vault.meta, ours.meta);
    }

    #[test]
    fn a_ghost_grant_on_the_operators_key_does_not_block_their_merge() {
        // A 3.x meta record (and `agents` blob) bound to the merging key is a
        // ghost: the key opens the meta, so it is an operator and may merge.
        // The real grant (no meta access, its own blob) is still refused.
        use crate::testutil::{ENV_LOCK, generate_keypair, make_recipient};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (op_sk, op_pk) = generate_keypair();
        let (agent_sk, agent_pk) = generate_keypair();
        let grant = |pubkey: &str| crate::types::GrantEntry {
            pubkey: pubkey.to_string(),
            scope: vec!["DB_URL".into()],
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2999-01-01T00:00:00Z".into(),
            issuer: op_pk.clone(),
            anchors: Vec::new(),
        };
        let meta = crate::types::Meta {
            grants: BTreeMap::from([
                ("ghost".to_string(), grant(&op_pk)),
                ("bot".to_string(), grant(&agent_pk)),
            ]),
            ..Default::default()
        };
        let mut side = base_vault();
        side.version = crate::types::VAULT_VERSION.into();
        side.recipients = vec![op_pk.clone(), agent_pk.clone()];
        side.meta = crate::encrypt_value(
            &serde_json::to_vec(&meta).unwrap(),
            std::slice::from_ref(&make_recipient(&op_pk)),
        )
        .unwrap();
        side.agents = crate::agents::blobs_for(&meta.grants, &[]).unwrap();

        unsafe { std::env::set_var("MURK_KEY", &op_sk) };
        let operator_refused = merge_key_is_grant(&[&side]);
        unsafe { std::env::set_var("MURK_KEY", &agent_sk) };
        let grant_refused = merge_key_is_grant(&[&side]);
        unsafe { std::env::remove_var("MURK_KEY") };

        assert!(
            !operator_refused,
            "the operator's merge must not be refused"
        );
        assert!(grant_refused, "the real grant's merge must be refused");
    }

    #[test]
    fn rekeyed_secrets_follow_the_side_whose_plaintext_changed() {
        use crate::testutil::{generate_keypair, make_identity, make_recipient};

        let (secret, pubkey) = generate_keypair();
        let identity = make_identity(&secret);
        // Each call is a fresh ciphertext, as after a re-key.
        let enc = |value: &str| SecretEntry {
            shared: crate::encrypt_value(value.as_bytes(), &[make_recipient(&pubkey)]).unwrap(),
            ..Default::default()
        };
        let vault = |entries: &[(&str, &str)]| Vault {
            secrets: entries
                .iter()
                .map(|(k, v)| ((*k).to_string(), enc(v)))
                .collect(),
            ..base_vault()
        };
        // KEEP: theirs changed. MINE: ours changed. BOTH: both, differently.
        // GONE: theirs removed it unchanged. EDIT: theirs removed, ours changed.
        let base = vault(&[
            ("KEEP", "1"),
            ("MINE", "1"),
            ("BOTH", "1"),
            ("GONE", "1"),
            ("EDIT", "1"),
        ]);
        let ours = vault(&[
            ("KEEP", "1"),
            ("MINE", "2"),
            ("BOTH", "2"),
            ("GONE", "1"),
            ("EDIT", "2"),
        ]);
        let theirs = vault(&[("KEEP", "2"), ("MINE", "1"), ("BOTH", "3")]);
        let mut merged = ours.clone();
        let mut rekeyed: BTreeSet<String> = base.secrets.keys().cloned().collect();
        let mut conflicts = Vec::new();

        let sides = [&base, &ours, &theirs];
        resolve_rekeyed(
            &mut merged,
            sides,
            true,
            &identity,
            &mut rekeyed,
            &mut conflicts,
        );

        assert_eq!(value_of(&merged, "KEEP", &identity), "2");
        assert_eq!(value_of(&merged, "MINE", &identity), "2");
        assert!(!merged.secrets.contains_key("GONE"));
        let mut fields: Vec<&str> = conflicts.iter().map(|c| c.field.as_str()).collect();
        fields.sort_unstable();
        assert_eq!(fields, ["secrets.BOTH", "secrets.EDIT"]);
        assert!(rekeyed.is_empty());

        // An ancestor nobody trusted decides nothing: every difference conflicts.
        let mut merged = ours.clone();
        let mut rekeyed: BTreeSet<String> = ["KEEP".to_string()].into();
        let mut conflicts = Vec::new();
        resolve_rekeyed(
            &mut merged,
            sides,
            false,
            &identity,
            &mut rekeyed,
            &mut conflicts,
        );
        assert_eq!(value_of(&merged, "KEEP", &identity), "1");
        assert_eq!(conflicts.len(), 1);
    }

    fn value_of(vault: &Vault, key: &str, identity: &crate::crypto::MurkIdentity) -> String {
        let ct = &vault.secrets[key].shared;
        String::from_utf8(crate::decrypt_value(ct, identity).unwrap().to_vec()).unwrap()
    }

    #[test]
    fn rekeyed_secrets_with_the_same_plaintext_on_both_sides_keep_ours_without_a_conflict() {
        // Both sides re-encrypted the value (a fresh ciphertext each) and hold
        // the same plaintext now, changed or not: there is nothing to decide,
        // whether or not the ancestor is trusted, and the merged value stays
        // the ciphertext encrypted to ours' recipients. Where they differ the
        // conflict says why, and keeps ours.
        use crate::testutil::{generate_keypair, make_identity, make_recipient};

        let (secret, pubkey) = generate_keypair();
        let identity = make_identity(&secret);
        let vault = |value: &str| Vault {
            secrets: BTreeMap::from([(
                "KEY".to_string(),
                SecretEntry {
                    shared: crate::encrypt_value(value.as_bytes(), &[make_recipient(&pubkey)])
                        .unwrap(),
                    ..Default::default()
                },
            )]),
            ..base_vault()
        };
        // Resolve KEY over `[base, ours, theirs]` holding `values`: the merged
        // vault, ours, and the conflicts.
        let resolve = |base_trusted: bool, values: [&str; 3]| {
            let [base, ours, theirs] = values.map(vault);
            let mut merged = ours.clone();
            let mut conflicts = Vec::new();
            resolve_rekeyed(
                &mut merged,
                [&base, &ours, &theirs],
                base_trusted,
                &identity,
                &mut BTreeSet::from(["KEY".to_string()]),
                &mut conflicts,
            );
            (merged, ours, conflicts)
        };

        for (what, base_trusted, values) in [
            ("both made the same change", true, ["1", "2", "2"]),
            ("neither changed it", true, ["1", "1", "1"]),
            ("same change, ancestor not trusted", false, ["1", "2", "2"]),
            ("unchanged, ancestor not trusted", false, ["1", "1", "1"]),
        ] {
            let (merged, ours, conflicts) = resolve(base_trusted, values);
            assert!(conflicts.is_empty(), "{what}: {conflicts:?}");
            assert_eq!(
                merged.secrets["KEY"].shared, ours.secrets["KEY"].shared,
                "{what}: ours' ciphertext stays"
            );
        }

        let (merged, ours, conflicts) = resolve(true, ["1", "2", "3"]);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(
            conflicts[0]
                .reason
                .contains("changed differently on both sides"),
            "{:?}",
            conflicts[0].reason
        );
        assert_eq!(merged.secrets["KEY"].shared, ours.secrets["KEY"].shared);

        // An ancestor nobody trusts cannot say which side changed it.
        let (_, _, conflicts) = resolve(false, ["1", "2", "3"]);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(
            conflicts[0]
                .reason
                .contains("cannot tell which side changed it"),
            "{:?}",
            conflicts[0].reason
        );
    }

    #[test]
    fn same_plaintext_equates_absent_slots_and_identical_ciphertexts() {
        // A key that cannot read a value still sees two copies of the same
        // ciphertext, or two absent slots, as the same plaintext; two
        // different ciphertexts it cannot read are unknown, and a present
        // value never equals an absent one.
        use crate::testutil::{generate_keypair, make_identity, make_recipient};

        let (_, owner) = generate_keypair();
        let (stranger_secret, _) = generate_keypair();
        let stranger = make_identity(&stranger_secret);
        let enc = |value: &str| {
            crate::encrypt_value(value.as_bytes(), &[make_recipient(&owner)]).unwrap()
        };
        let (first, second) = (enc("1"), enc("1"));

        assert_eq!(same_plaintext(None, None, &stranger), Some(true));
        assert_eq!(
            same_plaintext(Some(&first), Some(&first), &stranger),
            Some(true)
        );
        assert_eq!(same_plaintext(Some(&first), Some(&second), &stranger), None);
        assert_eq!(same_plaintext(Some(&first), None, &stranger), Some(false));
        assert_eq!(same_plaintext(None, Some(&first), &stranger), Some(false));
    }

    #[test]
    fn dropping_a_stale_grouped_ciphertext_keeps_the_entrys_other_values() {
        // Ours encrypted three values to group ops, bob among its members,
        // and the merge removed bob. Each grouped ciphertext is dropped and
        // reported. An entry that still holds a shared or private value
        // stays; one left with nothing goes.
        let members = |names: &[&str]| -> Groups {
            BTreeMap::from([(
                "ops".to_string(),
                names.iter().map(|n| (*n).to_string()).collect(),
            )])
        };
        let entry = |shared: &str, private: &[(&str, &str)]| SecretEntry {
            shared: shared.into(),
            private: private
                .iter()
                .map(|(pk, ct)| ((*pk).to_string(), (*ct).to_string()))
                .collect(),
            grouped: BTreeMap::from([("ops".to_string(), "ops-cipher".to_string())]),
        };
        let mut merged = Vault {
            secrets: BTreeMap::from([
                ("SHARED".to_string(), entry("shared-cipher", &[])),
                (
                    "PRIVATE".to_string(),
                    entry("", &[("age1alice", "alice-cipher")]),
                ),
                ("ONLY".to_string(), entry("", &[])),
            ]),
            ..base_vault()
        };
        let ours = merged.clone();
        let base = Vault {
            secrets: BTreeMap::new(),
            ..base_vault()
        };
        let theirs = base.clone();
        let mut conflicts = Vec::new();

        check_grouped_ciphertexts(
            &mut merged,
            &base,
            [
                ("ours", &ours, &members(&["alice", "bob"])),
                ("theirs", &theirs, &members(&["alice"])),
            ],
            &members(&["alice"]),
            &mut conflicts,
        );

        let mut fields: Vec<&str> = conflicts.iter().map(|c| c.field.as_str()).collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            ["secrets.ONLY", "secrets.PRIVATE", "secrets.SHARED"]
        );
        assert!(
            conflicts.iter().all(|c| c
                .reason
                .contains("ours encrypted it to members of group ops")),
            "{conflicts:?}"
        );
        assert_eq!(merged.secrets["SHARED"].shared, "shared-cipher");
        assert_eq!(
            merged.secrets["PRIVATE"].private["age1alice"],
            "alice-cipher"
        );
        assert!(
            merged.secrets.values().all(|e| e.grouped.is_empty()),
            "every stale ciphertext is dropped"
        );
        assert!(!merged.secrets.contains_key("ONLY"), "nothing left to keep");
    }

    #[test]
    fn regenerate_meta_refuses_invalid_meta_instead_of_dropping_it() {
        use crate::testutil::{ENV_LOCK, generate_keypair, make_recipient};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (secret, pubkey) = generate_keypair();
        let recipient = make_recipient(&pubkey);

        // A hostile meta: a group whose name carries a terminal escape.
        let hostile = crate::types::Meta {
            groups: BTreeMap::from([("\u{1b}[31mprod".to_string(), vec![pubkey.clone()])]),
            ..Default::default()
        };
        let mut ours = base_vault();
        ours.recipients = vec![pubkey.clone()];
        ours.meta = crate::encrypt_value(
            &serde_json::to_vec(&hostile).unwrap(),
            std::slice::from_ref(&recipient),
        )
        .unwrap();
        let theirs = ours.clone();

        let (result, out) = trusting(&secret, &pubkey, || keyed(&ours, &ours, &theirs, ".murk"));

        assert!(!out, "invalid meta must fail the merge, not be emptied");
        // Base and ours carry the same hostile meta; the ancestor is checked
        // first and named.
        let reason = &result
            .conflicts
            .iter()
            .find(|c| c.field == "base" || c.field == "ours")
            .expect("the hostile meta must be flagged")
            .reason;
        assert!(
            reason.contains("vault meta is invalid (meta.groups key: invalid group name"),
            "{reason:?}"
        );
        assert!(
            !reason.chars().any(char::is_control),
            "raw control char in {reason:?}"
        );
        assert_eq!(result.vault.meta, ours.meta, "meta must not be rewritten");
    }

    #[test]
    fn merge_never_merges_or_signs_a_forged_theirs() {
        // Theirs is signed by a key the merging machine does not trust (an
        // outsider who listed themselves). It must be a conflict naming theirs,
        // with ours' meta left in place — no fresh MAC, no signature.
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (secret, pubkey) = generate_keypair();
        let (mallory_secret, mallory) = generate_keypair();
        let mut ours = base_vault();
        ours.recipients = vec![pubkey.clone()];
        seal(
            &mut ours,
            &crate::types::Meta::default(),
            &make_identity(&secret),
        );
        let mut theirs = ours.clone();
        theirs.recipients.push(mallory.clone());
        theirs.secrets.get_mut("DB_URL").unwrap().shared = "attacker-ciphertext".into();
        seal(
            &mut theirs,
            &crate::types::Meta::default(),
            &make_identity(&mallory_secret),
        );

        let (result, regenerated) =
            trusting(&secret, &pubkey, || keyed(&ours, &ours, &theirs, ".murk"));

        assert!(
            result
                .conflicts
                .iter()
                .any(|c| c.field == "theirs" && c.reason.contains("not a trusted signer")),
            "{:?}",
            result.conflicts
        );
        assert!(!regenerated);
        assert_eq!(result.vault.meta, ours.meta, "nothing re-MACed or signed");
    }

    #[test]
    fn an_unsigned_ancestor_grants_no_group_authority() {
        // Pinned: group ops = [alice]. Mallory, a trusted signer outside ops,
        // adds herself on theirs and supplies an unsigned, id-less ancestor
        // that already lists her in ops, so her change looks like no change.
        // The ancestor is not authenticated, so pinned membership decides.
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join(".murk");
        let vault_path = vault_path.to_str().unwrap();
        let (alice_secret, alice) = generate_keypair();
        let (mallory_secret, mallory) = generate_keypair();

        let mut ours = base_vault();
        ours.recipients = vec![alice.clone(), mallory.clone()];
        ours.vault_id = "00112233445566778899aabbccddeeff".into();
        let alice_only = crate::types::Meta {
            groups: BTreeMap::from([("ops".to_string(), vec![alice.clone()])]),
            ..Default::default()
        };
        let with_mallory = crate::types::Meta {
            groups: BTreeMap::from([("ops".to_string(), vec![alice.clone(), mallory.clone()])]),
            ..Default::default()
        };
        let mut base = ours.clone();
        base.vault_id.clear();
        let mut theirs = ours.clone();
        ours.generation = 2;
        theirs.generation = 2;
        seal(&mut ours, &alice_only, &make_identity(&alice_secret));
        seal(&mut theirs, &with_mallory, &make_identity(&mallory_secret));
        seal(&mut base, &with_mallory, &make_identity(&mallory_secret));
        // Strip the ancestor's signature: an unsigned pre-0.14-looking file.
        base.sig = None;

        let prev_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", home.path());
            std::env::remove_var("MURK_NO_SIGNER_PIN");
            std::env::remove_var("MURK_TRUSTED_SIGNERS");
            std::env::set_var("MURK_KEY", &alice_secret);
        }
        let pin = crate::pins::TrustPin {
            v: crate::pins::PIN_VERSION,
            vault_id: ours.vault_id.clone(),
            generation: 1,
            trusted: [alice.clone(), mallory.clone()].into(),
            ever_trusted: [alice.clone(), mallory.clone()].into(),
            groups: BTreeMap::from([("ops".to_string(), [alice.clone()].into())]),
            signers: [&alice_secret, &mallory_secret]
                .iter()
                .zip([&alice, &mallory])
                .map(|(secret, pk)| {
                    let vk = make_identity(secret).signing_key().unwrap().verifying_key();
                    (pk.clone(), vk)
                })
                .collect(),
            was_signed: true,
            ..Default::default()
        };
        crate::pins::write(vault_path, &pin).unwrap();

        let (result, regenerated) = keyed(&base, &ours, &theirs, vault_path);
        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        assert!(!regenerated, "{:?}", result.conflicts);
        assert!(
            result
                .conflicts
                .iter()
                .any(|c| c.field == "theirs" && c.reason.contains("group ops")),
            "{:?}",
            result.conflicts
        );
    }

    /// Merge sides numbered `[base, ours, theirs]`, all sealed by `secret`'s
    /// key, on a machine whose pin trusts that key and has mark `mark`.
    /// Returns whether the meta was regenerated, the result's generation, the
    /// conflicts, and whether the result kept ours' meta. Asserts the pin file
    /// is untouched. Caller holds ENV_LOCK and restores HOME.
    fn merge_numbered(
        secret: &str,
        [base_gen, ours_gen, theirs_gen]: [u64; 3],
        mark: u64,
    ) -> (bool, u64, Vec<MergeConflict>, bool) {
        let identity = crate::testutil::make_identity(secret);
        let alice = identity.pubkey_string().unwrap();
        let home = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join(".murk");
        let vault_path = vault_path.to_str().unwrap();
        let mut base = base_vault();
        base.recipients = vec![alice.clone()];
        base.vault_id = "00112233445566778899aabbccddeeff".into();
        let (mut ours, mut theirs) = (base.clone(), base.clone());
        base.generation = base_gen;
        ours.generation = ours_gen;
        theirs.generation = theirs_gen;
        for side in [&mut base, &mut ours, &mut theirs] {
            seal(side, &crate::types::Meta::default(), &identity);
        }
        unsafe {
            std::env::set_var("HOME", home.path());
            std::env::remove_var("MURK_NO_SIGNER_PIN");
            std::env::remove_var("MURK_TRUSTED_SIGNERS");
            std::env::set_var("MURK_KEY", secret);
        }
        let vk = identity.signing_key().unwrap().verifying_key();
        let pin = crate::pins::TrustPin {
            v: crate::pins::PIN_VERSION,
            vault_id: base.vault_id.clone(),
            generation: mark,
            trusted: [alice.clone()].into(),
            ever_trusted: [alice.clone()].into(),
            signers: [(alice, vk)].into(),
            was_signed: true,
            ..Default::default()
        };
        crate::pins::write(vault_path, &pin).unwrap();
        let pin_file = crate::pins::pin_path(vault_path).unwrap();
        let pin_before = std::fs::read(&pin_file).unwrap();
        let (result, regenerated) = keyed(&base, &ours, &theirs, vault_path);
        unsafe { std::env::remove_var("MURK_KEY") };
        assert_eq!(
            std::fs::read(&pin_file).unwrap(),
            pin_before,
            "a merge never writes the pin"
        );
        (
            regenerated,
            result.vault.generation,
            result.conflicts,
            result.vault.meta == ours.meta,
        )
    }

    #[test]
    fn a_merge_past_the_generation_limit_is_a_conflict() {
        // The merged vault is numbered one past both sides and this machine's
        // mark. One past the limit would be refused by every machine, so the
        // merge stops as a conflict and nothing is re-MACed or signed.
        use crate::testutil::{ENV_LOCK, generate_keypair};
        use crate::trust::MAX_GENERATION as MAX;

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (secret, _) = generate_keypair();
        let prev_home = std::env::var_os("HOME");
        let refused = |gens: [u64; 3], mark: u64| {
            let (regenerated, _, conflicts, kept_ours_meta) = merge_numbered(&secret, gens, mark);
            assert!(!regenerated, "{conflicts:?}");
            assert!(kept_ours_meta, "nothing re-MACed or signed");
            assert!(
                conflicts
                    .iter()
                    .any(|c| c.field == "generation" && c.reason.contains("save counter")),
                "{conflicts:?}"
            );
        };

        // One below the limit still merges, numbered exactly the limit, on a
        // machine that accepted the ancestor (a mark further below would
        // refuse the result as a jump past the step limit).
        let (regenerated, generation, conflicts, _) =
            merge_numbered(&secret, [MAX - 3, MAX - 1, MAX - 2], MAX - 3);
        assert!(regenerated, "{conflicts:?}");
        assert_eq!(generation, MAX);
        // Ours at the limit, theirs at the limit, or this machine's mark there.
        refused([MAX - 3, MAX, MAX - 1], 1);
        refused([MAX - 3, MAX - 1, MAX], 1);
        refused([1, 2, 2], MAX);

        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
    }

    /// Give `vault` a murk 0.13 meta: fresh MAC, the signer registry naming
    /// `signer` with `sk`'s verifying key, and a view-1 signature by `sk`
    /// inside the meta.
    fn seal_v1(vault: &mut Vault, signer: &str, sk: &crate::signing::VaultSigningKey) {
        let mut meta = crate::types::Meta {
            signers: BTreeMap::from([(signer.to_string(), sk.verifying_key())]),
            ..Default::default()
        };
        let key_hex = crate::generate_mac_key();
        let key = crate::decode_mac_key(&key_hex).unwrap();
        meta.mac = crate::compute_mac(vault, &meta.groups, &meta.grants, Some(&key));
        meta.mac_key = Some(key_hex);
        let msg = crate::signature::signing_message(
            vault,
            &meta.groups,
            &meta.grants,
            &meta.github_pins,
            &meta.signers,
        );
        meta.sig = Some(crate::types::VaultSignature {
            signer: signer.to_string(),
            v: crate::signature::LEGACY_SIGNED_VIEW_VERSION,
            sig: sk.sign(&msg),
        });
        let recipients = crate::parse_recipients(&vault.recipients).unwrap();
        vault.meta =
            crate::encrypt_value(&serde_json::to_vec(&meta).unwrap(), &recipients).unwrap();
    }

    #[test]
    fn a_genuine_0_13_ancestor_of_two_upgraded_sides_merges() {
        // Two branches forked before the 0.14 upgrade and were each saved by
        // 0.14 since: their common ancestor is a 0.13 vault (format 2.0, no id,
        // a view-1 signature in the meta by a trusted signer whose key this
        // machine pinned on upgrade). That is history, not a rollback or
        // another vault, so the keyed merge goes ahead and is signed.
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join(".murk");
        let vault_path = vault_path.to_str().unwrap();
        let (alice_secret, alice) = generate_keypair();
        let alice_id = make_identity(&alice_secret);
        let alice_vk = alice_id.signing_key().unwrap().verifying_key();

        // The 0.13 ancestor: view 1 inside the meta, signed with the KDF key.
        let mut base = base_vault();
        base.recipients = vec![alice.clone()];
        base.version = "2.0".into();
        let alice_sk = alice_id.signing_key().unwrap();
        seal_v1(&mut base, &alice, &alice_sk);

        // Both sides upgraded: id derived from the shared header, counters set.
        let mut ours = base.clone();
        ours.vault_id = crate::save::derived_vault_id(&base);
        ours.generation = 1;
        let mut theirs = ours.clone();
        theirs.generation = 2;
        seal(&mut ours, &crate::types::Meta::default(), &alice_id);
        seal(&mut theirs, &crate::types::Meta::default(), &alice_id);

        let prev_home = std::env::var_os("HOME");
        unsafe {
            std::env::set_var("HOME", home.path());
            std::env::remove_var("MURK_NO_SIGNER_PIN");
            std::env::remove_var("MURK_TRUSTED_SIGNERS");
            std::env::set_var("MURK_KEY", &alice_secret);
        }
        // This machine trusted the 0.13 vault, then saw it upgraded.
        let pin = crate::pins::TrustPin {
            v: crate::pins::PIN_VERSION,
            vault_id: ours.vault_id.clone(),
            generation: 2,
            trusted: [alice.clone()].into(),
            ever_trusted: [alice.clone()].into(),
            signers: BTreeMap::from([(alice.clone(), alice_vk.clone())]),
            was_signed: true,
            ..Default::default()
        };
        crate::pins::write(vault_path, &pin).unwrap();

        let (result, regenerated) = keyed(&base, &ours, &theirs, vault_path);
        // The same ancestor with a registry key this machine never pinned
        // (a forged 0.13 history) is still refused.
        let mut forged_base = base.clone();
        let mallory_sk = make_identity(&generate_keypair().0).signing_key().unwrap();
        seal_v1(&mut forged_base, &alice, &mallory_sk);
        let (forged, forged_out) = keyed(&forged_base, &ours, &theirs, vault_path);
        unsafe { std::env::remove_var("MURK_KEY") };
        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }

        assert!(regenerated, "{:?}", result.conflicts);
        assert!(result.conflicts.is_empty(), "{:?}", result.conflicts);
        assert!(result.vault.sig.is_some(), "the merge is signed");
        assert!(!forged_out);
        assert!(
            forged.conflicts.iter().any(|c| c.field == "base"),
            "{:?}",
            forged.conflicts
        );
    }

    /// A vault of one secret holding `value`, numbered `generation` under
    /// `vault_id`, sealed and signed by `identity`.
    fn sealed_side(
        identity: &crate::crypto::MurkIdentity,
        (vault_id, generation): (&str, u64),
        value: &str,
    ) -> Vault {
        let mut vault = base_vault();
        vault.recipients = vec![identity.pubkey_string().unwrap()];
        vault.vault_id = vault_id.into();
        vault.generation = generation;
        vault.secrets.get_mut("DB_URL").unwrap().shared = value.into();
        seal(&mut vault, &crate::types::Meta::default(), identity);
        vault
    }

    #[test]
    fn a_side_with_either_half_of_the_0_14_header_makes_a_changed_0_13_side_a_rollback() {
        // Theirs is a murk 0.13 file (no vault id, no counter) that changed a
        // secret; ours is unchanged from the ancestor. A file with only an id,
        // or only a counter, was still written by 0.14, so theirs may not
        // override it. With nothing but 0.13 files in the merge, it may.
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity, temp_home};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = temp_home();
        let (secret, pubkey) = generate_keypair();
        let identity = make_identity(&secret);
        let merge_with_unchanged = |header: (&str, u64)| {
            let ours = sealed_side(&identity, header, "base-cipher");
            let theirs = sealed_side(&identity, ("", 0), "theirs-cipher");
            trusting(&secret, &pubkey, || keyed(&ours, &ours, &theirs, ".murk")).0
        };

        let only_0_13 = merge_with_unchanged(("", 0));
        assert!(only_0_13.conflicts.is_empty(), "{:?}", only_0_13.conflicts);

        for (what, header) in [
            ("only a counter", ("", 1)),
            ("only a vault id", ("00112233445566778899aabbccddeeff", 0)),
        ] {
            let result = merge_with_unchanged(header);
            assert!(
                result
                    .conflicts
                    .iter()
                    .any(|c| c.field == "theirs" && c.reason.contains("murk 0.13 revision")),
                "{what}: {:?}",
                result.conflicts
            );
            assert!(
                result.conflicts.iter().all(|c| c.field != "ours"),
                "{what}: {:?}",
                result.conflicts
            );
        }
    }

    #[test]
    fn sides_with_different_vault_ids_are_different_vaults() {
        // No pin on this machine says which id is right; two sides that each
        // pass their own checks but carry different ids are still not one
        // vault, and the merge writes nothing.
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity, temp_home};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _home = temp_home();
        let (secret, pubkey) = generate_keypair();
        let identity = make_identity(&secret);
        let ours = sealed_side(&identity, ("00112233445566778899aabbccddeeff", 1), "base");
        let same_vault = sealed_side(&identity, ("00112233445566778899aabbccddeeff", 2), "new");
        let other_vault = sealed_side(&identity, ("ffeeddccbbaa99887766554433221100", 2), "new");

        let (result, regenerated) = trusting(&secret, &pubkey, || {
            keyed(&ours, &ours, &same_vault, ".murk")
        });
        assert!(regenerated, "{:?}", result.conflicts);
        assert!(result.conflicts.is_empty(), "{:?}", result.conflicts);

        let (result, regenerated) = trusting(&secret, &pubkey, || {
            keyed(&ours, &ours, &other_vault, ".murk")
        });
        assert!(!regenerated);
        assert!(
            result
                .conflicts
                .iter()
                .any(|c| c.field == "vault_id" && c.reason.contains("different vaults")),
            "{:?}",
            result.conflicts
        );
        assert_eq!(result.vault.meta, ours.meta, "nothing re-MACed or signed");
    }

    #[test]
    fn a_side_that_rewrote_only_the_meta_still_needs_a_newer_counter() {
        // Ours keeps the ancestor's secrets and recipients, but its meta was
        // re-encrypted (a group or grant change would do it) and the counter
        // did not move: that is a changed vault at an old number, a rollback.
        use crate::testutil::{ENV_LOCK, generate_keypair};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (secret, _) = generate_keypair();
        let prev_home = std::env::var_os("HOME");

        let (regenerated, _, conflicts, _) = merge_numbered(&secret, [2, 2, 3], 2);
        assert!(!regenerated, "{conflicts:?}");
        assert!(
            conflicts
                .iter()
                .any(|c| c.field == "ours"
                    && c.reason.contains("is not above the common ancestor's 2")),
            "{conflicts:?}"
        );
        // The same rewrite numbered one higher is a normal save.
        let (regenerated, _, conflicts, _) = merge_numbered(&secret, [2, 3, 3], 2);
        assert!(regenerated, "{conflicts:?}");
        assert!(conflicts.is_empty(), "{conflicts:?}");

        match prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
    }

    #[test]
    fn row_r_i5_race_merge() {
        // bob signed theirs, and the pin trusts him when the merge decides.
        // A sibling worktree records his removal before the driver writes
        // %A: the driver must not write a signed result that lists him. It
        // merges again against the new pin, which refuses theirs, so %A
        // keeps ours' bytes.
        use crate::testutil::{generate_keypair, make_identity, murk_key_env};

        let (alice_secret, alice) = generate_keypair();
        let (bob_secret, bob) = generate_keypair();
        let (alice_id, bob_id) = (make_identity(&alice_secret), make_identity(&bob_secret));
        let _env = murk_key_env(&alice_secret);
        unsafe {
            std::env::remove_var("MURK_NO_SIGNER_PIN");
            std::env::remove_var("MURK_TRUSTED_SIGNERS");
        }
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join(".murk");
        let vault_path = vault_path.to_str().unwrap();

        let recipients = crate::parse_recipients(&[alice.clone(), bob.clone()]).unwrap();
        let mut base = base_vault();
        base.recipients = vec![alice.clone(), bob.clone()];
        base.vault_id = "00112233445566778899aabbccddeeff".into();
        base.secrets.get_mut("DB_URL").unwrap().shared =
            crate::encrypt_value(b"db", &recipients).unwrap();
        let (mut ours, mut theirs) = (base.clone(), base.clone());
        base.generation = 1;
        ours.generation = 2;
        theirs.generation = 2;
        theirs.secrets.insert(
            "NEW".into(),
            SecretEntry {
                shared: crate::encrypt_value(b"new", &recipients).unwrap(),
                private: BTreeMap::new(),
                grouped: BTreeMap::new(),
            },
        );
        let meta = crate::types::Meta::default();
        seal(&mut base, &meta, &alice_id);
        seal(&mut ours, &meta, &alice_id);
        seal(&mut theirs, &meta, &bob_id);
        let vk = |id: &crate::crypto::MurkIdentity| id.signing_key().unwrap().verifying_key();
        let pin = crate::pins::TrustPin {
            v: crate::pins::PIN_VERSION,
            vault_id: base.vault_id.clone(),
            generation: 1,
            trusted: [alice.clone(), bob.clone()].into(),
            ever_trusted: [alice.clone(), bob.clone()].into(),
            signers: [(alice.clone(), vk(&alice_id)), (bob.clone(), vk(&bob_id))].into(),
            was_signed: true,
            ..Default::default()
        };
        crate::pins::write(vault_path, &pin).unwrap();

        let [base, ours, theirs] =
            [&base, &ours, &theirs].map(|v| serde_json::to_string_pretty(v).unwrap());
        let target = dir.path().join("ours-A");
        std::fs::write(&target, &ours).unwrap();
        let hook_path = vault_path.to_string();
        let runs = std::rc::Rc::new(std::cell::Cell::new(0));
        let counter = runs.clone();
        crate::pins::test_hooks::set(&crate::pins::test_hooks::BEFORE_LOCK, move || {
            counter.set(counter.get() + 1);
            crate::pins::update(&hook_path, |pin| {
                let mut pin = pin.cloned().unwrap();
                pin.removed.insert(bob.clone(), 2);
                pin.trusted.remove(&bob);
                Ok(Some(pin))
            })
            .unwrap();
        });

        let (output, written) =
            run_merge_driver_into(&base, &ours, &theirs, vault_path, &target).unwrap();
        assert_eq!(runs.get(), 1, "the first merge reached the publish");
        eprintln!("ROW R-I5-race:merge DECISIVE");
        assert!(!written, "{:?}", output.result.conflicts);
        assert!(
            output.result.conflicts.iter().any(|c| c.field == "theirs"),
            "{:?}",
            output.result.conflicts
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            ours,
            "%A keeps ours"
        );
    }

    // -- revoked agent grants (the grant tombstone) --

    /// A grant record for `pubkey`, issued by `issuer`, for `DB_URL`.
    fn grant_for(pubkey: &str, issuer: &str) -> crate::types::GrantEntry {
        crate::types::GrantEntry {
            pubkey: pubkey.to_string(),
            scope: vec!["DB_URL".into()],
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2999-01-01T00:00:00Z".into(),
            issuer: issuer.to_string(),
            anchors: Vec::new(),
        }
    }

    /// Control for event 2 end to end: a keyed three-way merge in which
    /// theirs dropped grant G (record, recipient and `agents` entry) and
    /// carries no revoked grant set. Today's recipient rule stops it first:
    /// a one-sided recipient removal is a conflict, so nothing is signed and
    /// the meta stays ours'. If that rule ever lets such a merge through,
    /// this control fails and [`row_r_i16_e`] is the guard that stands.
    #[test]
    fn row_r_i16_e_control() {
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (alice_secret, alice) = generate_keypair();
        let alice_identity = make_identity(&alice_secret);
        let (_, g) = generate_keypair();
        let granted = crate::types::Meta {
            grants: BTreeMap::from([("bot".to_string(), grant_for(&g, &alice))]),
            ..Default::default()
        };

        let mut base = base_vault();
        base.recipients = vec![alice.clone(), g.clone()];
        base.generation = 1;
        base.vault_id = "00112233445566778899aabbccddeeff".into();
        base.agents = crate::agents::blobs_for(&granted.grants, &[]).unwrap();
        let mut ours = base.clone();
        let mut theirs = base.clone();
        seal(&mut base, &granted, &alice_identity);
        ours.generation = 2;
        ours.schema.get_mut("DB_URL").unwrap().description = "the database".into();
        seal(&mut ours, &granted, &alice_identity);
        theirs.generation = 2;
        theirs.recipients = vec![alice.clone()];
        theirs.agents.clear();
        seal(&mut theirs, &crate::types::Meta::default(), &alice_identity);

        let (result, regenerated) = trusting(&alice_secret, &alice, || {
            keyed(&base, &ours, &theirs, ".murk")
        });
        assert!(
            result
                .conflicts
                .iter()
                .any(|c| c.field == format!("recipients.{}", recipient_label(&g))
                    && c.reason == "removed on one side but not the other"),
            "the one-sided grant drop conflicts on its recipient: {:?}",
            result.conflicts
        );
        assert!(!regenerated, "nothing is signed");
        assert_eq!(result.vault.meta, ours.meta, "the meta stays ours'");
    }

    /// Event 2: a clean merge result that no longer holds the grant record
    /// that ours or theirs held gives the key a new revocation id, unless an
    /// input already holds an id for it that this machine has not
    /// re-admitted.
    #[test]
    fn row_r_i16_e() {
        let g = "age1grantkey".to_string();
        let held = "00112233445566778899aabbccddeeff".to_string();
        let ours = crate::types::Meta {
            grants: BTreeMap::from([("bot".to_string(), grant_for(&g, "age1alice"))]),
            ..Default::default()
        };
        let theirs = crate::types::Meta::default();
        let merged = crate::types::Meta::default();

        let revoked = merged_revoked_grants(&merged, [&ours, &theirs], None);
        eprintln!("ROW R-I16-e DECISIVE");
        assert!(
            revoked.get(&g).is_some_and(|ids| ids.len() == 1),
            "the dropped grant gets a new revocation id: {revoked:?}"
        );

        let merged = crate::types::Meta {
            revoked_grants: BTreeMap::from([(g.clone(), BTreeSet::from([held.clone()]))]),
            ..Default::default()
        };
        let revoked = merged_revoked_grants(&merged, [&ours, &theirs], None);
        assert_eq!(
            revoked.get(&g),
            Some(&BTreeSet::from([held])),
            "an id an input holds is kept, and no second id is minted"
        );
    }

    /// A merged vault whose policy allows tag `keep`: `API_KEY` carries it and
    /// `DB_URL` does not. Both hold a shared value, a copy for the grant key
    /// `bot` (filed under `stored`) and someone else's override. The grant
    /// `bot` holds `scope`.
    fn cut_world(
        bot: &str,
        stored: &str,
        scope: &[&str],
    ) -> (Vault, BTreeMap<String, crate::types::GrantEntry>) {
        let mut merged = base_vault();
        merged.policy = Some(policy(&["keep"]));
        merged.recipients.push(bot.into());
        let mut api = merged.secrets["DB_URL"].clone();
        api.shared = "base-cipher-api".into();
        merged.secrets.insert("API_KEY".into(), api);
        merged.schema.insert(
            "API_KEY".into(),
            SchemaEntry {
                tags: vec!["keep".into()],
                ..Default::default()
            },
        );
        for entry in merged.secrets.values_mut() {
            entry.private.insert(stored.into(), "bot-copy".into());
            entry
                .private
                .insert("age1someoneelse".into(), "their-override".into());
        }
        let mut grant = grant_for(bot, "age1alice");
        grant.scope = scope.iter().map(ToString::to_string).collect();
        (merged, BTreeMap::from([("bot".to_string(), grant)]))
    }

    /// A clean two-way merge signs ours' content anew, so it makes the agent
    /// policy cut too: a grant keeping a key loses the forbidden one with its
    /// copy (owed a rotation, reported).
    #[test]
    fn a_two_way_merge_cuts_a_forbidden_key() {
        let (mut merged, grants) = cut_world("age1bot", "age1bot", &["API_KEY", "DB_URL"]);
        let meta = crate::types::Meta {
            grants,
            ..Default::default()
        };
        let (mut conflicts, mut cut) = (Vec::new(), Vec::new());

        let out = merge_meta_two_way(&mut merged, (&meta, &meta), &mut conflicts, &mut cut);
        assert!(conflicts.is_empty(), "{conflicts:?}");
        assert_eq!(out.grants["bot"].scope, ["API_KEY"]);
        assert!(!merged.secrets["DB_URL"].private.contains_key("age1bot"));
        assert!(merged.secrets["API_KEY"].private.contains_key("age1bot"));
        assert!(merged.schema["DB_URL"].revoked_at.is_some());
        assert_eq!(
            crate::save::policy_cut_lines(&cut, ".murk"),
            [
                "◆ grant bot lost DB_URL: the agent policy does not allow it",
                "  it could read DB_URL — rotate them to close it fully (`murk rotate --list` tracks them)",
                "  fixing the policy does not give a lost key back: renew the grant with `murk agent grant --name=bot --only API_KEY --only DB_URL --ttl 365d --renew --vault=.murk`; the agent then needs the new key file",
            ]
        );
    }

    /// A two-way merge that shuts a grant out of every key drops the grant,
    /// and its key leaves the recipients with a conflict.
    #[test]
    fn a_two_way_merge_that_empties_a_grant_conflicts() {
        let (mut merged, grants) = cut_world("age1bot", "age1bot", &["DB_URL"]);
        let meta = crate::types::Meta {
            grants,
            ..Default::default()
        };
        let (mut conflicts, mut cut) = (Vec::new(), Vec::new());

        let out = merge_meta_two_way(&mut merged, (&meta, &meta), &mut conflicts, &mut cut);
        assert!(out.grants.is_empty(), "{:?}", out.grants);
        assert!(!merged.recipients.iter().any(|r| r == "age1bot"));
        assert!(
            conflicts
                .iter()
                .any(|c| c.reason.contains("lost its grant")),
            "{conflicts:?}"
        );
    }

    /// A merge cuts the grant's copy of a forbidden key outside its scope, and
    /// one filed under another spelling of the grant key (an uppercase age
    /// key, an SSH key with a comment). The grant keeps its allowed key, and
    /// everyone else's copies stay.
    #[test]
    fn a_merge_cuts_every_forbidden_copy_of_the_grant() {
        let ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBotGrantKeyForTheSpellingTest";
        let ssh_stored = format!("{ssh} bot@laptop");
        for (bot, stored, scope) in [
            ("age1bot", "age1bot", &["API_KEY"][..]),
            ("age1bot", "AGE1BOT", &["API_KEY", "DB_URL"][..]),
            (ssh, ssh_stored.as_str(), &["API_KEY", "DB_URL"][..]),
        ] {
            let (mut merged, mut grants) = cut_world(bot, stored, scope);

            let cut = cut_by_policy(&mut merged, &mut grants);
            assert_eq!(grants["bot"].scope, ["API_KEY"], "{stored}");
            assert!(
                !merged.secrets["DB_URL"]
                    .private
                    .keys()
                    .any(|pk| crate::recipients::same_recipient(pk, bot)),
                "{stored}: {:?}",
                merged.secrets["DB_URL"].private
            );
            assert!(merged.secrets["API_KEY"].private.contains_key(stored));
            assert!(
                merged.secrets["DB_URL"]
                    .private
                    .contains_key("age1someoneelse")
            );
            assert!(merged.schema["DB_URL"].revoked_at.is_some(), "{stored}");
            assert_eq!(cut.len(), 1, "{stored}");
            assert_eq!(cut[0].keys, ["DB_URL"]);
        }
    }

    /// A merge drops a scope entry for a key with no shared value, as a save
    /// does, with no cut, no debt and no schema entry for it.
    #[test]
    fn a_merge_drops_a_scope_entry_for_a_key_with_no_shared_value() {
        let (mut merged, mut grants) = cut_world("age1bot", "age1bot", &["API_KEY", "GONE"]);
        merged.policy = None;

        let cut = cut_by_policy(&mut merged, &mut grants);
        assert_eq!(grants["bot"].scope, ["API_KEY"]);
        assert!(cut.is_empty(), "{cut:?}");
        assert!(!merged.schema.contains_key("GONE"));
    }

    /// A scope key the policy allows that is now group-only leaves the grant
    /// with the grant's leftover copy, as a save drops it: no cut is reported
    /// and nothing owes a rotation, and the group's value and everyone else's
    /// copies stay.
    #[test]
    fn a_merge_drops_a_group_only_scope_key_with_its_copy() {
        let (mut merged, mut grants) = cut_world("age1bot", "age1bot", &["API_KEY", "DB_URL"]);
        merged.policy = None;
        let api = merged.secrets.get_mut("API_KEY").unwrap();
        api.shared.clear();
        api.grouped.insert("ops".into(), "ops-cipher".into());

        let cut = cut_by_policy(&mut merged, &mut grants);
        assert_eq!(grants["bot"].scope, ["DB_URL"]);
        assert!(cut.is_empty(), "{cut:?}");
        let api = &merged.secrets["API_KEY"];
        assert!(!api.private.contains_key("age1bot"), "{:?}", api.private);
        assert!(api.private.contains_key("age1someoneelse"));
        assert_eq!(api.grouped["ops"], "ops-cipher");
        assert_eq!(merged.schema["API_KEY"].revoked_at, None);
        assert!(merged.secrets["DB_URL"].private.contains_key("age1bot"));
    }

    /// A forbidden copy of a key that holds only a group value may still be
    /// the live value: the merge reports it and marks it owed, and the way
    /// back leaves it out (a grant can only be given a shared value).
    #[test]
    fn a_merge_reports_a_forbidden_copy_of_a_group_only_key() {
        let (mut merged, mut grants) = cut_world("age1bot", "age1bot", &["API_KEY"]);
        let db = merged.secrets.get_mut("DB_URL").unwrap();
        db.shared.clear();
        db.grouped.insert("ops".into(), "ops-cipher".into());

        let cut = cut_by_policy(&mut merged, &mut grants);
        assert_eq!(grants["bot"].scope, ["API_KEY"]);
        assert_eq!(cut[0].keys, ["DB_URL"]);
        assert_eq!(cut[0].owed, ["DB_URL"]);
        assert!(cut[0].way_back.is_none(), "{cut:?}");
        assert!(merged.schema["DB_URL"].revoked_at.is_some());
        assert_eq!(merged.secrets["DB_URL"].grouped["ops"], "ops-cipher");
    }

    /// A forbidden leftover copy of a key with no shared or group value left
    /// is deleted without a report or debt: no rotation could settle it.
    #[test]
    fn a_merge_deletes_a_forbidden_leftover_copy_without_a_report() {
        let (mut merged, mut grants) = cut_world("age1bot", "age1bot", &["API_KEY"]);
        merged.secrets.get_mut("DB_URL").unwrap().shared.clear();

        let cut = cut_by_policy(&mut merged, &mut grants);
        assert_eq!(grants["bot"].scope, ["API_KEY"]);
        assert!(cut.is_empty(), "{cut:?}");
        assert!(!merged.secrets["DB_URL"].private.contains_key("age1bot"));
        assert_eq!(
            merged
                .schema
                .get("DB_URL")
                .and_then(|e| e.revoked_at.clone()),
            None
        );
    }

    /// A two-way merge in which only theirs holds a revocation id for a key:
    /// the merged meta holds the union of both sides' sets.
    #[test]
    fn row_r_i11_d_tombstone() {
        let id = "00112233445566778899aabbccddeeff".to_string();
        let ours = crate::types::Meta::default();
        let theirs = crate::types::Meta {
            revoked_grants: BTreeMap::from([("age1grant".to_string(), BTreeSet::from([id]))]),
            ..Default::default()
        };
        let mut conflicts = Vec::new();
        let merged = merge_meta_two_way(
            &mut base_vault(),
            (&ours, &theirs),
            &mut conflicts,
            &mut Vec::new(),
        );
        assert!(conflicts.is_empty(), "{conflicts:?}");
        eprintln!("ROW R-I11-d:tombstone DECISIVE");
        assert_eq!(
            merged.revoked_grants, theirs.revoked_grants,
            "the two-way merge keeps theirs' revocation id"
        );
    }

    /// A two-way merge whose sides name a recipient differently, or pin a
    /// GitHub user to different keys, conflicts on that entry: without an
    /// authority neither side's label or pin may silently win.
    #[test]
    fn two_way_meta_conflicts_on_names_and_github_pins_that_differ() {
        let ours = crate::types::Meta {
            recipients: std::collections::HashMap::from([(
                "age1alice".to_string(),
                "alice".to_string(),
            )]),
            github_pins: std::collections::HashMap::from([(
                "octo".to_string(),
                vec!["ssh-ed25519 A".to_string()],
            )]),
            ..Default::default()
        };
        let theirs = crate::types::Meta {
            recipients: std::collections::HashMap::from([(
                "age1alice".to_string(),
                "mallory".to_string(),
            )]),
            github_pins: std::collections::HashMap::from([(
                "octo".to_string(),
                vec!["ssh-ed25519 B".to_string()],
            )]),
            ..Default::default()
        };
        let mut conflicts = Vec::new();
        merge_meta_two_way(
            &mut base_vault(),
            (&ours, &theirs),
            &mut conflicts,
            &mut Vec::new(),
        );
        let fields: Vec<&str> = conflicts.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(fields, ["names.age1alice", "github_pins.octo"]);
    }

    #[test]
    fn github_aliases_do_not_split_pins_or_conflict_on_case_alone() {
        let ours = Meta {
            recipients: [("age1alice".into(), "Octo@github".into())].into(),
            github_pins: [("Octo".into(), vec!["fp1".into(), "fp2".into()])].into(),
            ..Meta::default()
        };
        let mut theirs = Meta {
            recipients: [("age1alice".into(), "octo@github".into())].into(),
            github_pins: [
                ("OCTO".into(), vec!["fp2".into()]),
                ("octo".into(), vec!["fp1".into()]),
            ]
            .into(),
            ..Meta::default()
        };
        let mut conflicts = Vec::new();
        eprintln!("ROW R-GitHub-merge-two-way DECISIVE");
        merge_meta_two_way(
            &mut base_vault(),
            (&ours, &theirs),
            &mut conflicts,
            &mut Vec::new(),
        );
        assert!(conflicts.is_empty(), "{conflicts:?}");

        theirs
            .github_pins
            .get_mut("octo")
            .unwrap()
            .push("fp3".into());
        merge_meta_two_way(
            &mut base_vault(),
            (&ours, &theirs),
            &mut conflicts,
            &mut Vec::new(),
        );
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert_eq!(conflicts[0].field, "github_pins.octo");
    }

    #[test]
    fn three_way_github_pins_merge_under_one_username() {
        let base = base_vault();
        let mut merged = base.clone();
        let meta = |user: &str, fingerprint: &str| Meta {
            github_pins: [(user.into(), vec![fingerprint.into()])].into(),
            ..Meta::default()
        };
        let old = meta("Octo", "old");
        let ours = meta("OCTO", "ours");
        let theirs = meta("octo", "theirs");
        let mut conflicts = Vec::new();
        eprintln!("ROW R-GitHub-merge-three-way DECISIVE");
        let result = merge_meta(
            &mut merged,
            (&base, Some(&old)),
            (&base, &ours),
            (&base, &theirs),
            &mut conflicts,
            &mut Vec::new(),
        );
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert_eq!(conflicts[0].field, "github_pins.octo");
        assert_eq!(result.github_pins, meta("octo", "ours").github_pins);
    }

    /// Control for G7 end to end: ours revoked grant G (its set holds G's
    /// id). Theirs is the revision that added G's grant record, over an
    /// authority ancestor from before the grant. Today's recipient rule stops
    /// it first: G is a recipient added on one side only, so the merge
    /// conflicts, nothing is signed and the meta stays ours'. If that rule
    /// ever lets G's record back through, this control fails and
    /// [`row_r_i11_f_c_v3`] is the guard that stands.
    #[test]
    fn row_r_i11_f_c_v3_control() {
        use crate::testutil::{ENV_LOCK, generate_keypair, make_identity};

        let _env = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (alice_secret, alice) = generate_keypair();
        let alice_identity = make_identity(&alice_secret);
        let (_, g) = generate_keypair();
        let granted = crate::types::Meta {
            grants: BTreeMap::from([("bot".to_string(), grant_for(&g, &alice))]),
            ..Default::default()
        };
        let revoked = crate::types::Meta {
            revoked_grants: BTreeMap::from([(
                g.clone(),
                BTreeSet::from(["00112233445566778899aabbccddeeff".to_string()]),
            )]),
            ..Default::default()
        };

        let mut base = base_vault();
        base.recipients = vec![alice.clone()];
        base.generation = 1;
        base.vault_id = "00112233445566778899aabbccddeeff".into();
        let mut theirs = base.clone();
        let mut ours = base.clone();
        seal(&mut base, &crate::types::Meta::default(), &alice_identity);
        theirs.generation = 2;
        theirs.recipients.push(g.clone());
        theirs.agents = crate::agents::blobs_for(&granted.grants, &[]).unwrap();
        seal(&mut theirs, &granted, &alice_identity);
        ours.generation = 3;
        ours.schema.get_mut("DB_URL").unwrap().description = "the database".into();
        seal(&mut ours, &revoked, &alice_identity);

        let (result, regenerated) = trusting(&alice_secret, &alice, || {
            keyed(&base, &ours, &theirs, ".murk")
        });
        assert!(
            result
                .conflicts
                .iter()
                .any(|c| c.field == format!("recipients.{}", recipient_label(&g))
                    && c.reason == "added on one side but not the other"),
            "the returning grant conflicts on its recipient: {:?}",
            result.conflicts
        );
        assert!(!regenerated, "nothing is signed");
        assert_eq!(result.vault.meta, ours.meta, "the meta stays ours'");
    }

    /// G7 at the result check: a merged result that holds the grant record
    /// of a key the merged set holds as revoked is a conflict, and so is the
    /// key listed as a plain recipient. A result whose grant this machine
    /// re-admitted (no id left) passes.
    #[test]
    fn row_r_i11_f_c_v3() {
        let g = "age1grantkey".to_string();
        let mut merged = base_vault();
        merged.recipients = vec!["age1alice".into(), g.clone()];
        let tombstone = BTreeMap::from([(
            g.clone(),
            BTreeSet::from(["00112233445566778899aabbccddeeff".to_string()]),
        )]);
        let with_record = crate::types::Meta {
            grants: BTreeMap::from([("bot".to_string(), grant_for(&g, "age1alice"))]),
            revoked_grants: tombstone.clone(),
            ..Default::default()
        };
        let conflict = revoked_grant_conflict(&merged, &with_record, ".murk");
        eprintln!("ROW R-I11-f:c-v3 DECISIVE");
        assert!(
            conflict
                .as_ref()
                .is_some_and(|c| c.field == "grants.bot" && c.reason.contains("--re-add")),
            "the returning grant record is refused: {conflict:?}"
        );

        let plain = crate::types::Meta {
            revoked_grants: tombstone,
            ..Default::default()
        };
        assert!(
            revoked_grant_conflict(&merged, &plain, ".murk")
                .is_some_and(|c| c.field.starts_with("recipients.")),
            "the key listed without its grant record is refused"
        );

        let readmitted = crate::types::Meta {
            revoked_grants: BTreeMap::new(),
            ..with_record
        };
        assert!(
            revoked_grant_conflict(&merged, &readmitted, ".murk").is_none(),
            "a grant with no id left passes"
        );
    }
}
