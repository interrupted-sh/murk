// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Named recipient groups: the access-segmentation primitive.
//!
//! A group is a named subset of the vault's recipients. Secrets assigned to a
//! group are encrypted only to its members, so a leaked member key can't read
//! secrets outside that member's groups. Membership lives in the encrypted meta
//! (see [`crate::types::Meta::groups`]) so org structure doesn't leak, and is
//! covered by the keyed MAC so it can't be tampered with undetected.
//!
//! Two group names are reserved as routing aliases for the existing tiers and
//! are never stored: `everyone` (the shared value, encrypted to all recipients)
//! and `me` (a personal scoped value, encrypted to the caller only).

use crate::error::MurkError;
use crate::recipients::same_recipient;
use crate::types;

/// Destination tier for a secret: where a written value lives and who can
/// decrypt it. Parsed from a `--group` value (CLI) or `tier` option (bindings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretTier {
    /// The shared value, encrypted to all recipients (the default).
    Everyone,
    /// A personal scoped value, encrypted to the caller only.
    Me,
    /// A named group, encrypted to that group's members.
    Group(String),
}

impl SecretTier {
    /// Parse a tier name. The reserved aliases (see [`is_reserved`]) route to
    /// the shared/scoped tiers; any other name is a named group.
    pub fn parse(name: &str) -> Self {
        reserved_tier(name).unwrap_or_else(|| SecretTier::Group(name.to_string()))
    }
}

/// The tier a reserved group name routes to, or `None` for an ordinary group
/// name. This is the single alias table: a real group can't take these names.
fn reserved_tier(name: &str) -> Option<SecretTier> {
    match name {
        "everyone" | "all" | "shared" => Some(SecretTier::Everyone),
        "me" | "self" | "mine" => Some(SecretTier::Me),
        _ => None,
    }
}

/// True if `name` is a reserved routing alias.
pub fn is_reserved(name: &str) -> bool {
    reserved_tier(name).is_some()
}

/// Validate a group name: 1–64 chars of `[A-Za-z0-9_-]`, not reserved.
pub fn validate_group_name(name: &str) -> Result<(), MurkError> {
    crate::grants::validate_short_name(name, "group").map_err(MurkError::Group)?;
    if is_reserved(name) {
        return Err(MurkError::Group(format!(
            "\"{name}\" is a reserved name (it routes to the {name} tier, not a group)"
        )));
    }
    Ok(())
}

/// Create a new empty group, seeded with the creator as its first member so
/// they can always read and re-encrypt it. Errors if the name is invalid or the
/// group already exists.
pub fn create_group(
    murk: &mut types::Murk,
    name: &str,
    creator_pubkey: &str,
) -> Result<(), MurkError> {
    validate_group_name(name)?;
    if murk.groups.contains_key(name) {
        return Err(MurkError::Group(format!("group already exists: {name}")));
    }
    murk.groups
        .insert(name.into(), vec![creator_pubkey.to_string()]);
    Ok(())
}

/// Delete a group. Refuses if any secret is still assigned to it — the caller
/// should reassign or remove those secrets first, so no data is silently
/// orphaned (group ciphertext would become unreadable) — and refuses an
/// operator who is not a member, like every other membership change.
pub fn delete_group(
    vault: &types::Vault,
    murk: &mut types::Murk,
    name: &str,
    operator_pubkey: &str,
) -> Result<(), MurkError> {
    let Some(members) = murk.groups.get(name) else {
        return Err(MurkError::Group(format!("group not found: {name}")));
    };
    if !members.is_empty() && !members.iter().any(|pk| pk == operator_pubkey) {
        return Err(MurkError::Group(format!(
            "you must be a member of group \"{name}\" to delete it"
        )));
    }
    let assigned: Vec<&str> = vault
        .secrets
        .iter()
        .filter(|(_, e)| e.grouped.contains_key(name))
        .map(|(k, _)| k.as_str())
        .collect();
    if !assigned.is_empty() {
        return Err(MurkError::Group(format!(
            "group \"{name}\" still has {} secret(s) assigned ({}) — reassign or remove them first",
            assigned.len(),
            assigned.join(", ")
        )));
    }
    murk.groups.remove(name);
    Ok(())
}

/// Resolve a member spec (a pubkey or a display name) to a recipient pubkey.
/// The result must be an authorized recipient of the vault.
pub fn resolve_member(
    vault: &types::Vault,
    murk: &types::Murk,
    spec: &str,
) -> Result<String, MurkError> {
    if let Some(pk) = crate::recipients::find_recipient(vault, spec) {
        return Ok(pk.clone());
    }
    let matched: Vec<&String> = murk
        .recipients
        .iter()
        .filter(|(_, name)| crate::github::same_display_name(name, spec))
        .map(|(pk, _)| pk)
        .collect();
    match matched.as_slice() {
        [] => Err(MurkError::Group(format!(
            "no recipient matches \"{}\" — authorize them first with `murk circle authorize`",
            crate::validate::show_key(spec)
        ))),
        [pk] => Ok((*pk).clone()),
        _ => Err(MurkError::Group(format!(
            "ambiguous name \"{spec}\" matches {} recipients — use a pubkey",
            matched.len()
        ))),
    }
}

/// Add a member to a group. The group must exist, the operator must already be
/// a member (so they can re-encrypt the group's secrets), and the new member
/// must be an authorized recipient that is not an agent grant: a grant reads
/// exactly its `--only` keys, and a group would widen that silently. Returns
/// true if the member was added (false if already present).
pub fn add_member(
    murk: &mut types::Murk,
    name: &str,
    member_pubkey: &str,
    operator_pubkey: &str,
) -> Result<bool, MurkError> {
    if let Some((grant, _)) = murk.grants.iter().find(|(_, g)| g.pubkey == member_pubkey) {
        return Err(MurkError::Group(format!(
            "agent grant {grant} can't join a group — a grant reads only its --only keys; mint a grant with the keys it needs instead"
        )));
    }
    let members = murk
        .groups
        .get_mut(name)
        .ok_or_else(|| MurkError::Group(format!("group not found: {name}")))?;
    if !is_member(members, operator_pubkey) {
        return Err(MurkError::Group(format!(
            "you must be a member of group \"{name}\" to modify it"
        )));
    }
    if is_member(members, member_pubkey) {
        return Ok(false);
    }
    members.push(member_pubkey.to_string());
    Ok(true)
}

/// Remove a member from a group. The operator must be a member. Refuses to
/// remove the last member (the group's secrets would become unreadable).
/// Returns true if the member was removed (false if not present).
pub fn remove_member(
    murk: &mut types::Murk,
    name: &str,
    member_pubkey: &str,
    operator_pubkey: &str,
) -> Result<bool, MurkError> {
    let members = murk
        .groups
        .get_mut(name)
        .ok_or_else(|| MurkError::Group(format!("group not found: {name}")))?;
    if !is_member(members, operator_pubkey) {
        return Err(MurkError::Group(format!(
            "you must be a member of group \"{name}\" to modify it"
        )));
    }
    if !is_member(members, member_pubkey) {
        return Ok(false);
    }
    if members.iter().all(|pk| same_recipient(pk, member_pubkey)) {
        return Err(MurkError::Group(format!(
            "cannot remove the last member of group \"{name}\" — delete the group instead"
        )));
    }
    members.retain(|pk| !same_recipient(pk, member_pubkey));
    Ok(true)
}

/// Whether `pubkey` is in `members` under any spelling of the key (a legacy
/// member entry may carry an SSH comment or be an uppercase age key).
pub(crate) fn is_member(members: &[String], pubkey: &str) -> bool {
    members.iter().any(|pk| same_recipient(pk, pubkey))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::testutil::{empty_murk, empty_vault};

    #[test]
    fn validate_rejects_reserved_and_invalid() {
        assert!(validate_group_name("prod").is_ok());
        assert!(validate_group_name("dev-team_1").is_ok());
        assert!(validate_group_name("me").is_err());
        assert!(validate_group_name("everyone").is_err());
        assert!(validate_group_name("").is_err());
        assert!(validate_group_name("has space").is_err());
        assert!(validate_group_name(&"x".repeat(65)).is_err());
    }

    #[test]
    fn create_seeds_creator_as_member() {
        let mut murk = empty_murk();
        create_group(&mut murk, "prod", "age1alice").unwrap();
        assert_eq!(murk.groups["prod"], vec!["age1alice".to_string()]);
        // Duplicate create fails.
        assert!(create_group(&mut murk, "prod", "age1alice").is_err());
    }

    #[test]
    fn add_member_requires_operator_membership() {
        let mut murk = empty_murk();
        create_group(&mut murk, "prod", "age1alice").unwrap();
        // A non-member operator can't modify the group.
        assert!(add_member(&mut murk, "prod", "age1bob", "age1carol").is_err());
        // A member can.
        assert!(add_member(&mut murk, "prod", "age1bob", "age1alice").unwrap());
        // Adding an existing member is a no-op.
        assert!(!add_member(&mut murk, "prod", "age1bob", "age1alice").unwrap());
        assert_eq!(murk.groups["prod"].len(), 2);
    }

    #[test]
    fn remove_member_refuses_last() {
        let mut murk = empty_murk();
        create_group(&mut murk, "prod", "age1alice").unwrap();
        add_member(&mut murk, "prod", "age1bob", "age1alice").unwrap();
        assert!(remove_member(&mut murk, "prod", "age1bob", "age1alice").unwrap());
        // Only alice left — removing her is refused.
        assert!(remove_member(&mut murk, "prod", "age1alice", "age1alice").is_err());
    }

    #[test]
    fn delete_refuses_when_secrets_assigned() {
        let mut vault = empty_vault();
        let mut murk = empty_murk();
        create_group(&mut murk, "prod", "age1alice").unwrap();

        // No secrets yet — delete works.
        delete_group(&vault, &mut murk, "prod", "age1alice").unwrap();

        // Re-create and assign a secret; now delete is refused.
        create_group(&mut murk, "prod", "age1alice").unwrap();
        vault.secrets.insert(
            "K".into(),
            types::SecretEntry {
                grouped: BTreeMap::from([("prod".into(), "ct".into())]),
                ..Default::default()
            },
        );
        assert!(delete_group(&vault, &mut murk, "prod", "age1alice").is_err());
        // A non-member may not delete it either, even once it is empty.
        vault.secrets.clear();
        assert!(delete_group(&vault, &mut murk, "prod", "age1bob").is_err());
    }

    #[test]
    fn delete_requires_membership() {
        let vault = empty_vault();
        let mut murk = empty_murk();
        create_group(&mut murk, "prod", "age1alice").unwrap();
        assert!(delete_group(&vault, &mut murk, "prod", "age1bob").is_err());
        assert!(murk.groups.contains_key("prod"));
    }

    #[test]
    fn resolve_member_by_name_and_pubkey() {
        let vault = types::Vault {
            recipients: vec!["age1alice".into()],
            ..empty_vault()
        };
        let mut murk = empty_murk();
        murk.recipients.insert("age1alice".into(), "alice".into());

        assert_eq!(
            resolve_member(&vault, &murk, "age1alice").unwrap(),
            "age1alice"
        );
        assert_eq!(resolve_member(&vault, &murk, "alice").unwrap(), "age1alice");
        // An unknown spec points the user at authorizing the recipient first,
        // not at an ambiguity they can't resolve.
        let err = resolve_member(&vault, &murk, "nobody")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no recipient matches"), "{err}");

        murk.recipients.insert("age1bob".into(), "bob".into());
        murk.recipients.insert("age1bob2".into(), "bob".into());
        let err = resolve_member(&vault, &murk, "bob")
            .unwrap_err()
            .to_string();
        assert!(err.contains("ambiguous"), "{err}");
    }

    #[test]
    fn github_group_member_lookup_matches_case_but_requires_a_key_if_ambiguous() {
        let vault = types::Vault {
            recipients: vec!["age1alice".into(), "age1bob".into(), "age1carol".into()],
            ..empty_vault()
        };
        let mut murk = empty_murk();
        murk.recipients
            .insert("age1alice".into(), "Octo@github".into());
        murk.recipients.insert("age1carol".into(), "Carol".into());
        eprintln!("ROW R-GitHub-group DECISIVE");
        assert_eq!(
            resolve_member(&vault, &murk, "octo@github").unwrap(),
            "age1alice"
        );
        assert!(resolve_member(&vault, &murk, "carol").is_err());

        murk.recipients
            .insert("age1bob".into(), "octo@github".into());
        let err = resolve_member(&vault, &murk, "Octo@github")
            .unwrap_err()
            .to_string();
        assert!(err.contains("matches 2 recipients"), "{err}");
    }

    #[test]
    fn add_member_refuses_only_grant_keys() {
        let mut murk = empty_murk();
        murk.grants.insert(
            "ci".into(),
            types::GrantEntry {
                pubkey: "age1agent".into(),
                ..Default::default()
            },
        );
        create_group(&mut murk, "prod", "age1alice").unwrap();
        // A grant reads only its --only keys; a group would widen that.
        let err = add_member(&mut murk, "prod", "age1agent", "age1alice").unwrap_err();
        assert!(err.to_string().contains("can't join a group"), "{err}");
        // A grant elsewhere in the vault doesn't block an ordinary recipient.
        assert!(add_member(&mut murk, "prod", "age1bob", "age1alice").unwrap());
        assert_eq!(murk.groups["prod"], ["age1alice", "age1bob"]);
    }

    /// An older murk stored keys as typed, so a group may list its member
    /// under another spelling (uppercase age, SSH comment) than the identity's
    /// canonical pubkey. That member can still manage the group and add
    /// secrets to it, and removing a member removes every spelling.
    #[test]
    fn group_membership_matches_legacy_key_spellings() {
        let alice = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
        let bob = format!("{} bob@laptop", crate::testutil::SSH_ED25519_PK);
        let mut murk = empty_murk();
        murk.groups
            .insert("ops".into(), vec![alice.to_ascii_uppercase(), bob.clone()]);

        assert!(add_member(&mut murk, "ops", "age1carol", alice).unwrap());
        assert!(!add_member(&mut murk, "ops", crate::testutil::SSH_ED25519_PK, alice).unwrap());
        assert!(remove_member(&mut murk, "ops", crate::testutil::SSH_ED25519_PK, alice).unwrap());
        assert_eq!(
            murk.groups["ops"],
            vec![alice.to_ascii_uppercase(), "age1carol".to_string()]
        );

        let mut vault = empty_vault();
        crate::add_grouped_secret(
            &mut vault,
            &mut murk,
            "KEY",
            "v",
            None,
            None,
            "ops",
            &[],
            alice,
        )
        .unwrap();
        assert!(murk.grouped["KEY"].contains_key("ops"));
    }
}
