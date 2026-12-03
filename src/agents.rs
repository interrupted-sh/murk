// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What an agent grant gets instead of the vault meta.
//!
//! The meta holds the MAC key, recipient names, groups, signers and every
//! grant, so whoever can read it can re-MAC a hand-edited vault and sees the
//! team's structure. Grants are not meta recipients. Each grant instead gets
//! an `agents` blob encrypted to its key alone, holding only its own record
//! ([`AgentMeta`]), plus its scoped values as before.
//!
//! A grant can't check the MAC, so it trusts a vault only by its signature,
//! and only against signers named outside the vault: the anchor lines the
//! operator writes into the grant's key file when minting it (plus
//! `MURK_TRUSTED_SIGNERS`). Nothing inside the vault is consulted for that.

use std::collections::BTreeMap;

use crate::error::MurkError;
use crate::trust::TrustedSigners;
use crate::types::{self, AgentMeta};
use crate::{crypto, decrypt_value, encrypt_value};

/// The key-file line that names one trusted signer, in the
/// [`crate::trust::parse_trusted_signer`] format.
pub const ANCHOR_PREFIX: &str = "# murk-trusted-signer:";

/// The trusted signers named in a grant key file's anchor lines. Lines that
/// aren't anchor lines (the key itself, age's own comments) are skipped; a
/// malformed anchor line is an error rather than a silently smaller anchor.
pub fn anchor_from_key_text(text: &str) -> Result<TrustedSigners, String> {
    let mut out = TrustedSigners::new();
    for line in text.lines() {
        let Some(entry) = line.trim().strip_prefix(ANCHOR_PREFIX) else {
            continue;
        };
        let (key, vk) = crate::trust::parse_trusted_signer(entry)
            .map_err(|e| format!("grant key file: {e}"))?;
        out.insert(key, vk);
    }
    Ok(out)
}

/// The trusted signers to anchor a new grant on: this machine's pinned trusted
/// signers for `vault_path`, plus `minter` (who signs the vault the grant first
/// reads), kept only while they are recipients of `vault`, the vault being
/// saved with the grant. Empty when nobody here can sign.
pub fn anchor_signers(
    vault_path: &str,
    vault: &types::Vault,
    minter: &crypto::MurkIdentity,
) -> Result<TrustedSigners, String> {
    let mut signers = crate::trust::pinned_trusted_signers(vault_path)?;
    if let (Ok(pk), Some(sk)) = (minter.pubkey_string(), minter.signing_key()) {
        let canonical = crate::recipients::canonical_recipient(&pk).into_owned();
        let vk = (!canonical.starts_with("ssh-")).then(|| sk.verifying_key());
        signers.insert(canonical, vk);
    }
    let current: std::collections::BTreeSet<String> = vault
        .recipients
        .iter()
        .map(|r| crate::recipients::canonical_recipient(r).into_owned())
        .collect();
    signers.retain(|key, _| current.contains(key));
    Ok(signers)
}

/// The `# murk-trusted-signer:` lines for `signers`, to head a grant key file.
pub fn anchor_lines(signers: &TrustedSigners) -> String {
    let mut out = String::new();
    for (key, vk) in signers {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "{ANCHOR_PREFIX} {}",
            crate::trust::format_trusted_signer(key, vk.as_deref())
        );
    }
    out
}

/// The key-file line that names the grant the key belongs to (its name).
pub const GRANT_ID_PREFIX: &str = "# murk-grant-id:";

/// The key-file line that carries the grant's expiry (RFC 3339, UTC).
pub const GRANT_EXPIRES_PREFIX: &str = "# murk-grant-expires:";

/// The grant a key file says it holds, from its `# murk-grant-id:` and
/// `# murk-grant-expires:` lines. Both are `None` for a key file written
/// before murk recorded them, or a bare `AGE-SECRET-KEY-1` line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KeyFileGrant {
    pub id: Option<String>,
    pub expires: Option<crate::time::UtcTime>,
}

/// The grant id and expiry a grant key file carries. A malformed or repeated
/// line is an error: the key file bounds the grant, so a bound murk can't
/// read fails closed rather than silently falling back to the vault's record.
pub fn grant_from_key_text(text: &str) -> Result<KeyFileGrant, String> {
    let mut out = KeyFileGrant::default();
    for line in text.lines() {
        let line = line.trim();
        if let Some(id) = line.strip_prefix(GRANT_ID_PREFIX) {
            let id = id.trim();
            if id.is_empty() {
                return Err("grant key file: empty grant id".into());
            }
            if out.id.replace(id.to_string()).is_some() {
                return Err("grant key file: more than one grant id line".into());
            }
        } else if let Some(exp) = line.strip_prefix(GRANT_EXPIRES_PREFIX) {
            let exp = exp.trim();
            let parsed = crate::time::UtcTime::parse(exp)
                .ok_or_else(|| format!("grant key file: unreadable grant expiry {exp:?}"))?;
            if out.expires.replace(parsed).is_some() {
                return Err("grant key file: more than one grant expiry line".into());
            }
        }
    }
    Ok(out)
}

/// The `# murk-grant-id:` and `# murk-grant-expires:` lines for the grant
/// `name` expiring at `expires_at`, to head its key file.
pub fn grant_lines(name: &str, expires_at: &str) -> String {
    format!("{GRANT_ID_PREFIX} {name}\n{GRANT_EXPIRES_PREFIX} {expires_at}\n")
}

/// The `agents` entry for `pubkey`, matched canonically.
pub(crate) fn blob_for<'a>(vault: &'a types::Vault, pubkey: &str) -> Option<&'a String> {
    let want = crate::recipients::canonical_recipient(pubkey).into_owned();
    vault
        .agents
        .iter()
        .find(|(k, _)| crate::recipients::canonical_recipient(k).into_owned() == want)
        .map(|(_, blob)| blob)
}

/// The `agents` blob `identity` loads through, if it is an agent grant: it has
/// a blob, and it cannot open the meta. A key that opens the meta is an
/// operator whatever the vault says, so a blob a meta writer planted for an
/// operator's key never routes them into the grant path.
pub(crate) fn loader_blob(vault: &types::Vault, identity: &crypto::MurkIdentity) -> Option<String> {
    let blob = blob_for(vault, &identity.pubkey_string().ok()?)?;
    let opens_meta = !vault.meta.is_empty() && decrypt_value(&vault.meta, identity).is_ok();
    (!opens_meta).then(|| blob.clone())
}

/// Decrypt and check the grant record in `blob` for `pubkey`.
pub(crate) fn open_blob(
    blob: &str,
    identity: &crypto::MurkIdentity,
    pubkey: &str,
) -> Result<AgentMeta, MurkError> {
    let corrupt = || {
        MurkError::Integrity(
            "your agent grant record is corrupt — the vault may have been tampered with".into(),
        )
    };
    let plaintext = decrypt_value(blob, identity).map_err(|_| corrupt())?;
    let meta: AgentMeta = serde_json::from_slice(&plaintext).map_err(|_| corrupt())?;
    if crate::recipients::canonical_recipient(&meta.grant.pubkey).into_owned()
        != crate::recipients::canonical_recipient(pubkey).into_owned()
        || crate::grants::validate_grant_name(&meta.name).is_err()
    {
        return Err(corrupt());
    }
    Ok(meta)
}

/// Rebuild `vault.agents` for the grants in `current`: one blob per grant,
/// encrypted to that grant's key alone. A grant whose record is unchanged
/// since load keeps its blob (no churn in the diff); blobs for grants that are
/// gone are dropped.
pub(crate) fn rebuild(
    vault: &mut types::Vault,
    original: &types::Murk,
    current: &types::Murk,
) -> Result<(), MurkError> {
    let agents = blobs_for(&current.grants, &[(vault, &original.grants)])?;
    vault.agents = agents;
    Ok(())
}

/// One `agents` blob per grant in `grants`. A grant whose record equals the
/// one in a `previous` vault's grants reuses that vault's blob; any other is
/// encrypted afresh to the grant's key alone.
pub(crate) fn blobs_for(
    grants: &BTreeMap<String, types::GrantEntry>,
    previous: &[(&types::Vault, &BTreeMap<String, types::GrantEntry>)],
) -> Result<BTreeMap<String, String>, MurkError> {
    let mut agents = BTreeMap::new();
    for (name, grant) in grants {
        let kept = previous
            .iter()
            .filter(|(_, prev)| prev.get(name) == Some(grant))
            .find_map(|(vault, _)| blob_for(vault, &grant.pubkey))
            .cloned();
        let blob = if let Some(blob) = kept {
            blob
        } else {
            let record = AgentMeta {
                name: name.clone(),
                grant: grant.clone(),
            };
            let json = serde_json::to_vec(&record)
                .map_err(|e| MurkError::Secret(format!("agent record serialize: {e}")))?;
            encrypt_value(&json, &[crypto::parse_recipient(&grant.pubkey)?])?
        };
        agents.insert(grant.pubkey.clone(), blob);
    }
    Ok(agents)
}

/// `recipients` without the keys of `grants`: who the meta is encrypted to.
pub(crate) fn meta_recipients(
    recipients: &[String],
    grants: &BTreeMap<String, types::GrantEntry>,
) -> Vec<String> {
    let grant_keys: std::collections::BTreeSet<String> = grants
        .values()
        .map(|g| crate::recipients::canonical_recipient(&g.pubkey).into_owned())
        .collect();
    recipients
        .iter()
        .filter(|pk| !grant_keys.contains(&crate::recipients::canonical_recipient(pk).into_owned()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_lines_round_trip_and_other_lines_are_ignored() {
        let (sk, pk) = crate::testutil::generate_keypair();
        let id = crate::testutil::make_identity(&sk);
        let vk = id.signing_key().unwrap().verifying_key();
        let text = format!("# created: today\n{ANCHOR_PREFIX} {pk}:{vk}\nAGE-SECRET-KEY-1ABC\n");
        let anchor = anchor_from_key_text(&text).unwrap();
        assert_eq!(anchor.get(&pk), Some(&Some(vk)));
        assert_eq!(anchor.len(), 1);
        assert!(anchor_from_key_text(&format!("{ANCHOR_PREFIX} {pk}\n")).is_err());
    }

    #[test]
    fn grant_lines_round_trip_and_malformed_lines_fail() {
        let text = format!(
            "{}AGE-SECRET-KEY-1ABC\n",
            grant_lines("bot", "2026-06-16T02:00:00Z")
        );
        let grant = grant_from_key_text(&text).unwrap();
        assert_eq!(grant.id.as_deref(), Some("bot"));
        assert_eq!(grant.expires.unwrap().format(), "2026-06-16T02:00:00Z");
        assert_eq!(
            grant_from_key_text("AGE-SECRET-KEY-1ABC\n").unwrap(),
            KeyFileGrant::default()
        );
        for bad in [
            format!("{GRANT_EXPIRES_PREFIX} soon\n"),
            format!("{GRANT_ID_PREFIX}\n"),
            format!("{GRANT_ID_PREFIX} a\n{GRANT_ID_PREFIX} b\n"),
            format!(
                "{GRANT_EXPIRES_PREFIX} 2026-06-16T02:00:00Z\n{GRANT_EXPIRES_PREFIX} 2099-01-01T00:00:00Z\n"
            ),
        ] {
            assert!(grant_from_key_text(&bad).is_err(), "{bad}");
        }
    }
}
