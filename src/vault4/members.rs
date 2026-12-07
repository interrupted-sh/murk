// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Naming a member of a 4.0 vault, and finding the verifying key of a pair
//! to confirm (SPEC.md, Keys and names, Display, and Signer registry in a
//! 4.0 vault, Key bytes for a confirmation).

use std::path::Path;

use super::{Opened, b64d, format, fp_text};
use crate::pq::{Fingerprint, PqVerifyingKey, SignatureContext};
use crate::validate::show;

/// The most vault revisions [`key_from_history`] reads.
const HISTORY_CAP: usize = 1000;

/// A new group's name: text murk writes (no control characters), with no
/// `:` (an epoch record names a group as `group:<name>`).
pub fn check_group_name(name: &str) -> Result<(), String> {
    crate::validate::new_text(name, false).map_err(|why| format!("group name {why}"))?;
    if name.is_empty() || name.contains(':') {
        return Err("a group name is not empty and holds no `:`".into());
    }
    Ok(())
}

/// The member of `o` that `who` names: a display name, a full recipient
/// key, a full recipient fingerprint, or the short form of one when exactly
/// one member has it. Agent grants are never members.
pub fn find(o: &Opened, who: &str) -> Result<[u8; 32], String> {
    let members: Vec<(String, [u8; 32])> = o
        .header
        .recipients
        .iter()
        .filter(|(_, f)| o.header.shared.contains(f))
        .map(|(r, f)| (r.to_string(), *f))
        .collect();
    let exact: Vec<[u8; 32]> = members
        .iter()
        .filter(|(r, f)| {
            r == who
                || fp_text(f) == who
                || o.meta.recipients.get(&fp_text(f)).is_some_and(|n| n == who)
        })
        .map(|(_, f)| *f)
        .collect();
    let found = if exact.is_empty() && who.starts_with("SHA256:") {
        members
            .iter()
            .filter(|(_, f)| fp_text(f).starts_with(who))
            .map(|(_, f)| *f)
            .collect()
    } else {
        exact
    };
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err(format!("{} is not a member of this vault", show(who))),
        _ => Err(format!(
            "{} names more than one member: give a full recipient fingerprint",
            show(who)
        )),
    }
}

/// The display label of member `fp`: its name and the short recipient
/// fingerprint.
pub fn label(o: &Opened, fp: &[u8; 32]) -> String {
    let short = Fingerprint::from_bytes(*fp).short();
    match o.meta.recipients.get(&fp_text(fp)) {
        Some(n) => format!("{} recipient {short}", crate::validate::show(n)),
        None => format!("recipient {short}"),
    }
}

/// The verifying key of `recipient` from a revision of the vault at `path`
/// in git history that `recipient` signed, whose signature verifies under
/// that key and whose signer fingerprint is `signer` (when given).
pub fn key_from_history(path: &Path, recipient: &str, signer: Option<&str>) -> Option<Vec<u8>> {
    let abs = std::path::absolute(path).ok()?;
    let (dir, name) = (abs.parent()?, abs.file_name()?.to_str()?);
    let out = crate::git::git_command()
        .args([
            "rev-list",
            &format!("--max-count={HISTORY_CAP}"),
            "HEAD",
            "--",
        ])
        .arg(format!("./{name}"))
        .current_dir(dir)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()?
        .lines()
        .filter_map(|commit| crate::git::vault_at_commit(&abs, commit.trim()))
        .filter(|bytes| bytes.len() as u64 <= crate::git::VAULT_BLOB_LIMIT)
        .filter_map(|bytes| format::parse(&bytes).ok())
        .find_map(|v| {
            let sig = v.sig.as_ref()?;
            if sig.signer != recipient {
                return None;
            }
            let vk = base64_decode(v.body.bindings.get(recipient)?)?;
            let key = PqVerifyingKey::from_bytes(&vk)?;
            let sig_bytes = base64_decode(&sig.sig)?;
            let ok = key.verify(SignatureContext::VAULT, &v.signed_message(), &sig_bytes)
                && signer.is_none_or(|s| key.fingerprint().to_string() == s);
            ok.then_some(vk)
        })
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// The verifying key of `recipient`, from the first source that has one
/// (SPEC.md, Key bytes for a confirmation): the loaded vault's `bindings`,
/// the member's bundle, or a revision in git history the member signed. With
/// `signer`, a source counts only when it gives exactly that pair.
pub fn key_bytes(
    o: &Opened,
    path: &Path,
    recipient: &str,
    signer: Option<&str>,
    bundle: Option<&super::bundle::Bundle>,
) -> Option<Vec<u8>> {
    let fits =
        |vk: &[u8]| signer.is_none_or(|s| crate::pq::signer_fingerprint(vk).to_string() == s);
    o.file
        .body
        .bindings
        .get(recipient)
        .map(|vk| b64d(vk))
        .filter(|vk| fits(vk))
        .or_else(|| {
            bundle
                .filter(|b| fp_text(b.recipient_fp().as_bytes()) == recipient)
                .map(|b| b.verifying_key.clone())
                .filter(|vk| fits(vk))
        })
        .or_else(|| key_from_history(path, recipient, signer))
}
