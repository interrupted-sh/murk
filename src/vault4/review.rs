// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk trust` of a 4.0 vault: a first trust decision on a fresh machine,
//! or the recovery of rule 7 when this machine's trust records are lost.

use std::path::Path;

use super::seal::{self, Aud, AudienceKey, Slot};
use super::{
    Member, Place, accept, b64d, check, check_epochs, epoch_records, format, fp_text, json,
    place_of, read_file, refuse_trusted_signers,
};
use crate::pqtrust;
use crate::validate::show;

/// One recipient as `murk trust` shows it.
pub struct ReviewMember {
    /// The full recipient fingerprint.
    pub recipient: String,
    /// The full signer fingerprint of its `bindings` entry, when it has one.
    pub signer: Option<String>,
    /// The display name the meta gives it.
    pub name: Option<String>,
}

/// What `murk trust` shows before it accepts a 4.0 vault.
pub struct Review {
    pub vault_id: String,
    pub generation: u64,
    /// The signer's full pair: recipient and signer fingerprints.
    pub signer: (String, String),
    pub signer_name: Option<String>,
    /// Every recipient but the agent grants.
    pub members: Vec<ReviewMember>,
    /// Whether this machine's trust records for the vault are lost, so this
    /// is the recovery of rule 7.
    pub lost: bool,
    /// Whether the counter is at 2^53 − 1 (rule 13).
    pub at_limit: bool,
}

/// `murk trust` of the 4.0 vault at `path` with `me`'s key: a first trust
/// decision, or the recovery of rule 7 when this machine's records for the
/// vault are lost. The vault must pass every load-time check, its signature
/// must verify, and `me` must be one of its members (the meta gives the
/// groups whose epochs are recorded). It never replaces a pinned pair, and
/// refuses a vault that lists a key this machine holds as removed
/// (`--re-add` is not available for 4.0 yet). `confirm` sees the
/// [`Review`]; when it says yes, the trust file records the signer's pair
/// as confirmed, the other `bindings` entries this machine holds no pair for
/// on the signer's word, this member's own pair, the epochs and the marks.
/// A recovery first keeps the unreadable file's bytes
/// ([`pqtrust::recover`]). Returns whether the vault was trusted.
#[allow(clippy::too_many_lines)] // one step per check of a trust decision, in order
pub fn trust(
    path: &Path,
    me: &Member,
    confirm: impl FnOnce(&Review) -> bool,
) -> Result<bool, String> {
    let path_str = path.to_string_lossy().into_owned();
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The version first: a newer file says so, under the variable too.
    let v = format::parse(&bytes)?;
    refuse_trusted_signers(path)?;
    let id = v.body.vault_id.clone();
    let (records, lost) = match pqtrust::read(&path_str, &id) {
        Ok(r) => (r, false),
        Err(_) if pqtrust::is_lost(&path_str, &id) => (None, true),
        Err(e) => return Err(e),
    };
    let h = check::header(&v)?;
    if !h.lists(&me.fp) || h.grants.contains(&me.fp) {
        return Err(format!(
            "your key ({}) is not a member of {}, so murk cannot review it. Ask a member to authorize it with the bundle `murk init --pq` prints",
            me.recipient_fp().short(),
            path.display()
        ));
    }
    let signer = fp_text(&h.signer);
    let signer_fp = h.signer_key.fingerprint().to_string();
    if h.signer == me.fp && h.signer_key.to_bytes() != me.verifying_key {
        return Err(format!(
            "the vault is signed as your key under a signing key that is not yours: {}",
            check::TAMPERED
        ));
    }
    let pair_of = |k: &str| {
        v.body
            .bindings
            .get(k)
            .map(|vk| crate::pq::signer_fingerprint(&b64d(vk)).to_string())
    };
    if let Some(r) = &records {
        if let Some(removed) = h
            .recipients
            .iter()
            .map(|(_, f)| fp_text(f))
            .find(|k| r.is_removed(k))
        {
            return Err(format!(
                "{} lists {removed}, which this machine recorded as removed from this vault, and `murk trust --re-add` is not available for post-quantum vaults yet. Merge the branch that removed it",
                path.display()
            ));
        }
        if let Some(p) = r.pair_of(&signer)
            && p.signer != signer_fp
        {
            return Err(format!(
                "the vault is signed as {signer} with signer {signer_fp}, but this machine pins signer {}. A pinned pair is never replaced: {}",
                p.signer,
                check::TAMPERED
            ));
        }
        for k in v.body.bindings.keys() {
            let s = pair_of(k).expect("a bindings key");
            if let Some(other) = r.pair_with_signer(&s)
                && other.recipient != *k
            {
                return Err(format!(
                    "the vault pairs {} with signer {s}, which this machine pins for another recipient: {}",
                    show(k),
                    check::TAMPERED
                ));
            }
        }
    }
    if let Some(mismatch) =
        crate::trust::env_expected_vault()?.and_then(|e| e.mismatch(&id, v.body.generation))
    {
        return Err(mismatch.message(&path_str));
    }

    // The meta, for the names and the groups whose epochs are recorded.
    let vid = v.vault_id();
    let shared = AudienceKey::unwrap(
        &me.seed.identity(),
        &vid,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .map_err(|e| format!("the shared envelope {e}: {}", check::TAMPERED))?
    .ok_or_else(|| {
        format!(
            "the shared envelope has no stanza for your key: {}",
            check::TAMPERED
        )
    })?;
    let meta_plain = shared
        .open(&vid, &Slot::Meta, &b64d(&v.body.meta))
        .map_err(|e| format!("the meta {e}: {}", check::TAMPERED))?;
    let meta = format::parse_meta(&meta_plain)?;
    let groups = check::meta(&v, &h, &meta)?;
    let epochs = epoch_records(&v.body.envelopes, &h.shared, &groups);
    if let Some(r) = &records {
        check_epochs(r, &epochs)?;
    }

    let review = Review {
        vault_id: id.clone(),
        generation: v.body.generation,
        signer: (signer.clone(), signer_fp.clone()),
        signer_name: meta.recipients.get(&signer).cloned(),
        members: h
            .recipients
            .iter()
            .filter(|(_, f)| h.shared.contains(f))
            .map(|(_, f)| {
                let k = fp_text(f);
                ReviewMember {
                    signer: pair_of(&k),
                    name: meta.recipients.get(&k).cloned(),
                    recipient: k,
                }
            })
            .collect(),
        lost,
        at_limit: v.body.generation == json::MAX_UINT,
    };
    if !confirm(&review) {
        return Ok(false);
    }

    let place = place_of(path);
    let fork = v.fork_fingerprint();
    let generation = v.body.generation;
    let record = |txn: &mut pqtrust::Txn| -> Result<(), String> {
        txn.record_pair(&signer, &signer_fp, None)?;
        accept(txn, me, &h, &epochs, generation, &place, &fork, true)?;
        let mine = fp_text(&me.fp);
        for k in v.body.bindings.keys() {
            let s = pair_of(k).expect("a bindings key");
            if *k == signer || *k == mine || txn.is_removed(k) {
                continue;
            }
            if txn.pair_of(k).is_none() && txn.pair_with_signer(&s).is_none() {
                txn.record_pair(k, &s, Some(&signer))?;
            }
        }
        txn.trusted = h.shared.iter().map(fp_text).collect();
        let trusted = txn.trusted.clone();
        txn.ever_trusted.extend(trusted);
        txn.grants.extend(h.grants.iter().map(fp_text));
        txn.groups = meta
            .groups
            .iter()
            .map(|(g, m)| (g.clone(), m.iter().cloned().collect()))
            .collect();
        // `murk trust` of an earlier revision lowers the branch's mark (or,
        // outside git, the overall mark), and no other.
        match &place {
            Place::Branch(b) => {
                txn.branches.insert(b.clone(), generation);
                txn.branch_heads.insert(b.clone(), fork.clone());
            }
            Place::NotARepo => {
                txn.generation = generation;
                txn.head.clone_from(&fork);
            }
            Place::Detached => {}
        }
        Ok(())
    };
    if lost {
        pqtrust::recover(&path_str, &id, record)?;
    } else {
        pqtrust::update(&path_str, &id, "trust", record)?;
    }
    Ok(true)
}
