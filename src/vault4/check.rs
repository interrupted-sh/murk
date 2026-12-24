// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Load-time validation of a 4.0 vault (SPEC.md, Load-time validation of
//! Post-quantum vaults), and the signature check. [`header`] runs before
//! anything is decrypted; [`meta`] once the meta is open.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use super::format::{self, Meta4, SIG_LEN, SIG_VIEW, Vault4};
use super::json::Path;
use super::seal::{self, Aud};
use crate::pq::{Fingerprint, PqVerifyingKey, SignatureContext};
use crate::validate::show;

/// The tamper suffix every integrity refusal ends with.
pub const TAMPERED: &str = "the vault may have been tampered with";

/// What the header says, once checked.
pub struct Header {
    /// Every recipient, in stored order, with its recipient fingerprint.
    pub recipients: Vec<(age::pq::Recipient, [u8; 32])>,
    /// The keys of `agents`: the grants.
    pub grants: BTreeSet<[u8; 32]>,
    /// The `shared` audience: every recipient that is not a grant.
    pub shared: BTreeSet<[u8; 32]>,
    /// The signer's recipient fingerprint.
    pub signer: [u8; 32],
    /// The signer's verifying key, from `bindings`.
    pub signer_key: PqVerifyingKey,
}

impl Header {
    /// The recipient with fingerprint `fp`.
    pub fn recipient(&self, fp: &[u8; 32]) -> Option<&age::pq::Recipient> {
        self.recipients
            .iter()
            .find(|(_, f)| f == fp)
            .map(|(r, _)| r)
    }

    /// Whether `fp` is a current recipient.
    pub fn lists(&self, fp: &[u8; 32]) -> bool {
        self.recipients.iter().any(|(_, f)| f == fp)
    }

    /// The text fingerprint of every current recipient.
    pub fn listed(&self) -> BTreeSet<String> {
        self.recipients
            .iter()
            .map(|(_, f)| crate::pq::fp_text(f))
            .collect()
    }
}

/// Refuse a vault `h` signed as `me`'s key under a signing key that is not
/// `me`'s.
pub(crate) fn own_signing_key(h: &Header, me: &super::Member) -> Result<(), String> {
    if h.signer == me.fp && h.signer_key.to_bytes() != me.verifying_key {
        return Err(tampered(
            "the vault is signed as your key under a signing key that is not yours",
        ));
    }
    Ok(())
}

fn tampered(what: impl std::fmt::Display) -> String {
    format!("{what}: {TAMPERED}")
}

fn fp_bytes(text: &str) -> Option<[u8; 32]> {
    Fingerprint::from_str(text).ok().map(|f| *f.as_bytes())
}

/// A live reference: a full recipient fingerprint of a current recipient.
fn live(fps: &BTreeSet<[u8; 32]>, field: &str, text: &str) -> Result<[u8; 32], String> {
    let fp = fp_bytes(text).ok_or_else(|| {
        format!(
            "{field}: {} is not a full recipient fingerprint",
            show(text)
        )
    })?;
    if fps.contains(&fp) {
        Ok(fp)
    } else {
        Err(tampered(format!(
            "{field} names {}, which is not a recipient of this vault",
            show(text)
        )))
    }
}

/// What kind of key a refused recipient is, for the error.
pub fn key_kind(r: &str) -> &'static str {
    if r.starts_with("age1pq1") {
        "a malformed post-quantum key"
    } else if r.starts_with("ssh-ed25519 ") {
        "an ssh-ed25519 key"
    } else if r.starts_with("ssh-rsa ") {
        "an ssh-rsa key"
    } else if r.starts_with("github:") {
        "a github: name"
    } else if r.starts_with("age1")
        && crate::crypto::parse_recipient(r)
            .is_ok_and(|k| matches!(k, crate::crypto::MurkRecipient::Plugin(_)))
    {
        "a plugin recipient"
    } else if r.starts_with("age1") {
        "an X25519 age key"
    } else {
        "not a key"
    }
}

/// Check the header: everything SPEC.md lists that needs no key, and the
/// signature. Group stanza counts and the meta's references wait for
/// [`meta`].
pub fn header(v: &Vault4) -> Result<Header, String> {
    let h = header_unsigned(v)?;
    signature(v, &h)?;
    Ok(h)
}

/// [`header`] without the check that the signature verifies: every other
/// header check, and the signer's key from `bindings`. A caller that stops
/// here must call [`signature`] itself; the header diff does, as a step of
/// its own, so that a failed signature is refused whatever its labels say.
#[allow(clippy::too_many_lines)] // one step per load-time check of SPEC.md, in its order
pub(super) fn header_unsigned(v: &Vault4) -> Result<Header, String> {
    let b = &v.body;
    crate::validate::timestamp("created", &b.created)?;
    crate::validate::free_text("vault_name", &b.vault_name)?;
    crate::validate::free_text("repo", &b.repo)?;
    for (key, entry) in &b.schema {
        crate::validate::key_name("schema", key)?;
        crate::validate::schema_entry(key, entry)?;
    }
    for key in b.secrets.keys() {
        crate::validate::key_name("secrets", key)?;
    }
    if let Some(policy) = &b.policy {
        for (i, tag) in policy.agent_allow_tags.iter().enumerate() {
            crate::validate::free_text(&format!("policy.agent_allow_tags[{i}]"), tag)?;
        }
    }

    // Recipients: post-quantum keys only, each once, in age's own spelling.
    let mut recipients = Vec::with_capacity(b.recipients.len());
    let mut fps = BTreeSet::new();
    for (i, r) in b.recipients.iter().enumerate() {
        let parsed = age::pq::Recipient::from_str(r)
            .ok()
            .filter(|p| p.to_string() == *r)
            .ok_or_else(|| {
                format!(
                    "this post-quantum vault lists a key that is not post-quantum (recipients[{i}] is {}: {})",
                    key_kind(r),
                    show(r)
                )
            })?;
        let fp = *crate::pq::recipient_fingerprint(&parsed).as_bytes();
        if !fps.insert(fp) {
            return Err(tampered(format!("recipients[{i}] lists a recipient twice")));
        }
        recipients.push((parsed, fp));
    }

    // Bindings: live keys, each verifying key once.
    let mut vks = BTreeSet::new();
    for (k, vk) in &b.bindings {
        live(&fps, "bindings", k)?;
        if !vks.insert(vk) {
            return Err(tampered(
                "two bindings entries hold the same verifying key, which pairs one signer with two recipients",
            ));
        }
    }

    // Grants and members, from the header alone.
    let mut grants = BTreeSet::new();
    for k in b.agents.keys() {
        let fp = live(&fps, "agents", k)?;
        if b.bindings.contains_key(k) {
            return Err(tampered(format!(
                "agents names {}, which also has a bindings entry: a grant never signs",
                show(k)
            )));
        }
        grants.insert(fp);
    }
    let shared: BTreeSet<[u8; 32]> = fps.difference(&grants).copied().collect();

    // The signature's form: one with no signature text is a stripped one.
    let Some(sig) = v.sig.as_ref().filter(|s| !s.sig.is_empty()) else {
        return Err(
            "a post-quantum vault must be signed, and this one is unsigned or its signature was stripped. Check out a signed revision (`git log -- PATH`) and redo the change"
                .into(),
        );
    };
    if sig.v > SIG_VIEW {
        return Err(format!(
            "this vault was written by a newer murk: signed view {}. Upgrade murk to read it",
            sig.v
        ));
    }
    if sig.v != SIG_VIEW {
        return Err(tampered(format!(
            "sig.v is {}, but a post-quantum vault carries signed view {SIG_VIEW}",
            sig.v
        )));
    }
    let signer = live(&fps, "sig.signer", &sig.signer)?;
    if grants.contains(&signer) {
        return Err(tampered("the vault is signed by an agent grant"));
    }
    let Some(vk_b64) = b.bindings.get(&sig.signer) else {
        return Err(tampered(format!(
            "the signer {} has no bindings entry",
            show(&sig.signer)
        )));
    };
    let vk_bytes = format::b64(&Path::root().at("bindings"), vk_b64)?;
    let signer_key = PqVerifyingKey::from_bytes(&vk_bytes)
        .ok_or_else(|| tampered("the signer's verifying key does not decode"))?;

    // Envelopes: epochs unique.
    let mut epochs = BTreeSet::new();
    for (aud, env) in std::iter::once((Aud::Shared, &b.envelopes.shared)).chain(
        b.envelopes
            .groups
            .iter()
            .map(|(g, e)| (Aud::Group(g.clone()), e)),
    ) {
        if !epochs.insert(env.epoch.as_str()) {
            return Err(tampered(format!(
                "the envelope of {} reuses another envelope's epoch",
                aud.show()
            )));
        }
    }
    let shared_wrap = format::b64(&Path::root(), &b.envelopes.shared.wrap)?;
    seal::check_stanzas(&shared_wrap, shared.len())
        .map_err(|e| tampered(format!("the shared envelope's wrap has {e}")))?;
    for (g, env) in &b.envelopes.groups {
        let wrap = format::b64(&Path::root(), &env.wrap)?;
        seal::pq_stanzas(&wrap)
            .map_err(|e| tampered(format!("the envelope of group {}'s wrap has {e}", show(g))))?;
    }

    // Every sealed value under its audience's current epoch; every direct
    // seal to one recipient.
    let epoch_of = |aud: &Aud| -> Option<&str> {
        match aud {
            Aud::Shared => Some(&b.envelopes.shared.epoch),
            Aud::Group(g) => b.envelopes.groups.get(g).map(|e| e.epoch.as_str()),
            Aud::Private(_) => None,
        }
    };
    let sealed = |what: &str, aud: &Aud, text: &str| -> Result<(), String> {
        let blob = format::b64(&Path::root(), text)?;
        let Some(current) = epoch_of(aud) else {
            return Err(tampered(format!(
                "{what} has a value for {}, which has no envelope",
                aud.show()
            )));
        };
        match seal::blob_epoch(&blob) {
            Some(e) if seal::hex(&e) == current => Ok(()),
            Some(e) => Err(tampered(format!(
                "{what} (audience {}) is sealed under epoch {}, which is not the audience's current epoch",
                aud.label(),
                seal::hex(&e)
            ))),
            None => Err(tampered(format!(
                "{what} (audience {}) is not a sealed value",
                aud.label()
            ))),
        }
    };
    let direct = |what: &str, text: &str| -> Result<(), String> {
        let file = format::b64(&Path::root(), text)?;
        seal::check_stanzas(&file, 1).map_err(|e| tampered(format!("{what} has {e}")))
    };
    sealed("the meta", &Aud::Shared, &b.meta)?;
    for (k, rec) in &b.agents {
        direct(&format!("the agents record of {}", show(k)), rec)?;
    }
    for (name, entry) in &b.secrets {
        let what = format!("secret {}", show(name));
        if !entry.shared.is_empty() {
            sealed(&what, &Aud::Shared, &entry.shared)?;
        }
        for (g, blob) in &entry.grouped {
            sealed(&what, &Aud::Group(g.clone()), blob)?;
        }
        for (k, blob) in &entry.private {
            live(&fps, &format!("secrets.{}.scoped", show(name)), k)?;
            direct(&format!("{what} (private to {})", show(k)), blob)?;
        }
    }

    Ok(Header {
        recipients,
        grants,
        shared,
        signer,
        signer_key,
    })
}

/// The signature itself: it must verify under the key `bindings` declares
/// for its signer (`h.signer_key`), which is an integrity check and no
/// attribution.
pub(super) fn signature(v: &Vault4, h: &Header) -> Result<(), String> {
    let Some(sig) = v.sig.as_ref() else {
        return Err(tampered("the vault is unsigned"));
    };
    let sig_bytes = format::b64(&Path::root().at("sig").at("sig"), &sig.sig)?;
    if sig_bytes.len() != SIG_LEN
        || !h
            .signer_key
            .verify(SignatureContext::VAULT, &v.signed_message(), &sig_bytes)
    {
        return Err(tampered("the vault signature does not verify"));
    }
    Ok(())
}

/// The members of each group, by recipient fingerprint.
pub type Groups = BTreeMap<String, BTreeSet<[u8; 32]>>;

/// The checks made once the meta is open: its live references, the grants
/// against `agents`, the groups against their envelopes and wraps.
pub fn meta(v: &Vault4, h: &Header, m: &Meta4) -> Result<Groups, String> {
    let all: BTreeSet<[u8; 32]> = h.recipients.iter().map(|(_, f)| *f).collect();
    for k in m.recipients.keys() {
        live(&all, "meta.recipients", k)?;
    }
    let mut groups = Groups::new();
    for (g, members) in &m.groups {
        let mut set = BTreeSet::new();
        for k in members {
            let fp = live(&all, &format!("meta.groups.{}", show(g)), k)?;
            if h.grants.contains(&fp) {
                return Err(tampered(format!("group {} holds an agent grant", show(g))));
            }
            set.insert(fp);
        }
        groups.insert(g.clone(), set);
    }
    let mut grant_keys = BTreeSet::new();
    for (name, g) in &m.grants {
        let fp = live(
            &all,
            &format!("meta.grants.{}.pubkey", show(name)),
            &g.pubkey,
        )?;
        if v.body.bindings.contains_key(&g.pubkey) {
            return Err(tampered(format!(
                "grant {} names a key that has a bindings entry",
                show(name)
            )));
        }
        grant_keys.insert(fp);
    }
    if grant_keys != h.grants {
        return Err(tampered(
            "the keys of agents are not exactly the grants the meta records",
        ));
    }
    let envelope_groups: BTreeSet<&String> = v.body.envelopes.groups.keys().collect();
    if envelope_groups != groups.keys().collect() {
        return Err(tampered(
            "the group envelopes are not exactly the groups the meta records",
        ));
    }
    for (g, env) in &v.body.envelopes.groups {
        let wrap = format::b64(&Path::root(), &env.wrap)?;
        seal::check_stanzas(&wrap, groups[g].len())
            .map_err(|e| tampered(format!("the envelope of group {}'s wrap has {e}", show(g))))?;
    }
    Ok(groups)
}
