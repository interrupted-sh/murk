// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Post-quantum exposure: which ciphertexts a vault stores are encrypted only
//! to keys that a future quantum computer could break.
//!
//! The answer comes from the stanza tags in each stored age header, never from
//! the recipient list: the header says what a ciphertext was actually
//! encrypted to. No key and no plugin is needed.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

use crate::recipients::canonical_recipient;
use crate::types::Vault;

/// The docs page that explains the exposure and what to do about it.
pub const DOCS_URL: &str = "https://murk.interrupted.sh/concepts/post-quantum/";

/// Stanza tags of age's post-quantum (hybrid ML-KEM) recipients.
const POST_QUANTUM_TAGS: &[&str] = &["mlkem768x25519", "mlkem768p256tagv2", "mlkem768p256tag"];

/// Stanza tags of recipients that are known and not post-quantum.
const LEGACY_TAGS: &[&str] = &[
    "X25519",
    "ssh-ed25519",
    "ssh-rsa",
    "piv-p256",
    "p256tag",
    "p256tagv2",
];

/// Shown in place of a tag when a stored ciphertext has no readable age
/// header, or a header with no recipient stanza besides GREASE.
const UNREADABLE: &str = "unreadable header";
const NO_RECIPIENT: &str = "no recipient stanza";

/// What one stanza tag says about the ciphertext's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StanzaKind {
    /// A hybrid ML-KEM stanza.
    PostQuantum,
    /// A known stanza type that is not post-quantum.
    Legacy,
    /// A tag murk does not know (a plugin's own stanza, for example). Counts
    /// as not post-quantum.
    Unknown,
}

/// Classify one stanza tag.
pub fn stanza_kind(tag: &str) -> StanzaKind {
    if POST_QUANTUM_TAGS.contains(&tag) {
        StanzaKind::PostQuantum
    } else if LEGACY_TAGS.contains(&tag) {
        StanzaKind::Legacy
    } else {
        StanzaKind::Unknown
    }
}

/// The kind of key behind a not-post-quantum stanza tag, as users name it:
/// `X25519` (age keys), `SSH`, `plugin` (hardware and plugin keys, and tags
/// murk does not know), or `unknown` (a ciphertext with no readable
/// recipient stanza).
pub fn key_kind(tag: &str) -> &'static str {
    match tag {
        "X25519" => "X25519",
        "ssh-ed25519" | "ssh-rsa" => "SSH",
        UNREADABLE | NO_RECIPIENT => "unknown",
        _ => "plugin",
    }
}

/// Every stanza tag in the header of an age v1 file, in order. `None` when
/// `file` does not start with a well-formed age v1 header.
///
/// Follows the header grammar of the age specification strictly: the version
/// line, then stanzas, then the MAC line. A stanza is `-> TAG ARGS…` and a
/// canonical unpadded base64 body in lines of at most 64 characters that ends
/// with a line shorter than 64 (possibly empty). The MAC line is `--- ` and
/// the 32-byte header MAC in canonical unpadded base64 (43 characters).
/// Anything else is malformed.
pub fn header_stanza_tags(file: &[u8]) -> Option<Vec<String>> {
    fn next_line<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let end = rest.iter().position(|&b| b == b'\n')?;
        let line = &rest[..end];
        *rest = &rest[end + 1..];
        Some(line)
    }
    let is_vchar = |b: &u8| (33..=126).contains(b);
    // Canonical unpadded base64, as age requires: no padding, no length of
    // 1 mod 4, no set trailing bits.
    let canonical = |s: &[u8]| {
        base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(s)
            .ok()
    };

    let mut rest = file;
    if next_line(&mut rest)? != b"age-encryption.org/v1" {
        return None;
    }
    let mut tags = Vec::new();
    loop {
        let line = next_line(&mut rest)?;
        if let Some(mac) = line.strip_prefix(b"--- ") {
            // Length first: decoding allocates from the input length.
            let ok = mac.len() == 43 && canonical(mac).is_some_and(|m| m.len() == 32);
            return ok.then_some(tags);
        }
        let mut args = line.strip_prefix(b"-> ")?.split(|&b| b == b' ');
        let tag = args.next()?;
        if tag.is_empty() || !tag.iter().all(is_vchar) {
            return None;
        }
        if !args.all(|arg| !arg.is_empty() && arg.iter().all(is_vchar)) {
            return None;
        }
        tags.push(String::from_utf8(tag.to_vec()).ok()?);
        // The body ends with its first line shorter than 64 characters.
        loop {
            let body = next_line(&mut rest)?;
            if body.len() > 64 || canonical(body).is_none() {
                return None;
            }
            if body.len() < 64 {
                break;
            }
        }
    }
}

/// What one stored ciphertext was encrypted to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    /// True when every recipient stanza (after one GREASE stanza) is
    /// post-quantum, and there is at least one.
    pub post_quantum: bool,
    /// The tags that are not post-quantum, deduplicated, in header order.
    /// Empty when `post_quantum` is true.
    pub exposed_tags: Vec<String>,
}

/// Classify an age file by its header stanzas.
///
/// At most one stanza whose tag ends in `-grease` is skipped (age 0.13 adds
/// one to every file). The file is post-quantum only if at least one other
/// stanza is left and every one of them has a post-quantum tag. A file with
/// no readable header is not post-quantum.
pub fn classify(file: &[u8]) -> Classification {
    let Some(mut tags) = header_stanza_tags(file) else {
        return Classification {
            post_quantum: false,
            exposed_tags: vec![UNREADABLE.into()],
        };
    };
    if let Some(i) = tags.iter().position(|t| t.ends_with("-grease")) {
        tags.remove(i);
    }
    if tags.is_empty() {
        return Classification {
            post_quantum: false,
            exposed_tags: vec![NO_RECIPIENT.into()],
        };
    }
    let mut seen: HashSet<&str> = HashSet::new();
    let mut exposed_tags: Vec<String> = Vec::new();
    for tag in &tags {
        if stanza_kind(tag) != StanzaKind::PostQuantum && seen.insert(tag) {
            exposed_tags.push(tag.clone());
        }
    }
    Classification {
        post_quantum: exposed_tags.is_empty(),
        exposed_tags,
    }
}

/// Classify a base64 ciphertext as the vault stores it.
fn classify_stored(encoded: &str) -> Classification {
    match BASE64.decode(encoded) {
        Ok(bytes) => classify(&bytes),
        Err(_) => Classification {
            post_quantum: false,
            exposed_tags: vec![UNREADABLE.into()],
        },
    }
}

/// The exposure of one kind of stored ciphertext (one access path).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathExposure {
    /// How many units the path holds: ciphertexts for `everyone`, values for
    /// private values, and groups or grants for those paths.
    pub total: usize,
    /// How many of them are not post-quantum.
    pub exposed: usize,
    /// The not-post-quantum stanza tags seen, sorted.
    pub tags: BTreeSet<String>,
}

impl PathExposure {
    fn add_unit<'a>(&mut self, classes: impl IntoIterator<Item = &'a Classification>) {
        self.total += 1;
        let mut exposed = false;
        for class in classes {
            if !class.post_quantum {
                exposed = true;
                self.tags.extend(class.exposed_tags.iter().cloned());
            }
        }
        if exposed {
            self.exposed += 1;
        }
    }

    /// True when the path holds ciphertexts and every one is post-quantum.
    pub fn is_post_quantum(&self) -> bool {
        self.total > 0 && self.exposed == 0
    }

    /// The not-post-quantum tags for display, at most nine entries whatever
    /// the vault holds: each known tag by name, then every other tag counted
    /// in one `N unknown tags` entry.
    pub fn tag_summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut unknown = 0usize;
        for tag in &self.tags {
            if LEGACY_TAGS.contains(&tag.as_str()) || tag == UNREADABLE || tag == NO_RECIPIENT {
                out.push(tag.clone());
            } else {
                unknown += 1;
            }
        }
        match unknown {
            0 => {}
            1 => out.push("1 unknown tag".into()),
            n => out.push(format!("{n} unknown tags")),
        }
        out
    }
}

/// The exposure of every ciphertext a vault stores, per access path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultExposure {
    /// The meta and the shared values, one unit per ciphertext.
    pub everyone: PathExposure,
    /// Group values, one unit per group.
    pub groups: PathExposure,
    /// Private values of recipients that are not agent grants, one unit per value.
    pub private: PathExposure,
    /// Agent grants (their blob and their copies of values), one unit per grant.
    pub grants: PathExposure,
}

impl VaultExposure {
    /// The paths in display order with their names.
    pub fn paths(&self) -> [(&'static str, &PathExposure); 4] {
        [
            ("everyone", &self.everyone),
            ("groups", &self.groups),
            ("private values", &self.private),
            ("agent grants", &self.grants),
        ]
    }

    /// True when any stored ciphertext is not post-quantum.
    pub fn any_exposed(&self) -> bool {
        self.paths().iter().any(|(_, p)| p.exposed > 0)
    }

    /// The kinds of key (`X25519`, `SSH`, `plugin`, `unknown`) behind the
    /// not-post-quantum stanzas, in that order.
    pub fn exposed_key_kinds(&self) -> Vec<&'static str> {
        let seen: BTreeSet<&'static str> = self
            .paths()
            .iter()
            .flat_map(|(_, p)| p.tags.iter().map(|t| key_kind(t)))
            .collect();
        ["X25519", "SSH", "plugin", "unknown"]
            .into_iter()
            .filter(|k| seen.contains(k))
            .collect()
    }
}

/// Classify every ciphertext `vault` stores. Reads the file's header only:
/// no key, no decryption.
pub fn vault_exposure(vault: &Vault) -> VaultExposure {
    let mut out = VaultExposure::default();

    if !vault.meta.is_empty() {
        out.everyone.add_unit([&classify_stored(&vault.meta)]);
    }

    let grant_keys: BTreeSet<String> = vault
        .agents
        .keys()
        .map(|pk| canonical_recipient(pk).into_owned())
        .collect();
    let mut grants: BTreeMap<String, Vec<Classification>> = grant_keys
        .iter()
        .map(|pk| (pk.clone(), Vec::new()))
        .collect();
    for (pk, blob) in &vault.agents {
        if let Some(copies) = grants.get_mut(canonical_recipient(pk).as_ref()) {
            copies.push(classify_stored(blob));
        }
    }

    let mut groups: BTreeMap<&str, Vec<Classification>> = BTreeMap::new();
    for entry in vault.secrets.values() {
        if !entry.shared.is_empty() {
            out.everyone.add_unit([&classify_stored(&entry.shared)]);
        }
        for (group, value) in &entry.grouped {
            groups
                .entry(group.as_str())
                .or_default()
                .push(classify_stored(value));
        }
        for (pk, value) in &entry.private {
            let class = classify_stored(value);
            match grants.get_mut(canonical_recipient(pk).as_ref()) {
                Some(copies) => copies.push(class),
                None => out.private.add_unit([&class]),
            }
        }
    }
    for classes in groups.values() {
        out.groups.add_unit(classes);
    }
    for classes in grants.values() {
        out.grants.add_unit(classes);
    }
    out
}

/// Classify every ciphertext a post-quantum (4.0) vault stores (SPEC.md,
/// Post-quantum only): a sealed value (the meta, a `shared` or a group
/// value) by the wrap of its audience's key, and a direct seal (a private
/// value, a grant's record and copies) by its own header. Reads headers only.
pub fn vault4_exposure(v: &crate::vault4::Vault4) -> VaultExposure {
    let b = &v.body;
    let mut out = VaultExposure::default();
    let shared = classify_stored(&b.envelopes.shared.wrap);
    out.everyone.add_unit([&shared]);
    let mut grants: BTreeMap<&str, Vec<Classification>> = b
        .agents
        .iter()
        .map(|(fp, blob)| (fp.as_str(), vec![classify_stored(blob)]))
        .collect();
    let mut groups: BTreeSet<&str> = BTreeSet::new();
    for entry in b.secrets.values() {
        if !entry.shared.is_empty() {
            out.everyone.add_unit([&shared]);
        }
        groups.extend(entry.grouped.keys().map(String::as_str));
        for (fp, value) in &entry.private {
            let class = classify_stored(value);
            match grants.get_mut(fp.as_str()) {
                Some(copies) => copies.push(class),
                None => out.private.add_unit([&class]),
            }
        }
    }
    for g in groups {
        let class = b.envelopes.groups.get(g).map_or_else(
            || Classification {
                post_quantum: false,
                exposed_tags: vec![UNREADABLE.into()],
            },
            |e| classify_stored(&e.wrap),
        );
        out.groups.add_unit([&class]);
    }
    for classes in grants.values() {
        out.grants.add_unit(classes);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A well-formed header MAC: 43 characters of unpadded base64.
    const MAC: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// An age header with these stanza tags and a fake MAC and payload.
    fn header(tags: &[&str]) -> Vec<u8> {
        header_with(tags, "AAAA\n", &format!("--- {MAC}\n"))
    }

    /// An age header whose stanza bodies are a 64-character line followed by
    /// `last` (empty for no further line), then `footer`.
    fn header_with(tags: &[&str], last: &str, footer: &str) -> Vec<u8> {
        let mut out = b"age-encryption.org/v1\n".to_vec();
        for tag in tags {
            writeln!(out, "-> {tag} arg").unwrap();
            out.extend_from_slice(&[b'A'; 64]);
            out.push(b'\n');
            out.extend_from_slice(last.as_bytes());
        }
        out.extend_from_slice(footer.as_bytes());
        out.extend_from_slice(b"\x00\x01payload");
        out
    }

    #[test]
    fn malformed_headers_with_post_quantum_tags_are_not_post_quantum() {
        let pq = ["mlkem768x25519", "a-grease"];
        let short_body = "AAAA\n";
        let cases = [
            ("short MAC", header_with(&pq, short_body, "--- AAAA\n")),
            (
                "long MAC",
                header_with(&pq, short_body, &format!("--- {MAC}A\n")),
            ),
            (
                "non-base64 MAC",
                header_with(&pq, short_body, &format!("--- {}=\n", &MAC[..42])),
            ),
            ("empty MAC", header_with(&pq, short_body, "--- \n")),
            (
                "MAC with set trailing bits",
                header_with(&pq, short_body, &format!("--- {}B\n", &MAC[..42])),
            ),
            (
                "one-character final body line",
                header_with(&pq, "A\n", &format!("--- {MAC}\n")),
            ),
            (
                "body line with trailing bits",
                header_with(&pq, "AB\n", &format!("--- {MAC}\n")),
            ),
            ("missing footer", header_with(&pq, short_body, "")),
            (
                "body without its short final line",
                header_with(&pq, "", &format!("--- {MAC}\n")),
            ),
        ];
        for (name, file) in cases {
            assert_eq!(header_stanza_tags(&file), None, "{name}");
            let c = classify(&file);
            assert!(!c.post_quantum, "{name}");
            assert_eq!(c.exposed_tags, vec![UNREADABLE], "{name}");
        }
        // An empty final body line is a valid end of body.
        let empty_last = header_with(&pq, "\n", &format!("--- {MAC}\n"));
        assert!(classify(&empty_last).post_quantum);
    }

    #[test]
    fn many_distinct_tags_classify_in_linear_time() {
        let tags: Vec<String> = (0..50_000).map(|i| format!("t{i}")).collect();
        let refs: Vec<&str> = tags.iter().map(String::as_str).collect();
        let file = header(&refs);
        let start = std::time::Instant::now();
        let c = classify(&file);
        assert_eq!(c.exposed_tags.len(), 50_000);
        assert_eq!(c.exposed_tags[..2], ["t0", "t1"]);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );

        // The display summary names known tags and counts the rest.
        let mut path = PathExposure::default();
        path.add_unit([&c, &classify(&header(&["X25519"]))]);
        assert_eq!(path.tag_summary(), ["X25519", "50000 unknown tags"]);
        let mut one = PathExposure::default();
        one.add_unit([&classify(&header(&["yubikey", "ssh-rsa"]))]);
        assert_eq!(one.tag_summary(), ["ssh-rsa", "1 unknown tag"]);
    }

    fn encrypt(recipients: &[&dyn age::Recipient]) -> Vec<u8> {
        let enc = age::Encryptor::with_recipients(recipients.iter().copied()).unwrap();
        let mut out = Vec::new();
        let mut w = enc.wrap_output(&mut out).unwrap();
        w.write_all(b"value").unwrap();
        w.finish().unwrap();
        out
    }

    #[test]
    fn parses_every_stanza_tag_in_order() {
        let tags = header_stanza_tags(&header(&["X25519", "abc-grease", "ssh-ed25519"]));
        assert_eq!(tags.unwrap(), vec!["X25519", "abc-grease", "ssh-ed25519"]);
    }

    #[test]
    fn rejects_files_that_are_not_age_v1() {
        assert_eq!(header_stanza_tags(b"not age\n"), None);
        assert_eq!(
            header_stanza_tags(b"age-encryption.org/v1\n-> X25519"),
            None
        );
        assert!(!classify(b"garbage").post_quantum);
        assert_eq!(classify(b"garbage").exposed_tags, vec![UNREADABLE]);
    }

    #[test]
    fn skips_one_grease_stanza() {
        let c = classify(&header(&["mlkem768x25519", "x!-grease"]));
        assert!(c.post_quantum);
        assert_eq!(c.exposed_tags, Vec::<String>::new());
    }

    #[test]
    fn a_second_grease_stanza_counts_as_unknown() {
        let c = classify(&header(&["a-grease", "mlkem768x25519", "b-grease"]));
        assert!(!c.post_quantum);
        assert_eq!(c.exposed_tags, vec!["b-grease"]);
    }

    #[test]
    fn grease_only_file_is_not_post_quantum() {
        let c = classify(&header(&["z-grease"]));
        assert!(!c.post_quantum);
        assert_eq!(c.exposed_tags, vec![NO_RECIPIENT]);
    }

    #[test]
    fn mixed_or_unknown_stanzas_are_not_post_quantum() {
        let mixed = classify(&header(&["mlkem768x25519", "X25519"]));
        assert!(!mixed.post_quantum);
        assert_eq!(mixed.exposed_tags, vec!["X25519"]);

        let unknown = classify(&header(&["mlkem768p256tagv2", "yubikey"]));
        assert!(!unknown.post_quantum);
        assert_eq!(unknown.exposed_tags, vec!["yubikey"]);
        assert_eq!(stanza_kind("yubikey"), StanzaKind::Unknown);
        assert_eq!(key_kind("yubikey"), "plugin");
    }

    #[test]
    fn real_age_files_classify_by_their_stanzas() {
        let pq = age::pq::Identity::generate().to_public();
        let x = crate::crypto::generate_age_identity().to_public();

        let pq_file = encrypt(&[&pq]);
        // age 0.13 adds a GREASE stanza; the classifier must look past it.
        let tags = header_stanza_tags(&pq_file).unwrap();
        assert!(tags.iter().any(|t| t.ends_with("-grease")), "{tags:?}");
        let c = classify(&pq_file);
        assert!(c.post_quantum, "{c:?}");

        let x_file = encrypt(&[&x]);
        assert_eq!(classify(&x_file).exposed_tags, vec!["X25519"]);
    }

    #[test]
    fn vault_exposure_counts_each_access_path() {
        let x = crate::crypto::generate_age_identity().to_public();
        let pq = age::pq::Identity::generate().to_public();
        let x_b64 = BASE64.encode(encrypt(&[&x]));
        let pq_b64 = BASE64.encode(encrypt(&[&pq]));
        let grant = "age1grantkey".to_string();

        let mut vault = crate::testutil::empty_vault();
        vault.meta = x_b64.clone();
        vault.agents.insert(grant.clone(), x_b64.clone());
        let mut a = crate::types::SecretEntry {
            shared: pq_b64.clone(),
            ..Default::default()
        };
        a.private.insert("age1alice".into(), pq_b64.clone());
        a.private.insert(grant.clone(), pq_b64.clone());
        let mut b = crate::types::SecretEntry::default();
        b.grouped.insert("prod".into(), x_b64.clone());
        vault.secrets.insert("A".into(), a);
        vault.secrets.insert("B".into(), b);

        let e = vault_exposure(&vault);
        assert_eq!((e.everyone.total, e.everyone.exposed), (2, 1));
        assert_eq!((e.groups.total, e.groups.exposed), (1, 1));
        assert!(e.private.is_post_quantum());
        // The grant's blob is X25519, so the grant is exposed even though its
        // copy of A is post-quantum.
        assert_eq!((e.grants.total, e.grants.exposed), (1, 1));
        assert!(e.any_exposed());
        assert_eq!(e.exposed_key_kinds(), vec!["X25519"]);
    }
}
