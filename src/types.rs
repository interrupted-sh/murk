// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Current vault format version. Major 3 marks vaults whose MAC (`blake3v8:`)
/// and signed view (v2) cover the header identity fields; a 2.x murk refuses
/// them as an unsupported version instead of reporting tampering.
pub const VAULT_VERSION: &str = "3.0";

/// Default vault filename.
pub const DEFAULT_VAULT_NAME: &str = ".murk";

// -- Vault (on-disk format, v2) --
// The entire .murk file is a single JSON document with per-value encryption.
// Key names and schema are plaintext. Values are individually age-encrypted.

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vault {
    pub version: String,
    pub created: String,
    pub vault_name: String,
    /// Repository URL, auto-detected from git remote during init.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo: String,
    /// Random vault identity (32 lowercase hex characters), minted at init or on
    /// the first save of an older vault. Covered by the signature, and recorded
    /// in the local trust pin, so another vault's file (say `staging.murk`
    /// copied over `.murk`) is refused rather than accepted as this vault.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vault_id: String,
    /// Monotonic save counter, covered by the signature. Every save writes
    /// `max(loaded, highest seen on this machine) + 1`, and a merge writes
    /// `max(ours, theirs) + 1`. A loader refuses a vault whose counter is below
    /// the highest it accepted: an older signed revision replayed over the
    /// current one ("vault rolled back").
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u64,
    /// Public keys only — no names. Name mappings live in the encrypted meta blob.
    pub recipients: Vec<String>,
    /// Key metadata — public, readable without decryption.
    pub schema: BTreeMap<String, SchemaEntry>,
    /// Optional agent access policy. Lives in the plaintext header (like schema)
    /// so it is readable on no-key paths and at the same trust level as the
    /// recipient list. Covered by the keyed MAC (`blake3v6:`) so it is
    /// tamper-evident. Absent when no policy is set, keeping policy-free vaults
    /// byte-identical to pre-policy murk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    /// Per-grant encrypted blobs: canonical grant pubkey → base64 age ciphertext
    /// encrypted to that grant pubkey only. Covered by the MAC (`blake3v8:`) and
    /// the signature. Absent when the vault has no grants.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub agents: BTreeMap<String, String>,
    /// Per-value encrypted secrets. Each value is a separate age ciphertext.
    pub secrets: BTreeMap<String, SecretEntry>,
    /// Encrypted metadata blob: recipient names and integrity MAC.
    pub meta: String,
    /// Ed25519 signature (signed view v2) over this whole vault serialized with
    /// `sig` omitted: every header field plus the `meta` and `agents`
    /// ciphertexts. Kept last and outside the meta so the file alone can be
    /// verified. Vaults from before 3.0 carry a view-1 signature in the meta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<VaultSignature>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes `&T`
fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaEntry {
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub example: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// When the key was first added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// When the value was last updated. Doubles as "last rotated": any value
    /// change (`add`/`edit`/`rotate`) bumps it, so it anchors the rotation clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    /// Soft rotation policy: rotate at least every N days. `doctor` flags the
    /// key as overdue when `updated + rotation_interval_days` is in the past.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_interval_days: Option<u32>,
    /// Hard expiry (ISO-8601 UTC) for credentials with a known end-of-life,
    /// e.g. a token. `doctor` flags it as expired or expiring soon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Set to the revoke time (ISO-8601 UTC) when a recipient who could read
    /// this key is revoked and rotation is deferred, or is removed from the
    /// group holding it. Its *presence* is the obligation: they can still
    /// decrypt the live value from git history until it changes. A write that
    /// replaces the shared or group value (`add`, `rotate`, `import`) clears it;
    /// a personal-override write does not, since the leaver never read that
    /// value. A set `revoked_at` always means "still owed a rotation since this
    /// revoke". `doctor` flags it until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEntry {
    /// Shared value encrypted to all recipients (the implicit `everyone` group).
    /// Empty when the secret's base group is a named group instead.
    pub shared: String,
    /// Private per-recipient values: pubkey → encrypted value (encrypted to that
    /// pubkey only). This is the `me` tier — a singleton group of one recipient.
    /// Serialized as `scoped` for on-disk compatibility with vaults written
    /// before the tier was renamed; the wire format is unchanged.
    #[serde(rename = "scoped", default, skip_serializing_if = "BTreeMap::is_empty")]
    pub private: BTreeMap<String, String>,
    /// Named-group values: group name → encrypted value (encrypted to that
    /// group's current members). A secret has at most one base group, so this
    /// map holds at most one entry, but it is keyed by name so the integrity MAC
    /// and merge driver can treat it uniformly with `scoped`. Group *names* are
    /// plaintext (like key names); group *membership* lives in the encrypted meta.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grouped: BTreeMap<String, String>,
}

/// A short-lived agent grant: an ephemeral identity with read access to a
/// narrow set of keys. The grant's `pubkey` is also a `Vault::recipients`
/// entry, and each granted key carries a `scoped` ciphertext under that pubkey —
/// so the agent's *access* is governed (and MAC-covered) by the scoped entries.
/// This record is the audit/TTL layer: it lives in the encrypted meta (so the
/// grant's name, timestamps, issuer and recorded scope list stay out of the
/// plaintext; the pubkey and its `scoped` entries still show which keys it can
/// read) and is covered by the keyed MAC (`blake3v5:`) so TTL, scope, and issuer
/// cannot be tampered with undetected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantEntry {
    /// The agent's ephemeral age public key (also in `Vault::recipients`).
    pub pubkey: String,
    /// Keys this grant can read (the `--only` set). Display/audit only — actual
    /// access is the set of `scoped` ciphertexts encrypted to `pubkey`.
    pub scope: Vec<String>,
    /// When the grant was issued (ISO-8601 UTC).
    pub issued_at: String,
    /// Expiry (ISO-8601 UTC), enforced at read time: an expired grant fails
    /// closed at every murk entry point (CLI, MCP, bindings). age keys cannot
    /// self-destruct, though, so the key still decrypts old `.murk` revisions
    /// with raw age — the real close is `agent revoke` + rotate.
    pub expires_at: String,
    /// Pubkey of the recipient who issued the grant (minimal accountability).
    pub issuer: String,
    /// The trusted signers written into the grant's key file at mint
    /// (canonical recipient keys). The grant trusts a vault signed by any of
    /// them, so revoking one of them as a recipient revokes this grant too.
    /// Lives in the meta, covered by the signature. Empty for a grant minted
    /// before this was recorded: its anchor is unknown, so revoking any signer
    /// revokes it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<String>,
}

/// What an agent grant reads instead of the meta: its own grant record, in the
/// vault's `agents` blob encrypted to the grant's key alone. It holds no MAC
/// key, recipient names, groups, signers or other grants, so a grant can
/// neither see the team's structure nor re-MAC a vault. The grant verifies
/// the vault by its signature against the trusted signers in its key file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMeta {
    /// The grant's name (`murk agent grant --name`).
    pub name: String,
    pub grant: GrantEntry,
}

/// Agent access policy: machine-enforceable guardrails that travel with the
/// vault. This is NOT access control — every recipient can read every shared
/// secret by design, and an insider can use age directly or an old murk binary.
/// Its value is constraining what the murk binary will expose to *agents* (CI,
/// AI coding agents), enforced at the agent entry points (`agent exec`,
/// `agent grant`). Lives in the plaintext header and is MAC-covered so it can't
/// be silently weakened.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Agent allow-list: in agent mode, a secret may be injected or granted only
    /// if it carries at least one of these tags. Default-deny once a policy is
    /// set — an untagged or wrong-tagged key is refused with a clear error. An
    /// empty list means no key is agent-injectable (agents fully locked out).
    #[serde(default)]
    pub agent_allow_tags: Vec<String>,
}

// -- Meta (encrypted, stored in vault.meta) --
// Contains metadata only visible to recipients.

/// An Ed25519 signature over the vault's canonical content.
///
/// The shared-key MAC binds ciphertexts together but authenticates no *author*:
/// its key lives in the meta blob, which anyone can re-encrypt using the public
/// recipient keys. A signature closes that — an attacker without a recipient's
/// signing key cannot forge one. Stored in the meta alongside the MAC. See
/// [`crate::signing`] and `THREAT_MODEL.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSignature {
    /// The recipient pubkey (`age1...`) whose signing key produced `sig`. Must be
    /// a current recipient, with a verifying key in `Meta::signers`, at verify time.
    pub signer: String,
    /// Signed-view version — bumped if the canonical signing message changes, so
    /// an old binary rejects a newer signed view rather than misverifying it.
    pub v: u32,
    /// Base64-encoded 64-byte Ed25519 signature.
    pub sig: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Meta {
    /// Maps pubkey → display name. The only place names are stored.
    pub recipients: HashMap<String, String>,
    /// Integrity MAC over secrets + schema.
    pub mac: String,
    /// Registered Ed25519 verifying keys: recipient pubkey → base64 verifying key.
    /// A signer's key must be listed here for its signature to verify. Populated
    /// when a signing-capable identity saves. Empty for vaults only ever written
    /// by SSH/hardware identities. Integrity of this map is anchored by the local
    /// TOFU pin and signed git history (see [`crate::signing`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signers: BTreeMap<String, String>,
    /// Ed25519 signature over the vault's canonical content. Absent when the last
    /// writer had no signing-capable identity; a *present* signature must verify
    /// or `load` fails as tampering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<VaultSignature>,
    /// BLAKE3 keyed MAC key (hex-encoded, 32 bytes). Generated at init, stored
    /// encrypted, and wiped from memory when the meta is dropped.
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "hmac_key")]
    pub mac_key: Option<Zeroizing<String>>,
    /// Pinned GitHub key fingerprints: username → [SHA256:...].
    /// Used for TOFU (Trust On First Use) verification on `authorize github:user`.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub github_pins: HashMap<String, Vec<String>>,
    /// Named recipient groups: group name → member pubkeys. Stored here (not in
    /// the plaintext header) so org structure — who is in which group — does not
    /// leak. Members are a subset of `Vault::recipients`. Covered by the keyed
    /// MAC (`blake3v4:`) so membership cannot be tampered with undetected.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, Vec<String>>,
    /// Short-lived agent grants: grant name → metadata. Stored here (encrypted)
    /// so grant names, timestamps and issuers stay out of the plaintext header.
    /// Covered by the keyed MAC (`blake3v5:`) so TTL/scope/issuer are
    /// tamper-evident.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grants: BTreeMap<String, GrantEntry>,
    /// Revoked agent grants: canonical grant key → its revocation ids (16
    /// random bytes in lowercase hex). A grant key enters it when its grant
    /// record leaves the vault (`agent revoke`, expiry, `--renew`, a merge
    /// that drops it), and murk refuses that key as a recipient, a grant
    /// record or an `agents` entry from then on, until `murk trust --re-add`
    /// re-admits the ids it shows. See [`crate::trust::tombstoned`].
    ///
    /// The signature covers it (signed view 2 signs the meta ciphertext); the
    /// MAC does not, and the format stays `3.x` with `blake3v8:`. So murk 0.15
    /// reads such a vault: it ignores the field on read and drops it on save.
    /// A machine on this release still refuses the key through its trust pin
    /// and sidecar (`revoked_grants_seen`, `pin.grants`) and writes the set
    /// back on its next save. A runner with no pin reads a vault a 0.15
    /// component saved without the check.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub revoked_grants: RevokedGrants,
    /// A move to post-quantum keys under way (SPEC.md, Moving a 3.x vault to
    /// 4.0): the members' handover statements. Like `revoked_grants`, the
    /// signature covers it (signed view 2 signs the meta ciphertext) and the
    /// MAC does not, so the format stays `3.x`; murk 0.15 drops it on save,
    /// which only delays the move. Absent when no move was started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<Migration>,
}

/// The `migration` field of a 3.x meta (SPEC.md, Moving a 3.x vault to 4.0,
/// M3, M4): the handover statements, keyed by the legacy recipient each
/// hands over, as murk prints it (at most one per legacy key), and the
/// stagings of what only some members can read. A meta that holds only
/// handover statements serializes as it did before stagings existed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Migration {
    #[serde(default)]
    pub handovers: BTreeMap<String, StoredHandover>,
    /// Group → its staging (M4).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, GroupStaging>,
    /// Owner's old recipient → secret name → the owner's staged private
    /// value (M4).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub private: BTreeMap<String, BTreeMap<String, PrivateStaging>>,
}

/// The staging of one group (SPEC.md, M4, A group G): the group's new audience
/// key wrapped to its members' new keys, each `grouped` value of the group
/// sealed under it, and the stager's signature. The module
/// [`crate::migration::stage`] makes, reads and judges one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStaging {
    /// The stager's old recipient, as murk prints it.
    pub by: String,
    /// The epoch of the new audience key: 32 lowercase hex characters.
    pub epoch: String,
    /// Base64 of the wrap, an age file.
    pub wrap: String,
    /// Secret name → base64 of its sealed blob.
    pub values: BTreeMap<String, String>,
    /// The digest the staging was made from: 64 lowercase hex characters.
    pub base: String,
    /// Base64 of the stager's ML-DSA-44 signature.
    pub sig: String,
}

/// One staged private value (SPEC.md, M4, A member's private values): the
/// direct seal of V2, the digest it was made from, and the owner's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateStaging {
    /// Base64 of the own seal, an age file.
    pub blob: String,
    /// The digest of the 3.x ciphertext it encrypts again: 64 lowercase hex
    /// characters.
    pub base: String,
    /// Base64 of the owner's ML-DSA-44 signature.
    pub sig: String,
}

/// One stored handover statement (SPEC.md, M3, Where it is stored): the
/// statement bytes and both signatures, each standard padded base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHandover {
    pub statement: String,
    pub old_sig: String,
    pub new_sig: String,
}

/// Manual `Debug`: identical to the derived output except `mac_key`, which
/// would otherwise print the raw hex MAC key in any accidental `{:?}` log
/// (e.g. an error message, a panic, or a debug print left in during
/// development).
impl std::fmt::Debug for Meta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Meta")
            .field("recipients", &self.recipients)
            .field("mac", &self.mac)
            .field("signers", &self.signers)
            .field("sig", &self.sig)
            .field("mac_key", &self.mac_key.as_ref().map(|_| "<redacted>"))
            .field("github_pins", &self.github_pins)
            .field("groups", &self.groups)
            .field("grants", &self.grants)
            .field("revoked_grants", &self.revoked_grants)
            .field("migration", &self.migration)
            .finish()
    }
}

/// Revoked agent grants: canonical grant key → its revocation ids (see
/// [`Meta::revoked_grants`]).
pub type RevokedGrants = BTreeMap<String, std::collections::BTreeSet<String>>;

/// Outcome of verifying the vault's Ed25519 signature at load time.
///
/// An *invalid* signature never reaches here — it fails the load as tampering.
/// Whether the signer is *trusted* on this machine is decided by the trust pin
/// ([`crate::pins`]); `load_vault` refuses an untrusted signer, so a `Signed`
/// state handed out by it is always a trusted signer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SignatureState {
    /// A valid signature produced by `signer` (a current recipient), over
    /// signed view `v`.
    Signed { signer: String, v: u32 },
    /// No signature present — the last writer had no signing-capable identity.
    #[default]
    Unsigned,
}

// -- Murk (decrypted in-memory state) --
// The working representation after decryption. Commands read/modify this,
// then save_vault compares against the original to minimize re-encryption.

#[derive(Clone, Default)]
pub struct Murk {
    /// Decrypted shared values. Wrapped in `Zeroizing` so plaintext is cleared
    /// from memory when the `Murk` is dropped.
    pub values: HashMap<String, Zeroizing<String>>,
    /// Pubkey → display name (from meta).
    pub recipients: HashMap<String, String>,
    /// Private per-recipient values (the `me` tier): key → { pubkey → decrypted
    /// value }. Only contains entries decryptable by the current identity.
    pub private: HashMap<String, HashMap<String, Zeroizing<String>>>,
    /// Named-group values: key → { group name → decrypted value }.
    /// Only contains groups the current identity is a member of (and can decrypt).
    pub grouped: HashMap<String, HashMap<String, Zeroizing<String>>>,
    /// Group membership: group name → member pubkeys (carried from meta).
    pub groups: BTreeMap<String, Vec<String>>,
    /// Agent grants (carried from meta): grant name → metadata.
    pub grants: BTreeMap<String, GrantEntry>,
    /// Revoked agent grants (see [`Meta::revoked_grants`]), carried from meta.
    /// After a load this machine accepted, the ids this machine re-admitted
    /// with `murk trust --re-add` are left out (see
    /// [`crate::trust::without_readmitted`]).
    pub revoked_grants: RevokedGrants,
    /// The move to post-quantum keys under way (see [`Meta::migration`]),
    /// carried from the meta only when a signed view 2 covers it; `None`
    /// otherwise, so a save writes back only statements a signature
    /// authenticated.
    pub migration: Option<Migration>,
    /// True if the vault uses a legacy unkeyed MAC (sha256/sha256v2).
    pub legacy_mac: bool,
    /// Pinned GitHub key fingerprints (carried from meta).
    pub github_pins: HashMap<String, Vec<String>>,
    /// Registered Ed25519 verifying keys (carried from meta): recipient pubkey →
    /// base64 verifying key. `save_vault` carries these forward so every signer's
    /// key persists, then adds/refreshes the current signer's entry.
    pub signers: BTreeMap<String, String>,
    /// Whether the loaded vault carried a valid signature. `Unsigned` reaches
    /// callers only for a loader that cannot sign (hardware/plugin/ssh-rsa key);
    /// integrity then rests on signed git commits and the binary warns.
    pub signature: SignatureState,
    /// Pubkey of the identity that decrypted this state, or `None` for state
    /// built by hand.
    pub loaded_by: Option<String>,
    /// True when `loaded_by` is an agent grant: it opened its own `agents` blob
    /// (or, for a 2.x vault, the meta lists it as a grant). Decided by what the
    /// key could open, so a grant record naming an operator's key in the meta
    /// never makes that operator a grant. The save path refuses writes by a
    /// grant (see [`crate::ensure_writable`]).
    pub loaded_as_grant: bool,
    /// Warnings about a vault the trust rules accepted, set by
    /// [`crate::load_vault`]: a legacy MAC, an unsigned vault loaded by a key
    /// that cannot sign, a trust pin that could not be written. The CLI
    /// prints them; the bindings expose them as `warnings`.
    pub warnings: Vec<String>,
}

/// Manual `Debug`: prints key NAMES (schema-level metadata, not secret) but
/// never the decrypted plaintext in `values`/`private`/`grouped` — those are
/// `Zeroizing<String>`, which forwards `Debug` transparently and would
/// otherwise leak secret material into any accidental `{:?}` log.
impl std::fmt::Debug for Murk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Murk")
            .field("values", &redacted_keys(&self.values))
            .field("recipients", &self.recipients)
            .field("private", &redacted_nested_keys(&self.private))
            .field("grouped", &redacted_nested_keys(&self.grouped))
            .field("groups", &self.groups)
            .field("grants", &self.grants)
            .field("revoked_grants", &self.revoked_grants)
            .field("migration", &self.migration)
            .field("legacy_mac", &self.legacy_mac)
            .field("github_pins", &self.github_pins)
            .field("signers", &self.signers)
            .field("signature", &self.signature)
            .field("loaded_by", &self.loaded_by)
            .field("loaded_as_grant", &self.loaded_as_grant)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Key names of a plaintext-value map, each paired with a `<redacted>`
/// placeholder instead of the actual (secret) value.
fn redacted_keys(map: &HashMap<String, Zeroizing<String>>) -> BTreeMap<&str, &'static str> {
    map.keys().map(|k| (k.as_str(), "<redacted>")).collect()
}

/// Same as [`redacted_keys`] but one level deeper, for `private`/`grouped`
/// (key -> { name -> value }).
fn redacted_nested_keys(
    map: &HashMap<String, HashMap<String, Zeroizing<String>>>,
) -> BTreeMap<&str, BTreeMap<&str, &'static str>> {
    map.iter()
        .map(|(k, inner)| (k.as_str(), redacted_keys(inner)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murk_debug_redacts_secret_values() {
        let mut murk = Murk::default();
        murk.values.insert(
            "API_KEY".into(),
            Zeroizing::new("sekrit-plaintext-sentinel".into()),
        );
        let mut scoped = HashMap::new();
        scoped.insert(
            "age1pk".into(),
            Zeroizing::new("sekrit-scoped-sentinel".into()),
        );
        murk.private.insert("PRIVATE_KEY".into(), scoped);

        let debug = format!("{murk:?}");
        assert!(debug.contains("API_KEY"));
        assert!(debug.contains("PRIVATE_KEY"));
        assert!(!debug.contains("sekrit-plaintext-sentinel"));
        assert!(!debug.contains("sekrit-scoped-sentinel"));
    }

    #[test]
    fn meta_debug_redacts_mac_key() {
        let meta = Meta {
            mac_key: Some(Zeroizing::new("deadbeefcafef00d-sentinel-mac-key".into())),
            ..Default::default()
        };

        let debug = format!("{meta:?}");
        assert!(debug.contains("mac_key"));
        assert!(!debug.contains("deadbeefcafef00d-sentinel-mac-key"));
    }
}
