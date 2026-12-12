// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The key layer of a post-quantum member, built on the test side from the
//! SPEC text (SPEC.md, Post-quantum vaults, *Keys and names* and *Authorizing
//! a member*), so this harness does not depend on murk's own key module.
//!
//! - A member's key is a 32-byte seed. The seed is the member's age
//!   post-quantum identity (`AGE-SECRET-KEY-PQ-1…`).
//! - The ML-DSA-44 signing key is generated from the FIPS 204 seed
//!   `blake3::derive_key("murk.vault.signing.mldsa44.v1", seed)`.
//! - The recipient fingerprint is SHA-256 over `murk.recipient.fp.v1`, a zero
//!   byte and the canonical `age1pq1…` string; the signer fingerprint is
//!   SHA-256 over the signer tag, a zero byte and the 1,312-byte verifying
//!   key. Both print as `SHA256:` and unpadded standard base64.
//!
//! Seeds are derived from the person's name, so every run of a row uses the
//! same keys and a failure replays with the same fingerprints.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ml_dsa::{KeyExport, MlDsa44};
use sha2::{Digest, Sha256};

/// FIPS 204 seed derivation context (SPEC.md, *Keys and names*).
pub const SIGNING_KDF: &str = "murk.vault.signing.mldsa44.v1";
/// Recipient fingerprint domain tag (SPEC.md, *Keys and names*).
pub const RECIPIENT_FP_TAG: &str = "murk.recipient.fp.v1";
/// Signer fingerprint domain tag. SPEC.md calls it "the key layer's signer
/// domain tag" without spelling it; this is the key layer's constant.
pub const SIGNER_FP_TAG: &str = "murk.signer.fp.v1";
/// The ML-DSA context string of a vault signature (SPEC.md, *Signatures in a
/// 4.0 vault*).
pub const CTX_VAULT: &str = "murk.vault.sig.v3";
/// The ML-DSA context string and domain tag of a key bundle (SPEC.md,
/// *Authorizing a member*). The key layer branch spells its constant
/// `murk.bundle.v1`; the SPEC text is what this harness follows.
pub const CTX_BUNDLE: &str = "murk.enroll.bundle.v1";
/// The prefix of a key bundle line.
pub const BUNDLE_PREFIX: &str = "murk-bundle-pq1 ";
/// Length of an ML-DSA-44 verifying key.
pub const VK_LEN: usize = 1312;

/// A recipient or signer fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fp(pub [u8; 32]);

impl Fp {
    fn of(tag: &str, key: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(tag.as_bytes());
        h.update([0u8]);
        h.update(key);
        Self(h.finalize().into())
    }

    /// The short form: `SHA256:` and the first 8 base64 characters.
    pub fn short(&self) -> String {
        self.to_string()[..15].to_string()
    }

    /// Parse `SHA256:<43 base64 characters>`.
    pub fn parse(text: &str) -> Option<Self> {
        let b64 = text.strip_prefix("SHA256:")?;
        let bytes = STANDARD_NO_PAD.decode(b64).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }
}

impl fmt::Display for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SHA256:{}", STANDARD_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The recipient fingerprint of a canonical `age1pq1…` string.
pub fn recipient_fp(recipient: &str) -> Fp {
    Fp::of(RECIPIENT_FP_TAG, recipient.as_bytes())
}

/// The signer fingerprint of an encoded verifying key.
pub fn signer_fp(verifying_key: &[u8]) -> Fp {
    Fp::of(SIGNER_FP_TAG, verifying_key)
}

/// A pair entry: `pq <recipient fingerprint> <signer fingerprint>`.
pub fn pair_entry(recipient: Fp, signer: Fp) -> String {
    format!("pq {recipient} {signer}")
}

/// An ML-DSA-44 signing key.
pub struct SigningKey(ml_dsa::ExpandedSigningKey<MlDsa44>);

impl SigningKey {
    /// The key FIPS 204 KeyGen makes from `xi`.
    pub fn from_xi(xi: [u8; 32]) -> Self {
        Self(ml_dsa::ExpandedSigningKey::<MlDsa44>::from_seed(
            &ml_dsa::Seed::from(xi),
        ))
    }

    /// A signing key that belongs to no member: what an attacker registers
    /// as someone else's key. `label` makes it reproducible.
    pub fn rogue(label: &str) -> Self {
        Self::from_xi(blake3::derive_key(
            "murk.test.pq.rogue-signing-key",
            label.as_bytes(),
        ))
    }

    /// The hedged ML-DSA-44 signature of `message` under `context`.
    pub fn sign(&self, context: &str, message: &[u8]) -> Vec<u8> {
        self.0
            .sign_randomized(message, context.as_bytes(), &mut rand::rngs::SysRng)
            .expect("ML-DSA-44 signs with a short context")
            .encode()
            .to_vec()
    }

    /// The encoded verifying key.
    pub fn verifying_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }

    /// The signer fingerprint of this key.
    pub fn fingerprint(&self) -> Fp {
        signer_fp(&self.verifying_key())
    }
}

/// Whether `signature` verifies over `message` under `context` with the
/// encoded verifying key `vk`.
pub fn verify(vk: &[u8], context: &str, message: &[u8], signature: &[u8]) -> bool {
    let Ok(enc) = ml_dsa::EncodedVerifyingKey::<MlDsa44>::try_from(vk) else {
        return false;
    };
    let key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&enc);
    let Ok(sig) = ml_dsa::Signature::<MlDsa44>::try_from(signature) else {
        return false;
    };
    key.verify_with_context(message, context.as_bytes(), &sig)
}

/// One post-quantum key: a person, a grant or a second key of a person.
#[derive(Clone)]
pub struct Member {
    pub name: String,
    seed: [u8; 32],
}

impl fmt::Debug for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name, self.recipient_fp().short())
    }
}

impl Member {
    /// The member called `name`, with a seed derived from `name`.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            seed: blake3::derive_key("murk.test.pq.member-seed", name.as_bytes()),
        }
    }

    /// The member whose identity is `secret` (`AGE-SECRET-KEY-PQ-1…`), as a
    /// grant key file holds it.
    pub fn from_identity(name: &str, secret: &str) -> Option<Self> {
        let secret = secret.trim();
        age::pq::Identity::from_str(secret).ok()?;
        let (_, data) = bech32::decode(&secret.to_ascii_lowercase()).ok()?;
        Some(Self {
            name: name.to_string(),
            seed: data.try_into().ok()?,
        })
    }

    /// The `AGE-SECRET-KEY-PQ-1…` string of this key, as its key file holds it.
    pub fn identity_string(&self) -> String {
        let hrp = bech32::Hrp::parse_unchecked("age-secret-key-pq-");
        bech32::encode::<bech32::Bech32>(hrp, &self.seed)
            .expect("a 32-byte payload fits Bech32")
            .to_ascii_uppercase()
    }

    pub fn identity(&self) -> age::pq::Identity {
        age::pq::Identity::from_str(&self.identity_string())
            .expect("age accepts every 32-byte post-quantum identity")
    }

    pub fn recipient(&self) -> age::pq::Recipient {
        self.identity().to_public()
    }

    /// The canonical `age1pq1…` string.
    pub fn recipient_str(&self) -> String {
        self.recipient().to_string()
    }

    pub fn recipient_fp(&self) -> Fp {
        recipient_fp(&self.recipient_str())
    }

    /// The vault signing key the seed derives.
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_xi(blake3::derive_key(SIGNING_KDF, &self.seed))
    }

    pub fn verifying_key(&self) -> Vec<u8> {
        self.signing_key().verifying_key()
    }

    /// The verifying key in canonical padded base64, as `bindings` holds it.
    pub fn verifying_key_b64(&self) -> String {
        STANDARD.encode(self.verifying_key())
    }

    pub fn signer_fp(&self) -> Fp {
        signer_fp(&self.verifying_key())
    }

    /// The pair entry of this member's own pair.
    pub fn pair_entry(&self) -> String {
        pair_entry(self.recipient_fp(), self.signer_fp())
    }

    /// The key of this member's owner tags (SPEC.md, Value encryption, V2):
    /// `blake3::derive_key("murk.vault.private.owner.v1", seed)`.
    pub fn owner_key(&self) -> [u8; 32] {
        blake3::derive_key("murk.vault.private.owner.v1", &self.seed)
    }

    /// This member's key bundle (SPEC.md, *Authorizing a member*).
    pub fn bundle(&self) -> String {
        bundle(&self.recipient_str(), &self.signing_key())
    }
}

/// `len` as the 8-byte big-endian prefix of a length-prefixed field. SPEC.md
/// says "length-prefixed" for the bundle without a width; the binding's
/// 8-byte big-endian prefix is assumed.
pub fn length_prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u64).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// What a bundle's self-signature covers: the domain tag, a zero byte, the
/// length-prefixed recipient string and the verifying key.
pub fn bundle_message(recipient: &str, vk: &[u8]) -> Vec<u8> {
    let mut msg = CTX_BUNDLE.as_bytes().to_vec();
    msg.push(0);
    msg.extend(length_prefixed(recipient.as_bytes()));
    msg.extend_from_slice(vk);
    msg
}

/// A bundle that pairs `recipient` with `key`, signed by `key`.
pub fn bundle(recipient: &str, key: &SigningKey) -> String {
    let vk = key.verifying_key();
    let sig = key.sign(CTX_BUNDLE, &bundle_message(recipient, &vk));
    bundle_from_parts(recipient, &vk, &sig)
}

/// A bundle line from its parts, signed or not.
pub fn bundle_from_parts(recipient: &str, vk: &[u8], sig: &[u8]) -> String {
    let mut body = length_prefixed(recipient.as_bytes());
    body.extend_from_slice(vk);
    body.extend_from_slice(sig);
    format!("{BUNDLE_PREFIX}{}", STANDARD.encode(body))
}

/// The length of an ML-DSA-44 signature.
pub const SIG_LEN: usize = 2420;

/// A bundle's recipient string, verifying key and signature. The line is
/// taken with or without one final LF or CRLF, and nothing else around it
/// (SPEC.md, Authorizing a member); the body is canonical padded base64 of
/// the length-prefixed recipient, the 1,312-byte key and the 2,420-byte
/// signature, with nothing after them.
pub fn parse_bundle(line: &str) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    let b64 = line.strip_prefix(BUNDLE_PREFIX)?;
    let body = STANDARD.decode(b64).ok()?;
    if STANDARD.encode(&body) != b64 {
        return None;
    }
    let len = usize::try_from(u64::from_be_bytes(body.get(..8)?.try_into().ok()?)).ok()?;
    let key_at = 8usize.checked_add(len)?;
    let sig_at = key_at.checked_add(VK_LEN)?;
    let recipient = String::from_utf8(body.get(8..key_at)?.to_vec()).ok()?;
    let vk = body.get(key_at..sig_at)?.to_vec();
    let sig = body.get(sig_at..)?.to_vec();
    (sig.len() == SIG_LEN).then_some((recipient, vk, sig))
}
