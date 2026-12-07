// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use bech32::{Bech32, Hrp};
use zeroize::Zeroizing;

/// Errors that can occur during recovery phrase operations.
#[derive(Debug)]
pub enum RecoveryError {
    Bip39(String),
    InvalidKey(String),
}

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecoveryError::Bip39(msg) => write!(f, "BIP39 error: {msg}"),
            RecoveryError::InvalidKey(msg) => write!(f, "invalid key: {msg}"),
        }
    }
}

/// The Bech32 human-readable prefix for age secret keys.
/// age uses lowercase internally, then uppercases the full string for display.
const AGE_SECRET_KEY_HRP: Hrp = Hrp::parse_unchecked("age-secret-key-");

/// Room for a 24-word English phrase: at most 8 letters per word plus a
/// separator, so writing the phrase never reallocates and leaves no unwiped
/// copy behind.
const PHRASE_CAPACITY: usize = 24 * 9;

/// A mnemonic's words, written into a buffer that is wiped on drop.
fn phrase_string(mnemonic: &bip39::Mnemonic) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut phrase = Zeroizing::new(String::with_capacity(PHRASE_CAPACITY));
    write!(phrase, "{mnemonic}").expect("writing to a String cannot fail");
    phrase
}

/// Generate a new age keypair and return the BIP39 24-word mnemonic,
/// secret key string, and public key string.
///
/// 24 BIP39 words encode 256 bits (32 bytes) — exactly the size of an
/// age x25519 secret key. The mnemonic is a direct encoding of the key
/// bytes with no derivation step. Same words, same key, always.
///
/// The mnemonic and secret key are returned in `Zeroizing` wrappers so the
/// plaintext is cleared from memory when dropped.
pub fn generate() -> Result<(Zeroizing<String>, Zeroizing<String>, String), RecoveryError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    rand::fill(&mut entropy[..]);
    let mnemonic = bip39::Mnemonic::from_entropy(&*entropy)
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;

    let secret_key = bytes_to_age_key(&*entropy)?;

    let identity = crate::crypto::parse_identity(&secret_key)
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;
    let pubkey = identity
        .pubkey_string()
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;

    Ok((phrase_string(&mnemonic), secret_key, pubkey))
}

/// Re-derive the BIP39 24-word mnemonic from an existing MURK_KEY.
///
/// Only an age X25519 secret key (`AGE-SECRET-KEY-1…`, either case) has a
/// phrase: its 32 raw bytes are the BIP39 entropy, so [`recover`] gives the
/// same key back. A post-quantum key (`AGE-SECRET-KEY-PQ-1…`, either case)
/// gives the marked phrase (see [`recover_any`]). Any other string is
/// refused rather than encoded, because its phrase would restore a
/// different key, or none.
///
/// Plugin identities (`AGE-PLUGIN-*`) have no recovery phrase because BIP39
/// words encode the raw 32 key bytes and hardware-backed keys never leave
/// the device. Back up a second hardware device as a vault recipient instead.
pub fn phrase_from_key(secret_key: &str) -> Result<Zeroizing<String>, RecoveryError> {
    let trimmed = secret_key.trim();
    let upper = Zeroizing::new(trimmed.to_ascii_uppercase());
    if upper.contains("AGE-PLUGIN-") {
        return Err(RecoveryError::InvalidKey(
            "plugin identities (YubiKey, Secure Enclave, FIDO2) do not have recovery phrases. \
             BIP39 words encode the raw 32 key bytes, but hardware-backed keys never leave the \
             device — there are no bytes to encode. Recovery means enrolling a backup hardware \
             device at setup and adding its pubkey as a recipient with `murk circle authorize`"
                .into(),
        ));
    }
    // A post-quantum key gets the marked phrase: its 24 words alone would
    // restore a legacy X25519 key. age parses only the uppercase spelling.
    if upper.starts_with("AGE-SECRET-KEY-PQ-1") {
        let seed = crate::pq::MemberSeed::from_identity_str(&upper)
            .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;
        return pq_phrase(&seed);
    }

    let identity = crate::crypto::parse_age_identity(trimmed).ok_or_else(|| {
        RecoveryError::InvalidKey(
            "recovery phrases exist only for age X25519 secret keys (AGE-SECRET-KEY-1…)".into(),
        )
    })?;
    let key_bytes = crate::crypto::age_secret_bytes(&identity).ok_or_else(|| {
        RecoveryError::InvalidKey("could not read the age secret key bytes".into())
    })?;
    let mnemonic = bip39::Mnemonic::from_entropy(key_bytes.as_slice())
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;
    Ok(phrase_string(&mnemonic))
}

/// Recover an age secret key from a BIP39 24-word mnemonic phrase.
/// Returns the same MURK_KEY that was originally generated.
///
/// Legacy X25519 keys only: a phrase with the [`PQ_MARKER`] fails here, as
/// it always has. [`recover_any`] reads both kinds.
pub fn recover(phrase: &str) -> Result<Zeroizing<String>, RecoveryError> {
    let mnemonic = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, phrase)
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;

    let (entropy, len) = mnemonic.to_entropy_array();
    let entropy = Zeroizing::new(entropy);
    if len != 32 {
        return Err(RecoveryError::Bip39(format!(
            "a murk recovery phrase has 24 words, not {}",
            mnemonic.word_count()
        )));
    }
    bytes_to_age_key(&entropy[..len])
}

/// The word that marks a post-quantum recovery phrase. It is not a BIP39
/// English word (those have at least three letters), so no legacy phrase
/// starts with it.
pub const PQ_MARKER: &str = "pq";

/// The post-quantum recovery phrase of a member seed: [`PQ_MARKER`] and the
/// 24 BIP39 words of its 32 bytes.
pub fn pq_phrase(seed: &crate::pq::MemberSeed) -> Result<Zeroizing<String>, RecoveryError> {
    use std::fmt::Write;
    let mnemonic = bip39::Mnemonic::from_entropy(seed.as_bytes())
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;
    let mut phrase = Zeroizing::new(String::with_capacity(PQ_MARKER.len() + 1 + PHRASE_CAPACITY));
    write!(phrase, "{PQ_MARKER} {mnemonic}").expect("writing to a String cannot fail");
    Ok(phrase)
}

/// Recover a secret key from a legacy or a post-quantum recovery phrase.
///
/// - 24 BIP39 words: the legacy X25519 key (`AGE-SECRET-KEY-1…`), exactly as
///   [`recover`].
/// - [`PQ_MARKER`] and 24 BIP39 words: the post-quantum key
///   (`AGE-SECRET-KEY-PQ-1…`) whose seed the words encode.
///
/// The marker is matched without regard to ASCII case (`pq`, `PQ`, `Pq`),
/// because people copy phrases by hand; the 24 words follow the same rules as
/// in [`recover`]. The marker followed by any other number of words is an
/// error, and so is any other first word that makes the phrase 25 words long.
///
/// Never make a post-quantum phrase by writing `pq` in front of an existing
/// legacy phrase. The result is a valid post-quantum key, but its seed is the
/// legacy secret, which a quantum attacker can already recover from the old
/// `age1…` public key. murk cannot detect this: the words are the same in
/// both cases. Generate a new post-quantum key instead.
pub fn recover_any(phrase: &str) -> Result<Zeroizing<String>, RecoveryError> {
    let trimmed = phrase.trim_start();
    let first = trimmed.split_whitespace().next().unwrap_or("");
    if !first.eq_ignore_ascii_case(PQ_MARKER) {
        return recover(phrase);
    }
    let words = &trimmed[first.len()..];
    let count = words.split_whitespace().count();
    if count != 24 {
        return Err(RecoveryError::Bip39(format!(
            "a post-quantum recovery phrase is `{PQ_MARKER}` and 24 words, got {count} words after `{PQ_MARKER}`"
        )));
    }
    let mnemonic = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, words)
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;
    let (entropy, len) = mnemonic.to_entropy_array();
    let entropy = Zeroizing::new(entropy);
    if len != crate::pq::SEED_LEN {
        return Err(RecoveryError::InvalidKey(
            "post-quantum seed is not 32 bytes".into(),
        ));
    }
    let bytes = entropy
        .first_chunk::<{ crate::pq::SEED_LEN }>()
        .expect("BIP39 entropy holds 33 bytes");
    Ok(crate::pq::MemberSeed::from_bytes(*bytes).identity_string())
}

/// Bech32-encode raw key bytes as an AGE-SECRET-KEY-1... string.
/// This matches exactly how the age crate encodes keys internally.
///
/// The uppercase encoding is written straight into a buffer sized up front
/// and wiped on drop, so no lowercase copy or reallocated remnant remains.
fn bytes_to_age_key(key_bytes: &[u8]) -> Result<Zeroizing<String>, RecoveryError> {
    let len = bech32::encoded_length::<Bech32>(AGE_SECRET_KEY_HRP, key_bytes)
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;
    let mut key_str = Zeroizing::new(String::with_capacity(len));
    bech32::encode_upper_to_fmt::<Bech32, _>(&mut *key_str, AGE_SECRET_KEY_HRP, key_bytes)
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;

    // Validate by round-tripping through the age crate.
    crate::crypto::parse_identity(&key_str)
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;

    Ok(key_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_produces_valid_mnemonic_and_key() {
        let (phrase, secret_key, pubkey) = generate().unwrap();

        assert_eq!(phrase.split_whitespace().count(), 24);
        assert!(secret_key.starts_with("AGE-SECRET-KEY-1"));
        assert!(pubkey.starts_with("age1"));
    }

    #[test]
    fn recover_roundtrip() {
        let (phrase, original_key, _) = generate().unwrap();
        let recovered_key = recover(&phrase).unwrap();
        assert_eq!(original_key, recovered_key);
    }

    #[test]
    fn same_phrase_same_key() {
        let (phrase, key1, _) = generate().unwrap();
        let key2 = recover(&phrase).unwrap();
        let key3 = recover(&phrase).unwrap();
        assert_eq!(key1, key2);
        assert_eq!(key2, key3);
    }

    #[test]
    fn different_phrases_different_keys() {
        let (_, key1, _) = generate().unwrap();
        let (_, key2, _) = generate().unwrap();
        assert_ne!(key1, key2);
    }

    #[test]
    fn phrase_from_key_roundtrip() {
        let (original_phrase, secret_key, _) = generate().unwrap();
        let recovered_phrase = phrase_from_key(&secret_key).unwrap();
        assert_eq!(original_phrase, recovered_phrase);
    }

    #[test]
    fn invalid_phrase_fails() {
        assert!(recover("amet sed ut sit dolor et magna vita ipsum quasi nemo enim ad ex in id est non vel rem sint cum").is_err());
    }

    // ── New edge-case tests ──

    #[test]
    fn recover_wrong_word_count() {
        // 12 valid BIP39 words instead of 24 — should fail.
        assert!(recover("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").is_err());
    }

    #[test]
    fn recover_gibberish_words() {
        // 24 nonsense words — should fail.
        let words = "zzz yyy xxx www vvv uuu ttt sss rrr qqq ppp ooo nnn mmm lll kkk jjj iii hhh ggg fff eee ddd ccc";
        assert!(recover(words).is_err());
    }

    #[test]
    fn recover_empty_string() {
        assert!(recover("").is_err());
    }

    #[test]
    fn phrase_from_key_invalid_key() {
        assert!(phrase_from_key("not-a-valid-key").is_err());
    }

    #[test]
    fn phrase_from_key_empty() {
        assert!(phrase_from_key("").is_err());
    }

    #[test]
    fn generate_key_is_deterministic_from_entropy() {
        // Same entropy → same key, verified via phrase roundtrip.
        let (phrase, key, _) = generate().unwrap();
        let recovered = recover(&phrase).unwrap();
        assert_eq!(key, recovered);
        // And the phrase from that key matches.
        let phrase_back = phrase_from_key(&key).unwrap();
        assert_eq!(phrase, phrase_back);
    }

    fn pq_seed() -> crate::pq::MemberSeed {
        crate::pq::MemberSeed::from_bytes(std::array::from_fn(|i| u8::try_from(i).expect("i < 32")))
    }

    #[test]
    fn pq_phrase_round_trip() {
        let seed = pq_seed();
        let key = seed.identity_string();
        let phrase = phrase_from_key(&key).unwrap();
        assert!(phrase.starts_with("pq "));
        assert_eq!(phrase.split_whitespace().count(), 25);
        assert_eq!(*pq_phrase(&seed).unwrap(), *phrase);
        assert_eq!(recover_any(&phrase).unwrap(), key);
        // The marker ignores case.
        let upper = phrase.replacen("pq", "PQ", 1);
        assert_eq!(recover_any(&upper).unwrap(), key);
        // A generated key too.
        let fresh = crate::pq::MemberSeed::generate().identity_string();
        assert_eq!(
            recover_any(&phrase_from_key(&fresh).unwrap()).unwrap(),
            fresh
        );
    }

    #[test]
    fn unmarked_phrase_gives_legacy_key() {
        let seed = pq_seed();
        let marked = pq_phrase(&seed).unwrap();
        let words = marked.strip_prefix("pq ").unwrap();
        let legacy = recover_any(words).unwrap();
        assert!(legacy.starts_with("AGE-SECRET-KEY-1"));
        assert_eq!(legacy, recover(words).unwrap());
        assert_eq!(legacy, bytes_to_age_key(seed.as_bytes()).unwrap());
        // `recover` still refuses the marked phrase.
        assert!(recover(&marked).is_err());
    }

    #[test]
    fn pq_phrase_wrong_word_count_fails() {
        let marked = pq_phrase(&pq_seed()).unwrap();
        let words: Vec<&str> = marked.split_whitespace().collect();
        assert!(recover_any("pq").is_err());
        assert!(recover_any(&words[..13].join(" ")).is_err());
        assert!(recover_any(&words[..24].join(" ")).is_err());
        assert!(recover_any(&format!("{} abandon", marked.as_str())).is_err());
        assert!(recover_any(&format!("pq {}", marked.as_str())).is_err());
    }

    #[test]
    fn twelve_word_phrase_is_rejected() {
        let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(recover(twelve).is_err());
        assert!(recover_any(twelve).is_err());
        assert!(recover_any(&format!("pq {twelve}")).is_err());
    }

    #[test]
    fn unknown_marker_fails() {
        let marked = pq_phrase(&pq_seed()).unwrap();
        let words = marked.strip_prefix("pq ").unwrap();
        assert!(recover_any(&format!("pqx {words}")).is_err());
        assert!(recover_any(&format!("ml {words}")).is_err());
        assert!(recover_any(&format!("abandon {words}")).is_err());
    }

    #[test]
    fn recovery_error_display() {
        let e = RecoveryError::Bip39("bad mnemonic".into());
        assert!(e.to_string().contains("bad mnemonic"));

        let e = RecoveryError::InvalidKey("not a key".into());
        assert!(e.to_string().contains("not a key"));
    }

    /// Bech32 with `hrp` over `len` bytes, uppercased like an age key.
    fn bech32_key(hrp: &str, len: u8) -> String {
        let bytes: Vec<u8> = (0..len).map(|i| i ^ 0x5a).collect();
        bech32::encode::<Bech32>(Hrp::parse(hrp).unwrap(), &bytes)
            .unwrap()
            .to_uppercase()
    }

    fn invalid_key_message(input: &str) -> String {
        match phrase_from_key(input) {
            Err(e @ RecoveryError::InvalidKey(_)) => e.to_string(),
            other => panic!("{input} must be refused as an invalid key, got {other:?}"),
        }
    }

    #[test]
    fn phrase_from_key_rejects_recipient() {
        let (_, _, pubkey) = generate().unwrap();
        let msg = invalid_key_message(&pubkey);
        assert!(msg.contains("only for age X25519 secret keys"), "{msg}");
    }

    #[test]
    fn phrase_from_key_rejects_unknown_prefix() {
        invalid_key_message(&bech32_key("not-an-age-key-", 32));
        invalid_key_message(&bech32_key("age-secret-key-x-", 32));
    }

    #[test]
    fn phrase_from_key_rejects_wrong_length_secret_keys() {
        // BIP39 accepts 16 to 32 bytes of entropy; age accepts only 32.
        for len in [16, 31] {
            invalid_key_message(&bech32_key("age-secret-key-", len));
            invalid_key_message(&bech32_key("age-secret-key-", len).to_lowercase());
        }
    }

    #[test]
    fn phrase_from_key_gives_marked_phrase_for_post_quantum_keys_in_any_case() {
        let upper = bech32_key("age-secret-key-pq-", 32);
        for key in [upper.clone(), upper.to_lowercase(), format!("  {upper}\n")] {
            let phrase = phrase_from_key(&key).unwrap();
            assert!(phrase.starts_with("pq "), "{key}");
            assert_eq!(*recover_any(&phrase).unwrap(), upper);
        }
    }

    #[test]
    fn phrase_from_key_lowercase_legacy_key_matches_uppercase() {
        let (phrase, key, _) = generate().unwrap();
        let from_lower = phrase_from_key(&key.to_lowercase()).unwrap();
        assert_eq!(from_lower, phrase);
        assert_eq!(phrase_from_key(&key).unwrap(), phrase);
    }

    #[test]
    fn recover_rejects_valid_12_word_phrase() {
        let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        bip39::Mnemonic::parse_in_normalized(bip39::Language::English, twelve).unwrap();
        let err = recover(twelve).unwrap_err().to_string();
        assert!(err.contains("24 words, not 12"), "{err}");
    }
}
