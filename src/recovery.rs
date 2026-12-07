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

/// The Bech32 human-readable prefix for age post-quantum secret keys.
const PQ_IDENTITY_HRP: Hrp = Hrp::parse_unchecked("age-secret-key-pq-");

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
    let entropy = Zeroizing::new([0u8; 32].map(|_| rand::random::<u8>()));
    let mnemonic = bip39::Mnemonic::from_entropy(&*entropy)
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;

    let secret_key = bytes_to_age_key(&*entropy)?;

    let identity = crate::crypto::parse_identity(&secret_key)
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;
    let pubkey = identity
        .pubkey_string()
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;

    Ok((Zeroizing::new(mnemonic.to_string()), secret_key, pubkey))
}

/// Re-derive the BIP39 24-word mnemonic from an existing MURK_KEY.
/// Decodes the Bech32 key back to raw bytes, then encodes as a mnemonic.
/// A post-quantum key (`AGE-SECRET-KEY-PQ-1…`) gives the marked phrase
/// (see [`recover_any`]). Both kinds are read in any letter case, as murk
/// reads MURK_KEY; any other Bech32 string (a recipient, for example) is an
/// error.
///
/// Plugin identities (`AGE-PLUGIN-*`) have no recovery phrase because BIP39
/// words encode the raw 32 key bytes and hardware-backed keys never leave
/// the device. Back up a second hardware device as a vault recipient instead.
pub fn phrase_from_key(secret_key: &str) -> Result<Zeroizing<String>, RecoveryError> {
    let trimmed = secret_key.trim();
    if trimmed.to_ascii_uppercase().contains("AGE-PLUGIN-") {
        return Err(RecoveryError::InvalidKey(
            "plugin identities (YubiKey, Secure Enclave, FIDO2) do not have recovery phrases. \
             BIP39 words encode the raw 32 key bytes, but hardware-backed keys never leave the \
             device — there are no bytes to encode. Recovery means enrolling a backup hardware \
             device at setup and adding its pubkey as a recipient with `murk circle authorize`"
                .into(),
        ));
    }

    // age keys are uppercase; bech32 decoding requires lowercase.
    let lowercase = Zeroizing::new(trimmed.to_lowercase());
    let (hrp, decoded) =
        bech32::decode(&lowercase).map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;
    // Only the prefix is used here; each branch takes its bytes from age.
    drop(Zeroizing::new(decoded));

    // A post-quantum key gets the marked phrase: its 24 words alone would
    // restore a legacy X25519 key. age parses only the uppercase spelling.
    if hrp == PQ_IDENTITY_HRP {
        let upper = Zeroizing::new(lowercase.to_ascii_uppercase());
        let seed = crate::pq::MemberSeed::from_identity_str(&upper)
            .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;
        return pq_phrase(&seed);
    }
    if hrp != AGE_SECRET_KEY_HRP {
        return Err(RecoveryError::InvalidKey(format!(
            "not an age secret key (prefix `{}`)",
            hrp.as_str()
        )));
    }

    // Take the bytes only from a key age's X25519 parser accepts: it requires
    // exactly 32 bytes, where BIP39 would also encode 16 to 28.
    let upper = Zeroizing::new(lowercase.to_ascii_uppercase());
    let identity = upper
        .parse::<age::x25519::Identity>()
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;
    let key_bytes = crate::crypto::age_secret_bytes(&identity)
        .ok_or_else(|| RecoveryError::InvalidKey("unreadable age secret key".into()))?;
    let mnemonic = bip39::Mnemonic::from_entropy(key_bytes.as_slice())
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;
    Ok(Zeroizing::new(mnemonic.to_string()))
}

/// Recover an age secret key from a BIP39 24-word mnemonic phrase.
/// Returns the same MURK_KEY that was originally generated.
///
/// Legacy X25519 keys only: a phrase with the [`PQ_MARKER`] fails here, as
/// it always has. [`recover_any`] reads both kinds.
pub fn recover(phrase: &str) -> Result<Zeroizing<String>, RecoveryError> {
    let mnemonic = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, phrase)
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;

    let entropy = Zeroizing::new(mnemonic.to_entropy());
    bytes_to_age_key(&entropy)
}

/// The word that marks a post-quantum recovery phrase. It is not a BIP39
/// English word (those have at least three letters), so no legacy phrase
/// starts with it.
pub const PQ_MARKER: &str = "pq";

/// The post-quantum recovery phrase of a member seed: [`PQ_MARKER`] and the
/// 24 BIP39 words of its 32 bytes.
pub fn pq_phrase(seed: &crate::pq::MemberSeed) -> Result<Zeroizing<String>, RecoveryError> {
    let mnemonic = bip39::Mnemonic::from_entropy(seed.as_bytes())
        .map_err(|e| RecoveryError::Bip39(e.to_string()))?;
    let words = Zeroizing::new(mnemonic.to_string());
    Ok(Zeroizing::new(format!("{PQ_MARKER} {}", words.as_str())))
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
    let entropy = Zeroizing::new(mnemonic.to_entropy());
    let bytes = <[u8; crate::pq::SEED_LEN]>::try_from(entropy.as_slice())
        .map_err(|_| RecoveryError::InvalidKey("post-quantum seed is not 32 bytes".into()))?;
    Ok(crate::pq::MemberSeed::from_bytes(bytes).identity_string())
}

/// Bech32-encode raw key bytes as an AGE-SECRET-KEY-1... string.
/// This matches exactly how the age crate encodes keys internally.
fn bytes_to_age_key(key_bytes: &[u8]) -> Result<Zeroizing<String>, RecoveryError> {
    let encoded = bech32::encode::<Bech32>(AGE_SECRET_KEY_HRP, key_bytes)
        .map_err(|e| RecoveryError::InvalidKey(e.to_string()))?;

    let key_str = Zeroizing::new(encoded.to_uppercase());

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
    fn lowercase_pq_key_gives_marked_phrase() {
        let seed = pq_seed();
        let key = seed.identity_string();
        let marked = pq_phrase(&seed).unwrap();
        let lower = key.to_ascii_lowercase();
        assert_eq!(*phrase_from_key(&lower).unwrap(), *marked);
        assert_eq!(*phrase_from_key(&format!("  {lower}\n")).unwrap(), *marked);
    }

    #[test]
    fn phrase_from_key_rejects_other_bech32() {
        // An age recipient decodes to 32 bytes too.
        let (_, _, pubkey) = generate().unwrap();
        assert!(phrase_from_key(&pubkey).is_err());
        let unknown = bech32::encode::<Bech32>(Hrp::parse_unchecked("foo"), &[7u8; 32]).unwrap();
        assert!(phrase_from_key(&unknown).is_err());
        assert!(phrase_from_key(&unknown.to_uppercase()).is_err());
    }

    #[test]
    fn phrase_from_key_rejects_short_legacy_payloads() {
        for len in [16, 31] {
            let key = bech32::encode::<Bech32>(AGE_SECRET_KEY_HRP, &vec![7u8; len]).unwrap();
            assert!(phrase_from_key(&key).is_err(), "{len} bytes");
            assert!(phrase_from_key(&key.to_uppercase()).is_err(), "{len} bytes");
        }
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
}
