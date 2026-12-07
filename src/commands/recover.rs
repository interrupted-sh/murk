// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use age::secrecy::ExposeSecret;
use colored::Colorize;
use murk_cli::{MurkIdentity, recovery, vault};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use zeroize::Zeroizing;

/// Most bytes `murk restore` reads from piped stdin: far above a 24-word
/// phrase (at most 215 bytes) with its newline and generous padding.
const RESTORE_INPUT_LIMIT: usize = 4096;

/// Whether the just-restored identity is a recipient of the given vault JSON.
/// `Some(true)` = recipient, `Some(false)` = not a recipient, `None` = can't
/// tell (unparseable vault, or a key with no comparable pubkey). Drives only a
/// best-effort sanity warning — never gates the restore.
pub(crate) fn restored_key_is_recipient(secret_key: &str, vault_contents: &str) -> Option<bool> {
    if let Ok(seed) = murk_cli::pq::MemberSeed::from_identity_str(secret_key) {
        let vault = murk_cli::vault4::format::parse(vault_contents.as_bytes()).ok()?;
        let pubkey = seed.recipient().to_string();
        return Some(vault.body.recipients.contains(&pubkey));
    }
    let vault = vault::parse(vault_contents).ok()?;
    let identity = murk_cli::crypto::parse_identity(secret_key).ok()?;
    let pubkey = identity.pubkey_string().ok()?;
    Some(
        vault
            .recipients
            .iter()
            .any(|pk| murk_cli::same_recipient(pk, &pubkey)),
    )
}

pub(crate) fn cmd_restore(vault: &str) {
    let phrase = if io::stdin().is_terminal() {
        eprint!("Enter 24-word recovery phrase: ");
        io::stderr().flush().ok();
        let password = Zeroizing::new(rpassword::read_password().unwrap_or_else(|e| {
            eprintln!();
            die(&format_args!("reading input: {e}"), 1);
        }));
        eprintln!();
        password
    } else {
        // Read at most `RESTORE_INPUT_LIMIT` bytes into a buffer that already
        // holds that many, so the read never reallocates and leaves an
        // unwiped copy behind. Bytes, not `read_line`: the limit can split a
        // UTF-8 character, which must still read as too long.
        let mut line = Zeroizing::new(Vec::with_capacity(RESTORE_INPUT_LIMIT));
        let read = io::stdin()
            .lock()
            .take(RESTORE_INPUT_LIMIT as u64)
            .read_until(b'\n', &mut line)
            .unwrap_or(0);
        if read == RESTORE_INPUT_LIMIT && line.last() != Some(&b'\n') {
            drop(line);
            die(&"recovery phrase input is too long", 1);
        }
        // Unreadable or non-UTF-8 input reads as empty, as before.
        let text = std::str::from_utf8(&line[..read]).unwrap_or_default();
        Zeroizing::new(text.trim().to_string())
    };

    if phrase.is_empty() {
        die(&"recovery phrase is required", 1);
    }

    // `die` exits without running destructors, so wipe the phrase first. A
    // phrase marked `pq` restores a post-quantum key, any other a legacy one.
    let key = recovery::recover_any(&phrase);
    drop(phrase);
    let key = try_or_die(key);

    // A *different* valid 24-word phrase also decodes to a valid key — just not
    // yours. If a vault is reachable here and the restored identity isn't one
    // of its recipients, that's a strong hint the phrase was wrong. Best-effort:
    // it never fails the restore, and the key still prints.
    let vault_path = murk_cli::resolve_vault_path(vault);
    // Read through the capped, link-refusing opener: a huge or special file
    // at the vault path must not stall or exhaust a restore.
    if let Ok(contents) = murk_cli::vault4::read_file(std::path::Path::new(&vault_path))
        .map_err(|_| ())
        .and_then(|b| String::from_utf8(b).map_err(|_| ()))
        && restored_key_is_recipient(key.as_str(), &contents) == Some(false)
    {
        eprintln!(
            "{} restored identity is not a recipient of {vault_path}. If you're recovering an existing key, double-check the phrase (a different valid phrase yields a different but working key)",
            "warn".yellow().bold(),
        );
    }

    println!("{}", key.as_str());
}

pub(crate) fn cmd_recover() {
    let secret_key = resolve_key();

    // SSH keys and plugin identities don't have BIP39 recovery phrases.
    // `die` exits without running destructors, so the key and identity are
    // dropped (and wiped) before any exit.
    let phrase = match murk_cli::crypto::parse_identity(secret_key.expose_secret()) {
        // A post-quantum key gets its `pq` phrase.
        Err(_)
            if murk_cli::pq::MemberSeed::from_identity_str(secret_key.expose_secret()).is_ok() =>
        {
            recovery::phrase_from_key(secret_key.expose_secret()).map_err(|e| e.to_string())
        }
        Err(e) => Err(e.to_string()),
        Ok(MurkIdentity::Ssh { .. }) => Err(
            "recovery phrases are for age keys only. SSH keys are managed by your SSH agent — back up ~/.ssh instead".into(),
        ),
        Ok(MurkIdentity::Plugin { .. }) => Err(
            "plugin identities (YubiKey, Secure Enclave, FIDO2) do not have recovery phrases. BIP39 words encode the raw 32 key bytes, but hardware-backed keys never leave the device — there are no bytes to encode. Recovery means enrolling a backup hardware device at setup and adding its pubkey as a recipient with `murk circle authorize`".into(),
        ),
        Ok(MurkIdentity::Age(_)) => {
            recovery::phrase_from_key(secret_key.expose_secret()).map_err(|e| e.to_string())
        }
    };
    let pq = secret_key
        .expose_secret()
        .trim()
        .starts_with("AGE-SECRET-KEY-PQ-1");
    drop(secret_key);

    println!("{}", try_or_die(phrase).as_str());
    if pq {
        eprintln!(
            "{} never put `pq` in front of an old recovery phrase: that makes a post-quantum key from a legacy key's bytes, which a quantum computer can recover. Generate a new post-quantum key instead",
            "warn".yellow().bold()
        );
    }
}

#[cfg(test)]
mod restore_check {
    use super::restored_key_is_recipient;

    fn vault_json(recipients: &[&str]) -> String {
        let recips = recipients
            .iter()
            .map(|r| format!("\"{r}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"version":"2.0","created":"2026-01-01T00:00:00Z","vault_name":".murk","recipients":[{recips}],"schema":{{}},"secrets":{{}},"meta":""}}"#
        )
    }

    #[test]
    fn recipient_membership_detected() {
        let (_mnemonic, secret, pubkey) = murk_cli::recovery::generate().unwrap();

        // Restored identity IS a recipient — no warning.
        assert_eq!(
            restored_key_is_recipient(&secret, &vault_json(&[pubkey.as_str()])),
            Some(true)
        );
        // Valid-but-wrong phrase case: derived identity is absent from recipients.
        let (_, _, other) = murk_cli::recovery::generate().unwrap();
        assert_eq!(
            restored_key_is_recipient(&secret, &vault_json(&[other.as_str()])),
            Some(false)
        );
        // Unparseable vault must not raise a false alarm.
        assert_eq!(restored_key_is_recipient(&secret, "{ not json"), None);
    }
}
