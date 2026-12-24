// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use colored::Colorize;
use murk_cli::types;
use std::path::Path;

/// `murk verify --signature-only`: check the vault's signature against
/// `MURK_TRUSTED_SIGNERS` alone. Resolves no key and decrypts nothing, so a
/// pull-request check needs no secret. The signature covers every parsed field
/// except itself (not the file's bytes), so a text merge of two signed vaults
/// fails it.
pub(crate) fn cmd_verify_signature_only(vault_path: &str) {
    let merge_hint = "run `murk setup-merge-driver` once, then merge the base branch locally (`git merge origin/<base>`) and push the merge";
    let vault = match murk_cli::vault::read(Path::new(vault_path)) {
        Ok(vault) => vault,
        Err(e @ murk_cli::vault::VaultError::Parse(_)) => die(
            &format!(
                "{e}\na merge without the murk merge driver can make this file (a union merge, or a conflict resolved by hand)\n{merge_hint}"
            ),
            1,
        ),
        Err(e) => die(&e, 1),
    };
    let signers = match murk_cli::trust::env_trusted_signers() {
        Ok(Some(signers)) => signers,
        Ok(None) => die(
            &"MURK_TRUSTED_SIGNERS is not set, so `murk verify --signature-only` has no signer to accept\nset it to the trusted signer entries (each signer runs `murk trust --print-key` to print theirs)",
            1,
        ),
        Err(e) => die(&e, 1),
    };
    // Vaults from before format 3 keep their (view 1) signature inside the
    // encrypted meta: without a key there is nothing to check.
    if vault.sig.is_none() && !vault.version.starts_with("3.") {
        die(
            &format!(
                "vault {vault_path} is in format {}, which keeps its signature inside the encrypted meta, so a check without a key cannot verify it\nrun `murk verify` with a key, or save the vault once with a current murk to upgrade it to format 3",
                vault.version
            ),
            1,
        );
    }
    match murk_cli::trust::verify_anchored(&vault, &signers) {
        Ok(signer) => eprintln!(
            "{} signature verified by trusted signer {}",
            "ok".green().bold(),
            murk_cli::truncate_pubkey(&signer).dimmed()
        ),
        Err(murk_cli::trust::Refusal::Unsigned) => die(
            &format!(
                "vault {vault_path} is unsigned, so nothing shows who wrote it\na recipient with an age or ssh-ed25519 key can review it and sign it with `murk trust`"
            ),
            1,
        ),
        Err(murk_cli::trust::Refusal::UntrustedSigner { signer }) => die(
            &format!(
                "vault {vault_path} is signed by {}, which is not in MURK_TRUSTED_SIGNERS\nif this signer is a teammate, add their entry (they run `murk trust --print-key` to print it)",
                murk_cli::truncate_pubkey(&signer)
            ),
            1,
        ),
        // `SignerKeyChanged`: the signature does not verify under the
        // trusted key for its signer.
        Err(_) => die(
            &format!(
                "vault {vault_path} signature does not verify — the file changed after it was signed\na merge without the murk merge driver can make this file (GitHub's conflict editor, `git merge -X ours` or `-X theirs`)\n{merge_hint}\nif the signer's entry in MURK_TRUSTED_SIGNERS has a different verifying key, correct the entry"
            ),
            1,
        ),
    }
}

pub(crate) fn cmd_verify(vault_path: &str) {
    // Decrypt and check integrity — a MAC or signature failure short-circuits
    // with the hard error. Trust is reported as a finding rather than refused,
    // so `verify` explains why other commands would refuse the vault.
    let inspected = try_or_die(murk_cli::inspect_vault(vault_path));
    let vault = &inspected.vault;
    let murk = &inspected.murk;

    let mut findings: Vec<Finding> = Vec::new();

    if murk.legacy_mac {
        findings.push(Finding {
            category: "mac",
            message: "vault uses legacy unkeyed MAC".into(),
            fix: Some("run any write command (e.g. `murk describe`) to upgrade to BLAKE3".into()),
        });
    }

    // Header text that new writes would refuse (CR/LF, other control,
    // bidi or zero-width characters): older or hand-edited vaults can hold
    // it. Output escapes it, but it is still a sign of spoofing or tampering.
    for field in murk_cli::unsafe_text_fields(vault, &murk.recipients) {
        findings.push(Finding {
            category: "text",
            message: format!("{field} contains control, invisible or text-direction characters"),
            fix: Some(
                "rewrite it (`murk describe` for schema text); murk shows it escaped meanwhile"
                    .into(),
            ),
        });
    }

    // Signature and trust — the content-integrity anchor. A valid signature by
    // a signer this machine trusts is authenticated authorship; anything else
    // is a finding, with the same explanation the loader refuses with.
    match &inspected.assessment.verdict {
        murk_cli::trust::Verdict::Trusted => {
            if let types::SignatureState::Signed { signer, .. } = &murk.signature {
                eprintln!(
                    "{} signature  signed by trusted signer {}",
                    "ok".green().bold(),
                    murk_cli::trust::label(&murk.recipients, signer).dimmed()
                );
            }
        }
        murk_cli::trust::Verdict::UnsignedAllowed => {
            findings.push(Finding {
                category: "signature",
                message: "vault is unsigned — content integrity relies on signed git commits".into(),
                fix: Some(
                    "have a recipient with an age or ssh-ed25519 key review it and run `murk trust`; ssh-rsa and hardware/plugin keys cannot sign".into(),
                ),
            });
        }
        murk_cli::trust::Verdict::Refused(_) => {
            let msg = inspected.refusal_message(vault_path).unwrap_or_default();
            let mut lines = msg.lines();
            findings.push(Finding {
                category: "trust",
                message: lines.next().unwrap_or_default().to_string(),
                fix: Some(lines.collect::<Vec<_>>().join("; ")).filter(|s| !s.is_empty()),
            });
        }
    }
    // Another tracked vault file with the same vault id, while this machine
    // trusts the vault at this path: a load warns. A refusal is the trust
    // finding above.
    findings.extend(shared_identity_findings(
        vault_path,
        &murk_cli::trust::SharedIdentity {
            warned: inspected.assessment.shared_with.clone(),
            ..Default::default()
        },
    ));
    // The value for MURK_EXPECTED_VAULT, for a vault this key loads. It goes
    // to standard output alone, so a CI step can capture it.
    if !matches!(
        inspected.assessment.verdict,
        murk_cli::trust::Verdict::Refused(_)
    ) && !vault.vault_id.is_empty()
    {
        eprintln!(
            "{} expected vault  the value for {} is:",
            "ok".green().bold(),
            murk_cli::trust::EXPECTED_VAULT_VAR
        );
        println!("{}:{}", vault.vault_id, vault.generation);
    }

    // MURK_NO_SIGNER_PIN stops pin writes only: say whether the checks above
    // ran against an existing pin, and that this run leaves it as it was.
    if murk_cli::pins::pin_writes_off() {
        if inspected.assessment.pin.is_some() {
            eprintln!(
                "{} pin  checked against this machine's trust pin. MURK_NO_SIGNER_PIN is set, so murk does not update the pin",
                "ok".green().bold(),
            );
        } else {
            eprintln!(
                "{} pin  this machine has no trust pin for this vault. MURK_NO_SIGNER_PIN is set, so murk does not write one, and rollback and stripped-signature checks are off",
                "warn".yellow().bold(),
            );
        }
    }

    // Git anchor — is the vault's latest commit signed, and by someone this
    // vault trusts? The vault signature covers content; a signed commit covers
    // who landed it. A signature by a key the vault does not trust is no
    // anchor: git accepts any key it is told about. Only surfaced when there
    // is a git history to check.
    let trusted_ssh = inspected.assessment.trusted_ssh_signers(&murk.grants);
    match murk_cli::last_commit_signature(vault_path, &trusted_ssh) {
        Some(murk_cli::CommitSignature::Verified(signer)) => {
            // git checked the signature; whose key it is, is for the vault to say.
            let id = signer.id();
            let trusted = id.and_then(|id| Some((id, key_with_fingerprint(&trusted_ssh, id)?)));
            if let Some((id, key)) = trusted {
                eprintln!(
                    "{} commit  last .murk commit signed by {} with key {id}, a trusted signer of this vault",
                    "ok".green().bold(),
                    murk_cli::trust::label(&murk.recipients, key).dimmed(),
                );
            } else {
                let by = id.map_or_else(|| "an unidentified key".into(), |id| format!("key {id}"));
                let recipient = id
                    .and_then(|id| key_with_fingerprint(&vault.recipients, id))
                    .map(|r| {
                        format!(
                            ", recipient {}",
                            murk_cli::trust::label(&murk.recipients, r)
                        )
                    })
                    .unwrap_or_default();
                findings.push(Finding {
                    category: "commit",
                    message: format!(
                        "last .murk commit is signed by {by}{recipient}, which is not a trusted signer of this vault"
                    ),
                    fix: Some(if trusted_ssh.is_empty() {
                        "no signer this machine trusts for this vault has an ssh-ed25519 key, the only kind murk matches a commit's signer to; sign vault commits with a trusted signer's ssh key once one does".into()
                    } else {
                        "sign vault commits with the ssh-ed25519 key of a trusted signer (`git config gpg.format ssh`, `git config user.signingkey`); murk checks the commit's key against the vault's signers, not git's own list".into()
                    }),
                });
            }
        }
        Some(murk_cli::CommitSignature::Unverified { status, signer }) => {
            let key = signer
                .id()
                .map(|id| format!(" (key {id})"))
                .unwrap_or_default();
            let message = match status {
                'X' => format!("the signature on the last .murk commit has expired{key}"),
                'Y' => format!("the last .murk commit is signed with an expired key{key}"),
                _ => format!("git could not check the signature on the last .murk commit{key}"),
            };
            findings.push(Finding {
                category: "commit",
                message,
                fix: Some(format!(
                    "inspect `git log --show-signature -1 -- {vault_path}` to see why git does not vouch for it"
                )),
            });
        }
        Some(murk_cli::CommitSignature::Bad) => {
            findings.push(Finding {
                category: "commit",
                message: "last .murk commit has a bad signature".into(),
                fix: Some(
                    "inspect `git log --show-signature -- .murk` — history may be tampered".into(),
                ),
            });
        }
        Some(murk_cli::CommitSignature::Unsigned) => {
            findings.push(Finding {
                category: "commit",
                message: "last .murk commit is unsigned".into(),
                fix: Some(
                    "enable commit signing and protect the branch so vault history is attributable"
                        .into(),
                ),
            });
        }
        Some(murk_cli::CommitSignature::RepoConfigured) => {
            findings.push(Finding {
                category: "commit",
                message: "last .murk commit signature not checked: the repository's own git config sets gpg.* (it could run a program or vouch for its own signer)".into(),
                fix: Some(
                    "move signature-verification settings to your global git config (`git config --global`) and remove them from .git/config".into(),
                ),
            });
        }
        None => {}
    }

    findings.extend(writable_vault(vault_path));

    // After the .env kill, every valid key source is safe. Re-resolve
    // explicitly so verify can surface where the key came from — transparency
    // about key provenance is the point.
    match murk_cli::resolve_key_with_source(vault_path) {
        Ok((_, source)) => {
            eprintln!(
                "{} key  {}",
                "ok".green().bold(),
                source.describe().dimmed()
            );
        }
        Err(msg) => {
            findings.push(Finding {
                category: "key",
                message: format!("cannot resolve a key: {msg}"),
                fix: None,
            });
        }
    }

    let rsa_recipients: Vec<&String> = vault
        .recipients
        .iter()
        .filter(|r| r.starts_with("ssh-rsa "))
        .collect();
    if !rsa_recipients.is_empty() {
        findings.push(Finding {
            category: "recipients",
            message: format!(
                "{} ssh-rsa recipient{} present",
                rsa_recipients.len(),
                if rsa_recipients.len() == 1 { "" } else { "s" }
            ),
            fix: Some(
                "rotate to ed25519 keys and `murk circle revoke` the old ssh-rsa recipients".into(),
            ),
        });
    }

    // Post-quantum exposure, per access path, from the stanza tags each
    // stored ciphertext's age header carries. Information only: a vault has
    // no post-quantum option yet, so it is not a finding and does not change
    // the exit code.
    post_quantum_notes(&murk_cli::quantum::vault_exposure(vault));

    for entries in murk_cli::duplicate_recipients(vault) {
        findings.push(Finding {
            category: "recipients",
            message: format!(
                "{} is listed {} times as a recipient",
                murk_cli::truncate_pubkey(entries[0]),
                entries.len()
            ),
            fix: Some(format!(
                "written by murk 0.13 or older; the next save lists it once. To remove the key, `murk circle revoke \"{}\"` removes every copy",
                murk_cli::canonical_recipient(entries[0])
            )),
        });
    }

    for pk in &vault.recipients {
        if let Some(why) = murk_cli::crypto::parse_recipient(pk)
            .ok()
            .and_then(|r| r.weakness())
        {
            findings.push(Finding {
                category: "recipients",
                message: format!(
                    "unsafe recipient {}: {why} — every save refuses until it is removed",
                    murk_cli::truncate_pubkey(pk)
                ),
                fix: Some(format!("`murk circle revoke \"{pk}\"`")),
            });
        }
    }

    if findings.is_empty() {
        eprintln!("{} vault integrity verified", "ok".green().bold());
        eprintln!("{} no safety issues found", "ok".green().bold());
        return;
    }

    eprintln!("{} vault integrity verified", "ok".green().bold());
    report_findings(&findings, "vault");
}

/// The finding when the vault file at `vault_path` is group or world
/// writable. The vault file itself is public-by-design, so we don't care about
/// read perms. We do care about *write* perms: a group-writable vault is an
/// easy way for a local attacker to tamper with ciphertext. Unix only.
pub(crate) fn writable_vault(vault_path: &str) -> Option<Finding> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(vault_path).ok()?.mode() & 0o777;
        (mode & 0o022 != 0).then(|| Finding {
            category: "perms",
            message: format!("vault file is group/world writable (mode {mode:o})"),
            fix: Some(format!("chmod 644 {vault_path}")),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = vault_path;
        None
    }
}

/// The ssh-ed25519 key among `keys` whose `ssh-keygen -l` fingerprint is
/// `fingerprint`, the form git reports a commit's ssh signer in.
fn key_with_fingerprint<'a>(
    keys: impl IntoIterator<Item = &'a String>,
    fingerprint: &str,
) -> Option<&'a String> {
    keys.into_iter().find(|key| {
        murk_cli::signing::ssh_ed25519_fingerprint(key).is_some_and(|fp| fp == fingerprint)
    })
}

/// The `verify` lines for post-quantum exposure: one per access path that
/// holds ciphertexts, then a link to the docs when any path is exposed.
pub(crate) fn post_quantum_notes(exposure: &murk_cli::quantum::VaultExposure) {
    for (path, p) in exposure.paths() {
        if p.total == 0 {
            continue;
        }
        if p.exposed == 0 {
            eprintln!("{} post-quantum  {path}: post-quantum", "ok".green().bold());
            continue;
        }
        let count = if path == "everyone" && p.exposed == p.total {
            String::new()
        } else {
            format!("{} of {} ", p.exposed, p.total)
        };
        eprintln!(
            "{} post-quantum  {path}: {count}not post-quantum ({})",
            "note".blue().bold(),
            p.tag_summary().join(", ")
        );
    }
    if exposure.any_exposed() {
        eprintln!("      {}", murk_cli::quantum::DOCS_URL.dimmed());
    }
}

/// `["X25519", "SSH", "plugin"]` as `X25519, SSH and plugin`.
fn join_and(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The one-line post-quantum note that `doctor` prints: the kinds of key the
/// vault's stored ciphertexts are encrypted to, when any of them is not
/// post-quantum. Read from the ciphertext headers, so it needs no key. It is
/// information, not a finding: it never changes the exit code.
pub(crate) fn note_post_quantum(exposure: &murk_cli::quantum::VaultExposure) {
    if !exposure.any_exposed() {
        return;
    }
    eprintln!(
        "{} post-quantum  this vault uses {} keys, which are not post-quantum. See {}",
        "note".blue().bold(),
        join_and(&exposure.exposed_key_kinds()),
        murk_cli::quantum::DOCS_URL.dimmed()
    );
}

pub(crate) fn cmd_doctor(vault_path: &str) {
    let mut findings = repo_findings(vault_path);

    // ── Rotation / expiry drift ──
    // Read-only over the plaintext schema (no decryption). Skipped silently when
    // there's no readable vault — doctor still reports the repo-hygiene findings.
    // With no key nothing checks that schema, so say so: a stripped expiry or
    // revoke marker would otherwise read as a clean bill of health.
    // Group membership is in the encrypted meta, so orphaned groups need a key.
    // A vault that does not load is left to `murk verify`: doctor reports hygiene.
    let orphaned = if key_resolves(vault_path)
        && let Ok((vault, murk, _identity)) = murk_cli::load_vault(vault_path)
    {
        murk_cli::orphaned_groups(&vault, &murk)
    } else {
        Vec::new()
    };
    if let Ok((vault, _raw)) = murk_cli::vault::read_with_raw(Path::new(vault_path)) {
        warn_if_keyless(vault_path);
        let issues = murk_cli::rotation_health(&vault, murk_cli::time::UtcTime::now());
        for issue in rotatable_issues(&vault, &orphaned, issues) {
            findings.push(rotation_finding(&issue, None));
        }
        let pin = murk_cli::pins::read(vault_path).ok().flatten();
        let shared = murk_cli::trust::shared_identity(
            vault_path,
            &murk_cli::trust::header_vault_id(&vault),
            pin.as_ref(),
            None,
        );
        findings.extend(shared_identity_findings(vault_path, &shared));
        note_post_quantum(&murk_cli::quantum::vault_exposure(&vault));
    }

    // ── Orphaned groups ──
    for group in &orphaned {
        findings.extend(orphan_findings(group));
    }

    finish_doctor(&findings);
}

/// Print `doctor`'s result and exit 1 on any finding.
pub(crate) fn finish_doctor(findings: &[Finding]) {
    if findings.is_empty() {
        eprintln!("{} repo hygiene looks clean", "ok".green().bold());
        return;
    }
    report_findings(findings, "repo");
}

/// `doctor`'s repo-level hygiene findings, which do not read the vault:
/// env files, key files sitting next to the vault, obvious
/// commit-would-be-bad state.
pub(crate) fn repo_findings(vault_path: &str) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();

    let cwd = std::env::current_dir().unwrap_or_else(|e| die(&e, 1));

    // ── .env contains an inline MURK_KEY ──
    // After the .env kill this is dead config AND a historical footgun.
    // Previously-committed .env files with inline keys are still out there.
    let env_path = cwd.join(".env");
    if env_path.exists()
        && let Ok(contents) = std::fs::read_to_string(&env_path)
    {
        let has_inline = contents.lines().any(|l| {
            let t = l.trim_start();
            (t.starts_with("MURK_KEY=") || t.starts_with("export MURK_KEY="))
                && !t.starts_with("MURK_KEY_FILE=")
                && !t.starts_with("export MURK_KEY_FILE=")
        });
        if has_inline {
            findings.push(Finding {
                category: "dotenv",
                message: "inline MURK_KEY in .env (dead config, risk of commit)".into(),
                fix: Some("remove the MURK_KEY= line and re-run `murk init`".into()),
            });
        }
    }

    // ── .env is not in .gitignore ──
    // Soft guardrail: an untracked .env is fine for local dev, but a .env
    // that isn't excluded from git has probably slipped into a commit
    // somewhere. Ask git directly via `check-ignore` so we respect nested
    // .gitignore files, global excludes, and negated rules.
    if env_path.exists()
        && cwd.join(".git").exists()
        && let Ok(output) = murk_cli::git_command()
            .args(["check-ignore", "--quiet", ".env"])
            .current_dir(&cwd)
            .status()
        && !output.success()
    {
        findings.push(Finding {
            category: "gitignore",
            message: ".env is not excluded from git".into(),
            fix: Some("add `.env` to .gitignore so it cannot be committed".into()),
        });
    }

    // ── Key file is inside the working tree / readable by others ──
    // `murk init` puts the key file under ~/.config/murk/keys by default,
    // which is outside any repo. But MURK_KEY_FILE can be set to anywhere,
    // and a user who put it next to the vault has just opted in to
    // committing their private key. Fail loudly. Locate the key without
    // reading it: a key file murk refuses to load (loose permissions) is
    // exactly the one these checks must still see.
    // Both key variables set is a resolution error (no key loads), so it is a
    // finding of its own. Its message is a summary line followed by hint
    // lines, the last of which is the fix.
    let located = match murk_cli::locate_key(vault_path) {
        Ok(source) => source,
        Err(msg) => {
            let mut lines = msg.lines();
            findings.push(Finding {
                category: "key",
                message: lines.next().unwrap_or_default().to_string(),
                fix: lines.last().map(str::to_string),
            });
            None
        }
    };
    if let Some(murk_cli::KeySource::EnvFile(path) | murk_cli::KeySource::Auto(path)) = located {
        if let Ok(abs) = std::fs::canonicalize(&path)
            && let Ok(repo) = std::fs::canonicalize(&cwd)
            && abs.starts_with(&repo)
        {
            findings.push(Finding {
                category: "keyfile",
                message: format!("key file {} is inside the working tree", abs.display()),
                fix: Some(
                    "move it out of the repo (e.g. ~/.config/murk/keys/) and update MURK_KEY_FILE"
                        .into(),
                ),
            });
        }
        if let Some(mode) = murk_cli::secret_file_loose_mode(&path) {
            findings.push(Finding {
                category: "perms",
                message: format!(
                    "key file {} is readable by others (mode {mode:o})",
                    path.display()
                ),
                fix: Some(format!("chmod 600 {}", path.display())),
            });
        }
    }
    findings
}

/// Findings for other paths that share the vault id of the vault at
/// `vault_path` (see `murk_cli::trust::shared_identity`): other tracked
/// vault files in this checkout, and other paths' pins on this machine.
fn shared_identity_findings(
    vault_path: &str,
    shared: &murk_cli::trust::SharedIdentity,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some(by) = &shared.retired_by {
        findings.push(Finding {
            category: "identity",
            message: format!(
                "{vault_path} has the same vault id as {by}, and this machine trusts that vault at {by} only, so murk refuses {vault_path}"
            ),
            fix: Some(format!(
                "use {by}, or review both files and run `murk trust --vault {vault_path} --shares-identity-with {by}`"
            )),
        });
    }
    for other in shared
        .refused
        .iter()
        .filter(|o| shared.retired_by.as_ref() != Some(o))
    {
        findings.push(Finding {
            category: "identity",
            message: format!(
                "{other} has the same vault id as {vault_path}, so murk refuses {vault_path} on this machine"
            ),
            fix: Some(format!(
                "remove the other file, or review both files and run `murk trust --vault {vault_path} --shares-identity-with {other}`"
            )),
        });
    }
    for other in &shared.warned {
        findings.push(Finding {
            category: "identity",
            message: format!(
                "{other} has the same vault id as {vault_path}. This machine trusts this vault at {vault_path} only"
            ),
            fix: Some(format!("remove {other} if it is a copy")),
        });
    }
    findings
}
