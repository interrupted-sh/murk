// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The read commands on a post-quantum (format 4.0) vault: `ls`, `info`,
//! `circle`, `group ls`, `skeleton`, `policy show`, `rotate --list`,
//! `exec`, `scan`, `verify` and `doctor`, and the refusals of the commands
//! that do not work on one yet. The write commands (`import`, `edit`,
//! `rotate`, `generate`, `policy set` and `clear`) take a vault of either
//! kind through [`super::Session`].
//!
//! A command that only reads the header uses the strict reader with its
//! header checks ([`vault4::read`]), as 3.x reads the plaintext header.
//! Everything decrypted comes from the 4.0 keyed load ([`vault4::preflight`]
//! and [`vault4::open_checked`] or [`vault4::open_unrecorded`]): there is no
//! second reader.

use std::collections::BTreeMap;
use std::path::Path;

use age::secrecy::ExposeSecret;
use base64::Engine;
use colored::Colorize;
use murk_cli::pq::Fingerprint;
use murk_cli::types;
use murk_cli::vault4::{self, Member, Opened, Vault4};

use super::*;

fn fp_text(fp: &[u8; 32]) -> String {
    Fingerprint::from_bytes(*fp).to_string()
}

/// The vault at `vault_path` read by the strict reader, with its header
/// checks and its signature under its own `bindings`. No key, no trust
/// records: what 3.x calls a header read (SPEC.md, Header reads).
fn header(vault_path: &str) -> (Vault4, vault4::check::Header) {
    try_or_die(vault4::read(Path::new(vault_path)))
}

/// The 3.0 view of a 4.0 header alone: no secrets, no meta.
fn header_view(v: &Vault4) -> types::Vault {
    let b = &v.body;
    types::Vault {
        version: b.version.clone(),
        created: b.created.clone(),
        vault_name: b.vault_name.clone(),
        repo: b.repo.clone(),
        vault_id: b.vault_id.clone(),
        generation: b.generation,
        recipients: b.recipients.clone(),
        schema: b.schema.clone(),
        policy: b.policy.clone(),
        agents: BTreeMap::new(),
        secrets: BTreeMap::new(),
        meta: String::new(),
        sig: None,
    }
}

/// This machine's post-quantum key for `vault_path`, when one resolves and
/// is post-quantum.
fn key_member(vault_path: &str) -> Option<Member> {
    let key = murk_cli::resolve_key_for_vault(vault_path).ok()?;
    vault4::seed_from_key_text(key.expose_secret())
        .ok()
        .map(Member::new)
}

/// One read of the vault at `vault_path`: its bytes, read once through the
/// 4.0 opener, checked by the strict reader with the header checks and the
/// signature under the signer's own `bindings` entry. A command that
/// reports on the vault and loads it with a key works from this one
/// snapshot alone ([`try_open`]), so it never mixes two files.
struct Snapshot {
    bytes: Vec<u8>,
    file: Vault4,
    header: vault4::check::Header,
}

fn snapshot(vault_path: &str) -> Snapshot {
    let bytes = try_or_die(
        vault4::read_file(Path::new(vault_path)).map_err(|e| format!("{vault_path}: {e}")),
    );
    // Test hook: replace the file right after this read, as a checkout
    // between two reads would.
    #[cfg(feature = "test-hooks")]
    if let Some(with) = std::env::var_os("MURK_TEST_REPLACE_AFTER_READ") {
        std::fs::copy(with, vault_path).expect("test hook: replace the vault");
    }
    let file = try_or_die(vault4::format::parse(&bytes));
    let header = try_or_die(vault4::check::header(&file));
    Snapshot {
        bytes,
        file,
        header,
    }
}

/// The 4.0 keyed load of `snap`, judged and decrypted as any keyed load,
/// returning its refusal instead of exiting. It records nothing: a command
/// that records the load calls [`vault4::record_open`] itself.
fn try_open(vault_path: &str, snap: &Snapshot) -> Result<(Member, Opened), String> {
    if let Some(warning) = murk_cli::env_permission_warning() {
        eprintln!("{warning}");
    }
    let path = Path::new(vault_path);
    let pre = vault4::preflight_bytes(path, &snap.bytes)?;
    let key = murk_cli::resolve_key_for_vault(vault_path)?;
    let me = vault4::member_for(path, key.expose_secret())?;
    let opened = vault4::open_unrecorded(path, pre, &me)?;
    for w in &opened.warnings {
        eprintln!("{} {w}", "warn".yellow().bold());
    }
    Ok((me, opened))
}

/// For `info` and `circle`, which show names only a member can read: `snap`
/// opened by a member key that its header lists, recording nothing. Without
/// a key it prints the unverified-header warning; when the load refuses, it
/// says so and the command shows the header alone.
fn names_view(vault_path: &str, snap: &Snapshot) -> Option<(Member, Opened)> {
    let Some(me) = key_member(vault_path) else {
        if !key_resolves(vault_path) {
            warn_unverified();
        }
        return None;
    };
    if !snap.header.lists(&me.fp) {
        return None;
    }
    match try_open(vault_path, snap) {
        Ok(opened) => Some(opened),
        Err(e) => {
            eprintln!(
                "{} not loaded, so names are not shown: {}",
                "warn".yellow().bold(),
                e.lines().next().unwrap_or_default()
            );
            None
        }
    }
}

/// The display label of `fp`: the member's name (when the meta is open)
/// and the short recipient fingerprint.
fn label(o: Option<&Opened>, fp: &[u8; 32]) -> String {
    match o {
        Some(o) => vault4::members::label(o, fp),
        None => format!("recipient {}", Fingerprint::from_bytes(*fp).short()),
    }
}

/// The signer fingerprint of the `bindings` entry of `fp`, when it has one.
fn signer_of(v: &Vault4, fp: &[u8; 32]) -> Option<String> {
    let vk = v.body.bindings.get(&fp_text(fp))?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(vk).ok()?;
    Some(murk_cli::pq::signer_fingerprint(&bytes).to_string())
}

// ── header reads ──

pub(crate) fn ls(tags: &[String], json: bool, vault_path: &str) {
    let (v, _) = header(vault_path);
    warn_if_keyless(vault_path);
    let view = header_view(&v);
    let keys = murk_cli::list_keys(&view, tags);
    if json {
        println!("{}", serde_json::to_string_pretty(&keys).unwrap());
    } else {
        for key in keys {
            println!("{key}");
        }
    }
}

pub(crate) fn skeleton(output: Option<&str>, vault_path: &str) {
    let (v, _) = header(vault_path);
    warn_if_keyless(vault_path);
    super::grants::emit_skeleton(header_view(&v), output, vault_path);
}

pub(crate) fn policy_show(json: bool, vault_path: &str) {
    let (v, _) = header(vault_path);
    warn_if_keyless(vault_path);
    super::recipients::print_policy(v.body.policy.as_ref(), json);
}

/// `murk info`: the header, with names, private-value owners and this
/// key's own name when a member's key loads the vault, and the
/// post-quantum exposure of the stored files by stanza tag.
pub(crate) fn info(tags: &[String], json: bool, vault_path: &str) {
    let snap = snapshot(vault_path);
    let (raw, v, h) = (&snap.bytes, &snap.file, &snap.header);
    let key_source = murk_cli::resolve_key_with_source(vault_path)
        .ok()
        .map(|(_, s)| s);
    let me = key_member(vault_path);
    let loaded = names_view(vault_path, &snap);
    let o = loaded.as_ref().map(|(_, o)| o);
    let b = &v.body;
    let entries = b
        .schema
        .iter()
        .filter(|(_, e)| tags.is_empty() || e.tags.iter().any(|t| tags.contains(t)))
        .map(|(key, e)| murk_cli::InfoEntry {
            key: key.clone(),
            description: e.description.clone(),
            example: e.example.clone(),
            tags: e.tags.clone(),
            rotation_interval_days: e.rotation_interval_days,
            expires_at: e.expires_at.clone(),
            scoped_recipients: match o {
                Some(o) => b
                    .secrets
                    .get(key)
                    .map(|s| {
                        s.private
                            .keys()
                            .filter_map(|fp| fp.parse::<Fingerprint>().ok())
                            .map(|fp| label(Some(o), fp.as_bytes()))
                            .collect()
                    })
                    .unwrap_or_default(),
                None => Vec::new(),
            },
        })
        .collect();
    let info = murk_cli::VaultInfo {
        vault_name: b.vault_name.clone(),
        codename: murk_cli::vault_codename(raw),
        repo: b.repo.clone(),
        created: b.created.clone(),
        recipient_count: h.recipients.len(),
        recipient_names: o.map_or_else(Vec::new, |o| {
            h.recipients
                .iter()
                .map(|(_, fp)| label(Some(o), fp))
                .collect()
        }),
        self_name: o.zip(me.as_ref()).map(|(o, me)| label(Some(o), &me.fp)),
        self_pubkey: me.as_ref().map(|me| me.recipient.to_string()),
        entries,
    };
    super::info::render_info(&info, json, key_source.as_ref(), o.is_some());
    if !json {
        super::verify::post_quantum_notes(&murk_cli::quantum::vault4_exposure(v));
    }
}

/// `murk circle` with no subcommand. Without a member key that loads the
/// vault, the full recipient keys one per line, for piping; with one, each
/// member by name and short recipient fingerprint (both full when two
/// short forms collide) with its signer, and the exposure of the stored
/// files. `--json` gives every recipient's full key and both full
/// fingerprints (SPEC.md, Keys and names).
pub(crate) fn circle(json: bool, vault_path: &str) {
    let snap = snapshot(vault_path);
    let (v, h) = (&snap.file, &snap.header);
    let loaded = names_view(vault_path, &snap);
    let o = loaded.as_ref().map(|(_, o)| o);
    let me = loaded.as_ref().map(|(me, _)| me.fp);

    if json {
        let list: Vec<serde_json::Value> = h
            .recipients
            .iter()
            .map(|(r, fp)| {
                serde_json::json!({
                    "pubkey": r.to_string(),
                    "recipient_fp": fp_text(fp),
                    "signer_fp": signer_of(v, fp),
                    "name": o.and_then(|o| o.meta.recipients.get(&fp_text(fp)).cloned()),
                    "is_self": me == Some(*fp),
                    "grant": h.grants.contains(fp),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&list).unwrap());
        return;
    }

    let Some(o) = o else {
        for (r, _) in &h.recipients {
            println!("{r}");
        }
        // The exposure needs no key: it goes to stderr, so stdout stays
        // one full recipient key per line.
        super::verify::post_quantum_notes(&murk_cli::quantum::vault4_exposure(v));
        return;
    };
    let short = |fp: &[u8; 32]| Fingerprint::from_bytes(*fp).short();
    let collides = |fp: &[u8; 32]| {
        h.recipients
            .iter()
            .filter(|(_, f)| short(f) == short(fp))
            .count()
            > 1
    };
    for (_, fp) in &h.recipients {
        let name = o
            .meta
            .recipients
            .get(&fp_text(fp))
            .map(|n| murk_cli::terminal_text(n, false).into_owned());
        let recipient = if collides(fp) { fp_text(fp) } else { short(fp) };
        let who = match &name {
            Some(n) => format!("{n} recipient {recipient}"),
            None => format!("recipient {recipient}"),
        };
        let kind = if h.grants.contains(fp) {
            "agent grant".to_string()
        } else {
            signer_of(v, fp).map_or_else(
                || "no signer in this revision".to_string(),
                |s| {
                    let s = s.parse::<Fingerprint>().map_or(s, |f| f.short());
                    format!("signer {s}")
                },
            )
        };
        if me == Some(*fp) {
            println!(
                "{} {}  {}",
                "◆".magenta(),
                who.magenta().bold(),
                kind.dimmed()
            );
        } else {
            println!("{}", format!("  {who}  {kind}").dimmed());
        }
    }
    super::verify::post_quantum_notes(&murk_cli::quantum::vault4_exposure(v));
}

// ── keyed reads ──

/// `murk group ls`: the groups and their members, from the keyed load.
pub(crate) fn group_ls(json: bool, vault_path: &str) {
    let (me, o) = super::pq::open_vault(vault_path);
    if json {
        let map: serde_json::Map<String, serde_json::Value> = o
            .groups
            .iter()
            .map(|(name, members)| {
                let list: Vec<serde_json::Value> = members
                    .iter()
                    .map(|fp| {
                        serde_json::json!({
                            "pubkey": o.header.recipient(fp).map(ToString::to_string),
                            "recipient_fp": fp_text(fp),
                            "signer_fp": signer_of(&o.file, fp),
                            "name": o.meta.recipients.get(&fp_text(fp)),
                        })
                    })
                    .collect();
                (name.clone(), serde_json::Value::Array(list))
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&map).unwrap());
        return;
    }
    if o.groups.is_empty() {
        eprintln!(
            "{}",
            "no groups — create one with `murk group create`".dimmed()
        );
        return;
    }
    for (name, members) in &o.groups {
        eprintln!(
            "{} {}",
            "◆".magenta(),
            murk_cli::terminal_text(name, false).bold()
        );
        for fp in members {
            let marker = if *fp == me.fp { "*" } else { " " };
            eprintln!("  {marker} {}", label(Some(&o), fp).green().bold());
        }
    }
}

/// `murk rotate --list`. With a key the vault goes through the full keyed
/// load first, as for 3.x, so a header edit fails the command; with none
/// the schema is read as written and labelled.
pub(crate) fn rotate_list(json: bool, vault_path: &str) {
    if key_resolves(vault_path) {
        let (me, o) = super::pq::open_vault(vault_path);
        let (view, murk) = super::pq::projection(&o, &me);
        let orphaned = murk_cli::orphaned_groups(&view, &murk);
        let marks = owed_by(&o.file, Some(&o));
        super::secrets::report_rotation(&view, &orphaned, (true, Some(&marks)), json);
    } else {
        let (v, _) = header(vault_path);
        let marks = owed_by(&v, None);
        super::secrets::report_rotation(&header_view(&v), &[], (false, Some(&marks)), json);
    }
}

/// For a 4.0 vault, what each key that carries a mark waits for: whether the
/// key holds only personal overrides now, from which the write that clears its
/// mark follows, and who still owes its rotation, the members whose personal
/// override of it is a still-exposed carried override
/// ([`murk_cli::migration::stage::exposed_overrides`]), by name when `o` has
/// the meta open. The tiers decide the write whether or not the vault was
/// moved: a copy of a moved vault carries the marks and no `migrated`, and
/// the key that holds only overrides needs the same write there. A header read
/// finds them too: the move's record and the ciphertexts are in the file, and
/// no key is needed to check a signature.
fn owed_by(v: &Vault4, o: Option<&Opened>) -> OwedBy {
    OwedBy {
        moved: v.body.migrated.is_some(),
        keys: v
            .body
            .schema
            .iter()
            .filter(|(_, e)| e.revoked_at.is_some())
            .map(|(key, _)| {
                let owners = murk_cli::migration::stage::exposed_overrides(&v.body, key)
                    .iter()
                    .map(|owner| super::pq::owner_name(o, owner))
                    .collect();
                let only_overrides = v.body.secrets.get(key).is_some_and(|e| {
                    e.shared.is_empty() && e.grouped.is_empty() && !e.private.is_empty()
                });
                (
                    key.clone(),
                    Owed {
                        owners,
                        only_overrides,
                    },
                )
            })
            .collect(),
    }
}

/// The values this key reads, by key, as `get` and `export` read them
/// ([`Opened::resolved`]): its private value, else the value of the first
/// group it is in by group name, else the shared value; with `tags`, only
/// keys whose schema entry carries one of them.
fn values(o: &Opened, tags: &[String]) -> BTreeMap<String, zeroize::Zeroizing<String>> {
    let mut values = o.resolved();
    if !tags.is_empty() {
        values.retain(|k, _| {
            o.file
                .body
                .schema
                .get(k)
                .is_some_and(|e| e.tags.iter().any(|t| tags.contains(t)))
        });
    }
    values
}

/// `murk exec`: the values this key reads, from the keyed load, into the
/// command's environment. A vault the load refuses runs nothing.
pub(crate) fn exec(
    command: &[String],
    only: &[String],
    tags: &[String],
    clean_env: bool,
    allow_reserved: bool,
    vault_path: &str,
) {
    if let Some((me, g)) = super::pq_grants::grant_load(vault_path) {
        let (view, murk) = super::pq_grants::grant_projection(&me, &g);
        super::exec::run_exec(
            &view,
            &murk,
            &me.recipient.to_string(),
            || super::pq_grants::grant_values(&g, tags),
            command,
            only,
            clean_env,
            /* agent_mode */ false,
            allow_reserved,
            /* operator_key_ok */ true,
        );
        return;
    }
    let (me, o) = super::pq::open_vault(vault_path);
    let (view, murk) = super::pq::projection(&o, &me);
    super::exec::run_exec(
        &view,
        &murk,
        &me.recipient.to_string(),
        || values(&o, tags),
        command,
        only,
        clean_env,
        /* agent_mode */ false,
        allow_reserved,
        /* operator_key_ok */ true,
    );
}

/// `murk scan` of a 4.0 vault, for `scan_paths` that `cmd_scan` checked.
pub(crate) fn scan(scan_paths: &[&str], vault_path: &str) {
    let (_, o) = super::pq::open_vault(vault_path);
    super::scan::scan_with(scan_paths, &values(&o, &[]));
}

/// `murk verify` of a 4.0 vault. The strict read, the header checks and
/// the signature under the signer's own `bindings` entry are integrity:
/// their failure is an error. This machine's judgement (the keyed load,
/// which records what it accepts as every load does) is reported as a
/// finding, so `verify` explains why other commands refuse the vault.
pub(crate) fn verify(vault_path: &str) {
    let snap = snapshot(vault_path);
    let (v, h) = (&snap.file, &snap.header);
    let mut findings: Vec<Finding> = Vec::new();

    // The load is judged on the snapshot, and recorded (judged again on the
    // records under the lock) only when the file at the path is still that
    // snapshot, checked under the lock: nothing is recorded or reported
    // about a file that then changed.
    let loaded = try_open(vault_path, &snap).and_then(|(me, o)| {
        // Test hook: replace the file after the load, while the recording
        // waits for the lock set.
        #[cfg(feature = "test-hooks")]
        if let Some(with) = std::env::var_os("MURK_TEST_REPLACE_BEFORE_LOCK") {
            std::fs::copy(with, vault_path).expect("test hook: replace the vault");
        }
        if let Err(e) = vault4::record_open_unchanged(Path::new(vault_path), &o, &me, &snap.bytes) {
            if e.contains(vault4::CHANGED_WHILE_READ) {
                die(&e, 1);
            }
            return Err(e);
        }
        Ok(o)
    });
    match loaded {
        Ok(o) => {
            eprintln!(
                "{} signature  signed by trusted signer {} signer {}",
                "ok".green().bold(),
                label(Some(&o), &h.signer).dimmed(),
                h.signer_key.fingerprint().short().dimmed()
            );
            // The value for MURK_EXPECTED_VAULT, which the 4.0 load
            // enforces, for a vault this key loads. It goes to standard
            // output alone, so a CI step can capture it. Taken from the
            // snapshot the load judged, not the earlier header read.
            eprintln!(
                "{} expected vault  the value for {} is:",
                "ok".green().bold(),
                murk_cli::trust::EXPECTED_VAULT_VAR
            );
            println!("{}:{}", o.file.body.vault_id, o.file.body.generation);
        }
        Err(msg) => {
            let mut lines = msg.lines();
            findings.push(Finding {
                category: "trust",
                message: lines.next().unwrap_or_default().to_string(),
                fix: Some(lines.collect::<Vec<_>>().join("; ")).filter(|s| !s.is_empty()),
            });
        }
    }

    if murk_cli::pins::pin_writes_off() {
        eprintln!(
            "{} trust records  MURK_NO_SIGNER_PIN is set, so murk does not update this machine's post-quantum trust records",
            "note".blue().bold(),
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(vault_path) {
            let mode = meta.mode() & 0o777;
            if mode & 0o022 != 0 {
                findings.push(Finding {
                    category: "perms",
                    message: format!("vault file is group/world writable (mode {mode:o})"),
                    fix: Some(format!("chmod 644 {vault_path}")),
                });
            }
        }
    }

    match murk_cli::resolve_key_with_source(vault_path) {
        Ok((_, source)) => eprintln!(
            "{} key  {}",
            "ok".green().bold(),
            source.describe().dimmed()
        ),
        Err(msg) => findings.push(Finding {
            category: "key",
            message: format!("cannot resolve a key: {msg}"),
            fix: None,
        }),
    }

    super::verify::post_quantum_notes(&murk_cli::quantum::vault4_exposure(v));

    eprintln!("{} vault integrity verified", "ok".green().bold());
    if findings.is_empty() {
        eprintln!("{} no safety issues found", "ok".green().bold());
        return;
    }
    report_findings(&findings, "vault");
}

/// `murk doctor` with a 4.0 vault: the repo hygiene checks, then the
/// rotation and expiry drift of the schema, with orphaned groups when a key
/// loads the vault (a load that refuses is left to `murk verify`), and the
/// post-quantum note.
pub(crate) fn doctor(vault_path: &str) {
    let mut findings = super::verify::repo_findings(vault_path);
    if let Ok(bytes) = vault4::read_file(Path::new(vault_path))
        && let Ok(v) = vault4::format::parse(&bytes)
        && let Ok(header) = vault4::check::header(&v)
    {
        let snap = Snapshot {
            bytes,
            file: v,
            header,
        };
        let v = &snap.file;
        let loaded = if key_resolves(vault_path) {
            try_open(vault_path, &snap).ok()
        } else {
            None
        };
        let (view, orphaned) = match &loaded {
            Some((me, o)) => {
                let (view, murk) = super::pq::projection(o, me);
                let orphaned = murk_cli::orphaned_groups(&view, &murk);
                (view, orphaned)
            }
            None => (header_view(v), Vec::new()),
        };
        warn_if_keyless(vault_path);
        let issues = murk_cli::rotation_health(&view, murk_cli::time::UtcTime::now());
        let marks = owed_by(v, loaded.as_ref().map(|(_, o)| o));
        for issue in rotatable_issues(&view, &orphaned, issues) {
            findings.push(rotation_finding(&issue, Some(&marks)));
        }
        super::verify::note_post_quantum(&murk_cli::quantum::vault4_exposure(v));
        for group in &orphaned {
            findings.extend(orphan_findings(group));
        }
    }
    super::verify::finish_doctor(&findings);
}

// ── refusals ──

/// Agent grants of a 4.0 vault are not built yet: every `murk agent`
/// command, and `murk mcp` (which runs only with a grant key), refuses.
pub(crate) fn refuse_agent(what: &str) -> ! {
    die(
        &format_args!(
            "`murk {what}` is not yet supported for post-quantum vaults. Agent grants work there through `murk agent grant`, `agent revoke`, `agent ls` and `agent exec`"
        ),
        1,
    )
}
