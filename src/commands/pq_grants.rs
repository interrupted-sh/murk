// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk agent` on a post-quantum (format 4.0) vault (SPEC.md, Agent grants
//! in a 4.0 vault): mint, renew, revoke and list grants, `agent exec`, and
//! the grant load that `export`, `get` and `exec` run with a grant key.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, IsTerminal};
use std::path::Path;

use age::secrecy::ExposeSecret;
use colored::Colorize;
use murk_cli::pqtrust;
use murk_cli::time::UtcTime;
use murk_cli::types;
use murk_cli::vault4::format::GrantRecord;
use murk_cli::vault4::grant::{self, GrantLoad, NewGrant};
use murk_cli::vault4::{self, Changes, Member, Opened};
use zeroize::Zeroizing;

use super::grants::{KeyOut, grant_status, print_grant_handoff, print_ttl_advisory};
use super::*;

/// The grant load of the 4.0 vault at `vault_path` when this run's key is
/// an agent grant's: a grant key file (one with an anchor, grant id or
/// expiry line), or a key the vault's `agents` names. `None` for a member
/// key, which loads as an operator. A refused grant load ends the command.
pub(crate) fn grant_load(vault_path: &str) -> Option<(Member, GrantLoad)> {
    // A missing or non-post-quantum key is the operator load's to report,
    // after the checks that come before any key (rule 6, the kind).
    let key = murk_cli::resolve_key_for_vault(vault_path).ok()?;
    let text = key.expose_secret();
    let me = Member::new(vault4::seed_from_key_text(text).ok()?);
    let path = Path::new(vault_path);
    if !grant::is_grant_key_text(text) && !grant::names_grant(path, &me) {
        return None;
    }
    // A key that opens the meta loads as an operator, even with an `agents`
    // entry.
    if vault4::read_file(path)
        .ok()
        .and_then(|b| vault4::format::parse(&b).ok())
        .is_some_and(|v| grant::opens_meta(&v, &me))
    {
        return None;
    }
    let loaded = try_or_die(grant::load(path, &me, text));
    for w in &loaded.warnings {
        eprintln!("{} {w}", "warn".yellow().bold());
    }
    Some((me, loaded))
}

/// The 3.0 view of a grant load, for the agent-policy helpers: the header
/// (schema and policy) and the state of a key loaded as a grant, holding
/// only its own grant and the copies it read.
pub(crate) fn grant_projection(me: &Member, g: &GrantLoad) -> (types::Vault, types::Murk) {
    let b = &g.file.body;
    let header = types::Vault {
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
    };
    let pubkey = me.recipient.to_string();
    let murk = types::Murk {
        private: g
            .values
            .iter()
            .map(|(k, v)| (k.clone(), HashMap::from([(pubkey.clone(), v.clone())])))
            .collect(),
        grants: BTreeMap::from([(
            g.name.clone(),
            types::GrantEntry {
                pubkey: pubkey.clone(),
                scope: g.record.scope.clone(),
                issued_at: g.record.issued_at.clone(),
                expires_at: g.record.expires_at.clone(),
                issuer: g.record.issuer.clone(),
                anchors: g.record.anchors.clone(),
            },
        )]),
        loaded_by: Some(pubkey),
        loaded_as_grant: true,
        ..types::Murk::default()
    };
    (header, murk)
}

/// The values a grant load read with tags `tags` (all when empty).
pub(crate) fn grant_values(g: &GrantLoad, tags: &[String]) -> BTreeMap<String, Zeroizing<String>> {
    let mut values = g.values.clone();
    if !tags.is_empty() {
        values.retain(|k, _| {
            g.file
                .body
                .schema
                .get(k)
                .is_some_and(|e| e.tags.iter().any(|t| tags.contains(t)))
        });
    }
    values
}

/// A 4.0 grant record in the 3.0 form the grant helpers check names and
/// keys against.
fn entry_of(o: &Opened, g: &GrantRecord) -> types::GrantEntry {
    let pubkey = g
        .pubkey
        .parse::<murk_cli::pq::Fingerprint>()
        .ok()
        .and_then(|f| o.header.recipient(f.as_bytes()))
        .map_or_else(|| g.pubkey.clone(), ToString::to_string);
    types::GrantEntry {
        pubkey,
        scope: g.scope.clone(),
        issued_at: g.issued_at.clone(),
        expires_at: g.expires_at.clone(),
        issuer: g.issuer.clone(),
        anchors: g.anchors.clone(),
    }
}

/// `murk agent grant` (and `--renew`) on a 4.0 vault: a fresh post-quantum
/// grant key becomes a recipient outside every audience, with its record and
/// a copy of each shared value of its scope, each a direct seal to it alone.
/// Its key file carries the anchor (the pairs of every trusted signer this
/// machine believes, and the minting key's), the grant's name and expiry.
/// A renewal revokes the old key in the same save. The key file is staged
/// before the save and put in place only once the save succeeded.
pub(crate) fn mint(
    name: &str,
    only: &[String],
    ttl: &str,
    renew: bool,
    out: Option<&str>,
    force: bool,
    vault_path: &str,
) {
    try_or_die(murk_cli::validate_grant_name(name));
    let ttl_dur = try_or_die(murk_cli::parse_ttl(ttl));
    let out = KeyOut::from_flags(out, force);
    // Refuse an occupied --out before the vault changes: failing at the key
    // write would leave a live grant whose key was never handed off.
    if let KeyOut::Path { path, force: false } = out
        && std::fs::symlink_metadata(path).is_ok()
    {
        die(
            &format_args!(
                "{path} already exists — refusing to overwrite it (it may be a key); pass --force to replace it"
            ),
            1,
        );
    }

    let _lock = super::pq::lock(vault_path);
    let (me, o) = super::pq::open_deferred(vault_path);
    let (header, mut current) = super::pq::projection(&o, &me);
    let renewing = renew && o.meta.grants.contains_key(name);
    current.grants = o
        .meta
        .grants
        .iter()
        .filter(|(n, _)| !(renewing && n.as_str() == name))
        .map(|(n, g)| (n.clone(), entry_of(&o, g)))
        .collect();
    try_or_die(murk_cli::check_agent_keys(&header, only));

    // A fresh post-quantum key for the grant, never the operator's.
    let key = Member::new(murk_cli::pq::MemberSeed::generate());
    let entry = try_or_die(murk_cli::create_grant(
        &mut current,
        name,
        &key.recipient.to_string(),
        only,
        &me.recipient.to_string(),
        UtcTime::now(),
        ttl_dur,
    ));
    let records = try_or_die(pqtrust::read(vault_path, &o.file.body.vault_id));
    let anchors = grant::anchors(records.as_ref(), &me, &o.header.shared);
    let record = GrantRecord {
        pubkey: key.recipient_fp().to_string(),
        scope: entry.scope.clone(),
        issued_at: entry.issued_at.clone(),
        expires_at: entry.expires_at.clone(),
        issuer: me.recipient_fp().to_string(),
        anchors: anchors.clone(),
    };
    let mut changes = Changes::of(&o);
    if renewing {
        changes.revoke_grants.insert(name.to_string());
    }
    changes.grants.push(NewGrant {
        name: name.to_string(),
        recipient: key.recipient.clone(),
        record,
    });
    let key_text = grant::key_file_text(&anchors, name, &entry.expires_at, &key.seed);

    // Stage the key file before the vault records the grant; a failed save
    // drops it, leaving any key a renewal would replace as it was.
    let staged = match out {
        KeyOut::Stdout => None,
        KeyOut::Path { path, force } => Some(try_or_die(murk_cli::stage_key_file(
            Path::new(path),
            &key_text,
            force,
        ))),
        KeyOut::Default => {
            let path = try_or_die(murk_cli::agent_key_file_path(vault_path, name));
            Some(try_or_die(murk_cli::stage_key_file(&path, &key_text, true)))
        }
    };
    super::pq::record_open(vault_path, &me, &o);
    // `die` exits without running destructors, so drop the staged key first.
    if let Err(e) = vault4::save(Path::new(vault_path), &o, &me, &changes) {
        drop(staged);
        die(&e, 1);
    }

    if renewing {
        eprintln!(
            "{} renewing {} — its previous key is revoked",
            "◆".magenta(),
            name.bold()
        );
    }
    eprintln!(
        "{} granted {} read access to {} key{} until {}",
        "◆".magenta(),
        name.bold(),
        entry.scope.len(),
        if entry.scope.len() == 1 { "" } else { "s" },
        entry.expires_at.dimmed(),
    );
    for k in &entry.scope {
        eprintln!("  {} {}", "▸".dimmed(), k.bold());
    }
    eprintln!(
        "  {}",
        format!(
            "the grant trusts {} signer{}: {}",
            anchors.len(),
            if anchors.len() == 1 { "" } else { "s" },
            anchors.join(", ")
        )
        .dimmed()
    );

    let path = match staged {
        None => {
            print!("{}", key_text.as_str());
            eprintln!(
                "{} key streamed to stdout — capture it now; it is not stored",
                "⚠".yellow()
            );
            None
        }
        Some(staged) => {
            let target = staged.target().display().to_string();
            match staged.commit() {
                Ok(()) => Some(target),
                // The grant is saved, so its key must not be lost: keep the
                // staged file and hand that over instead of the destination.
                Err(uncommitted) => {
                    let reason = uncommitted.reason.clone();
                    let kept = uncommitted.keep().unwrap_or_else(|e| {
                        die(
                            &format_args!(
                                "{reason}\n{e}\nthe grant is saved but its key was not written — run `murk agent revoke {name}`"
                            ),
                            1,
                        )
                    });
                    eprintln!(
                        "{} {reason}; the new key is at {} instead",
                        "⚠".yellow(),
                        kept.display()
                    );
                    Some(kept.display().to_string())
                }
            }
        }
    };
    if let Some(path) = path {
        print_grant_handoff(&entry.scope, &path);
    }
    print_ttl_advisory();
}

/// `murk agent revoke NAME` on a 4.0 vault: the grant's record, copies and
/// recipient go in one save, the key gets a revocation id (its tombstone,
/// recorded on this machine in the same replace of the trust file), and
/// every shared value it could read whose value the save does not replace
/// is marked `revoked_at`. With `--rotate`, or a yes at a terminal, those
/// values are rotated in the same save.
pub(crate) fn revoke(name: &str, rotate: bool, values_from: Option<&str>, vault_path: &str) {
    let source = values_from.map_or(ValueSource::Prompt, |p| {
        ValueSource::Named(read_values_from(p))
    });
    // The rotation prompts can take minutes; see `VaultSnapshot`.
    let on_disk = VaultSnapshot::take(vault_path);
    let _lock = super::pq::lock(vault_path);
    let (me, o) = super::pq::open_deferred(vault_path);
    let Some(g) = o.meta.grants.get(name) else {
        die(&format_args!("grant not found: {name}"), 1);
    };
    // What the key could read: its scope, and any key holding a copy for it.
    let exposed: Vec<String> = o
        .file
        .body
        .secrets
        .iter()
        .filter(|(k, e)| g.scope.contains(k) || e.private.contains_key(&g.pubkey))
        .map(|(k, _)| k.clone())
        .collect();
    let (mut header, mut current) = super::pq::projection(&o, &me);
    let pubkey = me.recipient.to_string();
    let plan = |h: &types::Vault, c: &types::Murk| plan_exposed(h, c, &pubkey, &exposed, &[]);
    let mut checked = rotate.then(|| plan(&header, &current));
    if let Some(plans) = &checked {
        let retry = format!(
            "to revoke now and rotate afterwards, run `murk agent revoke {name}` without --rotate, then `murk rotate --all --values-from FILE`"
        );
        check_batch(&header, plans, &source, Some(&retry));
    }
    let mut outcome = None;
    if !exposed.is_empty() {
        let n = exposed.len();
        let plural = if n == 1 { "" } else { "s" };
        eprintln!(
            "{} the agent could read {n} secret{plural} — rotate them:",
            "⚠".yellow(),
        );
        for key in &exposed {
            eprintln!("  {} {}", "▸".dimmed(), key.bold());
        }
        eprintln!();
        let do_rotate = rotate
            || (io::stdin().is_terminal() && confirm(&format!("rotate {n} secret{plural} now?")));
        if do_rotate {
            let plans = checked.take().unwrap_or_else(|| plan(&header, &current));
            outcome = Some(rotate_exposed(
                &mut header,
                &mut current,
                &pubkey,
                &plans,
                &source,
            ));
        }
    }
    on_disk.refuse_if_changed(
        "while murk waited for the new values",
        "re-run murk agent revoke to revoke from the current vault",
    );
    let mut changes = super::pq::changes_of(&o, &me, &header, &current);
    changes.revoke_grants.insert(name.to_string());
    // A rotated value is an explicit rotation: its `revoked_at` clears.
    changes.rotated = o
        .file
        .body
        .schema
        .iter()
        .filter(|(k, e)| {
            e.revoked_at.is_some()
                && header
                    .schema
                    .get(*k)
                    .is_some_and(|n| n.revoked_at.is_none())
        })
        .map(|(k, _)| k.clone())
        .collect();
    super::pq::record_open(vault_path, &me, &o);
    try_or_die(vault4::save_grant_revoke(
        Path::new(vault_path),
        &o,
        &me,
        &changes,
    ));

    eprintln!("{} revoked grant {}", "◆".magenta(), name.bold());
    match &outcome {
        Some(outcome) => {
            outcome.report();
            outcome.report_total();
        }
        None if !exposed.is_empty() => eprintln!(
            "  {}",
            "run `murk rotate KEY` to rotate each secret".dimmed()
        ),
        None => {}
    }
    eprintln!();
    eprintln!(
        "  {}",
        "the agent's key can still decrypt previous versions from git history".dimmed()
    );
}

/// `murk agent ls` on a 4.0 vault: the grants the meta records.
pub(crate) fn ls(json: bool, vault_path: &str) {
    let (_, o) = super::pq::open_vault(vault_path);
    let now = UtcTime::now();
    if json {
        let grants: Vec<serde_json::Value> = o
            .meta
            .grants
            .iter()
            .map(|(name, g)| {
                serde_json::json!({
                    "name": name,
                    "pubkey": entry_of(&o, g).pubkey,
                    "recipient_fp": g.pubkey,
                    "scope": g.scope,
                    "issued_at": g.issued_at,
                    "expires_at": g.expires_at,
                    "expired": super::grants::grant_is_expired(&g.expires_at, now),
                    "anchors": g.anchors,
                })
            })
            .collect();
        let mut s = serde_json::to_string_pretty(&grants).unwrap();
        s.push('\n');
        print!("{s}");
        return;
    }
    if o.meta.grants.is_empty() {
        eprintln!("{} no active grants", "◆".magenta());
        return;
    }
    for (name, g) in &o.meta.grants {
        let short = g
            .pubkey
            .parse::<murk_cli::pq::Fingerprint>()
            .map_or_else(|_| g.pubkey.clone(), |f| f.short());
        eprintln!(
            "{} {}  {}  {}",
            "◆".magenta(),
            name.bold(),
            format!("recipient {short}").dimmed(),
            grant_status(&g.expires_at, now),
        );
        eprintln!("  {}", g.scope.join(", ").dimmed());
    }
}

/// `murk agent exec` on a 4.0 vault: the keys `only` names, in a clean
/// environment, read by a grant load. The operator's own key is refused
/// unless `--allow-operator-key`.
pub(crate) fn exec(
    command: &[String],
    only: &[String],
    allow_operator_key: bool,
    allow_reserved: bool,
    vault_path: &str,
) {
    let auto_key = matches!(
        murk_cli::resolve_key_with_source(vault_path),
        Ok((_, murk_cli::KeySource::Auto(_)))
    );
    if auto_key && !allow_operator_key {
        die(
            &"agent exec refuses your personal key (~/.config/murk/keys)\n\
              an agent run must present its own key, not auto-discover yours\n\
              point MURK_KEY_FILE at a grant key (mint one: `murk agent grant`)\n\
              or pass --allow-operator-key to use your own key on purpose",
            1,
        );
    }
    if allow_operator_key {
        super::suppress_agent_nudge();
    }
    eprintln!(
        "{} agent exec — clean env, injecting {} key{}",
        "◆".magenta(),
        only.len(),
        if only.len() == 1 { "" } else { "s" }
    );
    for key in only {
        eprintln!("  {}", key.dimmed());
    }
    if let Some((me, g)) = grant_load(vault_path) {
        let (view, murk) = grant_projection(&me, &g);
        super::exec::run_exec(
            &view,
            &murk,
            &me.recipient.to_string(),
            || grant_values(&g, &[]),
            command,
            only,
            /* clean_env */ true,
            /* agent_mode */ true,
            allow_reserved,
            allow_operator_key,
        );
        return;
    }
    let (me, o) = super::pq::open_vault(vault_path);
    let (view, murk) = super::pq::projection(&o, &me);
    super::exec::run_exec(
        &view,
        &murk,
        &me.recipient.to_string(),
        || o.resolved(),
        command,
        only,
        /* clean_env */ true,
        /* agent_mode */ true,
        allow_reserved,
        allow_operator_key,
    );
}

/// The grants of `o` whose key file in this machine's own agent-key slot
/// trusts `revoked` (a recipient fingerprint), by name: a slot file whose
/// anchor names it, whatever the grant's recorded anchors say.
pub(crate) fn slot_trusts(o: &Opened, vault_path: &str, revoked: &str) -> BTreeSet<String> {
    o.meta
        .grants
        .keys()
        .filter(|name| {
            murk_cli::agent_key_file_path(vault_path, name)
                .ok()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(Zeroizing::new)
                .and_then(|text| grant::key_file_anchor(&text).ok())
                .is_some_and(|a| a.iter().any(|(r, _)| r == revoked))
        })
        .cloned()
        .collect()
}

/// Delete the key file in this machine's own agent-key slot of each grant
/// in `names`, after a revoke that revoked them. Returns the files deleted.
pub(crate) fn delete_slot_files(names: &BTreeSet<String>, vault_path: &str) -> Vec<String> {
    names
        .iter()
        .filter_map(|name| {
            let p = murk_cli::agent_key_file_path(vault_path, name).ok()?;
            std::fs::remove_file(&p)
                .ok()
                .map(|()| p.display().to_string())
        })
        .collect()
}
