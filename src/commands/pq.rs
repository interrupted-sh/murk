// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The commands that work on a post-quantum (format 4.0) vault through
//! their own 4.0 code: `murk init --pq`, `export`, `get`, `add`, `rm`,
//! `describe` and `trust` here, membership in [`super::pq_members`] and the
//! read commands in [`super::pq_commands`]. A 4.0 file is routed before the
//! 3.x code reads it ([`route`]). The write commands `import`, `edit`,
//! `rotate`, `generate` and `policy set`/`clear` take either kind through
//! [`super::Session`].

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use age::secrecy::ExposeSecret;
use colored::Colorize;
use murk_cli::cli::{AgentCommand, CircleCommand, Command, GroupCommand, PolicyCommand};
use murk_cli::vault4::{self, Changes, Member, Opened, salvage};
use murk_cli::{is_valid_key_name, types};
use zeroize::Zeroizing;

use super::*;

/// Handle `command` when it is `murk init --pq` or works on a 4.0 vault.
/// Returns whether it was handled.
/// Whether `command` was given `--yes`: the place decision is never asked
/// then (SPEC.md rule 7, The place decision).
fn passes_yes(command: &Command) -> bool {
    match command {
        Command::Init { yes, .. } | Command::Trust { yes, .. } => *yes,
        Command::Circle {
            sub: Some(CircleCommand::Authorize { yes, .. } | CircleCommand::Revoke { yes, .. }),
            ..
        } => *yes,
        Command::Group {
            sub: GroupCommand::Add { yes, .. } | GroupCommand::Confirm { yes, .. },
        } => *yes,
        // Salvage and the diff write nothing, so they never list a new
        // place.
        Command::Salvage { .. } | Command::Diff { .. } => true,
        Command::Add {
            salvaged_from: Some(_),
            ..
        } => true,
        _ => false,
    }
}

pub(crate) fn route(command: &Command) -> bool {
    // An agent never decides what this machine trusts, whatever the file at
    // the path is: refused before the format is known (a directory, a FIFO,
    // a file that does not parse or no file at all), for 3.x and 4.0 alike.
    if let Command::Trust {
        print_key,
        unverify,
        forget_branch,
        vault,
        ..
    } = command
        && (!*print_key || unverify.is_some() || forget_branch.is_some())
    {
        super::trust::refuse_in_agent_context(&murk_cli::resolve_vault_path(vault));
    }
    super::pq_members::install_place_decider(passes_yes(command));
    // Routing reads the file through the opener that refuses a FIFO or
    // device. When that refusal sends a command on to the 3.x code, whose
    // plain open would block on a FIFO, refuse here instead: a vault path
    // that exists and is neither a regular file nor a symlink (which the
    // 3.x reader refuses itself) is never opened. Checked without opening.
    let pq_vault = |vault: &str| {
        let path = murk_cli::resolve_vault_path(vault);
        let path = Path::new(&path);
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && !meta.is_file()
            && !meta.file_type().is_symlink()
        {
            die(
                &format!(
                    "{} is not a regular file: refusing to read it",
                    path.display()
                ),
                1,
            );
        }
        vault4::is_pq_file(path)
    };
    // The commands below this closure's first use were routed only to the
    // 3.x code before, which keeps its own order of checks and messages
    // for every file that is not a 4.0 vault (a directory or a FIFO
    // included): this test refuses nothing, and the opener it reads with
    // never blocks.
    let is_pq = |vault: &str| vault4::is_pq_file(Path::new(&murk_cli::resolve_vault_path(vault)));
    match command {
        Command::Init {
            vault,
            pq: true,
            from_copy: true,
            re_add,
            yes,
            ..
        } => from_copy(&murk_cli::resolve_vault_path(vault), re_add, *yes),
        Command::Init {
            vault, pq: true, ..
        } => init(vault),
        Command::Export {
            tag,
            json,
            allow_reserved,
            vault,
        } if pq_vault(vault) => export(
            tag,
            *json,
            *allow_reserved,
            &murk_cli::resolve_vault_path(vault),
        ),
        Command::Get { key, vault } if pq_vault(vault) => {
            get(key, &murk_cli::resolve_vault_path(vault));
        }
        Command::Add {
            key,
            desc,
            example,
            group,
            scoped,
            tag,
            rotated,
            salvaged_from,
            pair,
            bundle,
            unattributed,
            vault,
        } if pq_vault(vault) => {
            let vault = murk_cli::resolve_vault_path(vault);
            let salvaged = salvaged_from.as_deref().map(|commit| {
                let s = super::pq_salvage::SalvagedFrom {
                    commit,
                    pair: pair.as_ref(),
                    bundle: bundle.as_ref(),
                    unattributed: *unattributed,
                };
                let commit = super::pq_salvage::add_preconditions(&s, &vault);
                (s, commit)
            });
            let value = resolve_value(key);
            add(
                key,
                &value,
                desc.as_deref(),
                example.as_deref(),
                group.as_deref(),
                *scoped,
                tag,
                *rotated,
                salvaged.as_ref(),
                &vault,
            );
        }
        Command::Salvage {
            rev,
            json,
            pair,
            bundle,
            unattributed,
            vault,
        } => {
            if !pq_vault(vault) {
                die(
                    &"`murk salvage` is for post-quantum vaults (made with `murk init --pq`). In a 3.x vault, read an old revision with `murk diff REF --show-values`",
                    1,
                );
            }
            super::pq_salvage::salvage(
                &super::pq_salvage::Salvaging {
                    rev,
                    json: *json,
                    pair: pair.as_ref(),
                    bundle: bundle.as_ref(),
                    unattributed: *unattributed,
                },
                &murk_cli::resolve_vault_path(vault),
            );
        }
        Command::Rm { key, group, vault } if pq_vault(vault) => {
            if group.is_some() {
                die(
                    &"`murk rm --group` does not support post-quantum vaults yet",
                    1,
                );
            }
            rm(key, &murk_cli::resolve_vault_path(vault));
        }
        Command::Describe {
            key,
            description,
            example,
            tag,
            rotate_every,
            expires,
            vault,
        } if pq_vault(vault) => {
            if rotate_every.is_some() || expires.is_some() {
                die(
                    &"`murk describe --rotate-every/--expires` does not support post-quantum vaults yet",
                    1,
                );
            }
            describe(
                key,
                description,
                example.as_deref(),
                tag,
                &murk_cli::resolve_vault_path(vault),
            );
        }
        Command::Trust {
            yes,
            print_key,
            re_add,
            shares_identity_with,
            unverify,
            forget_branch,
            vault,
        } if pq_vault(vault) => {
            let path = murk_cli::resolve_vault_path(vault);
            if shares_identity_with.is_some() {
                die(
                    &"`--shares-identity-with` is not available for post-quantum vaults. Keep one vault file, delete the copy, then review the kept one with `murk trust`",
                    1,
                );
            }
            if let Some(recipient) = unverify {
                if *yes || *print_key || !re_add.is_empty() {
                    die(&"`murk trust --unverify` takes no other flag", 1);
                }
                super::pq_members::unverify(recipient, &path);
            } else if let Some(branch) = forget_branch {
                forget_branch_of(*yes, branch, &path);
            } else if *print_key {
                println!("{}", member(&path).pair_entry());
            } else {
                trust(*yes, re_add, &path);
            }
        }
        Command::Trust {
            unverify: Some(_), ..
        } => die(
            &"`murk trust --unverify` is for post-quantum vaults (made with `murk init --pq`)",
            1,
        ),
        Command::Trust {
            forget_branch: Some(_),
            ..
        } => die(
            &"`murk trust --forget-branch` is for post-quantum vaults (made with `murk init --pq`)",
            1,
        ),
        Command::Circle {
            sub:
                Some(CircleCommand::Authorize {
                    pubkey,
                    name,
                    group,
                    yes,
                    pair,
                    bundle,
                    vault,
                    ..
                }),
            ..
        } => {
            if !pq_vault(vault) {
                if *yes || pair.is_some() || bundle.is_some() {
                    die(
                        &"--yes, --pair and --bundle of `circle authorize` are for post-quantum vaults",
                        1,
                    );
                }
                return false;
            }
            super::pq_members::authorize(
                pubkey,
                name.as_deref(),
                group.as_deref(),
                &super::pq_members::Confirming {
                    yes: *yes,
                    pair: pair.as_ref(),
                    bundle: bundle.as_ref(),
                },
                &murk_cli::resolve_vault_path(vault),
            );
        }
        Command::Authorize {
            pubkey,
            name,
            vault,
            ..
        } if pq_vault(vault) => super::pq_members::authorize(
            pubkey,
            name.as_deref(),
            None,
            &super::pq_members::Confirming {
                yes: false,
                pair: None,
                bundle: None,
            },
            &murk_cli::resolve_vault_path(vault),
        ),
        Command::Circle {
            sub:
                Some(CircleCommand::Revoke {
                    recipient,
                    rotate,
                    allow_orphan,
                    delete_groups,
                    yes,
                    vault,
                    ..
                }),
            ..
        } => {
            if !pq_vault(vault) {
                // A 3.x revoke takes --yes only while a move to post-quantum
                // keys is under way (`migrate::confirm_lost_private_values`).
                // Otherwise it is refused here, before any load, as before.
                if !delete_groups.is_empty()
                    || (*yes
                        && !super::migrate::move_under_way(&murk_cli::resolve_vault_path(vault)))
                {
                    die(
                        &"--yes and --delete-groups of `circle revoke` are for post-quantum vaults",
                        1,
                    );
                }
                return false;
            }
            if *rotate {
                die(
                    &"`murk circle revoke --rotate` does not support post-quantum vaults yet: revoke, then rotate each value the revoke lists",
                    1,
                );
            }
            super::pq_members::revoke(
                recipient,
                &super::pq_members::Revoking {
                    yes: *yes,
                    delete_groups,
                    allow_orphan: *allow_orphan,
                },
                &murk_cli::resolve_vault_path(vault),
            );
        }
        Command::Revoke {
            recipient,
            rotate,
            allow_orphan,
            vault,
            ..
        } if pq_vault(vault) => {
            if *rotate {
                die(
                    &"`murk revoke --rotate` does not support post-quantum vaults yet: revoke, then rotate each value the revoke lists",
                    1,
                );
            }
            super::pq_members::revoke(
                recipient,
                &super::pq_members::Revoking {
                    yes: false,
                    delete_groups: &[],
                    allow_orphan: *allow_orphan,
                },
                &murk_cli::resolve_vault_path(vault),
            );
        }
        Command::Group {
            sub:
                GroupCommand::Rm {
                    name,
                    member,
                    vault,
                },
        } if pq_vault(vault) => super::pq_members::group_rm(
            name,
            member.as_deref(),
            &murk_cli::resolve_vault_path(vault),
        ),
        Command::Group {
            sub: GroupCommand::Create { name, vault },
        } if pq_vault(vault) => {
            super::pq_members::group_create(name, &murk_cli::resolve_vault_path(vault));
        }
        Command::Group {
            sub:
                GroupCommand::Add {
                    name,
                    member,
                    yes,
                    pair,
                    bundle,
                    vault,
                },
        } => {
            if !pq_vault(vault) {
                if *yes || pair.is_some() || bundle.is_some() {
                    die(
                        &"--yes, --pair and --bundle of `group add` are for post-quantum vaults",
                        1,
                    );
                }
                return false;
            }
            super::pq_members::group_add(
                name,
                member,
                &super::pq_members::Confirming {
                    yes: *yes,
                    pair: pair.as_ref(),
                    bundle: bundle.as_ref(),
                },
                &murk_cli::resolve_vault_path(vault),
            );
        }
        Command::Group {
            sub:
                GroupCommand::Confirm {
                    name,
                    yes,
                    pair,
                    bundle,
                    vault,
                },
        } if pq_vault(vault) => super::pq_members::group_confirm(
            name,
            &super::pq_members::Confirming {
                yes: *yes,
                pair: pair.as_ref(),
                bundle: bundle.as_ref(),
            },
            &murk_cli::resolve_vault_path(vault),
        ),
        Command::Verify {
            signature_only: true,
            vault,
        } if pq_vault(vault) => verify_signature_only(&murk_cli::resolve_vault_path(vault)),
        Command::Verify { vault, .. } if is_pq(vault) => {
            super::pq_commands::verify(&murk_cli::resolve_vault_path(vault));
        }
        Command::Init { vault, .. } if vault4::is_pq_file(Path::new(vault)) => die(
            &format_args!(
                "{vault} is a post-quantum vault: run `murk init --pq --vault {vault}` to use it with a post-quantum key, or to print your key bundle for a member to authorize"
            ),
            1,
        ),
        Command::Ls { tag, json, vault } if is_pq(vault) => {
            super::pq_commands::ls(tag, *json, &murk_cli::resolve_vault_path(vault));
        }
        Command::Info { tag, json, vault } if is_pq(vault) => {
            super::pq_commands::info(tag, *json, &murk_cli::resolve_vault_path(vault));
        }
        Command::Skeleton { output, vault } if is_pq(vault) => {
            super::pq_commands::skeleton(output.as_deref(), &murk_cli::resolve_vault_path(vault));
        }
        Command::Policy {
            sub: PolicyCommand::Show { json, vault },
        } if is_pq(vault) => {
            super::pq_commands::policy_show(*json, &murk_cli::resolve_vault_path(vault));
        }
        Command::Circle {
            sub: None,
            json,
            vault,
        } if is_pq(vault) => {
            super::pq_commands::circle(*json, &murk_cli::resolve_vault_path(vault));
        }
        Command::Group {
            sub: GroupCommand::Ls { json, vault },
        } if is_pq(vault) => {
            super::pq_commands::group_ls(*json, &murk_cli::resolve_vault_path(vault));
        }
        Command::Rotate {
            list: true,
            json,
            vault,
            ..
        } if is_pq(vault) => {
            super::pq_commands::rotate_list(*json, &murk_cli::resolve_vault_path(vault));
        }
        Command::Exec {
            only,
            tag,
            clean_env,
            allow_reserved,
            vault,
            command,
        } if is_pq(vault) => super::pq_commands::exec(
            command,
            only,
            tag,
            *clean_env,
            *allow_reserved,
            &murk_cli::resolve_vault_path(vault),
        ),
        Command::Doctor { vault } if is_pq(vault) => {
            super::pq_commands::doctor(&murk_cli::resolve_vault_path(vault));
        }
        Command::Diff {
            git_ref,
            show_values,
            json,
            vault,
        } if is_pq(vault) => super::pq_diff::diff(
            git_ref,
            *show_values,
            *json,
            &murk_cli::resolve_vault_path(vault),
        ),
        Command::Mcp { vault, .. } if is_pq(vault) => super::pq_commands::refuse_agent("mcp"),
        Command::Agent { sub } => {
            let (name, vault) = agent_vault(sub);
            if !is_pq(vault) {
                return false;
            }
            let path = murk_cli::resolve_vault_path(vault);
            match sub {
                AgentCommand::Grant {
                    name,
                    only,
                    ttl,
                    renew,
                    out,
                    force,
                    ..
                } => super::pq_grants::mint(name, only, ttl, *renew, out.as_deref(), *force, &path),
                AgentCommand::Revoke {
                    name,
                    rotate,
                    values_from,
                    ..
                } => super::pq_grants::revoke(name, *rotate, values_from.as_deref(), &path),
                AgentCommand::Ls { json, .. } => super::pq_grants::ls(*json, &path),
                AgentCommand::Check { .. } => super::check::cmd_agent_check(&path),
                AgentCommand::Exec {
                    only,
                    allow_operator_key,
                    allow_reserved,
                    command,
                    ..
                } => super::pq_grants::exec(
                    command,
                    only,
                    *allow_operator_key,
                    *allow_reserved,
                    &path,
                ),
                _ => super::pq_commands::refuse_agent(&format!("agent {name}")),
            }
        }
        _ => return false,
    }
    true
}

/// The subcommand name and the vault of a `murk agent` command.
fn agent_vault(sub: &AgentCommand) -> (&'static str, &String) {
    match sub {
        AgentCommand::Plan { vault, .. } => ("plan", vault),
        AgentCommand::Exec { vault, .. } => ("exec", vault),
        AgentCommand::Grant { vault, .. } => ("grant", vault),
        AgentCommand::Init { vault, .. } => ("init", vault),
        AgentCommand::Ls { vault, .. } => ("ls", vault),
        AgentCommand::Revoke { vault, .. } => ("revoke", vault),
        AgentCommand::Connect { vault, .. } => ("connect", vault),
        AgentCommand::Disconnect { vault, .. } => ("disconnect", vault),
        AgentCommand::Check { vault } => ("check", vault),
    }
}

/// The post-quantum key `MURK_KEY` or `MURK_KEY_FILE` names, as a member
/// of the vault at `vault_path` ([`member`]).
pub(crate) fn member_of(vault_path: &str) -> Member {
    member(vault_path)
}

/// Open the vault at `vault_path` with this machine's key ([`open`]).
pub(crate) fn open_vault(vault_path: &str) -> (Member, Opened) {
    open(vault_path)
}

/// `murk verify --signature-only` of a post-quantum vault: the strict read,
/// the header checks and the signature under the vault's own `bindings`
/// entry for its signer, whose pair `MURK_TRUSTED_SIGNERS` must name. No
/// key, no trust file, nothing decrypted.
fn verify_signature_only(vault_path: &str) {
    let signer = try_or_die(vault4::verify_signature_only(Path::new(vault_path)));
    eprintln!(
        "{} signature verified by trusted signer {}",
        "ok".green().bold(),
        signer.dimmed()
    );
}

/// The post-quantum key `MURK_KEY` or `MURK_KEY_FILE` names, and no other:
/// with neither set the command stops. `vault_path` only words the refusal
/// of a legacy key on a vault that moved (see [`vault4::member_for`]).
fn member(vault_path: &str) -> Member {
    let key = try_or_die(murk_cli::resolve_key());
    try_or_die(vault4::member_for(
        Path::new(vault_path),
        key.expose_secret(),
    ))
}

/// Open the vault: its strict read, header, signature and trust-record
/// checks first, then this machine's key, then the decryption.
fn open(vault_path: &str) -> (Member, Opened) {
    open_repairing(vault_path, &[])
}

/// [`open`] for a command that replaces the private values named in
/// `repair` with values of its own: the load does not judge those, and reads
/// one only to see that a write leaves it as it is (SPEC.md, Value
/// encryption, V2, The way out).
fn open_repairing(vault_path: &str, repair: &[&str]) -> (Member, Opened) {
    let (me, opened) = open_repairing_deferred(vault_path, repair);
    record_open(vault_path, &me, &opened);
    (me, opened)
}

/// [`open_repairing`] without recording the load: a write that refuses on
/// what it reads then writes nothing. It records the load with
/// [`record_open`] before it saves.
fn open_repairing_deferred(vault_path: &str, repair: &[&str]) -> (Member, Opened) {
    if let Some(warning) = murk_cli::env_permission_warning() {
        eprintln!("{warning}");
    }
    let path = Path::new(vault_path);
    let pre = try_or_die(vault4::preflight(path));
    let me = member(vault_path);
    let opened = try_or_die(vault4::open_repairing(path, pre, &me, repair));
    for w in &opened.warnings {
        eprintln!("{} {w}", "warn".yellow().bold());
    }
    (me, opened)
}

/// Open the vault at `vault_path` with this machine's key without recording
/// the load yet: a command that refuses on what it reads then writes
/// nothing. It records the load with [`record_open`] before it saves.
pub(crate) fn open_deferred(vault_path: &str) -> (Member, Opened) {
    if let Some(warning) = murk_cli::env_permission_warning() {
        eprintln!("{warning}");
    }
    let path = Path::new(vault_path);
    let pre = try_or_die(vault4::preflight(path));
    let me = member(vault_path);
    let opened = try_or_die(vault4::open_unrecorded(path, pre, &me));
    for w in &opened.warnings {
        eprintln!("{} {w}", "warn".yellow().bold());
    }
    (me, opened)
}

/// Record the load of a vault [`open_deferred`] opened.
pub(crate) fn record_open(vault_path: &str, me: &Member, o: &Opened) {
    try_or_die(vault4::record_open(Path::new(vault_path), o, me));
}

/// Take the vault lock for a keyed write. With no key named (`MURK_KEY` or
/// `MURK_KEY_FILE`) the command stops first, so a refused write creates no
/// lock file and leaves an existing one alone (see
/// [`murk_cli::lock_for_write`]).
pub(crate) fn lock(vault_path: &str) -> murk_cli::vault::VaultLock {
    try_or_die(murk_cli::lock_for_write(vault_path))
}

pub(crate) fn save(vault_path: &str, o: &Opened, me: &Member, changes: &Changes) {
    try_or_die(vault4::save(Path::new(vault_path), o, me, changes)).report();
}

// ── init --pq ──

/// The post-quantum key `MURK_KEY` or `MURK_KEY_FILE` names, or a new one.
/// A legacy key there is refused, naming the variable.
///
/// No stored key is ever read. A key stored for this vault (here or in a
/// sibling worktree) but not loaded, or a key path murk could not check,
/// stops init as it stops `murk init` (see `init::stop_at_unloaded_key`):
/// init never makes a second identity beside one the operator has. A new
/// key is stored, and init says how to load it (see
/// `init::point_at_new_key`).
fn init_key(vault_name: &str) -> Member {
    if let Some((key, source)) = try_or_die(vault4::env_key()) {
        let seed = vault4::seed_from_key_text(key.expose_secret()).unwrap_or_else(|_| {
            die(
                &format!(
                    "{source} holds a key that is not post-quantum. murk init --pq makes or reuses only a post-quantum key (AGE-SECRET-KEY-PQ-1…)"
                ),
                1,
            )
        });
        eprintln!("{} using the post-quantum key from {source}", "◆".magenta());
        return Member::new(seed);
    }
    match try_or_die(murk_cli::find_stored_key_path(vault_name)) {
        murk_cli::StoredKey::Absent => {}
        murk_cli::StoredKey::Present(path) => super::init::stop_at_unloaded_key(&path, true),
        murk_cli::StoredKey::Unknown(path) => super::init::stop_at_unloaded_key(&path, false),
    }
    eprintln!("{} generating a post-quantum key...", "◆".magenta());
    let seed = murk_cli::pq::MemberSeed::generate();
    let phrase = try_or_die(murk_cli::recovery::pq_phrase(&seed));
    let key_path = super::init::store_key(vault_name, &seed.identity_string());
    eprintln!();
    eprintln!(
        "{} {}",
        "⚠".yellow(),
        "RECOVERY WORDS — WRITE THESE DOWN AND STORE SAFELY:"
            .yellow()
            .bold()
    );
    eprintln!("  {}", phrase.as_str().bold());
    eprintln!(
        "  {}",
        "never put `pq` in front of an old recovery phrase: generate a new post-quantum key instead"
            .dimmed()
    );
    eprintln!();
    // After the words: if this fails, the words are already shown.
    super::init::point_at_new_key(&key_path);
    Member::new(seed)
}

/// Print the key bundle and the full pair it carries.
fn print_bundle(me: &Member) {
    eprintln!(
        "  recipient {}\n  signer    {}",
        me.recipient_fp(),
        me.signer_fp()
    );
    eprintln!(
        "  {}",
        "a member authorizes you with this bundle; check the pair above with them out of band"
            .dimmed()
    );
    println!("{}", try_or_die(me.bundle()));
}

fn init(vault_name: &str) {
    let vault_path = Path::new(vault_name);
    if vault_path.exists() {
        // A 3.x vault's key slot is that vault's: never make or store a
        // post-quantum key in it.
        if !vault4::is_pq_file(vault_path) {
            die(
                &format!(
                    "{vault_name} is not a post-quantum vault. murk init --pq makes a new post-quantum vault where no vault file is (choose another path with --vault), or prints your key bundle for an existing post-quantum vault"
                ),
                1,
            );
        }
        eprintln!("{}", format!("{vault_name} already exists").dimmed());
        let me = init_key(vault_name);
        let member = vault4::read(vault_path).is_ok_and(|(_, h)| h.lists(&me.fp));
        if member {
            eprintln!("{} your key is a member of {vault_name}", "◆".magenta());
        } else {
            eprintln!(
                "{} not a member yet: hand this key bundle to a member",
                "⚠".yellow()
            );
        }
        print_bundle(&me);
        return;
    }
    let me = init_key(vault_name);
    let name = prompt("Enter your name or email", None);
    if name.is_empty() {
        die(&"name is required", 1);
    }
    try_or_die(vault4::create(vault_path, &me, &name));
    eprintln!();
    eprintln!(
        "{} post-quantum vault initialized — added {} as recipient",
        "◆".magenta(),
        murk_cli::terminal_text(&name, false).bold()
    );
    print_bundle(&me);
    eprintln!("  {}", "run: murk add KEY".dimmed());
}

/// `murk init --pq --from-copy`: give the copy at `vault_path` its own
/// vault id after a review at the terminal (SPEC.md rule 7, Giving a copy
/// its own id).
fn from_copy(vault_path: &str, re_add: &[String], yes: bool) {
    let path = Path::new(vault_path);
    if !path.exists() {
        die(
            &format_args!("{vault_path} does not exist: nothing to copy"),
            1,
        );
    }
    if !vault4::is_pq_file(path) {
        if murk_cli::vault::read(path).is_ok_and(|v| v.version.starts_with("3.")) {
            die(
                &format_args!(
                    "{vault_path} is a 3.x vault. `--from-copy` copies a post-quantum vault. To move a 3.x vault to post-quantum keys with its members, groups and trust records, run `murk circle migrate`"
                ),
                1,
            );
        }
        die(
            &format_args!(
                "{vault_path} is not a post-quantum vault. murk init --pq --from-copy gives a copy of a post-quantum vault its own id; a 3.x vault has none to give"
            ),
            1,
        );
    }
    let tty = super::pq_members::open_tty();
    try_or_die(vault4::copy::gates(yes, tty.is_some()));
    let Some(mut tty) = tty else {
        unreachable!("gates refuse without a terminal")
    };
    let _lock = lock(vault_path);
    let me = member(vault_path);
    let new_id = try_or_die(vault4::copy::from_copy(path, &me, re_add, |r| {
        use std::fmt::Write as _;
        let t = |s: &str| murk_cli::terminal_text(s, false).into_owned();
        let mut text = format!(
            "{} give {vault_path} its own vault id\n  it carries vault id {} at counter {}\n  signed by {}\n    recipient {}\n    signer {}\n  members:\n",
            "◆".magenta(),
            r.old_id,
            r.generation,
            t(r.signer_name.as_deref().unwrap_or("(no name)")),
            r.signer.0,
            r.signer.1
        );
        for m in &r.members {
            let _ = writeln!(
                text,
                "    {}\n      recipient {}\n      signer {}",
                t(m.name.as_deref().unwrap_or("(no name)")),
                m.recipient,
                m.signer.as_deref().unwrap_or("(no bindings entry)")
            );
        }
        if !r.old_facts.is_empty() {
            let _ = writeln!(text, "  this machine's records for vault {}:", r.old_id);
            for f in &r.old_facts {
                let _ = writeln!(
                    text,
                    "    {} ({}): {}",
                    t(f.name.as_deref().unwrap_or("(no name)")),
                    f.key,
                    f.fact
                );
            }
        }
        for (k, name) in &r.re_add {
            let who = name.as_deref().map_or_else(
                || "the copy gives it no name".to_string(),
                |n| format!("the copy names it {:?}", t(n)),
            );
            let _ = writeln!(
                text,
                "  {k} ({who}) was removed from vault {}: --re-add keeps it",
                r.old_id
            );
        }
        for g in &r.dropped_grants {
            let _ = writeln!(
                text,
                "  agent grant {} is dropped: grant it again after",
                t(g)
            );
        }
        let _ = writeln!(
            text,
            "  the new vault keeps these members, groups, the schema, every shared and group value and your own private values, under new keys. Other members' private values, agent grants and their copies are not carried"
        );
        text.push_str("Do these pairs match what the members told you, and give this vault its own id? [y/N]: ");
        let mut ask = |text: &str| -> bool {
            if write!(tty, "{text}").and_then(|()| tty.flush()).is_err() {
                return false;
            }
            // One byte at a time, so that no later answer is read ahead and
            // lost.
            let mut line = Vec::new();
            for b in std::io::Read::bytes(&tty) {
                match b {
                    Ok(b'\n') => break,
                    Ok(c) => line.push(c),
                    Err(_) => return false,
                }
            }
            matches!(
                String::from_utf8_lossy(&line)
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "y" | "yes"
            )
        };
        if !ask(&text) {
            return None;
        }
        // Each value the old id's records refuse is asked about on its own;
        // one not kept is left out of the copy.
        Some(
            r.values
                .iter()
                .map(|l| {
                    ask(&format!(
                        "  {}\nCopy this value into the new vault anyway? [y/N]: ",
                        t(l)
                    ))
                })
                .collect(),
        )
    }));
    eprintln!(
        "{} {vault_path} is now vault {new_id}, at counter 1. Commit it, and have each member run `murk trust` on it",
        "◆".magenta()
    );
}

// ── values ──

fn export(tags: &[String], json: bool, allow_reserved: bool, vault_path: &str) {
    super::secrets::strict_guard_plaintext_stdout(
        "pipe to a process instead, e.g. eval \"$(murk export)\"",
    );
    let (header, murk, pubkey, mut values) = match super::pq_grants::grant_load(vault_path) {
        Some((me, g)) => {
            let (header, murk) = super::pq_grants::grant_projection(&me, &g);
            let values = super::pq_grants::grant_values(&g, tags);
            (header, murk, me.recipient.to_string(), values)
        }
        None => {
            let (me, o) = open(vault_path);
            let (header, murk) = projection(&o, &me);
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
            (header, murk, me.recipient.to_string(), values)
        }
    };
    super::secrets::apply_agent_policy(
        &mut values,
        &header,
        murk_cli::agent_policy_applies(&murk, &pubkey),
    );
    values.retain(|k, _| {
        let ok = is_valid_key_name(k);
        if !ok {
            eprintln!("{} skipping unsafe key name: {}", "⚠".yellow(), k.bold());
        }
        ok
    });
    refuse_reserved(values.keys(), allow_reserved);
    if json {
        // Controlled boundary: JSON export writes plaintext to stdout.
        #[cfg_attr(dylint_lib = "murk_lints", allow(secret_uncontrolled_escape))]
        let map: serde_json::Map<String, serde_json::Value> = values
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.to_string())))
            .collect();
        println!("{}", serde_json::to_string_pretty(&map).unwrap());
    } else {
        for (k, v) in &values {
            let quoted = Zeroizing::new(v.replace('\'', "'\\''"));
            println!("export {k}='{}'", quoted.as_str());
        }
    }
}

fn get(key: &str, vault_path: &str) {
    super::secrets::strict_guard_plaintext_stdout("use `murk exec` to pass it to a process");
    if let Some((me, g)) = super::pq_grants::grant_load(vault_path) {
        let (header, murk) = super::pq_grants::grant_projection(&me, &g);
        try_or_die(murk_cli::enforce_agent_policy(
            &header,
            &murk,
            &me.recipient.to_string(),
            &[key.to_string()],
        ));
        match g.values.get(key) {
            Some(v) if std::io::IsTerminal::is_terminal(&std::io::stdout()) => {
                println!("{}", murk_cli::terminal_text(v, true));
            }
            Some(v) => println!("{}", v.as_str()),
            None => die(&format_args!("key not found: {}", key.bold()), 1),
        }
        return;
    }
    let (me, o) = open(vault_path);
    let (header, murk) = projection(&o, &me);
    // An agent grant is held to the policy; an operator only under
    // self-scope. Fails closed before any value is printed.
    try_or_die(murk_cli::enforce_agent_policy(
        &header,
        &murk,
        &me.recipient.to_string(),
        &[key.to_string()],
    ));
    match o.get(key) {
        // A terminal would act on escape sequences in the value; a pipe
        // gets the exact bytes.
        Some(v) if std::io::IsTerminal::is_terminal(&std::io::stdout()) => {
            println!("{}", murk_cli::terminal_text(v, true));
        }
        Some(v) => println!("{v}"),
        None => die(&format_args!("key not found: {}", key.bold()), 1),
    }
}

/// The 3.0 view of a 4.0 header alone: no secrets, no meta.
pub(crate) fn header_view(v: &vault4::Vault4) -> types::Vault {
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

/// The 3.0 secret helpers' view of an opened 4.0 vault: the header with
/// each private value keyed by its recipient string, and the values this
/// member reads.
pub(crate) fn projection(o: &Opened, me: &Member) -> (types::Vault, types::Murk) {
    let to_key = |fp: &str| -> String {
        o.header
            .recipients
            .iter()
            .find(|(_, f)| murk_cli::pq::Fingerprint::from_bytes(*f).to_string() == fp)
            .map(|(r, _)| r.to_string())
            .unwrap_or_else(|| fp.to_string())
    };
    let b = &o.file.body;
    let secrets = b
        .secrets
        .iter()
        .map(|(k, e)| {
            let mut e = e.clone();
            e.private = e
                .private
                .into_iter()
                .map(|(fp, v)| (to_key(&fp), v))
                .collect();
            (k.clone(), e)
        })
        .collect();
    let header = types::Vault {
        secrets,
        ..header_view(&o.file)
    };
    let me_key = me.recipient.to_string();
    let mut murk = types::Murk {
        values: o.values.clone().into_iter().collect(),
        grouped: o
            .grouped
            .iter()
            .map(|(k, g)| (k.clone(), g.clone().into_iter().collect()))
            .collect(),
        private: o
            .private
            .iter()
            .map(|(k, v)| (k.clone(), HashMap::from([(me_key.clone(), v.clone())])))
            .collect(),
        groups: o
            .meta
            .groups
            .iter()
            .map(|(g, m)| (g.clone(), m.iter().map(|fp| to_key(fp)).collect()))
            .collect(),
        loaded_by: Some(me_key),
        ..types::Murk::default()
    };
    murk.recipients = o
        .meta
        .recipients
        .iter()
        .map(|(fp, n)| (to_key(fp), n.clone()))
        .collect();
    (header, murk)
}

/// The changes a 3.0 helper made to the projection, the agent policy
/// included.
pub(crate) fn changes_of(
    o: &Opened,
    me: &Member,
    header: &types::Vault,
    murk: &types::Murk,
) -> Changes {
    let me_key = me.recipient.to_string();
    let mut c = Changes::of(o);
    c.values = murk.values.clone().into_iter().collect();
    c.grouped = murk
        .grouped
        .iter()
        .filter(|(_, g)| !g.is_empty())
        .map(|(k, g)| (k.clone(), g.clone().into_iter().collect()))
        .collect();
    c.private = murk
        .private
        .iter()
        .filter_map(|(k, m)| Some((k.clone(), m.get(&me_key)?.clone())))
        .collect();
    c.schema = header.schema.clone();
    c.policy = header.policy.clone();
    c
}

fn add(
    key: &str,
    value: &str,
    desc: Option<&str>,
    example: Option<&str>,
    group: Option<&str>,
    scoped: bool,
    tags: &[String],
    rotated: bool,
    salvaged: Option<&(super::pq_salvage::SalvagedFrom<'_>, String)>,
    vault_path: &str,
) {
    super::secrets::require_key_name(key);
    let tier = super::secrets::resolve_secret_tier(group, scoped);
    let _lock = lock(vault_path);
    // Writing the key as a private value of this member replaces whatever
    // private value of it the vault holds, so the load does not judge that
    // one: the way out of a value another key wrote (V2).
    let repair: &[&str] = if tier == Some(murk_cli::SecretTier::Me) {
        &[key]
    } else {
        &[]
    };
    let (me, o) = open_repairing_deferred(vault_path, repair);
    let (mut header, mut murk) = projection(&o, &me);
    if rotated {
        refuse_unrotated(
            key,
            value,
            tier.as_ref(),
            (&header, &murk, &me.recipient.to_string()),
            exposed_holders(&o, &me, key),
        );
    }
    if let Some((s, commit)) = salvaged {
        let audience = match &tier {
            Some(murk_cli::SecretTier::Me) => salvage::Audience::Me,
            Some(murk_cli::SecretTier::Group(g)) => salvage::Audience::Group(g.clone()),
            _ => salvage::Audience::Everyone,
        };
        super::pq_salvage::add_check(s, commit, &o, key, &audience, value, vault_path);
    } else if !o.file.body.secrets.contains_key(key)
        && !o.file.body.schema.contains_key(key)
        && o.records().is_some_and(|r| {
            !r.removed.is_empty()
                || !r.pending_removals.is_empty()
                || !r.group_removals.is_empty()
                || !r.pending_group_removals.is_empty()
        })
    {
        eprintln!(
            "{} this machine recorded a removal from this vault. If this value comes from a revision from before it, add it with the command `murk salvage` prints, so it keeps its rotation debt",
            "warn".yellow().bold()
        );
    }
    let write = try_or_die(murk_cli::set_secret(
        &mut header,
        &mut murk,
        key,
        value,
        desc,
        example,
        tier.as_ref(),
        tags,
        &me.recipient.to_string(),
    ));
    // `--rotated` states that the value was rotated at its source: the only
    // write besides `murk rotate` that clears the key's `revoked_at` (SPEC.md,
    // Adding values again). It clears that key's mark and no other, and only
    // for a write that rotates it (see `refuse_unrotated`).
    if rotated && let Some(entry) = header.schema.get_mut(key) {
        entry.revoked_at = None;
    }
    // A value salvage marked keeps its debt: the add sets `revoked_at`, and
    // only `murk rotate` or `--rotated` clears it (SPEC.md, Adding values
    // again).
    if salvaged.is_some()
        && let Some(entry) = header.schema.get_mut(key)
        && entry.revoked_at.is_none()
    {
        entry.revoked_at = Some(murk_cli::time::UtcTime::now().format());
    }
    let mut changes = changes_of(&o, &me, &header, &murk);
    if rotated {
        changes.rotated.insert(key.to_string());
    }
    record_open(vault_path, &me, &o);
    save(vault_path, &o, &me, &changes);
    let label: String = write.tiers.iter().map(tier_label).collect();
    eprintln!("{} added {}{label}", "◆".magenta(), key.bold());
}

/// Refuse `--rotated` for a write that rotates nothing the mark waits for
/// (SPEC.md, M15, Adding values again), before anything is written. The mark
/// of a key is owed for its shared or group value, which 3.x history exposes:
///
/// - A personal override (`--group me`, `--scoped`) replaces neither, so
///   `--rotated` with one is refused. The exception is a write with no tier
///   flag to a key that holds no shared or group value and the writer's own
///   override: that override is the value that carries the mark.
/// - A value equal to the plaintext the key holds now was not rotated.
/// - Another member's still-exposed carried override of the key
///   (`other_owners`, the members' names) keeps its exposed value, and a
///   write of the writer's, to whatever tier, does not rotate it: while one
///   is stored, `--rotated` is refused. An override written after the move
///   was never exposed and does not count.
/// - A write to the shared tier or a group leaves the writer's own override
///   as it is, so for a key whose only value is that override it rotates
///   nothing the mark waits for: the write that replaces the override is the
///   one with no tier flag.
/// - Nor does a write to a value the key holds besides it rotate the writer's
///   own still-exposed carried override (`own_exposed`): the writer replaces
///   that override first.
fn refuse_unrotated(
    key: &str,
    value: &str,
    tier: Option<&murk_cli::SecretTier>,
    (header, murk, me): (&types::Vault, &types::Murk, &str),
    (other_owners, own_exposed): (Vec<String>, bool),
) {
    if tier == Some(&murk_cli::SecretTier::Me) {
        die(
            &format_args!(
                "--rotated does not apply to a personal override (--group me, --scoped) of {}: an override replaces no shared or group value, which is what the owed rotation waits for. Nothing was changed",
                key.bold()
            ),
            1,
        );
    }
    let held = murk_cli::key_tiers(header, murk, key, me);
    let writes_override = tier.is_none() && !held.shared && held.groups.is_empty();
    let own = murk
        .private
        .get(key)
        .and_then(|m| m.get(me))
        .filter(|_| writes_override);
    let unchanged = murk
        .values
        .get(key)
        .into_iter()
        .chain(murk.grouped.get(key).into_iter().flat_map(|m| m.values()))
        .chain(own)
        .any(|current| current.as_str() == value);
    if unchanged {
        die(
            &format_args!(
                "--rotated states that {} was rotated at its source, but the value you gave is the one it holds now. Nothing was changed. Give the new value, or leave out --rotated",
                key.bold()
            ),
            1,
        );
    }
    if !other_owners.is_empty() {
        die(
            &format_args!(
                "--rotated does not apply to {}: other members still hold personal overrides of it that 3.x history exposed ({}), which this write does not rotate, and the owed rotation covers them. The mark clears when --rotated is written once each of them has replaced their override with a new value or removed it. Nothing was changed",
                key.bold(),
                other_owners.join(", ")
            ),
            1,
        );
    }
    let base = held.shared || !held.groups.is_empty() || !held.foreign_groups.is_empty();
    if tier.is_some() && !base && held.own_override {
        die(
            &format_args!(
                "--rotated does not apply to a write of {} to everyone or a group: its only value is your personal override, which this write leaves as it is. The mark clears with the write that replaces your override: murk add {} --rotated, with no tier flag, and a new value. Nothing was changed",
                key.bold(),
                key
            ),
            1,
        );
    }
    if base && own_exposed {
        die(
            &format_args!(
                "--rotated does not apply to a write of {}: your own personal override of it is still the value 3.x history exposed, and this write leaves it as it is. Replace it first with a new value (murk add {} --group me), then write {} with --rotated. Nothing was changed",
                key.bold(),
                key,
                key
            ),
            1,
        );
    }
}

/// The members whose personal override of `key` is a still-exposed carried
/// override ([`murk_cli::migration::stage::exposed_overrides`]): the value
/// 3.x history exposes, which no write of theirs has replaced. The names of
/// those other than `me`, and whether `me` is one. An override written after
/// the move was never exposed, and an agent grant's copy of the shared value
/// is no override of a member, so neither counts.
fn exposed_holders(o: &Opened, me: &Member, key: &str) -> (Vec<String>, bool) {
    let mine = murk_cli::pq::Fingerprint::from_bytes(me.fp).to_string();
    let exposed = murk_cli::migration::stage::exposed_overrides(&o.file.body, key);
    let own = exposed.contains(&mine);
    let others = exposed
        .into_iter()
        .filter(|owner| *owner != mine)
        .map(|owner| owner_name(Some(o), &owner))
        .collect();
    (others, own)
}

/// The display name of the member with recipient fingerprint `fp` (as the
/// vault writes it): its name when the meta is open, else the short form of
/// the fingerprint.
pub(crate) fn owner_name(o: Option<&Opened>, fp: &str) -> String {
    o.and_then(|o| o.meta.recipients.get(fp)).map_or_else(
        || match fp.parse::<murk_cli::pq::Fingerprint>() {
            Ok(f) => format!("recipient {}", f.short()),
            Err(_) => murk_cli::terminal_text(fp, false).into_owned(),
        },
        |n| murk_cli::terminal_text(n, false).into_owned(),
    )
}

/// As 3.0's `murk rm`: the shared value, this member's own override and
/// the group values it reads go; other members' overrides stay (only they
/// can remove them), and a key that holds only those is refused. The
/// schema entry goes with the key, or stays, with its marks, while another
/// member's override of the key stays.
fn rm(key: &str, vault_path: &str) {
    let _lock = lock(vault_path);
    let (me, o) = open(vault_path);
    if !o.file.body.secrets.contains_key(key) && !o.file.body.schema.contains_key(key) {
        die(&format_args!("key not found: {}", key.bold()), 1);
    }
    let (mut header, mut murk) = projection(&o, &me);
    let pubkey = me.recipient.to_string();
    let tiers = murk_cli::key_tiers(&header, &murk, key, &pubkey);
    try_or_die(murk_cli::check_foreign_groups(key, &tiers));
    let holds_others = header
        .secrets
        .get(key)
        .is_some_and(|e| e.private.keys().any(|k| *k != pubkey));
    if holds_others && !tiers.shared && tiers.groups.is_empty() && !tiers.own_override {
        die(
            &format_args!(
                "{key} holds other recipients' personal overrides, which only they can remove"
            ),
            1,
        );
    }
    murk_cli::remove_secret(&mut header, &mut murk, key);
    let changes = changes_of(&o, &me, &header, &murk);
    save(vault_path, &o, &me, &changes);
    eprintln!("{} removed {}", "◆".magenta(), key.bold());
}

fn describe(
    key: &str,
    description: &str,
    example: Option<&str>,
    tags: &[String],
    vault_path: &str,
) {
    let _lock = lock(vault_path);
    let (me, o) = open(vault_path);
    let (mut header, murk) = projection(&o, &me);
    try_or_die(murk_cli::require_group_access(
        &header,
        &murk,
        key,
        &me.recipient.to_string(),
    ));
    murk_cli::describe_key(&mut header, key, description, example, tags, None, None);
    let changes = changes_of(&o, &me, &header, &murk);
    save(vault_path, &o, &me, &changes);
    eprintln!("{} described {}", "◆".magenta(), key.bold());
}

/// `murk trust` on a post-quantum vault: a first trust decision on a fresh
/// machine, or the recovery of rule 7 when this machine's trust records for
/// the vault are lost. Shows the vault id, the counter, the signer's full
/// pair and every recipient's full pair, and asks (or takes `--yes`).
fn trust(yes: bool, re_add: &[String], vault_path: &str) {
    // A `MURK_TRUSTED_SIGNERS` murk cannot use refuses every path below,
    // before any of them asks or writes anything (rule 8). `--print-key`,
    // `--unverify` and `--forget-branch` do not depend on the variable, and
    // are handled before this.
    try_or_die(vault4::trust_signers_usable(Path::new(vault_path)));
    if trust_move(yes, re_add, vault_path) {
        return;
    }
    // A vault that is another move than the one this machine recorded
    // (SPEC.md, M10, Recovery from a recorded losing switch).
    if super::pq_recover::trust_recovery(yes, re_add, vault_path) {
        return;
    }
    // Rule 6 and the collision rule are checked from the header before the
    // key is read, so a key of the other kind gets their refusal. The loss
    // state goes on to `murk trust`'s recovery.
    if let Some((_, id)) = murk_cli::pqtrust::vault_header(Path::new(vault_path))
        && let Err(refusal) = murk_cli::pqtrust::read(vault_path, &id)
        && !murk_cli::pqtrust::is_lost(vault_path, &id)
    {
        die(&refusal, 1);
    }
    let me = member(vault_path);
    let path = Path::new(vault_path);
    // The vault lock, as for 3.x: a save between the review and the
    // records would leave the mark on the revision reviewed.
    let _lock = lock(vault_path);
    // A vault that moved from 3.x: each statement, for information only
    // (SPEC.md, M12, A machine with no records for the vault id).
    let moved = vault4::read(path)
        .map(|(v, _)| murk_cli::migration::review::statement_lines(&v))
        .unwrap_or_default();
    let show = |r: &vault4::Review| {
        eprintln!("{} {vault_path}", "trust".bold());
        if r.lost {
            eprintln!(
                "  {}",
                "this machine's post-quantum trust records for this vault are lost: murk trusts it again from scratch, and the removals, confirmations and marks it recorded are gone"
                    .yellow()
            );
        }
        eprintln!("  vault id   {}", r.vault_id);
        if let Some(old) = &r.legacy_pin {
            eprintln!(
                "  {}",
                format!(
                    "this machine's pin for this path names 3.x vault {old}, not {}: a move to post-quantum keys keeps the vault id, so this is another vault, and the records of {old} do not apply to it",
                    r.vault_id
                )
                .yellow()
            );
        }
        if !moved.is_empty() {
            eprintln!(
                "  {}",
                "this vault moved from 3.x: each statement hands a legacy key over to a post-quantum key (shown for information; this machine judges no move here)"
                    .yellow()
            );
            for line in &moved {
                eprintln!("    {}", murk_cli::terminal_text(line, false));
            }
        }
        if let Some(old) = &r.replaces {
            eprintln!(
                "  {}",
                format!(
                    "this machine knows vault id {old} at this path, not {}: this is another vault id, and its new keys are judged by the records of {old}",
                    r.vault_id
                )
                .yellow()
            );
            eprintln!(
                "  {}",
                format!(
                    "values are not compared across vault ids: no value, digest, absent name or retired digest of vault {old} judges vault {}",
                    r.vault_id
                )
                .yellow()
            );
            for line in &r.names {
                eprintln!("  {}", murk_cli::terminal_text(line, false));
            }
        }
        eprintln!("  counter    {}", r.generation);
        eprintln!(
            "  signed by  {}\n             recipient {}\n             signer    {}",
            murk_cli::terminal_text(r.signer_name.as_deref().unwrap_or("(no name)"), false),
            r.signer.0,
            r.signer.1
        );
        eprintln!("  recipients");
        for m in &r.members {
            eprintln!(
                "    {}\n      recipient {}\n      signer    {}",
                murk_cli::terminal_text(m.name.as_deref().unwrap_or("(no name)"), false),
                m.recipient,
                m.signer
                    .as_deref()
                    .unwrap_or("(no bindings entry in this revision)")
            );
        }
        if r.own {
            eprintln!(
                "  {}",
                "the signer's pair is your own: derived from your key on each run, never stored as verified, so murk does not ask you to verify it"
                    .dimmed()
            );
        }
        // The key and the name the vault gives it, beside each other: the
        // key is what is lifted, the name is the vault's own word.
        for (k, listed) in &r.re_add {
            if *listed {
                let named = r
                    .members
                    .iter()
                    .find(|m| m.recipient == *k)
                    .and_then(|m| m.name.as_deref());
                match named {
                    Some(n) => eprintln!(
                        "  re-add     {k} (the vault names it {})",
                        murk_cli::terminal_text(&format!("{n:?}"), false)
                    ),
                    None => eprintln!("  re-add     {k} (the vault gives it no name)"),
                }
            } else {
                eprintln!(
                    "  re-add     {k}: this vault does not list it; it can be listed again on this machine, and the vault file is unchanged"
                );
            }
        }
        for line in &r.chain {
            eprintln!("  {}", murk_cli::terminal_text(line, false).yellow());
        }
        if !r.new_keys.is_empty() {
            eprintln!("  new audience keys");
        }
        for k in &r.new_keys {
            for (i, line) in k.lines().into_iter().enumerate() {
                let line = format!("    {line}");
                if k.needs_person() || (i > 1 && k.maker_joins()) {
                    eprintln!("{}", line.yellow());
                } else {
                    eprintln!("{line}");
                }
            }
        }
        for c in &r.standings {
            eprintln!("  {}", murk_cli::terminal_text(c, false).yellow());
        }
        for l in &r.deleted_groups {
            eprintln!("  {}", murk_cli::terminal_text(l, false).yellow());
        }
        if !r.values.is_empty() {
            eprintln!("  changed values (accepting records them as this machine's latest)");
        }
        for l in &r.values {
            eprintln!("    {}", murk_cli::terminal_text(l, false).yellow());
        }
        if r.at_limit {
            eprintln!(
                "  {}",
                "this vault's counter is at 2^53 - 1: this machine will not be able to write it again"
                    .yellow()
            );
        }
        if let Some(note) = &r.places {
            eprintln!("  {}", murk_cli::terminal_text(note, false).yellow());
        }
    };
    let places_note = std::cell::RefCell::new(None::<String>);
    // Who cannot answer the outsider question: `murk trust` refuses a key
    // made outside its audience there before it writes anything (rule 9),
    // and an id change at a pinned path (rule 7).
    let unattended = cannot_ask(yes);
    let outcome = try_or_die(vault4::trust(
        path,
        &me,
        re_add,
        unattended,
        |r| {
            show(r);
            places_note.replace(r.places.clone());
            eprintln!(
                "  {}",
                "check the signer's pair with them out of band before you trust it".dimmed()
            );
            // A key that needs a person reaches here only at a terminal,
            // outside agent context and MURK_STRICT, without --yes.
            let asked: Vec<String> = r
                .new_keys
                .iter()
                .filter(|k| k.needs_person())
                .map(|k| k.refusal())
                .chain(r.old_refusals.iter().cloned())
                .chain(r.uncompared.iter().cloned())
                .collect();
            if !asked.is_empty() {
                for l in &asked {
                    eprintln!("  {}", l.yellow());
                }
                return confirm("Trust this vault despite what is shown above?");
            }
            if yes {
                return true;
            }
            // As for 3.x: only a terminal answers the trust question.
            super::trust::confirmed("Trust this vault?")
        },
        |r| {
            if r.already {
                eprintln!(
                    "{} {vault_path} is already trusted on this machine; nothing is recorded but your answer below",
                    "◆".magenta()
                );
            }
            // The verification question: separate from the trust decision,
            // never under --yes, and only at a terminal.
            if yes {
                return None;
            }
            let name = r.signer_name.as_deref().unwrap_or("the signer");
            super::pq_members::compare(
                &murk_cli::terminal_text(name, false),
                &r.signer.0,
                &r.signer.1,
            )
        },
    ));
    match outcome {
        vault4::Trusted::Declined => die(&"not trusted; nothing was written", 1),
        vault4::Trusted::Already => {}
        vault4::Trusted::Recorded => {
            eprintln!("{} trusted {vault_path}", "◆".magenta());
            if let Some(note) = places_note.borrow().as_ref() {
                eprintln!("  {}", murk_cli::terminal_text(note, false));
            }
        }
    }
}

/// The person's choice, at a terminal, of the 3.x pin that judges a move at
/// a place with no anchor (SPEC.md, Which 3.x records judge a move). The
/// list shows each pin's file, counter, signers and branch marks, never
/// anything from the candidate vault.
fn choose_anchor(id: &str, pins: &[String]) -> String {
    let choices = try_or_die(murk_cli::migration::review::pin_choices(id, pins));
    eprintln!(
        "{} vault {id} has 3.x trust records at other places on this machine, and none for this path. Choose the one that judges this move:",
        "trust".bold()
    );
    for (i, c) in choices.iter().enumerate() {
        for line in c.lines(i + 1) {
            eprintln!("  {}", murk_cli::terminal_text(&line, false));
        }
    }
    eprint!("Which of them judges this move? [1-{}]: ", choices.len());
    std::io::Write::flush(&mut std::io::stderr()).ok();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).unwrap_or(0);
    match line.trim().parse::<usize>() {
        Ok(n) if (1..=choices.len()).contains(&n) => choices[n - 1].file.clone(),
        _ => die(&"no pin was chosen; nothing was changed", 1),
    }
}

/// Whether the vault of id `id` at `vault_path` is another vault than the one
/// the pin at the path names (SPEC.md, M11, and rule 7, Another vault id at a
/// pinned path): the pin names a 3.x vault of another id, or a post-quantum
/// vault of another id, and this machine's trust file for `id` does not list
/// this exact place. Such a vault is never judged as a move or reviewed as a
/// recovery: the review of another vault takes it.
pub(super) fn other_vault_at_path(vault_path: &str, id: &str) -> bool {
    try_or_die(murk_cli::pqtrust::pinned_legacy_other(vault_path, id)).is_some()
        || murk_cli::pqtrust::pinned_other(vault_path, id).is_some()
}

/// `murk trust` of a switch at a vault id this machine holds as 3.x
/// (SPEC.md, M6 and M14): the migration judgement, then a question at a
/// terminal. A switch the judgement accepts is recorded. One it refuses for
/// what only a person can decide (a base that cannot be found, a statement
/// this machine cannot prove, an audience it could not compare) is shown in
/// full and accepted only at a terminal, on the reviewer's word, never under
/// `--yes`, in agent context, under `MURK_STRICT` or with no terminal. Every
/// hard refusal (a signature, the vault id, a key collision, a stale
/// statement, a change the comparison with the 3.x revision found, every cut
/// of the 3.x records) stays a refusal. At a place with no anchor the person chooses
/// which 3.x pin judges the move. Returns whether the vault was such a move.
#[allow(clippy::too_many_lines)] // the review, then its question
fn trust_move(yes: bool, re_add: &[String], vault_path: &str) -> bool {
    let path = Path::new(vault_path);
    let Some((true, id)) = murk_cli::pqtrust::vault_header(path) else {
        return false;
    };
    // A vault whose id is not the id the pin at this path names is another
    // vault, never judged as a move, whatever its `migrated` says
    // (SPEC.md, M11): the review of another vault takes it.
    if other_vault_at_path(vault_path, &id) {
        return false;
    }
    let migrated = vault4::read(path).is_ok_and(|(v, _)| v.body.migrated.is_some());
    let mut chosen = None;
    match murk_cli::pqtrust::standing(vault_path, &id) {
        Ok(murk_cli::pqtrust::Standing::Move) => {}
        Ok(murk_cli::pqtrust::Standing::NoAnchor(pins)) => {
            // Nothing is judged without a person: the refusal of every load
            // names the pins, and only a terminal chooses among them.
            if !migrated || cannot_ask(yes).is_some() {
                die(&vault4::no_anchor_message(path, &id, &pins), 1)
            }
            chosen = Some(choose_anchor(&id, &pins));
        }
        Ok(murk_cli::pqtrust::Standing::Records) => return false,
        Err(e) => die(&e, 1),
    }
    if !migrated {
        return false;
    }
    if !re_add.is_empty() {
        die(
            &"`murk trust --re-add` does not take a switch this machine has not recorded. A key this machine recorded as removed is re-added in a 3.x checkout of the base commit with `murk trust --re-add KEY`, before the move is recorded",
            1,
        );
    }
    let me = member(vault_path);
    let _lock = lock(vault_path);
    let pre = try_or_die(vault4::preflight_trust(path, chosen.as_deref()));
    let opened = try_or_die(vault4::open_unrecorded(path, pre, &me));
    let Some(judged) = opened.judged_move() else {
        die(&"internal error: a move was not judged", 1);
    };
    eprintln!("{} {vault_path}", "trust".bold());
    eprintln!("  vault id   {}", opened.file.body.vault_id);
    if let Some(file) = &chosen {
        eprintln!(
            "  {}",
            format!("judged by the 3.x pin {file}, which you chose: it is not this path's own")
                .yellow()
        );
    }
    eprintln!(
        "  {}",
        "this vault moved from 3.x: each statement hands a legacy key over to a post-quantum key"
            .yellow()
    );
    eprintln!(
        "  base       {}",
        murk_cli::terminal_text(&judged.base_note, false)
    );
    eprintln!("  statements");
    for s in &judged.statements {
        eprintln!(
            "    {}\n      from      {}\n      standing  {}\n      recipient {}\n      signer    {}\n      {}",
            murk_cli::terminal_text(&s.name, false),
            murk_cli::terminal_text(&s.old, false),
            murk_cli::terminal_text(&s.standing, false),
            s.recipient,
            s.signer,
            if s.proven {
                "proven on this machine, and current"
            } else {
                "UNPROVEN on this machine, and current: the judgement refuses it, and accepting takes it on the signer's word"
            }
        );
    }
    if !judged.makers.is_empty() {
        eprintln!("  new audience keys");
        for line in &judged.makers {
            eprintln!("    {}", murk_cli::terminal_text(line, false));
        }
    }
    for line in &judged.grants_dropped {
        eprintln!(
            "  {}",
            format!(
                "drops the agent grant {}: ask an operator for a new grant after the move",
                murk_cli::terminal_text(line, false)
            )
            .yellow()
        );
    }
    let name_of = |fp: &str| {
        judged
            .statements
            .iter()
            .find(|s| s.recipient == fp)
            .map_or_else(|| fp.to_string(), |s| s.name.clone())
    };
    for (group, members) in &opened.meta.groups {
        let names: Vec<String> = members
            .iter()
            .map(|fp| murk_cli::terminal_text(&name_of(fp), false).into_owned())
            .collect();
        eprintln!(
            "  group {}: {}",
            murk_cli::terminal_text(group, false),
            names.join(", ")
        );
    }
    for line in &judged.unchecked {
        eprintln!("  {}", murk_cli::terminal_text(line, false).yellow());
    }
    for line in &judged.findings {
        eprintln!(
            "  {}",
            format!(
                "not accepted by the judgement: {}",
                murk_cli::terminal_text(line, false)
            )
            .yellow()
        );
    }
    let on_word = !judged.findings.is_empty() || !judged.unchecked.is_empty();
    // What accepting records on a person's word, and nothing else: a pair
    // this machine already holds keeps the standing it has.
    for line in &judged.on_word {
        eprintln!(
            "  {}",
            format!("accepting records {}", murk_cli::terminal_text(line, false)).yellow()
        );
    }
    if on_word {
        eprintln!(
            "  {}",
            "accepting rests on your word for each line above in yellow: what is shown as not compared or not accepted is taken as it is"
                .yellow()
        );
        // An unproven handover and an audience never compared are taken
        // only at a terminal outside CI (SPEC.md, M6, M7 and M14).
        if let Some(refusal) = murk_cli::migration::judge::ci_refusal(judged) {
            die(&refusal, 1);
        }
        if let Some(cause) = cannot_ask(yes) {
            die(
                &format_args!(
                    "refusing to take a move that the judgement does not accept under {cause}: nothing was changed. Pass your legacy key with --retiring-key FILE where it opens the 3.x revision, or run `murk trust` at a terminal"
                ),
                1,
            );
        }
    }
    if !yes {
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            die(
                &"murk trust needs confirmation\nreview the output above, then rerun with --yes",
                1,
            );
        }
        let question = if on_word {
            "Trust this vault despite what is shown above?"
        } else {
            "Trust this vault?"
        };
        if !confirm(question) {
            die(&"not trusted; nothing was written", 1);
        }
    }
    if opened.place.read_only() {
        die(
            &"not recorded: this place failed the lineage check, so its records are read-only. Nothing was written",
            1,
        );
    }
    match murk_cli::migration::judge::record_judged(path, judged) {
        Ok(None) => eprintln!("{} trusted {vault_path}", "◆".magenta()),
        Ok(Some(why)) => die(
            &format_args!(
                "not recorded: this move was not written to this machine's trust records ({why}). Nothing was written"
            ),
            1,
        ),
        Err(e) => die(&e, 1),
    }
    true
}

/// `murk trust --forget-branch B` on a post-quantum vault (SPEC.md rule 14,
/// The trust file's size): after a question that names B and what it
/// forgets, drop what this machine recorded for that branch. Asks at a
/// terminal only: never under `--yes`, in agent context or under
/// `MURK_STRICT`, and not with no terminal.
fn forget_branch_of(yes: bool, branch: &str, vault_path: &str) {
    let shown = murk_cli::terminal_text(branch, false);
    if let Some(cause) = cannot_ask(yes) {
        die(
            &format_args!(
                "refusing to forget branch {shown} under {cause}: nothing was changed. Run `murk trust --forget-branch {shown}` at a terminal"
            ),
            1,
        );
    }
    let done = try_or_die(vault4::forget_branch(Path::new(vault_path), branch, |f| {
        eprintln!("{} {vault_path}", "forget".bold());
        for line in f.lines() {
            eprintln!("  {}", murk_cli::terminal_text(&line, false));
        }
        confirm(&format!(
            "Forget what this machine recorded for branch {shown}?"
        ))
    }));
    match done {
        Some(_) => eprintln!("{} forgot branch {shown}", "◆".magenta()),
        None => die(&"not forgotten; nothing was changed", 1),
    }
}
