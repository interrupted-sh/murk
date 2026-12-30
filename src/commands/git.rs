// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use colored::Colorize;
use murk_cli::{DiffEntry, DiffKind, MergeDriverSetupStep, vault};
use serde::de::IgnoredAny;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process;

pub(crate) fn cmd_merge_driver(
    base_path: &str,
    ours_path: &str,
    theirs_path: &str,
    vault_path: Option<&str>,
) {
    let read = |what: &str, path: &str| {
        fs::read(path).unwrap_or_else(|e| die(&format_args!("reading {what} {path}: {e}"), 1))
    };
    let sides = [
        read("base", base_path),
        read("ours", ours_path),
        read("theirs", theirs_path),
    ];
    let target = Target::new(vault_path);
    if !target.known {
        eprintln!(
            "{} this merge driver line predates murk 0.14 and does not pass the file name (%P)\n  run murk setup-merge-driver again, so that messages name the file",
            "warn".yellow().bold()
        );
    }
    let (shown, arg) = (&target.name, &target.arg);
    // A post-quantum vault on any side is merged by its own driver, which
    // judges kinds from the headers: a 4.0 file is never read as 3.x. A side
    // whose header says 4.0 but that is no 4.0 vault is unreadable, as below.
    if murk_cli::vault4::merge::involves_pq(&[&sides[0], &sides[1], &sides[2]])
        && murk_cli::vault4::merge::pq_sides_parse(&[&sides[0], &sides[1], &sides[2]])
    {
        merge_pq(&sides, ours_path, vault_path, &target);
    }
    // murk never merges a vault as text, and never exits 0 with a file it
    // cannot read. Three vaults it reads are merged as vaults. Inputs none of
    // which is or could be a vault (`.murk.bak` holding notes, matched by
    // `.murk.*`) merge as text, as git does without a driver. Everything else
    // is refused with both sides between conflict markers, so a routine
    // `git add` cannot commit one side as the resolution.
    //
    // This is the one refused input that does not leave ours as it was. An
    // input that parses but fails authentication (see `run_merge_driver`)
    // leaves the working file equal to ours, byte for byte. An input that
    // cannot be parsed leaves conflict markers, which never load as a vault.
    // In both cases nothing is signed and the trust pin is unchanged.
    let parses = sides.each_ref().map(|side| parses_as_vault(side));
    if parses != [true; 3] {
        // Both branches created the vault (`murk init --vault .murk.staging`
        // on each): two separate vaults, which no merge can combine.
        if sides[0].iter().all(u8::is_ascii_whitespace) && parses[1] && parses[2] {
            refuse_add_add(ours_path, &sides[1], &sides[2], &target);
        }
        if !sides.iter().any(|side| could_be_vault(side)) {
            merge_as_text(base_path, ours_path, theirs_path, &sides, &target);
        }
        refuse_unreadable(ours_path, &sides, &target, parses.contains(&true));
    }
    let (ours_bytes, theirs_bytes) = (sides[1].clone(), sides[2].clone());
    let [base_contents, ours_contents, theirs_contents] = sides.map(|side| {
        String::from_utf8(side).unwrap_or_else(|_| die(&"a merge input is not UTF-8 text", 1))
    });

    // git runs the driver from the work-tree root and passes the vault's path
    // as %P; a driver configured before 0.14 has no %P, so fall back to the
    // configured default vault.
    let vault_path =
        vault_path.map_or_else(|| murk_cli::resolve_vault_path(".murk"), str::to_string);
    // What a refusal that writes nothing leaves, said plainly: git records a
    // conflict, but the file has no markers, so a routine `git add` would
    // commit ours and silently drop theirs.
    let ours_unchanged = [
        format!(
            "nothing was written: the working file {shown} is still ours, unchanged, and theirs was NOT merged"
        ),
        "committing it as it is drops their changes".to_string(),
    ];
    let keep_ours_or_theirs = format!(
        "to finish: keep ours (git checkout --ours -- {arg}) and redo their changes with murk, or take theirs (git checkout --theirs -- {arg})"
    );
    // The merge and its write of %A run under the trust pin lock (see
    // `run_merge_driver_into`): %A is written only if the trust state and %A
    // are as the merge read them, and a failure leaves %A as it was.
    let (output, written) = murk_cli::run_merge_driver_into(
        &base_contents,
        &ours_contents,
        &theirs_contents,
        &vault_path,
        Path::new(ours_path),
    )
    .unwrap_or_else(|e| {
        let mut lines = vec![e];
        if fs::read(ours_path).is_ok_and(|now| now == ours_bytes) {
            lines.extend(ours_unchanged.iter().cloned());
        } else {
            lines.push(format!(
                "the working file {shown} is no longer ours as git gave it, and theirs was NOT merged"
            ));
            lines.push("do not commit it as it is".into());
        }
        lines.push(keep_ours_or_theirs.clone());
        die(&lines.join("\n"), 1)
    });

    if let Some(reason) = output.needs_key
        && output.result.conflicts.is_empty()
    {
        // Without a key the merged vault keeps ours' meta and MAC, unsigned.
        // That is only sound when the merge changed nothing they cover and
        // theirs changed no encrypted meta (which would otherwise be dropped).
        // Write nothing and exit non-zero, so git records a conflict instead of
        // committing a vault that may fail verification or lose theirs' meta.
        // With conflicts the user must resolve and re-merge anyway, so that
        // path stays below.
        eprintln!(
            "{} MURK_KEY not available and {reason}",
            "error".red().bold()
        );
        for line in &ours_unchanged {
            eprintln!("  {line}");
        }
        eprintln!(
            "  to finish: set MURK_KEY or MURK_KEY_FILE, abort the merge (git merge --abort) and run it again"
        );
        process::exit(1);
    }

    // A merge that refuses an input (the common ancestor, ours or theirs
    // failed its authenticity check, or the sides are different vaults), one
    // numbered past the save counter's limit, one with a murk 0.13 side this
    // machine hasn't accepted, or one whose signed result this machine would
    // refuse, writes nothing: git keeps ours as the working file, byte for
    // byte, and nothing of a refused input reaches it.
    if let Some(refused) = output.result.conflicts.iter().find(|c| c.writes_nothing()) {
        // `first_write` is a refused result with its own advice below; show
        // it as the result, not by its internal name.
        let label = match refused.field.as_str() {
            "first_write" => "result",
            field => field,
        };
        eprintln!("{} {} — {}", "✕".red(), label.bold(), refused.reason);
        for line in &ours_unchanged {
            eprintln!("  {line}");
        }
        match refused.field.as_str() {
            "base" | "theirs" | "vault_id" => eprintln!(
                "  to finish: keep ours (git checkout --ours -- {arg}), then make the intended change with murk. Do not take the refused input"
            ),
            "first_write" => eprintln!(
                "  to finish: this machine has not confirmed your own signing key yet; your first save of this vault here confirms it. Abort the merge (git merge --abort), make one ordinary save (for example `murk describe KEY \"...\"`), commit it, then merge again"
            ),
            _ => eprintln!(
                "  to finish: keep ours (git checkout --ours -- {arg}) and redo their changes with murk, or take theirs (git checkout --theirs -- {arg}) and redo ours"
            ),
        }
        process::exit(1);
    }

    if !output.meta_regenerated && output.result.conflicts.is_empty() {
        eprintln!(
            "{} MURK_KEY not available — meta not regenerated (secrets, recipients, schema, policy and theirs' meta unchanged, safe to proceed)",
            "warn".yellow().bold()
        );
    }

    // The merged result is in %A now (see above). The rename is atomic, so
    // %A holds either ours or the whole merged vault.
    if output.result.conflicts.is_empty() {
        // Final guard: exit 0 only with a file murk reads as a vault.
        if !reads_back_as_vault(Path::new(ours_path)) {
            refuse_with_markers(
                ours_path,
                &ours_bytes,
                &theirs_bytes,
                &target,
                &[
                    format!("the merged {shown} does not read back as a vault; nothing was merged"),
                    format!("keep one side: git checkout --ours -- {arg} (or --theirs)"),
                ],
            );
        }
        // Only now is the cut on disk: say so once (see `policy_cut`).
        if written {
            for line in &output.policy_cut {
                eprintln!("{line}");
            }
        }
        eprintln!("{} vault merged cleanly", "◆".magenta());
        process::exit(0);
    } else {
        eprintln!(
            "{} {} conflict{}:",
            "✕".red(),
            output.result.conflicts.len(),
            if output.result.conflicts.len() == 1 {
                ""
            } else {
                "s"
            }
        );
        for c in &output.result.conflicts {
            eprintln!("  {} {} — {}", "✕".red(), c.field.bold(), c.reason);
        }
        // A conflicted merge never gets new integrity metadata: the written file
        // keeps ours' meta, so it verifies only where it still equals ours.
        eprintln!(
            "  the working file {shown} is only a conflict file: it keeps ours for each conflict above (apart from the agent policy cut), and theirs' side of those is NOT merged"
        );
        eprintln!(
            "  it keeps ours' integrity data, so it does not load if it differs from ours; do not commit it as it is"
        );
        eprintln!(
            "  to finish: take one side (git checkout --ours -- {arg} or --theirs) and redo the other side's changes with murk"
        );
        process::exit(1);
    }
}

/// The merge driver for a post-quantum vault (SPEC.md, Merges in a 4.0
/// vault): a clean merge writes the signed result over `%A` and exits 0;
/// anything else exits 1, with `%A` left as ours unless the inputs mix
/// kinds (then it holds conflict markers that name them).
fn merge_pq(sides: &[Vec<u8>; 3], ours_path: &str, vault_path: Option<&str>, target: &Target) -> ! {
    let vault_path =
        vault_path.map_or_else(|| murk_cli::resolve_vault_path(".murk"), str::to_string);
    let shown = &target.name;
    let arg = &target.arg;
    let unchanged = || {
        if fs::read(ours_path).is_ok_and(|now| now == sides[1]) {
            eprintln!(
                "  nothing was written: the working file {shown} is still ours, unchanged, and theirs was NOT merged"
            );
            eprintln!("  committing it as it is drops their changes");
        }
        eprintln!(
            "  to finish: keep ours (git checkout --ours -- {arg}) and redo their changes with murk, or take theirs (git checkout --theirs -- {arg})"
        );
    };
    match murk_cli::vault4::merge::run(
        &sides[0],
        &sides[1],
        &sides[2],
        &vault_path,
        Path::new(ours_path),
    ) {
        Ok(murk_cli::vault4::merge::Outcome::Merged { policy_cut }) => {
            eprintln!("{} merged {shown}", "◆".magenta());
            // Only now is the cut on disk: say so once.
            for line in &policy_cut {
                eprintln!("{line}");
            }
            process::exit(0);
        }
        Ok(murk_cli::vault4::merge::Outcome::Kept { clean: true, .. }) => process::exit(0),
        Ok(murk_cli::vault4::merge::Outcome::Kept { lines, .. }) => {
            for line in &lines {
                eprintln!("{} {line}", "✕".red());
            }
            unchanged();
            process::exit(1);
        }
        Err(e) => {
            eprintln!("{} {e}", "✕".red());
            unchanged();
            process::exit(1);
        }
    }
}

/// How the driver names the file it merges.
struct Target {
    /// In prose: the path git passed as `%P`, made safe for the terminal, or a
    /// description when git passed none.
    name: String,
    /// In a command line to type: the path, or the placeholder `<file>`.
    arg: String,
    /// Whether git passed the path. A driver line written before 0.14 does
    /// not, and then no message names a file it cannot know.
    known: bool,
}

impl Target {
    fn new(vault_path: Option<&str>) -> Self {
        match vault_path {
            Some(path) => {
                let path = murk_cli::terminal_text(path, false).into_owned();
                Self {
                    name: path.clone(),
                    arg: path,
                    known: true,
                }
            }
            None => Self {
                name: "the file git is merging (see git status)".into(),
                arg: "<file>".into(),
                known: false,
            },
        }
    }

    /// The conflict-marker label of `side`: `ours:PATH`, or `ours` alone.
    fn label(&self, side: &str) -> String {
        if self.known {
            format!("{side}:{}", self.name)
        } else {
            side.to_string()
        }
    }
}

/// Whether `bytes` is a vault this murk reads (the parser the merge uses).
fn parses_as_vault(bytes: &[u8]) -> bool {
    match murk_cli::vault4::merge::pq_side_read(bytes) {
        Some(read) => read.is_ok(),
        None => std::str::from_utf8(bytes).is_ok_and(|text| vault::parse(text).is_ok()),
    }
}

/// Whether the file at `path` now reads as a vault. The last check before
/// the driver exits 0 with a merged vault.
fn reads_back_as_vault(path: &Path) -> bool {
    fs::read(path).is_ok_and(|merged| parses_as_vault(&merged))
}

/// Top-level keys that only a vault has, in any format version. `version`
/// is not one: ordinary JSON files have it too.
const VAULT_KEYS: [&str; 5] = ["recipients", "secrets", "meta", "vault_name", "vault_id"];

/// Whether `bytes` is, or could be, a vault. Valid JSON could be one only
/// when it is an object with a top-level [`VAULT_KEYS`] key, so an ordinary
/// `.murk.json` merges as text. Anything else could be one when, after a BOM
/// and whitespace, it starts with `{`, or when it uses a vault key as a JSON
/// key (`"secrets":`) anywhere. A vault an editor re-saved with a BOM, as
/// UTF-16, with a stray line, or with a renamed key is never merged as text;
/// notes that merely quote a key name (`the "secrets" field`) are.
fn could_be_vault(bytes: &[u8]) -> bool {
    if let Some(text) = utf16_text(bytes) {
        return could_be_vault(text.as_bytes());
    }
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    // Only the top-level keys are kept: no input is ever loaded into an
    // untyped JSON tree.
    if let Ok(keys) = serde_json::from_slice::<HashMap<String, IgnoredAny>>(bytes) {
        return VAULT_KEYS.iter().any(|key| keys.contains_key(*key));
    }
    if serde_json::from_slice::<IgnoredAny>(bytes).is_ok() {
        return false;
    }
    bytes.trim_ascii_start().starts_with(b"{") || VAULT_KEYS.iter().any(|key| names_key(bytes, key))
}

/// Whether `bytes` uses `key` as a JSON key: `"key"`, then optional
/// whitespace, then `:`.
fn names_key(bytes: &[u8], key: &str) -> bool {
    let quoted = format!("\"{key}\"");
    let quoted = quoted.as_bytes();
    bytes.windows(quoted.len()).enumerate().any(|(at, window)| {
        window == quoted
            && bytes[at + quoted.len()..]
                .trim_ascii_start()
                .starts_with(b":")
    })
}

/// Whether `bytes` starts with a UTF-16 byte-order mark.
fn is_utf16(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff")
}

/// The text of `bytes` when it starts with a UTF-16 byte-order mark, without
/// the mark. Text that is not valid UTF-16 is decoded with replacement
/// characters; this is only for judging what the file is.
fn utf16_text(bytes: &[u8]) -> Option<String> {
    let unit: fn([u8; 2]) -> u16 = match bytes.get(..2)? {
        b"\xff\xfe" => u16::from_le_bytes,
        b"\xfe\xff" => u16::from_be_bytes,
        _ => return None,
    };
    let units = bytes[2..]
        .chunks(2)
        .map(|pair| unit([pair[0], pair.get(1).copied().unwrap_or(0)]));
    Some(
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}

/// The secret names a vault file lists, sorted (not yet terminal-safe). Read
/// through the vault parser, which refuses an oversized file from its length
/// alone, so no input is ever loaded into an untyped JSON tree.
fn secret_names(bytes: &[u8]) -> std::collections::BTreeSet<String> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| vault::parse(text).ok())
        .map(|v| v.secrets.into_keys().collect())
        .unwrap_or_default()
}

/// Write ours and theirs into ours (`%A`) between conflict markers, print
/// `lines` (the first as the error, the rest as hints), and exit 1. git then
/// records a conflict whose file shows both sides and does not load as a
/// vault, so neither side can be committed as the resolution by accident.
fn refuse_with_markers(
    ours_path: &str,
    ours: &[u8],
    theirs: &[u8],
    target: &Target,
    lines: &[String],
) -> ! {
    let mut text = format!("<<<<<<< {}\n", target.label("ours")).into_bytes();
    for (side, marker) in [
        (ours, "=======\n".to_string()),
        (theirs, format!(">>>>>>> {}\n", target.label("theirs"))),
    ] {
        text.extend_from_slice(side);
        if !side.ends_with(b"\n") {
            text.push(b'\n');
        }
        text.extend_from_slice(marker.as_bytes());
    }
    fs::write(ours_path, text)
        .unwrap_or_else(|e| die(&format_args!("writing {ours_path}: {e}"), 1));
    if let Some((first, rest)) = lines.split_first() {
        eprintln!("{} {first}", "✕".red());
        for line in rest {
            eprintln!("  {line}");
        }
    }
    process::exit(1);
}

/// Both branches created the same vault: two separate vaults, with their own
/// ids, recipients and keys, which no merge can combine. Say how to keep one
/// side and which secrets to redo.
fn refuse_add_add(ours_path: &str, ours: &[u8], theirs: &[u8], target: &Target) -> ! {
    let (shown, arg) = (&target.name, &target.arg);
    let (ours_names, theirs_names) = (secret_names(ours), secret_names(theirs));
    let only = |a: &std::collections::BTreeSet<String>, b: &std::collections::BTreeSet<String>| {
        let names: Vec<String> = a
            .difference(b)
            .map(|n| murk_cli::terminal_text(n, false).to_string())
            .collect();
        if names.is_empty() {
            "no secret only on that side".to_string()
        } else {
            names.join(", ")
        }
    };
    refuse_with_markers(
        ours_path,
        ours,
        theirs,
        target,
        &[
            format!("both branches created {shown} as a new vault; murk cannot merge two separate vaults"),
            format!(
                "keep ours: git checkout --ours -- {arg}, then redo theirs' secrets with murk add --vault {arg}: {}",
                only(&theirs_names, &ours_names)
            ),
            format!(
                "or keep theirs: git checkout --theirs -- {arg}, then redo ours' secrets: {}",
                only(&ours_names, &theirs_names)
            ),
            "secrets on both sides may differ in value; recipients the other side authorized must be authorized again"
                .into(),
        ],
    )
}

/// Some input is or could be a vault, but not every side is a vault murk
/// reads: a vault re-saved with a BOM, as UTF-16 or with a stray line, a
/// renamed key, a newer format, a vault emptied or replaced on one branch.
/// murk never merges a vault as text, so name the sides it cannot read and
/// refuse. `is_vault`: some side is a vault murk reads. Without one the file
/// only may be a vault, and the advice covers both cases.
fn refuse_unreadable(ours_path: &str, sides: &[Vec<u8>; 3], target: &Target, is_vault: bool) -> ! {
    let (shown, arg) = (&target.name, &target.arg);
    // Each side murk cannot read, with the reason: the parser's error, or
    // "empty" / "UTF-16 text" / "not UTF-8 text".
    let unreadable: Vec<(&str, String)> = ["base", "ours", "theirs"]
        .into_iter()
        .zip(sides.iter())
        .filter_map(|(label, side)| {
            let reason = if side.iter().all(u8::is_ascii_whitespace) {
                "empty".to_string()
            } else {
                match std::str::from_utf8(side) {
                    Err(_) if is_utf16(side) => {
                        "UTF-16 text, but murk reads only UTF-8".to_string()
                    }
                    Err(_) => "not UTF-8 text".to_string(),
                    // A side whose header says 4.x is read by the strict 4.0
                    // reader, which names the field it refuses; the 3.x
                    // reader would only say the version is too new.
                    Ok(text) => match murk_cli::vault4::merge::pq_side_read(side) {
                        Some(read) => read.err()?,
                        None => vault::parse(text).err()?.to_string(),
                    },
                }
            };
            Some((label, reason))
        })
        .collect();
    let labels: Vec<&str> = unreadable.iter().map(|(label, _)| *label).collect();
    let mut lines = vec![format!(
        "{shown} {} a vault, but murk cannot read it on {}; murk never merges a vault as text",
        if is_vault { "is" } else { "may be" },
        labels.join(", ")
    )];
    lines.extend(
        unreadable
            .iter()
            .map(|(label, reason)| format!("{label}: {}", murk_cli::terminal_text(reason, false))),
    );
    if is_vault {
        lines.push(format!(
            "keep one side: git checkout --ours -- {arg} (or --theirs)"
        ));
        lines.push(format!(
            "check it with murk verify --vault {arg}, then redo the other side's changes with murk"
        ));
    } else {
        lines.push(
            "if it is not a vault, merge it by hand: edit the file, which holds both sides between conflict markers, then git add it"
                .into(),
        );
        lines.push(format!(
            "if it is a vault, keep one side: git checkout --ours -- {arg} (or --theirs)"
        ));
    }
    refuse_with_markers(ours_path, &sides[1], &sides[2], target, &lines)
}

/// Merge inputs none of which is or could be a vault, as git would without a
/// driver: `git merge-file` writes the result into ours (`%A`), with conflict
/// markers where both sides changed the same lines. Exits 0 for a clean merge
/// and 1 for a conflict. A file git cannot merge as text (binary) is left as
/// ours with exit 1, as git leaves a conflicted binary file. A clean result
/// that could be a vault is refused instead (exit 1, markers): exit 0 never
/// leaves a vault murk cannot read.
fn merge_as_text(
    base_path: &str,
    ours_path: &str,
    theirs_path: &str,
    sides: &[Vec<u8>; 3],
    target: &Target,
) -> ! {
    let name = &target.name;
    let status = murk_cli::git_command()
        .args(["merge-file", "-L"])
        .arg(target.label("ours"))
        .arg("-L")
        .arg(target.label("base"))
        .arg("-L")
        .arg(target.label("theirs"))
        .args([ours_path, base_path, theirs_path])
        .status()
        .unwrap_or_else(|e| die(&format_args!("running git merge-file: {e}"), 1));
    // git merge-file exits with the number of conflicts (capped at 127), or
    // with a negative status (255) when it cannot merge, e.g. a binary file.
    match status.code() {
        Some(0) => {
            let merged = fs::read(ours_path).unwrap_or_default();
            if could_be_vault(&merged) && !parses_as_vault(&merged) {
                refuse_with_markers(
                    ours_path,
                    &sides[1],
                    &sides[2],
                    target,
                    &[
                        format!(
                            "merged as text, {name} may be a vault, but murk cannot read it; murk never merges a vault as text"
                        ),
                        "merge it by hand: edit the file, which holds both sides between conflict markers, then git add it"
                            .into(),
                    ],
                );
            }
            process::exit(0)
        }
        Some(n) if (1..=127).contains(&n) => {
            eprintln!(
                "{} {name} is not a murk vault: merged as text, with conflict markers",
                "warn".yellow().bold()
            );
            process::exit(1);
        }
        _ => {
            eprintln!(
                "{} {name} is not a murk vault, and git cannot merge it as text; the working file is ours",
                "warn".yellow().bold()
            );
            process::exit(1);
        }
    }
}

pub(crate) fn cmd_setup_merge_driver() {
    let setup = try_or_die(murk_cli::setup_merge_driver());
    // The path comes from git and the file system: never raw to the terminal.
    let at =
        murk_cli::terminal_text(&setup.gitattributes.display().to_string(), false).into_owned();

    for step in &setup.steps {
        match step {
            MergeDriverSetupStep::GitattributesAlreadyExists => {
                eprintln!(
                    "{} .gitattributes already contains merge driver entry  {}",
                    "◆".magenta(),
                    at.dimmed()
                );
            }
            MergeDriverSetupStep::GitattributesAppended => {
                eprintln!(
                    "{} appended to .gitattributes  {}",
                    "◆".magenta(),
                    at.dimmed()
                );
            }
            MergeDriverSetupStep::GitattributesCreated => {
                eprintln!("{} created .gitattributes  {}", "◆".magenta(), at.dimmed());
            }
            MergeDriverSetupStep::GitConfigured => {
                eprintln!("{} git merge driver configured", "◆".magenta());
            }
        }
    }

    eprintln!(
        "  {}",
        "commit .gitattributes, and have each collaborator run `murk setup-merge-driver` in their own clone: git reads the driver from each clone's .git/config"
            .dimmed()
    );
}

pub(crate) fn cmd_diff(git_ref: &str, show_values: bool, json: bool, vault_path: &str) {
    if show_values {
        super::secrets::strict_guard_plaintext_stdout(
            "pipe the output to a program instead of redirecting it to a file",
        );
    }
    // `diff` is the review step before `murk trust`, so it must run on a vault
    // this machine does not trust yet. It still fails on a broken MAC or
    // signature; trust is reported, not enforced.
    let inspected = try_or_die(murk_cli::inspect_vault(vault_path));
    if let Some(msg) = inspected.refusal_message(vault_path) {
        eprintln!(
            "{} not trusted on this machine: {}",
            "warn".yellow().bold(),
            msg.lines().next().unwrap_or_default()
        );
    }
    let murk_cli::InspectedVault {
        vault,
        murk,
        identity,
        ..
    } = inspected;
    let pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));

    let old = match murk_cli::vault_at_revision(git_ref, vault_path).unwrap_or_else(|e| die(&e, 1))
    {
        None => {
            eprintln!(
                "{} {vault_path} does not exist at {git_ref} — every secret shows as added",
                "◆".magenta()
            );
            None
        }
        Some(contents) => Some(revision(git_ref, vault_path, &contents, &identity)),
    };

    let old_values: HashMap<String, zeroize::Zeroizing<String>> =
        old.as_ref()
            .map_or_else(HashMap::new, |(old_vault, old_murk)| {
                murk_cli::resolve_secrets(old_vault, old_murk, &pubkey, &[])
                    .into_iter()
                    .collect()
            });
    let current_values: HashMap<String, zeroize::Zeroizing<String>> =
        murk_cli::resolve_secrets(&vault, &murk, &pubkey, &[])
            .into_iter()
            .collect();
    let mut entries = murk_cli::diff_secrets(&old_values, &current_values);
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    let withheld = withhold_by_policy(&mut entries, &vault, &murk, &pubkey, show_values);
    let values_for = |key: &str| show_values && !withheld.contains(key);
    let changes = old.as_ref().map_or_else(Vec::new, |(old_vault, old_murk)| {
        structural_changes((old_vault, old_murk), (&vault, &murk))
    });
    // Display names: the current ones, and for keys gone since the ref (a
    // revoked recipient, a former signer) the names they had there.
    let mut names = old
        .as_ref()
        .map(|(_, old_murk)| old_murk.recipients.clone())
        .unwrap_or_default();
    names.extend(murk.recipients.iter().map(|(k, v)| (k.clone(), v.clone())));

    if json {
        // Values only with --show-values, as in the human output; a change
        // entry never carries one. serde_json copies into its own owned
        // String; zeroization ends at this boundary.
        let secrets = secrets_json(&entries, &values_for);
        let changes: Vec<serde_json::Value> = changes.iter().map(|c| c.to_json(&names)).collect();
        let out = serde_json::json!({ "secrets": secrets, "changes": changes });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return;
    }

    for change in &changes {
        println!("{}", change.line(&names));
    }
    if entries.is_empty() {
        if changes.is_empty() {
            eprintln!("{}", "no changes".dimmed());
        }
        return;
    }

    print_secrets(&entries, &values_for);
}

/// Withhold the values of the keys the agent policy forbids this key to read
/// (a grant, or an operator under self-scope), as `get` and `export` do: a
/// forbidden key still shows as changed, but never with its values, on
/// either side. The current vault's policy and tags decide, so a key gone
/// from it is withheld too. Returns the withheld keys; with `show_values`
/// it names them on stderr.
pub(super) fn withhold_by_policy(
    entries: &mut [DiffEntry],
    vault: &murk_cli::types::Vault,
    murk: &murk_cli::types::Murk,
    pubkey: &str,
    show_values: bool,
) -> std::collections::HashSet<String> {
    let mut withheld = std::collections::HashSet::new();
    if vault.policy.is_some() && murk_cli::agent_policy_applies(murk, pubkey) {
        for entry in entries.iter_mut() {
            if !murk_cli::is_agent_key_allowed(vault, &entry.key) {
                entry.old_value = None;
                entry.new_value = None;
                withheld.insert(entry.key.clone());
            }
        }
    }
    if show_values && !withheld.is_empty() {
        // `entries` is sorted, so the names come out in key order.
        let names: Vec<_> = entries
            .iter()
            .filter(|e| withheld.contains(&e.key))
            .map(|e| murk_cli::terminal_text(&e.key, false))
            .collect();
        eprintln!(
            "{} agent policy: withholding the values of {} key(s) not allowed by policy: {}",
            "⚠".yellow(),
            names.len(),
            names.join(", ")
        );
    }
    withheld
}

/// The `secrets` of `murk diff --json`: values only for the entries
/// `values_for` allows, as the exact bytes. serde_json copies into its own
/// owned String; zeroization ends at this boundary.
pub(super) fn secrets_json(
    entries: &[DiffEntry],
    values_for: &dyn Fn(&str) -> bool,
) -> Vec<serde_json::Value> {
    entries
        .iter()
        .map(|e| {
            let mut obj = serde_json::json!({
                "key": e.key,
                "kind": diff_kind(&e.kind),
            });
            if values_for(&e.key) {
                obj["old_value"] = e.old_value.as_ref().map(|v| v.as_str()).into();
                obj["new_value"] = e.new_value.as_ref().map(|v| v.as_str()).into();
            }
            obj
        })
        .collect()
}

/// The secret lines of `murk diff`: values only for the entries `values_for`
/// allows.
pub(super) fn print_secrets(entries: &[DiffEntry], values_for: &dyn Fn(&str) -> bool) {
    // Values are shown in `.env` quoting: one line each, with control and
    // invisible characters escaped, so a value cannot drive the terminal or
    // pass for other output. `--json` carries the exact bytes.
    let shown = |v: Option<&zeroize::Zeroizing<String>>| {
        let mut out = zeroize::Zeroizing::new(String::new());
        murk_cli::dotenv::push_value(&mut out, v.map_or("", |v| v.as_str()));
        out
    };
    for entry in entries {
        let key = murk_cli::terminal_text(&entry.key, false);
        let old = shown(entry.old_value.as_ref());
        let new = shown(entry.new_value.as_ref());
        let (old, new) = (old.as_str(), new.as_str());
        let mark = match entry.kind {
            DiffKind::Added => "+".magenta().bold(),
            DiffKind::Removed => "-".red().bold(),
            DiffKind::Changed => "~".yellow().bold(),
        };
        let key = key.bold();
        match entry.kind {
            _ if !values_for(&entry.key) => println!("{mark} {key}"),
            DiffKind::Added => println!("{mark} {key} = {new}"),
            DiffKind::Removed => println!("{mark} {key} = {old}"),
            DiffKind::Changed => println!("{mark} {key} {old} {} {new}", "→".dimmed()),
        }
    }
}

/// Verify and decrypt the vault at `git_ref`, or exit. A revision that fails
/// verification, or that this machine's trust pin refuses, is never shown.
fn revision(
    git_ref: &str,
    vault_path: &str,
    contents: &str,
    identity: &murk_cli::crypto::MurkIdentity,
) -> (murk_cli::types::Vault, murk_cli::types::Murk) {
    let (old_vault, old_murk, standing) = murk_cli::decrypt_vault_revision(
        vault_path, contents, identity,
    )
    .unwrap_or_else(|e| match e {
        murk_cli::MurkError::Vault(_) => die(&format_args!("parsing vault at {git_ref}: {e}"), 1),
        murk_cli::MurkError::Integrity(_) | murk_cli::MurkError::Trust(_) => die(
            &format_args!("vault at {git_ref} failed verification, so it is not shown: {e}"),
            1,
        ),
        _ => die(&format_args!("cannot decrypt vault at {git_ref}: {e}"), 1),
    });
    match standing {
        murk_cli::RevisionTrust::Trusted => {}
        murk_cli::RevisionTrust::Unsigned => eprintln!(
            "{} vault at {git_ref} is unsigned — its integrity rests on git",
            "warn".yellow().bold()
        ),
        murk_cli::RevisionTrust::NotTrustedHere(why) => eprintln!(
            "{} vault at {git_ref} not trusted on this machine: {why}",
            "warn".yellow().bold()
        ),
    }
    (old_vault, old_murk)
}

fn diff_kind(kind: &DiffKind) -> &'static str {
    match kind {
        DiffKind::Added => "added",
        DiffKind::Removed => "removed",
        DiffKind::Changed => "changed",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Added,
    Removed,
    Changed,
}

/// One change to who can read or sign the vault, or to its policy, grants or
/// groups. Every field is vault-supplied; none is a secret value.
enum Change {
    Recipient {
        op: Op,
        key: String,
        name: Option<String>,
    },
    Signer {
        from: Option<String>,
        to: Option<String>,
    },
    SigningKey {
        key: String,
        fingerprint: String,
    },
    Policy,
    Grant {
        op: Op,
        name: String,
        key: Option<String>,
    },
    GroupMember {
        op: Op,
        group: String,
        key: String,
    },
}

impl Change {
    fn to_json(&self, names: &HashMap<String, String>) -> serde_json::Value {
        let name = |k: &str| name_of(names, k);
        let op = |op: &Op| match op {
            Op::Added => "added",
            Op::Removed => "removed",
            Op::Changed => "changed",
        };
        match self {
            Change::Recipient { op: o, key, name } => serde_json::json!({
                "kind": "recipient", "op": op(o), "key": key, "name": name,
            }),
            Change::Signer { from, to } => serde_json::json!({
                "kind": "signer", "op": "changed", "from": from, "to": to,
            }),
            Change::SigningKey { key, fingerprint } => serde_json::json!({
                "kind": "signing_key", "op": "changed", "key": key, "name": name(key),
                "to": fingerprint,
            }),
            Change::Policy => serde_json::json!({ "kind": "policy", "op": "changed" }),
            Change::Grant { op: o, name, key } => serde_json::json!({
                "kind": "grant", "op": op(o), "name": name, "key": key,
            }),
            Change::GroupMember { op: o, group, key } => serde_json::json!({
                "kind": "group_member", "op": op(o), "group": group, "key": key,
                "name": name(key),
            }),
        }
    }

    /// The terminal line, with every vault-supplied string escaped. Keys are
    /// labelled with their display name (see `trust::label`).
    fn line(&self, names: &HashMap<String, String>) -> String {
        let label = |k: &str| murk_cli::trust::label(names, k);
        let sign = |op: &Op| match op {
            Op::Added => "+".magenta().bold(),
            Op::Removed => "-".red().bold(),
            Op::Changed => "~".yellow().bold(),
        };
        match self {
            Change::Recipient { op, key, .. } => format!("{} recipient {}", sign(op), label(key)),
            Change::Signer { from, to } => {
                let show =
                    |s: &Option<String>| s.as_deref().map_or_else(|| "unsigned".into(), label);
                format!(
                    "{} signer {} {} {}",
                    sign(&Op::Changed),
                    show(from),
                    "→".dimmed(),
                    show(to)
                )
            }
            Change::SigningKey { key, fingerprint } => format!(
                "{} signing key of {} {} {}",
                sign(&Op::Changed),
                label(key),
                "→".dimmed(),
                fingerprint
            ),
            Change::Policy => format!("{} policy", sign(&Op::Changed)),
            Change::Grant {
                op: Op::Removed,
                name,
                ..
            } => format!(
                "{} grant {}",
                sign(&Op::Removed),
                murk_cli::terminal_text(name, false)
            ),
            Change::Grant { op, name, key } => format!(
                "{} grant {} ({})",
                sign(op),
                murk_cli::terminal_text(name, false),
                key.as_deref().map(label).unwrap_or_default()
            ),
            Change::GroupMember { op, group, key } => format!(
                "{} group {} member {}",
                sign(op),
                murk_cli::terminal_text(group, false),
                label(key)
            ),
        }
    }
}

/// `k`'s display name in `names`, matched by canonical key.
fn name_of(names: &HashMap<String, String>, k: &str) -> Option<String> {
    names
        .iter()
        .find(|(pk, _)| murk_cli::same_recipient(pk, k))
        .map(|(_, n)| n.clone())
        .filter(|n| !n.is_empty())
}

/// Who can read and who signed matter as much as the values: a forged vault
/// that lists its author as a recipient shows up here, not in the values.
fn structural_changes(
    (old_vault, old): (&murk_cli::types::Vault, &murk_cli::types::Murk),
    (new_vault, new): (&murk_cli::types::Vault, &murk_cli::types::Murk),
) -> Vec<Change> {
    use std::collections::{BTreeMap, BTreeSet};
    let canon = |k: &str| murk_cli::canonical_recipient(k).into_owned();
    let mut changes = Vec::new();

    let keys = |v: &murk_cli::types::Vault| -> BTreeMap<String, String> {
        v.recipients.iter().map(|r| (canon(r), r.clone())).collect()
    };
    let (before, after) = (keys(old_vault), keys(new_vault));
    for (k, r) in &after {
        if !before.contains_key(k) {
            changes.push(Change::Recipient {
                op: Op::Added,
                key: r.clone(),
                name: name_of(&new.recipients, r),
            });
        }
    }
    for (k, r) in &before {
        if !after.contains_key(k) {
            changes.push(Change::Recipient {
                op: Op::Removed,
                key: r.clone(),
                name: name_of(&old.recipients, r),
            });
        }
    }

    // A changed signing key for an existing recipient: the signer registry
    // claims a different key for them than before.
    let registry = |m: &BTreeMap<String, String>| -> BTreeMap<String, String> {
        m.iter().map(|(pk, vk)| (canon(pk), vk.clone())).collect()
    };
    let (was, now) = (registry(&old.signers), registry(&new.signers));
    for (pk, vk) in &now {
        if was.get(pk).is_some_and(|old_vk| old_vk != vk) {
            changes.push(Change::SigningKey {
                key: pk.clone(),
                fingerprint: murk_cli::signing::fingerprint(vk).unwrap_or_default(),
            });
        }
    }

    let signer = |m: &murk_cli::types::Murk| match &m.signature {
        murk_cli::types::SignatureState::Signed { signer, .. } => Some(signer.clone()),
        murk_cli::types::SignatureState::Unsigned => None,
    };
    let (from, to) = (signer(old), signer(new));
    if from.as_deref().map(canon) != to.as_deref().map(canon) {
        changes.push(Change::Signer { from, to });
    }

    if old_vault.policy != new_vault.policy {
        changes.push(Change::Policy);
    }

    for (name, grant) in &new.grants {
        match old.grants.get(name) {
            Some(g) if g == grant => {}
            was => changes.push(Change::Grant {
                op: if was.is_some() {
                    Op::Changed
                } else {
                    Op::Added
                },
                name: name.clone(),
                key: Some(grant.pubkey.clone()),
            }),
        }
    }
    for name in old.grants.keys() {
        if !new.grants.contains_key(name) {
            changes.push(Change::Grant {
                op: Op::Removed,
                name: name.clone(),
                key: None,
            });
        }
    }

    let groups: BTreeSet<&String> = new.groups.keys().chain(old.groups.keys()).collect();
    for group in groups {
        let before = old.groups.get(group).cloned().unwrap_or_default();
        let after = new.groups.get(group).cloned().unwrap_or_default();
        for m in after.iter().filter(|m| !before.contains(m)) {
            changes.push(Change::GroupMember {
                op: Op::Added,
                group: group.clone(),
                key: m.clone(),
            });
        }
        for m in before.iter().filter(|m| !after.contains(m)) {
            changes.push(Change::GroupMember {
                op: Op::Removed,
                group: group.clone(),
                key: m.clone(),
            });
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_read_back_refuses_a_file_that_is_not_a_vault() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("merged.murk");
        assert!(!reads_back_as_vault(&path), "missing file");
        let vault = include_str!("../../tests/fixtures/v0_13_rollback_staging.murk");
        fs::write(&path, vault).unwrap();
        assert!(reads_back_as_vault(&path));
        let trailing = format!("{vault}x");
        for corrupt in [&vault[..vault.len() / 2], "", &trailing] {
            fs::write(&path, corrupt).unwrap();
            assert!(!reads_back_as_vault(&path), "{corrupt:?}");
        }
    }
}
