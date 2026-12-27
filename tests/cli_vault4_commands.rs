// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The commands beyond `export`, `get`, `add`, `rm` and `describe` on a
//! post-quantum (format 4.0) vault (SPEC.md, Commands on a 4.0 vault): each
//! one's happy path, its refusal where trust or membership applies, and the
//! commands that refuse a 4.0 vault naming why.

use std::fs;
use std::path::Path;

use assert_fs::TempDir;
use murk_cli::pq::MemberSeed;
use murk_cli::vault4::format;

mod common;
use common::{murk, murk_bin};

const VAULT: &str = "pq.murk";

fn pq_key(byte: u8) -> String {
    MemberSeed::from_bytes([byte; 32])
        .identity_string()
        .to_string()
}

struct Ran {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn ran(o: &std::process::Output) -> Ran {
    Ran {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// `murk ARGS --vault pq.murk` as `key` in `dir`, with `stdin`.
fn run_in(dir: &Path, key: &str, args: &[&str], stdin: &str) -> Ran {
    let mut cmd = murk(dir, key);
    cmd.args(args).args(["--vault", VAULT]).write_stdin(stdin);
    ran(&cmd.output().unwrap())
}

fn run(dir: &Path, key: &str, args: &[&str]) -> Ran {
    run_in(dir, key, args, "")
}

/// `murk ARGS` with no key at all.
fn keyless(dir: &Path, args: &[&str]) -> Ran {
    let mut cmd = murk_bin(dir);
    cmd.current_dir(dir).args(args).args(["--vault", VAULT]);
    ran(&cmd.output().unwrap())
}

fn values(dir: &Path, key: &str) -> serde_json::Value {
    let r = run(dir, key, &["export", "--json"]);
    assert!(r.ok, "export: {}", r.stderr);
    serde_json::from_str(&r.stdout).unwrap()
}

fn vault(dir: &Path) -> format::Vault4 {
    format::parse(&fs::read(dir.join(VAULT)).unwrap()).unwrap()
}

/// alice's vault: `DB` (tagged `db`) shared, `MINE` her private value.
fn alice_vault() -> (TempDir, String) {
    let dir = TempDir::new().unwrap();
    let alice = pq_key(1);
    let r = run_in(dir.path(), &alice, &["init", "--pq"], "alice\n");
    assert!(r.ok, "init: {}", r.stderr);
    for (args, value) in [
        (vec!["add", "DB", "--tag", "db"], "db-1\n"),
        (vec!["add", "MINE", "--group", "me"], "mine-1\n"),
    ] {
        let r = run_in(dir.path(), &alice, &args, value);
        assert!(r.ok, "{args:?}: {}", r.stderr);
    }
    (dir, alice)
}

/// bob's bundle, as `murk init --pq` prints it to a newcomer.
fn bundle_of(dir: &Path, key: &str) -> String {
    let r = run_in(dir, key, &["init", "--pq"], "bob\n");
    assert!(r.ok, "{}", r.stderr);
    r.stdout.trim().to_string()
}

/// A tampered vault: its name changed after it was signed.
fn tamper(dir: &Path) -> Vec<u8> {
    let text = fs::read_to_string(dir.join(VAULT)).unwrap();
    let bad = text.replacen(
        "\"vault_name\": \"pq.murk\"",
        "\"vault_name\": \"pq.murk2\"",
        1,
    );
    assert_ne!(bad, text);
    fs::write(dir.join(VAULT), &bad).unwrap();
    bad.into_bytes()
}

#[test]
fn header_reads_list_keys_policy_and_skeleton() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let r = run(d, &alice, &["ls"]);
    assert!(r.ok, "{}", r.stderr);
    assert_eq!(r.stdout.lines().collect::<Vec<_>>(), ["DB", "MINE"]);
    let r = run(d, &alice, &["ls", "--tag", "db", "--json"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&r.stdout).unwrap(),
        serde_json::json!(["DB"])
    );

    // With no key nothing is checked against this machine, and it says so.
    let r = keyless(d, &["ls"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(r.stderr.contains("unverified header"), "{}", r.stderr);
    assert!(!r.stderr.contains("newer murk"), "{}", r.stderr);

    let r = run(d, &alice, &["skeleton"]);
    assert!(r.ok, "{}", r.stderr);
    let skel: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(skel["version"], "4.0");
    assert!(skel["schema"]["DB"].is_object());
    assert_eq!(skel["recipients"], serde_json::json!([]));
    assert_eq!(skel["secrets"], serde_json::json!({}));

    // A header that fails its checks is refused by every header read.
    let bad = tamper(d);
    for args in [&["ls"][..], &["skeleton"], &["policy", "show"], &["info"]] {
        let r = run(d, &alice, args);
        assert!(!r.ok, "{args:?} read a tampered header");
        assert!(
            r.stderr.contains("signature does not verify"),
            "{}",
            r.stderr
        );
    }
    assert_eq!(fs::read(d.join(VAULT)).unwrap(), bad);
}

#[test]
fn policy_set_show_and_clear_save_through_the_4_0_save() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let before = vault(d).body.generation;
    let r = run(d, &alice, &["policy", "set", "--allow-tag", "db"]);
    assert!(r.ok, "{}", r.stderr);
    let v = vault(d);
    assert_eq!(v.body.generation, before + 1);
    assert_eq!(v.body.policy.unwrap().agent_allow_tags, ["db"]);
    let r = run(d, &alice, &["policy", "show", "--json"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&r.stdout).unwrap()["agent_allow_tags"],
        serde_json::json!(["db"])
    );
    let r = run(d, &alice, &["policy", "clear"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(vault(d).body.policy.is_none());
    // A key that is not a member writes nothing.
    let bytes = fs::read(d.join(VAULT)).unwrap();
    let r = run(d, &pq_key(9), &["policy", "set", "--allow-tag", "x"]);
    assert!(!r.ok, "a non-member set the policy");
    assert_eq!(fs::read(d.join(VAULT)).unwrap(), bytes);
}

#[test]
fn info_and_circle_name_members_only_for_a_member_key() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let r = run(d, &alice, &["info"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(
        r.stdout.contains("* alice recipient SHA256:"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("✦ alice recipient SHA256:"),
        "{}",
        r.stdout
    );
    assert!(
        r.stderr.contains("post-quantum  everyone: post-quantum"),
        "{}",
        r.stderr
    );
    let r = run(d, &alice, &["info", "--json"]);
    let info: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(info["recipient_count"], 1);
    assert_eq!(info["entries"][0]["key"], "DB");

    // No key: the header alone, labelled. Another key: no names.
    let r = keyless(d, &["info", "--json"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(r.stderr.contains("unverified header"), "{}", r.stderr);
    assert!(
        serde_json::from_str::<serde_json::Value>(&r.stdout).unwrap()["recipient_names"].is_null()
    );
    let r = run(d, &pq_key(9), &["info"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(!r.stdout.contains("alice"), "{}", r.stdout);

    let r = run(d, &alice, &["circle", "--json"]);
    assert!(r.ok, "{}", r.stderr);
    let list: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    let me = &list[0];
    assert!(me["pubkey"].as_str().unwrap().starts_with("age1pq1"));
    assert!(me["recipient_fp"].as_str().unwrap().len() == "SHA256:".len() + 43);
    assert!(me["signer_fp"].as_str().unwrap().starts_with("SHA256:"));
    assert_eq!(me["name"], "alice");
    assert_eq!(me["is_self"], true);
    let r = run(d, &alice, &["circle"]);
    assert!(r.stdout.contains("alice recipient SHA256:"), "{}", r.stdout);
    assert!(r.stdout.contains("signer SHA256:"), "{}", r.stdout);
    // Without a key: the full recipient keys, one per line, and the
    // exposure, which needs no key, on stderr. `--json` prints no exposure.
    let r = keyless(d, &["circle"]);
    assert!(r.ok, "{}", r.stderr);
    assert_eq!(r.stdout.trim(), vault(d).body.recipients[0]);
    assert!(
        r.stderr.contains("post-quantum  everyone: post-quantum"),
        "{}",
        r.stderr
    );
    let r = keyless(d, &["circle", "--json"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(!r.stderr.contains("post-quantum  "), "{}", r.stderr);

    // A load that refuses shows no names and says why.
    tamper(d);
    let r = run(d, &alice, &["circle"]);
    assert!(
        !r.ok && r.stderr.contains("signature does not verify"),
        "{}",
        r.stderr
    );
}

#[test]
fn exec_runs_with_the_loaded_values_and_never_with_a_refused_vault() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let out = d.join("out");
    let script = format!("printf '%s %s' \"$DB\" \"$MINE\" > '{}'", out.display());
    let mut cmd = murk(d, &alice);
    cmd.args(["exec", "--vault", VAULT, "--", "sh", "-c", &script]);
    let r = ran(&cmd.output().unwrap());
    assert!(r.ok, "{}", r.stderr);
    assert_eq!(fs::read_to_string(&out).unwrap(), "db-1 mine-1");
    fs::remove_file(&out).unwrap();

    // A key that is not a member, and a tampered vault: nothing runs.
    for key in [pq_key(9), alice.clone()] {
        if key == alice {
            tamper(d);
        }
        let mut cmd = murk(d, &key);
        cmd.args(["exec", "--vault", VAULT, "--", "sh", "-c", &script]);
        let r = ran(&cmd.output().unwrap());
        assert!(!r.ok, "exec ran");
        assert!(!out.exists(), "the command ran: {}", r.stderr);
    }
}

// The editor is a shell script.
#[cfg(unix)]
#[test]
fn import_generate_edit_and_scan() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    fs::write(d.join("in.env"), "A=1\nB=two\n").unwrap();
    let r = run(d, &alice, &["import", "in.env"]);
    assert!(r.ok, "{}", r.stderr);
    let r = run(d, &alice, &["import", "in.env"]);
    assert!(!r.ok && r.stderr.contains("--force"), "{}", r.stderr);
    let r = run(d, &alice, &["generate", "TOKEN", "--hex", "--length", "8"]);
    assert!(r.ok, "{}", r.stderr);
    let got = values(d, &alice);
    assert_eq!(got["A"], "1");
    assert_eq!(got["B"], "two");
    assert_eq!(got["TOKEN"].as_str().unwrap().len(), 16);

    // `murk edit` with an editor that rewrites one value.
    let editor = d.join("editor.sh");
    fs::write(
        &editor,
        "#!/bin/sh\nsed -i.bak 's/^B=.*/B=edited-value-3/' \"$1\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut cmd = murk(d, &alice);
    cmd.env("EDITOR", &editor).args(["edit", "--vault", VAULT]);
    let r = ran(&cmd.output().unwrap());
    assert!(r.ok, "{}", r.stderr);
    assert_eq!(values(d, &alice)["B"], "edited-value-3");

    // `murk scan` finds a loaded value in a file, and a non-member is refused.
    fs::create_dir(d.join("src")).unwrap();
    fs::write(d.join("src/leak.txt"), "token edited-value-3 here").unwrap();
    let r = run(d, &alice, &["scan", "src"]);
    assert!(!r.ok && r.stderr.contains("leaked in"), "{}", r.stderr);
    let r = run(d, &pq_key(9), &["scan", "src"]);
    assert!(!r.ok && !r.stderr.contains("leaked"), "{}", r.stderr);
    let r = run(d, &pq_key(9), &["generate", "X"]);
    assert!(!r.ok, "a non-member generated a value");
}

/// After a revoke, `rotate --list` and `doctor` report the value a removed
/// member could read; a plain write keeps `revoked_at`, and only `murk
/// rotate` clears it (SPEC.md, Adding values again).
// The editor is a shell script.
#[cfg(unix)]
#[test]
fn only_rotate_clears_a_revoke_marker() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let bob = pq_key(2);
    let bundle = bundle_of(d, &bob);
    let r = run(
        d,
        &alice,
        &["circle", "authorize", &bundle, "--name", "bob", "--yes"],
    );
    assert!(r.ok, "authorize: {}", r.stderr);
    let r = run(d, &alice, &["circle", "revoke", "bob", "--yes"]);
    assert!(r.ok, "revoke: {}", r.stderr);
    assert!(vault(d).body.schema["DB"].revoked_at.is_some());

    let r = run(d, &alice, &["rotate", "--list"]);
    assert!(!r.ok && r.stderr.contains("DB"), "{}", r.stderr);
    let r = run(d, &alice, &["doctor"]);
    assert!(!r.ok && r.stderr.contains("DB"), "{}", r.stderr);

    // An edit replaces the value but is no statement that it was rotated.
    let editor = d.join("editor.sh");
    fs::write(&editor, "#!/bin/sh\nprintf 'db-2\\n' > \"$1\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut cmd = murk(d, &alice);
    cmd.env("EDITOR", &editor)
        .args(["edit", "DB", "--vault", VAULT]);
    let r = ran(&cmd.output().unwrap());
    assert!(r.ok, "{}", r.stderr);
    assert_eq!(values(d, &alice)["DB"], "db-2");
    assert!(vault(d).body.schema["DB"].revoked_at.is_some());

    // The removed member's key runs nothing and rotates nothing.
    let r = run(d, &bob, &["rotate", "DB", "--generate"]);
    assert!(!r.ok, "bob rotated");

    let r = run(d, &alice, &["rotate", "DB", "--generate"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(vault(d).body.schema["DB"].revoked_at.is_none());
    assert_ne!(values(d, &alice)["DB"], "db-2");
    let r = run(d, &alice, &["rotate", "--list"]);
    assert!(r.ok, "{}", r.stderr);
}

#[test]
fn verify_doctor_and_group_ls() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let r = run(d, &alice, &["verify"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("signed by trusted signer alice recipient SHA256:"),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr.contains("post-quantum  everyone: post-quantum"),
        "{}",
        r.stderr
    );
    let r = run(d, &alice, &["doctor"]);
    assert!(r.ok, "{}", r.stderr);
    let r = run(d, &alice, &["group", "create", "prod"]);
    assert!(r.ok, "{}", r.stderr);
    let r = run(d, &alice, &["group", "ls", "--json"]);
    assert!(r.ok, "{}", r.stderr);
    let groups: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(groups["prod"][0]["name"], "alice");
    assert!(
        groups["prod"][0]["recipient_fp"]
            .as_str()
            .unwrap()
            .starts_with("SHA256:")
    );

    // A key that is not a member: verify reports the refusal as a finding.
    let r = run(d, &pq_key(9), &["verify"]);
    assert!(!r.ok, "verify passed for a non-member");
    assert!(r.stderr.contains("trust"), "{}", r.stderr);
    let r = run(d, &pq_key(9), &["group", "ls"]);
    assert!(!r.ok, "a non-member listed the groups");

    // A tampered vault fails verify as an integrity error.
    tamper(d);
    let r = run(d, &alice, &["verify"]);
    assert!(
        !r.ok && r.stderr.contains("signature does not verify"),
        "{}",
        r.stderr
    );
}

/// The commands that do not work on a 4.0 vault yet refuse naming why,
/// never with the 3.x reader's "written by a newer murk".
#[test]
fn unported_commands_refuse_naming_why() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let bytes = fs::read(d.join(VAULT)).unwrap();
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["agent", "plan"],
            "not yet supported for post-quantum vaults",
        ),
        (
            vec!["agent", "init", "--name", "ci", "--only", "DB"],
            "not yet supported for post-quantum vaults",
        ),
        (vec!["mcp"], "not yet supported for post-quantum vaults"),
        (vec!["init"], "murk init --pq"),
    ];
    for (args, says) in cases {
        let r = run(d, &alice, &args);
        assert!(!r.ok, "{args:?} went through");
        assert!(r.stderr.contains(says), "{args:?}: {}", r.stderr);
        assert!(!r.stderr.contains("newer murk"), "{args:?}: {}", r.stderr);
    }
    assert_eq!(fs::read(d.join(VAULT)).unwrap(), bytes);
}

#[test]
fn env_writes_an_envrc_that_exports_through_the_4_0_load() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let r = run(d, &alice, &["env"]);
    assert!(r.ok, "{}", r.stderr);
    let envrc = fs::read_to_string(d.join(".envrc")).unwrap();
    assert!(envrc.contains("murk export --vault pq.murk"), "{envrc}");
}

/// `murk verify` prints the value for `MURK_EXPECTED_VAULT` alone on
/// standard output, as for 3.x, and the 4.0 load enforces it.
#[test]
fn verify_prints_the_expected_vault_value() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let v = vault(d);
    let r = run(d, &alice, &["verify"]);
    assert!(r.ok, "{}", r.stderr);
    let value = format!("{}:{}", v.body.vault_id, v.body.generation);
    assert_eq!(r.stdout.trim(), value);
    let mut cmd = murk(d, &alice);
    cmd.env("MURK_EXPECTED_VAULT", &value)
        .args(["export", "--json", "--vault", VAULT]);
    assert!(ran(&cmd.output().unwrap()).ok, "the printed value loads");
    let mut cmd = murk(d, &alice);
    cmd.env(
        "MURK_EXPECTED_VAULT",
        format!("{}:{}", v.body.vault_id, v.body.generation + 1),
    )
    .args(["export", "--json", "--vault", VAULT]);
    let r = ran(&cmd.output().unwrap());
    assert!(
        !r.ok && r.stderr.contains("MURK_EXPECTED_VAULT"),
        "{}",
        r.stderr
    );
}

/// What 3.x commands do with a vault path that is not a 4.0 vault is
/// unchanged by the routing: `murk scan` checks its scan inputs before it
/// reads the vault (exit 2, as with a vault that does not exist), and a
/// directory at the vault path gets the 3.x reader's error, never the
/// router's.
#[test]
fn routing_keeps_the_3x_order_for_other_files() {
    let dir = TempDir::new().unwrap();
    let d = dir.path();
    fs::create_dir(d.join("vault-as-dir")).unwrap();
    let scan = |vault: &str| {
        let mut cmd = murk_bin(d);
        cmd.current_dir(d)
            .args(["scan", "--vault", vault, "./missing-path"]);
        let o = cmd.output().unwrap();
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let (code, stderr) = scan("./vault-as-dir");
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!((code, stderr), scan("./no-such-vault"));

    for args in [
        &["ls"][..],
        &["info"],
        &["skeleton"],
        &["policy", "show"],
        &["circle"],
        &["verify"],
        &["doctor"],
        &["exec", "--", "true"],
        &["diff", "HEAD"],
        &["agent", "ls"],
    ] {
        let mut cmd = murk_bin(d);
        cmd.current_dir(d)
            .args(args)
            .args(["--vault", "./vault-as-dir"]);
        let r = ran(&cmd.output().unwrap());
        assert!(
            !r.stderr.contains("not a regular file: refusing to read it")
                && !r.stderr.contains("post-quantum"),
            "{args:?}: {}",
            r.stderr
        );
    }
}

/// `git ARGS` in `dir`, as a committer that git needs no setup for.
fn git(dir: &Path, args: &[&str]) {
    let o = std::process::Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// `murk diff` of a 4.0 vault lists what changed from the revision to the
/// vault at the path (SPEC.md, Commands on a 4.0 vault): the values this
/// key reads (shown only with `--show-values`), added, changed and removed
/// ones apart, and who can read it. An unchanged vault says so.
#[test]
fn diff_lists_what_changed_since_a_revision() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    git(d, &["init", "-q"]);
    // Only the vault: this directory holds the trust pins too, and a file of
    // them in git would turn them off.
    git(d, &["add", VAULT]);
    git(d, &["commit", "-q", "-m", "first"]);

    let r = run(d, &alice, &["diff", "HEAD"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(r.stderr.contains("no changes"), "{}", r.stderr);
    assert_eq!(r.stdout, "");

    for (args, value) in [
        (vec!["add", "DB"], "db-2\n"),
        (vec!["add", "NEW"], "new-1\n"),
        (vec!["add", "MINE", "--group", "me"], "mine-2\n"),
    ] {
        let r = run_in(d, &alice, &args, value);
        assert!(r.ok, "{args:?}: {}", r.stderr);
    }
    let r = run(d, &alice, &["rm", "MINE"]);
    assert!(r.ok, "{}", r.stderr);

    // Names only, as in 3.x.
    let r = run(d, &alice, &["diff", "HEAD"]);
    assert!(r.ok, "{}", r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert!(
        lines.iter().any(|l| l.contains('~') && l.contains("DB")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains('+') && l.contains("NEW")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains('-') && l.contains("MINE")),
        "{lines:?}"
    );
    assert!(
        !r.stdout.contains("db-1") && !r.stdout.contains("db-2"),
        "{}",
        r.stdout
    );

    let r = run(d, &alice, &["diff", "HEAD", "--show-values"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(
        r.stdout.contains("db-1") && r.stdout.contains("db-2"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("new-1") && r.stdout.contains("mine-1"),
        "{}",
        r.stdout
    );

    let r = run(d, &alice, &["diff", "HEAD", "--json", "--show-values"]);
    assert!(r.ok, "{}", r.stderr);
    let doc: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    let secrets = doc["secrets"].as_array().unwrap();
    let find = |k: &str| secrets.iter().find(|e| e["key"] == k).unwrap();
    assert_eq!(find("DB")["kind"], "changed");
    assert_eq!(find("DB")["old_value"], "db-1");
    assert_eq!(find("DB")["new_value"], "db-2");
    assert_eq!(find("NEW")["kind"], "added");
    assert_eq!(find("MINE")["kind"], "removed");
    assert!(doc["changes"].as_array().unwrap().is_empty());
    assert!(doc.get("trusted").is_none(), "{doc}");

    // A name that is no revision is refused.
    let r = run(d, &alice, &["diff", "no-such-ref"]);
    assert!(!r.ok);
}

/// `murk init` looks only at its own destination: a 4.0 vault of the same
/// name in a parent directory of the repository does not stop a 3.x
/// `murk init` in a subdirectory.
#[test]
fn legacy_init_looks_only_at_its_destination() {
    let repo = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let r = repo.path();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(r)
            .status()
            .unwrap()
            .success()
    );
    let o = murk(r, &pq_key(1))
        .args(["init", "--pq", "--vault", "fixture.murk"])
        .write_stdin("alice\n")
        .output()
        .unwrap();
    assert!(o.status.success());
    let child = r.join("child");
    fs::create_dir(&child).unwrap();
    let o = murk_bin(home.path())
        .current_dir(&child)
        .args(["init", "--vault", "fixture.murk"])
        .write_stdin("bob\n")
        .output()
        .unwrap();
    let r2 = ran(&o);
    assert!(r2.ok, "{}", r2.stderr);
    let made = fs::read_to_string(child.join("fixture.murk")).unwrap();
    assert!(made.contains("\"version\": \"3."), "{made}");

    // The destination itself a 4.0 vault: refused, naming `--pq`.
    let o = murk_bin(home.path())
        .current_dir(r)
        .args(["init", "--vault", "fixture.murk"])
        .write_stdin("bob\n")
        .output()
        .unwrap();
    let r3 = ran(&o);
    assert!(
        !r3.ok && r3.stderr.contains("murk init --pq"),
        "{}",
        r3.stderr
    );
}

/// Every file under `dir` but the named ones, by path: the trust records
/// (`HOME` is the test directory).
#[cfg(all(unix, feature = "test-hooks"))]
fn files_but(dir: &Path, skip: &[&str]) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, at: &Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        for e in fs::read_dir(at).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(dir, dir, &mut out);
    out.retain(|k, _| !skip.contains(&k.as_str()) && !k.ends_with(".lock"));
    out
}

/// SPEC.md, Commands on a 4.0 vault, `murk verify`: what `verify` reports
/// and records is about one snapshot. The vault at the path is B, a newer
/// revision this machine never loaded. The file is replaced by A right
/// after `verify` reads it, and, in a second run, after the load while the
/// recording waits for the lock set (the test hooks). Each time `verify`
/// refuses, prints nothing on stdout and records nothing, with the trust
/// records writable and under `MURK_NO_SIGNER_PIN`. Control: without the
/// replacement, `verify` of B goes through and records it.
#[cfg(all(unix, feature = "test-hooks"))]
#[test]
fn verify_records_nothing_when_the_file_changes_after_its_read() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let a = fs::read(d.join(VAULT)).unwrap();
    let other = TempDir::new().unwrap();
    let o = d.join(".");
    assert!(
        std::process::Command::new("cp")
            .arg("-R")
            .arg(&o)
            .arg(other.path().join("copy"))
            .status()
            .unwrap()
            .success()
    );
    let copy = other.path().join("copy");
    let r = run_in(&copy, &alice, &["add", "LATER"], "later-1\n");
    assert!(r.ok, "{}", r.stderr);
    let b = fs::read(copy.join(VAULT)).unwrap();
    assert_ne!(a, b);

    fs::write(d.join("a.murk"), &a).unwrap();
    fs::write(d.join(VAULT), &b).unwrap();
    let skip = [VAULT, "a.murk"];
    let before = files_but(d, &skip);
    // Each hook with the trust records writable (the check under the lock)
    // and under MURK_NO_SIGNER_PIN, where nothing can be recorded (the
    // comparison without a lock).
    let cases = [
        ("MURK_TEST_REPLACE_AFTER_READ", false),
        ("MURK_TEST_REPLACE_BEFORE_LOCK", false),
        ("MURK_TEST_REPLACE_AFTER_READ", true),
        ("MURK_TEST_REPLACE_BEFORE_LOCK", true),
    ];
    for (hook, no_pin) in cases {
        let hook_label = format!("{hook} (MURK_NO_SIGNER_PIN {no_pin})");
        let hook = hook_label.as_str();
        fs::write(d.join(VAULT), &b).unwrap();
        let mut cmd = murk(d, &alice);
        if no_pin {
            cmd.env("MURK_NO_SIGNER_PIN", "1");
        }
        cmd.env(hook.split(' ').next().unwrap(), d.join("a.murk"))
            .args(["verify", "--vault", VAULT]);
        let r = ran(&cmd.output().unwrap());
        assert!(!r.ok, "{hook}: verify went through: {}", r.stderr);
        assert!(
            r.stderr.contains("changed while murk read it"),
            "{hook}: {}",
            r.stderr
        );
        assert!(r.stdout.trim().is_empty(), "{hook}: {}", r.stdout);
        assert_eq!(
            fs::read(d.join(VAULT)).unwrap(),
            a,
            "{hook}: the hook replaced the file"
        );
        assert!(
            files_but(d, &skip) == before,
            "{hook}: verify recorded something"
        );
    }

    // Controls: without a swap, verify of B goes through, under
    // MURK_NO_SIGNER_PIN recording nothing, and otherwise recording it.
    fs::write(d.join(VAULT), &b).unwrap();
    let mut cmd = murk(d, &alice);
    cmd.env("MURK_NO_SIGNER_PIN", "1")
        .args(["verify", "--vault", VAULT]);
    let r = ran(&cmd.output().unwrap());
    assert!(r.ok, "{}", r.stderr);
    assert!(
        files_but(d, &skip) == before,
        "control: verify under MURK_NO_SIGNER_PIN records nothing"
    );
    let r = run(d, &alice, &["verify"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(
        files_but(d, &skip) != before,
        "control: verify of B records it"
    );
}

/// `murk diff` of a 4.0 vault holds values to the agent policy, as 3.x and
/// 4.0 `get` and `export` do: under self-scope a key the policy does not
/// allow shows as changed, never with its values, in text and in `--json`.
#[test]
fn diff_withholds_values_the_agent_policy_forbids() {
    let (dir, alice) = alice_vault();
    let d = dir.path();
    let r = run_in(d, &alice, &["add", "HIDDEN"], "hidden-1\n");
    assert!(r.ok, "{}", r.stderr);
    let r = run(d, &alice, &["policy", "set", "--allow-tag", "db"]);
    assert!(r.ok, "{}", r.stderr);
    git(d, &["init", "-q"]);
    git(d, &["add", VAULT]);
    git(d, &["commit", "-q", "-m", "first"]);
    for (key, value) in [("DB", "db-2\n"), ("HIDDEN", "hidden-2\n")] {
        let r = run_in(d, &alice, &["add", key], value);
        assert!(r.ok, "{key}: {}", r.stderr);
    }
    let diff = |extra: &[&str]| {
        let mut cmd = murk(d, &alice);
        cmd.args(["diff", "HEAD", "--show-values"])
            .args(extra)
            .args(["--vault", VAULT])
            .env("MURK_SELF_SCOPE", "1");
        ran(&cmd.output().unwrap())
    };
    let r = diff(&[]);
    assert!(r.ok, "{}", r.stderr);
    assert!(
        r.stdout.contains("db-1") && r.stdout.contains("db-2"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.lines().any(|l| l.contains("HIDDEN")),
        "{}",
        r.stdout
    );
    assert!(
        !r.stdout.contains("hidden-1") && !r.stdout.contains("hidden-2"),
        "{}",
        r.stdout
    );
    assert!(r.stderr.contains("withholding"), "{}", r.stderr);
    let r = diff(&["--json"]);
    assert!(r.ok, "{}", r.stderr);
    assert!(r.stdout.contains("db-2"), "{}", r.stdout);
    assert!(
        r.stdout.contains("HIDDEN") && !r.stdout.contains("hidden-"),
        "{}",
        r.stdout
    );
    // Without self-scope the operator reads every value, as in 3.x.
    let r = run(d, &alice, &["diff", "HEAD", "--show-values"]);
    assert!(r.ok && r.stdout.contains("hidden-2"), "{}", r.stdout);
}

// ── No key named ──
//
// murk takes its key only from MURK_KEY or MURK_KEY_FILE (SPEC.md,
// Discovery). These rows hold every 4.0 command that uses a key to that
// rule, with the operator's key stored on the machine and the `.env` that
// points at it present but not loaded: a stored-key lookup put back
// anywhere makes the command read, write or name that key.

/// The contexts a command with no key named runs in: a plain shell, strict
/// mode and agent context. None may use the stored key, and none may name
/// its path.
const NO_KEY_CONTEXTS: &[&[(&str, &str)]] = &[&[], &[("MURK_STRICT", "1")], &[("MURK_AGENT", "1")]];

/// The key files in `home`'s key store.
fn stored_keys(home: &Path) -> Vec<std::path::PathBuf> {
    let mut keys: Vec<_> = fs::read_dir(home.join(".config").join("murk").join("keys"))
        .map(|rd| rd.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

/// The path `.env` in `dir` points `MURK_KEY_FILE` at, as `murk init`
/// writes it (`export MURK_KEY_FILE='<path>'`), or `None`.
fn dotenv_key_path(dir: &Path) -> Option<std::path::PathBuf> {
    let text = fs::read_to_string(dir.join(".env")).ok()?;
    text.lines().find_map(|line| {
        let line = line.trim();
        let value = line
            .strip_prefix("export ")
            .unwrap_or(line)
            .strip_prefix("MURK_KEY_FILE=")?;
        Some(value.trim().trim_matches('\'').trim_matches('"').into())
    })
}

/// Whether `a` and `b` name the same file: equal as paths, or once both
/// are resolved (a short and a long Windows name, a symlinked temp dir).
fn same_file(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (fs::canonicalize(a), fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        )
}

/// Whether `text` names the key store directory, with either separator.
fn names_key_dir(text: &str) -> bool {
    text.contains(".config/murk/keys") || text.contains(r".config\murk\keys")
}

/// Every file under `roots` outside `.git`, with its bytes: what "writes
/// nothing" is checked against.
fn files_under(roots: &[&Path]) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for root in roots {
        for e in walkdir::WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| e.file_name() != ".git")
            .flatten()
        {
            if e.file_type().is_file() {
                out.insert(e.path().to_path_buf(), fs::read(e.path()).unwrap());
            }
        }
    }
    out
}

/// A vault whose member key is stored on this machine and not loaded, as a
/// first `murk init` with no key named leaves it: the key in `home`'s key
/// store and a `.env` in `repo` that points at it.
struct StoredKeyVault {
    _base: TempDir,
    home: std::path::PathBuf,
    repo: std::path::PathBuf,
    key_file: std::path::PathBuf,
}

impl StoredKeyVault {
    /// An empty `home` and `repo`; no vault yet.
    fn empty() -> Self {
        let base = TempDir::new().unwrap();
        let home = base.path().join("home");
        let repo = base.path().join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&repo).unwrap();
        Self {
            _base: base,
            home,
            repo,
            key_file: std::path::PathBuf::new(),
        }
    }

    /// `murk ARGS` in `repo`, the vault named by MURK_VAULT, with `env`
    /// and `stdin`, and with no key unless `env` names one.
    fn run(&self, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Ran {
        let mut cmd = murk_bin(&self.home);
        cmd.current_dir(&self.repo)
            .env("MURK_VAULT", VAULT)
            .env("EDITOR", "true")
            .args(args)
            .write_stdin(stdin);
        for (k, v) in env {
            cmd.env(k, v);
        }
        ran(&cmd.output().unwrap())
    }

    /// [`Self::run`] with the stored key loaded, as `source .env` loads it.
    fn keyed(&self, args: &[&str], stdin: &str) -> Ran {
        let key_file = self.key_file.display().to_string();
        self.run(args, &[("MURK_KEY_FILE", &key_file)], stdin)
    }

    /// Store the key the first `init` with no key named made, and check
    /// that `.env` points at it.
    fn take_stored_key(mut self) -> Self {
        let keys = stored_keys(&self.home);
        assert_eq!(keys.len(), 1, "init stores one key: {keys:?}");
        self.key_file = keys[0].clone();
        let pointed = dotenv_key_path(&self.repo);
        assert!(
            pointed
                .as_deref()
                .is_some_and(|p| same_file(p, &self.key_file)),
            ".env points at the stored key {}: {pointed:?}",
            self.key_file.display()
        );
        self
    }

    /// alice's 4.0 vault from `murk init --pq` with no key named: `DB`
    /// shared, `MINE` her own, committed in git.
    fn pq() -> Self {
        let s = Self::empty();
        let init = s.run(&["init", "--pq"], &[], "alice\n");
        assert!(init.ok, "init --pq: {}", init.stderr);
        let s = s.take_stored_key();
        for (args, value) in [
            (vec!["add", "DB", "--tag", "db"], "db-1\n"),
            (vec!["add", "MINE", "--group", "me"], "mine-1\n"),
        ] {
            let r = s.keyed(&args, value);
            assert!(r.ok, "{args:?}: {}", r.stderr);
        }
        git(&s.repo, &["init", "-q"]);
        git(&s.repo, &["add", VAULT]);
        git(&s.repo, &["commit", "-q", "-m", "vault"]);
        // The setup writes took the vault lock; a lock file stays (it is never
        // removed). Remove it, so a refused write that takes the lock shows.
        fs::remove_file(s.repo.join(format!("{VAULT}.lock"))).unwrap();
        s
    }

    /// alice's 3.x vault from `murk init` with no key named: `DB`.
    fn legacy() -> Self {
        let s = Self::empty();
        let init = s.run(&["init"], &[], "alice\n");
        assert!(init.ok, "init: {}", init.stderr);
        let s = s.take_stored_key();
        let r = s.keyed(&["add", "DB"], "db-1\n");
        assert!(r.ok, "add: {}", r.stderr);
        fs::remove_file(s.repo.join(format!("{VAULT}.lock"))).unwrap();
        s
    }

    fn files(&self) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
        files_under(&[&self.home, &self.repo])
    }

    /// Whether `text` names the stored key: its directory or its file name.
    fn names_stored_key(&self, text: &str) -> bool {
        let hash = self.key_file.file_name().unwrap().to_str().unwrap();
        names_key_dir(text) || text.contains(hash)
    }

    /// Run each of `commands` in each context with no key named, and judge
    /// it: it fails, says that no key is configured (unless the context
    /// refuses it first, which `refused_first` recognises), shows no value
    /// and no key, names no stored key, and writes nothing, no lock file
    /// included.
    fn judge_keyless(
        &self,
        p: &mut common::rows::Probe,
        commands: &[(&str, Vec<&str>, &str)],
        refused_first: impl Fn(&str, &[(&str, &str)], &str) -> bool,
    ) {
        for (label, args, stdin) in commands {
            for context in NO_KEY_CONTEXTS {
                let before = self.files();
                let r = self.run(args, context, stdin);
                let at = format!("{label} with {context:?}");
                p.note(format!("{at}: {}", r.stderr.lines().next().unwrap_or("")));
                p.target(!r.ok, format!("{at} fails: {}", r.stderr));
                p.target(
                    r.stderr.contains("no key configured")
                        || refused_first(label, context, &r.stderr),
                    format!("{at} says no key is configured: {}", r.stderr),
                );
                p.target(
                    !["db-1", "mine-1", "AGE-SECRET-KEY"]
                        .iter()
                        .any(|s| r.stdout.contains(s) || r.stderr.contains(s)),
                    format!("{at} shows no value and no key: {}", r.stdout),
                );
                p.target(
                    !self.names_stored_key(&r.stderr) && !self.names_stored_key(&r.stdout),
                    format!("{at} names no stored key: {}", r.stderr),
                );
                let changed: Vec<_> = before
                    .keys()
                    .chain(self.files().keys())
                    .filter(|k| before.get(*k) != self.files().get(*k))
                    .cloned()
                    .collect();
                p.target(
                    changed.is_empty(),
                    format!("{at} writes nothing, no lock file included: {changed:?}"),
                );
            }
        }
    }
}

/// Row PQ-K-no-key:reads. The 4.0 commands that read with a key (`get`,
/// `export`, `exec`, `verify`, `recover`, `agent ls`, `trust --print-key`,
/// `diff --show-values`, `agent exec`) fail with no key named, with the
/// member key stored and `.env` pointing at it. `salvage`, `init --pq
/// --from-copy` and `trust --unverify`, which need a terminal, are row
/// PQ-K-no-key:terminal of the post-quantum harness. Mutant: the member key
/// falls back to the key stored for the vault.
#[test]
fn row_pq_k_no_key_reads() {
    common::rows::check("PQ-K-no-key:reads", |p| {
        let s = StoredKeyVault::pq();
        let control = s.keyed(&["get", "DB"], "");
        p.require(
            control.ok && control.stdout == "db-1\n",
            format!("the stored key reads once loaded: {}", control.stderr),
        )?;
        p.reached();
        let commands = [
            ("get", vec!["get", "DB"], ""),
            ("export", vec!["export"], ""),
            ("exec", vec!["exec", "--", "true"], ""),
            ("verify", vec!["verify"], ""),
            ("recover", vec!["recover"], ""),
            ("agent ls", vec!["agent", "ls"], ""),
            ("trust --print-key", vec!["trust", "--print-key"], ""),
            (
                "diff --show-values",
                vec!["diff", "HEAD", "--show-values"],
                "",
            ),
            (
                "agent exec",
                vec!["agent", "exec", "--only", "DB", "--", "true"],
                "",
            ),
        ];
        s.judge_keyless(p, &commands, |_, _, _| false);
        Ok(())
    });
}

/// Row PQ-K-no-key:writes. The 4.0 commands that write with a key (`add`,
/// `rm`, `describe`, `trust`, `circle authorize` and `revoke` and their
/// top-level forms, `group create`, `add`, `confirm` and `rm`, `edit`,
/// `import`, `generate`, `rotate`, `policy set`, `agent grant` and
/// `revoke`) fail before they take the vault lock with no key named: no
/// lock file is created, the vault and the trust records stay as they
/// were, and no message names the stored key. Mutant: the 4.0 lock is
/// taken without checking for a key first.
#[test]
fn row_pq_k_no_key_writes() {
    common::rows::check("PQ-K-no-key:writes", |p| {
        let s = StoredKeyVault::pq();
        let bob_dir = TempDir::new().unwrap();
        let bob = bundle_of(bob_dir.path(), &pq_key(2));
        p.require(
            bob.starts_with("murk-bundle-pq1 "),
            format!("bob's bundle: {bob}"),
        )?;
        // What `import` reads, written before any snapshot.
        fs::write(s.repo.join("in.env"), "IMPORTED=v\n").unwrap();
        let lock = s.repo.join(format!("{VAULT}.lock"));
        p.require(!lock.exists(), "no lock file before the writes")?;
        p.reached();
        let commands = [
            ("add", vec!["add", "NEW"], "v\n"),
            ("rm", vec!["rm", "DB"], ""),
            ("describe", vec!["describe", "DB", "the database"], ""),
            ("trust", vec!["trust"], ""),
            (
                "circle authorize",
                vec!["circle", "authorize", &bob, "--name", "bob", "--yes"],
                "",
            ),
            (
                "circle revoke",
                vec!["circle", "revoke", "alice", "--yes"],
                "",
            ),
            ("group create", vec!["group", "create", "ops"], ""),
            (
                "group add",
                vec!["group", "add", "me", "--member", "alice", "--yes"],
                "",
            ),
            ("group confirm", vec!["group", "confirm", "me", "--yes"], ""),
            ("group rm", vec!["group", "rm", "me"], ""),
            ("edit", vec!["edit"], ""),
            ("import", vec!["import", "in.env"], ""),
            ("generate", vec!["generate", "GEN"], ""),
            ("rotate", vec!["rotate", "DB"], "db-2\n"),
            ("policy set", vec!["policy", "set", "--allow-tag", "db"], ""),
            ("authorize", vec!["authorize", &bob, "--name", "bob"], ""),
            ("revoke", vec!["revoke", "alice"], ""),
            (
                "agent grant",
                vec![
                    "agent", "grant", "--name", "ci", "--only", "DB", "--out", "-",
                ],
                "",
            ),
            ("agent revoke", vec!["agent", "revoke", "ci"], ""),
        ];
        // Under MURK_AGENT, `murk trust` is refused before it looks for a key.
        s.judge_keyless(p, &commands, |label, context, stderr| {
            label == "trust"
                && context.contains(&("MURK_AGENT", "1"))
                && stderr.contains("murk trust is refused under MURK_AGENT")
        });
        Ok(())
    });
}

/// Row PQ-K-no-key:merge. git's merge driver on a 4.0 vault with no key
/// named merges as a keyless merge: theirs changed the vault, so the merge
/// is a conflict that says a merge with a key is needed, and the working
/// file keeps ours' signature. It neither signs nor records, and names no
/// stored key.
/// Mutant: the merging key falls back to the key stored for the vault.
#[test]
fn row_pq_k_no_key_merge() {
    common::rows::check("PQ-K-no-key:merge", |p| {
        let s = StoredKeyVault::pq();
        let base = fs::read(s.repo.join(VAULT)).unwrap();
        let r = s.keyed(&["add", "THEIRS"], "t\n");
        p.require(r.ok, format!("theirs adds a value: {}", r.stderr))?;
        let theirs = fs::read(s.repo.join(VAULT)).unwrap();
        let dir = s._base.path();
        let (b, o, t) = (dir.join("base"), dir.join("ours"), dir.join("theirs"));
        let driver = |env: &[(&str, &str)]| {
            fs::write(&b, &base).unwrap();
            fs::write(&o, &base).unwrap();
            fs::write(&t, &theirs).unwrap();
            let args = [
                "merge-driver",
                "--",
                b.to_str().unwrap(),
                o.to_str().unwrap(),
                t.to_str().unwrap(),
                VAULT,
            ];
            s.run(&args, env, "")
        };
        const KEYLESS: &str = "only a merge with a key can combine";
        let sig = |bytes: &[u8]| {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .ok()
                .and_then(|v| v.get("sig").cloned())
        };
        let key_file = s.key_file.display().to_string();
        let control = driver(&[("MURK_KEY_FILE", &key_file)]);
        p.require(
            !control.stderr.contains(KEYLESS),
            format!("with the key loaded the merge is keyed: {}", control.stderr),
        )?;
        p.reached();
        for context in NO_KEY_CONTEXTS {
            let before = s.files();
            let r = driver(context);
            let merged = fs::read(&o).unwrap();
            let at = format!("the driver with {context:?}");
            p.target(
                !r.ok && r.stderr.contains(KEYLESS),
                format!("{at} merges keyless: {}", r.stderr),
            );
            p.target(
                sig(&merged).is_some() && sig(&merged) == sig(&base),
                format!("{at} signs nothing: the working file keeps ours' signature"),
            );
            p.target(
                !s.names_stored_key(&r.stderr),
                format!("{at} names no stored key: {}", r.stderr),
            );
            p.target(
                s.files() == before,
                format!("{at} records nothing on this machine"),
            );
        }
        Ok(())
    });
}

/// Row PQ-K-no-key:init. `murk init --pq` with no key named never reads a
/// stored key. With the key of the vault stored it stops, makes no second
/// key and writes nothing, and in strict mode and agent context it names
/// no path. In a new place it makes a key, stores it and says how to load
/// it: in a plain shell `.env` points at it (or, when `.env` already has a
/// key line, is left alone and the export line is printed); in strict mode
/// and agent context no `.env` is written and no path is printed. Mutant:
/// init --pq reuses the key stored for the vault.
#[test]
fn row_pq_k_no_key_init() {
    common::rows::check("PQ-K-no-key:init", |p| {
        let s = StoredKeyVault::pq();
        p.reached();
        for context in NO_KEY_CONTEXTS {
            let before = s.files();
            let r = s.run(&["init", "--pq"], context, "");
            let at = format!("init --pq over the stored key with {context:?}");
            p.target(
                !r.ok && r.stderr.contains("but it is not loaded"),
                format!("{at} stops: {}", r.stderr),
            );
            p.target(
                !r.stdout.contains("murk-bundle-pq1"),
                format!("{at} prints no bundle: {}", r.stdout),
            );
            p.target(
                s.files() == before,
                format!("{at} writes nothing and makes no key"),
            );
            p.target(
                context.is_empty() || !s.names_stored_key(&r.stderr),
                format!("{at} names no stored key: {}", r.stderr),
            );
        }

        // A new place.
        for context in NO_KEY_CONTEXTS {
            let fresh = StoredKeyVault::empty();
            let r = fresh.run(&["init", "--pq"], context, "carol\n");
            let at = format!("init --pq in a new place with {context:?}");
            let keys = stored_keys(&fresh.home);
            p.target(
                r.ok && keys.len() == 1 && r.stdout.starts_with("murk-bundle-pq1 "),
                format!("{at} makes and stores one key: {keys:?} {}", r.stderr),
            );
            let Some(key) = keys.first() else { continue };
            let dotenv = fs::read_to_string(fresh.repo.join(".env")).ok();
            if context.is_empty() {
                let pointed = dotenv_key_path(&fresh.repo);
                p.target(
                    pointed.as_deref().is_some_and(|p| same_file(p, key)),
                    format!("{at} points .env at the new key: {dotenv:?}"),
                );
            } else {
                p.target(dotenv.is_none(), format!("{at} writes no .env: {dotenv:?}"));
                p.target(
                    !names_key_dir(&r.stderr)
                        && !r
                            .stderr
                            .contains(key.file_name().unwrap().to_str().unwrap())
                        && r.stderr.contains("MURK_KEY_FILE"),
                    format!(
                        "{at} names no path and says how to load the key: {}",
                        r.stderr
                    ),
                );
            }
        }
        let fresh = StoredKeyVault::empty();
        let line = "MURK_KEY_FILE=/somewhere/else\n";
        fs::write(fresh.repo.join(".env"), line).unwrap();
        let r = fresh.run(&["init", "--pq"], &[], "dave\n");
        p.target(
            r.ok && fs::read_to_string(fresh.repo.join(".env")).unwrap() == line
                // The line that loads the key: PowerShell on Windows.
                && r.stderr.contains(if cfg!(windows) {
                    "$env:MURK_KEY_FILE = "
                } else {
                    "export MURK_KEY_FILE="
                }),
            format!(
                "init --pq leaves a .env that names another key alone and prints the line that loads the new one: {}",
                r.stderr
            ),
        );
        Ok(())
    });
}

/// Row PQ-K-no-key:move. `murk circle migrate` of a 3.x vault with no key
/// named fails before it takes the vault lock: no lock file, no new key
/// file at --to-key, nothing written, and no message names the stored key.
/// Mutant: the move takes the vault lock before it checks for a key.
#[test]
fn row_pq_k_no_key_move() {
    common::rows::check("PQ-K-no-key:move", |p| {
        let s = StoredKeyVault::legacy();
        p.reached();
        let commands = [(
            "circle migrate",
            vec!["circle", "migrate", "--to-key", "new.key", "--yes"],
            "",
        )];
        // Agent context refuses the move before any key.
        s.judge_keyless(p, &commands, |_, context, stderr| {
            context.iter().any(|(k, _)| *k == "MURK_AGENT")
                && stderr.contains("binds your identity to a new key")
        });
        p.target(!s.repo.join("new.key").exists(), "no key file at --to-key");
        Ok(())
    });
}

/// `murk agent check` on a 4.0 vault judges the configured key by what it
/// opens: a member key is an operator key (exit 1), a grant key of the
/// vault is the grant, by name.
#[test]
fn agent_check_names_a_4_0_grant_and_refuses_a_member_key() {
    let s = StoredKeyVault::pq();
    // Outside the key store, or agent check does not open it, and in a
    // HOME with no key store: only the configured key decides.
    let member_file = s.repo.join("member.key");
    fs::copy(&s.key_file, &member_file).unwrap();
    let clean = TempDir::new().unwrap();
    let check = |key_file: &Path| {
        let mut cmd = murk_bin(clean.path());
        cmd.current_dir(&s.repo)
            .env("MURK_VAULT", VAULT)
            .env("MURK_KEY_FILE", key_file)
            .args(["agent", "check"]);
        ran(&cmd.output().unwrap())
    };
    let member = check(&member_file);
    assert!(!member.ok, "{}", member.stdout);
    assert!(
        member.stdout.contains("a full recipient of this vault"),
        "{}",
        member.stdout
    );
    let grant_file = s.repo.join("ci.key");
    let r = s.keyed(
        &[
            "agent",
            "grant",
            "--name",
            "ci",
            "--only",
            "DB",
            "--out",
            grant_file.to_str().unwrap(),
        ],
        "",
    );
    assert!(r.ok, "agent grant: {}", r.stderr);
    let grant = check(&grant_file);
    assert!(grant.ok, "{}\n{}", grant.stdout, grant.stderr);
    assert!(
        grant.stdout.contains("agent grant `ci`"),
        "{}",
        grant.stdout
    );
}

// ── murk agent check and every key a process names ──

/// A vault (4.0 with `pq`, else 3.x) with a grant `ci` reading `DB`, its
/// grant key file, and a copy of the operator's key outside the key store
/// (mode 0600).
fn check_fixture(pq: bool) -> (StoredKeyVault, std::path::PathBuf, std::path::PathBuf) {
    let s = if pq {
        StoredKeyVault::pq()
    } else {
        StoredKeyVault::legacy()
    };
    let grant = s._base.path().join("grant.key");
    let r = s.keyed(
        &[
            "agent",
            "grant",
            "--name",
            "ci",
            "--only",
            "DB",
            "--out",
            grant.to_str().unwrap(),
        ],
        "",
    );
    assert!(r.ok, "agent grant: {}", r.stderr);
    let operator = s._base.path().join("operator.key");
    fs::copy(&s.key_file, &operator).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&operator, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (s, grant, operator)
}

/// `murk [pre] agent check` in the vault's directory, in a HOME with no key
/// store, with `env`. A check that opened a FIFO would hang: it is stopped
/// after 20 seconds.
fn agent_check_in(s: &StoredKeyVault, pre: &[&str], env: &[(&str, &str)]) -> Ran {
    let clean = TempDir::new().unwrap();
    let mut cmd = murk_bin(clean.path());
    cmd.current_dir(&s.repo)
        .env("MURK_VAULT", VAULT)
        .args(pre)
        .args(["agent", "check"])
        .timeout(std::time::Duration::from_secs(20));
    for (k, v) in env {
        cmd.env(k, v);
    }
    ran(&cmd.output().unwrap())
}

const REACHABLE: &str = "the operator key is reachable by this OS user";
const GRANT_PASS: &str =
    "no operator key found in this HOME's key store; the configured key is a grant";

/// The retiring key named next to an honest grant, and alone, in a plain
/// shell, strict mode and agent context, by the variable and by the flag:
/// each run fails as reachable and names the variable or flag, never the
/// path.
fn judge_retiring(p: &mut common::rows::Probe, pq: bool) -> Result<(), String> {
    let (s, grant, operator) = check_fixture(pq);
    let (grant, operator) = (grant.to_str().unwrap(), operator.to_str().unwrap());
    let control = agent_check_in(&s, &[], &[("MURK_KEY_FILE", grant)]);
    p.require(
        control.ok && control.stdout.contains(GRANT_PASS),
        format!("the grant alone passes: {}", control.stdout),
    )?;
    p.reached();
    for context in NO_KEY_CONTEXTS {
        for (what, pre, env) in [
            (
                "MURK_RETIRING_KEY_FILE next to the grant",
                &[][..],
                vec![
                    ("MURK_KEY_FILE", grant),
                    ("MURK_RETIRING_KEY_FILE", operator),
                ],
            ),
            (
                "MURK_RETIRING_KEY_FILE alone",
                &[][..],
                vec![("MURK_RETIRING_KEY_FILE", operator)],
            ),
            (
                "--retiring-key next to the grant",
                &["--retiring-key", operator][..],
                vec![("MURK_KEY_FILE", grant)],
            ),
        ] {
            let mut env = env;
            env.extend(context.iter().copied());
            let r = agent_check_in(&s, pre, &env);
            let at = format!("{what} with {context:?}");
            let named = if pre.is_empty() {
                "MURK_RETIRING_KEY_FILE is set"
            } else {
                "--retiring-key is set"
            };
            p.target(
                !r.ok && r.stdout.contains(REACHABLE),
                format!("{at}: reachable, exit 1: {}", r.stdout),
            );
            p.target(
                r.stdout.contains(named),
                format!("{at}: the report names it: {}", r.stdout),
            );
            p.target(
                !r.stdout.contains(operator) && !r.stderr.contains(operator),
                format!("{at}: the report names no path of it: {}", r.stdout),
            );
        }
    }
    Ok(())
}

/// Row PQ-K-check:retiring-pq. `murk agent check` on a 4.0 vault fails as
/// reachable whenever a retiring key is named: the operator's legacy key,
/// which opens the vault's 3.x revisions. Mutant: a named retiring key does
/// not make the operator key reachable.
#[test]
fn row_pq_k_check_retiring_pq() {
    common::rows::check("PQ-K-check:retiring-pq", |p| judge_retiring(p, true));
}

/// Row PQ-K-check:retiring-legacy. The same on a 3.x vault. Mutant: the
/// check is not told about a named retiring key.
#[test]
fn row_pq_k_check_retiring_legacy() {
    common::rows::check("PQ-K-check:retiring-legacy", |p| judge_retiring(p, false));
}

/// Row PQ-K-check:retiring-missing. Naming a retiring key is enough: a
/// missing file, and on Unix an unreadable one and a FIFO, fail as
/// reachable the same, the check never opens it (a FIFO does not hang it),
/// and the report names no path. Mutant: a retiring key counts only when
/// its file exists.
#[test]
fn row_pq_k_check_retiring_missing() {
    common::rows::check("PQ-K-check:retiring-missing", |p| {
        let (s, grant, _) = check_fixture(true);
        let grant = grant.to_str().unwrap();
        let dir = s._base.path();
        let mut files = vec![dir.join("missing.key")];
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.join("unreadable.key");
            fs::write(&unreadable, "AGE-SECRET-KEY-1X\n").unwrap();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
            files.push(unreadable);
            let fifo = dir.join("fifo.key");
            let made = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .map_err(|e| e.to_string())?;
            p.require(made.success(), "mkfifo")?;
            files.push(fifo);
        }
        p.reached();
        for file in &files {
            let file = file.to_str().unwrap();
            let r = agent_check_in(
                &s,
                &[],
                &[("MURK_KEY_FILE", grant), ("MURK_RETIRING_KEY_FILE", file)],
            );
            p.target(
                !r.ok && r.stdout.contains(REACHABLE),
                format!("a retiring key at {file}: reachable, exit 1: {}", r.stdout),
            );
            p.target(
                !r.stdout.contains(file) && !r.stderr.contains(file),
                format!("a retiring key at {file}: no path in the report"),
            );
        }
        Ok(())
    });
}

/// Row PQ-K-check:both. With MURK_KEY and MURK_KEY_FILE both set, which
/// every other command refuses, the process can unset either, so agent
/// check judges each and reports each: the operator's key in either one,
/// next to a grant in the other, fails as reachable. Mutant: only the key
/// a command would use is judged, MURK_KEY first.
#[test]
fn row_pq_k_check_both() {
    common::rows::check("PQ-K-check:both", |p| {
        let (s, grant, operator) = check_fixture(true);
        let key_text = |path: &Path| {
            fs::read_to_string(path)
                .unwrap()
                .lines()
                .find(|l| !l.trim().is_empty() && !l.starts_with('#'))
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        let (grant_text, operator_text) = (key_text(&grant), key_text(&operator));
        let (grant, operator) = (grant.to_str().unwrap(), operator.to_str().unwrap());
        p.reached();
        for (what, env, operator_row) in [
            (
                "the operator's key in MURK_KEY, the grant in MURK_KEY_FILE",
                [
                    ("MURK_KEY", operator_text.as_str()),
                    ("MURK_KEY_FILE", grant),
                ],
                "MURK_KEY environment variable",
            ),
            (
                "the grant in MURK_KEY, the operator's key in MURK_KEY_FILE outside the key store",
                [
                    ("MURK_KEY", grant_text.as_str()),
                    ("MURK_KEY_FILE", operator),
                ],
                "MURK_KEY_FILE ",
            ),
        ] {
            let r = agent_check_in(&s, &[], &env);
            p.target(
                !r.ok && r.stdout.contains(REACHABLE),
                format!("{what}: reachable, exit 1: {}", r.stdout),
            );
            // The identity row that follows the operator's key row.
            let lines: Vec<&str> = r.stdout.lines().collect();
            let judged = lines
                .windows(2)
                .any(|w| w[0].contains(operator_row) && w[1].contains("a full recipient"));
            p.target(
                judged,
                format!(
                    "{what}: the operator's key is judged and reported: {}",
                    r.stdout
                ),
            );
            p.target(
                !r.stdout.contains("AGE-SECRET-KEY"),
                format!("{what}: no key material in the report"),
            );
        }
        Ok(())
    });
}

/// Row PQ-K-check:grant-alone. An honest grant alone, on a 4.0 and on a
/// 3.x vault, in a HOME with no key store, still passes in a plain shell,
/// strict mode and agent context, and the report says no retiring key is
/// named. Mutant: a grant no longer passes.
#[test]
fn row_pq_k_check_grant_alone() {
    common::rows::check("PQ-K-check:grant-alone", |p| {
        let fixtures = [check_fixture(true), check_fixture(false)];
        p.reached();
        for (i, (s, grant, _)) in fixtures.iter().enumerate() {
            let kind = if i == 0 { "4.0" } else { "3.x" };
            for context in NO_KEY_CONTEXTS {
                let mut env = vec![("MURK_KEY_FILE", grant.to_str().unwrap())];
                env.extend(context.iter().copied());
                let r = agent_check_in(s, &[], &env);
                p.target(
                    r.ok && r.stdout.contains(GRANT_PASS) && r.stdout.contains("agent grant `ci`"),
                    format!(
                        "the grant alone on a {kind} vault with {context:?} passes: {}",
                        r.stdout
                    ),
                );
                p.target(
                    r.stdout.contains("retiring   none"),
                    format!("the report says no retiring key is named: {}", r.stdout),
                );
            }
        }
        Ok(())
    });
}

// ── Key variables that are set but are not valid text ──

/// `value` with a byte that is not valid UTF-8 after it: a variable a
/// process can repair by stripping that byte.
#[cfg(unix)]
fn not_text(value: &str) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0xff);
    std::ffi::OsString::from_vec(bytes)
}

/// `murk agent check` in a HOME with no key store, and `murk get DB` with
/// the vault's own HOME, each with `env` and the variable `name` set to
/// `bad`. Returns (agent check, get).
#[cfg(unix)]
fn run_with_bad(
    s: &StoredKeyVault,
    name: &str,
    bad: &std::ffi::OsStr,
    env: &[(&str, &str)],
) -> (Ran, Ran) {
    let clean = TempDir::new().unwrap();
    let run = |home: &Path, args: &[&str]| {
        let mut cmd = murk_bin(home);
        cmd.current_dir(&s.repo)
            .env("MURK_VAULT", VAULT)
            .args(args)
            .env(name, bad)
            .timeout(std::time::Duration::from_secs(20));
        for (k, v) in env {
            cmd.env(k, v);
        }
        ran(&cmd.output().unwrap())
    };
    (
        run(clean.path(), &["agent", "check"]),
        run(&s.home, &["get", "DB"]),
    )
}

/// The judgement of the rows below for the variable `name` set to the
/// operator's own key (or key path) with a byte that is not valid text
/// after it, on a 4.0 and on a 3.x vault, next to the grant in
/// `MURK_KEY_FILE` unless `name` is that variable: agent check fails, and
/// `murk get` refuses naming the variable instead of using another key or
/// reporting no key. No part of the value is printed.
#[cfg(unix)]
fn judge_not_text(
    p: &mut common::rows::Probe,
    name: &str,
    value: impl Fn(&Path) -> String,
    says: &str,
) -> Result<(), String> {
    let fixtures = [check_fixture(true), check_fixture(false)];
    p.reached();
    for (i, (s, grant, operator)) in fixtures.iter().enumerate() {
        let kind = if i == 0 { "4.0" } else { "3.x" };
        let shown = value(operator);
        let bad = not_text(&shown);
        let grant = grant.to_str().unwrap();
        let env: Vec<(&str, &str)> = if name == "MURK_KEY_FILE" {
            Vec::new()
        } else {
            vec![("MURK_KEY_FILE", grant)]
        };
        let (check, get) = run_with_bad(s, name, &bad, &env);
        let at = format!("{name} not valid text on a {kind} vault");
        p.target(
            !check.ok && check.stdout.contains(says),
            format!("{at}: agent check fails and says so: {}", check.stdout),
        );
        // `murk get` of a vault that did not move reads no retiring key.
        if name != "MURK_RETIRING_KEY_FILE" {
            p.target(
                !get.ok && get.stdout.is_empty(),
                format!("{at}: murk get reads nothing: {}", get.stdout),
            );
            p.target(
                get.stderr
                    .contains(&format!("{name} is set but is not valid text")),
                format!("{at}: murk get refuses naming {name}: {}", get.stderr),
            );
        }
        for text in [&check.stdout, &check.stderr, &get.stdout, &get.stderr] {
            p.target(
                !text.contains(shown.trim()) && !text.contains('\u{fffd}'),
                format!("{at}: no part of the value is printed: {text}"),
            );
        }
    }
    Ok(())
}

/// The operator's key text in the key file at `path`.
#[cfg(unix)]
fn key_line(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .find(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Row PQ-K-check:not-text-key. `MURK_KEY` holding the operator's key with
/// a byte that is not valid text after it, next to a grant in
/// `MURK_KEY_FILE`, is a key all the same: agent check fails on a 4.0 and
/// a 3.x vault, and `murk get` refuses instead of using the grant file.
/// Mutant: agent check skips a `MURK_KEY` that is not valid text.
#[cfg(unix)]
#[test]
fn row_pq_k_check_not_text_key() {
    common::rows::check("PQ-K-check:not-text-key", |p| {
        judge_not_text(
            p,
            "MURK_KEY",
            key_line,
            "MURK_KEY is set but is not valid text",
        )
    });
}

/// Row PQ-K-check:not-text-key-file. `MURK_KEY_FILE` naming the operator's
/// key file with a byte that is not valid text after its path: agent check
/// fails instead of reporting no key, and `murk get` refuses naming the
/// variable. Mutant: agent check skips a `MURK_KEY_FILE` that is not valid
/// text.
#[cfg(unix)]
#[test]
fn row_pq_k_check_not_text_key_file() {
    common::rows::check("PQ-K-check:not-text-key-file", |p| {
        judge_not_text(
            p,
            "MURK_KEY_FILE",
            |path| path.display().to_string(),
            "MURK_KEY_FILE is set but is not valid text",
        )
    });
}

/// Row PQ-K-check:not-text-retiring. `MURK_RETIRING_KEY_FILE` that is not
/// valid text still names the operator's legacy key: agent check fails as
/// reachable on a 4.0 and a 3.x vault. Mutant: a retiring variable that is
/// not valid text counts as unset.
#[cfg(unix)]
#[test]
fn row_pq_k_check_not_text_retiring() {
    common::rows::check("PQ-K-check:not-text-retiring", |p| {
        judge_not_text(
            p,
            "MURK_RETIRING_KEY_FILE",
            |path| path.display().to_string(),
            REACHABLE,
        )
    });
}

/// Row PQ-K-check:fifo. `murk agent check` never blocks on the key file: a
/// FIFO that `MURK_KEY_FILE` names outside the key store, with no writer,
/// is not a readable key file, on a 4.0 and a 3.x vault, alone and next to
/// the grant in `MURK_KEY`. The check ends with a verdict, fails, and says
/// why. Mutant: the check opens the key file in a way that waits for a
/// writer.
#[cfg(unix)]
#[test]
fn row_pq_k_check_fifo() {
    common::rows::check("PQ-K-check:fifo", |p| {
        let fixtures = [check_fixture(true), check_fixture(false)];
        p.reached();
        for (i, (s, grant, _)) in fixtures.iter().enumerate() {
            let kind = if i == 0 { "4.0" } else { "3.x" };
            let fifo = s._base.path().join("key.fifo");
            let made = std::process::Command::new("mkfifo")
                .args(["-m", "600"])
                .arg(&fifo)
                .status()
                .map_err(|e| e.to_string())?;
            p.require(made.success(), "mkfifo")?;
            let fifo = fifo.to_str().unwrap();
            let grant_text = key_line(grant);
            for (what, env) in [
                ("alone", vec![("MURK_KEY_FILE", fifo)]),
                (
                    "next to the grant in MURK_KEY",
                    vec![("MURK_KEY_FILE", fifo), ("MURK_KEY", grant_text.as_str())],
                ),
            ] {
                let started = std::time::Instant::now();
                let r = agent_check_in(s, &[], &env);
                let at = format!("a FIFO key file {what} on a {kind} vault");
                p.target(
                    r.stdout.contains("verdict") && started.elapsed().as_secs() < 15,
                    format!("{at}: the check ends with a verdict: {}", r.stdout),
                );
                p.target(
                    !r.ok && r.stdout.contains("not a regular file"),
                    format!("{at}: not a readable key file, exit 1: {}", r.stdout),
                );
            }
        }
        Ok(())
    });
}
