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
