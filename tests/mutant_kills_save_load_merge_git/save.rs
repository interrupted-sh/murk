// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use assert_fs::TempDir;

use crate::common::{init_vault, murk};

/// What a successful `murk` run printed on stderr.
fn stderr_of(cmd: &mut assert_cmd::Command) -> String {
    let out = cmd.assert().success();
    String::from_utf8(out.get_output().stderr.clone()).unwrap()
}

/// A published save names each recipient a group gained and no one else: not a
/// member the group already had, and no one at all when the save leaves the
/// groups alone.
#[test]
fn a_save_says_which_recipients_a_group_gained() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let bob = murk_cli::crypto::generate_age_identity()
        .to_public()
        .to_string();
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &bob,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // The creator is the group's first member.
    let created =
        stderr_of(murk(&dir, &key).args(["group", "create", "ops", "--vault", "test.murk"]));
    assert!(
        created.contains("◆ group ops gained testuser ("),
        "{created}"
    );

    let added = stderr_of(murk(&dir, &key).args([
        "group",
        "add",
        "ops",
        "--member",
        "bob",
        "--vault",
        "test.murk",
    ]));
    assert!(added.contains("◆ group ops gained bob ("), "{added}");
    assert!(
        !added.contains("gained testuser"),
        "the creator was already a member: {added}"
    );

    let unrelated = stderr_of(
        murk(&dir, &key)
            .args(["add", "API_KEY", "--vault", "test.murk"])
            .write_stdin("value\n"),
    );
    assert!(!unrelated.contains("gained"), "{unrelated}");
}
