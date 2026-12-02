// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fs;

use assert_fs::TempDir;

use crate::common::{murk_bin, real_path};

/// Setup reads the user's global attributes file where git itself would look
/// even when git cannot name it. With no `HOME`, `git var GIT_ATTR_GLOBAL`
/// fails; murk falls back to `.config/git/attributes` under the home directory
/// it knows (`USERPROFILE`), and an empty `XDG_CONFIG_HOME` is unset, as it is
/// for git: it does not mean the current directory. A merge attribute there
/// still stops setup, and nothing is written.
#[cfg(unix)]
#[test]
fn setup_merge_driver_reads_the_global_attributes_file_when_git_cannot_name_it() {
    let tmp = TempDir::new().unwrap();
    let base = real_path(tmp.path());
    let (repo, home) = (base.join("repo"), base.join("home"));
    let attributes = home.join(".config/git/attributes");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(attributes.parent().unwrap()).unwrap();
    fs::write(&attributes, "*.murk merge=custom\n").unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert!(init.status.success());

    let out = murk_bin(&home)
        .args(["setup-merge-driver"])
        .current_dir(&repo)
        .env_remove("HOME")
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", "")
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!("{}:1: *.murk merge=custom", attributes.display())),
        "{stderr}"
    );
    assert!(stderr.contains("changed nothing"), "{stderr}");
    assert!(!repo.join(".gitattributes").exists());
}
