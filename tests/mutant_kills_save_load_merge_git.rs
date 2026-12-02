// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Behaviour of the save and git paths that only the CLI shows, pinned so a
//! change to it fails a suite the trust mutation profile runs.

// Shared with the other suites; each module here uses only part of it.
#[allow(dead_code)]
mod common;

/// Where setup looks for the user's global attributes file.
#[path = "mutant_kills_save_load_merge_git/git.rs"]
mod git;
/// What a published save reports.
#[path = "mutant_kills_save_load_merge_git/save.rs"]
mod save;
