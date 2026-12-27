// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Staged writes: a temporary file next to its target, fsynced, then renamed
//! over it. What survives a crash depends on the order of the write, the
//! fsync, the rename and the directory fsync, so each caller keeps that order
//! itself; these helpers are only the steps.

use std::io::Write;
use std::path::Path;

/// The directory a rename onto `path` happens in: `path`'s parent, or `.`
/// for a bare file name.
pub(crate) fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    }
}

/// Create a temporary file in `dir`, mode `0600` before anything is written,
/// write `parts` to it in order (one write per part), and fsync it.
pub(crate) fn stage_0600(dir: &Path, parts: &[&[u8]]) -> std::io::Result<tempfile::NamedTempFile> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    for part in parts {
        tmp.write_all(part)?;
    }
    tmp.as_file().sync_all()?;
    Ok(tmp)
}

/// Fsync the directory `dir` on Unix, so a vault renamed into it survives
/// power loss. A failure cannot undo the rename, so it warns and the caller
/// goes on to record the save; a warning that cannot be written (stderr
/// closed) is dropped.
pub(crate) fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
        let _ = writeln!(
            std::io::stderr(),
            "warn vault written, but could not sync directory {}: {e}. The save may not survive a crash",
            dir.display()
        );
    }
    #[cfg(not(unix))]
    let _ = dir;
}
