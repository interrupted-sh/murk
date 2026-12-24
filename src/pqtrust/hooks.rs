// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use serde::{Deserialize, Serialize};

use super::strict::{hex, text};
use super::writes::{atomic_replace, write_guard};
#[cfg(feature = "test-hooks")]
use super::{LIMIT_VAR, STOP_STATUS, STOP_VAR};
use super::{TRUST_FILE_VERSION, lineage_file, read_regular};

// ── The lineage cache ──

/// One definitive lineage failure (SPEC.md, Encodings, The lineage cache):
/// the place, HEAD's commit, the working file's SHA-256 and the SHA-256 of
/// `accepted_heads` in canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageKey {
    pub repo: String,
    pub path: String,
    pub head: String,
    pub file_sha256: String,
    pub heads_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LineageCache {
    v: u64,
    vault_id: String,
    failed: Vec<LineageKey>,
}

/// The most failures the cache keeps, and its largest size.
const LINEAGE_ENTRIES: usize = 64;
const LINEAGE_BYTES: u64 = 64 * 1024;

/// The failures in the lineage cache of `id`, oldest first. A cache that is
/// missing, does not read by the grammar, or names another id counts as
/// empty: it holds no trust fact, and can only make the check fail.
pub(super) fn lineage_cache(id: &str) -> Vec<LineageKey> {
    let Some(path) = lineage_file(id) else {
        return Vec::new();
    };
    let Ok(Some(bytes)) = read_regular(&path, LINEAGE_BYTES) else {
        return Vec::new();
    };
    let Ok(c) = serde_json::from_slice::<LineageCache>(&bytes) else {
        return Vec::new();
    };
    let valid = c.v == TRUST_FILE_VERSION
        && c.vault_id == id
        && c.failed.len() <= LINEAGE_ENTRIES
        && c.failed.iter().enumerate().all(|(i, k)| {
            !c.failed[..i].contains(k)
                && text(&k.repo, "repo").is_ok()
                && text(&k.path, "path").is_ok()
                && hex(&k.file_sha256, 64, "").is_ok()
                && hex(&k.heads_sha256, 64, "").is_ok()
                && k.head.len() >= 40
                && k.head
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        });
    if valid { c.failed } else { Vec::new() }
}

/// Whether the lineage cache of `id` holds the failure `key`.
pub fn lineage_failed(id: &str, key: &LineageKey) -> bool {
    lineage_cache(id).contains(key)
}

/// Record the definitive lineage failure `key` for `id`, by atomic replace
/// without the lock set, only where the trust file could be written. A key
/// already there moves to the newest position; the oldest are dropped past
/// 64 entries and until the file fits in 64 KiB. A failed write is a
/// warning, never a refusal.
pub fn cache_lineage_failure(vault_path: &str, id: &str, key: LineageKey) {
    if write_guard(vault_path).is_err() {
        return;
    }
    let Some(path) = lineage_file(id) else {
        return;
    };
    let mut failed = lineage_cache(id);
    failed.retain(|k| *k != key);
    failed.push(key);
    let excess = failed.len().saturating_sub(LINEAGE_ENTRIES);
    failed.drain(..excess);
    let bytes = loop {
        let Ok(mut b) = serde_json::to_vec_pretty(&LineageCache {
            v: TRUST_FILE_VERSION,
            vault_id: id.to_string(),
            failed: failed.clone(),
        }) else {
            return;
        };
        b.push(b'\n');
        if b.len() as u64 <= LINEAGE_BYTES || failed.is_empty() {
            break b;
        }
        failed.remove(0);
    };
    if let Some(dir) = path.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
            .map_err(|e| e.to_string())
            .and_then(|()| atomic_replace(&path, &bytes, "lineage"))
    {
        eprintln!(
            "warn could not write the lineage cache {}: {e}",
            path.display()
        );
    }
}

// ── The stop hook ──

/// Every stop point (SPEC.md, Test hook for interrupted saves).
pub fn stop_points() -> Vec<String> {
    let mut out: Vec<String> = [
        "pending-removal",
        "before-rename",
        "migrate-before-rename",
        "rename",
        "pq-json",
        "pin",
        "recovery-kept",
        "witness",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    for p in [
        "pending-removal",
        "pq-json",
        "trust",
        "load",
        "merge",
        "unverify",
        "re-add",
        "grant-revoke",
        "witness",
    ] {
        out.push(format!("{p}.tmp-written"));
        out.push(format!("{p}.renamed"));
    }
    out
}

/// In a `test-hooks` build, an unknown `MURK_TEST_STOP_AFTER` point, or a
/// `MURK_TEST_TRUST_FILE_LIMIT` that is not a number of bytes, is an error.
/// Elsewhere the variables are ignored.
pub fn check_hook_vars() -> Result<(), String> {
    #[cfg(feature = "test-hooks")]
    {
        if let Some(v) = std::env::var_os(STOP_VAR) {
            let v = v.to_string_lossy();
            if !stop_points().iter().any(|p| *p == v) {
                return Err(format!("{STOP_VAR}: unknown stop point {v:?}"));
            }
        }
        if let Some(v) = std::env::var_os(LIMIT_VAR)
            && v.to_str().and_then(|v| v.parse::<u64>().ok()).is_none()
        {
            return Err(format!(
                "{LIMIT_VAR}: not a number of bytes: {}",
                v.to_string_lossy()
            ));
        }
    }
    Ok(())
}

/// In a `test-hooks` build, exit with status [`STOP_STATUS`](super::STOP_STATUS) right here,
/// without cleanup, when `MURK_TEST_STOP_AFTER` names `point`.
pub fn stop_after(point: &str) {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os(STOP_VAR).is_some_and(|v| v == point) {
        std::process::exit(STOP_STATUS);
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = point;
}
