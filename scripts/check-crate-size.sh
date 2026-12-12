#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Package the murk-cli crate (without the verify build) and fail if the .crate
# is over the limit. crates.io refuses a crate over 10 MiB (0.15.6 failed to
# publish at 10.5 MB), so this keeps a margin: the `include` list in
# Cargo.toml should ship only what building murk needs.
#
# Usage: scripts/check-crate-size.sh [limit-bytes]   (default: 8 MiB)
set -euo pipefail

limit="${1:-$((8 * 1024 * 1024))}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

target="$(mktemp -d)"
trap 'rm -rf "$target"' EXIT
CARGO_TARGET_DIR="$target" cargo package -p murk-cli --locked --no-verify --allow-dirty --quiet
crate="$(ls "$target"/package/murk-cli-*.crate)"
size="$(wc -c <"$crate" | tr -d ' ')"
echo "$(basename "$crate"): $size bytes (limit $limit)"
if [ "$size" -gt "$limit" ]; then
  echo "::error title=Crate too large::$(basename "$crate") is $size bytes, over $limit; crates.io refuses a crate over 10 MiB. Check the include list in Cargo.toml (cargo package --list)." >&2
  exit 1
fi
