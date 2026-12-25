#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Build the Test and Grid matrices of a CI run (.github/workflows/ci.yaml).
#
# Linux and Windows always run. macOS runners are scarce, so:
#   Test (macos-latest)  runs unless scripts/need-macos.sh decided that the
#                        changes cannot affect macOS (MACOS=false).
#   macOS Grid shards    run only on a tag push and on workflow_dispatch.
#                        Pull requests and pushes to main never get them; the
#                        nightly Grid workflow (.github/workflows/grid.yaml)
#                        runs them on main instead.
# Only an explicit MACOS=false leaves Test (macos-latest) out, and it also
# keeps the macOS Grid shards out.
#
# Reads MACOS (true|false, from need-macos.sh), EVENT (github.event_name) and
# REF (github.ref). Prints both matrices and writes test=... and grid=... to
# GITHUB_OUTPUT when set. scripts/test-ci-matrices.sh checks every event.
#
# Usage: scripts/ci-matrices.sh
set -euo pipefail

test_all='["ubuntu-latest", "macos-latest", "windows-latest"]'
# The shard counts are explained above the matrices job in ci.yaml. The
# nightly Grid workflow runs the same two macOS shards.
grid_all='[
  {"os": "ubuntu-latest", "shard": 0, "of": 3},
  {"os": "ubuntu-latest", "shard": 1, "of": 3},
  {"os": "ubuntu-latest", "shard": 2, "of": 3},
  {"os": "macos-latest", "shard": 0, "of": 2},
  {"os": "macos-latest", "shard": 1, "of": 2},
  {"os": "windows-latest", "shard": 0, "of": 4, "sample": "1"},
  {"os": "windows-latest", "shard": 1, "of": 4, "sample": "1"},
  {"os": "windows-latest", "shard": 2, "of": 4, "sample": "1"},
  {"os": "windows-latest", "shard": 3, "of": 4, "sample": "1"}
]'

event=${EVENT:-} ref=${REF:-}
macos_test=true macos_grid=false
if [ "${MACOS:-}" = false ]; then
  macos_test=false
elif [ "$event" = workflow_dispatch ] || { [ "$event" = push ] && [[ $ref == refs/tags/* ]]; }; then
  macos_grid=true
fi

test=$(jq -c --argjson keep "$macos_test" 'map(select($keep or . != "macos-latest"))' <<<"$test_all")
grid=$(jq -c --argjson keep "$macos_grid" 'map(select($keep or .os != "macos-latest"))' <<<"$grid_all")

echo "Test: $test"
echo "Grid: $grid"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "test=$test"
    echo "grid=$grid"
  } >>"$GITHUB_OUTPUT"
fi
