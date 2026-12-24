#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Checks the Test and Grid matrices scripts/ci-matrices.sh builds for each
# kind of CI run, and that the nightly Grid workflow selects the grid rows
# with the same nextest filter as ci.yaml.
# Run from anywhere: bash scripts/test-ci-matrices.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "FAIL  $*"
  failures=$((failures + 1))
}

linux_windows_grid='ubuntu-latest:0/3 ubuntu-latest:1/3 ubuntu-latest:2/3 windows-latest:0/4 windows-latest:1/4 windows-latest:2/4 windows-latest:3/4'
full_grid='ubuntu-latest:0/3 ubuntu-latest:1/3 ubuntu-latest:2/3 macos-latest:0/2 macos-latest:1/2 windows-latest:0/4 windows-latest:1/4 windows-latest:2/4 windows-latest:3/4'

# check NAME MACOS EVENT REF WANT_TEST WANT_GRID — build the matrices for a
# run whose need-macos.sh decision was MACOS, and compare the Test OSes and
# the Grid os:shard/of entries with the wanted lists.
check() {
  local name=$1 out="$work/$1.output" test grid
  : >"$out"
  MACOS=$2 EVENT=$3 REF=$4 GITHUB_OUTPUT=$out bash "$root/scripts/ci-matrices.sh" >"$work/$name.out"
  test=$(sed -n 's/^test=//p' "$out" | jq -r 'join(" ")')
  grid=$(sed -n 's/^grid=//p' "$out" | jq -r 'map("\(.os):\(.shard)/\(.of)") | join(" ")')
  if [ "$test" = "$5" ] && [ "$grid" = "$6" ]; then
    printf 'ok    %s\n' "$name"
    sed 's/^/        /' "$work/$name.out"
  else
    fail "$name"
    printf '    test: got  %s\n          want %s\n' "$test" "$5"
    printf '    grid: got  %s\n          want %s\n' "$grid" "$6"
  fi
}

check pr-rust-change true pull_request refs/pull/1/merge \
  "ubuntu-latest macos-latest windows-latest" "$linux_windows_grid"
check pr-docs-only false pull_request refs/pull/1/merge \
  "ubuntu-latest windows-latest" "$linux_windows_grid"
check push-main-rust-change true push refs/heads/main \
  "ubuntu-latest macos-latest windows-latest" "$linux_windows_grid"
check push-main-docs-only false push refs/heads/main \
  "ubuntu-latest windows-latest" "$linux_windows_grid"
check tag true push refs/tags/v1.2.3 \
  "ubuntu-latest macos-latest windows-latest" "$full_grid"
check workflow-dispatch true workflow_dispatch refs/heads/main \
  "ubuntu-latest macos-latest windows-latest" "$full_grid"
# Only an explicit false leaves Test (macos-latest) out.
check pr-no-decision "" pull_request refs/pull/1/merge \
  "ubuntu-latest macos-latest windows-latest" "$linux_windows_grid"
check push-other-branch true push refs/heads/topic \
  "ubuntu-latest macos-latest windows-latest" "$linux_windows_grid"
# The Windows grid shards run a sample of the cells; the others run them all.
grep -q '"os":"windows-latest","shard":0,"of":4,"sample":"1"' "$work/tag.output" \
  || fail "tag: the Windows grid shards lost their sample"
grep -q '"os":"macos-latest","shard":0,"of":2}' "$work/tag.output" \
  || fail "tag: the macOS grid shards run a sample"

# The Test job runs every test but GRID_TESTS and the Grid jobs run only
# GRID_TESTS, so the nightly copy must stay the same filter as ci.yaml's.
filter() {
  local values
  values=$(sed -n 's/^  GRID_TESTS: //p' "$root/.github/workflows/$1")
  if [ "$(grep -c . <<<"$values")" -ne 1 ]; then
    echo "FAIL  $1 must define GRID_TESTS exactly once at the workflow level" >&2
    return 1
  fi
  printf '%s\n' "$values"
}
if ci=$(filter ci.yaml) && nightly=$(filter grid.yaml); then
  if [ "$ci" = "$nightly" ]; then
    printf 'ok    GRID_TESTS is the same in ci.yaml and grid.yaml: %s\n' "$ci"
  else
    fail "GRID_TESTS differs: ci.yaml has '$ci', grid.yaml has '$nightly'"
  fi
else
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures CI matrix case(s) failed"
  exit 1
fi
echo "every CI matrix case gave the right matrices"
