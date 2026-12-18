#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Checks the verdicts of scripts/matrix-gate.sh against canned Actions API
# job listings, served by a fake gh, for the twelve-shard row mutant matrix.
# Run from anywhere: bash scripts/test-matrix-gate.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The fake gh prints the file $FAKE_PAGES and exits with $FAKE_STATUS.
mkdir -p "$work/bin"
cat >"$work/bin/gh" <<'EOF'
#!/bin/sh
cat "$FAKE_PAGES"
[ "${FAKE_STATUS:-0}" -eq 0 ] || echo "gh: Bad credentials (HTTP 401)" >&2
exit "${FAKE_STATUS:-0}"
EOF
chmod +x "$work/bin/gh"

# shards ATTEMPT CONCLUSION K... — the jobs of shards K of 12, one JSON per line.
shards() {
  local a=$1 c=$2
  shift 2
  for k in "$@"; do
    jq -cn --arg n "Invariant row mutants $k/12" --argjson a "$a" --arg c "$c" \
      '{name: $n, run_attempt: $a, status: "completed", conclusion: $c}'
  done
}
# others ATTEMPT — the jobs of the run that are not shards, the gate itself
# (still running) among them.
others() {
  jq -cn --argjson a "$1" '
    {name: "Invariant row mutants", run_attempt: $a, status: "in_progress", conclusion: null},
    {name: "trust profile 0/45", run_attempt: $a, status: "completed", conclusion: "skipped"}'
}
# pages SIZE — the job lines on standard input as API pages of SIZE jobs.
pages() {
  jq -sc --argjson size "$1" '
    length as $t | range(0; $t; $size) as $i | {total_count: $t, jobs: .[$i:$i + $size]}'
}

all=(0 1 2 3 4 5 6 7 8 9 10 11)
names=()
for k in "${all[@]}"; do names+=("Invariant row mutants $k/12"); done
family='^Invariant row mutants [0-9]+/[0-9]+$'

failures=0
# check CASE ATTEMPT WANT [STATUS] — run the gate in run attempt ATTEMPT on
# the listing $work/CASE, gh exiting with STATUS; WANT is pass or fail.
check() {
  local name=$1 attempt=$2 want=$3 got=pass
  if ! PATH="$work/bin:$PATH" FAKE_PAGES="$work/$name" FAKE_STATUS="${4:-0}" \
    GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT="$attempt" \
    bash "$root/scripts/matrix-gate.sh" "$family" "${names[@]}" >"$work/$name.out" 2>&1; then
    got=fail
  fi
  # The first reason the gate gave, or its last line when it passed.
  local why
  why=$(grep -m1 -e '^bad ' -e '::error' "$work/$name.out" || tail -n1 "$work/$name.out")
  if [ "$got" = "$want" ]; then
    printf 'ok    %-28s %-4s  %s\n' "$name" "$got" "$why"
  else
    printf 'FAIL  %-28s %-4s  wanted %s\n' "$name" "$got" "$want"
    sed 's/^/    /' "$work/$name.out"
    failures=$((failures + 1))
  fi
}

{ shards 1 success "${all[@]}"; others 1; } | pages 100 >"$work/all-success"
check all-success 1 pass

{ shards 1 success 0 1 2 3 4 6 7 8 9 10 11; shards 1 cancelled 5; others 1; } |
  pages 100 >"$work/one-cancelled"
check one-cancelled 1 fail

{ shards 1 success 0 1 2 3 4 5 6 8 9 10 11; others 1; } | pages 100 >"$work/one-missing"
check one-missing 1 fail

{ shards 1 success "${all[@]}" 3; others 1; } | pages 100 >"$work/duplicate-name"
check duplicate-name 1 fail

echo '{"message":"Bad credentials","status":"401"}' >"$work/api-error"
check api-error 1 fail 1

echo '{"message":"Not Found","status":"404"}' >"$work/api-not-a-listing"
check api-not-a-listing 1 fail

# A partial re-run copies the jobs it does not re-run into the new attempt.
{
  shards 1 success "${all[@]}"
  others 1
  shards 2 success 0 1 2 3 5 6 7 8 9 10 11
  shards 2 failure 4
  others 2
} | pages 100 >"$work/rerun-1-success-2-failure"
check rerun-1-success-2-failure 2 fail

# The same, should a re-run list only the jobs it ran.
{ shards 1 success "${all[@]}"; others 1; shards 2 failure 4; others 2; } |
  pages 100 >"$work/rerun-2-failure-no-copies"
check rerun-2-failure-no-copies 2 fail

{
  shards 1 success 0 1 2 3 5 6 7 8 9 10 11
  shards 1 failure 4
  others 1
  shards 2 success "${all[@]}"
  others 2
} | pages 100 >"$work/rerun-1-failure-2-success"
check rerun-1-failure-2-success 2 pass

{ shards 1 success "${all[@]}"; others 1; } | pages 5 >"$work/paginated"
check paginated 1 pass

head -n2 "$work/paginated" >"$work/paginated-truncated"
check paginated-truncated 1 fail

{ shards 1 success "${all[@]}"; others 1; shards 1 success 12 | sed 's|12/12|12/13|'; } |
  pages 100 >"$work/unexpected-shard"
check unexpected-shard 1 fail

if [ "$failures" -ne 0 ]; then
  echo "$failures matrix gate cases gave the wrong verdict"
  exit 1
fi
echo "every matrix gate case gave the right verdict"
