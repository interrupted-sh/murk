#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Checks the verdicts of scripts/matrix-gate.sh against canned Actions API
# job listings, served by a fake gh, for the twelve-shard row mutant matrix.
# Each case names the verdict and the reason the gate must give, so a case
# cannot pass or fail for some other reason.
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
# others ATTEMPT [COUNT] — the jobs of the run that are not shards: the gate
# itself (still running), and COUNT (default 1) skipped profile jobs.
others() {
  jq -cn --argjson a "$1" --argjson n "${2:-1}" '
    {name: "Invariant row mutants", run_attempt: $a, status: "in_progress", conclusion: null},
    (range($n) | {name: "trust profile \(.)/45", run_attempt: $a, status: "completed", conclusion: "skipped"})'
}
# pages SIZE — the job lines on standard input as API pages of SIZE jobs,
# each job given a distinct id.
pages() {
  jq -sc --argjson size "$1" '
    [to_entries[] | {id: (1000 + .key)} + .value] | length as $t
    | range(0; $t; $size) as $i | {total_count: $t, jobs: .[$i:$i + $size]}'
}
# shard K EDIT — a jq filter applying EDIT to the job of shard K on each page.
shard() {
  printf '.jobs |= map(if .name == "Invariant row mutants %s/12" then %s else . end)' "$1" "$2"
}

all=(0 1 2 3 4 5 6 7 8 9 10 11)
names=()
for k in "${all[@]}"; do names+=("Invariant row mutants $k/12"); done
family='^Invariant row mutants [0-9]+/[0-9]+$'

failures=0
# check CASE ATTEMPT WANT REASON [STATUS] — run the gate in run attempt
# ATTEMPT on the listing $work/CASE, gh exiting with STATUS. WANT is pass or
# fail; REASON must be in the first reason the gate gives (on a pass, its
# last line).
check() {
  local name=$1 attempt=$2 want=$3 reason=$4 got=pass why
  if ! PATH="$work/bin:$PATH" FAKE_PAGES="$work/$name" FAKE_STATUS="${5:-0}" \
    GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT="$attempt" \
    bash "$root/scripts/matrix-gate.sh" "$family" "${names[@]}" >"$work/$name.out" 2>&1; then
    got=fail
  fi
  if [ "$got" = pass ]; then
    why=$(tail -n1 "$work/$name.out")
  else
    why=$(grep -m1 -e '^bad ' -e '::error' "$work/$name.out" || true)
  fi
  if [ "$got" = "$want" ] && [[ $why == *"$reason"* ]]; then
    printf 'ok    %-34s %-4s  %s\n' "$name" "$got" "$why"
  else
    printf 'FAIL  %-34s %-4s  wanted %s with "%s"\n' "$name" "$got" "$want" "$reason"
    sed 's/^/    /' "$work/$name.out"
    failures=$((failures + 1))
  fi
}

{ shards 1 success "${all[@]}"; others 1; } | pages 100 >"$work/all-success"
check all-success 1 pass "every one of the 12 jobs succeeded"

{ shards 1 success 0 1 2 3 4 6 7 8 9 10 11; shards 1 cancelled 5; others 1; } |
  pages 100 >"$work/one-cancelled"
check one-cancelled 1 fail "5/12: completed with conclusion cancelled in attempt 1"

{ shards 1 success 0 1 2 3 4 5 6 8 9 10 11; others 1; } | pages 100 >"$work/one-missing"
check one-missing 1 fail "7/12: no job in attempt 1"

{ shards 1 success "${all[@]}" 3; others 1; } | pages 100 >"$work/duplicate-name"
check duplicate-name 1 fail "3/12: 2 jobs in attempt 1"

echo '{"message":"Bad credentials","status":"401"}' >"$work/api-error"
check api-error 1 fail "listing the jobs of run 1 failed" 1

echo '{"message":"Not Found","status":"404"}' >"$work/api-not-a-listing"
check api-not-a-listing 1 fail "the jobs listing is not readable"

# A partial re-run copies the jobs it does not re-run into the new attempt.
{
  shards 1 success "${all[@]}"
  others 1
  shards 2 success 0 1 2 3 5 6 7 8 9 10 11
  shards 2 failure 4
  others 2
} | pages 100 >"$work/rerun-1-success-2-failure"
check rerun-1-success-2-failure 2 fail "4/12: completed with conclusion failure in attempt 2"

# The same, should a re-run list only the jobs it ran.
{ shards 1 success "${all[@]}"; others 1; shards 2 failure 4; others 2; } |
  pages 100 >"$work/rerun-2-only-rerun-jobs"
check rerun-2-only-rerun-jobs 2 fail "0/12: no job in attempt 2"

# A shard absent from this attempt fails, whatever an older attempt says.
{ shards 1 success "${all[@]}"; others 1; shards 2 success 0 1 2 3 4 5 6 8 9 10 11; others 2; } |
  pages 100 >"$work/rerun-2-missing-older-success"
check rerun-2-missing-older-success 2 fail "7/12: no job in attempt 2"

{
  shards 1 success 0 1 2 3 5 6 7 8 9 10 11
  shards 1 failure 4
  others 1
  shards 2 success "${all[@]}"
  others 2
} | pages 100 >"$work/rerun-1-failure-2-success"
check rerun-1-failure-2-success 2 pass "every one of the 12 jobs succeeded"

{ shards 1 success "${all[@]}"; others 1; } | pages 5 >"$work/paginated"
check paginated 1 pass "every one of the 12 jobs succeeded"

head -n2 "$work/paginated" >"$work/paginated-truncated"
check paginated-truncated 1 fail "the jobs listing is incomplete: 10 jobs of 14"

# Overlapping pages: page 1 holds 100 jobs of attempt 1, and page 2, which
# should hold the failure of shard 7 in attempt 2, repeats the last job of
# page 1. The record count matches total_count; the distinct ids do not.
{ shards 1 success "${all[@]}"; others 1 87; } | pages 100 | jq -c '.total_count = 101' |
  jq -c '., (.jobs = [.jobs[-1]])' >"$work/overlapping-pages"
check overlapping-pages 2 fail "the jobs listing repeats job ids: 101 records, 100 distinct ids"

# The same overlap where nothing else is wrong: attempt 1 judges itself, and
# every shard succeeded there.
cp "$work/overlapping-pages" "$work/overlapping-pages-alone"
check overlapping-pages-alone 1 fail "the jobs listing repeats job ids: 101 records, 100 distinct ids"

{ shards 1 success "${all[@]}"; others 1; } | pages 100 | jq -c "$(shard 4 'del(.id)')" >"$work/id-missing"
check id-missing 1 fail "the jobs listing is not readable"

{ shards 1 success "${all[@]}"; others 1; } | pages 100 | jq -c "$(shard 4 '.id = 1004.5')" >"$work/id-not-integer"
check id-not-integer 1 fail "the jobs listing is not readable"

{ shards 1 success "${all[@]}"; others 1; } | pages 100 | jq -c "$(shard 4 '.run_attempt = 0')" >"$work/run-attempt-0"
check run-attempt-0 1 fail "the jobs listing is not readable"

{ shards 1 success "${all[@]}"; others 1; } | pages 100 |
  jq -c "$(shard 4 '.status = "in_progress"')" >"$work/in-progress-success"
check in-progress-success 1 fail "4/12: in_progress with conclusion success in attempt 1"

{ shards 1 success "${all[@]}"; others 1; shards 1 success 12 | sed 's|12/12|12/13|'; } |
  pages 100 >"$work/unexpected-shard"
check unexpected-shard 1 fail "12/13: not an expected job of the matrix"

if [ "$failures" -ne 0 ]; then
  echo "$failures matrix gate cases gave the wrong verdict"
  exit 1
fi
echo "every matrix gate case gave the right verdict"
