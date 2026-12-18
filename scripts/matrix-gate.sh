#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Check that every job of a matrix succeeded, from each job's own conclusion
# in the Actions API. `needs.<job>.result` alone is not enough for a gate:
# GitHub has reported a matrix as success when one of its jobs was cancelled
# before a runner picked it up.
#
# Lists every job of this workflow run, in every attempt, and judges each
# expected NAME by its job in this attempt (GITHUB_RUN_ATTEMPT) alone. A
# partial re-run copies the jobs it does not re-run into the new attempt, so
# every expected job has one there; a success in an older attempt never
# counts. Each expected NAME needs exactly one job in this attempt, completed
# with conclusion success. Jobs of this attempt whose names match FAMILY (a
# jq regex) but are not expected fail too, so a renamed or resized matrix
# cannot pass unnoticed. The listing itself must be whole: every record has
# a positive integer id and run_attempt, no id appears twice across the
# pages, and the distinct ids number the total_count every page reports.
#
# Needs `actions: read`, GH_TOKEN, and the GITHUB_REPOSITORY, GITHUB_RUN_ID
# and GITHUB_RUN_ATTEMPT that every Actions job has.
# scripts/test-matrix-gate.sh checks the verdicts against canned listings.
#
# Usage: scripts/matrix-gate.sh FAMILY NAME...
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 FAMILY NAME..." >&2
  exit 2
fi
family=$1
shift
attempt=${GITHUB_RUN_ATTEMPT:?}

fail() {
  echo "::error title=Matrix gate::$1"
  exit 1
}

[[ $attempt =~ ^[1-9][0-9]*$ ]] || fail "GITHUB_RUN_ATTEMPT is not a run attempt: $attempt"

if ! pages=$(gh api --paginate \
  "repos/${GITHUB_REPOSITORY:?}/actions/runs/${GITHUB_RUN_ID:?}/jobs?filter=all&per_page=100"); then
  fail "listing the jobs of run $GITHUB_RUN_ID failed"
fi

# One line per expected job, then one per unexpected job of the family:
# "ok" or "bad", a tab, and what was found.
verdicts=$(printf '%s' "$pages" | jq -sr --argjson attempt "$attempt" --arg family "$family" '
  def posint: type == "number" and . == floor and . > 0;
  def readable: type == "object" and (.total_count | type) == "number" and (.jobs | type) == "array"
    and all(.jobs[]; type == "object" and (.id | posint) and (.name | type) == "string"
      and (.run_attempt | posint));
  if length == 0 or any(.[]; readable | not) then "bad\tthe jobs listing is not readable"
  else
    [.[].jobs[]] as $records
    | ($records | map(.id) | unique | length) as $ids
    | ([.[].total_count] | unique) as $totals
    | if ($totals | length) != 1 then "bad\tthe pages of the jobs listing disagree on its size: \($totals | join(", "))"
      elif $ids != ($records | length)
      then "bad\tthe jobs listing repeats job ids: \($records | length) records, \($ids) distinct ids"
      elif $ids != $totals[0] then "bad\tthe jobs listing is incomplete: \($ids) jobs of \($totals[0])"
      else
        [$records[] | select(.run_attempt == $attempt)] as $jobs
        | $ARGS.positional as $want
        | ($want[] as $name
          | [$jobs[] | select(.name == $name)] as $mine
          | if $mine == [] then "bad\t\($name): no job in attempt \($attempt)"
            elif ($mine | length) > 1 then "bad\t\($name): \($mine | length) jobs in attempt \($attempt)"
            elif $mine[0].status == "completed" and $mine[0].conclusion == "success"
            then "ok\t\($name): success in attempt \($attempt)"
            else "bad\t\($name): \($mine[0].status) with conclusion \($mine[0].conclusion) in attempt \($attempt)"
            end),
          ([$jobs[].name | select(test($family))] - $want | unique[]
            | "bad\t\(.): not an expected job of the matrix")
      end
  end
' --args "$@") || fail "the jobs listing is not JSON"

printf '%s\n' "$verdicts" | awk -F'\t' '{ printf "%-4s %s\n", $1, $2 }'
bad=$(printf '%s\n' "$verdicts" | grep -c '^bad' || true)
[ "$bad" -eq 0 ] || fail "$bad of the matrix checks failed in attempt $attempt"
echo "every one of the $# jobs succeeded"
