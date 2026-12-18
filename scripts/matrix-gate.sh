#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Check that every job of a matrix succeeded, from each job's own conclusion
# in the Actions API. `needs.<job>.result` alone is not enough for a gate:
# GitHub has reported a matrix as success when one of its jobs was cancelled
# before a runner picked it up.
#
# Lists every job of this workflow run, in every attempt, and judges each
# expected NAME by its latest attempt up to this one (GITHUB_RUN_ATTEMPT). A
# partial re-run copies the jobs it does not re-run into the new attempt, so
# a success in an older attempt counts only when no later attempt has that
# job. Fails when the listing cannot be read or is incomplete, or when an
# expected job is missing, appears twice in its latest attempt, or did not
# succeed there. Jobs whose names match FAMILY (a jq regex) but are not
# expected fail too, so a renamed or resized matrix cannot pass unnoticed.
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

if ! pages=$(gh api --paginate \
  "repos/${GITHUB_REPOSITORY:?}/actions/runs/${GITHUB_RUN_ID:?}/jobs?filter=all&per_page=100"); then
  fail "listing the jobs of run $GITHUB_RUN_ID failed"
fi

# One line per expected job, then one per unexpected job of the family:
# "ok" or "bad", a tab, and what was found.
verdicts=$(printf '%s' "$pages" | jq -sr --argjson attempt "$attempt" --arg family "$family" '
  def readable: type == "object" and (.total_count | type) == "number" and (.jobs | type) == "array"
    and all(.jobs[]; (.name | type) == "string" and (.run_attempt | type) == "number");
  if length == 0 or any(.[]; readable | not) then "bad\tthe jobs listing is not readable"
  elif ([.[].total_count] | unique | length) != 1 or .[0].total_count != ([.[].jobs[]] | length)
  then "bad\tthe jobs listing is incomplete: \([.[].jobs[]] | length) jobs of \([.[].total_count] | unique | join(","))"
  else
    [.[].jobs[] | select(.run_attempt <= $attempt)] as $jobs
    | $ARGS.positional as $want
    | ($want[] as $name
      | [$jobs[] | select(.name == $name)] as $all
      | if $all == [] then "bad\t\($name): no job in attempts 1 to \($attempt)"
        else
          ($all | map(.run_attempt) | max) as $a
          | [$all[] | select(.run_attempt == $a)] as $latest
          | if ($latest | length) > 1 then "bad\t\($name): \($latest | length) jobs in attempt \($a)"
            elif $latest[0].conclusion == "success" then "ok\t\($name): success in attempt \($a)"
            else "bad\t\($name): \($latest[0].conclusion // $latest[0].status) in attempt \($a)"
            end
        end),
      ([$jobs[].name | select(test($family))] - $want | unique[]
        | "bad\t\(.): not an expected job of the matrix")
  end
' --args "$@") || fail "the jobs listing is not JSON"

printf '%s\n' "$verdicts" | awk -F'\t' '{ printf "%-4s %s\n", $1, $2 }'
bad=$(printf '%s\n' "$verdicts" | grep -c '^bad' || true)
[ "$bad" -eq 0 ] || fail "$bad of the matrix checks failed in attempt $attempt"
echo "every one of the $# jobs succeeded"
