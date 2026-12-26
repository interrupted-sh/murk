#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Turn auto-merge of the advisories fix PR on or off. Used by
# .github/workflows/advisories.yaml, from the default branch checkout.
#
# Usage: scripts/advisories-automerge.sh PR BASE JUDGED [MANUAL]
#   PR      the fix PR's number, from scripts/advisories-fix-pr.sh
#   BASE    the default branch commit the workflow started from
#   JUDGED  the commit the fix branch holds: the one the workflow pushed, or
#           the one already there when it had the same content
#   MANUAL  non-empty when the fix branch has commits from someone other than
#           the workflow
#
# The PR merges on green CI only when the branch has no manual commits, the
# PR's head is JUDGED, JUDGED changes nothing but Cargo.lock and
# fuzz/Cargo.lock since it left BASE, and it moves no crate that
# scripts/automerge-policy.cjs holds for review. Auto-merge is then armed for
# JUDGED only (--match-head-commit), so what merges is what was judged here.
# Otherwise auto-merge is turned off, also when an earlier run turned it on;
# a head other than JUDGED is an error.
#
# ADVISORIES_HEAD_WAIT: seconds between looks at the PR's head (default 3).
set -euo pipefail

pr=$1
base=$2
judged=$3
manual=${4:-}
here=$(cd "$(dirname "$0")" && pwd)

# Turn auto-merge off if it is on. Read its state on a line of its own so a
# failed request fails the script instead of reading as "off".
disarm() {
  local armed
  armed=$(gh pr view "$pr" --json autoMergeRequest --jq '.autoMergeRequest != null')
  if [ "$armed" = true ]; then
    gh pr merge "$pr" --disable-auto
  fi
}

if [ -n "$manual" ]; then
  echo "::notice::PR #$pr has commits from others, leaving it for review"
  disarm
  exit 0
fi

# GitHub moves the PR's head a moment after a push lands, so look a few times
# before calling it a mismatch.
for try in 1 2 3 4 5; do
  head=$(gh pr view "$pr" --json headRefOid --jq .headRefOid)
  [ "$head" != "$judged" ] || break
  if [ "$try" -eq 5 ]; then
    echo "::error::PR #$pr head is $head, not the judged commit $judged; turning auto-merge off" >&2
    disarm
    exit 1
  fi
  sleep "${ADVISORIES_HEAD_WAIT:-3}"
done

# Judge JUDGED against where it left BASE: that is the change the PR shows and
# the change a rebase merge applies.
from=$(git merge-base "$base" "$judged")
files=$(git diff --name-only "$from" "$judged")
others=$(grep -vxE 'Cargo\.lock|fuzz/Cargo\.lock' <<<"$files" || true)

reason=''
if [ -n "$others" ]; then
  reason="changes more than lockfiles: $(paste -sd, - <<<"$others")"
else
  locks=$(mktemp -d)
  trap 'rm -rf "$locks"' EXIT
  mkdir -p "$locks/from/fuzz" "$locks/judged/fuzz"
  for f in Cargo.lock fuzz/Cargo.lock; do
    git show "$from:$f" >"$locks/from/$f"
    git show "$judged:$f" >"$locks/judged/$f"
  done
  rc=0
  node "$here/automerge-policy.cjs" --lockfiles \
    "$locks/from/Cargo.lock" "$locks/judged/Cargo.lock" \
    "$locks/from/fuzz/Cargo.lock" "$locks/judged/fuzz/Cargo.lock" || rc=$?
  case "$rc" in
    0)
      gh pr merge "$pr" --auto --rebase --match-head-commit "$judged"
      exit 0
      ;;
    10) reason="updates a security-relevant crate" ;;
    *) exit "$rc" ;;
  esac
fi

echo "::notice::PR #$pr $reason, leaving it for review"
disarm
