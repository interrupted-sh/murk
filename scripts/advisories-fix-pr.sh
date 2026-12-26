#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Print the number of the open advisories fix PR, or nothing when there is
# none. Used by .github/workflows/advisories.yaml, from the default branch
# checkout.
#
# Usage: scripts/advisories-fix-pr.sh BRANCH BASE
#   BRANCH  the fix branch, in this repository
#   BASE    the branch the PR merges into
#
# `gh pr list --head BRANCH` also lists PRs from forks that have a branch of the
# same name, so keep only PRs whose head is in GITHUB_REPOSITORY. More than one
# such PR, a list that may be cut off, or a failed query is an error, never
# "no PR".
set -euo pipefail

branch=$1
base=$2
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must name this repository (owner/name)}
limit=100

# Query on a line of its own so a failed request fails the script.
prs=$(gh pr list --head "$branch" --base "$base" --state open --limit "$limit" \
  --json number,isCrossRepository,headRepository)
if [ "$(jq length <<<"$prs")" -ge "$limit" ]; then
  echo "::error::$limit or more open PRs from a branch named $branch; ours may be past the end of the list" >&2
  exit 1
fi
ours=$(jq -r --arg repo "$repo" \
  '.[] | select(.isCrossRepository == false and .headRepository.nameWithOwner == $repo) | .number' <<<"$prs")
if [ "$(grep -c . <<<"$ours" || true)" -gt 1 ]; then
  echo "::error::more than one open PR from $repo:$branch into $base: $(paste -sd, - <<<"$ours")" >&2
  exit 1
fi
[ -z "$ours" ] || echo "$ours"
