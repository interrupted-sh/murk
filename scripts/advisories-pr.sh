#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Open, update or leave the advisories fix PR, and turn its auto-merge on or
# off. The "Fix PR" step of .github/workflows/advisories.yaml runs it from the
# default branch checkout, with this run's fixes (if any) in the working tree.
#
# Environment:
#   BRANCH             the fix branch, in GITHUB_REPOSITORY
#   BASE               the branch the PR merges into
#   GITHUB_REPOSITORY  owner/name of this repository
#   GH_TOKEN           a token that can push BRANCH and edit and merge PRs
#   FIXED              "true" when the working tree holds fixes
#   OUT                scripts/fix-advisories.sh's output folder
#                      (commit-message, pr-body.md); read when FIXED is true
#   ADVISORIES_HEAD_WAIT  seconds between looks at the PR's head (default 3)
#
# What it guarantees:
# - It acts only on an open PR from BRANCH in this repository into BASE, never
#   on a fork's PR with a branch of the same name. More than one such PR, a
#   reply of an unexpected shape or a failed query is an error.
# - Auto-merge is off before anything changes: when the PR has it on, the
#   script turns it off and reads it back, and stops without pushing if it
#   cannot. So a run that fails at any later step leaves it off.
# - The last thing a run does is arm auto-merge, and only for the commit it
#   judged (--match-head-commit), when that commit changes nothing but
#   Cargo.lock and fuzz/Cargo.lock, moves no crate that
#   scripts/automerge-policy.cjs holds for review, and the branch has no
#   commits from anyone but this workflow. A run with no fix, or with manual
#   commits on the branch, leaves auto-merge off.
# What it does not guarantee: GitHub turns auto-merge off only for a push by
# someone without write access. If someone with write access pushes to BRANCH
# after a run armed it, the new head merges on green CI unread; the next run
# turns auto-merge off and judges again.
set -euo pipefail
shopt -s inherit_errexit

: "${BRANCH:?}" "${BASE:?}" "${GITHUB_REPOSITORY:?}" "${GH_TOKEN:?}"
here=$(cd "$(dirname "$0")" && pwd)
name="github-actions[bot]"
email="41898282+github-actions[bot]@users.noreply.github.com"
remote="https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"

# Print the number of the open fix PR, or nothing. The query names this
# repository's owner, so GitHub lists only this repository's branch; the
# answer is still checked for it.
find_pr() {
  local prs ours
  prs=$(gh api "repos/$GITHUB_REPOSITORY/pulls?head=${GITHUB_REPOSITORY%%/*}:$BRANCH&base=$BASE&state=open&per_page=100")
  if ! jq -e 'type == "array" and all(.[]; (.number | type) == "number" and (.head | type) == "object")' \
    <<<"$prs" >/dev/null; then
    echo "::error::unexpected reply to the list of PRs from $BRANCH: $(head -c 300 <<<"$prs")" >&2
    exit 1
  fi
  ours=$(jq -r --arg repo "$GITHUB_REPOSITORY" --arg branch "$BRANCH" \
    '.[] | select(.head.repo.full_name == $repo and .head.ref == $branch) | .number' <<<"$prs")
  if [ "$(grep -c . <<<"$ours" || true)" -gt 1 ]; then
    echo "::error::more than one open PR from $GITHUB_REPOSITORY:$BRANCH into $BASE: $(paste -sd, - <<<"$ours")" >&2
    exit 1
  fi
  [ -z "$ours" ] || echo "$ours"
}

auto_merge_on() {
  gh pr view "$pr" --json autoMergeRequest --jq '.autoMergeRequest != null'
}

# Turn auto-merge off and read it back. Anything but a confirmed "off" stops
# the run before it changes anything.
disarm() {
  local on
  on=$(auto_merge_on)
  if [ "$on" = true ]; then
    gh pr merge "$pr" --disable-auto
    on=$(auto_merge_on)
  fi
  if [ "$on" != false ]; then
    echo "::error::cannot confirm that auto-merge is off on PR #$pr (read: $on); changing nothing" >&2
    exit 1
  fi
}

pr=$(find_pr)
if [ -n "$pr" ]; then disarm; fi

if [ "${FIXED:-}" != true ]; then
  if [ -n "$pr" ]; then echo "::notice::No fix today; PR #$pr stays open with auto-merge off"; fi
  exit 0
fi

title=$(cat "$OUT/commit-message")
git config user.name "$name"
git config user.email "$email"
start=$(git rev-parse HEAD)

# The branch is only rebuilt when every commit on it since the default branch
# was made by this workflow. A maintainer's commit (say, a deny.toml ignore
# for an unfixable advisory) must survive the next daily run. Only grep's "no
# match" reads as "no manual commits"; a git error stops the run.
remote_sha='' manual=''
if git ls-remote --exit-code --heads "$remote" "$BRANCH" >/dev/null; then
  git fetch -q "$remote" "refs/heads/$BRANCH"
  remote_sha=$(git rev-parse FETCH_HEAD)
  authors=$(git log --format='%an <%ae>%n%cn <%ce>' "$start..$remote_sha")
  rc=0
  others=$(grep -vxF "$name <$email>" <<<"$authors") || rc=$?
  [ "$rc" -le 1 ] || exit "$rc"
  manual=$(sort -u <<<"$others")
else
  rc=$?
  # 2 means the branch does not exist; anything else is a real error.
  [ "$rc" -eq 2 ] || exit "$rc"
fi

if [ -n "$manual" ]; then
  echo "::warning::$BRANCH has commits from others ($(paste -sd, - <<<"$manual")); leaving it alone with auto-merge off"
  marker="<!-- rustsec-fixes: manual commits -->"
  if [ -n "$pr" ]; then
    noted=$(gh pr view "$pr" --json comments \
      --jq "[.comments[].body | select(contains(\"$marker\"))] | length")
    if [ "$noted" = 0 ]; then
      printf '%s\n\n%s\n' \
        "This branch has manual commits, so the daily advisories job is leaving it alone. It will not push here again until those commits are gone (merge or close this PR, or reset the branch). Its latest fixes: $title." \
        "$marker" | gh pr comment "$pr" --body-file -
    fi
  fi
  exit 0
fi

git switch -q -C "$BRANCH"
git add -A
git commit -q -m "$title"
judged=$(git rev-parse HEAD)
if [ -z "$remote_sha" ]; then
  git push -q "$remote" "HEAD:refs/heads/$BRANCH"
elif [ "$(git rev-parse "$remote_sha^{tree}")" = "$(git rev-parse 'HEAD^{tree}')" ]; then
  # Same content already pushed: skip, so CI does not rerun daily. The branch
  # keeps its own commit, not the one just made, so that is the commit to
  # judge and arm. Its tree is the one just made.
  echo "$BRANCH is already up to date"
  judged=$remote_sha
else
  git push -q --force-with-lease="refs/heads/$BRANCH:$remote_sha" "$remote" "HEAD:refs/heads/$BRANCH"
fi
if [ -n "$pr" ]; then
  gh pr edit "$pr" --title "$title" --body-file "$OUT/pr-body.md"
else
  gh pr create --head "$BRANCH" --base "$BASE" --title "$title" --body-file "$OUT/pr-body.md"
  pr=$(find_pr)
  [ -n "$pr" ] || { echo "::error::opened a PR from $BRANCH but cannot find it" >&2; exit 1; }
fi

# GitHub moves the PR's head a moment after a push lands: look for up to
# about 30 seconds before calling it a mismatch.
for try in $(seq 10); do
  head=$(gh pr view "$pr" --json headRefOid --jq .headRefOid)
  [ "$head" != "$judged" ] || break
  if [ "$try" -eq 10 ]; then
    echo "::error::PR #$pr head is $head, not the judged commit $judged; auto-merge stays off" >&2
    exit 1
  fi
  sleep "${ADVISORIES_HEAD_WAIT:-3}"
done

# Judge the change from the default branch this run started from to the
# judged commit, whose tree is this run's.
files=$(git diff --name-only "$start" "$judged")
others=$(grep -vxE 'Cargo\.lock|fuzz/Cargo\.lock' <<<"$files" || true)
if [ -n "$others" ]; then
  echo "::notice::PR #$pr changes more than lockfiles ($(paste -sd, - <<<"$others")), leaving it for review"
  exit 0
fi
locks=$(mktemp -d)
trap 'rm -rf "$locks"' EXIT
mkdir -p "$locks/start/fuzz" "$locks/judged/fuzz"
for f in Cargo.lock fuzz/Cargo.lock; do
  git show "$start:$f" >"$locks/start/$f"
  git show "$judged:$f" >"$locks/judged/$f"
done
rc=0
node "$here/automerge-policy.cjs" --lockfiles \
  "$locks/start/Cargo.lock" "$locks/judged/Cargo.lock" \
  "$locks/start/fuzz/Cargo.lock" "$locks/judged/fuzz/Cargo.lock" || rc=$?
case "$rc" in
  0) ;;
  10)
    echo "::notice::PR #$pr updates a security-relevant crate, leaving it for review"
    exit 0
    ;;
  *) exit "$rc" ;;
esac

# The last step: arm auto-merge for the judged commit only.
gh pr merge "$pr" --auto --rebase --match-head-commit "$judged"
