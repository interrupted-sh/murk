#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# The steps of .github/workflows/advisories.yaml that hold a token, each run
# from a clean checkout of the default branch that builds nothing.
#
# Usage:
#   scripts/advisories-pr.sh disarm     turn off auto-merge on the open fix PR
#   scripts/advisories-pr.sh pr DIR     open or update the fix PR from the fix
#                                       job's result in DIR, judge it, arm it
#   scripts/advisories-pr.sh issue DIR  open or update the unfixable-advisories
#                                       issue from DIR
#
# Environment:
#   GH_TOKEN           a token for the mode: pull requests write (disarm),
#                      also contents write (pr), issues write (issue)
#   BRANCH, BASE       the fix branch in GITHUB_REPOSITORY, and the branch the
#                      PR merges into (disarm, pr)
#   GITHUB_REPOSITORY  owner/name of this repository (disarm, pr)
#   BASE_SHA           the default branch commit the fix job built from (pr)
#   ISSUE_TITLE        the tracking issue's title (issue)
#   ADVISORIES_HEAD_WAIT  seconds between looks at the PR's head (default 3)
#
# DIR is the fix job's artifact. That job ran the updated crates' build
# scripts, so DIR is untrusted input: only the names below, as regular files
# of a bounded size, are accepted. The pr mode takes only Cargo.lock and
# fuzz/Cargo.lock into the tree, and the title only as one printable line;
# bodies go to GitHub as files and are never run, printed or parsed by the
# shell.
#
# What it guarantees:
# - It acts only on an open PR from BRANCH in this repository into BASE, never
#   on a fork's PR with a branch of the same name. More than one such PR, a
#   reply of an unexpected shape or a failed query is an error.
# - Auto-merge is off before anything changes: when the PR has it on, the
#   script turns it off and reads it back, and stops if it cannot.
# - The last thing the pr mode does is arm auto-merge, and only for the commit
#   it judged (--match-head-commit), when that commit changes nothing but
#   Cargo.lock and fuzz/Cargo.lock since it left the default branch, the
#   lockfiles pass scripts/automerge-policy.cjs, and the branch has no commits
#   from anyone but this workflow.
# What it does not guarantee: GitHub turns auto-merge off only for a push by
# someone without write access. See CONTRIBUTING.md (Security advisories).
set -euo pipefail
shopt -s inherit_errexit
export LC_ALL=C

mode=${1:?usage: advisories-pr.sh disarm | pr DIR | issue DIR}
here=$(cd "$(dirname "$0")" && pwd)

# The largest size accepted for each file of the artifact; nothing for any
# other name.
max_size() {
  case "$1" in
    Cargo.lock | fuzz/Cargo.lock) echo 1048576 ;;
    pr-body.md | issue-body.md | fixed.tsv | unfixable.tsv) echo 65536 ;;
    commit-message) echo 512 ;;
  esac
}

# regular REL — fail unless the artifact's REL is a regular file, not a
# symlink, within its size.
regular() {
  local path="$dir/$1" max size
  max=$(max_size "$1")
  if [ -z "$max" ] || [ ! -f "$path" ] || [ -L "$path" ]; then
    echo "::error::$1 in the artifact is missing or not a regular file" >&2
    exit 1
  fi
  size=$(wc -c <"$path")
  size=${size//[[:space:]]/}
  if ! [[ $size =~ ^[0-9]+$ ]] || [ "$size" -gt "$max" ]; then
    echo "::error::$1 in the artifact is larger than $max bytes" >&2
    exit 1
  fi
}

# take REL — print the artifact's REL, checked right before it is read.
take() {
  regular "$1"
  cat "$dir/$1"
}

# A private folder for this run's copies. Each mode copies the artifact's
# files here with take right after intake, before it changes anything, and
# never reads the artifact again.
own=$(mktemp -d)
trap 'rm -rf "$own"' EXIT

# intake NAME... — check every entry of the artifact in $dir, and that it has
# NAME... The listing is NUL-separated and its status checked, so no name and
# no failed traversal can skip a check.
intake() {
  local list path rel
  [ -d "$dir" ] && [ ! -L "$dir" ] || { echo "::error::no artifact folder at $dir" >&2; exit 1; }
  list=$(mktemp)
  find "$dir" -mindepth 1 -print0 >"$list"
  while IFS= read -r -d '' path; do
    rel=${path#"$dir"/}
    if [ "$rel" = fuzz ] && [ -d "$path" ] && [ ! -L "$path" ]; then continue; fi
    if [ -z "$(max_size "$rel")" ]; then
      echo "::error::unexpected entry in the artifact: $(printf '%q' "$rel")" >&2
      exit 1
    fi
    regular "$rel"
  done <"$list"
  rm -f "$list"
  for rel in "$@"; do regular "$rel"; done
}

# Print the number of the open fix PR, or nothing. The query names this
# repository's owner, so GitHub lists only this repository's branch; the
# answer is still checked for it.
find_pr() {
  local prs ours
  prs=$(gh api "repos/$GITHUB_REPOSITORY/pulls?head=${GITHUB_REPOSITORY%%/*}:$BRANCH&base=$BASE&state=open&per_page=100")
  if ! jq -e 'type == "array" and all(.[];
      (.number | type) == "number" and (.head | type) == "object"
      and (.head.ref | type) == "string" and (.head | has("repo"))
      and (.head.repo == null or (.head.repo.full_name | type) == "string"))' <<<"$prs" >/dev/null; then
    echo "::error::unexpected reply to the list of PRs from $BRANCH" >&2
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

# A reply without the field is an error; null is GitHub's "off".
auto_merge_on() {
  gh pr view "$pr" --json autoMergeRequest \
    | jq -r 'if has("autoMergeRequest") then .autoMergeRequest != null else error("no autoMergeRequest field") end'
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

case "$mode" in
  disarm | pr)
    : "${BRANCH:?}" "${BASE:?}" "${GITHUB_REPOSITORY:?}" "${GH_TOKEN:?}"
    pr=$(find_pr)
    if [ -n "$pr" ]; then disarm; fi
    [ "$mode" = pr ] || exit 0
    ;;
  issue)
    : "${ISSUE_TITLE:?}" "${GH_TOKEN:?}"
    dir=${2:?usage: advisories-pr.sh issue DIR}
    intake issue-body.md
    body="$own/issue-body.md"
    take issue-body.md >"$body"
    marker=$(grep -m1 -x '<!-- advisories: [^>]* -->' "$body") \
      || { echo "::error::issue-body.md has no advisories marker" >&2; exit 1; }
    issue=$(gh issue list --state open --search "in:title \"$ISSUE_TITLE\"" --json number,title \
      --jq "map(select(.title == env.ISSUE_TITLE)) | .[0].number // empty")
    if [ -z "$issue" ]; then
      gh issue create --title "$ISSUE_TITLE" --body-file "$body"
      exit 0
    fi
    # Comment only when the set of unfixable advisories changed, so the issue
    # does not collect an identical comment every day.
    last=$(gh issue view "$issue" --json body,comments --jq '[.body] + [.comments[].body] | last')
    if grep -qxF "$marker" <<<"$last"; then
      echo "Issue #$issue already lists these advisories"
    else
      gh issue comment "$issue" --body-file "$body"
    fi
    exit 0
    ;;
  *)
    echo "usage: advisories-pr.sh disarm | pr DIR | issue DIR" >&2
    exit 2
    ;;
esac

# The pr mode, with auto-merge already off.
dir=${2:?usage: advisories-pr.sh pr DIR}
: "${BASE_SHA:?}"
intake Cargo.lock fuzz/Cargo.lock commit-message pr-body.md
mkdir "$own/fuzz"
for f in Cargo.lock fuzz/Cargo.lock commit-message pr-body.md; do take "$f" >"$own/$f"; done
title=$(cat "$own/commit-message")
if ! [[ $title =~ ^[[:print:]]{1,200}$ ]]; then
  echo "::error::commit-message in the artifact is not one printable line of at most 200 characters" >&2
  exit 1
fi
body="$own/pr-body.md"
start=$(git rev-parse HEAD)
if [ "$start" != "$BASE_SHA" ]; then
  echo "::notice::The default branch moved since the fix job built from $BASE_SHA; leaving the fix for the next run"
  exit 0
fi
cp "$own/Cargo.lock" Cargo.lock
cp "$own/fuzz/Cargo.lock" fuzz/Cargo.lock
if git diff --quiet -- Cargo.lock fuzz/Cargo.lock; then
  echo "::notice::The fix job's lockfiles equal the default branch's; nothing to propose"
  exit 0
fi

name="github-actions[bot]"
email="41898282+github-actions[bot]@users.noreply.github.com"
remote="https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"
git config user.name "$name"
git config user.email "$email"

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
    noted=$(gh pr view "$pr" --json comments | jq -er --arg m "$marker" \
      '.comments | arrays | map(select(.body | strings | contains($m))) | length')
    if [ "$noted" = 0 ]; then
      printf '%s\n\n%s\n' \
        "This branch has manual commits, so the daily advisories job is leaving it alone. It will not push here again until those commits are gone (merge or close this PR, or reset the branch). Its latest fixes: $title." \
        "$marker" | gh pr comment "$pr" --body-file -
    fi
  fi
  exit 0
fi

git switch -q -C "$BRANCH"
git add Cargo.lock fuzz/Cargo.lock
git commit -q -m "$title"
judged=$(git rev-parse HEAD)
if [ -z "$remote_sha" ]; then
  git push -q "$remote" "HEAD:refs/heads/$BRANCH"
elif [ "$(git rev-parse "$remote_sha^{tree}")" = "$(git rev-parse 'HEAD^{tree}')" ]; then
  # Same content already pushed: skip, so CI does not rerun daily. The branch
  # keeps its own commit, not the one just made, so that is the commit to
  # judge and arm.
  echo "$BRANCH is already up to date"
  judged=$remote_sha
else
  git push -q --force-with-lease="refs/heads/$BRANCH:$remote_sha" "$remote" "HEAD:refs/heads/$BRANCH"
fi
if [ -n "$pr" ]; then
  gh pr edit "$pr" --title "$title" --body-file "$body"
else
  gh pr create --head "$BRANCH" --base "$BASE" --title "$title" --body-file "$body"
  pr=$(find_pr)
  [ -n "$pr" ] || { echo "::error::opened a PR from $BRANCH but cannot find it" >&2; exit 1; }
fi

# GitHub moves the PR's head a moment after a push lands: look for up to
# about 30 seconds before calling it a mismatch.
for try in $(seq 10); do
  head=$(gh pr view "$pr" --json headRefOid | jq -er '.headRefOid | strings')
  [ "$head" != "$judged" ] || break
  if [ "$try" -eq 10 ]; then
    echo "::error::PR #$pr head is $head, not the judged commit $judged; auto-merge stays off" >&2
    exit 1
  fi
  sleep "${ADVISORIES_HEAD_WAIT:-3}"
done

# Judge the judged commit against where it left the default branch: the
# change the PR shows. A branch from an older default branch can hold more
# than today's tree delta shows.
from=$(git merge-base "$start" "$judged")
files=$(git diff --name-only "$from" "$judged")
others=$(grep -vxE 'Cargo\.lock|fuzz/Cargo\.lock' <<<"$files" || true)
if [ -n "$others" ]; then
  echo "::notice::PR #$pr changes more than lockfiles ($(paste -sd, - <<<"$others")), leaving it for review"
  exit 0
fi
locks="$own/judge"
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
  0) ;;
  10)
    echo "::notice::PR #$pr needs review (see the policy's reason above), leaving it for review"
    exit 0
    ;;
  *) exit "$rc" ;;
esac

# The last step: arm auto-merge for the judged commit only.
gh pr merge "$pr" --auto --rebase --match-head-commit "$judged"
