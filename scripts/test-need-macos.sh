#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Checks the decisions of scripts/need-macos.sh in a throwaway git repository,
# with a fake gh that serves canned listings of CI runs. Each case names the
# decision and the reason the script must give, so a case cannot pass for
# some other reason.
# Run from anywhere: bash scripts/test-need-macos.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Leave the user's git configuration (signing, hooks, default branch) out.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com

# The fake gh prints the file $FAKE_RUNS and exits with $FAKE_STATUS.
mkdir -p "$work/bin"
cat >"$work/bin/gh" <<'EOF'
#!/bin/sh
cat "$FAKE_RUNS"
[ "${FAKE_STATUS:-0}" -eq 0 ] || echo "gh: HTTP 502" >&2
exit "${FAKE_STATUS:-0}"
EOF
chmod +x "$work/bin/gh"

repo="$work/repo"
git init -q -b main "$repo"
cd "$repo"

# put PATH... — write each PATH, holding its own name, and stage it.
put() {
  local p
  for p in "$@"; do
    mkdir -p "$(dirname "$p")"
    printf '%s\n' "$p" >"$p"
    git add -- "$p"
  done
}
put src/lib.rs src/old.rs src/moved.rs docs-site/src/index.md integrations/bb/server.ts
git commit -qm base
main=$(git rev-parse HEAD)

# pr_start, then stage changes, then pr_merge NAME: commits the staged changes
# on a branch off main and checks out their merge into main, built the way
# GitHub builds refs/pull/N/merge (first parent main, second the branch).
pr_start() { git checkout -q --detach "$main"; }
pr_merge() {
  git commit -q --allow-empty -m "$1"
  local tip
  tip=$(git rev-parse HEAD)
  git checkout -q --detach "$main"
  git merge -q --no-ff --allow-unrelated-histories -m "merge $1" "$tip"
}

# runs SHA... — a listing of successful CI runs on main, newest first.
runs() {
  local s
  for s in "$@"; do
    jq -cn --arg s "$s" '{head_sha: $s, head_branch: "main", event: "push", status: "completed", conclusion: "success"}'
  done | jq -s '{total_count: length, workflow_runs: .}'
}

failures=0
# check NAME EVENT REF WANT REASON [STATUS] — run the decision in the current
# checkout for EVENT on REF, gh serving $work/NAME.runs (if any) and exiting
# with STATUS. WANT is true or false; REASON must be in the reason given.
check() {
  local name=$1 event=$2 ref=$3 want=$4 reason=$5 got
  [ -e "$work/$name.runs" ] || echo '{}' >"$work/$name.runs"
  : >"$work/$name.output"
  PATH="$work/bin:$PATH" FAKE_RUNS="$work/$name.runs" FAKE_STATUS="${6:-0}" \
    EVENT="$event" REF="$ref" GITHUB_REPOSITORY=o/r CI_WORKFLOW=ci.yaml \
    GITHUB_OUTPUT="$work/$name.output" GITHUB_STEP_SUMMARY="$work/$name.summary" \
    bash "$root/scripts/need-macos.sh" >"$work/$name.out" 2>&1 || true
  got=$(sed -n 's/^macos=//p' "$work/$name.output")
  local why
  why=$(sed -n 's/^reason=//p' "$work/$name.output")
  if [ "$got" = "$want" ] && [[ $why == *"$reason"* ]]; then
    printf 'ok    %-30s macos=%-5s  %s\n' "$name" "$got" "$why"
  else
    printf 'FAIL  %-30s macos=%-5s  wanted %s with "%s"\n' "$name" "$got" "$want" "$reason"
    sed 's/^/    /' "$work/$name.out"
    failures=$((failures + 1))
  fi
}

# --- pull requests ---------------------------------------------------------

pr_start; put docs-site/src/guide.md; pr_merge docs
check pr-docs-site-only pull_request refs/pull/1/merge false "all 1 changed files are on the ignore list"
# A left-out decision says so in a notice and the step summary, with the base.
grep -q "::notice title=macOS jobs left out::base $main" "$work/pr-docs-site-only.out" \
  || { echo "FAIL  pr-docs-site-only gave no notice with the base"; failures=$((failures + 1)); }
grep -q "$main" "$work/pr-docs-site-only.summary" \
  || { echo "FAIL  pr-docs-site-only wrote no step summary with the base"; failures=$((failures + 1)); }

pr_start; put integrations/bb/lib/new.ts integrations/bb/README.md; pr_merge bb
check pr-bb-plugin-only pull_request refs/pull/1/merge false "all 2 changed files are on the ignore list"

pr_start; put docs-site/src/guide.md; echo change >>src/lib.rs; git add src/lib.rs; pr_merge docs-and-rust
check pr-docs-and-one-rust-file pull_request refs/pull/1/merge true "src/lib.rs changed"

pr_start; put NEWFILE.toml; pr_merge new-top-level
check pr-unknown-top-level-file pull_request refs/pull/1/merge true "NEWFILE.toml changed"

pr_start; git mv src/moved.rs docs-site/moved.rs; pr_merge rename
check pr-rename-src-to-docs-site pull_request refs/pull/1/merge true "src/moved.rs changed"

pr_start; git rm -q src/old.rs; pr_merge delete
check pr-deleted-rust-file pull_request refs/pull/1/merge true "src/old.rs changed"

pr_start; pr_merge empty
check pr-empty-diff pull_request refs/pull/1/merge true "nothing changed since the base"

# A merge commit whose parents the clone does not have.
pr_start; put docs-site/src/guide.md; pr_merge shallow
git branch -f pr-shallow HEAD
git clone -q --depth 1 --branch pr-shallow "file://$repo" "$work/shallow" 2>/dev/null
cd "$work/shallow"
check pr-missing-base pull_request refs/pull/1/merge true "the base branch commit is missing"
cd "$repo"

pr_start; put docs-site/src/guide.md; git commit -qm not-merged
check pr-not-a-merge-commit pull_request refs/pull/1/merge true "HEAD is not a pull request merge commit"

# --- pushes to main --------------------------------------------------------

git checkout -q -B main "$main"
put docs-site/src/a.md; git commit -qm green; green=$(git rev-parse HEAD)
put docs-site/src/b.md; git commit -qm docs

runs "$green" >"$work/push-docs-after-green.runs"
check push-docs-after-green push refs/heads/main false "all 1 changed files are on the ignore list"

# The newest green run of a pull request from a fork's main, and a tag run,
# do not count: only main's own push and workflow_dispatch runs do.
runs "$green" | jq '.workflow_runs |= [.[0] + {head_sha: "'"$(git rev-parse HEAD)"'", event: "pull_request"}, .[0] + {head_sha: "'"$(git rev-parse HEAD)"'", head_branch: "v1.0.0"}] + .' \
  >"$work/push-ignores-pr-and-tag-runs.runs"
check push-ignores-pr-and-tag-runs push refs/heads/main false "all 1 changed files are on the ignore list"

# A Rust commit whose run went red (say its macOS jobs got no runner), then a
# docs push: the base is still the last green commit, so macOS runs.
echo change >>src/lib.rs; git add src/lib.rs; git commit -qm red-rust
put docs-site/src/c.md; git commit -qm docs-after-red
runs "$green" >"$work/push-red-rust-then-docs.runs"
check push-red-rust-then-docs push refs/heads/main true "src/lib.rs changed"

side=$(git commit-tree -p "$main" -m side "$(git rev-parse "$main^{tree}")")
runs "$side" "$green" >"$work/push-green-not-ancestor.runs"
check push-green-not-ancestor push refs/heads/main true "the last green main commit is not an ancestor of HEAD"

runs 0123456789abcdef0123456789abcdef01234567 >"$work/push-green-missing.runs"
check push-green-missing push refs/heads/main true "the last green main commit is missing from the clone"

runs >"$work/push-no-green-run.runs"
check push-no-green-run push refs/heads/main true "no successful CI run on main was found"

echo '{"message":"Server Error"}' >"$work/push-api-error.runs"
check push-api-error push refs/heads/main true "listing the successful CI runs on main failed" 1

echo 'not json' >"$work/push-api-not-json.runs"
check push-api-not-json push refs/heads/main true "the decision failed"

runs "$(git rev-parse HEAD)" >"$work/push-head-is-green.runs"
check push-head-is-green push refs/heads/main true "nothing changed since the base"

# --- other events ----------------------------------------------------------

git checkout -q --detach "$green"
check tag push refs/tags/v1.0.0 true "event push on refs/tags/v1.0.0 always runs macOS"
check workflow-dispatch workflow_dispatch refs/heads/main true "event workflow_dispatch on refs/heads/main always runs macOS"
check push-other-branch push refs/heads/topic true "event push on refs/heads/topic always runs macOS"

if [ "$failures" -ne 0 ]; then
  echo "$failures macOS decision cases gave the wrong answer"
  exit 1
fi
echo "every macOS decision case gave the right answer"
