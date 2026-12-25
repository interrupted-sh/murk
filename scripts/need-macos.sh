#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Decide whether a CI run needs its macOS jobs. GitHub is often short of macOS
# runners, so a run whose changes cannot affect macOS leaves those jobs out.
# macOS is left out only when the base commit is known and EVERY file changed
# since it is on the IGNORE list below. Anything else includes macOS: a tag, a
# workflow_dispatch run, an unknown event, a missing base, an empty or failed
# diff, an API error, or any other failure in this script.
#
# The base commit:
#   pull_request    the first parent of the merge commit GitHub checks out,
#                   which is the base branch.
#   push to main    the newest main commit whose CI run succeeded, found
#                   through the Actions API, and only if it is an ancestor of
#                   HEAD. Not the previous push: when a Rust change gets no
#                   macOS runner, its run is red, so a later docs-only push
#                   still compares against the last green commit and runs
#                   macOS on the Rust change.
#
# Reads EVENT (github.event_name), REF (github.ref), GITHUB_REPOSITORY and
# CI_WORKFLOW (the workflow file name, for the API), and GH_TOKEN for gh.
# Runs in a clone that has the history between the base and HEAD.
# Writes macos=true|false, base and reason to GITHUB_OUTPUT when set, and on
# false a notice and a step summary. Always exits 0 once it has an answer.
# scripts/test-need-macos.sh checks the decisions in a scratch repository.
#
# Usage: scripts/need-macos.sh
set -uo pipefail

# Paths no macOS job reads. Before adding one, check that no Rust test, build
# script, include_str!, install.sh or scripts/test-install.sh reads it. Both
# were checked: no Rust source, build script or install step names either
# directory, and the Rust tests read only src/, tests/ and fixtures there.
#   docs-site/        the Astro documentation site (docs.yaml builds it).
#   integrations/bb/  the bb plugin, TypeScript (bb-plugin.yaml tests it).
IGNORE=(
  'docs-site/*'
  'integrations/bb/*'
)

ignored() {
  local p
  for p in "${IGNORE[@]}"; do
    # shellcheck disable=SC2053 # $p is a glob on purpose
    [[ $1 == $p ]] && return 0
  done
  return 1
}

# Prints "true|false<TAB>base<TAB>reason". Exits non-zero on any failure.
decide() {
  set -euo pipefail
  local event=${EVENT:-} ref=${REF:-} base head runs path n=0

  head=$(git rev-parse --verify 'HEAD^{commit}')
  case "$event:$ref" in
    pull_request:*)
      if ! base=$(git rev-parse -q --verify 'HEAD^1^{commit}'); then
        printf 'true\t\tthe base branch commit is missing\n'
        return
      fi
      if ! git rev-parse -q --verify 'HEAD^2^{commit}' >/dev/null; then
        printf 'true\t\tHEAD is not a pull request merge commit\n'
        return
      fi
      ;;
    push:refs/heads/main)
      if ! runs=$(gh api "repos/${GITHUB_REPOSITORY:?}/actions/workflows/${CI_WORKFLOW:?}/runs?branch=main&status=success&per_page=100"); then
        printf 'true\t\tlisting the successful CI runs on main failed\n'
        return
      fi
      base=$(printf '%s' "$runs" | jq -r '
        [.workflow_runs[]
          | select(.head_branch == "main" and .conclusion == "success"
              and (.event == "push" or .event == "workflow_dispatch"))
          | .head_sha][0] // ""')
      if [ -z "$base" ]; then
        printf 'true\t\tno successful CI run on main was found\n'
        return
      fi
      if ! [[ $base =~ ^[0-9a-f]{40}$ ]] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
        printf 'true\t%s\tthe last green main commit is missing from the clone\n' "$base"
        return
      fi
      if ! git merge-base --is-ancestor "$base" "$head"; then
        printf 'true\t%s\tthe last green main commit is not an ancestor of HEAD\n' "$base"
        return
      fi
      ;;
    *)
      printf 'true\t\tevent %s on %s always runs macOS\n' "${event:-(none)}" "${ref:-(none)}"
      return
      ;;
  esac

  # --no-renames lists a rename as its old and its new path, so a file moved
  # out of src/ still counts. -z keeps unusual names whole.
  local diff
  diff=$(git -c core.quotePath=false diff --no-ext-diff --no-renames --name-only -z "$base" "$head" | tr '\0' '\n')
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    n=$((n + 1))
    if ! ignored "$path"; then
      printf 'true\t%s\t%s changed\n' "$base" "$path"
      return
    fi
  done <<<"$diff"
  if [ "$n" -eq 0 ]; then
    printf 'true\t%s\tnothing changed since the base\n' "$base"
    return
  fi
  printf 'false\t%s\tall %d changed files are on the ignore list (%s)\n' "$base" "$n" "${IGNORE[*]}"
}

# Not `out=$(decide) && ...`: inside an && list bash ignores set -e, also in
# the function, and a failing step would not stop it.
out=$(decide)
status=$?
if [ "$status" -eq 0 ] && [[ $out =~ ^(true|false)$'\t'([0-9a-f]{40})?$'\t'(.+)$ ]]; then
  macos=${BASH_REMATCH[1]} base=${BASH_REMATCH[2]} reason=${BASH_REMATCH[3]}
  # macOS is left out only with a known base commit.
  if [ "$macos" = false ] && [ -z "$base" ]; then
    macos=true reason="no base commit"
  fi
else
  macos=true base="" reason="the decision failed"
fi

echo "macOS jobs: $macos (base ${base:-none}: $reason)"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "macos=$macos"
    echo "base=$base"
    echo "reason=$reason"
  } >>"$GITHUB_OUTPUT"
fi
if [ "$macos" = false ]; then
  echo "::notice title=macOS jobs left out::base $base: $reason"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "## macOS jobs left out"
      echo
      echo "Base commit: \`$base\`"
      echo
      echo "Reason: $reason."
    } >>"$GITHUB_STEP_SUMMARY"
  fi
fi
