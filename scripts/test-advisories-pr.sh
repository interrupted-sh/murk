#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Checks scripts/advisories-pr.sh, run day after day the way the Advisories
# workflow runs it: against a local bare "origin" (reached through the
# workflow's own https URL) and a fake gh that keeps the PR's state. It
# checks which PR the script acts on, what it pushes, and that auto-merge is
# on at the end of a run only when the run armed it for the branch's head.
# Run from the repository root: bash scripts/test-advisories-pr.sh
# shellcheck disable=SC2016 # the checks passed to expect are evaluated there
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
real_git=$(command -v git)
repo=interrupted-sh/murk
branch=deps/rustsec-fixes

export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1
git config --global url."file://$work/origin.git".insteadOf "https://x-access-token:tok@github.com/$repo.git"
git config --global commit.gpgsign false
git config --global init.defaultBranch main
git config --global user.name Maintainer
git config --global user.email m@example.com

# The fake gh. State in $ST: pulls (the REST list of open PRs), auto (whether
# auto-merge is on), armed_for (the commit the last arm named), log (every
# call). A kind of call named in $FAKE_FAIL fails: list, auto, disable, edit,
# create, head; "disable-noop" makes --disable-auto succeed without effect.
# FAKE_STALE makes the PR's head lag behind the branch.
mkdir -p "$work/bin"
cat >"$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$ST/log"
fails() { case " ${FAKE_FAIL:-} " in *" $1 "*) echo "HTTP 502: Bad Gateway" >&2; exit 1 ;; esac; }
branch_head() { git --git-dir="$ORIGIN" rev-parse -q --verify refs/heads/deps/rustsec-fixes; }
case "$*" in
  "api repos/interrupted-sh/murk/pulls?"*) fails list; cat "$ST/pulls" ;;
  "pr create "*)
    fails create
    jq '. + [{"number":50,"head":{"ref":"deps/rustsec-fixes","repo":{"full_name":"interrupted-sh/murk"}}}]' \
      "$ST/pulls" >"$ST/pulls.new" && mv "$ST/pulls.new" "$ST/pulls"
    echo "https://github.com/interrupted-sh/murk/pull/50" ;;
  "pr view 50 --json headRefOid "*)
    fails head
    if [ -n "${FAKE_STALE:-}" ]; then git --git-dir="$ORIGIN" rev-parse main; else branch_head; fi ;;
  "pr view 50 --json autoMergeRequest "*) fails auto; cat "$ST/auto" ;;
  "pr view 50 --json comments "*) grep -c . "$ST/comments" || true ;;
  "pr merge 50 --disable-auto")
    fails disable
    case " ${FAKE_FAIL:-} " in *" disable-noop "*) ;; *) echo false >"$ST/auto" ;; esac ;;
  "pr merge 50 --auto --rebase --match-head-commit "*)
    want=${*: -1}
    [ "$want" = "$(branch_head)" ] || { echo "GraphQL: Head branch was modified" >&2; exit 1; }
    echo true >"$ST/auto"; echo "$want" >"$ST/armed_for" ;;
  "pr edit 50 "*) fails edit ;;
  "pr comment 50 "*) cat >>"$ST/comments" ;;
  *) echo "unexpected gh call: $*" >&2; exit 1 ;;
esac
EOF
# A git that fails `git log` when FAKE_GIT_FAIL is "log".
cat >"$work/bin/git" <<EOF
#!/bin/sh
if [ "\${FAKE_GIT_FAIL:-}" = log ] && [ "\$1" = log ]; then echo "fatal: bad object" >&2; exit 128; fi
exec "$real_git" "\$@"
EOF
chmod +x "$work/bin/gh" "$work/bin/git"

lock() {
  printf 'version = 4\n'
  while [ "$#" -gt 0 ]; do
    printf '\n[[package]]\nname = "%s"\nversion = "%s"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' "$1" "$2"
    shift 2
  done
}

ORIGIN="$work/origin.git"
ST="$work/state"
export ORIGIN ST

entry() { # entry NUMBER REPO — one PR of the REST list, from REPO's branch
  local r=null
  [ "$2" = null ] || r="{\"full_name\":\"$2\"}"
  printf '{"number":%s,"head":{"ref":"%s","repo":%s}}' "$1" "$branch" "$r"
}

# fresh [PULLS] — a new origin whose main has the base lockfiles, and a PR
# list (default: none).
fresh() {
  rm -rf "$ORIGIN" "$ST" "$work/seed"
  mkdir -p "$ST" "$work/seed/fuzz"
  echo "${1:-[]}" >"$ST/pulls"
  echo false >"$ST/auto"
  : >"$ST/comments"
  git init -q --bare "$ORIGIN"
  git init -q "$work/seed"
  lock clap 4.6.1 keccak 0.1.5 >"$work/seed/Cargo.lock"
  lock clap 4.6.1 >"$work/seed/fuzz/Cargo.lock"
  echo readme >"$work/seed/README"
  git -C "$work/seed" add -A
  git -C "$work/seed" commit -qm base
  git -C "$work/seed" push -q "$ORIGIN" HEAD:main
}

branch_head() { git --git-dir="$ORIGIN" rev-parse -q --verify "refs/heads/$branch" || echo none; }

failures=0
got=''

# day NAME FIXED LOCK_ARGS... — one workflow run: clone main, write the fix
# (Cargo.lock with the given packages), run the script. Extra environment
# (FAKE_*, EXTRA_FILE) comes from the caller. Sets got to
# "rc=ok|error pushed=yes|no auto=true|false armed=head|other|none".
day() {
  local name=$1 fixed=$2 rc=0 before after armed=none
  shift 2
  rm -rf "$work/ws" "$work/out"
  mkdir -p "$work/out"
  git clone -q "$ORIGIN" "$work/ws"
  lock "$@" >"$work/ws/Cargo.lock"
  if [ -n "${EXTRA_FILE:-}" ]; then echo changed >"$work/ws/$EXTRA_FILE"; fi
  echo "fix: $name" >"$work/out/commit-message"
  echo body >"$work/out/pr-body.md"
  before=$(branch_head)
  : >"$ST/log"
  rm -f "$ST/armed_for"
  (cd "$work/ws" && PATH="$work/bin:$PATH" GITHUB_REPOSITORY=$repo GH_TOKEN=tok BRANCH=$branch BASE=main \
    FIXED=$fixed OUT="$work/out" ADVISORIES_HEAD_WAIT=0 bash "$root/scripts/advisories-pr.sh") \
    >"$work/$name.out" 2>&1 || rc=$?
  after=$(branch_head)
  if [ -f "$ST/armed_for" ]; then
    armed=other
    [ "$(cat "$ST/armed_for")" != "$after" ] || armed="head"
  fi
  got="rc=$([ "$rc" -eq 0 ] && echo ok || echo error) pushed=$([ "$before" = "$after" ] && echo no || echo yes) auto=$(cat "$ST/auto") armed=$armed"
}

# expect NAME WANT [CHECK] — compare got with WANT; CHECK, if given, is a
# shell condition that must also hold.
expect() {
  if [ "$got" = "$2" ] && { [ -z "${3:-}" ] || eval "$3"; }; then
    echo "ok   $1"
  else
    echo "FAIL $1: wanted $2${3:+ and $3}, got $got"
    sed 's/^/    gh /' "$ST/log"
    sed 's/^/    | /' "$work/$1.out"
    failures=$((failures + 1))
  fi
}

armed_for_local_head() { [ "$(cat "$ST/armed_for")" = "$(git -C "$work/ws" rev-parse HEAD)" ]; }

# --- Which PR the script acts on --------------------------------------------

# GitHub should list only this repository's branch for head=OWNER:BRANCH. Even
# if a fork's PR with the branch name, or one from a deleted fork, comes back,
# it is never edited, commented on or armed: the script opens its own PR.
fresh "[$(entry 99 evil/murk),$(entry 98 null)]"
day fork-in-reply true clap 4.6.2 keccak 0.1.5
expect fork-in-reply "rc=ok pushed=yes auto=true armed=head" \
  '! grep -qE " (98|99)( |$)" "$ST/log" && grep -qxF "api repos/$repo/pulls?head=interrupted-sh:$branch&base=main&state=open&per_page=100" "$ST/log"'

fresh "[$(entry 50 $repo),$(entry 51 $repo)]"
day two-ours true clap 4.6.2 keccak 0.1.5
expect two-ours "rc=error pushed=no auto=false armed=none"

fresh
FAKE_FAIL=list day list-fails true clap 4.6.2 keccak 0.1.5
expect list-fails "rc=error pushed=no auto=false armed=none"

fresh '{"message":"Bad credentials"}'
day bad-reply true clap 4.6.2 keccak 0.1.5
expect bad-reply "rc=error pushed=no auto=false armed=none"

# --- Day after day -----------------------------------------------------------

fresh
day new-pr true clap 4.6.2 keccak 0.1.5
expect new-pr "rc=ok pushed=yes auto=true armed=head"

# Nothing new to push: the branch keeps its commit, which differs from the
# one this run made, and that is the commit armed.
day same-content true clap 4.6.2 keccak 0.1.5
expect same-content "rc=ok pushed=no auto=true armed=head" '! armed_for_local_head'

day held-crate true clap 4.6.2 keccak 0.1.6
expect held-crate "rc=ok pushed=yes auto=false armed=none"

EXTRA_FILE=deny.toml day more-than-locks true clap 4.6.2 keccak 0.1.5
expect more-than-locks "rc=ok pushed=yes auto=false armed=none"

day rearm true clap 4.6.3 keccak 0.1.5
expect rearm "rc=ok pushed=yes auto=true armed=head"
# No fix today (or the fix step failed): the open PR is left with auto-merge
# off, since this run judged nothing.
day no-fix false clap 4.6.1 keccak 0.1.5
expect no-fix "rc=ok pushed=no auto=false armed=none"

# Turning auto-merge off before the push fails, or does not take: nothing is
# pushed.
day rearm true clap 4.6.4 keccak 0.1.5
FAKE_FAIL=auto day disarm-read-fails true clap 4.6.5 keccak 0.1.5
expect disarm-read-fails "rc=error pushed=no auto=true armed=none"
FAKE_FAIL=disable day disarm-fails true clap 4.6.5 keccak 0.1.5
expect disarm-fails "rc=error pushed=no auto=true armed=none"
FAKE_FAIL=disable-noop day disarm-does-not-take true clap 4.6.5 keccak 0.1.5
expect disarm-does-not-take "rc=error pushed=no auto=true armed=none"

# A failure after the push leaves auto-merge off.
FAKE_FAIL=edit day edit-fails-after-push true clap 4.6.5 keccak 0.1.5
expect edit-fails-after-push "rc=error pushed=yes auto=false armed=none"
day rearm true clap 4.6.6 keccak 0.1.5
FAKE_FAIL="head" day head-query-fails true clap 4.6.7 keccak 0.1.5
expect head-query-fails "rc=error pushed=yes auto=false armed=none"
day rearm true clap 4.6.8 keccak 0.1.5
FAKE_STALE=1 day head-moved true clap 4.6.9 keccak 0.1.5
expect head-moved "rc=error pushed=yes auto=false armed=none"

# git cannot list the branch's authors: that is an error, not "no manual
# commits", and the branch is not overwritten.
day rearm true clap 4.6.10 keccak 0.1.5
FAKE_GIT_FAIL=log day git-log-fails true clap 4.6.11 keccak 0.1.5
expect git-log-fails "rc=error pushed=no auto=false armed=none"

# A maintainer's commit on the branch: left alone, auto-merge off, one note.
day rearm true clap 4.6.12 keccak 0.1.5
git clone -q -b "$branch" "$ORIGIN" "$work/mc"
echo 'ignore = []' >"$work/mc/deny.toml"
git -C "$work/mc" add -A
git -C "$work/mc" commit -qm manual
git -C "$work/mc" push -q origin "HEAD:$branch"
rm -rf "$work/mc"
day manual true clap 4.6.13 keccak 0.1.5
expect manual "rc=ok pushed=no auto=false armed=none" '[ "$(grep -cF "<!-- rustsec-fixes" "$ST/comments")" = 1 ]'
day manual-again true clap 4.6.13 keccak 0.1.5
expect manual-again "rc=ok pushed=no auto=false armed=none" '[ "$(grep -cF "<!-- rustsec-fixes" "$ST/comments")" = 1 ]'

# The branch started from an older main (main has moved by a commit that
# leaves its tree as it was): the run judges and arms the branch's commit.
fresh
day older-main-first true clap 4.6.2 keccak 0.1.5
git clone -q "$ORIGIN" "$work/mv"
git -C "$work/mv" commit -q --allow-empty -m "main moves"
git -C "$work/mv" push -q origin HEAD:main
rm -rf "$work/mv"
day older-main true clap 4.6.2 keccak 0.1.5
expect older-main "rc=ok pushed=no auto=true armed=head" \
  '! armed_for_local_head && [ "$(git --git-dir="$ORIGIN" rev-parse "$branch^")" != "$(git --git-dir="$ORIGIN" rev-parse main)" ]'

if [ "$failures" -ne 0 ]; then
  echo "$failures advisories PR check(s) failed"
  exit 1
fi
echo "advisories PR checks passed"
