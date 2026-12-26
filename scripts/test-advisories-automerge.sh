#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Checks scripts/advisories-fix-pr.sh and scripts/advisories-automerge.sh
# against throwaway git repositories and a fake gh that records its calls:
# which PR is the advisories fix PR, which fix PRs get auto-merge and for which
# commit, and that auto-merge is turned off again when a PR no longer
# qualifies or its head is not the judged commit.
# Run from the repository root: bash scripts/test-advisories-automerge.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The fake gh: `pr list` prints $FAKE_PRS, `pr view --json headRefOid` prints
# $FAKE_HEAD, `pr view --json autoMergeRequest` prints $FAKE_AUTO (whether
# auto-merge is on). A kind of call named in $FAKE_FAIL (list, head, auto)
# fails. Every call is logged to $FAKE_GH_LOG.
mkdir -p "$work/bin"
cat >"$work/bin/gh" <<'EOF'
#!/bin/sh
echo "$*" >>"$FAKE_GH_LOG"
case "$*" in
  "pr list "*) kind=list ;;
  *"--json headRefOid"*) kind=head ;;
  *"--json autoMergeRequest"*) kind=auto ;;
  *) kind=other ;;
esac
case " ${FAKE_FAIL:-} " in
  *" $kind "*) echo "HTTP 502: Bad Gateway" >&2; exit 1 ;;
esac
case "$kind" in
  list) printf '%s\n' "$FAKE_PRS" ;;
  head) echo "$FAKE_HEAD" ;;
  auto) echo "$FAKE_AUTO" ;;
esac
EOF
chmod +x "$work/bin/gh"

failures=0
fail() {
  echo "FAIL $1"
  shift
  [ "$#" -eq 0 ] || sed 's/^/    /' "$@"
  failures=$((failures + 1))
}

# --- Which PR is the fix PR -------------------------------------------------

# pr NUMBER REPO — one entry of `gh pr list --json number,isCrossRepository,
# headRepository` for this repository (interrupted-sh/murk) or a fork.
pr() {
  local cross=true
  [ "$2" != interrupted-sh/murk ] || cross=false
  printf '{"number":%s,"isCrossRepository":%s,"headRepository":{"name":"murk","nameWithOwner":"%s"}}' "$1" "$cross" "$2"
}

# pick NAME PRS FAIL WANT — run advisories-fix-pr.sh with `gh pr list`
# printing the JSON array PRS (failing if FAIL is "list"). WANT is the number
# it must print ("" for none) or "error" when it must exit non-zero.
pick() {
  local name=$1 prs=$2 failing=$3 want=$4 out="$work/pick-$1.out" got rc=0
  : >"$work/$name.gh"
  got=$(PATH="$work/bin:$PATH" FAKE_GH_LOG="$work/$name.gh" FAKE_PRS="$prs" FAKE_FAIL="$failing" \
    GITHUB_REPOSITORY=interrupted-sh/murk bash "$root/scripts/advisories-fix-pr.sh" deps/rustsec-fixes main \
    2>"$out") || rc=$?
  if [ "$rc" -ne 0 ]; then got=error; fi
  if [ "$got" = "$want" ]; then
    echo "ok   pick $name"
  else
    echo "wanted '${want}', got '${got}'" >>"$out"
    fail "pick $name" "$out"
  fi
}

fork=evil/murk
pick ours "[$(pr 7 interrupted-sh/murk)]" "" 7
pick none "[]" "" ""
# A fork's PR from a branch of the same name, alone and listed before ours
# (gh lists newest first): it is never the fix PR.
pick fork-only "[$(pr 9 "$fork")]" "" ""
pick fork-first "[$(pr 9 "$fork"),$(pr 7 interrupted-sh/murk)]" "" 7
pick two-ours "[$(pr 8 interrupted-sh/murk),$(pr 7 interrupted-sh/murk)]" "" error
pick list-fails "[$(pr 7 interrupted-sh/murk)]" list error
many=$(for n in $(seq 100 199); do pr "$n" "$fork"; echo; done | paste -sd, -)
pick cut-off "[$many]" "" error

# --- Whether the fix PR auto-merges -----------------------------------------

lock() {
  printf 'version = 4\n'
  while [ "$#" -gt 0 ]; do
    printf '\n[[package]]\nname = "%s"\nversion = "%s"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' "$1" "$2"
    shift 2
  done
}

commit() { git -C "$1" -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qam "$2"; }

# repo NAME NEW_LOCK_ARGS... — a repository whose main branch has the base
# lockfiles and whose HEAD, one commit on, changes Cargo.lock to the given
# packages.
repo() {
  local dir="$work/$1"
  shift
  mkdir -p "$dir/fuzz"
  git -C "$dir" init -q -b main
  lock clap 4.6.1 keccak 0.1.5 >"$dir/Cargo.lock"
  lock clap 4.6.1 >"$dir/fuzz/Cargo.lock"
  echo '[advisories]' >"$dir/deny.toml"
  git -C "$dir" add -A
  commit "$dir" base
  git -C "$dir" switch -qc fix
  lock "$@" >"$dir/Cargo.lock"
  commit "$dir" fix
}

# check NAME OPTS... — run advisories-automerge.sh as PR 7 in the repo NAME
# made by repo, with BASE main and JUDGED its HEAD. OPTS:
#   auto=true      auto-merge is already on
#   manual=WHO     the branch has manual commits
#   head=REV       the PR's head (default: the judged commit)
#   judged=REV     the commit to judge (default: HEAD)
#   fail="KINDS"   gh calls of these kinds fail
#   want=CALL      the merge call expected: auto, disable or none
#   exit=error     the script must exit non-zero (default: zero)
check() {
  local name=$1 dir="$work/$1" log="$work/$1.gh" out="$work/$1.out"
  shift
  local auto=false manual='' head='' judged=HEAD failing='' want=none exit=ok opt
  for opt in "$@"; do
    case "$opt" in
      auto=*) auto=${opt#*=} ;; manual=*) manual=${opt#*=} ;; head=*) head=${opt#*=} ;;
      judged=*) judged=${opt#*=} ;; fail=*) failing=${opt#*=} ;; want=*) want=${opt#*=} ;;
      exit=*) exit=${opt#*=} ;;
    esac
  done
  judged=$(git -C "$dir" rev-parse "$judged")
  head=$(git -C "$dir" rev-parse "${head:-$judged}")
  : >"$log"
  local rc=0
  (cd "$dir" && PATH="$work/bin:$PATH" FAKE_GH_LOG="$log" FAKE_HEAD="$head" FAKE_AUTO="$auto" \
    FAKE_FAIL="$failing" ADVISORIES_HEAD_WAIT=0 \
    bash "$root/scripts/advisories-automerge.sh" 7 main "$judged" "$manual") >"$out" 2>&1 || rc=$?
  local got=none
  if grep -qxF "pr merge 7 --auto --rebase --match-head-commit $judged" "$log"; then got=auto; fi
  if grep -q '^pr merge 7 --auto' "$log" && [ "$got" = none ]; then got=unbound; fi
  if grep -qxF 'pr merge 7 --disable-auto' "$log"; then got=${got/none/}disable; fi
  local exited=ok
  [ "$rc" -eq 0 ] || exited=error
  if [ "$got" = "$want" ] && [ "$exited" = "$exit" ]; then
    echo "ok   $name"
  else
    { echo "wanted $want and exit $exit, got $got and exit $exited ($rc)"; sed 's/^/gh /' "$log"; cat; } <"$out" >"$out.why"
    fail "$name" "$out.why"
  fi
}

repo clap-bump clap 4.6.2 keccak 0.1.5
check clap-bump want=auto

repo held-bump clap 4.6.1 keccak 0.1.6
check held-bump want=none

# An earlier run turned auto-merge on; this run's fix moves a held crate.
repo held-bump-armed clap 4.6.1 keccak 0.1.6
check held-bump-armed auto=true want=disable

# The branch has a maintainer's commit, so a human merges it.
repo manual-armed clap 4.6.2 keccak 0.1.5
check manual-armed manual="Maintainer <m@example.com>" auto=true want=disable

repo more-than-locks-armed clap 4.6.2 keccak 0.1.5
echo 'ignore = []' >>"$work/more-than-locks-armed/deny.toml"
commit "$work/more-than-locks-armed" deny
check more-than-locks-armed auto=true want=disable

# The PR's head is not the commit judged here (a push landed in between):
# never armed, turned off, and the run fails.
repo head-moved clap 4.6.2 keccak 0.1.5
check head-moved head=main want=none exit=error
repo head-moved-armed clap 4.6.2 keccak 0.1.5
check head-moved-armed head=main auto=true want=disable exit=error

# The branch already held the same content, so nothing was pushed and the
# judged commit is the branch's, not the working tree's HEAD. Here the branch's
# commit moves a held crate while HEAD only moves clap.
repo judged-not-head clap 4.6.1 keccak 0.1.6
git -C "$work/judged-not-head" switch -qc local main
lock clap 4.6.2 keccak 0.1.5 >"$work/judged-not-head/Cargo.lock"
commit "$work/judged-not-head" local
check judged-not-head judged=fix want=none

# A failed query is an error, not an answer.
repo head-query-fails clap 4.6.2 keccak 0.1.5
check head-query-fails fail=head want=none exit=error
repo auto-query-fails clap 4.6.1 keccak 0.1.6
check auto-query-fails fail=auto want=none exit=error

if [ "$failures" -ne 0 ]; then
  echo "$failures advisories auto-merge check(s) failed"
  exit 1
fi
echo "advisories auto-merge checks passed"
