#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Check that every enforced invariant row fails with its guard disabled.
#
# tests/invariant_rows.tsv names, for each enforced row, a patch under
# tests/mutants/ that disables the guard the row exists for, and the test that
# runs the row. For each patch this script applies it to a scratch copy of the
# tree, builds, and runs each of the patch's rows: every one must fail. A row
# that stays green with its guard gone is vacuous. Before any patch, every row
# must pass on the unpatched tree, so a failure under a patch means something.
#
# A row prints `ROW <id> DECISIVE` on stderr when it reaches its decisive step
# (tests/common/rows.rs `decisive`). A mutant counts as caught only when the
# row's own test fails and its output holds that marker: a row that fails in
# its setup, before the step its guard decides, has not shown the guard. The
# baseline also demands the marker, so every row is known to print it.
#
# The working tree is never modified. Builds go to target/row-mutants.
#
# --shard K/N runs only the rows of the patches in shard K of N, so the rows
# of one patch share a shard and its one build. A shard runs the baseline of
# its own rows only, then its patches. The patches are dealt out slowest
# first, each to the shard with the least work so far (by `slow` below); the
# order is fixed, so every machine computes the same shards.
# Shards 0 to N-1 together run every selected row exactly once;
# tests/mutants/check-shards.sh checks that. --list prints the rows a run
# would check (id, binary, test, patch) and stops before building anything.
#
# Usage: tests/mutants/run.sh [--shard K/N] [--list] [ROW-ID...]
#        (default: every enforced row, in one run)
set -euo pipefail

usage() {
  echo "usage: $0 [--shard K/N] [--list] [ROW-ID...]" >&2
  exit 2
}
shard=
list=
while [ $# -gt 0 ]; do
  case "$1" in
    --shard)
      [ $# -ge 2 ] && [ -n "$2" ] || usage
      shard="$2"
      shift 2
      ;;
    --list)
      list=1
      shift
      ;;
    --*) usage ;;
    *) break ;;
  esac
done
if [ -n "$shard" ]; then
  if ! [[ "$shard" =~ ^([0-9]+)/([0-9]+)$ ]] || [ "${BASH_REMATCH[1]}" -ge "${BASH_REMATCH[2]}" ]; then
    echo "--shard $shard: expected K/N with 0 <= K < N" >&2
    exit 2
  fi
  shard_k="${BASH_REMATCH[1]}"
  shard_n="${BASH_REMATCH[2]}"
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
table=tests/invariant_rows.tsv
# ROW_MUTANTS_DIR lets two runs work side by side.
export CARGO_TARGET_DIR="${ROW_MUTANTS_DIR:-$root/target/row-mutants}"
export MURK_ROWS=

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
home="$scratch/home"
tree="$CARGO_TARGET_DIR-tree"
mkdir -p "$home"

# Enforced lines (optionally only the named rows): id, binary, test, patch.
lines="$(awk -F'\t' -v want=" $* " '
  /^#/ || NF == 0 { next }
  $2 == "enforced" && (want == "  " || index(want, " " $1 " ")) { print $1 "\t" $4 "\t" $5 "\t" $6 }
' "$table")"
if [ -z "$lines" ]; then
  echo "no enforced rows selected" >&2
  exit 1
fi
# Seconds a hosted runner takes for the patches far slower than the rest,
# with the baseline of their rows: the authority grid rows, which run every
# cell twice. Any other patch counts as 30 s. Only the balance of the shards
# depends on these numbers, but a renamed patch would lose its weight
# silently, so each entry must be the patch of an enforced row.
slow='tests/mutants/R-GA-load-signer.patch 1950
tests/mutants/R-GA-differs.patch 1050'
unknown="$(SLOW="$slow" awk -F'\t' '
  BEGIN { n = split(ENVIRON["SLOW"], s, "\n"); for (i = 1; i <= n; i++) { split(s[i], f, " "); want[f[1]] = 1 } }
  !/^#/ && $2 == "enforced" { delete want[$6] }
  END { for (p in want) print p }
' "$table")"
if [ -n "$unknown" ]; then
  echo "run.sh: slow names a patch no enforced row uses: $unknown" >&2
  exit 1
fi
if [ -n "$shard" ]; then
  # Slowest first, ties in the byte order of the paths; each patch goes to
  # the shard with the least work, the lowest numbered on a tie.
  mine="$(printf '%s\n' "$lines" | cut -f4 | LC_ALL=C sort -u |
    SLOW="$slow" awk '
      BEGIN { n = split(ENVIRON["SLOW"], s, "\n"); for (i = 1; i <= n; i++) { split(s[i], f, " "); w[f[1]] = f[2] } }
      { print ($0 in w ? w[$0] : 30) "\t" $0 }
    ' | LC_ALL=C sort -t "$(printf '\t')" -k1,1nr -k2,2 |
    awk -F'\t' -v k="$shard_k" -v n="$shard_n" '
      BEGIN { for (i = 0; i < n; i++) load[i] = 0 }
      {
        best = 0
        for (i = 1; i < n; i++) if (load[i] < load[best]) best = i
        load[best] += $1
        if (best == k) print $2
      }
    ')"
  lines="$(printf '%s\n' "$lines" | MINE="$mine" awk -F'\t' '
    BEGIN { split(ENVIRON["MINE"], p, "\n"); for (i in p) keep[p[i]] = 1 }
    $4 in keep
  ')"
  if [ -z "$lines" ]; then
    echo "shard $shard selects no rows: use fewer shards" >&2
    exit 1
  fi
fi
if [ -n "$list" ]; then
  printf '%s\n' "$lines"
  exit 0
fi

# A fixed path keeps cargo's fingerprints, so only what a patch touches is
# rebuilt. Every source is touched after the copy: a file restored from the
# unpatched tree keeps its old mtime, which cargo would take as up to date.
fresh_tree() {
  rm -rf "$tree"
  mkdir -p "$tree"
  tar -C "$root" --exclude=./target --exclude=./.git --exclude=./node/node_modules \
    --exclude=./docs-site --exclude=./demo -cf - . | tar -C "$tree" -xf -
  find "$tree/src" -name '*.rs' -exec touch {} +
}

# Run one row's test in the scratch tree, extra arguments going to the test
# binary. The build has the test hooks, so a row that stops a save on
# purpose runs everywhere instead of skipping. Writes the test output to $scratch/out and prints its tail; returns
# the test's exit status, or 2 when the filter matched no test.
run_test() {
  local binary="$1" test="$2" status=0
  shift 2
  local target=(--test "$binary")
  [ "$binary" = lib ] && target=(--lib)
  (cd "$tree" && env -u MURK_KEY -u MURK_KEY_FILE -u MURK_AGENT -u MURK_TRUSTED_SIGNERS \
    HOME="$home" cargo test --quiet --features test-hooks "${target[@]}" "$test" -- "$@") >"$scratch/out" 2>&1 || status=$?
  tail -n 20 "$scratch/out"
  if ! grep -Eq 'test result: [a-zA-Z]+\. ([1-9][0-9]* passed|[0-9]+ passed; [1-9][0-9]* failed)' "$scratch/out"; then
    return 2
  fi
  return "$status"
}

# The captured output of the failed test named $1 (a unit test's last path
# segment), as libtest prints it under `---- <path> stdout ----`. Empty when
# that test did not fail: the filter can match other tests too.
failed_output() {
  awk -v t="$1" '
    /^---- .* stdout ----$/ {
      name = $2; sub(/^.*::/, "", name); inside = (name == t); next
    }
    /^failures:$/ { inside = 0 }
    inside
  ' "$scratch/out"
}

# Whether the marker of row $1 is in standard input. Not a whole-line match:
# with --nocapture libtest's progress dots can share the marker's line. It
# reads all of its input: `grep -q` would exit at the marker, and under
# pipefail the writer's SIGPIPE would fail the pipe of a long failure message.
has_marker() {
  grep -F "ROW $1 DECISIVE" >/dev/null
}

# Sets $lap to the seconds since the last call.
lap_at=$SECONDS
lap() {
  lap=$((SECONDS - lap_at))
  lap_at=$SECONDS
}

fresh_tree
echo "== baseline${shard:+ of shard $shard}: every selected row passes on the unpatched tree"
lap
while IFS=$'\t' read -r id binary test patch; do
  if ! run_test "$binary" "$test" --nocapture >"$scratch/log"; then
    cat "$scratch/log"
    echo "::error title=Row fails unpatched::$id ($binary $test) fails or matches no test without its mutant" >&2
    exit 1
  fi
  if ! has_marker "$id" <"$scratch/out"; then
    cat "$scratch/log"
    echo "::error title=Row prints no decisive marker::$id ($binary $test) passes without printing ROW $id DECISIVE" >&2
    exit 1
  fi
  lap
  echo "ok   $id $test (${lap}s)"
done <<<"$lines"
patches_at=$SECONDS

failures=0
caught=0
total=0
# One line per patch: seconds, then the patch (for the slowest-patch summary).
timings="$scratch/timings"
: >"$timings"

for patch in $(printf '%s\n' "$lines" | cut -f4 | sort -u); do
  echo "== $patch"
  lap
  fresh_tree
  # The tree sits inside this repository's target/, and git apply run inside
  # a repository resolves paths against it (a patch with `diff --git` headers
  # then applies to nothing). The ceiling makes it a plain patch tool here.
  before="$(find "$tree/src" -type f -exec cksum {} + | sort)"
  if ! (cd "$tree" && GIT_CEILING_DIRECTORIES="$(dirname "$tree")" git apply "$root/$patch"); then
    echo "::error title=Mutant patch does not apply::$patch no longer applies; update it to disable the same guard in the current code" >&2
    failures=$((failures + 1))
    continue
  fi
  if [ "$before" = "$(find "$tree/src" -type f -exec cksum {} + | sort)" ]; then
    echo "::error title=Mutant patch changes nothing::$patch applied but left src/ unchanged" >&2
    failures=$((failures + 1))
    continue
  fi
  while IFS=$'\t' read -r id binary test p; do
    [ "$p" = "$patch" ] || continue
    total=$((total + 1))
    status=0
    run_test "$binary" "$test" >"$scratch/log" || status=$?
    case "$status" in
      0)
        cat "$scratch/log"
        echo "::error title=Vacuous row::$id ($test) passes with its guard disabled by $patch" >&2
        failures=$((failures + 1))
        ;;
      2)
        cat "$scratch/log"
        echo "::error title=Mutant does not build or row not found::$id ($test) under $patch ran no test" >&2
        failures=$((failures + 1))
        ;;
      *)
        if failed_output "$test" | has_marker "$id"; then
          caught=$((caught + 1))
          echo "caught $id $test"
        else
          cat "$scratch/log"
          echo "::error title=Not caught (failed before the decisive step)::$id ($test) fails under $patch without printing ROW $id DECISIVE: the mutant broke its setup, not its guard" >&2
          failures=$((failures + 1))
        fi
        ;;
    esac
  done <<<"$lines"
  lap
  echo "   $patch: ${lap}s"
  printf '%s\t%s\n' "$lap" "$patch" >>"$timings"
done

echo "baseline ${patches_at}s, patches $((SECONDS - patches_at))s; slowest patches:"
sort -rn "$timings" | awk -F'\t' 'NR <= 10 { printf "  %6ds  %s\n", $1, $2 }'
echo "$caught of $total row mutant checks caught at the decisive step"
if [ "$failures" -ne 0 ]; then
  echo "$failures row mutant check(s) failed" >&2
  exit 1
fi
echo "every selected row fails with its guard disabled"
