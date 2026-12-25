#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Check that `tests/mutants/run.sh --shard K/N`, for K from 0 to N-1, runs
# every enforced row of tests/invariant_rows.tsv exactly once: no row left
# out, none in two shards, the rows of one patch in one shard, and no shard
# empty. Builds nothing: it reads what each shard would run from
# `run.sh --list`.
#
# Usage: tests/mutants/check-shards.sh N
set -euo pipefail

n="${1:-}"
if ! [[ "$n" =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: $0 N   (the number of shards, at least 1)" >&2
  exit 2
fi
cd "$(dirname "$0")/../.."

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

# The enforced rows (id, binary, test, patch: an id can name several tests),
# read from the table here rather than through run.sh, so a selection bug in
# run.sh cannot hide itself.
awk -F'\t' '!/^#/ && NF && $2 == "enforced" { print $1 "\t" $4 "\t" $5 "\t" $6 }' \
  tests/invariant_rows.tsv | LC_ALL=C sort >"$scratch/want"

failed=0
: >"$scratch/rows"
: >"$scratch/patches"
for k in $(seq 0 $((n - 1))); do
  if ! tests/mutants/run.sh --list --shard "$k/$n" >"$scratch/shard"; then
    echo "::error title=Row mutant shard fails to list::run.sh --list --shard $k/$n failed" >&2
    failed=1
    continue
  fi
  cat "$scratch/shard" >>"$scratch/rows"
  # patch, shard
  awk -F'\t' -v k="$k" '{ print $4 "\t" k }' "$scratch/shard" >>"$scratch/patches"
  echo "shard $k/$n: $(wc -l <"$scratch/shard" | tr -d ' ') rows, $(cut -f4 "$scratch/shard" | sort -u | wc -l | tr -d ' ') patches"
done

# Prints the rows (or patches) in $2 as one error titled $1.
report() {
  if [ -s "$2" ]; then
    echo "::error title=$1::$(cut -f1,3 "$2" | tr '\t\n' ' ;')" >&2
    failed=1
  fi
}
LC_ALL=C sort "$scratch/rows" >"$scratch/got"
# comm pairs repeated lines one to one, so a row listed twice is extra.
LC_ALL=C comm -23 "$scratch/want" "$scratch/got" >"$scratch/missing"
LC_ALL=C comm -13 "$scratch/want" "$scratch/got" >"$scratch/extra"
LC_ALL=C sort -u "$scratch/patches" | cut -f1 | uniq -d >"$scratch/split"
report "Enforced rows in no shard" "$scratch/missing"
report "Rows run twice, or rows that are not enforced" "$scratch/extra"
report "Patches split across shards" "$scratch/split"

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "$n shards run each of the $(wc -l <"$scratch/want" | tr -d ' ') enforced rows exactly once"
