#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Fail when a binary holds the name of a test hook (any MURK_TEST_ name). The hooks (SPEC.md, Test
# hook for interrupted saves) are read only in builds with the `test-hooks`
# feature, which an optimized build refuses to compile; a shipped binary must
# not even name them, so a build that read one anyway cannot go unseen.
#
# Usage: scripts/check-no-test-hooks.sh BINARY...
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 BINARY..." >&2
  exit 2
fi

# Every test hook is an environment variable named MURK_TEST_*, so the
# check refuses the prefix itself: a hook added later cannot be missed.
failed=0
for bin in "$@"; do
  if [ ! -f "$bin" ]; then
    echo "::error title=No binary::$bin is not a file" >&2
    failed=1
    continue
  fi
  # grep -o keeps names stored back to back in the binary as one match, so
  # awk splits each match at the prefix. grep and awk only: the Windows
  # release job runs this under Git Bash (`shell: bash`), which has both.
  found="$(LC_ALL=C grep -a -o "MURK_TEST_[A-Z0-9_]*" "$bin" |
    awk '{ n = split($0, p, "MURK_TEST_"); for (i = 2; i <= n; i++) print "MURK_TEST_" p[i] }' |
    sort -u || true)"
  for hook in $found; do
    echo "::error title=Test hook in a shipped binary::$bin holds $hook" >&2
    failed=1
  done
done
exit "$failed"
