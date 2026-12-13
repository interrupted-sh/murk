#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Fail when a binary holds the name of a test hook. The hooks (SPEC.md, Test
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

hooks=(MURK_TEST_STOP_AFTER MURK_TEST_TRUST_FILE_LIMIT)
failed=0
for bin in "$@"; do
  if [ ! -f "$bin" ]; then
    echo "::error title=No binary::$bin is not a file" >&2
    failed=1
    continue
  fi
  for hook in "${hooks[@]}"; do
    if grep -aqF "$hook" "$bin"; then
      echo "::error title=Test hook in a shipped binary::$bin holds $hook" >&2
      failed=1
    fi
  done
done
exit "$failed"
