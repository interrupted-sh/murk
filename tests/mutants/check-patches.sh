#!/usr/bin/env bash
# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Check that every row mutant patch still applies, and applies at one place
# only. This does not show that a patch still disables the guard its row was
# written for: only tests/mutants/run.sh, which builds and runs each row with
# its patch applied, shows that.
#
# tests/mutants/run.sh applies each patch with `git apply`, which finds a hunk
# by its text and tolerates stale line numbers. That leaves two ways for a
# patch to go wrong without anyone noticing until a full build: its text is
# gone (the patch no longer applies), or its text now occurs twice (the patch
# applies to whichever copy is nearest its stale line number, which after a
# refactor can be the wrong one). For every patch this script checks both:
# `git apply --check` succeeds, and each hunk's old text (context and removed
# lines) occurs exactly once in its target file. A patch with no text hunk
# (for example a file mode change only) fails too, as it does in run.sh.
#
# By default it checks every patch an enforced row of tests/invariant_rows.tsv
# names (as run.sh reads the table) plus every *.patch file on disk, so a
# patch that was deleted or renamed fails here, with its row ID, instead of
# dropping out of the check. A file no row names is not reported: the table
# rules live in tests/invariants.rs.
#
# It needs no build and never modifies the working tree. It names every
# failing patch and hunk and exits non-zero if there is one.
#
# Usage: tests/mutants/check-patches.sh [PATCH...]
#   (default: every patch an enforced row names, and every patch on disk)
set -euo pipefail

# Explicit patches are named relative to the caller's directory.
args=()
for p in "$@"; do
  case "$p" in /*) args+=("$p") ;; *) args+=("$PWD/$p") ;; esac
done

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
command -v python3 >/dev/null || { echo "check-patches.sh needs python3" >&2; exit 1; }

python3 - ${args[@]+"${args[@]}"} <<'PY'
import glob, os, subprocess, sys

def sections(text):
    """(target path, [hunk lines]) for each file in a unified diff."""
    out, path, hunk = [], None, None
    lines = text.split('\n')
    for i, l in enumerate(lines):
        if l.startswith('--- ') and i + 1 < len(lines) and lines[i + 1].startswith('+++ '):
            path, hunk = None, None
            continue
        if l.startswith('+++ ') and i > 0 and lines[i - 1].startswith('--- '):
            path = l[4:].strip().removeprefix('b/')
            continue
        if path is None:
            continue
        if l.startswith('@@'):
            hunk = [l]
            out.append((path, hunk))
        elif hunk is not None:
            hunk.append(l)
    return out

def old_text(hunk):
    """The lines a hunk expects to find: context and removed lines."""
    body = hunk[1:]
    while body and body[-1] == '':
        body.pop()
    old = []
    for l in body:
        if l.startswith('\\') or l.startswith('+'):
            continue
        if l == '':
            old.append('')
        elif l[0] in ' -':
            old.append(l[1:])
        else:
            break  # the next `diff --git` or `index` line ends the hunk
    return old

files = {}
def count(path, old):
    if path not in files:
        try:
            files[path] = open(path, encoding='utf-8').read().split('\n')
        except OSError:
            files[path] = None
    lines = files[path]
    if lines is None:
        return None
    n = len(old)
    if n == 0:
        return 0
    return sum(1 for i in range(len(lines) - n + 1)
               if lines[i] == old[0] and lines[i:i + n] == old)

# Each patch to check, with the rows that name it.
rows = {}
if sys.argv[1:]:
    for pf in sys.argv[1:]:
        rows[pf] = []
else:
    for line in open('tests/invariant_rows.tsv', encoding='utf-8'):
        f = line.rstrip('\n').split('\t')
        if line.startswith('#') or not line.strip() or len(f) < 6 or f[1] != 'enforced':
            continue
        rows.setdefault(f[5], []).append(f[0])
    for pf in glob.glob('tests/mutants/*.patch'):
        rows.setdefault(pf, [])

bad = 0
patches = sorted(rows)
for pf in patches:
    if not os.path.isfile(pf):
        bad += 1
        named = f" (named by row {', '.join(rows[pf])})" if rows[pf] else ''
        print(f'::error title=Mutant patch missing::{pf}: no such patch file{named}', file=sys.stderr)
        continue
    problems = []
    r = subprocess.run(['git', 'apply', '--check', pf], capture_output=True, text=True)
    if r.returncode != 0:
        problems.append('does not apply: ' + ' '.join(r.stderr.split()))
    hunks = sections(open(pf, encoding='utf-8').read())
    if not hunks:
        # run.sh rejects such a patch: a mode change alone leaves src/ unchanged.
        problems.append('has no text hunk, so it changes nothing in src/ '
                        '(run.sh fails it as "Mutant patch changes nothing")')
    for path, hunk in hunks:
        k = count(path, old_text(hunk))
        if k is None:
            problems.append(f'{path}: no such file')
        elif k != 1:
            problems.append(f'{path}: hunk text occurs {k} times, not once: {hunk[0]}')
    if problems:
        bad += 1
        for p in problems:
            print(f'::error title=Mutant patch does not land once::{pf}: {p}', file=sys.stderr)

print(f'{len(patches)} patch(es) checked, {bad} failing')
sys.exit(1 if bad else 0)
PY
