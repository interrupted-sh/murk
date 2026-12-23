# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Worktree demo — a fresh worktree carries the vault but not the key pointer.
# The vault is committed, so it arrives with the checkout. The key was never
# in the repo, and murk uses only MURK_KEY or MURK_KEY_FILE: `murk init`
# points the worktree's .env at the key, and you load it.

Output demo/worktree.gif

Require murk
Require git

Source demo/theme.tape

Hide
Type `export PATH="$PWD/target/release:$PATH"`
Enter
Type `cd "$(mktemp -d)" && git init -q`
Enter
Type `git config user.email "dev@example.com" && git config user.name "Dev" && git config commit.gpgsign false`
Enter
Type `echo "dev" | murk init 2>/dev/null`
Enter
Sleep 1s
Type `source .env`
Enter
Type `echo "postgres://prod:s3cr3t@db.example.com/app" | murk add DATABASE_URL --desc "Primary database" 2>/dev/null`
Enter
Type `printf '.env\n.murk.lock\n' >> .gitignore`
Enter
Type `git add -A && git commit -qm "vault"`
Enter
Type `unset MURK_KEY MURK_KEY_FILE`
Enter
Type `export PS1="\n\[\e[94m\]dev \$\[\e[0m\] "`
Enter
Type `clear`
Enter
Sleep 300ms
Show

Type "# A new worktree checks out tracked files and nothing else:"
Enter
Sleep 1500ms

Type "git worktree add ../feature-x"
Enter
Sleep 2s

Type "cd ../feature-x"
Enter
Sleep 1s

Type "ls -a"
Enter
Sleep 2500ms

Type "# The vault came with the checkout. The key pointer did not:"
Enter
Sleep 1500ms

Type "murk get DATABASE_URL"
Enter
Sleep 3s

Type "# murk never looks for your key. init points .env at it:"
Enter
Sleep 1500ms

Type "murk init"
Enter
Sleep 3s

Type "source .env && murk get DATABASE_URL"
Enter
Sleep 3s

Type "# An agent shell that never loads it gets nothing, and fails closed."
Enter
Sleep 2500ms
