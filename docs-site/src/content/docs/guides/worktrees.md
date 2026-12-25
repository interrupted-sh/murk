---
title: Git worktrees
description: Use a vault from any worktree of a repo by loading the pointer to your key.
sidebar:
  order: 8
---

A git worktree gives you a second working directory for the same
repository. It is a branch checked out in another place, with no stash and
no second clone. Use one to review a PR while you continue your work, or to
give a task its own checkout.

Secrets are usually the problem. A new worktree contains only the tracked
files, so each gitignored dotenv file is missing. The usual fix is to copy or
symlink `.env` into each new checkout by hand, every time you create a
worktree.

The two parts of a murk setup reach a worktree in different ways:

- **The vault is committed.** `.murk` is a tracked file, so a new worktree
  checks it out like every other source file. All the secrets are already
  there, encrypted.
- **The key was never in the repository.** It is in `~/.config/murk/keys/`.
  murk does not look there by itself. It takes its key only from `MURK_KEY`
  or `MURK_KEY_FILE`.

So a new worktree needs one thing: the pointer to your key. That is the
`MURK_KEY_FILE` line in `.env`. One key file serves every checkout and
worktree of the repository, because they all use the same identity.

## What this looks like

![A fresh worktree has the committed .murk and no .env; murk get fails with no key configured, murk init points .env at the stored key and stops, and after source .env murk get works](/demos/worktree.gif)

To set up a new worktree:

1. Create the worktree and change into it:

   ```bash
   git worktree add ../murk-feature-x
   cd ../murk-feature-x
   ```

2. Give the worktree the pointer to your key. Do one of these:
   - Copy `.env` from another checkout of the repository:
     `cp ../murk/.env .env`.
   - Run `murk init` in the worktree. It writes `.env` for you, and then it
     stops with an error. See below for the reason.
   - Export `MURK_KEY_FILE` once in your shell profile. It covers every
     worktree, so you do this only once per machine.
3. Load the pointer with `source .env`. Skip this step if your shell
   profile exports `MURK_KEY_FILE`, or if direnv loads `.env` (see [direnv in
   a worktree](#direnv-in-a-worktree)).
4. Use the vault:

   ```bash
   murk get API_KEY
   murk exec -- ./deploy.sh
   ```

Windows has no `source .env`. In the current terminal, set
`$env:MURK_KEY_FILE = '<path>'`. For new terminals, run
`setx MURK_KEY_FILE "<path>"` with the path in quotes. `setx` affects only
terminals that you open afterward, so open a new one. You can also set
`$env:MURK_KEY_FILE` in your PowerShell profile. On Windows, the
`no key configured` error and `murk init` name these two forms instead of
`source .env`.

The same steps apply to a worktree that an agent harness creates, a
`git worktree add` in a post-checkout hook, and a bare-repository layout. In
that layout *every* checkout is a linked worktree, and there is no "main"
one. A harness or a hook creates no `.env`, so rely on direnv or on the
profile export there. Read [Agents need their own
key](#agents-need-their-own-key) first, because a profile export gives your
key to every process that you start from that shell.

`murk init` in a worktree with no key loaded does not read the stored key,
and it does not make a new one. It finds the key that `murk init` stored for
another checkout of the repository. In a plain shell, it then writes `.env`
with the path of that key, if `.env` has no key line yet. It prints an
`export MURK_KEY_FILE='…'` line. Then it fails with "your key for this vault
is stored, but it is not loaded" and exits with status 1. Load the pointer,
then run `murk init` again. It reuses the loaded key and reports whether you
are a recipient. It never replaces a stored key.

## Which checkouts count

murk stores your key under a hash of the absolute path of the vault. A
worktree puts the same vault at a different absolute path. So `murk init`
also checks for the key stored for that vault in a sibling checkout of the
same repository. It never reads a key that it finds this way. It uses the
find to stop and tell you to load the key, so that it does not make a second
identity for you.

"Sibling" means what git says it means. murk reads git's own worktree
metadata. It never runs a `git` subprocess. It verifies the relationship in
both directions. The repository must record the checkout of the vault. The
checkout whose key `murk init` finds must point back at the same
repository. Any local process can write a `.git` entry, because it is only a
file. So a directory that only *claims* to be a worktree is not a sibling.

Every other command takes its key only from `MURK_KEY` or `MURK_KEY_FILE`.
The path of the vault and the working directory do not change that.

## Trust follows the repository, not the checkout

murk also records which signers it trusts for a vault (the [trust
pin](/concepts/recipients-signatures/#trusting-a-signer)). murk keys that
pin on the common git directory of the repository and on the path of the
vault in the checkout. So all worktrees of a repository share one pin. Run
`murk trust` in one worktree, and the others trust the vault too. A new
worktree of a repository that you already trust needs no `murk trust`.

The pin keeps the save counter for each branch. So an older branch in
another worktree is not a rollback. murk compares the vault with the highest
counter accepted on the branch that the worktree has checked out. On a
detached HEAD, or on a branch that this machine has never accepted (a PR
branch that you review, for example), there is no counter check. murk then
accepts a signed vault from a trusted signer, whatever its counter.

The set of trusted signers is shared too. Loading a PR branch never adds a
signer to it. See [Trusting the vault on a new
machine](/guides/teams/#trusting-the-vault-on-a-new-machine) for what does.

Each save in a worktree updates the shared pin. A save checks the pin again
just before it replaces the vault file. When another worktree changed the
pin meanwhile, the save waits a short random time and starts again. It makes
up to 16 attempts. When many worktrees save at the same time, a save can still stop
with "nothing was written … Running the command again is safe." Nothing was
changed, so run the command again.

The pre-0.14 rules apply per branch, also in worktrees. The first 0.14 save
in one worktree does not make your other worktrees refuse their committed
0.13 vaults. Make that first save on the default branch and commit it, then
merge it into the other branches. See [upgrading to
0.14](/guides/teams/#upgrading-to-014) for the full rules and the refusal
messages.

## Agents need their own key

Strict mode and agent context do not change where a key comes from. In every
context, murk takes its key only from `MURK_KEY` or `MURK_KEY_FILE`. Each
mode is on when `MURK_STRICT` or `MURK_AGENT` is set to any value except
empty, `0`, `false`, `no` or `off`, in any letter case. So a typo or `on`
also turns it on.

In either mode, `murk init` in a worktree names no key path and writes no
`.env`. It fails, and the user must load the key (`source .env` or direnv).
An agent that works in a new worktree needs its own key, normally a scoped
grant, in `MURK_KEY` or `MURK_KEY_FILE`. Without one, every command that
needs a key fails.

This is a default, not a sandbox. An agent that runs as your OS user can
read `~/.config/murk/keys/` or your `.env` and set `MURK_KEY_FILE` to your
key. A process that you start from a shell that exports `MURK_KEY_FILE`, for
example through direnv, inherits it. murk cannot stop either. To contain an
agent, run it as another OS user, in a container, or in a sandbox that
cannot read the key store.

See [AI agents & MCP](/guides/ai-agents-mcp/) for how to give an agent a
scoped grant to use in its worktree.

## direnv in a worktree

If you use [direnv](/guides/direnv/), the `.envrc` that `murk env` writes
holds no secret material. It loads `.env` with `dotenv_if_exists`, then
calls `murk export`. So you can safely commit it, and then it arrives with
every checkout, as the vault does. The `.env` does not arrive, because git
ignores it. Without `.env`, direnv loads no key, and `murk export` fails with
"no key configured". So give the new worktree its `.env` as step 2 above
says. direnv also needs an explicit opt-in for each directory, so a new
worktree needs one command:

```bash
direnv allow
```

That is the safety model of direnv. It refuses to run an `.envrc` that you
have not told it to trust, and murk cannot skip that step for you. If you
prefer not to run it, `murk exec` needs no shell integration. It still needs
the key in your shell.

## Related

- [direnv integration](/guides/direnv/) for loading secrets on `cd`.
- [Environment variables](/concepts/env-vars/) documents how murk takes its
  key from `MURK_KEY` or `MURK_KEY_FILE`.
- [Threat model](/security/threat-model/) explains where the key file lives
  and what can reach it.
