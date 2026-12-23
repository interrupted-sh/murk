---
title: direnv integration
description: Load secrets automatically when you cd into a project.
sidebar:
  order: 7
---

[direnv](https://direnv.net/) loads and unloads environment variables
according to your current directory. murk supports direnv, so your secrets
load when you `cd` into a project. You need no manual `export` and no
wrapper script.

![Secrets loading automatically on cd via direnv](https://raw.githubusercontent.com/interrupted-sh/murk/demo/direnv.gif)

## Setting it up

```bash
murk env
direnv allow
```

`murk env` writes a `.envrc` with two lines:

```bash
dotenv_if_exists
eval "$(murk export --vault .murk)"
```

The first line loads `.env`, which holds the pointer to your key. The second
line runs `murk export`, which needs that key. `direnv allow` tells direnv
that it can run this `.envrc`. direnv needs this opt-in for each directory,
so that a repository you do not trust cannot set environment variables when
you `cd` into it.

If `.envrc` already has a `murk export` line, `murk env` changes nothing. If
that file does not load `.env` before that line, `murk env` prints a hint.
Only a `dotenv` or `dotenv_if_exists` line for `.env` counts. A comment or a
loader for another file, such as `dotenv .env.local`, does not. Add
`dotenv_if_exists` above the `murk export` line yourself. Without it, direnv
does not load the key, and `murk export` fails with "no key configured". If
`.envrc` exists but has no `murk export` line, `murk env` adds the lines to
the end. It adds `dotenv_if_exists` too, unless the file already loads `.env`.

After that, direnv exports every secret you can read when you enter the
project. That includes shared secrets, group secrets and your own `me`
overrides. direnv unsets them when you leave.

## Keeping up with vault changes

direnv reloads when `.envrc` changes, not when `.murk` changes. After
`git pull` or `murk rotate`, run `direnv reload`. To make direnv watch the
vault, add this line above the `eval` line in `.envrc`:

```bash
watch_file .murk
```

## The first load on a new machine

Before the first load on a machine, murk can stop with "not trusted on this
machine yet". Review the vault and run `murk trust` once, as described in
[working in teams](/guides/teams/#trusting-the-vault-on-a-new-machine). Then
run `direnv allow` as usual.

## Variable names murk will not export

murk does not export a variable that changes how programs, your shell or
murk itself run, such as `PATH`, `LD_PRELOAD`, `GIT_*`, `HTTPS_PROXY` and
`MURK_*`. Otherwise the `.envrc` would let the last writer of the vault
make that choice. So `murk export` stops and names the key. See [Variable
names a vault may not set](/concepts/env-vars/#variable-names-a-vault-may-not-set)
for the list and for `--allow-reserved`.

## Where the key lives

murk keeps your private key in `~/.config/murk/keys/`, outside the
repository, with restricted permissions. murk does not look there by itself.
It takes its key only from `MURK_KEY` or `MURK_KEY_FILE`. Under direnv, the
`dotenv_if_exists` line loads `.env`, and `.env` holds the `MURK_KEY_FILE`
pointer. So the repository holds nothing about the key. The `.envrc` only
loads the pointer and runs `murk export`.

`murk init` writes that `.env`. It holds a `MURK_KEY_FILE` line with the path
to your key file, never the key itself, so `source .env` works too in
shells that do not use direnv. That path is specific to your machine, so
keep `.env` in `.gitignore`. `murk doctor` warns when git does not ignore
`.env`.

:::caution
Never put `MURK_TRUSTED_SIGNERS` in `.env` or in any other file in the
repository. The variable decides which signers this machine trusts. The murk
CLI does not read `.env` itself. But `source .env`, a `dotenv` line in
`.envrc` (such as the `dotenv_if_exists` line that `murk env` writes), or an
app's dotenv loader puts the file's variables into the
environment that murk and the murk bindings read. Then whoever can change the
file chooses the signers.
:::

## Without direnv

If you prefer not to use direnv, `murk exec` gives the same result for a
single command, without secrets in your shell environment:

```bash
murk exec -- ./deploy.sh    # runs with all secrets in the environment
```

Without direnv, load the key pointer yourself first (`source .env`), because
`murk exec` needs your key too. Use this pattern also where no shell session
exists for direnv to hook into, such as CI (see [CI/CD](/guides/cicd/)). In
CI, set `MURK_KEY` from a CI secret.

## Related

- [Quick start](/quick-start/) covers `murk init`, getting authorized, and
  `murk env`.
- [Environment variables](/concepts/env-vars/) documents every variable murk
  reads and writes, including `MURK_KEY_FILE`, `MURK_VAULT`, and `MURK_KEY`.
- [Shared, group and private secrets](/guides/shared-vs-scoped/) covers how
  private values override what gets exported.
