---
title: Command behavior
description: What each murk command does beyond its help text, with links to the rules in SPEC.md.
sidebar:
  order: 1
---

This page states what each command does beyond its help text. The [CLI reference](/reference/cli/), generated from the CLI, lists every flag, default and exit-code convention. The rules for the vault format, signatures, trust, agent grants and merges are in [SPEC.md](https://github.com/interrupted-sh/murk/blob/main/SPEC.md), and this page links to them instead of repeating them. Environment variables, strict mode and the names a vault may not set are on [Environment variables](/concepts/env-vars/).

## `murk init`

Interactive setup. Prompts for a display name. Then:

1. Finds your key. If `MURK_KEY` or `MURK_KEY_FILE` is set, init uses that key (for a second vault in the same directory it may ask first; see [Several vaults in one directory](#several-vaults-in-one-directory)). With neither set, init runs the locate step under [Discovery](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#discovery): it checks whether a key is already stored at `~/.config/murk/keys/<vault-hash>` for this checkout or for the same vault in a sibling worktree, and whether another vault in the same directory has a stored key (see [Several vaults in one directory](#several-vaults-in-one-directory)). Either stops init, which does not read the stored key. Only when none is stored does init generate an age keypair via BIP39 (a 24-word mnemonic encodes the key directly) and write the secret key to `~/.config/murk/keys/<vault-hash>` with mode 0600. The key file is created exclusively, so init never overwrites one.
2. For a newly generated key, prints the BIP39 24-word recovery phrase to stderr. A reused key prints none (use `murk recover`).
3. Writes `export MURK_KEY_FILE='<path>'` to `.env` (creates it if missing). It never writes an inline `MURK_KEY`, and in strict or agent mode it never writes `.env` at all and prints no key-store path (not even the `MURK_KEY_FILE` it uses). If `.env` already has a `MURK_KEY` or `MURK_KEY_FILE` line, a reused key leaves that line as it is. If init must generate a new key, it asks before replacing that line and aborts unless you answer yes. A key made with `--separate-key` never replaces a key line: with one in `.env`, init leaves `.env` as it is and prints the line that loads the new key.
4. Creates the `.murk` vault with your pubkey as the first recipient, a fresh `vault_id` and `generation` 1, signed by your key when that key can sign, and records it in the local trust pin with the creator as its trusted signer.

To use a non-default vault name, add `export MURK_VAULT=prod.murk` to `.env` or your shell yourself. `murk init` does not write it.

If the vault already exists, init does not change it. It finds the key the same way and writes `.env` by the same rules. Then it reports whether the key is a recipient:

- A recipient is told to run `murk trust` once per machine if this machine has no trust pin for the vault yet.
- A key that is not a recipient prints its public key and, for an age or ssh-ed25519 key, its signing-key fingerprint, to send to someone who can authorize it.

init never replaces a stored key file. To get a new identity, move the key file away first. With no key set and a key stored for this vault (here or in a sibling worktree), init does not read that key and does not generate a new one. It exits with status 1 and the error `your key for this vault is stored, but it is not loaded`. In a plain shell, init first writes the `.env` reference if `.env` has no key line. Otherwise it says `.env already has a key line; check that it names this key`. It also prints `export MURK_KEY_FILE='<path>'` and tells you to load the key with `source .env`, direnv or that export line. In strict or agent mode, init prints no path and no export line and writes nothing. It fails with `a key for this vault is stored on this machine, but it is not loaded` and says the user must load it (`source .env` or direnv). A key path that murk cannot stat stops init the same way, because it may hold a key.

### Several vaults in one directory

A repository can hold one vault for each environment (`.murk`, `staging.murk`, `prod.murk`). init checks whether the other vaults in its directory have a stored key: a regular file (not a symlink) of that name in this checkout, or at the same relative directory of a sibling worktree, whose key path the locate step finds. It reads no vault file and no key.

When a key is loaded (`MURK_KEY` or `MURK_KEY_FILE`, for example the first vault's `.env` pointer), the new vault has no stored key and another vault here has one:

- On a terminal, with no flag, init asks once: use the loaded key (the default answer) or make a separate key. Any other answer, or end of input, aborts and writes nothing. init does not read the other vault's key, so the question does not say whether the loaded key is that key.
- Without a terminal and without a flag, init exits 1, writes nothing, and names `--reuse-key` and `--separate-key`.
- `--reuse-key` uses the loaded key without asking. No copy is stored.
- `--separate-key` generates a new key without asking.

With no other vault here that has a stored key, init uses the loaded key without asking, unless `--separate-key` asks for a new key.

`--separate-key` makes a new key whenever the new vault has no stored key: with or without a loaded key, and whether or not another vault here has one. When the new vault already has a stored key (here or in a sibling worktree), or murk cannot check whether it has one, init uses the loaded key instead, and says so: it never makes a second identity for a vault.

With no key loaded, init stops when another vault here has a stored key. It names that vault, says how to load its key (`source .env` or direnv), and names `--separate-key`. `--reuse-key` stops the same way, and it never generates a key instead. `--separate-key` generates a new key.

In strict or agent mode, init never asks. With a key loaded, no flag and `--reuse-key` use that key, and `--separate-key` generates a new key by the rules above. With no key loaded it refuses as above, and `--separate-key` still generates a new key. In both modes no message names a path in the key store, error messages included.

A separate key never replaces a key line in `.env`. When `.env` names another key (the first vault's), it stays as it is, and murk uses the separate key only when `MURK_KEY_FILE` names it: outside strict mode, init prints the line that loads it. When `.env` has no key line, init writes the pointer to the new key there, as a first init does (not in strict or agent mode).

The recipients, trust pin, grants and policy of each vault stay separate.

## `murk recover`

Prints the recovery phrase for the key in `MURK_KEY` or `MURK_KEY_FILE`. It needs one of them, like every key command. An SSH key or a plugin identity makes the command exit 1 without printing a recovery phrase.

## `murk restore`

Derives the secret key from a BIP39 recovery phrase and prints it to stdout. It saves nothing. Prompts for the phrase interactively (hidden input) or reads from stdin when piped. When the vault (`--vault`, default `.murk`) is readable and the restored key is not one of its recipients, murk warns that the phrase may be wrong. The warning never fails the restore.

## `murk add`

Piped input is the whole of stdin with one trailing newline removed, so a multi-line value such as a PEM key arrives intact (`cat key.pem | murk add TLS_KEY`).

`--group` selects who can read it:

- `everyone`: the shared/murk layer.
- `me`: only your key (the private/mote layer).
- a named group: encrypted to that group's members. You must be a member.

Assigning a secret to a named group makes that group its sole base tier, so any existing shared value is dropped. When an explicit `--group` moves an existing key to a different tier, murk reports the move. `--scoped` is a deprecated alias for `--group me`.

Without `--group`, an existing key keeps its tier, so an update never widens who can read it:

- A shared value stays shared.
- A group value stays in its group (encrypted to the group's current members).
- A key that has only your `me` override gets a new override value.

Only a new key defaults to `everyone`. A key whose only values are other recipients' `me` overrides is refused until you choose a tier with `--group`. If a group you are not a member of holds the key, murk refuses the write (only `--group me` can add your own override). A member of that group must update it.

`--desc` and `--example` set the key's description and example in the schema. On an existing key, each replaces the current value only when given. `--tag` adds a tag (repeatable) and keeps the existing ones. `murk describe` replaces them instead.

Key names are validated as shell identifiers. Invalid names are rejected. A name that `export`/`exec` treat as reserved (see [`murk export`](#murk-export)) is accepted with a warning.

## `murk generate`

Generates a cryptographically random value and stores it, output as URL-safe base64 (no padding) unless you pass `--hex`. `--group`, `--desc`, `--example` and `--tag` work as for `murk add`. Uses the same RNG as key generation.

## `murk rotate`

Replaces a secret value (`KEY`, or every secret with `--all`). Use after revoking a recipient to ensure they can no longer use the old value.

Rotation keeps each value in its tier and never widens who can read it:

- A shared value stays shared.
- A group value stays in its group (encrypted to the group's current members).
- A key held only as your personal override stays your override.

A personal override on top of a shared or group value is left unchanged. You cannot rotate a key held by a group you are not a member of: `rotate KEY` refuses it, and `--all` skips it with a warning. The same goes for a key that holds only other recipients' overrides. Other recipients' overrides are never touched.

`murk rotate --all` rotates every secret in the vault, prompting for each in sequence. `--generate` is not allowed with `--all`, because external credentials (database passwords, API keys from third-party services) require manual rotation at the source.

A prompt can wait for minutes, and a `git pull` or checkout meanwhile does not take murk's lock. If the vault file changed on disk between the load and the save, `rotate` saves nothing and exits 1, as `murk edit` does. The message is:

```
<vault> changed on disk while murk waited for the new values — nothing saved
```

Re-run `rotate` on the current vault. `circle revoke` and `agent revoke` refuse the same way.

Piped stdin works the same way when the batch takes one value (e.g. `murk rotate KEY`): all of stdin is the value. A batch of several values reads one value per line, matched to keys by position, so values cannot span lines. Input with more lines than values is refused before anything is written. If anything would be skipped, or a key would take more than one value, the batch is refused before any value is read, since later values would land on the wrong keys.

`--values-from FILE` (`-` for stdin) matches values by name instead. It reads the file with the same `.env` parsing as `murk import`: `KEY=value` lines, with an optional `export` prefix and single- or double-quoted values that may span lines. These abort with nothing rotated:

- an unclosed quote or other parse error,
- a file that names a key more than once, and
- a file with any line that is not blank, a comment or a `KEY=value` entry (an invalid or `MURK_*` name, or a line without `=`, such as the body of an unquoted multi-line value).

murk reports the lines of that last kind, and unquoted values containing ` #`, by line number, never by value. Every key the file names must be one this command can rotate, with exactly one value to replace. Otherwise the whole batch is refused before anything is written, naming the keys. Keys the file does not name are left unrotated and reported.

`--values-from` cannot be combined with `--generate`. A values file that is a symlink is refused, and one readable by others gets a warning. `--values-from -` keeps the new values off disk.

### `murk rotate --list`

Reports the keys that need rotating: the same overdue/expiry/post-revoke signals `doctor` evaluates, scoped to rotation. Human output exits 1 when anything needs rotating (usable as a script gate). For a verified listing, `--list --json` exits 0 even when keys need rotation. A failed load exits non-zero, and an unverified listing exits 1 in strict or agent mode (see [Header reads](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#header-reads)).

The result is verified whenever a key can verify it. [Header reads](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#header-reads) in SPEC.md states what happens with and without a key, and under `MURK_STRICT`.

`--json` prints an object, `{"verified": bool, "issues": [...]}`. `issues` is the `reason`-tagged array (`overdue`, `no_baseline`, `expired`, `expiring_soon`, `revoke_pending`). When a group is orphaned (see [`murk circle revoke`](#murk-circle-revoke)), the object also has `orphaned`, with one `{"group": NAME, "keys": [...]}` entry for each orphaned group. Group membership is encrypted, so murk finds orphaned groups only when a key verified the vault. For a vault moved from 3.x, the object also has `owed_by` while a listed key is still owed by a member: an object from the key's name to the names of the members whose personal override of it is still the one the move carried (by recipient when no key opens the vault), as the text output lists them. It is absent when no listed key has such a member. `verified` is `true` when a key verified the vault and `false` otherwise. Before 0.14 the array was printed alone ([B12](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#b12-rotate---list---json-before-014) in SPEC.md).

## `murk rm`

Removes a key from the vault (shared value, schema entry, and all private entries). No confirmation prompt: git is your safety net. Refused when the key has a value in a group you are not a member of, or holds only other recipients' personal overrides. Those values would stay in the vault, so only their owners can remove them. The exception is a value in an orphaned group: no recipient can read it, so any recipient can remove it. `--group GROUP` removes only the key's value in GROUP, which must be orphaned, and leaves every other value, including other recipients' personal overrides.

## `murk get`

Prints a single decrypted value to stdout. Scoped values take priority over shared values. Exits with code 1 if key not found. On a terminal, control and invisible characters in the value are escaped, except tabs and newlines. Piped output is the exact bytes of the value followed by one newline.

## `murk edit`

Opens secrets in `$EDITOR`. With KEY, edits a single value. Without KEY, edits all secrets as `KEY=VALUE` lines. With `--scoped`, edits private overrides (motes) instead of shared values. With `--group NAME`, edits the values for that named group (you must be a member). An edited value stays in the tier you edited it in. If a group you are not a member of also holds the key, murk refuses to change its shared or group value, as `murk add` does. A new line for a key that is in a different tier is written as `murk add` writes it: without a tier flag, the key keeps its tier. With a tier flag, the key moves to that tier.

murk writes the plaintext buffer to a temp file (mode 0600 on Unix). It uses `XDG_RUNTIME_DIR` when that is a directory, then `/dev/shm` when it is RAM-backed, then the system temp directory. If that directory is not RAM-backed, murk warns that the wipe is best effort.

murk runs the editor (`EDITOR`, then `VISUAL`, then `vi`). The editor does not receive `MURK_KEY` or `MURK_KEY_FILE`. On Unix, murk runs it through `sh`, as git does, so the value can carry arguments such as `code --wait`, and the editor runs in its own process group. On Unix, after the editor exits, murk stops any process left in that group (SIGTERM, then SIGKILL after two seconds). Then murk overwrites the file with zeros and deletes it. The wipe also runs when murk returns an error or unwinds a panic, including editor failure and signals murk catches. SIGKILL, an abort or a power loss skip it. For a single key, an empty value or a non-zero editor exit aborts without saving. In bulk mode a non-zero exit aborts.

The buffer uses `.env` quoting. The bulk buffer has one `KEY=VALUE` line per secret. murk writes a value bare when that is safe, and otherwise in double quotes on one line, with newlines, control characters, invisible characters and whitespace other than a space escaped. Double-quoted values decode `\\`, `\"`, `\n`, `\r`, `\t` and `\u{HEX}`, and single-quoted values are literal.

The single-key buffer has a header that ends with the line `# ---- the value starts below this line ----`. Everything after that line is the value, `#` lines included. The value may be quoted, or pasted as is (trimmed, and it may span lines). `""` sets an empty value.

murk refuses to save a buffer it cannot read (a line without `=`, an invalid or duplicate key, or an unclosed quote), and the error names only the line number. It also refuses to save if the vault file changed on disk while the editor was open.

The wipe is best effort. It cannot undo a write to a journaled or copy-on-write disk, and editors may leave swap files. With `MURK_STRICT` set, `edit` aborts before it starts the editor unless the scratch file is on a RAM-backed filesystem (tmpfs or ramfs). Without `MURK_STRICT`, murk uses the best-effort wipe on any filesystem. A default macOS setup has no RAM-backed temp directory, so strict `edit` fails there. To avoid the editor altogether, pipe values into `add` or `rotate`, or load them from a file with `import`.

## `murk ls`

Lists key names, one per line. Without a key the list is unchecked, and the command says so on stderr (see [Header reads](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#header-reads)).

## `murk export`

Prints all secrets as `export KEY=VALUE` statements to stdout. Scoped values override shared values for the current identity. Errors go to stderr. Both the shell and `--json` forms skip keys that are not valid shell identifiers.

**Reserved names.** A key named like a variable that changes how a program, its loader, its shell, git or murk runs is refused, and the whole export fails before anything is printed. `--allow-reserved` lifts the refusal. murk compares names case-insensitively. Whoever can write the vault must not get to run code in the shell that evaluates it, redirect its traffic or the tools it runs, or switch off murk's own settings there. The full list, and the names that are not reserved, are in [Variable names a vault may not set](/concepts/env-vars/#variable-names-a-vault-may-not-set). `exec`, `agent exec` and the MCP `murk_exec` tool apply the same list. `murk_exec` has no override.

When `MURK_STRICT` is set, `export` refuses to run if stdout is a regular file (e.g. `murk export > .env`), since that persists plaintext secrets to disk. Piping to a process (the direnv flow) and printing to a terminal are still allowed. `get` and `diff --show-values` are guarded the same way. This is a guardrail against accidental redirects, not an airtight control: an explicit `murk export | tee .env` still writes the file.

Primary usage via direnv. `dotenv_if_exists` loads `.env`, which carries the `MURK_KEY_FILE` reference. murk takes its key only from the environment (see [Discovery](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#discovery)):

```bash
# .envrc
dotenv_if_exists
eval "$(murk export)"
```

## `murk env`

Writes a `.envrc` for direnv integration in two lines: `dotenv_if_exists`, then `eval "$(murk export --vault .murk)"`. direnv loads `.env` first, which carries the `MURK_KEY_FILE` reference, and then `murk export` runs. Creates the file if missing. If the `.envrc` already has a `murk export` line, `murk env` changes nothing. If that `.envrc` does not load `.env` before that line, `murk env` prints a hint to add `dotenv_if_exists` above the murk export line. Only a non-comment `dotenv` or `dotenv_if_exists` line with no argument or `.env` counts. If the `.envrc` has no `murk export` line, `murk env` appends both lines, or only the export line when the file already loads `.env`.

## `murk import`

Imports secrets from a `.env` file. Each entry is `KEY=VALUE`, optionally prefixed with `export `. Bare values are taken literally and trimmed. Double-quoted values decode `\\`, `\"`, `\n`, `\r`, `\t` and `\u{HEX}`, single-quoted values are literal, and both may span lines. A bare value that contains ` #` keeps the `#` as part of the value, and murk prints a notice for that line. An unclosed quote aborts the import with nothing imported.

murk skips every `MURK_*` name, lines without `=` and invalid key names, with a notice that gives the line number and never the value. If a key appears twice, murk keeps the later value and prints `line N: KEY is already set on line M; the later value is kept`, again without the value. If keys already exist, murk refuses the import unless you give `--force`.

`--example` replaces an existing example. `--group` assigns all imported secrets to a tier, as for `murk add`. If murk refuses any key (for example, a key that a group you are not a member of holds), it imports nothing.

## `murk describe`

Sets metadata for a key in the plaintext schema. Does not touch encrypted values. Refused for a key held by a group you are not a member of, since its tags and policy belong to that group's members.

`--rotate-every` takes a day count (`90` or `90d`) and `--expires` takes a date (`2026-09-01`) or RFC 3339 timestamp. Pass `never` to either to clear it. Both are sticky: a later `describe` that omits the flag leaves the existing value untouched. `doctor` reports keys that are overdue for rotation or past/near their expiry.

## `murk info`

Prints the public schema. Works without `MURK_KEY`. With a valid key, also shows recipient names and count.

Each key's row shows any rotation interval and expiry as a trailing `rotate 90d  expires 2026-09-01` segment (public, shown without a key). `--json` includes `rotation_interval_days` and `expires_at` per entry. `murk doctor` evaluates these against the clock, and `info` just shows the policy. Without a key none of it is integrity-checked, and `info` says so on stderr (see [Header reads](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#header-reads)).

## `murk skeleton`

Exports a schema-only copy of the vault: key names, descriptions, examples, and tags, with no secrets and no recipients. `-o` refuses a path that already exists, a file or a symlink.

## `murk exec`

Runs a command with decrypted secrets injected as environment variables. Scoped values override shared values. Reserved names (see [`murk export`](#murk-export)) are refused unless `--allow-reserved` is passed. On Unix, murk replaces itself with the command via `exec`.

## `murk agent plan`

Emits schema-only context safe to paste into an AI agent prompt: key names, descriptions, examples, and tags. No decryption and no `MURK_KEY` required. The output contains no secret values, recipient pubkeys, vault name, or meta blob. `-o` refuses a path that already exists, a file or a symlink. Without a key the schema is unchecked and the command says so on stderr (see [Header reads](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#header-reads)).

## `murk agent exec`

`murk exec` with strict agent-safe defaults: clears the inherited environment, strips `MURK_KEY` so the child process cannot read the vault, and requires explicit `--only` keys (repeatable). Agent mode fails closed: there is no inject-everything path.

The key must be an agent grant key, handed over through `MURK_KEY` or `MURK_KEY_FILE`. murk uses no other key. Any other key that is a full recipient of the vault, including your own key set through `MURK_KEY` or `MURK_KEY_FILE`, is refused once the vault is open and before any secret is resolved. `--allow-operator-key` lifts that refusal. It prints a warning on every run that decrypts with a non-grant key. A grant key never triggers it.

The child runs supervised, not `exec`-ed: its stdout and stderr are pipes, and every injected value of 4 bytes or more is replaced with `***NAME***` (the secret's name) before it is written out. murk forwards SIGINT, SIGTERM, SIGHUP and SIGQUIT sent to it by another process, and exits with the child's code or re-raises its terminating signal. Reserved names (see [`murk export`](#murk-export)) are refused unless `--allow-reserved` is passed. See [AI agents & MCP](/guides/ai-agents-mcp/).

## `murk agent grant`

Mints a fresh ephemeral age identity and gives it read access to exactly the `--only` keys (repeatable, required), never the operator's own key. The agent becomes a vault recipient. It gets a private (per-recipient) ciphertext of each `--only` key's shared value and its own record in `agents`. It is excluded from the `everyone` layer and is not a recipient of the meta. murk records grant metadata (scope, TTL, issuer) in the encrypted meta. See [Agent grants](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#agent-grants) in SPEC.md.

`--renew` revokes the existing key and mints the replacement in one vault write. `--ttl` takes a positive number with a unit of `s`, `m`, `h` or `d`, such as `30m`, `2h` or `7d`, at most `365d`. A longer TTL is refused. Reads fail closed after expiry, though the enforcement is binary-level, not cryptographic (see the [threat model](/security/threat-model/)).

The agent key is written to murk's own slot for the grant, `~/.config/murk/agent-keys/<vault-hash>-NAME` (or `--out PATH`, or `--out -` to stream it to stdout). It is always owner-only (`0600`). murk writes it to a temporary file beside the destination and renames it into place only after the vault is saved, so a failed save leaves an existing key file untouched. `--out PATH` refuses a file that already exists (it may be the operator's own key) unless `--force` is passed, and it refuses before the vault changes. The default path is replaced on renewal. The key file is headed by `# murk-trusted-signer:` lines (see [The key file and its anchor](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#the-key-file-and-its-anchor)).

Run the agent with `MURK_KEY_FILE` pointing at that key and `MURK_AGENT=1`. murk takes its key only from the environment, so a process that has no key variable set has no key, unless it loads the `.env` pointer (`source .env`) or runs `murk init` in a plain shell. The boundary is OS isolation: a separate OS user, a container or a sandbox that cannot read `~/.config/murk/keys` or `.env`. Run [`murk agent check`](#murk-agent-check) in the agent's environment to see whether the operator key is reachable from there.

## `murk agent init`

One-step onboarding. With `--allow-tag`, it first sets the agent allow-list, as `murk policy set` does. Then it mints a grant as `murk agent grant` does, with the same `--name`, `--only`, `--ttl`, `--out` and `--force` rules. When it writes a key file, it prints the command to run the agent with that key and a note to run the agent as an identity that cannot read `~/.config/murk`.

## `murk agent ls`

Lists active grants: name, truncated pubkey, scope, and TTL status (time remaining, or how long expired). Works offline. `--json` outputs structured data including an `expired` flag.

## `murk agent check`

Reports which credentials this process can reach, so an isolation recipe (a container, a CI step or a separate user) can fail when the operator key is in reach. It is read-only: it creates and changes nothing on disk. It only stats and lists, so it never opens a stored key file. It never prints key material, and it names no path in the key store. When `MURK_KEY_FILE` points into the key store, the key line reads `MURK_KEY_FILE (a path inside ~/.config/murk/keys)` instead of the path, and murk does not open that file: the identity line reads `unknown: not read: MURK_KEY_FILE points into the key store`. The containment check resolves symlinks in the deepest part of the path that exists, so a file that does not exist yet under a symlinked HOME still counts. A key file outside the key store is read to tell a grant from a full recipient. When the check cannot run (no HOME, or a working directory that no longer exists), the stored-key line says `not checked:` and the cause, and the command exits 1. It prints:

- each key that `MURK_KEY` and `MURK_KEY_FILE` name (both, when both are set, though every other command refuses that),
- whether each is an agent grant (by name) or a full recipient,
- whether a retiring key is named (`MURK_RETIRING_KEY_FILE` or `--retiring-key`), by the variable or flag, never by its path; the file is not opened,
- whether a candidate key path for this vault exists in this HOME's `~/.config/murk/keys`, found by the locate step under [Discovery](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#discovery) (`a candidate key path exists; its contents were not inspected`, `no candidate key path for this vault exists`, or `could not determine whether a candidate key path exists`). It only stats the path, so it cannot tell a key file from a FIFO, a dangling symlink or a directory, and treats any of them as a possible key,
- whether that directory exists or can be listed, and how many files it holds,
- whether `MURK_AGENT` and strict mode are on, and
- whether `MURK_KEY_FILE` points into `~/.config/murk/keys`.

It exits 1 with `the operator key is reachable by this OS user; a grant is not isolation here` when it finds a candidate key path for this vault, when the key directory holds files, when a key that `MURK_KEY` or `MURK_KEY_FILE` names is a full recipient, when `MURK_KEY_FILE` points into the key store, or when a retiring key is named: it is the operator's legacy key, which opens the vault's 3.x revisions, and a missing or unreadable file counts the same. It exits 1 with `murk could not check the key store, so it cannot confirm the operator key is out of reach` when it cannot read the key store (`exists but cannot be read`) or cannot determine whether a candidate key path exists (`could not determine whether a candidate key path exists`), or when `HOME` is unset or empty. It exits 1 with `murk could not confirm that the configured key is a grant` when it cannot tell what a named key is: also when a key variable is set but is not valid text, which it never takes for unset or shows, and when the key file is not a regular file, such as a FIFO, which it opens without waiting for a writer. It exits 0 when it finds no operator key, either with the note `checked only $HOME/.config/murk/keys and the configured key; isolation is not verified` after a configured grant, or with `no key configured, and no operator key found in this HOME's key store`.

A pass is not proof of isolation. The command checks only those locations. A key copied elsewhere, or another HOME the same user can read, is not found.

## `murk agent revoke`

Removes the grant and its ephemeral recipient (clearing the agent's private ciphertexts).

The save also writes a revocation id for the grant key into the vault's encrypted record of revoked grants. Every machine on this release that accepts that vault refuses the key afterwards: as a recipient, as a grant record and in `circle authorize`. Expiry pruning and `agent grant --renew` (for the old key) do the same. Only `murk trust --re-add KEY` re-admits it (see [`murk trust`](#murk-trust)). Rule 10 under [Trust](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#rules) in SPEC.md has the details.

The handed-off key can still decrypt old `.murk` versions from git history. So murk marks every key it could read as owing a rotation (`revoked_at`), as `circle revoke` does. Those keys are its scope, any key holding a private copy for it, and keys in groups it belonged to. A key is marked if it still has a shared value or a value in one of those groups. `agent grant --renew` marks the previous key's keys the same way.

Rotation is the real close. `--rotate` (or the interactive prompt) re-prompts for a new value for each of those keys, in its own tier. The revoke and the rotated values are written together in one save. So a refused, short, or aborted batch writes nothing, and the grant is not revoked either. The error says how to revoke now and rotate afterwards. Nothing is saved either if the vault file changed on disk while murk waited for the values (see [`murk rotate`](#murk-rotate)). `--values-from FILE` supplies the values by name, as for `murk rotate`.

## `murk agent connect`

Adds a `murk mcp` server entry to an AI client's MCP config and mints a grant for it. Without `CLIENT`, connect configures every client that already has a config file or marker directory (such as `.cursor/`) next to the vault, and fails when it finds none. `--allow-tag` sets the allow-list before the grant is minted. `--allow-exec` writes `--allow-exec` into the server entry, which enables `murk_exec`. A non-default vault is passed to the server with `--vault`.

A second connect with the same `--name` reuses the grant when `--only` names the same keys, and refuses when the scope differs. It also refuses when the grant exists but its key file is gone. connect renders every config before it changes anything, so a config it cannot parse or that is a symlink fails before a grant is minted. If a write fails after that, connect restores the configs it already wrote and revokes the grant it minted in this run. A grant key cannot run connect. See [AI agents & MCP](/guides/ai-agents-mcp/) for each client's config path.

## `murk agent disconnect`

Removes murk's server entry from an AI client's MCP config. Without `CLIENT`, it removes the entry from every client config it knows. With `--rotate` it runs `murk agent revoke NAME --rotate` for the grant named by `--name`. With `--rotate`, a grant key is refused before any config changes. Exits 1 if any config could not be changed.

## `murk mcp`

Runs an in-process MCP (Model Context Protocol) stdio server so AI-agent harnesses can read murk secrets on the capability-not-credential model. It calls the murk-cli library directly, with no subprocess and no Node. It fails closed unless the loaded identity is a scoped agent grant with `MURK_AGENT=1`. It refuses to start with a plain recipient's key or no grant. stdout is the JSON-RPC channel (never written to otherwise). All logs go to stderr.

Before every tool call the server hashes the vault file (BLAKE3). When the bytes changed, it first verifies their signature against the signers in the grant's key file (and `MURK_TRUSTED_SIGNERS`). The server keeps a floor: the highest `generation` it has seen with a valid signature, and that vault's signature (signer canonicalised), even when the grant could not load that vault (a revoke). It refuses a vault with another `vault_id`, a lower `generation`, or the floor's `generation` with another signature (a fork). Otherwise it loads those bytes again through the full load path with the grant key it started with, and uses the new state only if that load passes. Any failure fails the call, and until a load passes the cached state is not served again, even for the bytes it came from. A revoke, a policy change or a tampered file therefore applies to the next call, and an older or forked copy written back after a call has seen the newer vault is refused. Every call also re-checks the grant's expiry, so an expired grant fails every tool, `murk_plan` included.

The floor is held in memory and starts from the vault the server opens. A copy written back before any call saw the newer vault is accepted, as a grant load accepts it, so anyone who can write the vault file can keep a running server from seeing a revoke. Restart the server after a revoke to be sure, since a server that starts on the revoked vault refuses to run. The floor also refuses a vault moved back on purpose (a branch switch, a checkout of an older commit) until the server restarts, and the refusal says so.

Tools, all bounded to the grant:

- `murk_plan`: the schema (key names, descriptions, examples, tags) of the secrets this grant may read, as JSON, with an optional `tags` filter. No values, and no keys outside the grant's scope or the agent policy.
- `murk_get { key }`: one secret value, if the grant may read it. A forbidden or out-of-scope key returns an error result, never the value.
- `murk_exec { only, command }`: opt-in via `--allow-exec` (off by default). Runs a command with the named secrets injected into its environment (no shell), returning captured stdout/stderr and the exit code. Every key must be in scope and policy-allowed, and output and runtime are bounded. `only` scopes the injected secrets, not the command, so it is not a sandbox.

See [AI agents & MCP](/guides/ai-agents-mcp/) for setup (`murk agent init`) and a verify snippet.

## `murk policy show`

Prints the agent access policy. Works without a key, because the policy is in the plaintext header. Without a key it is unchecked, and the command says so on stderr (see [Header reads](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#header-reads)). Shows the allowed tags, or notes that agent mode is unrestricted (no policy) or locked out (empty allow-list).

## `murk policy set`

Sets the agent allow-list. Default-deny once set (see [Policy](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#policy) in SPEC.md). Writes the policy into the header. In a 3.x vault the MAC and the signature cover it; a 4.0 vault has no MAC, and its signature covers it. On a 4.0 vault, the new list refuses a forbidden key when it is read, and the copies stored in a grant stay. In a 3.x vault, in the same save, each grant loses the keys the new list does not allow, with its copies, and murk prints which grant lost which key (a key that still holds a shared or group value), which keys now owe a rotation, and, for a grant that lost a key of its own scope that still holds a shared value, the command that gives the grant those keys back once the policy allows them, naming the vault. That command writes the new key to the default place unless you add `--out`.

## `murk circle`

Lists all recipients. With `MURK_KEY`, shows display names from the encrypted meta and marks the current user with `◆`. `--json` prints an array of objects with `pubkey`, `name` and `is_self`. It keeps the stored spelling of each name.

## `murk circle authorize`

Adds a new recipient. Re-encrypts all shared secrets to include the new public key. Accepts `age1...`, `ssh-ed25519 ...`, `ssh:PATH` (the first non-empty line of an SSH public key file), `ssh:` (`~/.ssh/id_ed25519.pub`) or `github:username`. With `--group`, also adds the new recipient(s) to that group in the same step (you must be a member of the group). murk refuses `ssh-rsa` recipients, however the key is spaced or commented, unless you pass `--allow-ssh-rsa`, because ed25519 keys are smaller and RSA support is a larger attack surface. For `github:username`, it skips RSA keys with a warning and refuses only when every key is RSA. When a GitHub user's keys differ from the pinned set (see `github_pins` under [Meta](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#meta)), authorize stops unless you pass `--force`.

## `murk circle revoke`

Removes a recipient by pubkey, display name or `github:username`. Re-encrypts all shared secrets without their key. Removes their private entries. murk refuses to revoke your own key, whether you name it directly or through your display name, before it prompts or writes anything. Another recipient has to revoke you. In a 3.x vault, a GitHub name ignores case. murk removes and lists every key with that name. When more than one key matches, murk lists the keys before asking for confirmation. Without a terminal it refuses unless you pass `--force`.

A group whose values no current recipient can read is orphaned. Its values stay readable only by revoked keys, and no recipient can rotate them. murk refuses a revoke that orphans a group, names the group and its keys, and writes nothing. To keep the values, ask a member of the group to add another member first. To revoke anyway, pass `--allow-orphan`. murk then names the orphaned group and its keys. `murk rotate --list` and `murk doctor` continue to list them. Any recipient can clear an orphaned group: run `murk rm KEY --group GROUP` for each of its keys, then `murk group rm GROUP`.

Revoking a recipient also revokes the agent grants whose key files trust it. [Revoking a recipient revokes the grants that trust it](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#revoking-a-recipient-revokes-the-grants-that-trust-it) in SPEC.md lists which grants, what murk deletes, and what it prints.

When this machine saves the revoke, it records the removal in its trust pin. Every other machine records it when it accepts the vault. From then on, that machine refuses a vault that lists the revoked key, at any counter, wherever the removal applies. Only this machine's own `circle authorize` of the key, or `murk trust --re-add KEY` after review, brings the key back there (see [`murk trust`](#murk-trust)).

Lists the secrets the revoked recipient had access to.

With `--rotate`, murk prompts for a new value for each value they could read, in the same session, and re-encrypts it in its own tier. The shared value stays shared. A value in a group they belonged to stays in that group, encrypted to its remaining members. Values they could not read (other groups, your personal overrides) are not prompted for.

A group value the revoked recipient could read but you cannot (you are not in that group) cannot be re-encrypted by you. Its current ciphertext still opens with their key until a member of that group rotates it. The revoke says so, and the key keeps its pending-rotation marker. A key they reached only through their own personal override is not marked, since nothing of it is left to rotate.

The revoke and the rotated values are written together in one save. So input that is refused, runs short, or is aborted writes nothing, and the recipient is not revoked either. The error says how to revoke now (`murk circle revoke RECIPIENT` without `--rotate`) and rotate afterwards (`murk rotate --all --values-from FILE`). Nothing is saved either if the vault file changed on disk while murk waited for input (see [`murk rotate`](#murk-rotate)). Piped values and `--values-from FILE` follow the rules of `murk rotate`. Keys `--values-from` does not name stay marked, and `murk rotate --list` keeps listing them.

Without the flag on an interactive terminal, murk offers to rotate. Otherwise it prints a hint. The recipient can still decrypt previous versions from git history, so rotation is the only way to close the exposure.

## `murk group create`

Creates a new named recipient group, seeded with you as its first member so you can always read and re-encrypt it. Reserved names (`everyone`, `me`, `all`, `self`, `mine`, `shared`) are rejected.

## `murk group ls`

Lists groups and their members, resolved to display names. The current user is marked with `*`. Requires `MURK_KEY` to decrypt membership. An agent grant cannot open the meta, so it lists no groups and warns on stderr that a grant cannot read group membership.

## `murk group add`

Adds a recipient (by pubkey or display name) to a group. You must already be a member. The group's secrets are re-encrypted to include the new member on save.

## `murk group rm`

With `--member`, removes a recipient from the group and re-encrypts its secrets so the removed member loses access to current values. Git history stays readable, so each of the group's secrets is marked as owing a rotation (`revoked_at`) and listed. `murk rotate --list` and `doctor` flag them until they are rotated. Without `--member`, deletes the group entirely. The delete is refused if any secret is still assigned to the group. You must be a member to modify a group, or to delete one that has members.

## `murk verify`

Verifies vault integrity (the MAC and the signature of a 3.x vault, the signature of a 4.0 vault, which has no MAC), reports whether this machine trusts the signer and why not (the same reasons a load refuses with), for a 3.x vault checks who signed the last git commit that touched the vault, and runs safety checks without exporting secrets. Exits 1 on any finding.

**Expected vault.** When verify does not refuse the vault and the vault has a vault id, it prints `ok expected vault  the value for MURK_EXPECTED_VAULT is:` on stderr and `<vault id>:<generation>` on stdout. The generation is the vault's current save counter. Store that line as the CI variable `MURK_EXPECTED_VAULT` (see [CI/CD](/guides/cicd/#name-the-expected-vault-and-a-minimum-counter)). `murk verify 2>/dev/null` prints only the value.

**Shared vault ids.** verify and `murk doctor` report, under `identity`, another vault file in the checkout that has the same vault id, and say whether this machine refuses this path or the other one (see `--shares-identity-with` under [`murk trust`](#murk-trust)).

**Removal records.** verify reads this machine's trust pin, so it also copies the pin's removal records into the pin's sidecar file, which murk 0.15.2 and earlier do not write. After you upgrade, run `murk verify` once in each checkout before an older murk component runs again (see the [threat model](/security/threat-model/#vault-signatures), limit 10).

**Commit check.** Only when the vault has git history. A signed commit proves nothing about who the signer is: git vouches for any key it is told about, an attacker's throwaway key included.

So verify reports the commit as ok only when git verified the signature and the signing key is a trusted signer of this vault. The key must be an ssh-ed25519 key in the set the Trust rules used (`MURK_TRUSTED_SIGNERS` and a grant key file's anchor when either is given, otherwise the pin's trusted set, and grant keys never count), matched by its `ssh-keygen -l` fingerprint. Only an ssh-ed25519 key can match, because it is the only key type that both signs git commits and is a murk signer. The line then reads `ok commit  last .murk commit signed by <name> with key <fingerprint>, a trusted signer of this vault`. Every other outcome is a finding, and exits 1:

- **Signed by another key**: a gpg key, or an ssh key that is not a trusted signer. The message is `signed by key <id>, which is not a trusted signer of this vault`, naming the recipient when the key is one. The vault's own recipients are not trusted by being listed. Trust comes from the pin or the environment.
- **Not vouched for by git**: the signature could not be checked, has expired, or was made with an expired key.
- **Bad**: the signature does not match the commit, or the key is revoked in the user's `gpg.ssh.revocationFile`.
- **Unsigned.**

verify runs git with `gpg.ssh.allowedSignersFile` set to a temporary file listing the trusted ssh-ed25519 signers, so the result does not depend on the user's own allowed-signers list. Without one git cannot check an ssh signature and reports a signed commit as unsigned.

**Signature only.** `murk verify --signature-only` checks the vault signature without a key, for a pull-request check in CI that holds no secret. murk does not resolve or read a key (`MURK_KEY` or `MURK_KEY_FILE`), does not read the trust pin, and decrypts nothing. Only the flag selects this check. Without it, `murk verify` with no key fails as before.

The check reads and validates the vault, reads the trusted signers from `MURK_TRUSTED_SIGNERS`, and verifies the top-level (view 2) signature against the trusted key for its signer only, as an agent grant load does. The signature covers the vault's content: every vault field except the signature itself, the ciphertexts included. A text merge of two changed vaults (GitHub's conflict editor, `git merge -X ours` or `-X theirs`) makes a vault that neither side signed, so the check fails it. A union merge makes a file that does not parse.

The signature covers the vault as murk parses it, not the file's bytes. A file with other whitespace, a field murk does not read, or a map key given twice still passes when its parsed content is what the signer signed. murk uses only the parsed content, so none of these changes what it reads.

It exits 0 and prints `ok signature verified by trusted signer <key>` only when the vault parses and a trusted signer signed it. Every other result exits 1 with one reason:

- **Parse error.** The hint names a merge without the murk merge driver and tells you to merge locally after `murk setup-merge-driver`.
- **No trusted signers.** `MURK_TRUSTED_SIGNERS` is unset. A value that names no signer (empty or blank), a value that isn't valid text and an invalid entry are errors that name the variable.
- **Format 2.x.** The signature is inside the encrypted meta, so the check cannot verify it without a key.
- **Unsigned.**
- **Signer not trusted.** The signer is not in `MURK_TRUSTED_SIGNERS`.
- **Signature does not verify.** The vault's content changed after it was signed, or an age signer's entry has a different verifying key. The hint names the merge cause and the local merge.

It checks only this: the file parses as a vault, `MURK_TRUSTED_SIGNERS` is set and valid, the vault has a top-level signature, its signer is in the variable, and the signature verifies under the key the variable gives for that signer. These are trust rules 1, 3 and 4 in [SPEC.md](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#rules), with the variable in place of the trust pin.

It does not decrypt, so it does not check the MAC over the values, grant expiry, the last commit's signature, or the safety checks above. It reads no trust pin and no sidecar, so it skips trust rules 2 and 5 to 10:

- a stripped signature (rule 2),
- agent grants (rule 5),
- the vault id, two files with one vault id, rollback against earlier saves, and `MURK_EXPECTED_VAULT` (rule 6),
- group membership changes (rule 7),
- removed keys (rule 8),
- the counter bounds (rule 9),
- revoked agent grants (rule 10).

It ignores `MURK_EXPECTED_VAULT` completely, even when the variable is set but empty or does not parse. `murk verify` with a key checks all of these. All lines go to stderr.

So an older revision signed by a trusted signer passes, and so does a vault from another repository that a trusted signer signed. A vault signed by a teammate you removed passes while their entry is in `MURK_TRUSTED_SIGNERS`. A group membership change signed by someone outside the group also passes. When someone leaves, remove their entry from `MURK_TRUSTED_SIGNERS` too. See [offboarding](/guides/offboarding/#what-stops-a-revoked-teammate-coming-back).

## `murk trust`

Shows who signed the vault, then asks before it records the vault in the local trust pin. What it shows, what accepting records, and what it refuses are in [Accepting a vault: `murk trust`](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#accepting-a-vault-murk-trust) in SPEC.md.

`--yes` accepts without asking. Without a terminal and without `--yes`, it only shows and exits 1.

`--print-key` prints your own trusted-signer entry to stdout, in the form of the vault, then exits. In a 3.x vault it is `age1…:<verifying key>` or the ssh-ed25519 key line, and your fingerprint goes to stderr. In a post-quantum vault it is your pair entry, `pq SHA256:<recipient> SHA256:<signer>`.

`--re-add KEY` (repeatable) trusts again a key this machine holds as removed or as a revoked agent grant. KEY is a public key, or the name of a recipient that the vault lists. For a key the vault no longer lists, give its public key: the refusal prints it.

- **A removed key.** A vault signed by or listing a key this machine recorded as removed is refused until you name it. murk then asks "trust this vault and re-add the named keys on this machine?" and takes the key out of the removal record. When the vault does not list the key, murk says so, asks, clears the record and writes nothing: "KEY can be listed again in .murk on this machine. The vault file is unchanged". Run it on each machine that recorded the removal, after a member re-adds the key with `murk circle authorize`, or before.
- **A revoked agent grant.** murk shows the key, the vault's signer, and each revocation id this machine holds for the key, marked "in the vault's revoked grant set" or "seen on this machine". After you confirm, it re-admits exactly those ids. A later revocation of the same key gets a new id, which counts again. When the vault lists the key and its own revoked grant set holds an id for it, murk signs the vault again without those ids, so commit the result. A key that cannot sign is refused there.
- A name that is neither is an error: "KEY is not a key this machine recorded as removed or as a revoked agent grant".

A re-add of a removed key made with murk 0.15.2 or earlier does not count for this release. Run `--re-add` again with this release.

`--shares-identity-with OTHER` settles two vault files in one checkout with the same vault id, which murk refuses because it cannot tell them apart. OTHER must be a vault file in the same checkout with that vault id. Review both files first. murk then trusts the vault at `--vault` only, refuses OTHER on this machine from then on, and prints "this machine trusts the vault at .murk only, and refuses OTHER from now on". When OTHER has its own trust pin for that vault id, murk deletes that pin and its sidecar. The removal records they hold are lost, and murk does not warn about it. It does not delete the file OTHER.

`murk trust` never accepts a vault that `MURK_EXPECTED_VAULT` refuses, two files with one vault id (use `--shares-identity-with`), or a revoked agent grant (use `--re-add`). For these it prints "refusing to trust it".

Under `MURK_AGENT`, `murk trust` refuses to run with any flag except `--print-key`, before it asks or writes anything: "murk trust is refused under MURK_AGENT: an agent never decides what this machine trusts". A person reviews the vault and runs `murk trust` in a shell without `MURK_AGENT`. CI uses `MURK_TRUSTED_SIGNERS`.

## `murk doctor`

Checks the surrounding repo for hygiene issues: inline keys in `.env`, key files sitting next to the vault, state that would be bad to commit. If a vault is present it also reads the plaintext schema and reports keys overdue for rotation or past/near their `expires_at`. That read is never integrity-checked. With no key `doctor` says so on stderr (see [Header reads](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#header-reads)). Use `murk rotate --list` or `murk verify` where the result must be trusted. When a key loads the vault, `doctor` also reports the keys of each orphaned group (see [`murk circle revoke`](#murk-circle-revoke)) and the commands that clear them. Exits 1 on findings.

## `murk scan`

Decrypts the vault and searches text files under the given paths for value substrings. Skips hidden directories, `target/` and `node_modules/`, files ending in `.lock` or `.murk`, and unreadable or binary (non-UTF-8) files. It ignores values shorter than 8 bytes to avoid false positives. Exits 1 if any leak is found. A given path that does not exist or cannot be read exits 2 before scanning. A file or directory under it that cannot be read is reported, and the scan exits 1 as incomplete instead of reporting no leaks.

## `murk diff`

Shows which secrets changed between the current vault and a git ref, and what changed in who can read or sign it: recipients added or removed, a changed signer, a changed signing key for a recipient, the policy, agent grants and group members.

The human output prints the structural lines first, one per change, then one line per secret, sorted by key. Every warning goes to stderr before either, and `no changes` goes to stderr when there is nothing to show.

```
+ recipient bob@example.com (age1wzsw…8ns8)
~ policy
+ group ops member alice@example.com (age1y8ne…rqke)
- API_KEY
~ DATABASE_URL
+ NEW_TOKEN
```

A secret line is `+ KEY` (added), `- KEY` (removed) or `~ KEY` (changed). With `--show-values` it is `+ KEY = value`, `- KEY = old value` and `~ KEY old → new`. A value is written the way `murk edit` writes one: bare when that reads back unchanged, double-quoted with control and invisible characters escaped otherwise, so it is always one line.

A structural line is one of these:

- `+`/`- recipient NAME (key)`
- `~ signer OLD → NEW` (`unsigned` when a side has no signature)
- `~ signing key of RECIPIENT → SHA256:…`
- `~ policy`
- `+ grant NAME (RECIPIENT)` for a new grant, `~ grant NAME (RECIPIENT)` for a changed one, and `- grant NAME` for one that is gone
- `+`/`- group NAME member RECIPIENT`

A recipient is shown as `name (age1abcd…wxyz)`, the display name with the key shortened to its first 8 and last 4 characters, or as the shortened key alone when it has no name. Every vault-supplied string (key, group, display and grant names, values) is escaped before it reaches the terminal.

`--json` prints one pretty-printed object, `{"changes": [...], "secrets": [...]}` (object keys sorted). Both arrays are always present.

Each `secrets` entry has `key` and `kind` (`added`, `removed`, `changed`). With `--show-values` it also has `old_value` and `new_value`. They are `null` for the side that has no value (`old_value` of an added secret, `new_value` of a removed one). Entries are sorted by key.

Each `changes` entry has `kind` and `op` (`added`, `removed`, `changed`) and never carries a secret value. A `signer`, `signing_key` or `policy` entry always has `op` `changed`. Each `kind` has these fields:

| `kind` | Fields |
|--------|--------|
| `recipient` | `key`, `name` |
| `signer` | `from`, `to` (public keys; `null` for unsigned) |
| `signing_key` | `key`, `name`, `to` (the new verifying key's `SHA256:` fingerprint) |
| `policy` | none |
| `grant` | `name`, `key` (`null` when removed) |
| `group_member` | `group`, `key`, `name` |

JSON strings are exact (JSON escapes control characters). Escaping for the terminal applies only to the human output.

Values follow the agent policy as `get` and `export` do. The policy applies when the key in use is an agent grant, or self-scope is on (`MURK_AGENT` or `MURK_SELF_SCOPE` turns it on), and the vault has a policy. Then a key the current vault's policy forbids is still listed as added, removed or changed. `--show-values` shows neither of its values (in `--json`, the entry has no `old_value` or `new_value`), and stderr names the keys withheld. That holds at a ref where the vault did not exist, where every secret shows as added.

How `diff` verifies the working vault and the revision at the ref, and when it refuses one, is in [Historical revisions](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#historical-revisions) in SPEC.md.

`diff` also exits non-zero when the ref does not name a commit or git fails. The vault path is resolved inside the repository that holds it, so `diff` works from a subdirectory. Only a vault that git shows is absent from the ref (or a repository with no commits yet) counts as empty, and then every secret shows as added. A ref that starts with `-` is refused, so it can never reach git as an option.

## `murk merge-driver`

Git merge driver for vault files, called by git (the command is hidden from help). Its rules are in [Merge](https://github.com/interrupted-sh/murk/blob/main/SPEC.md#merge) in SPEC.md, and the [merge guide](/guides/git-merge-ssh/) explains them with examples.

With a key, the driver authenticates the common ancestor, ours and theirs first. When one of them fails, it writes nothing: the working file stays ours byte for byte, and the driver exits 1 and names the input. Before it signs a result, it checks that this machine would accept it. Otherwise it writes nothing and says "this machine would refuse the merged vault, so murk does not sign it". A member's first write therefore cannot be a merge while this machine has not confirmed their own signing key. Make one ordinary save first. The driver writes no trust pin. The next load records the result.

## `murk setup-merge-driver`

Configures git to use `murk merge-driver -- %O %A %B %P` for vault files via `.gitattributes` and `.git/config`. The `--` keeps a vault named like a flag (`-h.murk`) a path.

It replaces `merge.murk.driver` lines that murk wrote (also several of them), but refuses, writing nothing, when any `merge.murk.driver` value git reads here is a command murk did not write, and says how to remove it.

It also refuses, writing nothing, when an attributes line would be overridden by a line it adds:

- It reads every attributes file git reads (the system file, `core.attributesFile`, each `.gitattributes` in the working tree, tracked or not, and `.git/info/attributes`).
- A line counts when it sets, unsets or resets `merge` to anything but `murk`, directly or through a macro such as `binary`, and its pattern could match a name that a missing line matches, whether or not such a file exists.
- Quoted patterns are decoded as git decodes them. Patterns match case-sensitively, as git matches them, unless `core.ignorecase` is set. Then case is ignored, and a negated character class counts whenever git could match a vault name with it.
- A pattern whose file-name part starts with `*` counts for `.murk.*` names only when it names a merge driver: `*.prod merge=custom` refuses, because it covers a `.murk.prod` vault, but `*.png binary`, `*.png -merge` and `*.png !merge` do not. Against `*.murk` names every merge setting counts.
- The refusal names each such line with its file and line number.

It adds the lines `*.murk merge=murk` (`.murk`, `prod.murk`) and `.murk.* merge=murk` (`.murk.prod`), each only if it is missing, to the `.gitattributes` at the root of the working tree, also when run from a subdirectory, and prints that file's path (made safe for the terminal). It sets git config before it writes `.gitattributes`. When git config fails, `.gitattributes` is unchanged and the error says so. Outside a git working tree it fails with git's own error and writes nothing. It also refuses, writing nothing, when git's working tree does not contain the current directory (a repository whose `core.worktree` points elsewhere).

## `murk completion`

Prints shell completions to stdout (`generate`) or installs them to the shell's standard completion path (`install`). See [Shell completions and man pages](/reference/completions-man/).
